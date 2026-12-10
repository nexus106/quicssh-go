package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"time"

	"github.com/pelletier/go-toml/v2"
	"github.com/quic-go/quic-go"
)

// serverConfigFile is the -F TOML file, same shape as the Rust version:
//
//	[proxy]
//	default = "127.0.0.1:22"
//	example.com = "127.0.0.1:2222"
//
// The key is the SNI the client sends (its URL host); "default" is the
// fallback target.
type serverConfigFile struct {
	Proxy map[string]string `toml:"proxy"`
}

func quicServerConfig() *quic.Config {
	return &quic.Config{
		MaxIdleTimeout:  60 * time.Second,
		KeepAlivePeriod: 1 * time.Second,
		// Rust: max_concurrent_uni_streams(0). A negative value in
		// quic-go means "no unidirectional streams".
		MaxIncomingUniStreams: -1,
		// Path MTU discovery is enabled by default in quic-go,
		// matching the Rust transport_config on Linux/Windows.
	}
}

// runServer is the transport half of the server command. Configuration is
// validated here, before the QUIC listener starts, so an invalid target fails
// the command instead of every incoming connection.
func runServer(ctx context.Context, opts serverOptions, logger *slog.Logger) error {
	defaultTarget, proxyMap, err := loadServerConfig(logger, opts)
	if err != nil {
		return err
	}
	return serve(ctx, logger, opts.listen, defaultTarget, proxyMap, opts.kex)
}

// loadServerConfig reads the optional TOML file and resolves the fallback
// target. Precedence, highest first: TOML "default", a non-empty --proxy-to,
// the built-in 127.0.0.1:22. Every target is validated eagerly, like the Rust
// version whose HashMap<String, SocketAddr> fails to parse otherwise.
func loadServerConfig(logger *slog.Logger, opts serverOptions) (string, map[string]string, error) {
	proxyMap := map[string]string{}
	if opts.conf != "" {
		logger.Info("[server] importing conf file", "path", opts.conf)
		raw, err := os.ReadFile(opts.conf)
		if err != nil {
			return "", nil, fmt.Errorf("read conf: %w", err)
		}
		var conf serverConfigFile
		if err := toml.Unmarshal(raw, &conf); err != nil {
			return "", nil, fmt.Errorf("parse conf: %w", err)
		}
		for k, v := range conf.Proxy {
			if _, err := net.ResolveTCPAddr("tcp", v); err != nil {
				return "", nil, fmt.Errorf("conf: proxy target for %q is not a valid address: %w", k, err)
			}
			proxyMap[k] = v
		}
	}

	defaultTarget := "127.0.0.1:22"
	if opts.proxyTo != "" {
		defaultTarget = opts.proxyTo
	}
	if v, ok := proxyMap["default"]; ok {
		defaultTarget = v
	}
	if _, err := net.ResolveTCPAddr("tcp", defaultTarget); err != nil {
		return "", nil, fmt.Errorf("invalid proxy target %q: %w", defaultTarget, err)
	}
	return defaultTarget, proxyMap, nil
}

func serverTLSConfig(kex tlsKEX) (*tls.Config, error) {
	cert, err := generateSelfSignedCert()
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		Certificates:     []tls.Certificate{cert},
		NextProtos:       []string{alpn},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: kex.curves(),
	}, nil
}

// listenServer binds the QUIC listener (synchronously, so callers know
// the socket exists before returning).
func listenServer(listenAddr string, kex tlsKEX) (*quic.Listener, error) {
	tlsConf, err := serverTLSConfig(kex)
	if err != nil {
		return nil, err
	}
	listener, err := quic.ListenAddr(listenAddr, tlsConf, quicServerConfig())
	if err != nil {
		return nil, fmt.Errorf("listen %s: %w", listenAddr, err)
	}
	return listener, nil
}

// listenTransport binds a QUIC listener on an existing quic.Transport.
// Used by tests to run QUIC over an in-memory net.PacketConn in sandboxes
// where UDP sendmsg is blocked.
func listenTransport(tr *quic.Transport, kex tlsKEX) (*quic.Listener, error) {
	tlsConf, err := serverTLSConfig(kex)
	if err != nil {
		return nil, err
	}
	return tr.Listen(tlsConf, quicServerConfig())
}

// serve runs the QUIC listener until ctx is cancelled.
func serve(ctx context.Context, logger *slog.Logger, listenAddr, defaultTarget string, proxyMap map[string]string, kex tlsKEX) error {
	listener, err := listenServer(listenAddr, kex)
	if err != nil {
		return err
	}
	return serveListener(ctx, logger, listener, defaultTarget, proxyMap)
}

func serveListener(ctx context.Context, logger *slog.Logger, listener *quic.Listener, defaultTarget string, proxyMap map[string]string) error {
	defer listener.Close()
	go func() {
		<-ctx.Done()
		_ = listener.Close()
	}()
	logger.Info("[server] listening", "addr", listener.Addr().String(), "default_proxy", defaultTarget)

	for {
		conn, err := listener.Accept(ctx)
		if err != nil {
			if ctx.Err() != nil {
				logger.Info("[server] shutting down")
				return nil
			}
			// A failed handshake must not take the listener down.
			logger.Error("[server] accept connection error", "err", err)
			continue
		}
		go handleConnection(conn, logger, defaultTarget, proxyMap)
	}
}

func handleConnection(conn *quic.Conn, logger *slog.Logger, defaultTarget string, proxyMap map[string]string) {
	// Everything this goroutine retains - the QUIC connection, the TCP
	// connection to sshd and the stream - is released when it returns.
	// proxyBidirectional guarantees it returns (see proxy.go).
	defer conn.CloseWithError(0, "session over")
	remote := conn.RemoteAddr().String()

	sni := conn.ConnectionState().TLS.ServerName
	if sni == "" {
		// Rust fallback: use the peer's IP as the routing key.
		if host, _, err := net.SplitHostPort(remote); err == nil {
			sni = host
		} else {
			sni = remote
		}
	}
	target := defaultTarget
	if v, ok := proxyMap[sni]; ok {
		target = v
	}
	logger.Info("[server] connection accepted", "remote", remote, "sni", sni, "proxy_to", target)

	ctx := conn.Context()
	dialer := net.Dialer{Timeout: 10 * time.Second}
	tcpConn, err := dialer.DialContext(ctx, "tcp", target)
	if err != nil {
		logger.Error("[server] connect to ssh error", "err", err)
		return
	}
	defer tcpConn.Close()
	logger.Debug("[server] ssh connection established", "remote", remote)

	stream, err := conn.AcceptStream(ctx)
	if err != nil {
		logger.Error("[server] accept quic stream error", "err", err)
		return
	}
	tcpHalf, ok := tcpConn.(halfConn)
	if !ok {
		// *net.TCPConn always satisfies halfConn; this is defensive.
		logger.Error("[server] ssh connection does not support half-close")
		return
	}
	if err := proxyBidirectional(streamHalfConn{stream}, tcpHalf); err != nil && !errors.Is(err, io.EOF) {
		logger.Debug("[server] session ended with error", "remote", remote, "err", err)
	}
	// The stream has been half-closed in both directions by the proxy,
	// so the client has a FIN in flight. Give it a brief moment to
	// deliver that FIN as a clean EOF before the deferred
	// CloseWithError tears the connection down; otherwise the client
	// can observe an application error instead of EOF for the last
	// bytes of a normal session.
	_ = stream.Close()
	time.Sleep(200 * time.Millisecond)
	logger.Info("[server] exit client", "remote", remote)
}
