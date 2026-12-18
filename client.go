package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/url"
	"time"

	"github.com/quic-go/quic-go"
)

func quicClientConfig() *quic.Config {
	return &quic.Config{
		MaxIdleTimeout:  60 * time.Second,
		KeepAlivePeriod: 1 * time.Second,
	}
}

// runClient is the transport half of the client command. It receives an
// already-parsed configuration, the streams to proxy and the logger, and
// never looks at process-wide state (os.Args, os.Stdin, the default logger).
//
// Session errors after a successful connection end the session, not the
// command: the pre-Cobra client logged them at debug level and exited 0, and
// that behaviour is preserved here.
func runClient(ctx context.Context, opts clientOptions, stdin io.Reader, stdout io.Writer, logger *slog.Logger) error {
	conn, stream, err := dialQUIC(ctx, logger, opts.url, opts.bind, opts.kex)
	if err != nil {
		return err
	}
	defer conn.CloseWithError(0, "signal HUP")

	// If a signal cancels ctx, close the connection so the proxy below
	// unblocks immediately instead of waiting for the idle timeout. The
	// second case keeps this goroutine from outliving the session when ctx
	// belongs to a longer-lived process.
	sessionDone := make(chan struct{})
	defer close(sessionDone)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.CloseWithError(0, "signal HUP")
		case <-sessionDone:
		}
	}()

	in, ok := stdin.(io.ReadCloser)
	if !ok {
		in = io.NopCloser(stdin)
	}
	if err := proxyClientSide(stream, in, stdout); err != nil {
		logger.Debug("[client] session ended with error", "err", err)
	}
	logger.Info("[client] exit client")
	return nil
}

// dialQUIC parses quic://host[:port] (default port 4433, as in the Rust
// version) and returns a connection with one open bidirectional stream.
func dialQUIC(ctx context.Context, logger *slog.Logger, rawURL, bindAddr string, kex tlsKEX) (*quic.Conn, *quic.Stream, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, nil, fmt.Errorf("parse URL: %w", err)
	}
	if u.Scheme != "quic" {
		return nil, nil, fmt.Errorf("URL scheme must be quic")
	}
	host := u.Hostname() // strips [] from IPv6 literals
	if host == "" {
		return nil, nil, fmt.Errorf("URL has no host")
	}
	port := u.Port()
	if port == "" {
		port = "4433"
	}
	remote, err := net.ResolveUDPAddr("udp", net.JoinHostPort(host, port))
	if err != nil {
		return nil, nil, fmt.Errorf("resolve %s: %w", net.JoinHostPort(host, port), err)
	}
	sni := host

	var udpConn *net.UDPConn
	if bindAddr != "" {
		local, err := net.ResolveUDPAddr("udp", bindAddr)
		if err != nil {
			return nil, nil, fmt.Errorf("resolve bind address: %w", err)
		}
		udpConn, err = net.ListenUDP("udp", local)
		if err != nil {
			return nil, nil, fmt.Errorf("bind %s: %w", bindAddr, err)
		}
	} else {
		network := "udp4"
		if remote.IP != nil && remote.IP.To4() == nil {
			network = "udp6"
		}
		udpConn, err = net.ListenUDP(network, &net.UDPAddr{Port: 0})
		if err != nil {
			return nil, nil, fmt.Errorf("bind: %w", err)
		}
	}
	transport := &quic.Transport{Conn: udpConn}
	conn, stream, err := dialWithTransport(ctx, logger, transport, remote, sni, kex)
	if err != nil {
		_ = transport.Close()
		_ = udpConn.Close()
		return nil, nil, err
	}
	closeTransportOnConnDone(conn, transport)
	return conn, stream, nil
}

// closeTransportOnConnDone closes a single-connection Transport when its
// connection ends. A quic.Transport owns listen/send-queue goroutines
// that otherwise outlive the connection - exactly the kind of slow
// per-session accumulation this rewrite exists to remove. Transports
// created for one connection (the client always is) must not outlive it.
func closeTransportOnConnDone(conn *quic.Conn, transport *quic.Transport) {
	go func() {
		<-conn.Context().Done()
		_ = transport.Close()
	}()
}

// dialWithTransport dials remote via an existing quic.Transport and opens
// the single bidirectional stream the protocol consists of.
func dialWithTransport(ctx context.Context, logger *slog.Logger, transport *quic.Transport, remote net.Addr, sni string, kex tlsKEX) (*quic.Conn, *quic.Stream, error) {
	tlsConf := &tls.Config{
		// The Rust client uses a SkipServerVerification verifier:
		// the server certificate is self-signed and SSH itself
		// authenticates the host, so TLS verification is skipped
		// here too. This is a deliberate compatibility choice, not
		// an oversight - see README.md.
		InsecureSkipVerify: true, //nolint:gosec // parity with quicssh-rs
		ServerName:         sni,
		NextProtos:         []string{alpn},
		MinVersion:         tls.VersionTLS13,
		CurvePreferences:   kex.curves(),
	}
	logger.Info("[client] connecting", "remote", remote.String(), "sni", sni)
	conn, err := transport.Dial(ctx, remote, tlsConf, quicClientConfig())
	if err != nil {
		return nil, nil, fmt.Errorf("connect: %w", err)
	}
	logger.Info("[client] connected", "remote", conn.RemoteAddr().String(), "sni", sni)

	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		_ = conn.CloseWithError(0, "open stream failed")
		return nil, nil, fmt.Errorf("open stream: %w", err)
	}
	return conn, stream, nil
}
