package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

// fakeSSHD is a TCP listener that sends an SSH-like banner and then
// echoes lines back, like a minimal sshd stand-in.
func fakeSSHD(t *testing.T) (addr string, closeFn func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				fmt.Fprintf(c, "SSH-2.0-fake\r\n")
				sc := bufio.NewScanner(c)
				for sc.Scan() {
					fmt.Fprintf(c, "echo:%s\r\n", sc.Text())
				}
			}(c)
		}
	}()
	return ln.Addr().String(), func() { ln.Close() }
}

type sessionDialer func(ctx context.Context) (*quic.Conn, *quic.Stream, error)

// memDialer starts a server on an in-memory packet network and returns a
// dialer for it. This exercises the full QUIC handshake, ALPN, stream
// handling and proxying without needing UDP, which some sandboxes block.
func memDialer(t *testing.T, sshdAddr string) sessionDialer {
	t.Helper()
	network := newMemNetwork()
	serverTransport := &quic.Transport{Conn: network.conn("server:4433")}
	listener, err := listenTransport(serverTransport, tlsKEXAuto)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = serveListener(ctx, discardLogger(), listener, sshdAddr, nil) }()

	n := 0
	return func(ctx context.Context) (*quic.Conn, *quic.Stream, error) {
		n++
		clientTransport := &quic.Transport{Conn: network.conn(fmt.Sprintf("client:%d", n))}
		conn, stream, err := dialWithTransport(ctx, discardLogger(), clientTransport, memAddr("server:4433"), "127.0.0.1", tlsKEXAuto)
		if err != nil {
			_ = clientTransport.Close()
			return nil, nil, err
		}
		closeTransportOnConnDone(conn, clientTransport)
		return conn, stream, nil
	}
}

// udpDialer starts a server on a real UDP socket and returns a dialer
// for it. It skips the test when UDP is unavailable in the environment
// (the development sandbox returns EPERM for every UDP send).
func udpDialer(t *testing.T, sshdAddr string) sessionDialer {
	t.Helper()
	probe, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Skipf("UDP listen unavailable: %v", err)
	}
	target := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 9}
	if _, err := probe.WriteToUDP([]byte("probe"), target); err != nil {
		probe.Close()
		t.Skipf("UDP send unavailable in this environment: %v", err)
	}
	probe.Close()

	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	port := c.LocalAddr().(*net.UDPAddr).Port
	c.Close()
	listenAddr := fmt.Sprintf("127.0.0.1:%d", port)
	listener, err := listenServer(listenAddr, tlsKEXAuto)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = serveListener(ctx, discardLogger(), listener, sshdAddr, nil) }()
	return func(ctx context.Context) (*quic.Conn, *quic.Stream, error) {
		return dialQUIC(ctx, discardLogger(), "quic://"+listenAddr, "", tlsKEXAuto)
	}
}

// runOneSession performs one banner+echo session through the proxy and
// asserts the client proxy returns when stdin reaches EOF.
func runOneSession(t *testing.T, dial sessionDialer) {
	t.Helper()
	dialCtx, dialCancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer dialCancel()
	conn, stream, err := dial(dialCtx)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.CloseWithError(0, "done")

	stdinR, stdinW := io.Pipe()
	stdoutR, stdoutW := io.Pipe()
	clientDone := make(chan error, 1)
	go func() { clientDone <- proxyClientSide(stream, stdinR, stdoutW) }()

	// Speak first, like a real ssh client, which sends its
	// "SSH-2.0-..." identification immediately. This matters: a QUIC
	// stream only materialises on the wire once data is written, so a
	// client that waited for the server banner before writing anything
	// would deadlock against any accept-stream-first server (the Rust
	// version has exactly the same property).
	if _, err := stdinW.Write([]byte("SSH-2.0-testclient\r\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := stdinW.Write([]byte("ping\n")); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(stdoutR)
	sawBanner, sawEcho := false, false
	for i := 0; i < 5 && !(sawBanner && sawEcho); i++ {
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatalf("read response: %v", err)
		}
		sawBanner = sawBanner || strings.HasPrefix(line, "SSH-2.0-fake")
		sawEcho = sawEcho || strings.Contains(line, "echo:ping")
	}
	if !sawBanner {
		t.Fatal("never saw the sshd banner")
	}
	if !sawEcho {
		t.Fatal("never saw echo:ping")
	}

	stdinW.Close()
	select {
	case err := <-clientDone:
		if err != nil {
			t.Fatalf("client proxy: %v", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("client proxy did not return after stdin EOF (leak regression)")
	}
}

// End-to-end over an in-memory transport: Go client <-> Go server <->
// fake sshd.
func TestEndToEndSession(t *testing.T) {
	sshdAddr, closeSSHD := fakeSSHD(t)
	defer closeSSHD()
	runOneSession(t, memDialer(t, sshdAddr))
}

// Same session over real UDP, where the environment permits it.
func TestEndToEndSessionUDP(t *testing.T) {
	sshdAddr, closeSSHD := fakeSSHD(t)
	defer closeSSHD()
	runOneSession(t, udpDialer(t, sshdAddr))
}

// Leak regression at scale: many sequential sessions must leave the
// goroutine count (and thus retained state) back at the baseline. The
// Rust server retains one connection handler per finished session, so
// this count grows linearly there.
func TestRepeatedSessionsDoNotAccumulateGoroutines(t *testing.T) {
	sshdAddr, closeSSHD := fakeSSHD(t)
	defer closeSSHD()
	dial := memDialer(t, sshdAddr)

	runOneSession(t, dial) // warm-up
	settleGoroutines()
	baseline := runtime.NumGoroutine()

	const sessions = 30
	for i := 0; i < sessions; i++ {
		runOneSession(t, dial)
	}
	settleGoroutines()
	after := runtime.NumGoroutine()
	// Allow generous slack for quic-go internals and timers; the Rust
	// bug would leave >= sessions extra handlers spinning forever.
	if after > baseline+10 {
		t.Fatalf("goroutines grew from %d to %d after %d finished sessions", baseline, after, sessions)
	}
}

func settleGoroutines() {
	for i := 0; i < 20; i++ {
		runtime.GC()
		time.Sleep(100 * time.Millisecond)
	}
}

func TestQUICKeyExchange(t *testing.T) {
	for _, tc := range []struct {
		name           string
		client, server tlsKEX
		allowed        []tls.CurveID
	}{
		{"auto", tlsKEXAuto, tlsKEXAuto, []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024}},
		{"mlkem", tlsKEXMLKEM, tlsKEXMLKEM, []tls.CurveID{tls.X25519MLKEM768}},
		{"ecdhe", tlsKEXECDHE, tlsKEXECDHE, []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521}},
		{"auto-to-ecdhe", tlsKEXAuto, tlsKEXECDHE, []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521}},
		{"mlkem-to-ecdhe", tlsKEXMLKEM, tlsKEXECDHE, nil},
		{"ecdhe-to-mlkem", tlsKEXECDHE, tlsKEXMLKEM, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			network := newMemNetwork()
			serverPacket := network.conn("server:4433")
			clientPacket := network.conn("client:4433")
			t.Cleanup(func() { serverPacket.Close(); clientPacket.Close() })
			serverTransport := &quic.Transport{Conn: serverPacket}
			clientTransport := &quic.Transport{Conn: clientPacket}
			t.Cleanup(func() { serverTransport.Close(); clientTransport.Close() })
			listener, err := listenTransport(serverTransport, tc.server)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { listener.Close() })
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			conn, _, err := dialWithTransport(ctx, discardLogger(), clientTransport, listener.Addr(), "localhost", tc.client)
			if tc.allowed == nil {
				var transportErr *quic.TransportError
				const handshakeFailure = 0x100 + 40 // QUIC CRYPTO_ERROR offset + TLS handshake_failure alert
				if !errors.As(err, &transportErr) || transportErr.ErrorCode != handshakeFailure {
					t.Fatalf("expected incompatible TLS groups, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer conn.CloseWithError(0, "")
			if got := conn.ConnectionState().TLS.CurveID; !slices.Contains(tc.allowed, got) {
				t.Fatalf("negotiated %v, want one of %v", got, tc.allowed)
			}
		})
	}
}
