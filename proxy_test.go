package main

import (
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// tcpPair returns the two ends of a loopback TCP connection.
func tcpPair(t *testing.T) (client, server *net.TCPConn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan *net.TCPConn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accepted <- c.(*net.TCPConn)
		}
	}()
	dialed, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	return dialed.(*net.TCPConn), <-accepted
}

// Regression test for the Rust version's leak: when one side reaches EOF,
// the proxy must terminate instead of spinning on read()==0 / None
// forever. In quicssh-rs this test's equivalent never returns, and each
// such session is retained by the server for the life of the process.
func TestProxyBidirectionalTerminatesOnEOF(t *testing.T) {
	// a1 <-> a2 is the "QUIC" side, b1 <-> b2 is the "sshd" side.
	a1, a2 := tcpPair(t)
	b1, b2 := tcpPair(t)
	defer a2.Close()
	defer b2.Close()

	done := make(chan error, 1)
	go func() { done <- proxyBidirectional(a1, b1) }()

	// Data flows a -> b.
	if _, err := a2.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 5)
	if _, err := io.ReadFull(b2, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "hello" {
		t.Fatalf("got %q, want hello", buf)
	}
	// Data flows b -> a.
	if _, err := b2.Write([]byte("world")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(a2, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "world" {
		t.Fatalf("got %q, want world", buf)
	}

	// One side closes: the proxy must half-close the other side (peer
	// observes EOF after draining) and then return, not spin forever.
	a2.Close()
	if _, err := b2.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("expected EOF on b after a closed, got %v", err)
	}
	b2.Close()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("proxy returned error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("proxy did not terminate after both sides reached EOF (leak regression)")
	}
}

// The grace-period path: if one direction ends but the other never does,
// the proxy must force-close and return within closeGracePeriod+slack
// instead of retaining the session forever.
func TestProxyBidirectionalGracePeriod(t *testing.T) {
	if testing.Short() {
		t.Skip("grace period test takes ~10s")
	}
	a1, a2 := tcpPair(t)
	b1, b2 := tcpPair(t)
	defer a2.Close()
	defer b2.Close()

	done := make(chan error, 1)
	go func() { done <- proxyBidirectional(a1, b1) }()

	// a's peer goes away completely; b's peer stays open and silent.
	a2.Close()
	start := time.Now()
	select {
	case <-done:
		if elapsed := time.Since(start); elapsed > closeGracePeriod+5*time.Second {
			t.Fatalf("proxy took %v to give up, grace period is %v", elapsed, closeGracePeriod)
		}
	case <-time.After(closeGracePeriod + 10*time.Second):
		t.Fatal("proxy never gave up on a half-dead session (leak regression)")
	}
	_ = strings.TrimSpace // silence unused import if assertions change
}
