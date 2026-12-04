package main

import (
	"errors"
	"io"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
)

// isCleanConnClose reports whether err is the peer closing the whole
// QUIC connection with application code 0, which both this server and
// the Rust one do at the end of a normal session. It is a clean
// termination, not a failure.
func isCleanConnClose(err error) bool {
	var appErr *quic.ApplicationError
	if errors.As(err, &appErr) && appErr.ErrorCode == 0 {
		return true
	}
	// A stream reset with code 0 is how a peer that simply drops the
	// stream (as the Rust version does when its connection handle is
	// dropped) shows up here; it also means "session over".
	var streamErr *quic.StreamError
	return errors.As(err, &streamErr) && streamErr.ErrorCode == 0
}

func cleanErr(err error) error {
	if isCleanConnClose(err) {
		return nil
	}
	return err
}

// This file is the heart of the rewrite, and it exists because of how the
// Rust version copies data.
//
// In quicssh-rs (src/client.rs, src/server.rs) every copy loop treats EOF
// as "nothing right now" and continues:
//
//	match reader.read(&mut buf).await {
//	    Ok(0)      => continue,   // TCP / stdin EOF
//	    Ok(None)   => continue,   // QUIC stream FIN
//	    ...
//	}
//
// read() at EOF returns immediately, forever. So once either peer closes
// its side, that future never completes, tokio::select! in the caller
// never fires, and handle_connection never returns: the QUIC connection,
// the TCP connection to sshd, both stream buffers and the spawned task
// are retained for the life of the process. Every SSH session that ends
// leaks one connection handler. That is the "memory keeps growing" bug:
// it is not a quinn/quinn-buffer leak, it is unbounded retention of
// finished sessions (plus a busy-spin on a dead stream).
//
// The Go version is built so that EOF is terminal:
//
//   - io.Copy returns on EOF. There is no "continue on 0" path anywhere.
//   - When a copy finishes, the destination's write side is half-closed
//     (FIN / CloseWrite), so the peer sees EOF exactly like a TCP proxy.
//   - If the other direction does not finish within closeGracePeriod
//     after the first one, both ends are closed, which unblocks its
//     copy. A handler therefore always terminates, and with it the
//     goroutines, the QUIC stream and the TCP connection are released
//     for the GC to collect.
//   - Copy buffers come from a sync.Pool and are returned to it, so a
//     long-lived server does not allocate a fresh buffer set per chunk
//     or retain per-session buffers after the session ends.

// closeGracePeriod bounds how long a half-finished proxy waits for the
// other direction to drain before force-closing both ends.
const closeGracePeriod = 10 * time.Second

var bufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 32*1024)
		return &b
	},
}

func copyPooled(dst io.Writer, src io.Reader) (int64, error) {
	bp := bufPool.Get().(*[]byte)
	defer bufPool.Put(bp)
	return io.CopyBuffer(dst, src, *bp)
}

// halfConn is a bidirectional stream that can half-close its write side:
// *net.TCPConn (CloseWrite) and *quic.Stream via streamHalfConn (Close,
// which sends FIN) both satisfy it.
type halfConn interface {
	io.Reader
	io.Writer
	// CloseWrite signals EOF to the peer without closing the read side.
	CloseWrite() error
	// Close tears down both sides and unblocks pending Read/Write calls.
	Close() error
}

type streamHalfConn struct{ s *quic.Stream }

func (c streamHalfConn) Read(p []byte) (int, error)  { return c.s.Read(p) }
func (c streamHalfConn) Write(p []byte) (int, error) { return c.s.Write(p) }

// Close on a QUIC stream only closes the write side (sends FIN), which is
// exactly the half-close we want.
func (c streamHalfConn) CloseWrite() error { return c.s.Close() }

// Close ends the stream: the write side gets a graceful FIN (Close),
// and the local read side is cancelled so a copy blocked in Read
// unblocks. CancelWrite is deliberately not used: it would send
// RESET_STREAM and the peer would see an error instead of EOF for a
// session that ended normally.
func (c streamHalfConn) Close() error {
	c.s.CancelRead(0)
	return c.s.Close()
}

// proxyBidirectional copies a<->b until both directions are done, one
// direction errors, or the grace period after the first direction
// finishing expires. It always closes both conns before returning.
func proxyBidirectional(a, b halfConn) error {
	errc := make(chan error, 2)
	go func() {
		_, err := copyPooled(a, b)
		// b reached EOF (or errored): tell a's peer no more data is coming.
		_ = a.CloseWrite()
		errc <- err
	}()
	go func() {
		_, err := copyPooled(b, a)
		_ = b.CloseWrite()
		errc <- err
	}()

	var firstErr error
	finished := 0
	var grace *time.Timer
	var graceC <-chan time.Time
	for finished < 2 {
		select {
		case err := <-errc:
			finished++
			if firstErr == nil {
				firstErr = err
			}
			if finished == 1 {
				// One direction is done. Give the other a bounded time
				// to drain, then force it closed below.
				grace = time.NewTimer(closeGracePeriod)
				graceC = grace.C
			}
		case <-graceC:
			// Other direction is stuck (dead peer, half-open stream):
			// closing both conns unblocks its copy immediately.
			_ = a.Close()
			_ = b.Close()
			graceC = nil // keep draining errc until both copies report
		}
	}
	if grace != nil {
		grace.Stop()
	}
	_ = a.Close()
	_ = b.Close()
	return firstErr
}

// proxyClientSide proxies stdin -> QUIC stream -> stdout for the client
// (ssh ProxyCommand) mode.
//
// Semantics, again unlike the Rust version:
//   - stdin EOF half-closes the stream (FIN) and the receive direction
//     keeps running: sshd may still send data after ssh closes stdin.
//   - Stream EOF (server closed) ends the session at once, even if stdin
//     is still open; stdin is closed to unblock the sending goroutine.
//   - Any error in either direction ends the session.
func proxyClientSide(stream *quic.Stream, stdin io.ReadCloser, stdout io.Writer) error {
	sendErr := make(chan error, 1)
	go func() {
		_, err := copyPooled(stream, stdin)
		// Half-close: no more data for sshd, but keep receiving.
		_ = stream.Close()
		sendErr <- err
	}()

	recvErr := make(chan error, 1)
	go func() {
		_, err := copyPooled(stdout, stream)
		recvErr <- err
	}()

	select {
	case err := <-recvErr:
		// Server side is done: the session is over regardless of stdin.
		_ = stdin.Close()
		<-sendErr
		return cleanErr(err)
	case err := <-sendErr:
		if err != nil {
			stream.CancelRead(0)
			return cleanErr(err)
		}
		// stdin ended cleanly; wait for the server to finish sending.
		return cleanErr(<-recvErr)
	}
}
