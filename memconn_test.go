package main

import (
	"errors"
	"net"
	"os"
	"sync"
	"time"
)

// An in-memory net.PacketConn network, so the QUIC end-to-end tests can
// run in sandboxes where UDP sendmsg is blocked (this development VM
// returns EPERM for every UDP send, even on loopback). On a normal host
// the same session test also runs over real UDP - see
// TestEndToEndSessionUDP.

type memAddr string

func (a memAddr) Network() string { return "mem" }
func (a memAddr) String() string  { return string(a) }

type memPacket struct {
	data []byte
	from net.Addr
}

type timeoutError struct{}

func (timeoutError) Error() string   { return "i/o timeout" }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }
func (timeoutError) Is(target error) bool {
	return target == os.ErrDeadlineExceeded
}

// memNetwork is a hub of memPacketConns addressed by name, like a tiny
// in-memory UDP network.
type memNetwork struct {
	mu    sync.Mutex
	conns map[string]*memPacketConn
}

func newMemNetwork() *memNetwork {
	return &memNetwork{conns: map[string]*memPacketConn{}}
}

func (n *memNetwork) conn(addr string) *memPacketConn {
	c := &memPacketConn{
		network:      n,
		addr:         memAddr(addr),
		inbox:        make(chan memPacket, 4096),
		closed:       make(chan struct{}),
		deadlineWake: make(chan struct{}),
	}
	n.mu.Lock()
	n.conns[addr] = c
	n.mu.Unlock()
	return c
}

func (n *memNetwork) lookup(addr string) *memPacketConn {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.conns[addr]
}

type memPacketConn struct {
	network *memNetwork
	addr    memAddr
	inbox   chan memPacket

	closeOnce sync.Once
	closed    chan struct{}

	mu           sync.Mutex
	readDeadline time.Time
	deadlineWake chan struct{} // closed to wake a blocked reader
}

func (c *memPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		c.mu.Lock()
		deadline := c.readDeadline
		wake := c.deadlineWake
		c.mu.Unlock()

		var timer *time.Timer
		var timerC <-chan time.Time
		if !deadline.IsZero() {
			d := time.Until(deadline)
			if d <= 0 {
				return 0, nil, timeoutError{}
			}
			timer = time.NewTimer(d)
			timerC = timer.C
		}
		select {
		case pkt := <-c.inbox:
			if timer != nil {
				timer.Stop()
			}
			return copy(p, pkt.data), pkt.from, nil
		case <-c.closed:
			if timer != nil {
				timer.Stop()
			}
			return 0, nil, net.ErrClosed
		case <-wake:
			if timer != nil {
				timer.Stop()
			}
			// Deadline changed; recompute.
		case <-timerC:
			return 0, nil, timeoutError{}
		}
	}
}

func (c *memPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if addr == nil {
		return 0, errors.New("nil destination")
	}
	target := c.network.lookup(addr.String())
	if target == nil {
		return 0, errors.New("unknown destination " + addr.String())
	}
	data := make([]byte, len(p))
	copy(data, p)
	select {
	case <-c.closed:
		return 0, net.ErrClosed
	case <-target.closed:
		return 0, errors.New("peer closed")
	case target.inbox <- memPacket{data: data, from: c.addr}:
		return len(p), nil
	}
}

func (c *memPacketConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return nil
}

func (c *memPacketConn) LocalAddr() net.Addr { return c.addr }

func (c *memPacketConn) SetDeadline(t time.Time) error { return c.SetReadDeadline(t) }

func (c *memPacketConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.readDeadline = t
	close(c.deadlineWake)
	c.deadlineWake = make(chan struct{})
	return nil
}

func (c *memPacketConn) SetWriteDeadline(time.Time) error { return nil }
