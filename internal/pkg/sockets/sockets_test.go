package sockets

import (
	"errors"
	"net"
	"testing"
	"time"
)

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

func TestTCP_HandoverKeepsSocketOpen(t *testing.T) {
	p, addr := NewPool(), freeAddr(t)
	oldLn, err := p.ListenTCP(addr)
	if err != nil {
		t.Fatal(err)
	}
	blocked := make(chan error, 1)
	go func() { _, err := oldLn.Accept(); blocked <- err }()

	newLn, err := p.ListenTCP(addr)
	if err != nil {
		t.Fatalf("second handle: %v", err)
	}
	if err := oldLn.Close(); err != nil {
		t.Fatal(err)
	}
	if err := oldLn.Close(); err != nil {
		t.Fatalf("second close: %v", err)
	}
	select {
	case err := <-blocked:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("closed handle returned %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Accept on a closed handle did not return")
	}

	for range 20 {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatalf("dial after handover: %v", err)
		}
		s, err := newLn.Accept()
		if err != nil {
			t.Fatal(err)
		}
		s.Close()
		c.Close()
	}

	newLn.Close()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("socket still held after the last handle closed: %v", err)
	}
	ln.Close()
}

func TestUDP_SharedUntilLastRelease(t *testing.T) {
	p, addr := NewPool(), freeAddr(t)
	a, releaseA, err := p.ListenUDP(addr)
	if err != nil {
		t.Fatal(err)
	}
	b, releaseB, err := p.ListenUDP(addr)
	if err != nil {
		t.Fatal(err)
	}
	if a != b {
		t.Fatal("handles do not share the socket")
	}
	releaseA()
	releaseA()
	if err := b.SetReadDeadline(time.Now()); err != nil {
		t.Fatalf("socket closed while still in use: %v", err)
	}
	releaseB()
	if err := b.SetReadDeadline(time.Now()); err == nil {
		t.Fatal("socket still open after the last release")
	}
}

func TestEphemeralPortsAndNilPoolAreNotShared(t *testing.T) {
	for _, p := range []*Pool{nil, NewPool()} {
		a, err := p.ListenTCP("127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		b, err := p.ListenTCP("127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		if a.Addr().String() == b.Addr().String() {
			t.Error("port 0 returned the same socket twice")
		}
		a.Close()
		b.Close()
	}
}
