// Copyright (c) 2025-2026 BlackShield LDA
// SPDX-License-Identifier: Apache-2.0

package v1

import (
	"bytes"
	"net"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Issue #16: a Serve that starts during or after Close handles nothing.

// lateConn is a socket whose reads yield what is queued even once it is closed,
// and only then net.ErrClosed.
type lateConn struct {
	*mockConn
	mu      sync.Mutex
	queue   [][]byte
	block   bool        // before Close, a read that finds nothing queued waits
	onClose func()      // runs in the first Close
	closing atomic.Bool // a Close has begun
}

func (l *lateConn) ReadFrom(p []byte) (int, net.Addr, error) {
	l.mu.Lock()
	if len(l.queue) > 0 {
		b := l.queue[0]
		l.queue = l.queue[1:]
		l.mu.Unlock()
		return copy(p, b), &net.UDPAddr{IP: net.IPv4(192, 168, 4, 2), Port: 5000}, nil
	}
	l.mu.Unlock()
	if l.block {
		<-l.done
	}
	return 0, nil, net.ErrClosed
}

func (l *lateConn) Close() error {
	err := l.mockConn.Close()
	if l.onClose != nil && l.closing.CompareAndSwap(false, true) {
		l.onClose()
	}
	return err
}

// newLateServer is a server on a lateConn with n INITs queued, of two kinds in
// turn: one for the device's own key, and one for the key of a wiped device.
func newLateServer(n int) (*Server, *lateConn) {
	dev, id := testDevice()
	l := &lateConn{mockConn: newMockConn()}
	for i := range n {
		key := make([]byte, len(dev.kReq))
		if i%2 == 0 {
			copy(key, dev.kReq)
		}
		l.queue = append(l.queue, validINIT(key, bytes.Repeat([]byte{byte(i + 1)}, 24), id))
	}
	return NewServer(dev, l), l
}

func deviceWiped(d *Device) bool {
	d.rec.Lock()
	defer d.rec.Unlock()
	return allZero(d.kDev) && allZero(d.kReq) && allZero(d.kResp) && allZero(d.cookieSecret)
}

func TestIssue16Claim1ServeAfterClose(t *testing.T) {
	srv, l := newLateServer(6)
	if err := srv.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if !deviceWiped(srv.dev) {
		t.Fatal("Close has not wiped the device of a server that never served")
	}
	srv.Serve()
	if n := l.count(); n != 0 {
		t.Errorf("%d datagrams answered by a Serve after Close", n)
	}
	if n := len(l.queue); n != 6 {
		t.Errorf("a Serve after Close read %d datagrams", 6-n)
	}
}

// Serve starts after Close has closed the socket and before Close returns, at the
// point where Close has not yet looked whether Serve is running.
func TestIssue16Claim2ServeDuringClose(t *testing.T) {
	srv, l := newLateServer(6)
	l.onClose = func() { srv.Serve() }
	if err := srv.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if n := l.count(); n != 0 {
		t.Errorf("%d datagrams answered by a Serve that started during Close", n)
	}
	if !deviceWiped(srv.dev) {
		t.Error("the device is not wiped")
	}
}

// Close is called while Serve waits for the lock: the check is made under it.
func TestIssue16Claim2ServeHeldAtTheLock(t *testing.T) {
	srv, l := newLateServer(6)
	done := make(chan struct{})
	srv.dev.rec.Lock()
	go func() { defer close(done); srv.Serve() }()
	waitFor(t, "a Serve that waits for the lock", func() bool {
		b := make([]byte, 1<<20)
		for _, g := range strings.Split(string(b[:runtime.Stack(b, true)]), "\n\n") {
			if strings.Contains(g, "(*Server).Serve(") && strings.Contains(g, "sync.(*Mutex).Lock") {
				return true
			}
		}
		return false
	})
	srv.closeOnce.Do(func() { close(srv.closed) }) // as Close begins
	srv.dev.rec.Unlock()
	<-done
	if n := l.count(); n != 0 {
		t.Errorf("%d datagrams answered by a Serve that Close overtook", n)
	}
	srv.Close()
	if !deviceWiped(srv.dev) {
		t.Error("the device is not wiped")
	}
}

// Serve and Close start together. Whichever comes first, the device is wiped once
// both have returned, and no handler has seen it wiped, or in part: every answer is
// to an INIT for the device's own key. The race detector checks the rest.
func TestIssue16Claim2ServeRacesClose(t *testing.T) {
	for range 400 {
		srv, l := newLateServer(40)
		own := append([]byte(nil), srv.dev.kResp...)
		go func() { runtime.Gosched(); srv.Close() }()
		done := make(chan struct{})
		go func() { defer close(done); srv.Serve() }()
		srv.Close()
		<-done
		waitFor(t, "the wipe", func() bool { return deviceWiped(srv.dev) })
		for _, b := range l.sent {
			f, err := DecodeRETRY(b)
			if err != nil {
				t.Fatalf("answer: %v", err)
			}
			var ours bool
			for i := 0; i < 40; i += 2 {
				nonce := bytes.Repeat([]byte{byte(i + 1)}, 24)
				ours = ours || bytes.Equal(f.RetryMAC, RetryMAC(own, nonce, f.EpochTag, f.Cookie, f.AdmissionEpoch, srv.dev.DeviceID, f.ObservedSource))
			}
			if !ours {
				t.Fatal("an INIT was answered with a wiped key")
			}
		}
	}
}

// Guards: these hold without the change.

func TestIssue16Claim3ServeAfterCloseReturns(t *testing.T) {
	ticks := func() int {
		b := make([]byte, 1<<20)
		return strings.Count(string(b[:runtime.Stack(b, true)]), "(*Server).tickLoop")
	}
	srv, _ := newLateServer(0)
	srv.Close()
	before := ticks()
	for range 10 {
		returnsWithin(t, 5*time.Second, "Serve after Close", srv.Serve)
	}
	waitFor(t, "the end of the tick goroutines", func() bool { return ticks() <= before })
}

func TestIssue16Claim4ServeWipesOnReturn(t *testing.T) {
	srv, l := newLateServer(1)
	l.block = true
	done := make(chan struct{})
	go func() { defer close(done); srv.Serve() }()
	waitFor(t, "an answer", func() bool { return l.count() == 1 })
	srv.Close()
	<-done
	if !deviceWiped(srv.dev) {
		t.Fatal("the device is not wiped when Serve returns")
	}
}
