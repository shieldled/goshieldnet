// Copyright (c) 2025-2026 BlackShield LDA
// SPDX-License-Identifier: Apache-2.0

package v1

import (
	"bytes"
	"errors"
	"net"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// One Serve at a time, none that answers after Close, and a read that outlives its
// session.

// yieldConn is a socket whose reads yield what is fed to it, also once it is closed,
// and which fails with net.ErrClosed only when the test ends it. Its second Close
// fails, as a *net.UDPConn's does.
type yieldConn struct {
	*mockConn
	feed   chan []byte
	end    chan struct{}
	closes atomic.Int32
}

func newYieldServer(t *testing.T) (*Server, *yieldConn) {
	t.Helper()
	dev, _ := testDevice()
	y := &yieldConn{mockConn: newMockConn(), feed: make(chan []byte), end: make(chan struct{})}
	t.Cleanup(func() { close(y.end) })
	return NewServer(dev, y), y
}

func (y *yieldConn) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case b := <-y.feed:
		return copy(p, b), &net.UDPAddr{IP: net.IPv4(192, 168, 4, 2), Port: 5000}, nil
	case <-y.end:
		return 0, nil, net.ErrClosed
	}
}

func (y *yieldConn) Close() error {
	if y.closes.Add(1) > 1 {
		return net.ErrClosed
	}
	return nil
}

func initOf(s *Server, n byte) []byte {
	return validINIT(s.dev.kReq, bytes.Repeat([]byte{n}, 24), s.dev.DeviceID)
}

func serveDone(s *Server) chan struct{} {
	done := make(chan struct{})
	go func() { defer close(done); s.Serve() }()
	return done
}

func TestSecondServeReturns(t *testing.T) {
	srv, y := newYieldServer(t)
	first := serveDone(srv)
	one, two := initOf(srv, 1), initOf(srv, 2)
	y.feed <- one
	waitFor(t, "an answer", func() bool { return y.count() == 1 })
	returnsWithin(t, 2*time.Second, "a second Serve", srv.Serve)
	if deviceWiped(srv.dev) {
		t.Fatal("the second Serve has wiped the device")
	}
	y.feed <- two
	waitFor(t, "the first Serve's next answer", func() bool { return y.count() == 2 })
	if err := srv.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
	y.feed <- two // ends the read in progress
	returnsWithin(t, 2*time.Second, "the first Serve", func() { <-first })
	if !deviceWiped(srv.dev) {
		t.Error("the device is not wiped when the first Serve returns")
	}
}

// Eight start together: one of them runs, and it alone.
func TestServesStartTogether(t *testing.T) {
	for range 200 {
		srv, y := newYieldServer(t)
		start := make(chan struct{})
		var running atomic.Int32
		for range 8 {
			running.Add(1)
			go func() { <-start; srv.Serve(); running.Add(-1) }()
		}
		close(start)
		waitFor(t, "seven of eight Serves to return", func() bool { return running.Load() == 1 })
		srv.Close()
		y.feed <- nil // ends the read in progress
		waitFor(t, "the last Serve to return", func() bool { return running.Load() == 0 })
	}
}

// The socket yields datagrams for as long as it is read: Serve answers none of them
// once Close was called, and returns.
func TestServeAnswersNothingAfterClose(t *testing.T) {
	srv, y := newYieldServer(t)
	done := serveDone(srv)
	one, two := initOf(srv, 1), initOf(srv, 2)
	y.feed <- one
	waitFor(t, "an answer", func() bool { return y.count() == 1 })
	if err := srv.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
	y.feed <- two
	select {
	case <-done:
	case y.feed <- two:
		t.Error("Serve goes on reading after Close")
	case <-time.After(2 * time.Second):
		t.Error("Serve has not returned")
	}
	if n := y.count(); n != 1 {
		t.Errorf("%d datagrams answered after Close", n-1)
	}
	if !deviceWiped(srv.dev) {
		t.Error("the device is not wiped when Serve returns")
	}
}

// A datagram that comes while Close runs does not make Serve close the socket before
// the caller's Close has, which would then fail.
func TestServeLeavesTheSocketToClose(t *testing.T) {
	srv, y := newYieldServer(t)
	done := serveDone(srv)
	one, two := initOf(srv, 1), initOf(srv, 2)
	y.feed <- one
	waitFor(t, "an answer", func() bool { return y.count() == 1 })
	srv.closeOnce.Do(func() { close(srv.closed) }) // as Close begins
	y.feed <- two
	select {
	case <-done:
		t.Error("Serve has returned before Close closed the socket")
	case <-time.After(50 * time.Millisecond):
	}
	if n := y.closes.Load(); n != 0 {
		t.Errorf("Serve has closed the socket %d times", n)
	}
	if err := srv.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
	returnsWithin(t, 2*time.Second, "Serve", func() { <-done })
	if n := y.count(); n != 1 {
		t.Errorf("%d datagrams answered after Close", n-1)
	}
}

// retaken is an app client with a message unread on its session, which is then ended,
// and another admitted. It returns a read of the old session.
func retaken(t *testing.T) (*Server, *Client, func() (uint32, []byte, error)) {
	t.Helper()
	srv, cli, cleanup := loopbackPairApp(t)
	t.Cleanup(cleanup)
	primaryOf(t, srv)
	if err := srv.SendApp(CmdPing, bytes.Repeat([]byte("old"), 20)); err != nil {
		t.Fatal(err)
	}
	old := cli.kcp
	l := serverShim(srv).ledger
	waitFor(t, "the old session's message", func() bool {
		l.mu.Lock()
		defer l.mu.Unlock()
		return l.unsent+l.inFlight == 0
	})
	if err := cli.EndSession(); err != nil {
		t.Fatal(err)
	}
	exchangeAfterRetake(t, srv, cli)
	// As RecvApp goes on that looked its session up and then waited.
	return srv, cli, func() (uint32, []byte, error) { return cli.recvAppFrom(old) }
}

func TestRecvAppOfAnEndedSession(t *testing.T) {
	srv, cli, stale := retaken(t)
	for range 3 {
		if _, b, err := stale(); !errors.Is(err, ErrNotEstablished) {
			t.Errorf("a read of the ended session: %q, %v, want ErrNotEstablished", b, err)
		}
	}
	if err := srv.SendApp(CmdPing, []byte("new")); err != nil {
		t.Fatal(err)
	}
	_ = cli.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, b, err := cli.RecvApp(); err != nil || string(b) != "new" {
		t.Errorf("the new session's message: %q, %v", b, err)
	}
}

// The new session has half a message staged, which the read of the ended session does
// not touch.
func TestRecvAppOfAnEndedSessionLeavesTheStaging(t *testing.T) {
	srv, cli, stale := retaken(t)
	p := primaryOf(t, srv)
	srv.dev.rec.Lock()
	key, num := append([]byte(nil), srv.primary.kS2C...), srv.primary.app.nextTx()
	srv.dev.rec.Unlock()
	frame, err := frameAppWith(key, num, CmdPing, []byte("new"), false, false, MaxAppPayload)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Write(frame[:13]); err != nil {
		t.Fatal(err)
	}
	_ = cli.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if _, _, err := cli.RecvApp(); !isTimeoutErr(err) {
		t.Fatalf("half a message: %v", err)
	}
	if cli.rxStage.hdrN != 13 {
		t.Fatalf("setup: %d octets staged", cli.rxStage.hdrN)
	}
	if _, _, err := stale(); !errors.Is(err, ErrNotEstablished) {
		t.Errorf("a read of the ended session: %v", err)
	}
	if _, err := p.Write(frame[13:]); err != nil {
		t.Fatal(err)
	}
	_ = cli.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, b, err := cli.RecvApp(); err != nil || string(b) != "new" {
		t.Errorf("the new session's message: %q, %v", b, err)
	}
}

// Without a new session, the reason is the session's.
func TestRecvAppOfASessionThatDied(t *testing.T) {
	_, cli, cleanup := loopbackPairApp(t)
	defer cleanup()
	old := cli.kcp
	cli.teardownAs(true)
	if _, _, err := cli.recvAppFrom(old); !errors.Is(err, ErrSessionDead) {
		t.Errorf("a read of the dead session: %v, want ErrSessionDead", err)
	}
}

// A RecvApp that waits behind another while its session ends looks at it once it has
// its turn, and reads nothing.
func TestRecvAppOfASessionThatEndsWhileItWaits(t *testing.T) {
	srv, cli, cleanup := loopbackPairApp(t)
	defer cleanup()
	primaryOf(t, srv)
	if err := srv.SendApp(CmdPing, nil); err != nil {
		t.Fatal(err)
	}
	l := serverShim(srv).ledger
	waitFor(t, "the message", func() bool {
		l.mu.Lock()
		defer l.mu.Unlock()
		return l.unsent+l.inFlight == 0
	})
	old := cli.kcp
	cli.rxMu.Lock() // the one in front
	got := make(chan error, 1)
	go func() { _, _, err := cli.RecvApp(); got <- err }()
	waitFor(t, "a RecvApp that waits", func() bool {
		b := make([]byte, 1<<20)
		for _, g := range strings.Split(string(b[:runtime.Stack(b, true)]), "\n\n") {
			if strings.Contains(g, "(*Client).RecvApp(") && strings.Contains(g, "sync.(*Mutex).Lock") {
				return true
			}
		}
		return false
	})
	ended := make(chan struct{})
	go func() { defer close(ended); cli.EndSession() }()
	waitFor(t, "the end", func() bool { return stateOf(cli) == stIdle })
	cli.rxMu.Unlock()
	if err := <-got; !errors.Is(err, ErrNotEstablished) {
		t.Errorf("RecvApp: %v, want ErrNotEstablished", err)
	}
	<-ended
	if n, err := old.Read(make([]byte, 1)); n != 1 {
		t.Errorf("it read from the ended session, of which is left: %d, %v", n, err)
	}
}
