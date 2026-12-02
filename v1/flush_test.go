// Copyright (c) 2025-2026 BlackShield LDA
// SPDX-License-Identifier: Apache-2.0

package v1

import (
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	kcp "github.com/xtaci/kcp-go/v5"
)

// A call by which the application ends a session first waits, for at most
// flushTimeout, for the socket to take what KCP has sent.

// flushing reports whether a flush of the session is waiting.
func flushing(c *sessionConn) bool {
	c.kmu.Lock()
	defer c.kmu.Unlock()
	return c.settled != nil
}

// everFlushing watches the session until the returned function is called, which
// reports whether a flush waited.
func everFlushing(c *sessionConn) func() bool {
	var seen atomic.Bool
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			if flushing(c) {
				seen.Store(true)
			}
			select {
			case <-stop:
				return
			case <-time.After(100 * time.Microsecond):
			}
		}
	})
	return func() bool { close(stop); wg.Wait(); return seen.Load() }
}

// freeWhileFlushing reports whether mu could be taken while a flush, which the
// caller has seen waiting, was.
func freeWhileFlushing(mu *sync.Mutex, c *sessionConn) bool {
	for first := true; first || flushing(c); first = false {
		if mu.TryLock() {
			mu.Unlock()
			return true
		}
		time.Sleep(100 * time.Microsecond)
	}
	return false
}

// start runs f in a goroutine, and returns a channel closed when it returns.
func start(f func()) <-chan struct{} {
	done := make(chan struct{})
	go func() { defer close(done); f() }()
	return done
}

// waitFlushing waits until the call that closes done, just started, is flushing. One
// that returns within flushTimeout has not waited; a slower one may have while the
// test was not looking.
func waitFlushing(t *testing.T, c *sessionConn, done <-chan struct{}) {
	t.Helper()
	for t0 := time.Now(); !flushing(c); time.Sleep(100 * time.Microsecond) {
		select {
		case <-done:
			if time.Since(t0) >= 200*time.Millisecond {
				t.Skip("the machine is too slow to see the call wait")
			}
			t.Fatal("the call did not wait for the socket")
		default:
		}
	}
}

// stopReadLoop ends an established client's read loop, so that a teardown does not
// wait for its poll.
func stopReadLoop(c *Client) {
	c.mu.Lock()
	stop, done := c.rlStop, c.rlDone
	c.rlStop, c.rlDone = nil, nil
	c.mu.Unlock()
	close(stop)
	<-done
}

func waitDone(t *testing.T, what string, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("%s has not returned", what)
	}
}

// serverTeardowns and clientTeardowns are the calls that flush.
var serverTeardowns = map[string]func(*Server){
	"Server.Close":  func(s *Server) { s.Close() },
	"DropPrimary":   func(s *Server) { s.DropPrimary() },
	"DropPrimaryIf": func(s *Server) { gen, _ := s.PrimaryGen(); s.DropPrimaryIf(gen) },
}

var clientTeardowns = map[string]func(*Client){
	"Client.Close": func(c *Client) { c.Close() },
	"EndSession":   func(c *Client) { _ = c.EndSession() },
}

// Whatever KCP has sent is written before the call returns, if the socket takes
// it, and nothing is written afterwards.
func TestTeardownWritesTheQueue(t *testing.T) {
	check := func(t *testing.T, g *gateConn, shim *sessionConn, sess *kcp.UDPSession, end func()) {
		done := start(end)
		waitFlushing(t, shim, done)
		t0 := time.Now()
		_ = sess.SetWriteDeadline(t0.Add(10 * time.Millisecond))
		if _, err := sess.Write([]byte{1}); !errors.Is(err, io.ErrClosedPipe) {
			t.Errorf("KCP has not ended while its queue is waited for: %v", err)
		}
		q, _ := queued(shim) // nothing is added now: KCP has ended
		want := g.writes() + q
		g.open()
		waitDone(t, "the teardown", done)
		w := g.writes()
		if w != want && time.Since(t0) >= flushTimeout/2 {
			t.Skip("the machine is too slow for the queue to be written in time")
		}
		if w != want || q < 20 {
			t.Errorf("%d of %d datagrams written when the call returned, %d were queued", w, want, q)
		}
		time.Sleep(50 * time.Millisecond)
		if m := g.writes(); m != w {
			t.Errorf("%d writes began after the call had returned", m-w)
		}
		if err := shimWrite(shim); !errors.Is(err, net.ErrClosed) {
			t.Errorf("the session is not wiped: %v", err)
		}
	}
	for name, end := range serverTeardowns {
		t.Run(name, func(t *testing.T) {
			srv, _, g := gatedServer(t)
			shim := serverShim(srv)
			stall(t, g, shim, srv.SendApp)
			check(t, g, shim, srv.Primary(), func() { end(srv) })
		})
	}
	for name, end := range clientTeardowns {
		t.Run(name, func(t *testing.T) {
			_, cli, g := gatedClient(t)
			shim := clientShimOf(cli)
			stall(t, g, shim, cli.SendApp)
			stopReadLoop(cli)
			check(t, g, shim, cli.kcpForTest(), func() { end(cli) })
		})
	}
}

// shimWrite is what a write of kcp-go's on the session returns.
func shimWrite(c *sessionConn) error {
	_, err := c.WriteTo(kcpPush(c.conv, []byte{1}), nil)
	return err
}

// With a socket that takes nothing, the call returns after flushTimeout and the rest of the queue is discarded.
func TestTeardownBounded(t *testing.T) {
	check := func(t *testing.T, g *gateConn, shim *sessionConn, end func()) {
		w := g.writes()
		before := time.Now()
		done := start(end)
		waitFlushing(t, shim, done)
		t0 := time.Now()
		waitDone(t, "the teardown", done)
		if d := time.Since(before); d < 200*time.Millisecond {
			t.Errorf("the call gave up after %v", d)
		}
		if d := time.Since(t0); d > 500*time.Millisecond {
			t.Errorf("the call waited %v for a socket that takes nothing", d)
		}
		g.open()
		time.Sleep(50 * time.Millisecond)
		if m := g.writes(); m != w {
			t.Errorf("%d more datagrams written after the call had given up", m-w)
		}
	}
	for name, end := range serverTeardowns {
		t.Run(name, func(t *testing.T) {
			srv, _, g := gatedServer(t)
			shim := serverShim(srv)
			stall(t, g, shim, srv.SendApp)
			check(t, g, shim, func() { end(srv) })
		})
	}
	for name, end := range clientTeardowns {
		t.Run(name, func(t *testing.T) {
			_, cli, g := gatedClient(t)
			shim := clientShimOf(cli)
			stall(t, g, shim, cli.SendApp)
			stopReadLoop(cli)
			check(t, g, shim, func() { end(cli) })
		})
	}
}

// A teardown that nobody asked for, or that follows the death of the link, does
// not wait.
func TestTeardownWithoutFlush(t *testing.T) {
	for name, end := range map[string]func(*Client){
		"liveness":         func(c *Client) { c.teardownIf(c.kcpForTest(), true) },
		"desync":           func(c *Client) { _ = c.endIfDesync(c.kcpForTest(), ErrDesync) },
		"EndSession, dead": func(c *Client) { c.dying.Store(true); _ = c.EndSession() },
		"Close, dead":      func(c *Client) { c.dying.Store(true); c.Close() },
		"Close, AWAIT_PUSH_ACK": func(c *Client) {
			c.mu.Lock()
			c.state = stAwaitPushAck
			c.mu.Unlock()
			c.Close()
		},
	} {
		t.Run(name, func(t *testing.T) {
			_, cli, g := gatedClient(t)
			shim := clientShimOf(cli)
			stall(t, g, shim, cli.SendApp)
			waited := everFlushing(shim)
			end(cli)
			if waited() {
				t.Error("the teardown waited for the socket")
			}
		})
	}
	t.Run("server desync", func(t *testing.T) {
		srv, cli, g := gatedServer(t)
		shim := serverShim(srv)
		stall(t, g, shim, srv.SendApp)
		waited := everFlushing(shim)
		if _, err := cli.kcpForTest().Write(make([]byte, appHeaderSize)); err != nil {
			t.Fatal(err)
		}
		if _, _, err := srv.RecvApp(); !errors.Is(err, ErrDesync) {
			t.Fatalf("RecvApp: %v, want ErrDesync", err)
		}
		if waited() {
			t.Error("the desync waited for the socket")
		}
		if srv.Primary() != nil {
			t.Error("the primary is still there")
		}
	})
}

// While EndSession waits, the client's lock is free, the session is gone and an
// admission is refused, so that none of its datagrams can pass those waiting.
func TestEndSessionFlushHoldsNoLock(t *testing.T) {
	_, cli, g := gatedClient(t)
	shim := clientShimOf(cli)
	stall(t, g, shim, cli.SendApp)
	stopReadLoop(cli)
	done := start(func() { _ = cli.EndSession() })
	waitFlushing(t, shim, done)
	if !freeWhileFlushing(&cli.mu, shim) {
		t.Error("the client's lock is held for the whole wait")
	}
	sendErr := cli.SendApp(CmdPing, nil)
	takeErr := cli.TakeControlApp(CmdPing, nil)
	if flushing(shim) { // or the machine was too slow to tell
		if !errors.Is(sendErr, ErrNotEstablished) {
			t.Errorf("SendApp: %v, want ErrNotEstablished", sendErr)
		}
		if !errors.Is(takeErr, ErrNotIdle) {
			t.Errorf("TakeControlApp: %v, want ErrNotIdle", takeErr)
		}
	}
	g.open()
	waitDone(t, "EndSession", done)
	if err := cli.TakeControlApp(CmdPing, nil); err != nil {
		t.Errorf("TakeControlApp afterwards: %v", err)
	}
}

// A promotion does not wait for the session it replaces, nor for one that a
// DropPrimary is flushing, and from then on nothing of either is written.
func TestPromotionDoesNotFlush(t *testing.T) {
	mock := newMockConn()
	g := newGateConn(mock)
	dev, _ := testDevice()
	dev.SetRandSource(fixedRand(0x42))
	srv := NewServer(dev, g)
	defer srv.Close()
	defer g.open()
	admit := func(n byte) func() {
		addr := &net.UDPAddr{IP: net.IPv4(192, 168, 4, n), Port: 5000}
		keys := readmit(t, srv, mock, addr, n)
		return func() {
			env, err := Seal(keys.KKcpC2S, true, 1, kcpPush(uint32(n), make([]byte, 20)))
			if err != nil {
				t.Fatal(err)
			}
			srv.handlePacket(env, addr)
		}
	}
	load := func() *sessionConn {
		t.Helper()
		shim := serverShim(srv)
		for i := range uint32(20) {
			mustWriteTo(t, shim, segOf(kcpCmdPush, i, 0, []byte{0}))
		}
		return shim
	}

	first := admit(2)
	g.shut()
	first()
	a := load()
	second := admit(3)
	done := start(func() { srv.DropPrimary() })
	waitFlushing(t, a, done)
	second()
	if q, _ := queued(a); q != 0 {
		t.Errorf("the dropped session still has %d datagrams queued after the promotion", q)
	}
	if err := shimWrite(a); !errors.Is(err, net.ErrClosed) {
		t.Errorf("the dropped session is not wiped: %v", err)
	}
	waitDone(t, "DropPrimary", done)

	b := load()
	if b == a {
		t.Fatal("not promoted")
	}
	third := admit(4)
	waited := everFlushing(b)
	third()
	if waited() {
		t.Error("the promotion waited for the session it replaced")
	}
	if err := shimWrite(b); !errors.Is(err, net.ErrClosed) {
		t.Errorf("the replaced session is not wiped: %v", err)
	}
	if serverShim(srv) == b {
		t.Error("the third client was not promoted")
	}
	srv.dev.rec.Lock()
	defer srv.dev.rec.Unlock()
	if srv.retiring != nil {
		t.Error("a replaced session is kept as one being dropped")
	}
}

// While DropPrimary waits, the server has no primary, its lock is free, and Close
// lets it finish: one wait for both, however many sessions were replaced before.
func TestServerCloseSharesTheFlush(t *testing.T) {
	srv, _, g := gatedServer(t)
	g.shut()
	load := func() *sessionConn {
		shim := serverShim(srv)
		for i := range uint32(20) {
			mustWriteTo(t, shim, segOf(kcpCmdPush, i, 0, []byte{0}))
		}
		return shim
	}
	for range 5 {
		load() // its blocked write outlives the session
		old := srv.Primary()
		cli := anotherClient(t, srv)
		go cli.TakeControlApp(CmdPing, nil)
		waitFor(t, "the promotion", func() bool { p := srv.Primary(); return p != nil && p != old })
	}
	shim := load()
	drop := start(func() { srv.DropPrimary() })
	waitFlushing(t, shim, drop)
	closing := start(func() { srv.Close() })
	t0 := time.Now()
	if !freeWhileFlushing(&srv.dev.rec, shim) {
		t.Error("the server's lock is held for the whole wait")
	}
	if srv.Primary() != nil {
		t.Error("a primary while DropPrimary waits")
	}
	waitDone(t, "Close", closing)
	if d := time.Since(t0); d > 500*time.Millisecond {
		t.Errorf("Close took %v", d)
	}
	select {
	case <-drop:
	default:
		// Close waits for the session to be retired, not for the caller to run again.
		waitDone(t, "DropPrimary", drop)
	}
	srv.dev.rec.Lock()
	defer srv.dev.rec.Unlock()
	if srv.retiring != nil {
		t.Error("the dropped session is kept")
	}
}

// Close of the server while DropPrimary waits does not take the socket from under
// what is being written.
func TestServerCloseLetsDropPrimaryFinish(t *testing.T) {
	srv, _, g := gatedServer(t)
	shim := serverShim(srv)
	stall(t, g, shim, srv.SendApp)
	drop := start(func() { srv.DropPrimary() })
	waitFlushing(t, shim, drop)
	t0 := time.Now()
	q, _ := queued(shim)
	want := g.writes() + q
	closing := start(func() { srv.Close() })
	select {
	case <-closing:
		if flushing(shim) {
			t.Error("Close returned while DropPrimary waited")
		}
	case <-time.After(50 * time.Millisecond):
	}
	g.open()
	waitDone(t, "DropPrimary", drop)
	waitDone(t, "Close", closing)
	if w := g.writes(); w != want && time.Since(t0) >= flushTimeout/2 {
		t.Skip("the machine is too slow for the queue to be written in time")
	} else if w != want {
		t.Errorf("%d of %d datagrams written", w, want)
	}
}

// Client.Close waits for an EndSession in progress: the socket is closed after it.
func TestClientCloseLetsEndSessionFinish(t *testing.T) {
	_, cli, g := gatedClient(t)
	shim := clientShimOf(cli)
	stall(t, g, shim, cli.SendApp)
	stopReadLoop(cli)
	ended := start(func() { _ = cli.EndSession() })
	waitFlushing(t, shim, ended)
	closed := start(func() { cli.Close() })
	for flushing(shim) {
		select {
		case <-closed:
			if flushing(shim) {
				t.Fatal("Close returned while EndSession waited")
			}
		case <-time.After(time.Millisecond):
		}
	}
	g.open()
	waitDone(t, "EndSession", ended)
	waitDone(t, "Close", closed)
}

// A DropPrimary that ends late, after a promotion and another DropPrimary, leaves
// the later one's session to Close and to the next promotion.
func TestDropPrimaryOverlap(t *testing.T) {
	mock := newMockConn()
	g := newGateConn(mock)
	dev, _ := testDevice()
	dev.SetRandSource(fixedRand(0x42))
	srv := NewServer(dev, g)
	defer srv.Close()
	defer g.open()
	promote := func(n byte) *serverSession {
		t.Helper()
		addr := &net.UDPAddr{IP: net.IPv4(192, 168, 4, n), Port: 5000}
		keys := readmit(t, srv, mock, addr, n)
		env, err := Seal(keys.KKcpC2S, true, 1, kcpPush(uint32(n), make([]byte, 20)))
		if err != nil {
			t.Fatal(err)
		}
		srv.handlePacket(env, addr)
		srv.dev.rec.Lock()
		defer srv.dev.rec.Unlock()
		if srv.primary == nil || srv.primary.convID != uint32(n) {
			t.Fatal("not promoted")
		}
		return srv.primary
	}
	g.shut()
	a := promote(2)
	held, release := make(chan struct{}), make(chan struct{})
	go a.shim.once.Do(func() { close(held); <-release; close(a.shim.closed) })
	<-held // the first DropPrimary stays in shim.Close
	dropA := start(func() { srv.DropPrimary() })
	waitFor(t, "the first drop", func() bool { return srv.Primary() == nil })
	b := promote(3)
	mustWriteTo(t, b.shim, segOf(kcpCmdPush, 0, 0, []byte{0}))
	dropB := start(func() { srv.DropPrimary() })
	waitFlushing(t, b.shim, dropB)
	close(release)
	waitDone(t, "the first DropPrimary", dropA)
	srv.dev.rec.Lock()
	r := srv.retiring
	srv.dev.rec.Unlock()
	if r != b && flushing(b.shim) { // or the machine was too slow to tell
		t.Error("the first DropPrimary forgot the session of the second")
	}
	waitDone(t, "the second DropPrimary", dropB)
}

// steadyConn takes every datagram, each after the same time.
type steadyConn struct {
	net.PacketConn
	every time.Duration
	taken atomic.Int32
}

func (c *steadyConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	time.Sleep(c.every)
	c.taken.Add(1)
	return len(p), nil
}

// The wait is 200 ms, and drain adds no time of its own to the socket's: a socket
// that takes a datagram every 5 ms takes 30 of them in 150 ms.
func TestFlushTime(t *testing.T) {
	for _, tc := range []struct {
		every       time.Duration
		want, taken int // ms, and datagrams
	}{
		{5 * time.Millisecond, 150, 30},
		{0, 0, 30},
		{10 * time.Millisecond, 200, 20},
		{time.Minute, 200, 0},
	} {
		synctest.Test(t, func(t *testing.T) {
			sc := &steadyConn{PacketConn: newMockConn(), every: tc.every}
			c := newSessionConn(sc, &net.UDPAddr{}, make([]byte, 32), false, segConv, 8)
			for i := range uint32(30) {
				mustWriteTo(t, c, segOf(kcpCmdPush, i, 0, []byte{0}))
			}
			t0 := time.Now()
			c.flush(flushTimeout)
			d := time.Since(t0)
			synctest.Wait()
			n := int(sc.taken.Load())
			// At 200 ms the 20th may be taken just before or after the timer.
			if d != time.Duration(tc.want)*time.Millisecond || n < tc.taken-1 || n > tc.taken {
				t.Errorf("a datagram every %v: %d taken in %v, want %d in %d ms", tc.every, n, d, tc.taken, tc.want)
			}
			c.wipe()
			time.Sleep(2 * tc.every) // for drain to end
		})
	}
}

// flush by itself.
func TestFlush(t *testing.T) {
	const long = time.Minute
	loaded := func(t *testing.T) (*sessionConn, *gateConn) {
		c, g, _ := gatedShim()
		t.Cleanup(g.open)
		g.shut()
		for i := range uint32(5) {
			mustWriteTo(t, c, segOf(kcpCmdPush, i, 0, []byte{0}))
		}
		waitFor(t, "a blocked write", func() bool { return g.writes() == 1 })
		return c, g
	}
	t.Run("idle", func(t *testing.T) {
		c, _, _ := gatedShim()
		waitDone(t, "flush", start(func() { c.flush(long) }))
		mustWriteTo(t, c, segOf(kcpCmdPush, 0, 0, []byte{0}))
		waitFor(t, "the write", func() bool { _, d := queued(c); return !d })
		waitDone(t, "flush after a write", start(func() { c.flush(long) }))
	})
	t.Run("the last write is waited for", func(t *testing.T) {
		c, g, _ := gatedShim()
		g.shut()
		mustWriteTo(t, c, segOf(kcpCmdPush, 0, 0, []byte{0}))
		waitFor(t, "a blocked write", func() bool { return g.writes() == 1 })
		done := start(func() { c.flush(long) })
		waitFor(t, "flush", func() bool { return flushing(c) })
		select {
		case <-done:
			t.Error("flush returned with a write in progress")
		case <-time.After(50 * time.Millisecond):
		}
		g.open()
		waitDone(t, "flush", done)
	})
	t.Run("two at once, then another", func(t *testing.T) {
		c, g := loaded(t)
		one, two := start(func() { c.flush(long) }), start(func() { c.flush(long) })
		waitFor(t, "flush", func() bool { return flushing(c) })
		time.Sleep(20 * time.Millisecond)
		g.open()
		waitDone(t, "the first", one)
		waitDone(t, "the second", two)
		if g.writes() != 5 {
			t.Errorf("%d of 5 written", g.writes())
		}
		g.shut()
		mustWriteTo(t, c, segOf(kcpCmdPush, 9, 0, []byte{0}))
		three := start(func() { c.flush(long) })
		waitFor(t, "flush", func() bool { return flushing(c) })
		g.open()
		waitDone(t, "the third", three)
	})
	t.Run("wiped", func(t *testing.T) {
		c, _ := loaded(t)
		done := start(func() { c.flush(long) })
		waitFor(t, "flush", func() bool { return flushing(c) })
		c.wipe()
		waitDone(t, "flush", done)
		waitDone(t, "flush after a wipe", start(func() { c.flush(long) }))
	})
	t.Run("no time", func(t *testing.T) {
		c, _ := loaded(t)
		c.flush(0)
		if flushing(c) {
			t.Error("flush(0) waited")
		}
	})
	t.Run("time passed", func(t *testing.T) {
		c, _ := loaded(t)
		t0 := time.Now()
		waitDone(t, "flush", start(func() { c.flush(50 * time.Millisecond) }))
		if d := time.Since(t0); d < 50*time.Millisecond {
			t.Errorf("flush returned after %v with a write in progress", d)
		}
	})
	t.Run("the socket fails", func(t *testing.T) {
		c, g := loaded(t)
		g.failNext.Store(true)
		done := start(func() { c.flush(long) })
		waitFor(t, "flush", func() bool { return flushing(c) })
		g.mu.Lock() // the next write, after the failed one, blocks
		gate := g.gate
		g.gate = make(chan struct{})
		close(gate)
		g.mu.Unlock()
		waitDone(t, "flush", done)
		if g.writes() > 2 {
			t.Errorf("%d writes, want the failed one and the next", g.writes())
		}
	})
}
