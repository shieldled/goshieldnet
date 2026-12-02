// Copyright (c) 2025-2026 BlackShield LDA
// SPDX-License-Identifier: Apache-2.0

package v1

import (
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// Issue #30: how long the end of a session takes, and the errors of calls made
// meanwhile.

var ends30 = map[string]func(*Client) error{
	"EndSession": (*Client).EndSession,
	"Close":      (*Client).Close,
}

// The median of seven sessions, each idle for another part of the read loop's
// 500 ms: without the change it is about 250 ms, and a slow machine can spoil some.
func TestIssue30Claims12EndDoesNotWaitForThePoll(t *testing.T) {
	for name, end := range ends30 {
		t.Run(name, func(t *testing.T) {
			const n = 7
			var took, read []time.Duration
			for i := range n {
				_, cli, cleanup := loopbackPairApp(t)
				back := make(chan time.Time, 1)
				go func() {
					if _, _, err := cli.RecvApp(); !errors.Is(err, ErrNotEstablished) {
						t.Errorf("the blocked RecvApp: %v, want ErrNotEstablished", err)
					}
					back <- time.Now()
				}()
				time.Sleep(100*time.Millisecond + time.Duration(i)*70*time.Millisecond)
				start := time.Now()
				if err := end(cli); err != nil {
					t.Errorf("%s: %v", name, err)
				}
				took = append(took, time.Since(start))
				read = append(read, (<-back).Sub(start))
				cleanup()
			}
			slices.Sort(took)
			slices.Sort(read)
			if took[n/2] > 100*time.Millisecond {
				t.Errorf("%s took %v", name, took)
			}
			if read[n/2] > 100*time.Millisecond {
				t.Errorf("the blocked RecvApp returned after %v", read)
			}
		})
	}
}

// Claims 1 and 2: the read loop is about to set its own deadline when the teardown
// sets the one that ends the read.
func TestIssue30Claims12ReadLoopAboutToSetItsDeadline(t *testing.T) {
	for name, end := range ends30 {
		var took []time.Duration
		for range 5 {
			held, release := make(chan struct{}), make(chan struct{})
			var once sync.Once
			_, cli, cleanup := loopbackPairIdle(t)
			testHookReadDeadline = func() {
				if stateOf(cli) == stEstablished {
					once.Do(func() { close(held); <-release })
				}
			}
			if err := cli.TakeControlApp(CmdPing, nil); err != nil {
				t.Fatal(err)
			}
			<-held
			done := make(chan error, 1)
			go func() { done <- end(cli) }()
			time.Sleep(100 * time.Millisecond) // the teardown is past its deadline, and waits
			start := time.Now()
			close(release)
			if err := <-done; err != nil {
				t.Errorf("%s: %v", name, err)
			}
			took = append(took, time.Since(start))
			cleanup()
			testHookReadDeadline = nil
		}
		slices.Sort(took)
		if took[len(took)/2] > 100*time.Millisecond {
			t.Errorf("%s: %v after the read loop went on", name, took)
		}
	}
}

// endErr30 reports whether err may come from a call made while a session ends for a
// message that stayed partly read.
func endErr30(err error, allowed ...error) bool {
	return err == nil || slices.ContainsFunc(allowed, func(a error) bool { return errors.Is(err, a) })
}

// Claim 3, end to end: one reader on the cut message, one queued behind it, and
// senders.
func TestIssue30Claim3ClientCallsDuringADesync(t *testing.T) {
	srv, cli, cleanup := loopbackPairApp(t)
	defer cleanup()
	cli.MidFrameBudgetMS = 300
	if _, err := primaryOf(t, srv).Write(oversizeHeader(100)[:10]); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() {
			for range 2 {
				if _, _, err := cli.RecvApp(); err == nil || !endErr30(err, ErrDesync, ErrNotEstablished, ErrSessionDead) {
					t.Errorf("RecvApp: %v", err)
				}
			}
		})
	}
	stop := time.Now().Add(700 * time.Millisecond)
	for range 4 {
		wg.Go(func() {
			for time.Now().Before(stop) {
				if err := cli.SendAppPadded(CmdPing, nil); !endErr30(err, ErrNotEstablished, ErrSessionDead, ErrSendQueueFull) {
					t.Errorf("SendAppPadded: %v", err)
					return
				}
				time.Sleep(time.Millisecond)
			}
		})
	}
	wg.Wait()
	exchangeAfterRetake(t, srv, cli)
}

// Claims 3 and 4, with the moment held: the watchdog has closed the kcp session,
// and the teardown is to come.
func TestIssue30Claim3ClientCallsBeforeTheTeardown(t *testing.T) {
	_, cli, cleanup := loopbackPairApp(t)
	defer cleanup()
	if err := cli.kcp.Close(); err != nil {
		t.Fatal(err)
	}
	for name, call := range map[string]func() error{
		"SendApp":    func() error { return cli.SendApp(CmdPing, nil) },
		"Send":       func() error { _, err := cli.Send([]byte{1}); return err },
		"RecvApp":    func() error { _, _, err := cli.RecvApp(); return err },
		"RecvAppNum": func() error { _, _, _, err := cli.RecvAppNum(); return err },
		"Recv":       func() error { _, err := cli.Recv(make([]byte, 1)); return err },
	} {
		if err := call(); !errors.Is(err, ErrNotEstablished) {
			t.Errorf("%s: %v, want ErrNotEstablished", name, err)
		}
	}
}

func TestIssue30Claim4ServerCallsBeforeTheDrop(t *testing.T) {
	srv, _, cleanup := loopbackPairApp(t)
	defer cleanup()
	gen, _ := srv.PrimaryGen()
	p := primaryOf(t, srv)
	_ = p.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, _, _, err := srv.RecvAppNum(); err != nil { // the admitting PING
		t.Fatal(err)
	}
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	for name, call := range map[string]func() error{
		"SendApp":    func() error { return srv.SendApp(CmdPing, nil) },
		"SendAppGen": func() error { return srv.SendAppGen(gen, CmdPing, nil) },
		"RecvAppNumGen": func() error {
			_, _, _, g, err := srv.RecvAppNumGen()
			if g != gen {
				t.Errorf("generation %d, want %d", g, gen)
			}
			return err
		},
	} {
		if err := call(); !errors.Is(err, ErrSessionClosed) {
			t.Errorf("%s: %v, want ErrSessionClosed", name, err)
		}
	}
	if g, ok := srv.PrimaryGen(); !ok || g != gen {
		t.Error("a call that found the session closed has ended it") // the reader with the ErrDesync does
	}
}

// Claim 4, end to end.
func TestIssue30Claim4ServerCallsDuringADesync(t *testing.T) {
	srv, cli, cleanup := loopbackPairApp(t)
	defer cleanup()
	p := primaryOf(t, srv)
	_ = p.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, _, _, err := srv.RecvAppNum(); err != nil {
		t.Fatal(err)
	}
	_ = p.SetReadDeadline(time.Time{})
	srv.MidFrameBudgetMS = 300
	if _, err := cli.Send(oversizeHeader(100)[:10]); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() {
			if _, _, _, err := srv.RecvAppNum(); err == nil || !endErr30(err, ErrDesync, ErrSessionClosed, ErrNotEstablished) {
				t.Errorf("RecvAppNum: %v", err)
			}
		})
	}
	stop := time.Now().Add(700 * time.Millisecond)
	for range 4 {
		wg.Go(func() {
			for time.Now().Before(stop) {
				if err := srv.SendAppPadded(CmdPing, nil); !endErr30(err, ErrSessionClosed, ErrNotEstablished, ErrSendQueueFull) {
					t.Errorf("SendAppPadded: %v", err)
					return
				}
				time.Sleep(time.Millisecond)
			}
		})
	}
	wg.Wait()
}

// Claim 6.
func TestIssue30Claim6PayloadTooLargeNamesNoLimit(t *testing.T) {
	_, cli, cleanup := loopbackPairApp(t)
	defer cleanup()
	err := cli.SendApp(CmdPing, make([]byte, 32733)) // SendQueueMax, at the defaults
	if !errors.Is(err, ErrPayloadTooLarge) || strings.Contains(err.Error(), "MaxAppPayload") {
		t.Errorf("a payload over the limit that SendQueueMax sets: %v", err)
	}
}

// Claim 7 (guard): the client can take control again at once, and again.
func TestIssue30Claim7TakeControlAfterEndSession(t *testing.T) {
	srv, cli, cleanup := loopbackPairApp(t)
	defer cleanup()
	for i := range 10 {
		if err := cli.EndSession(); err != nil {
			t.Fatalf("EndSession: %v", err)
		}
		exchangeAfterRetake(t, srv, cli)
		exchangeOne(t, srv, cli, byte(i))
	}
	if cli.rlLive.Load() != 1 || cli.rlStuck.Load() {
		t.Errorf("%d read loops, stuck %v", cli.rlLive.Load(), cli.rlStuck.Load())
	}
}

// A message sent, or an answer read, just before the end: what kcp-go's sender has
// not passed on yet still leaves. Guards: these hold without the change, whose wait
// for the poll gave the sender the time.
func TestIssue30MessageJustBeforeTheEnd(t *testing.T) {
	for name, end := range ends30 {
		for _, size := range []int{10, 5000} {
			const n = 20
			got := 0
			for range n {
				srv, cli, cleanup := loopbackPairConf(t, nil, streamConf)
				if err := cli.TakeControlApp(CmdPing, nil); err != nil {
					t.Fatal(err)
				}
				p := primaryOf(t, srv)
				_ = p.SetReadDeadline(time.Now().Add(3 * time.Second))
				if _, _, err := srv.RecvApp(); err != nil {
					t.Fatal(err)
				}
				if err := cli.SendApp(CmdPing, make([]byte, size)); err != nil {
					t.Fatal(err)
				}
				if err := end(cli); err != nil {
					t.Error(err)
				}
				_ = p.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
				if _, b, err := srv.RecvApp(); err == nil && len(b) == size {
					got++
				}
				cleanup()
			}
			if got < n-2 { // loopback may lose one
				t.Errorf("%s: %d of %d messages of %d octets arrived", name, got, n, size)
			}
		}
	}
}

func TestIssue30AnswerJustBeforeTheEndIsAcknowledged(t *testing.T) {
	for name, end := range ends30 {
		const n = 20
		acked := 0
		for range n {
			srv, cli, cleanup := loopbackPairApp(t)
			p := primaryOf(t, srv)
			_ = p.SetReadDeadline(time.Now().Add(3 * time.Second))
			if _, _, err := srv.RecvApp(); err != nil {
				t.Fatal(err)
			}
			if err := srv.SendApp(CmdPing, nil); err != nil {
				t.Fatal(err)
			}
			_ = cli.SetReadDeadline(time.Now().Add(3 * time.Second))
			if _, _, err := cli.RecvApp(); err != nil {
				t.Fatal(err)
			}
			if err := end(cli); err != nil {
				t.Error(err)
			}
			l := serverShim(srv).ledger
			for end := time.Now().Add(300 * time.Millisecond); time.Now().Before(end); time.Sleep(time.Millisecond) {
				l.mu.Lock()
				empty := l.unsent+l.inFlight == 0
				l.mu.Unlock()
				if empty {
					acked++
					break
				}
			}
			cleanup()
		}
		if acked < n-2 {
			t.Errorf("%s: %d of %d answers acknowledged", name, acked, n)
		}
	}
}

// Both waits share the 200 ms, with the client's lock free: KCP has octets that the
// closed window keeps back, and the socket does not take what it has sent.
func TestIssue30EndIsBounded(t *testing.T) {
	for name, end := range ends30 {
		var took []time.Duration
		for range 3 {
			_, cli, g := gatedClient(t)
			g.shut()
			for range 5 {
				if err := cli.SendApp(CmdPing, make([]byte, 30000)); err != nil {
					t.Fatal(err)
				}
			}
			waitFor(t, "a blocked write", func() bool { return g.writes() > 0 })
			start := time.Now()
			done := make(chan error, 1)
			go func() { done <- end(cli) }()
			time.Sleep(50 * time.Millisecond)
			cli.mu.Lock()
			held := time.Since(start)
			cli.mu.Unlock()
			if err := <-done; err != nil {
				t.Errorf("%s: %v", name, err)
			}
			took = append(took, time.Since(start))
			if held > 150*time.Millisecond {
				t.Errorf("%s: the lock was held for %v", name, held)
			}
		}
		slices.Sort(took)
		if took[1] < 190*time.Millisecond || took[1] > 330*time.Millisecond {
			t.Errorf("%s took %v", name, took)
		}
	}
}

// A session that liveness has declared dead has nobody to hand anything over to.
func TestIssue30EndOfADyingSessionDoesNotWait(t *testing.T) {
	_, cli, g := gatedClient(t)
	g.shut()
	for range 5 {
		if err := cli.SendApp(CmdPing, make([]byte, 30000)); err != nil {
			t.Fatal(err)
		}
	}
	cli.dying.Store(true)
	start := time.Now()
	if err := cli.EndSession(); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 150*time.Millisecond {
		t.Errorf("EndSession took %v", d)
	}
}

// More than the peer's window takes at once: KCP goes on sending, as the read loop
// still passes it the acknowledgements.
func TestIssue30LongMessageJustBeforeEndSession(t *testing.T) {
	const n, size = 10, 100000
	got := 0
	for range n {
		srv, cli, cleanup := loopbackPairConf(t, nil, func(s *Server, c *Client) {
			streamConf(s, c)
			s.MaxMsgPayload, c.MaxMsgPayload = 1<<17, 1<<17
		})
		if err := cli.TakeControlApp(CmdPing, nil); err != nil {
			t.Fatal(err)
		}
		p := primaryOf(t, srv)
		_ = p.SetReadDeadline(time.Now().Add(3 * time.Second))
		if _, _, err := srv.RecvApp(); err != nil {
			t.Fatal(err)
		}
		back := make(chan bool, 1)
		go func() {
			_, b, err := srv.RecvApp()
			back <- err == nil && len(b) == size
		}()
		if err := cli.SendApp(CmdPing, make([]byte, size)); err != nil {
			t.Fatal(err)
		}
		if err := cli.EndSession(); err != nil {
			t.Error(err)
		}
		_ = p.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		if <-back {
			got++
		}
		cleanup()
	}
	if got < n/2 {
		t.Errorf("%d of %d messages arrived", got, n)
	}
}

// Messages of both directions, acknowledged: nothing is left to wait for.
func TestIssue30EndAfterAnExchangeDoesNotWait(t *testing.T) {
	for name, end := range ends30 {
		var took []time.Duration
		for range 5 {
			srv, cli, cleanup := loopbackPairApp(t)
			exchangeOne(t, srv, cli, 1)
			if err := srv.SendApp(CmdPing, nil); err != nil {
				t.Fatal(err)
			}
			if _, _, err := cli.RecvApp(); err != nil {
				t.Fatal(err)
			}
			time.Sleep(100 * time.Millisecond)
			start := time.Now()
			if err := end(cli); err != nil {
				t.Error(err)
			}
			took = append(took, time.Since(start))
			cleanup()
		}
		slices.Sort(took)
		if took[2] > 100*time.Millisecond {
			t.Errorf("%s took %v", name, took)
		}
	}
}

// unsent30 is an established client with octets that KCP keeps back: the socket
// takes nothing, so no window opens.
func unsent30(t *testing.T) *Client {
	t.Helper()
	_, cli, g := gatedClient(t)
	g.shut()
	for range 5 {
		if err := cli.SendApp(CmdPing, make([]byte, 30000)); err != nil {
			t.Fatal(err)
		}
	}
	if cli.shim.ledger.idle() {
		t.Fatal("setup: KCP has sent everything")
	}
	return cli
}

// Liveness that declares the session dead while EndSession or Close waits: the end
// is reported as liveness's, as a caller that waits for SessionDead expects.
func TestIssue30DeadDuringTheWait(t *testing.T) {
	cli := unsent30(t)
	done := make(chan error, 1)
	go func() { done <- cli.EndSession() }()
	time.Sleep(50 * time.Millisecond)
	if st := stateOf(cli); st != stEstablished {
		t.Fatalf("setup: state %d, EndSession is not waiting", st)
	}
	long := cli.monoMS() - 2*SessionDeadMS
	cli.lastRx.Store(long)
	cli.outstandingSince.Store(long)
	cli.conn.SetReadDeadline(time.Now()) // the read loop's next tick
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !cli.dying.Load() {
		t.Fatal("setup: liveness did not see it")
	}
	if !cli.SessionDead() || stateOf(cli) != stIdle {
		t.Errorf("SessionDead %v, state %d", cli.SessionDead(), stateOf(cli))
	}
	if err := cli.SendApp(CmdPing, nil); !errors.Is(err, ErrSessionDead) {
		t.Errorf("SendApp: %v", err)
	}
	if _, _, err := cli.RecvApp(); !errors.Is(err, ErrSessionDead) {
		t.Errorf("RecvApp: %v", err)
	}
}

// What is written after the call does not prolong it.
func TestIssue30EndWithASenderThatKeepsTheQueueFull(t *testing.T) {
	var took []time.Duration
	for range 5 {
		srv, cli, cleanup := loopbackPairConf(t, nil, streamConf)
		if err := cli.TakeControlApp(CmdPing, nil); err != nil {
			t.Fatal(err)
		}
		primaryOf(t, srv)
		go func() {
			for {
				if _, _, err := srv.RecvApp(); err != nil {
					return
				}
			}
		}()
		var wg sync.WaitGroup
		for range 4 {
			wg.Go(func() {
				for {
					if err := cli.SendApp(CmdPing, make([]byte, 8000)); err != nil && !errors.Is(err, ErrSendQueueFull) {
						return
					}
				}
			})
		}
		time.Sleep(100 * time.Millisecond)
		start := time.Now()
		if err := cli.EndSession(); err != nil {
			t.Error(err)
		}
		took = append(took, time.Since(start))
		wg.Wait()
		cleanup()
	}
	slices.Sort(took)
	if took[2] > 150*time.Millisecond {
		t.Errorf("EndSession took %v", took)
	}
}

func push30(sn uint32, n int) []byte {
	b := kcpPush(7, make([]byte, n))
	b[kcpSnOff] = byte(sn)
	return b
}

func cmd30(cmd byte) []byte {
	b := kcpPush(7, nil)
	b[4] = cmd
	return b
}

// handedOver30 reports whether handedOver has nothing to wait for.
func handedOver30(l *sendLedger) bool {
	start := time.Now()
	l.handedOver(start.Add(20 * time.Millisecond))
	return time.Since(start) < 20*time.Millisecond
}

func TestIssue30HandedOver(t *testing.T) {
	l := newSendLedger()
	if !handedOver30(l) {
		t.Error("a new session has something to wait for")
	}
	// What has been received is owed an acknowledgement, and nothing else is one.
	l.received(push30(0, 10))
	for _, cmd := range []byte{kcpCmdPush, kcpCmdAck + 1, kcpCmdWins} {
		l.sent(cmd30(cmd))
		if handedOver30(l) {
			t.Errorf("command %d counts as an acknowledgement", cmd)
		}
	}
	l.sent(cmd30(kcpCmdAck))
	if !handedOver30(l) {
		t.Error("an acknowledgement does not count")
	}
	l.received(push30(1, 10))
	l.received(push30(2, 10))
	l.sent(cmd30(kcpCmdAck))
	if !handedOver30(l) {
		t.Error("one acknowledgement does not cover two PUSHes received before it")
	}
	l.received(cmd30(kcpCmdAck))
	if !handedOver30(l) {
		t.Error("an acknowledgement received is owed one")
	}
	// What was charged before the call has to leave, and not what comes after.
	l = newSendLedger()
	l.charge(100, 1000)
	done := make(chan struct{})
	go func() { defer close(done); l.handedOver(time.Now().Add(5 * time.Second)) }()
	waitFor(t, "the call", func() bool { l.mu.Lock(); defer l.mu.Unlock(); return l.mark == 100 })
	l.charge(50, 1000)
	l.charge(60, 1000)
	l.refund(60) // refused, and it was not waited for
	l.sent(push30(0, 90))
	select {
	case <-done:
		t.Fatal("returned before what was charged has left")
	case <-time.After(20 * time.Millisecond):
	}
	l.sent(push30(1, 10))
	returnsWithin(t, 2*time.Second, "handedOver", func() { <-done })
	// Nor do PUSHes received after the call: it has read the count, and is past it.
	l.received(push30(0, 10))
	done = make(chan struct{})
	l.mu.Lock()
	l.mark, l.ackedTo = 0, l.pushes-1
	l.mu.Unlock()
	l.charge(5, 1000)
	go func() { defer close(done); l.handedOver(time.Now().Add(5 * time.Second)) }()
	waitFor(t, "the call", func() bool { l.mu.Lock(); defer l.mu.Unlock(); return l.mark == l.charged })
	l.mu.Lock()
	l.pushes, l.ackedTo = l.pushes+1, l.pushes // another, and the acknowledgement of the first
	l.mu.Unlock()
	l.sent(push30(5, 55)) // with what was charged before
	returnsWithin(t, 2*time.Second, "handedOver with a PUSH received later", func() { <-done })
	l.sent(cmd30(kcpCmdAck))
	// A write refused meanwhile never leaves.
	l.charge(100, 1000)
	want := l.charged
	done = make(chan struct{})
	go func() { defer close(done); l.handedOver(time.Now().Add(5 * time.Second)) }()
	waitFor(t, "the call", func() bool { l.mu.Lock(); defer l.mu.Unlock(); return l.mark == want })
	l.refund(100)
	l.charge(100, 1000)
	returnsWithin(t, 2*time.Second, "handedOver after a refund", func() { <-done })
}

// Neither an end by a desync or by liveness nor that of an attempt waits.
func TestIssue30OtherEndsDoNotWait(t *testing.T) {
	quick := func(what string, f func()) {
		t.Helper()
		start := time.Now()
		f()
		if d := time.Since(start); d > 150*time.Millisecond {
			t.Errorf("%s took %v", what, d)
		}
	}
	cli := unsent30(t)
	quick("a desync", func() {
		if err := cli.endIfDesync(cli.kcp, ErrDesync); !errors.Is(err, ErrDesync) {
			t.Error(err)
		}
	})
	cli = unsent30(t)
	quick("liveness", func() {
		cli.markDead()
		waitFor(t, "the end", cli.SessionDead)
	})
	_, cli, cleanup := loopbackPairIdle(t)
	defer cleanup()
	testHookBeforeFirstWrite = func() {
		testHookBeforeFirstWrite = nil
		cli.shim.ledger.charge(1000, 1<<20) // as a PUSH that KCP has yet to send
		quick("AWAIT_PUSH_ACK", func() { cli.teardownIfFlush(cli.kcp, false, flushTimeout) })
	}
	if err := cli.TakeControlApp(CmdPing, nil); err == nil {
		t.Error("an attempt whose session ended has succeeded")
	}
}
