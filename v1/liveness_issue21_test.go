// Copyright (c) 2025-2026 BlackShield LDA
// SPDX-License-Identifier: Apache-2.0

package v1

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

// Issue #21: data queued behind a closed peer window is outstanding (transport
// 10.3).

// queuedOnly reports whether every PUSH sent has been acknowledged and octets
// still wait to be sent.
func queuedOnly(shim *sessionConn) bool {
	l := shim.ledger
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.unsent > 0 && l.inFlight == 0
}

// closedWindowPair is an established pair whose device has stopped reading, has
// closed its window and has vanished since, with messages of 1300 octets sent by
// the client through a queue of the size given, the last of them queued behind the
// window. The client has been told of the window again after the last write.
func closedWindowPair(t *testing.T, queue int) (*Client, *deafConn) {
	t.Helper()
	const wnd = 4
	var dc deafConn
	srv, cli, cleanup := loopbackPairConf(t, dc.wrap, func(s *Server, c *Client) {
		s.Tuning.RcvWnd = wnd
		c.SendQueueMax, c.MaxMsgPayload = queue, 1400
	})
	t.Cleanup(cleanup)
	if err := cli.TakeControlApp(CmdPing, nil); err != nil {
		t.Fatalf("admission: %v", err)
	}
	if _, _, err := srv.RecvApp(); err != nil {
		t.Fatalf("the promoting message: %v", err)
	}
	waitLedgerEmpty(t, cli)
	for range wnd + 1 { // no send after the one that stays queued
		if err := cli.SendApp(CmdPing, make([]byte, 1300)); err != nil {
			t.Fatal(err)
		}
		if queue < 2*1300 {
			continue // the next one waits for this one's room
		}
		time.Sleep(100 * time.Millisecond)
	}
	waitFor(t, "the window to close", func() bool { return queuedOnly(cli.shim) })
	rx := cli.lastRx.Load()
	waitFor(t, "the answer to a window probe", func() bool { return cli.lastRx.Load() > rx+1 })
	dc.deaf.Store(true)
	time.Sleep(50 * time.Millisecond) // what the device had sent
	if !queuedOnly(cli.shim) {
		t.Fatal("setup: not queued behind a closed window")
	}
	return cli, &dc
}

// ageLiveness makes both stamps of cli's liveness clock d older.
func ageLiveness(cli *Client, d time.Duration) {
	old := cli.monoMS() - d.Milliseconds()
	cli.lastRx.Store(old)
	cli.outstandingSince.Store(old)
}

func wantReaderDead(t *testing.T, cli *Client, within time.Duration) time.Duration {
	t.Helper()
	start := time.Now()
	got := make(chan error, 1)
	go func() {
		_, _, err := cli.RecvApp()
		got <- err
	}()
	select {
	case err := <-got:
		if !errors.Is(err, ErrSessionDead) {
			t.Errorf("RecvApp: %v, want ErrSessionDead", err)
		}
	case <-time.After(within):
		t.Fatalf("RecvApp has not returned %v after the device vanished; gate open: %v", within, cli.outstanding.Load())
	}
	d := time.Since(start)
	waitFor(t, "SessionDead", cli.SessionDead)
	return d
}

// Claim 1.
func TestIssue21QueuedDataFindsADeadPeer(t *testing.T) {
	if testing.Short() {
		t.Skip("waits SESSION_DEAD_MS")
	}
	cli, _ := closedWindowPair(t, SendQueueMaxDefault)
	if d := wantReaderDead(t, cli, 14*time.Second); d < 8*time.Second {
		t.Errorf("declared dead after %v", d)
	}
}

// Claim 2: the message queued is one whose sender waited for room.
func TestIssue21QueuedAfterAWaitForRoomFindsADeadPeer(t *testing.T) {
	cli, _ := closedWindowPair(t, 1400)
	ageLiveness(cli, 2*SessionDeadMS*time.Millisecond)
	wantReaderDead(t, cli, 5*time.Second)
}

// An acknowledgement that found nothing queued before the charge does not close
// the gate after it.
func TestIssue21GateSurvivesAnAckBeforeTheCharge(t *testing.T) {
	_, cli, _ := ctx10Pair(t, 32768, 4096)
	shim := cli.shim
	sent := make(chan error, 1)
	shim.ackSeen(nil, func() { // nothing is queued; ackMu is held
		go func() {
			if !shim.ledger.charge(100, 1000) {
				sent <- ErrSendQueueFull
				return
			}
			cli.openGate(shim)
			sent <- nil
		}()
		waitFor(t, "the charge", func() bool { return shim.ledger.queued() > 0 })
		time.Sleep(50 * time.Millisecond)
		cli.outstanding.Store(false)
	})
	if err := <-sent; err != nil {
		t.Fatal(err)
	}
	if !cli.outstanding.Load() {
		t.Error("the gate is closed over octets that wait to be sent")
	}
}

// The write itself opens the gate, for a message that nothing sends.
func TestIssue21WriteOpensTheGateUnderAckMu(t *testing.T) {
	_, cli, dc := ctx10Pair(t, 32768, 4096)
	dc.deaf.Store(true)
	shim := cli.shim
	shim.ackMu.Lock()
	done := make(chan error, 1)
	go func() { done <- cli.SendApp(CmdPing, make([]byte, 100)) }()
	waitFor(t, "the charge", func() bool { return shim.ledger.queued() > 0 })
	time.Sleep(50 * time.Millisecond)
	if cli.outstanding.Load() {
		t.Error("the gate was opened without ackMu")
	}
	shim.ackMu.Unlock()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !cli.outstanding.Load() {
		t.Error("the write left the gate closed")
	}
}

// The gate opens before KCP is given the message: opened after it, it could be left
// open over a message acknowledged meanwhile.
func TestIssue21GateOpensBeforeKCPWrites(t *testing.T) {
	_, cli, cleanup := loopbackPairConf(t, nil, nil)
	defer cleanup()
	var hook atomic.Pointer[func()]
	testHookBeforeFirstWrite = func() {
		mark := cli.shim.onPush
		cli.shim.onPush = func() {
			if f := hook.Swap(nil); f != nil {
				(*f)()
			}
			mark()
		}
		open := cli.shim.onCharge
		cli.shim.onCharge = func(sh *sessionConn) {
			if f := hook.Swap(nil); f != nil {
				(*f)()
			}
			open(sh)
		}
	}
	err := cli.TakeControlApp(CmdPing, nil)
	testHookBeforeFirstWrite = nil
	if err != nil {
		t.Fatal(err)
	}
	waitLedgerEmpty(t, cli)
	before := cli.shim.ledger.sentSegments()
	left := make(chan uint32, 1)
	f := func() {
		time.Sleep(100 * time.Millisecond)
		left <- cli.shim.ledger.sentSegments() - before
	}
	hook.Store(&f)
	if err := cli.SendApp(CmdPing, nil); err != nil {
		t.Fatal(err)
	}
	if n := <-left; n != 0 {
		t.Errorf("%d segments had left when the gate was opened", n)
	}
}

// Queued octets keep the gate open through an acknowledgement of everything sent;
// the acknowledgement of the last of them closes it.
func TestIssue21AckSeenCountsQueuedOctets(t *testing.T) {
	_, cli, cleanup := loopbackPairIdle(t)
	defer cleanup()
	sh := clientShim(cli)
	cli.shim = sh
	l := sh.ledger
	if !l.charge(2, 100) {
		t.Fatal("no room")
	}
	cli.openGate(sh)
	sh.WriteTo(segOf(kcpCmdPush, 0, 0, []byte{1}), nil)
	cli.inboundAccepted(sh, segOf(kcpCmdAck, 0, 1, nil))
	if !cli.outstanding.Load() {
		t.Fatal("the gate closed with an octet queued")
	}
	sh.WriteTo(segOf(kcpCmdPush, 1, 0, []byte{2}), nil)
	cli.inboundAccepted(sh, segOf(kcpCmdAck, 1, 2, nil))
	if cli.outstanding.Load() {
		t.Fatal("the gate is open with everything acknowledged")
	}
	// before the first PUSH leaves, too
	sh = clientShim(cli)
	cli.shim = sh
	sh.ledger.charge(1, 100)
	cli.openGate(sh)
	cli.inboundAccepted(sh, segOf(kcpCmdAck, 0, 0, nil))
	if !cli.outstanding.Load() {
		t.Fatal("the gate closed with the first octet queued")
	}
}

// Claim 3 (guard): with everything acknowledged the gate closes, also after a
// window that was closed, and the idle session outlives SESSION_DEAD_MS.
func TestIssue21IdleSessionSurvives(t *testing.T) {
	srv, cli, cleanup := loopbackPairConf(t, nil, func(s *Server, c *Client) { s.Tuning.RcvWnd = 4 })
	defer cleanup()
	if err := cli.TakeControlApp(CmdPing, nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := srv.RecvApp(); err != nil {
		t.Fatal(err)
	}
	waitLedgerEmpty(t, cli)
	const wnd = 4
	for range wnd + 1 {
		if err := cli.SendApp(CmdPing, make([]byte, 1300)); err != nil {
			t.Fatal(err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	waitFor(t, "the window to close", func() bool { return queuedOnly(cli.shim) })
	for range wnd + 1 {
		if _, _, err := srv.RecvApp(); err != nil {
			t.Fatal(err)
		}
	}
	waitLedgerEmpty(t, cli)
	ageLiveness(cli, 2*SessionDeadMS*time.Millisecond)
	time.Sleep(700 * time.Millisecond) // a pass of the read loop
	if cli.dying.Load() || cli.SessionDead() {
		t.Fatal("an idle session was declared dead")
	}
	if err := cli.SendApp(CmdPing, nil); err != nil {
		t.Fatal(err)
	}
}

// Claim 4 (guard): a write that is charged, has everything else acknowledged and is
// then refused leaves the gate closed.
func TestIssue21RefusedWriteLeavesTheGateClosed(t *testing.T) {
	for name, send := range map[string]func(context.Context, *Client) error{
		"SendAppContext": func(ctx context.Context, c *Client) error { return c.SendAppContext(ctx, CmdPing, make([]byte, 10)) },
		"Send":           func(_ context.Context, c *Client) error { _, err := c.Send(make([]byte, 10)); return err },
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			cli, _, _ := fullPair(t, "window")
			shim := cli.shim
			// What fullPair sent fills kcp-go's queue, and two segments of it leave.
			// Let the ledger see all of it sent.
			waitFor(t, "two segments to leave", func() bool { return shim.ledger.sentSegments() == 3 })
			shim.ackMu.Lock()
			una := shim.maxSn + 1
			shim.ackMu.Unlock()
			shim.ledger.mu.Lock()
			shim.ledger.unsent = 0
			shim.ledger.mu.Unlock()
			acked := make(chan struct{})
			go func() {
				defer close(acked)
				for end := time.Now().Add(time.Second); shim.ledger.idle() && time.Now().Before(end); {
					time.Sleep(time.Millisecond)
				}
				cli.inboundAccepted(shim, segOf(kcpCmdAck, 0, una, nil))
				cancel()
			}()
			if err := send(ctx, cli); !errors.Is(err, ErrSendQueueFull) {
				t.Fatalf("err = %v, want ErrSendQueueFull", err)
			}
			<-acked
			if cli.outstanding.Load() {
				t.Error("the gate is open with nothing outstanding")
			}
		})
	}
}

// An empty write queues nothing, so it opens no gate.
func TestIssue21EmptyWriteLeavesTheGateClosed(t *testing.T) {
	_, cli, cleanup := loopbackPair(t)
	defer cleanup()
	waitLedgerEmpty(t, cli)
	if _, err := cli.Send(nil); err != nil {
		t.Fatal(err)
	}
	if cli.outstanding.Load() {
		t.Error("the gate is open with nothing outstanding")
	}
}

// A write that outlived its session leaves the next one's gate alone.
func TestIssue21StaleWriteLeavesTheNextSessionsGateAlone(t *testing.T) {
	_, cli, cleanup := loopbackPairApp(t)
	defer cleanup()
	waitLedgerEmpty(t, cli)
	at, resume := make(chan struct{}), make(chan struct{})
	testHookBeforeSendWrite = func() { close(at); <-resume }
	done := make(chan error, 1)
	go func() { done <- cli.SendApp(CmdPing, nil) }()
	<-at
	if err := cli.EndSession(); err != nil {
		t.Fatal(err)
	}
	if err := cli.TakeControlApp(CmdPing, nil); err != nil {
		t.Fatal(err)
	}
	waitLedgerEmpty(t, cli)
	close(resume)
	if err := <-done; err == nil {
		t.Error("a send on a session that has ended succeeded")
	}
	testHookBeforeSendWrite = nil
	if cli.outstanding.Load() {
		t.Error("the new session's gate is open with nothing outstanding")
	}
}
