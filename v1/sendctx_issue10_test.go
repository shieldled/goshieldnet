// Copyright (c) 2025-2026 BlackShield LDA
// SPDX-License-Identifier: Apache-2.0

package v1

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

// Issue #10: SendAppContext and its siblings also end their waits with the
// caller's context.

const (
	ctx10Short = 100 * time.Millisecond
	ctx10Soon  = time.Second
)

// ctx10Pair is an established app-mode pair whose server socket can go deaf, with
// the client's SendQueueMax and SndWnd set. Nothing is queued or outstanding on
// the client, and nobody reads on the server.
func ctx10Pair(t *testing.T, queue, wnd int) (*Server, *Client, *deafConn) {
	t.Helper()
	var dc deafConn
	srv, cli, cleanup := loopbackPairConf(t, dc.wrap, func(s *Server, c *Client) {
		s.Tuning.RcvWnd = 128
		c.SendQueueMax, c.MaxMsgPayload, c.Tuning.SndWnd = queue, queue, wnd
	})
	t.Cleanup(cleanup)
	if err := cli.TakeControlApp(CmdPing, nil); err != nil {
		t.Fatalf("admission: %v", err)
	}
	if _, _, err := srv.RecvApp(); err != nil {
		t.Fatalf("the promoting message: %v", err)
	}
	waitLedgerEmpty(t, cli)
	return srv, cli, &dc
}

// wrap puts d in front of the server's socket.
func (d *deafConn) wrap(pc net.PacketConn) net.PacketConn {
	d.PacketConn = pc
	return d
}

// sentSegments is one past the highest sn sent.
func (l *sendLedger) sentSegments() uint32 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.next
}

func waitLedgerEmpty(t *testing.T, cli *Client) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		l := cli.shim.ledger
		l.mu.Lock()
		n := l.unsent + l.inFlight
		l.mu.Unlock()
		if n == 0 && !cli.outstanding.Load() {
			return
		}
		if time.Now().After(end) {
			t.Fatal("the send queue did not drain on a live link")
		}
	}
}

// ctx10Waits are the two waits of a write, each set up so that the other has
// room: the message that does not fit the cap, and kcp-go's full window.
var ctx10Waits = map[string]struct {
	queue, wnd, fill, size int
}{
	"cap":    {32768, 4096, 20000, 20000},
	"window": {1 << 20, 2, 20000, 10},
}

// fullPair is an established pair whose server has gone deaf and whose client
// would wait, in the named wait, to send the payload returned.
func fullPair(t *testing.T, wait string) (*Client, *deafConn, []byte) {
	t.Helper()
	w := ctx10Waits[wait]
	_, cli, dc := ctx10Pair(t, w.queue, w.wnd)
	dc.deaf.Store(true)
	if err := cli.SendApp(CmdPing, make([]byte, w.fill)); err != nil {
		t.Fatal(err)
	}
	return cli, dc, make([]byte, w.size)
}

func timed(call func() error) (time.Duration, error) {
	start := time.Now()
	err := call()
	return time.Since(start), err
}

func wantRefused(t *testing.T, what string, d time.Duration, err, want error) {
	t.Helper()
	if !errors.Is(err, want) || !errors.Is(err, ErrSendQueueFull) {
		t.Errorf("%s: err = %v, want %v and ErrSendQueueFull", what, err, want)
	}
	if d > ctx10Soon {
		t.Errorf("%s: returned after %v", what, d)
	}
}

// deadlineOnlyCtx has a deadline but is never done.
type deadlineOnlyCtx struct {
	context.Context
	dl time.Time
}

func (d deadlineOnlyCtx) Deadline() (time.Time, bool) { return d.dl, true }

// Claims 1, 3 and 4 in v1: each wait, ended by each way a context ends. The
// limit of the sender after it is its own (claim 7).
func TestIssue10EachWaitEndsWithItsContext(t *testing.T) {
	for wait := range ctx10Waits {
		for how, tc := range map[string]struct {
			ctx  func() context.Context
			want error
		}{
			"deadline": {func() context.Context {
				ctx, cancel := context.WithTimeout(context.Background(), ctx10Short)
				t.Cleanup(cancel)
				return ctx
			}, context.DeadlineExceeded},
			"cancel": {func() context.Context {
				ctx, cancel := context.WithCancel(context.Background())
				time.AfterFunc(ctx10Short, cancel)
				return ctx
			}, context.Canceled},
			"deadline only": {func() context.Context {
				return deadlineOnlyCtx{context.Background(), time.Now().Add(ctx10Short)}
			}, context.DeadlineExceeded},
		} {
			t.Run(wait+"/"+how, func(t *testing.T) {
				t.Parallel()
				cli, dc, payload := fullPair(t, wait)
				ctx := tc.ctx()
				d, err := timed(func() error { return cli.SendAppContext(ctx, CmdPing, payload) })
				wantRefused(t, "first", d, err, tc.want)
				if d < ctx10Short/2 {
					t.Errorf("returned after %v, before the context ended", d)
				}

				d, err = timed(func() error { return cli.SendApp(CmdPing, payload) })
				if !errors.Is(err, ErrSendQueueFull) || errors.Is(err, tc.want) {
					t.Errorf("the next sender: err = %v, want ErrSendQueueFull alone", err)
				}
				if limit := msDur(SendBlockedMS); d < limit-200*time.Millisecond || d > limit+time.Second {
					t.Errorf("the next sender waited %v, want %v", d, limit)
				}

				dc.deaf.Store(false)
				if err := cli.SendApp(CmdPing, payload); err != nil {
					t.Errorf("once the device is back: %v", err)
				}
			})
		}
	}
}

// Claim 7: a context that ends after the limit leaves the limit and its error.
func TestIssue10LaterContextKeepsSendBlockedMS(t *testing.T) {
	for wait := range ctx10Waits {
		t.Run(wait, func(t *testing.T) {
			t.Parallel()
			cli, _, payload := fullPair(t, wait)
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			d, err := timed(func() error { return cli.SendAppContext(ctx, CmdPing, payload) })
			if err != ErrSendQueueFull {
				t.Errorf("err = %v, want ErrSendQueueFull itself", err)
			}
			if limit := msDur(SendBlockedMS); d < limit-200*time.Millisecond || d > limit+time.Second {
				t.Errorf("returned after %v, want %v", d, limit)
			}
		})
	}
}

// A context that has ended sends nothing and allocates no MessageNum.
func TestIssue10EndedContextSendsNothing(t *testing.T) {
	_, cli, _ := ctx10Pair(t, 32768, 4096)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	before := cli.LastTxNum()
	for i := 0; i < 100; i++ { // the one-slot lock is free too: the choice must not be random
		d, err := timed(func() error { return cli.SendAppContext(ctx, CmdPing, nil) })
		wantRefused(t, "ended", d, err, context.Canceled)
	}
	if n := cli.LastTxNum(); n != before {
		t.Errorf("LastTxNum went from %d to %d", before, n)
	}
	if err := cli.SendApp(CmdPing, nil); err != nil {
		t.Errorf("the next send: %v", err)
	}
}

// The wait behind another sender ends with the context too, and the one in
// front is not disturbed.
func TestIssue10WaitBehindAnotherSenderEndsWithItsContext(t *testing.T) {
	cli, _, payload := fullPair(t, "cap")
	inside := make(chan struct{})
	var once sync.Once
	testHookBeforeSendWrite = func() { once.Do(func() { close(inside) }) }
	defer func() { testHookBeforeSendWrite = nil }()
	front := make(chan error, 1)
	var waited time.Duration
	go func() {
		var err error
		waited, err = timed(func() error { return cli.SendApp(CmdPing, payload) })
		front <- err
	}()
	<-inside
	before := cli.LastTxNum()
	ctx, cancel := context.WithTimeout(context.Background(), ctx10Short)
	defer cancel()
	d, err := timed(func() error { return cli.SendAppContext(ctx, CmdPing, nil) })
	wantRefused(t, "behind", d, err, context.DeadlineExceeded)
	if n := cli.LastTxNum(); n != before {
		t.Errorf("the sender behind took MessageNum %d", n)
	}
	if err := <-front; !errors.Is(err, ErrSendQueueFull) || errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("the sender in front: %v", err)
	}
	if waited < msDur(SendBlockedMS)-200*time.Millisecond {
		t.Errorf("the sender in front waited %v", waited)
	}
}

// Claim 7: the calls without a context take the same slot, and wait for it.
func TestIssue10CallsWithoutAContextWaitTheirTurn(t *testing.T) {
	_, cli, _ := ctx10Pair(t, 32768, 4096)
	for name, send := range map[string]func() error{
		"SendApp": func() error { return cli.SendApp(CmdPing, nil) },
		"Send":    func() error { _, err := cli.Send([]byte{0}); return err },
	} {
		cli.txMu <- struct{}{}
		done := make(chan error, 1)
		go func() { done <- send() }()
		select {
		case err := <-done:
			t.Errorf("%s returned %v with another sender inside", name, err)
		case <-time.After(100 * time.Millisecond):
		}
		<-cli.txMu
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("%s: %v", name, err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s did not get its turn", name)
		}
		if n := len(cli.txMu); n != 0 {
			t.Fatalf("%s left the slot taken", name)
		}
	}
}

// Claim 7: a send does not return, or let the next sender in, while its own
// cancel callback may still set the session's write deadline.
func TestIssue10LateCancelCannotReachTheNextSender(t *testing.T) {
	_, cli, _ := ctx10Pair(t, 32768, 4096)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	started, released := make(chan struct{}), make(chan struct{})
	release := sync.OnceFunc(func() { close(released) })
	defer release()
	testHookBeforeSendWrite = cancel // past the context check
	testHookSendCancel = func() { close(started); <-released }
	defer func() { testHookBeforeSendWrite, testHookSendCancel = nil, nil }()
	sentBefore := cli.shim.ledger.sentSegments()
	first := make(chan error, 1)
	go func() { first <- cli.SendAppContext(ctx, CmdPing, nil) }()
	<-started
	for end := time.Now().Add(5 * time.Second); cli.shim.ledger.sentSegments() == sentBefore; time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("setup: the message did not leave")
		}
	}
	select {
	case err := <-first:
		t.Fatalf("returned %v with its cancel callback still to run", err)
	case <-time.After(200 * time.Millisecond):
	}
	release()
	if err := <-first; err != nil {
		t.Errorf("a send whose message was queued before the callback ran: %v", err)
	}
	testHookBeforeSendWrite, testHookSendCancel = nil, nil
	if err := cli.SendApp(CmdPing, nil); err != nil {
		t.Errorf("the next send: %v", err)
	}
}

// Claim 6: a send refused by its context on an empty queue leaves the liveness
// gate closed: nothing is outstanding.
func TestIssue10CutOffSendLeavesAnIdleSessionAlive(t *testing.T) {
	_, cli, _ := ctx10Pair(t, 32768, 4096)
	// Its deadline has passed and its Err does not say so yet: refused by the write.
	ctx := deadlineOnlyCtx{context.Background(), time.Now().Add(-time.Second)}
	opened := false
	testHookMidMarkOutstanding = func() { opened = true }
	err := cli.SendAppContext(ctx, CmdPing, nil)
	testHookMidMarkOutstanding = nil
	wantRefused(t, "cut off", 0, err, context.DeadlineExceeded)
	if !opened {
		t.Error("setup: the send did not open the gate")
	}
	if cli.outstanding.Load() {
		t.Error("the gate is open with nothing outstanding: the idle session would be declared dead")
	}
	// The next send opens it again, until it is acknowledged.
	opened = false
	testHookMidMarkOutstanding = func() { opened = true }
	err = cli.SendApp(CmdPing, nil)
	testHookMidMarkOutstanding = nil
	if err != nil || !opened {
		t.Errorf("the next send: err = %v, gate opened %v", err, opened)
	}
	waitLedgerEmpty(t, cli)
}

// Claim 6, the other side: with data in flight a cut-off send leaves the gate
// open.
func TestIssue10CutOffSendKeepsTheGateOpenForDataInFlight(t *testing.T) {
	cli, _, payload := fullPair(t, "cap")
	ctx, cancel := context.WithTimeout(context.Background(), ctx10Short)
	defer cancel()
	d, err := timed(func() error { return cli.SendAppContext(ctx, CmdPing, payload) })
	wantRefused(t, "cut off", d, err, context.DeadlineExceeded)
	if !cli.outstanding.Load() {
		t.Error("the gate closed with unacknowledged data in flight")
	}
}

// Claim 6, the other side: data still queued for a peer whose window is closed
// keeps the gate open too, although every PUSH sent has been acknowledged.
func TestIssue10CutOffSendKeepsTheGateOpenForQueuedData(t *testing.T) {
	var dc deafConn
	_, cli, cleanup := loopbackPairConf(t, dc.wrap, func(s *Server, c *Client) { s.Tuning.RcvWnd = 8 })
	t.Cleanup(cleanup)
	if err := cli.TakeControlApp(CmdPing, nil); err != nil {
		t.Fatal(err)
	}
	// Nobody reads on the device: its window closes. One segment at a time, so
	// that the client never sends past a window it has not heard of yet.
	closed := func() bool {
		l := cli.shim.ledger
		l.mu.Lock()
		defer l.mu.Unlock()
		return l.unsent > 0 && l.inFlight == 0
	}
	empty := func() bool {
		l := cli.shim.ledger
		l.mu.Lock()
		defer l.mu.Unlock()
		return l.unsent+l.inFlight == 0
	}
	for i := 0; ; i++ {
		if err := cli.SendApp(CmdPing, make([]byte, 1300)); err != nil || i > 100 {
			t.Fatalf("setup: message %d: %v", i, err)
		}
		for end := time.Now().Add(500 * time.Millisecond); !empty() && time.Now().Before(end); {
			time.Sleep(2 * time.Millisecond)
		}
		if closed() {
			break
		}
	}
	// The peer vanishes. While it lived, its answers closed the gate; nothing does
	// any more.
	dc.deaf.Store(true)
	for last := int64(-1); last != cli.lastRx.Load(); time.Sleep(200 * time.Millisecond) {
		last = cli.lastRx.Load() // what it had already sent may still be arriving
	}
	ctx, cancel := context.WithTimeout(context.Background(), ctx10Short)
	defer cancel()
	// The gate may be closed here; the send opens it and must leave it open.
	d, err := timed(func() error { return cli.SendAppContext(ctx, CmdPing, make([]byte, 32000)) })
	wantRefused(t, "cut off", d, err, context.DeadlineExceeded)
	if !cli.outstanding.Load() {
		t.Error("the gate closed with data queued: the peer that vanished is never found dead")
	}
}

// Claim 6, the other side: a refused write that outlived its session leaves the
// gate of the next one alone.
func TestIssue10CutOffSendLeavesTheNextSessionsGateAlone(t *testing.T) {
	_, cli, dc := ctx10Pair(t, 32768, 4096)
	old := cli.shim // nothing queued, every PUSH acknowledged
	cli.EndSession()
	if err := cli.TakeControlApp(CmdPing, nil); err != nil {
		t.Fatal(err)
	}
	waitLedgerEmpty(t, cli)
	dc.deaf.Store(true)
	if err := cli.SendApp(CmdPing, nil); err != nil {
		t.Fatal(err)
	}
	if !cli.outstanding.Load() {
		t.Fatal("setup: the new session has nothing outstanding")
	}
	cli.closeIdleGate(old)
	if !cli.outstanding.Load() {
		t.Error("the gate closed with the new session's data unacknowledged")
	}
}

// Claim 7: with room, each call frames as the one without a context.
func TestIssue10ContextCallsFrameAsTheOthers(t *testing.T) {
	srv, cli, _ := ctx10Pair(t, 32768, 4096)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	compressible := bytes.Repeat([]byte{7}, 200)
	incompressible := make([]byte, 200)
	for i := range incompressible {
		incompressible[i] = byte(i*i + i*131)
	}
	type call struct {
		name       string
		plain, ctx func(uint32, []byte) error
		// the Size of the two payloads: 16 octets of tag, padding class 256,
		// compressed or not
		compressedSmall  bool
		incompressibleSz uint32
	}
	for i, c := range []call{
		{"SendApp", cli.SendApp, func(k uint32, p []byte) error { return cli.SendAppContext(ctx, k, p) }, false, 216},
		{"SendAppPadded", cli.SendAppPadded, func(k uint32, p []byte) error { return cli.SendAppPaddedContext(ctx, k, p) }, false, 272},
		{"SendAppCompressed", cli.SendAppCompressed, func(k uint32, p []byte) error { return cli.SendAppCompressedContext(ctx, k, p) }, true, 216},
		{"SendAppBulk", cli.SendAppBulk, func(k uint32, p []byte) error { return cli.SendAppBulkContext(ctx, k, p) }, true, 272},
	} {
		kind := uint32(0x50 + i)
		for j, payload := range [][]byte{compressible, incompressible} {
			var hdrs [2][]byte
			for n, send := range []func(uint32, []byte) error{c.plain, c.ctx} {
				if err := send(kind, payload); err != nil {
					t.Fatalf("%s: %v", c.name, err)
				}
				hdr := make([]byte, appHeaderSize)
				p := srv.Primary()
				_ = p.SetReadDeadline(time.Now().Add(5 * time.Second))
				if _, err := io.ReadFull(p, hdr); err != nil {
					t.Fatal(err)
				}
				size := uint32(hdr[0])<<24 | uint32(hdr[1])<<16 | uint32(hdr[2])<<8 | uint32(hdr[3])
				if _, err := io.CopyN(io.Discard, p, int64(size)); err != nil {
					t.Fatal(err)
				}
				if j == 1 && size != c.incompressibleSz || j == 0 && (size < 216) != c.compressedSmall {
					t.Errorf("%s, payload %d: Size %d", c.name, j, size)
				}
				hdrs[n] = hdr[:12] // Size, OriginalSize, MessageType
			}
			if !bytes.Equal(hdrs[0], hdrs[1]) {
				t.Errorf("%s, payload %d: header % x without a context, % x with one", c.name, j, hdrs[0], hdrs[1])
			}
		}
	}
}

// Claim 7: a session that ends releases a waiting sender with that error, not a
// context's.
func TestIssue10EndOfSessionReleasesASenderWithAContext(t *testing.T) {
	for wait := range ctx10Waits {
		t.Run(wait, func(t *testing.T) {
			t.Parallel()
			cli, _, payload := fullPair(t, wait)
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			time.AfterFunc(ctx10Short, func() { cli.Close() })
			d, err := timed(func() error { return cli.SendAppContext(ctx, CmdPing, payload) })
			if !errors.Is(err, ErrNotEstablished) {
				t.Errorf("err = %v, want ErrNotEstablished", err)
			}
			if d > ctx10Soon {
				t.Errorf("returned after %v", d)
			}
		})
	}
}
