// Copyright (c) 2025-2026 BlackShield LDA
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package v1

import (
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// An admission on a socket whose writes block ends at its phase timers: INIT and
// FINISH are written with a deadline.

// writeHolder is a write of a *net.UDPConn to a full send buffer: it holds the write
// lock, waits for the socket, and ends on the write deadline. Its next write, which
// hold makes, is blocked in the same way: so is every one while the buffer is full.
type writeHolder struct {
	t    *testing.T
	conn *net.UDPConn
	done chan struct{} // of the write in progress
	mu   sync.Mutex
}

func holdWrites(t *testing.T, conn *net.UDPConn) *writeHolder {
	t.Helper()
	h := &writeHolder{t: t, conn: conn}
	h.hold()
	t.Cleanup(h.release)
	return h
}

// hold waits until a write is blocked in the socket, with no deadline.
func (h *writeHolder) hold() {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.done != nil { // a write in progress may have been woken by its deadline already
		h.conn.SetWriteDeadline(time.Unix(1, 0))
		<-h.done
	}
	rc, err := h.conn.SyscallConn()
	if err != nil {
		h.t.Error(err)
		return
	}
	h.conn.SetWriteDeadline(time.Time{})
	h.done = make(chan struct{})
	held, done := make(chan struct{}), h.done
	var once sync.Once
	go func() {
		defer close(done)
		_ = rc.Write(func(uintptr) bool {
			once.Do(func() { close(held) })
			return false
		})
		once.Do(func() { close(held) }) // the socket is closed
	}()
	<-held
}

// onRetransmission makes every transmission of an admission, after the first, find
// the socket of *h blocked: the hook runs just before it.
func onRetransmission(t *testing.T, h *atomic.Pointer[writeHolder]) {
	testHookPhaseExpired = func(_ string, final bool) {
		if w := h.Load(); w != nil && !final {
			w.hold()
		}
	}
	t.Cleanup(func() { testHookPhaseExpired = nil })
}

func (h *writeHolder) release() {
	h.conn.SetWriteDeadline(time.Unix(1, 0))
	<-h.done
}

// heldFrom runs hold when the server is about to send a datagram of that class.
type heldFrom struct {
	net.PacketConn
	class Class
	once  sync.Once
	hold  func()
}

func (h *heldFrom) WriteTo(p []byte, a net.Addr) (int, error) {
	if classifyDatagram(RoleClient, p) == h.class {
		h.once.Do(h.hold)
	}
	return h.PacketConn.WriteTo(p, a)
}

// pairHeldFrom is loopbackPairIdle whose server runs hold before it first sends a
// datagram of that class.
func pairHeldFrom(t *testing.T, class Class, hold func(*Client)) (*Server, *Client, func()) {
	t.Helper()
	hf := &heldFrom{class: class}
	return loopbackPairConf(t, func(pc net.PacketConn) net.PacketConn {
		hf.PacketConn = pc
		return hf
	}, func(_ *Server, c *Client) { hf.hold = func() { hold(c) } })
}

// exchangesAfter admits cli again and exchanges messages once every deadline of the
// admission has passed.
func exchangesAfter(t *testing.T, srv *Server, cli *Client) {
	t.Helper()
	exchangeAfterRetake(t, srv, cli)
	time.Sleep(msDur(InitRetryMS) * 13 / 10)
	exchangeOne(t, srv, cli, 1)
}

func TestAdmissionWriteBlockedAtINIT(t *testing.T) {
	srv, cli, cleanup := loopbackPairApp(t)
	defer cleanup()
	if err := cli.EndSession(); err != nil {
		t.Fatal(err)
	}
	h := holdWrites(t, cli.conn)
	var holder atomic.Pointer[writeHolder]
	holder.Store(h)
	onRetransmission(t, &holder)
	for range 2 {
		h.hold()
		var err error
		start := time.Now()
		returnsWithin(t, 8*time.Second, "TakeControlApp", func() { err = cli.TakeControlApp(CmdPing, nil) })
		if err == nil || errors.Is(err, ErrNotIdle) {
			t.Fatalf("TakeControlApp: %v", err)
		}
		// Three transmissions, 800 to 1200 ms each: it has not given up early.
		if d := time.Since(start); d < 2400*time.Millisecond || d > 5*time.Second {
			t.Errorf("the attempt took %v", d)
		}
		if st := stateOf(cli); st != stIdle {
			t.Errorf("state %d, want IDLE", st)
		}
	}
	holder.Store(nil)
	h.release()
	exchangesAfter(t, srv, cli)
}

func TestAdmissionWriteBlockedAtFINISH(t *testing.T) {
	testAdmissionWriteBlockedFrom(t, ClassRETRY, msDur(FinishPhaseMS))
}

// The session's own datagrams wait, the attempt ends at PUSH_ACK_TIMEOUT_MS, and the
// next one does not wait behind what that left.
func TestAdmissionWriteBlockedAtPUSH(t *testing.T) {
	testAdmissionWriteBlockedFrom(t, ClassADMIT, msDur(PushAckTimeoutMS))
}

func testAdmissionWriteBlockedFrom(t *testing.T, class Class, phase time.Duration) {
	var holder atomic.Pointer[writeHolder]
	srv, cli, cleanup := pairHeldFrom(t, class, func(c *Client) { holder.Store(holdWrites(t, c.conn)) })
	defer cleanup()
	onRetransmission(t, &holder)
	for i, limit := range []time.Duration{phase + 800*time.Millisecond, 5 * time.Second} {
		if h := holder.Load(); h != nil {
			h.hold()
		}
		var err error
		start := time.Now()
		returnsWithin(t, 8*time.Second, "TakeControlApp", func() { err = cli.TakeControlApp(CmdPing, nil) })
		if err == nil || errors.Is(err, ErrNotIdle) {
			t.Fatalf("attempt %d: %v", i, err)
		}
		if d := time.Since(start); d > limit || i == 0 && d < phase*9/10 {
			t.Errorf("attempt %d took %v", i, d)
		}
	}
	holder.Swap(nil).release()
	exchangesAfter(t, srv, cli)
}

// A write that an earlier session left blocked, on a socket that takes the next one:
// the attempt goes on past it.
func TestAdmissionWriteBehindABlockedWrite(t *testing.T) {
	srv, cli, cleanup := loopbackPairApp(t)
	defer cleanup()
	if err := cli.EndSession(); err != nil {
		t.Fatal(err)
	}
	h := holdWrites(t, cli.conn)
	returnsWithin(t, 8*time.Second, "the admission", func() { exchangesAfter(t, srv, cli) })
	<-h.done
}

// A RETRY that arrives while a retransmitted INIT is blocked still counts.
func TestAdmissionWriteRETRYDuringABlockedINIT(t *testing.T) {
	srv, cli, cleanup := pairHeldFrom(t, ClassRETRY, func(*Client) {
		time.Sleep(msDur(InitRetryMS) * 14 / 10) // past the first retransmission
	})
	defer cleanup()
	held := false
	testHookPhaseExpired = func(phase string, final bool) {
		if phase == "retry" && !final && !held {
			held = true
			holdWrites(t, cli.conn)
		}
	}
	defer func() { testHookPhaseExpired = nil }()
	exchangeAfterRetake(t, srv, cli)
	if !held {
		t.Error("setup: no INIT was retransmitted")
	}
}

// An INIT has its whole interval, 800 to 1200 ms, to be written: one that the socket
// takes after 720 ms is not lost. A slow machine may be late for the shortest.
func TestAdmissionWriteINITHasItsInterval(t *testing.T) {
	for range 4 {
		_, cli, cleanup := loopbackPairIdle(t)
		rc, err := cli.conn.SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		held, done := make(chan struct{}), make(chan struct{})
		go func() {
			defer close(done)
			_ = rc.Write(func(uintptr) bool { close(held); time.Sleep(720 * time.Millisecond); return true })
		}()
		<-held
		again := false
		testHookPhaseExpired = func(phase string, _ bool) { again = again || phase == "retry" }
		err = cli.TakeControlApp(CmdPing, nil)
		testHookPhaseExpired = nil
		<-done
		cleanup()
		if err == nil && !again {
			return
		}
	}
	t.Error("the first INIT was lost each time")
}

// Guard: Close ends an attempt that is blocked in a write.
func TestAdmissionWriteClose(t *testing.T) {
	_, cli, cleanup := loopbackPairApp(t)
	defer cleanup()
	if err := cli.EndSession(); err != nil {
		t.Fatal(err)
	}
	holdWrites(t, cli.conn)
	done := make(chan error, 1)
	go func() { done <- cli.TakeControlApp(CmdPing, nil) }()
	time.Sleep(300 * time.Millisecond)
	returnsWithin(t, 2*time.Second, "Close", func() { cli.Close() })
	if err := <-done; err == nil || errors.Is(err, ErrNotIdle) {
		t.Errorf("TakeControlApp after Close: %v", err)
	}
}
