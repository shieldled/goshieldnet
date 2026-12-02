// Copyright (c) 2025-2026 BlackShield LDA
// SPDX-License-Identifier: Apache-2.0

package v1

import (
	"testing"
	"time"
)

// transport 10.3: data is outstanding until acknowledged. A una past everything
// sent acknowledges nothing that a peer can have seen, as in sendLedger.received:
// it neither closes the gate nor keeps a later PUSH from opening it.
func TestTransport103UnaPastEverythingSent(t *testing.T) {
	for _, bad := range []uint32{2, 100, 1 << 30, 1<<31 - 1, 1 << 31, 1<<31 + 1, 1<<31 + 100, 1<<32 - 1} {
		_, cli, cleanup := loopbackPairIdle(t)
		cli.base = time.Now().Add(-time.Minute)
		sh := clientShim(cli)
		push := func(sn uint32) { sh.WriteTo(segOf(kcpCmdPush, sn, 0, []byte{1}), nil) }
		ack := func(una uint32) { cli.inboundAccepted(sh, segOf(kcpCmdAck, 0, una, nil)) }
		want := func(open bool, when string) {
			t.Helper()
			if cli.outstanding.Load() != open {
				t.Errorf("una %d, %s: gate open = %v, want %v", bad, when, !open, open)
			}
		}

		push(0)
		ack(bad)
		want(true, "with one PUSH sent")
		old := cli.monoMS() - 2*SessionDeadMS
		cli.lastRx.Store(old)
		cli.outstandingSince.Store(old)
		if !cli.livenessExpired(cli.monoMS()) {
			t.Errorf("una %d: no expiry with a PUSH unacknowledged for SESSION_DEAD_MS", bad)
		}
		ack(1)
		want(false, "after the acknowledgement of that PUSH")

		for sn := uint32(1); sn <= 120; sn++ {
			ack(bad + sn) // past everything sent
			push(sn)
			want(true, "after the next PUSH")
			ack(sn)
			want(true, "with that PUSH not acknowledged")
			ack(sn + 1)
			want(false, "after its acknowledgement")
		}
		push(50)
		want(false, "after a retransmission of an acknowledged PUSH")
		cleanup()
	}
}

// Each segment's una counts by itself, as in sendLedger.received.
func TestTransport103UnaOfEachSegment(t *testing.T) {
	_, cli, cleanup := loopbackPairIdle(t)
	defer cleanup()
	for _, unas := range [][]uint32{{1, 100}, {100, 1}, {0, 100, 1, 100}} {
		sh := clientShim(cli)
		sh.WriteTo(segOf(kcpCmdPush, 0, 0, []byte{1}), nil)
		if !cli.outstanding.Load() {
			t.Fatal("precondition: a PUSH sent but the gate is closed")
		}
		var b []byte
		for _, una := range unas {
			b = append(b, segOf(kcpCmdAck, 0, una, nil)...)
		}
		sh.ledger.received(b)
		cli.inboundAccepted(sh, b)
		if cli.outstanding.Load() || sh.una != 1 || sh.ledger.acked != 1 {
			t.Errorf("unas %d: gate open = %v, una %d, ledger %d; want it closed at 1",
				unas, cli.outstanding.Load(), sh.una, sh.ledger.acked)
		}
	}
}

// Before the first PUSH there is nothing to acknowledge: any una leaves the gate
// to open with that PUSH.
func TestTransport103UnaBeforeFirstPush(t *testing.T) {
	for _, bad := range []uint32{1, 100, 1 << 31, 1<<32 - 1} {
		_, cli, cleanup := loopbackPairIdle(t)
		sh := clientShim(cli)
		cli.inboundAccepted(sh, segOf(kcpCmdAck, 0, bad, nil))
		sh.WriteTo(segOf(kcpCmdPush, 0, 0, []byte{1}), nil)
		if !cli.outstanding.Load() {
			t.Errorf("una %d before the first PUSH: the gate did not open with it", bad)
		}
		cli.inboundAccepted(sh, segOf(kcpCmdAck, 0, 1, nil))
		if cli.outstanding.Load() {
			t.Errorf("una %d before the first PUSH: its acknowledgement left the gate open", bad)
		}
		cleanup()
	}
}

// sn and una are compared in serial arithmetic, so the bound holds where they wrap.
func TestTransport103UnaAcrossTheWrap(t *testing.T) {
	_, cli, cleanup := loopbackPairIdle(t)
	defer cleanup()
	sh := clientShim(cli)
	sh.una = 1<<32 - 3
	push := func(sn uint32) { sh.WriteTo(segOf(kcpCmdPush, sn, 0, []byte{1}), nil) }
	ack := func(una uint32) { cli.inboundAccepted(sh, segOf(kcpCmdAck, 0, una, nil)) }
	for _, sn := range []uint32{1<<32 - 3, 1<<32 - 2, 1<<32 - 1, 0} {
		push(sn)
	}
	ack(2)
	ack(1<<32 - 1)
	if !cli.outstanding.Load() {
		t.Fatal("una 2 with sn 0 the last sent, or una 2^32-1, closed the gate")
	}
	cli.outstanding.Store(false)
	push(1<<32 - 2)
	if cli.outstanding.Load() {
		t.Error("a retransmission of what una 2^32-1 acknowledged opened the gate")
	}
	push(0)
	if !cli.outstanding.Load() {
		t.Error("sn 0, not acknowledged, did not open the gate")
	}
	ack(1)
	if cli.outstanding.Load() {
		t.Error("una 1 acknowledges sn 0, but the gate stayed open")
	}
}

// In a live session: una 100 with only the promoting PUSH sent leaves the gate
// as the PUSHes make it.
func TestTransport103UnaPastEverythingSentLive(t *testing.T) {
	srv, cli, done := loopbackPairApp(t)
	defer done()
	conv, send := deviceSend(t, srv)
	waitFor(t, "the promoting message to be acknowledged", func() bool { return !cli.outstanding.Load() })
	seg := rawSeg(conv, kcpCmdAck, 0, 0, nil)
	seg[kcpUnaOff] = 100
	old := cli.monoMS() - 5000
	cli.lastRx.Store(old)
	send(seg)
	waitFor(t, "the datagram to count for liveness", func() bool { return cli.lastRx.Load() != old })
	time.Sleep(20 * time.Millisecond)
	cli.shim.WriteTo(pushSeg(conv+1, 1, []byte("y")), nil) // another conv: the device drops it
	if !cli.outstanding.Load() {
		t.Error("the gate did not open with the next PUSH")
	}
}
