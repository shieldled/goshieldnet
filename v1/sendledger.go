// Copyright (c) 2025-2026 BlackShield LDA
// SPDX-License-Identifier: Apache-2.0

package v1

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	kcp "github.com/xtaci/kcp-go/v5"
)

// sendQueueCap is the SEND_QUEUE_MAX enforced for a SendQueueMax field: the
// default when it is unset, and never less than the smallest padded message
// takes, so that a misconfiguration bounds a session rather than muting it.
func sendQueueCap(sendQueueMax int) int {
	if sendQueueMax <= 0 {
		return SendQueueMaxDefault
	}
	return max(sendQueueMax, appHeaderSize+minPaddedSize)
}

// maxSendSize is the largest Size sent: maxMsg, lowered so that the message with
// its header fits an empty send queue of queueCap octets (message layer 7.3).
func maxSendSize(maxMsg, queueCap int) int {
	return min(maxMsg, queueCap-appHeaderSize)
}

// sendLedger counts the octets a session has written to KCP and not yet had
// acknowledged, queued or in flight: what transport 12.5 item 3 bounds by
// SEND_QUEUE_MAX. kcp-go does not export its queue, so the count is kept from
// what passes through the session's PacketConn. It is never below what kcp-go
// holds of the octets charged: they are charged before they are written and
// released only after kcp-go has processed the datagram whose una passed them. A
// segment acknowledged out of order stays counted until una reaches it, as it
// stays in kcp-go's send window. What the application writes on Server.Primary is
// not charged: it is counted only in flight, and until a charged message queued
// behind it has left, that message is counted short by as much.
type sendLedger struct {
	mu       sync.Mutex
	unsent   int            // octets charged and not yet seen leaving
	inFlight int            // octets seen leaving and not released: the sum of lens
	lens     map[uint32]int // payload length of each PUSH sent from sn una on
	una      uint32         // the first sn not released
	next     uint32         // one past the highest sn sent
	conv     uint32         // the conv of the PUSHes sent; kcp-go ignores any other

	// acked is una as of the datagram kcp-go is processing.
	acked uint32

	room chan struct{} // signalled when octets are released

	// For handedOver: charged less unsent is how far KCP has got in sending.
	charged uint64 // octets ever charged, less those refunded
	mark    uint64 // the charged that handedOver waits for
	pushes  uint64 // PUSHes received
	ackedTo uint64 // pushes, as of the last acknowledgement sent

	// Server only: transport 12.4's dead link. kcp-go does not export its count, and
	// sends on past it.
	deadLink int            // the transmissions of a PUSH that make the link dead; 0 on the client
	xmits    map[uint32]int // transmissions of each PUSH from sn una on, since the last resume
	quiesced bool           // nothing is sent until the next datagram received
}

func newSendLedger() *sendLedger {
	return &sendLedger{lens: make(map[uint32]int), xmits: make(map[uint32]int), room: make(chan struct{}, 1)}
}

// charge counts n octets about to be written if they fit under limit.
func (l *sendLedger) charge(n, limit int) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if n > limit-l.unsent-l.inFlight {
		return false
	}
	l.unsent += n
	l.charged += uint64(n)
	return true
}

// refund takes back a charge whose write queued nothing.
func (l *sendLedger) refund(n int) {
	l.mu.Lock()
	l.unsent = max(0, l.unsent-n)
	l.charged -= uint64(n) // the latest charge: writes are serialised
	l.mark = min(l.mark, l.charged)
	l.mu.Unlock()
}

// sent records the PUSHes of an outbound datagram. A segment's sn and payload
// never change once it has been sent, so a retransmission changes nothing but the
// count of transmissions, and with the last that the link may have, the session is
// quiesced: see isQuiesced. A PUSH that the datagram kcp-go is processing acknowledges
// does not count: kcp-go can have emitted it before, and that datagram, which found the
// session live, would not resume it, nor need another come.
func (l *sendLedger) sent(b []byte) {
	l.mu.Lock()
	defer l.mu.Unlock()
	walkSegments(b, func(seg []byte) {
		if seg[4] == kcpCmdAck {
			l.ackedTo = l.pushes
		}
		if seg[4] != kcpCmdPush {
			return
		}
		sn := binary.LittleEndian.Uint32(seg[kcpSnOff:])
		if l.deadLink > 0 && int32(sn-l.acked) >= 0 {
			l.xmits[sn]++
			l.quiesced = l.quiesced || l.xmits[sn] >= l.deadLink
		}
		if _, seen := l.lens[sn]; seen || int32(sn-l.una) < 0 {
			return // sent already
		}
		n := len(seg) - KcpOverhead
		l.conv = binary.LittleEndian.Uint32(seg)
		l.lens[sn] = n
		l.inFlight += n
		l.unsent = max(0, l.unsent-n)
		if int32(sn-l.next) >= 0 {
			l.next = sn + 1
		}
	})
}

// isQuiesced reports whether the session sends nothing, and what is emitted for it is not
// recorded. Only sent, which runs in the caller of WriteTo, sets it.
func (l *sendLedger) isQuiesced() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.quiesced
}

// received notes the una of an inbound datagram that kcp-go is about to
// process, reading it as kcp-go does: it stops at the first segment of another
// conv or with an unknown cmd. A una past everything sent acknowledges nothing
// a peer can have seen: it is ignored, which also bounds processed's loop by
// what was sent.
//
// It reports whether the datagram resumes a quiesced session, as any does that gets
// here: deliver has refused what kcp-go does not accept.
func (l *sendLedger) received(b []byte) (resumed bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	ok := true
	walkSegments(b, func(seg []byte) {
		cmd := seg[4]
		if cmd == kcpCmdPush {
			l.pushes++
		}
		ok = ok && binary.LittleEndian.Uint32(seg) == l.conv && cmd >= kcpCmdPush && cmd <= kcpCmdWins
		if !ok {
			return
		}
		una := binary.LittleEndian.Uint32(seg[kcpUnaOff:])
		if int32(una-l.acked) > 0 && int32(una-l.next) <= 0 {
			l.acked = una
		}
	})
	if resumed = l.quiesced; resumed {
		l.quiesced = false
		clear(l.xmits)
	}
	return resumed
}

// processed releases what the datagrams noted by received acknowledged, now
// that kcp-go has processed them.
func (l *sendLedger) processed() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.una == l.acked {
		return
	}
	for ; l.una != l.acked; l.una++ {
		l.inFlight -= l.lens[l.una]
		delete(l.lens, l.una)
		delete(l.xmits, l.una)
	}
	select {
	case l.room <- struct{}{}:
	default:
	}
}

// idle reports whether every octet charged has been seen leaving.
func (l *sendLedger) idle() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.unsent == 0
}

// handedOver waits until KCP has sent the octets charged before the call and
// acknowledged what it had received, as far as that is known, but no longer than
// until. kcp-go's sender runs behind a write or a read, and its Close discards what
// it has not passed on. There is one call at a time.
func (l *sendLedger) handedOver(until time.Time) {
	l.mu.Lock()
	l.mark = l.charged
	owed := l.pushes
	l.mu.Unlock()
	for {
		l.mu.Lock()
		done := l.charged-uint64(l.unsent) >= l.mark && l.ackedTo >= owed
		l.mu.Unlock()
		if done || !time.Now().Before(until) {
			return
		}
		time.Sleep(time.Millisecond)
	}
}

// write writes b on sess, the session over this shim, waiting up to
// SendBlockedMS, and no longer than ctx, for it to fit a send queue of limit
// octets and for kcp-go's window. It returns ErrSendQueueFull when that time
// passes (transport 12.5: an error to the caller, never a silent drop), joined
// with ctx's error when ctx ended first. The caller serialises writes: the
// deadline is session state, and the message numbering needs it.
func (c *sessionConn) write(ctx context.Context, sess *kcp.UDPSession, b []byte, limit int) (int, error) {
	until := time.Now().Add(msDur(SendBlockedMS))
	byCtx := false
	if dl, ok := ctx.Deadline(); ok && dl.Before(until) {
		until, byCtx = dl, true
	}
	timeout := time.NewTimer(time.Until(until))
	defer timeout.Stop()
	for !c.ledger.charge(len(b), limit) {
		select {
		case <-c.ledger.room:
		case <-timeout.C:
			return 0, sendRefused(ctx, byCtx)
		case <-ctx.Done():
			return 0, sendRefused(ctx, byCtx)
		case <-c.closed:
			return 0, io.ErrClosedPipe // what kcp-go's Write returns
		}
	}
	// KCP queues nothing of an empty write, so nothing would close the gate again.
	if c.onCharge != nil && len(b) > 0 {
		c.onCharge(c)
	}
	sess.SetWriteDeadline(until)
	disarm := cancelWrite(ctx, sess)
	n, err := sess.Write(b)
	disarm()
	sess.SetWriteDeadline(time.Time{})
	if err != nil {
		c.ledger.refund(len(b)) // kcp-go queues all of a write or none of it
	}
	// kcp-go wraps its timeout in pkg/errors; a type assertion never matches.
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return n, sendRefused(ctx, byCtx)
	}
	return n, err
}

// cancelWrite makes a Write on sess time out when ctx is cancelled. The caller
// calls disarm after the Write; once it returns, sess's write deadline is the
// caller's again.
func cancelWrite(ctx context.Context, sess *kcp.UDPSession) (disarm func()) {
	if ctx.Done() == nil {
		return func() {}
	}
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(done)
		if testHookSendCancel != nil {
			testHookSendCancel()
		}
		sess.SetWriteDeadline(time.Unix(1, 0))
	})
	return func() {
		if !stop() {
			<-done // or its deadline could fall on the next write
		}
	}
}

// sendRefused is the error of a send whose wait for room ended. byCtx is whether
// ctx's deadline was the limit of that wait: its Err may lag behind it.
func sendRefused(ctx context.Context, byCtx bool) error {
	err := ctx.Err()
	if err == nil && byCtx {
		err = context.DeadlineExceeded
	}
	if err == nil {
		return ErrSendQueueFull
	}
	return fmt.Errorf("%w: %w", ErrSendQueueFull, err)
}

// testHookSendCancel, when set by a test, runs when a context's end is about to
// time out a write.
var testHookSendCancel func()
