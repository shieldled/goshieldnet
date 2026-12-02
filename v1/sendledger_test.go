// Copyright (c) 2025-2026 BlackShield LDA
// SPDX-License-Identifier: Apache-2.0

package v1

import (
	"encoding/binary"
	"net"
	"testing"
	"time"

	kcp "github.com/xtaci/kcp-go/v5"
)

// Issue #7: the count of octets written and not yet acknowledged.

const ledgerConv = 7

// queued is the count itself.
func (l *sendLedger) queued() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.unsent + l.inFlight
}

// segAt is one KCP segment with n payload octets.
func segAt(conv uint32, cmd byte, sn, una uint32, n int) []byte {
	b := make([]byte, KcpOverhead+n)
	binary.LittleEndian.PutUint32(b, conv)
	b[4] = cmd
	binary.LittleEndian.PutUint32(b[kcpSnOff:], sn)
	binary.LittleEndian.PutUint32(b[kcpUnaOff:], una)
	binary.LittleEndian.PutUint32(b[kcpLenOff:], uint32(n))
	return b
}

const ackCmd = kcpCmdPush + 1

// threeSent is a ledger with 300 octets charged and sent as sn first..first+2.
func threeSent(t *testing.T, first uint32) *sendLedger {
	t.Helper()
	l := newSendLedger()
	l.una, l.next, l.acked = first, first, first
	if !l.charge(300, 1000) {
		t.Fatal("300 octets refused by an empty ledger")
	}
	for i := uint32(0); i < 3; i++ {
		l.sent(segAt(ledgerConv, kcpCmdPush, first+i, 0, 100))
	}
	return l
}

func ack(l *sendLedger, b []byte) int {
	l.received(b)
	l.processed()
	return l.queued()
}

func TestIssue7LedgerReleasesWhatIsAcknowledged(t *testing.T) {
	for _, first := range []uint32{0, 1 << 31, ^uint32(0) - 1} { // the last wraps
		l := threeSent(t, first)
		if got := ack(l, segAt(ledgerConv, ackCmd, first+1, first+2, 0)); got != 100 {
			t.Errorf("first sn %d: %d octets queued after two of three segments, want 100", first, got)
		}
		if got := ack(l, segAt(ledgerConv, ackCmd, first+2, first+3, 0)); got != 0 {
			t.Errorf("first sn %d: %d octets queued after all, want 0", first, got)
		}
		if len(l.lens) != 0 {
			t.Errorf("first sn %d: %d lengths kept", first, len(l.lens))
		}
	}
}

// Nothing is released for what kcp-go does not accept as an acknowledgement.
func TestIssue7LedgerIgnoresWhatKcpGoIgnores(t *testing.T) {
	good := segAt(ledgerConv, ackCmd, 2, 3, 0)
	for name, b := range map[string][]byte{
		"una past everything sent": segAt(ledgerConv, ackCmd, 0, 4, 0),
		"una far behind":           segAt(ledgerConv, ackCmd, 0, 1<<31+1, 0),
		"another conv":             segAt(ledgerConv+1, ackCmd, 2, 3, 0),
		"cmd below PUSH":           segAt(ledgerConv, kcpCmdPush-1, 2, 3, 0),
		"cmd above WINS":           segAt(ledgerConv, kcpCmdWins+1, 2, 3, 0),
		"after another conv":       append(segAt(ledgerConv+1, ackCmd, 0, 0, 0), good...),
		"after an unknown cmd":     append(segAt(ledgerConv, kcpCmdWins+1, 0, 0, 0), good...),
	} {
		if got := ack(threeSent(t, 0), b); got != 300 {
			t.Errorf("%s: %d octets queued, want 300", name, got)
		}
	}
	// The same acknowledgement, on every cmd kcp-go accepts, counts.
	for cmd := byte(kcpCmdPush); cmd <= kcpCmdWins; cmd++ {
		if got := ack(threeSent(t, 0), segAt(ledgerConv, cmd, 2, 3, 0)); got != 0 {
			t.Errorf("cmd %d: %d octets queued, want 0", cmd, got)
		}
	}
	// And one in a datagram's second segment, or behind an older una.
	if got := ack(threeSent(t, 0), append(segAt(ledgerConv, ackCmd, 0, 1, 0), good...)); got != 0 {
		t.Errorf("second segment: %d octets queued, want 0", got)
	}
	l := threeSent(t, 0)
	ack(l, good)
	if got := ack(l, segAt(ledgerConv, ackCmd, 0, 1, 0)); got != 0 {
		t.Errorf("an older una: %d octets queued, want 0", got)
	}
	if l.una != 3 {
		t.Errorf("an older una moved the count back to sn %d, want 3", l.una)
	}
}

// A retransmission is not counted again, before or after its acknowledgement.
func TestIssue7LedgerCountsARetransmissionOnce(t *testing.T) {
	l := threeSent(t, 0)
	l.sent(segAt(ledgerConv, kcpCmdPush, 1, 0, 100))
	if got := ack(l, segAt(ledgerConv, ackCmd, 1, 2, 0)); got != 100 {
		t.Errorf("%d octets queued, want 100", got)
	}
	l.sent(segAt(ledgerConv, kcpCmdPush, 1, 0, 100))
	if len(l.lens) != 1 {
		t.Errorf("%d lengths kept, want 1: an acknowledged segment was recorded again", len(l.lens))
	}
}

// The window of a segment whose first sending was lost before the socket still
// opens: kcp-go drops a datagram its sender queue has no room for.
func TestIssue7LedgerAcceptsSegmentsOutOfOrder(t *testing.T) {
	for _, first := range []uint32{0, ^uint32(0) - 1} { // the last wraps
		l := newSendLedger()
		l.una, l.next, l.acked = first, first, first
		l.charge(300, 1000)
		for _, sn := range []uint32{2, 0, 1} {
			l.sent(segAt(ledgerConv, kcpCmdPush, first+sn, 0, 100))
		}
		if got := ack(l, segAt(ledgerConv, ackCmd, first+2, first+3, 0)); got != 0 {
			t.Errorf("first sn %d: %d octets queued, want 0", first, got)
		}
	}
}

// Only PUSH segments are data.
func TestIssue7LedgerIgnoresControlSegmentsSent(t *testing.T) {
	l := threeSent(t, 0)
	l.sent(segAt(ledgerConv, ackCmd, 9, 0, 0))
	if l.next != 3 {
		t.Errorf("next = %d after an ACK sent, want 3", l.next)
	}
}

func TestIssue7LedgerChargesUpToTheLimit(t *testing.T) {
	l := newSendLedger()
	if !l.charge(60, 100) || !l.charge(40, 100) {
		t.Error("what fits exactly was refused")
	}
	if l.charge(1, 100) {
		t.Error("one octet past the limit was accepted")
	}
	l.refund(1)
	if !l.charge(1, 100) {
		t.Error("a refunded octet was refused")
	}
}

// What was never charged, a write on Server.Primary, is counted while it is in
// flight and takes neither counter below zero, a refund included.
func TestIssue7LedgerCountsWhatWasNotCharged(t *testing.T) {
	l := newSendLedger()
	l.charge(40, 1000)
	l.sent(segAt(ledgerConv, kcpCmdPush, 0, 0, 100)) // 60 of it not charged
	if got := l.queued(); got != 100 {
		t.Errorf("%d octets queued, want the 100 in flight", got)
	}
	l.refund(40)
	if got := l.queued(); got != 100 {
		t.Errorf("%d octets queued after the refund, want the 100 in flight", got)
	}
	if got := ack(l, segAt(ledgerConv, ackCmd, 0, 1, 0)); got != 0 {
		t.Errorf("%d octets queued once acknowledged, want 0", got)
	}
}

// The octets stay charged while kcp-go processes the datagram that acknowledges
// them, and are released when it asks for the next one.
func TestIssue7OctetsAreReleasedOnlyOnceKcpGoHasProcessedTheAck(t *testing.T) {
	c := newSessionConn(newMockConn(), &net.UDPAddr{IP: net.IPv4(192, 168, 4, 2), Port: 5000}, make([]byte, 32), false, ledgerConv, 8)
	c.ledger.charge(100, 1000)
	if _, err := c.WriteTo(segAt(ledgerConv, kcpCmdPush, 0, 0, 100), nil); err != nil {
		t.Fatal(err)
	}
	c.deliver(1, segAt(ledgerConv, ackCmd, 0, 1, 0))
	buf := make([]byte, WireMTU)
	if _, _, err := c.ReadFrom(buf); err != nil {
		t.Fatal(err)
	}
	if c.ledger.queued() != 100 {
		t.Errorf("%d octets queued while the acknowledgement is being processed, want 100", c.ledger.queued())
	}
	c.Close()
	if _, _, err := c.ReadFrom(buf); err == nil {
		t.Fatal("ReadFrom on a closed shim succeeded")
	}
	if c.ledger.queued() != 0 {
		t.Errorf("%d octets queued once it was processed, want 0", c.ledger.queued())
	}
}

// kcp-go must not find a way past ReadFrom and WriteTo on the shim.
func TestIssue7ShimOffersKcpGoNoOtherPath(t *testing.T) {
	var c any = &sessionConn{}
	if _, ok := c.(kcp.PacketPusher); ok {
		t.Error("the shim is a kcp.PacketPusher: kcp-go would not call ReadFrom")
	}
	if _, ok := c.(interface {
		WriteMsgUDP(b, oob []byte, addr *net.UDPAddr) (n, oobn int, err error)
	}); ok {
		t.Error("the shim has WriteMsgUDP: kcp-go would not call WriteTo")
	}
	if _, ok := c.(interface {
		ReadMsgUDP(b, oob []byte) (n, oobn, flags int, addr *net.UDPAddr, err error)
	}); ok {
		t.Error("the shim has ReadMsgUDP: kcp-go would batch on the raw socket")
	}
}

func init() {
	queuesEmpty = func(srv *Server, cli *Client) bool {
		return srv.primary.shim.ledger.queued() == 0 && cli.shim.ledger.queued() == 0
	}
}

// The promoting message is charged when it is written, not only once it leaves:
// with a device that does not read, its last segments stay in kcp-go's queue.
func TestIssue7PromotingMessageIsCharged(t *testing.T) {
	_, cli, cleanup := loopbackPairIdle(t)
	defer cleanup()
	if err := cli.TakeControlApp(CmdPing, make([]byte, 32732)); err != nil {
		t.Fatal(err)
	}
	const mss = internalMTU - KcpOverhead
	want := 32732 + frameOverhead - DefaultKCPTuning.RcvWnd*mss // what one receive window leaves
	var got int
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if got = cli.shim.ledger.queued(); got == want {
			return
		}
	}
	t.Errorf("%d octets queued, want %d", got, want)
}

// Everything written is charged once and released once: both counts return to
// exactly zero.
func TestIssue7CountsReturnToZero(t *testing.T) {
	srv, cli, _ := capPair(t, 0)
	for _, n := range []int{0, 1, 1320, 1321, 5000, 32732} {
		if err := srv.SendApp(CmdPing, make([]byte, n)); err != nil {
			t.Fatal(err)
		}
		if err := cli.SendApp(CmdPing, make([]byte, n)); err != nil {
			t.Fatal(err)
		}
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		s, c := srv.primary.shim.ledger.queued(), cli.shim.ledger.queued()
		if s == 0 && c == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("server count %d, client count %d, want 0", s, c)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// A write that kcp-go's window refuses is not left charged.
func TestIssue7RefusedWriteIsNotCharged(t *testing.T) {
	srv, _, dc := capPair(t, 0)
	dc.deaf.Store(true)
	got := acceptedBeforeFull(t, 100, frameOverhead, func(p []byte) error { return srv.SendApp(CmdPing, p) })
	if got > SendQueueMaxDefault/2 {
		t.Fatalf("accepted %d octets: the window did not refuse", got)
	}
	if q := srv.primary.shim.ledger.queued(); q != got {
		t.Errorf("%d octets charged, %d accepted", q, got)
	}
}
