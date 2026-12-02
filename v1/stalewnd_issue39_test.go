// Copyright (c) 2025-2026 BlackShield LDA
// SPDX-License-Identifier: Apache-2.0

package v1

import (
	"bytes"
	"encoding/binary"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Issue #39: the window of a datagram that a newer one has overtaken does not reach
// kcp-go.

// reorderConn is a socket whose envelope writes a hook may keep back: it returns
// whether to write one now.
type reorderConn struct {
	net.PacketConn
	mu   sync.Mutex
	hook func(env []byte, to net.Addr) bool
}

func (l *reorderConn) WriteTo(p []byte, a net.Addr) (int, error) {
	if classifyDatagram(RoleClient, p) == ClassEnvelope {
		l.mu.Lock()
		hook := l.hook
		l.mu.Unlock()
		if hook != nil && !hook(append([]byte(nil), p...), a) {
			return len(p), nil
		}
	}
	return l.PacketConn.WriteTo(p, a)
}

func (l *reorderConn) set(hook func(env []byte, to net.Addr) bool) {
	l.mu.Lock()
	l.hook = hook
	l.mu.Unlock()
}

// stalePath is an established pair with one end sending and the other, whose socket
// is late, receiving. base is the una with which the receiver starts.
type stalePath struct {
	cli     *Client
	sender  *sessionConn
	send    func() error
	recv    func() error
	late    *reorderConn
	key     []byte // of the receiver's datagrams
	fromCli bool   // the receiver is the client
	base    uint32
}

func newStalePath(t *testing.T, toDevice bool) *stalePath {
	t.Helper()
	p := &stalePath{late: &reorderConn{}, fromCli: !toDevice}
	srv, cli, cleanup := loopbackPairConf(t, func(pc net.PacketConn) net.PacketConn {
		if !toDevice {
			return pc
		}
		p.late.PacketConn = pc
		return p.late
	}, nil)
	t.Cleanup(cleanup)
	if !toDevice {
		testHookBeforeFirstWrite = func() {
			p.late.PacketConn = cli.shim.real
			cli.shim.real = p.late
		}
	}
	err := cli.TakeControlApp(CmdPing, nil)
	testHookBeforeFirstWrite = nil
	if err != nil {
		t.Fatalf("admission: %v", err)
	}
	if _, _, err := srv.RecvApp(); err != nil {
		t.Fatalf("the promoting message: %v", err)
	}
	waitLedgerEmpty(t, cli)
	p.cli = cli
	msg := make([]byte, 1320) // a segment
	if toDevice {
		p.sender, p.key, p.base = cli.shim, serverShim(srv).key, 1
		p.send = func() error { return cli.SendApp(CmdPing, msg) }
		p.recv = func() error { _, _, err := srv.RecvApp(); return err }
	} else {
		p.sender, p.key = serverShim(srv), cli.shim.key
		p.send = func() error { return srv.SendApp(CmdPing, msg) }
		p.recv = func() error { _, _, err := cli.RecvApp(); return err }
	}
	p.key = append([]byte(nil), p.key...)
	return p
}

// run fills the receiver's queue, has the sender queue more messages, delivers two
// acknowledgements late if reorder is set, and has the receiver read everything,
// with the datagram of its first window update lost if lose is set.
func (p *stalePath) run(t *testing.T, queued int, reorder, lose bool) {
	t.Helper()
	const W = 8 // DefaultKCPTuning.RcvWnd
	type dgram struct {
		env []byte
		to  net.Addr
	}
	var (
		mu   sync.Mutex
		una  = p.base // the highest the receiver has sent
		want = map[uint32]bool{p.base + W - 4: reorder, p.base + W - 3: reorder}
		held []dgram
		drop bool
		lost int
		win  replayWindow
	)
	p.late.set(func(env []byte, to net.Addr) bool {
		mu.Lock()
		defer mu.Unlock()
		pt, _, ok := win.open(p.key, p.fromCli, env)
		if !ok {
			t.Error("a datagram that does not open")
			return true
		}
		u := binary.LittleEndian.Uint32(pt[kcpUnaOff:])
		una = max(una, u)
		wins := false
		walkSegments(pt, func(seg []byte) { wins = wins || seg[4] == kcpCmdWins })
		switch {
		case wins && drop:
			drop = false
			lost++
			return false
		case want[u]:
			delete(want, u)
			held = append(held, dgram{env, to})
			return false
		}
		return true
	})
	seen := func(u uint32) func() bool {
		return func() bool {
			mu.Lock()
			defer mu.Unlock()
			return una >= u
		}
	}
	send := func() {
		if err := p.send(); err != nil {
			t.Fatal(err)
		}
	}
	for i := uint32(1); i <= W; i++ { // the last ones are acknowledged one by one
		send()
		if i >= W-5 {
			waitFor(t, "an acknowledgement", seen(p.base+i))
		}
	}
	time.Sleep(100 * time.Millisecond) // the window is closed
	for range queued {
		send()
	}
	release := func(i int) {
		if reorder {
			mu.Lock()
			d := held[i]
			mu.Unlock()
			p.late.PacketConn.WriteTo(d.env, d.to)
		}
		time.Sleep(100 * time.Millisecond) // what that lets out is acknowledged
	}
	mu.Lock()
	n := len(held)
	drop = lose
	mu.Unlock()
	if reorder && n != 2 {
		t.Fatalf("setup: %d acknowledgements held", n)
	}
	before := p.sender.ledger.sentSegments()
	release(0)
	release(1)
	if n := p.sender.ledger.sentSegments(); n != before {
		t.Errorf("%d segments sent past a window that the receiver has closed", n-before)
	}
	var got atomic.Int64
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range W + queued {
			if p.recv() != nil {
				return
			}
			got.Add(1)
		}
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
	}
	if n := got.Load(); n != int64(W+queued) {
		t.Fatalf("%d of %d messages delivered; SessionDead %v", n, W+queued, p.cli.SessionDead())
	}
	if mu.Lock(); lose && lost != 1 {
		t.Errorf("setup: %d window updates lost", lost)
	}
	mu.Unlock()
}

// Claims 1, 2, 4 and 5.
func TestIssue39StreamSurvivesLateAcks(t *testing.T) {
	for _, tc := range []struct {
		name                    string
		toDevice, reorder, lose bool
	}{
		{"to the device", true, true, true},
		{"to the controller", false, true, true},
		{"to the device, late acknowledgements only", true, true, false},
		{"to the controller, late acknowledgements only", false, true, false},
		{"to the device, lost update only", true, false, true},
		{"to the controller, lost update only", false, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			newStalePath(t, tc.toDevice).run(t, 10, tc.reorder, tc.lose)
		})
	}
}

// Claim 3: with no more queued than the first late acknowledgement would let out,
// the client learns that all of it was acknowledged, and is not declared dead when
// idle.
func TestIssue39IdleClientAfterLateAcks(t *testing.T) {
	p := newStalePath(t, true)
	p.run(t, 4, true, true)
	waitLedgerEmpty(t, p.cli)
	old := p.cli.monoMS() - 2*SessionDeadMS
	p.cli.lastRx.Store(old)
	p.cli.outstandingSince.Store(old)
	time.Sleep(700 * time.Millisecond)
	if p.cli.dying.Load() || p.cli.SessionDead() {
		t.Error("the idle client was declared dead")
	}
}

// wndSeg is one segment with the window given.
func wndSeg(cmd byte, sn, una uint32, wnd uint16, payload string) []byte {
	b := segOf(cmd, sn, una, []byte(payload))
	b[kcpFrgOff] = 7
	binary.LittleEndian.PutUint16(b[kcpWndOff:], wnd)
	return b
}

// Claims 6 to 8: what kcp-go is given of a datagram. wnd lists the windows of its
// segments; the rest, but for frg, is as received.
func TestIssue39WindowsGivenToKCP(t *testing.T) {
	const ack, push, wask, wins = kcpCmdAck, kcpCmdPush, byte(83), kcpCmdWins
	type dgram struct {
		seq  uint64
		b    []byte
		want []uint16
	}
	one := func(seq uint64, una uint32, wnd, want uint16) dgram {
		return dgram{seq, wndSeg(ack, 0, una, wnd, ""), []uint16{want}}
	}
	join := func(segs ...[]byte) []byte { return bytes.Join(segs, nil) }
	for name, ds := range map[string][]dgram{
		"closed newer stays closed":  {one(5, 8, 0, 0), one(3, 4, 4, 0), one(4, 5, 3, 0)},
		"open newer stays open":      {one(5, 8, 6, 6), one(4, 8, 0, 6)},
		"closed after a reopening":   {one(1, 0, 8, 8), one(2, 8, 0, 0), one(4, 8, 8, 8), one(3, 8, 2, 8), one(5, 16, 0, 0), one(2, 8, 5, 0)},
		"same una, lowered":          {one(1, 8, 8, 8), one(3, 8, 2, 2), one(2, 8, 8, 2)},
		"lowered below the old edge": {one(1, 0, 64, 64), one(2, 8, 4, 4), one(3, 9, 0, 0), one(4, 9, 1, 1)},
		"raised":                     {one(1, 0, 8, 8), one(2, 1, 500, 500)},
		"wrap of una":                {one(1, 0xFFFFFFFE, 8, 8), one(3, 2, 0, 0), one(2, 0xFFFFFFFF, 7, 0), one(4, 5, 8, 8)},
		"una far back in order":      {one(1, 1<<31, 8, 8), one(2, 0, 3, 3)},
		"window that wraps at 65536": {one(1, 0, 4464, 4464), one(2, 4464, 0, 0), one(3, 5000, 65535, 65535), one(5, 9000, 10, 10), one(4, 6000, 64000, 10)},
		"large numbers":              {one(1<<40, 0, 8, 8), one(1<<40-200, 0, 5, 8), one(1<<40+1, 0, 5, 5)},
		"the first may be any":       {one(300, 7, 3, 3), one(1, 0, 8, 3)},
		"overtaken by several":       {one(1, 0, 8, 8), one(9, 8, 1, 1), one(8, 7, 2, 1), one(7, 6, 3, 1), one(10, 9, 2, 2), one(6, 5, 4, 2)},
		"each kind of segment": {
			{2, wndSeg(push, 0, 4, 2, "new"), []uint16{2}},
			{1, join(wndSeg(ack, 3, 1, 5, ""), wndSeg(wask, 0, 1, 5, ""), wndSeg(wins, 0, 1, 5, ""), wndSeg(push, 1, 1, 5, "old")), []uint16{2, 2, 2, 2}},
		},
		"the last segment of a datagram counts": {
			{2, join(wndSeg(ack, 1, 4, 6, ""), wndSeg(ack, 2, 4, 1, "")), []uint16{6, 1}},
			{1, join(wndSeg(ack, 1, 4, 9, ""), wndSeg(ack, 2, 4, 9, "")), []uint16{1, 1}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			c := newSessionConn(newMockConn(), &net.UDPAddr{}, bytes.Repeat([]byte{0x11}, 32), true, segConv, 8)
			for i, d := range ds {
				in := append([]byte(nil), d.b...)
				if !c.deliver(d.seq, d.b) {
					t.Fatalf("datagram %d dropped", i)
				}
				if !bytes.Equal(d.b, in) {
					t.Errorf("datagram %d: the caller's buffer was changed", i)
				}
				k, off := 0, 0
				walkSegments(in, func(seg []byte) {
					in[off+kcpFrgOff] = 0
					binary.LittleEndian.PutUint16(in[off+kcpWndOff:], d.want[k])
					off += len(seg)
					k++
				})
				if got := <-c.inbound; !bytes.Equal(got, in) {
					t.Errorf("datagram %d:\n got %x\nwant %x", i, got, in)
				}
			}
		})
	}
}

// The window remembered is that of a datagram that reaches KCP: one that is not
// well formed sets none.
func TestIssue39MalformedDatagramSetsNoWindow(t *testing.T) {
	c := newSessionConn(newMockConn(), &net.UDPAddr{}, bytes.Repeat([]byte{0x11}, 32), true, segConv, 8)
	c.deliver(1, wndSeg(kcpCmdAck, 0, 0, 8, ""))
	if c.deliver(5, append(wndSeg(kcpCmdAck, 0, 0, 0, ""), 1)) {
		t.Fatal("a malformed datagram was delivered")
	}
	c.deliver(2, wndSeg(kcpCmdAck, 0, 0, 6, ""))
	<-c.inbound
	if got := binary.LittleEndian.Uint16((<-c.inbound)[kcpWndOff:]); got != 6 {
		t.Errorf("window %d, want 6", got)
	}
}

// Both ends give deliver the number that the peer sent the datagram under.
func TestIssue39EndsPassTheSequenceNumber(t *testing.T) {
	srv, cli, cleanup := loopbackPairApp(t)
	defer cleanup()
	if _, _, err := srv.RecvApp(); err != nil {
		t.Fatal(err)
	}
	for range 5 {
		if err := cli.SendApp(CmdPing, nil); err != nil {
			t.Fatal(err)
		}
		if _, _, err := srv.RecvApp(); err != nil {
			t.Fatal(err)
		}
		if err := srv.SendApp(CmdPing, nil); err != nil {
			t.Fatal(err)
		}
		if _, _, err := cli.RecvApp(); err != nil {
			t.Fatal(err)
		}
	}
	waitLedgerEmpty(t, cli)
	time.Sleep(100 * time.Millisecond)
	sh := serverShim(srv)
	srv.dev.rec.Lock() // deliver runs under it
	got := sh.wndSeq
	srv.dev.rec.Unlock()
	if want := numbered(cli.shim); got != want {
		t.Errorf("the device has the window of datagram %d, the client has sent %d", got, want)
	}
	csh, want := cli.shim, numbered(sh)
	cli.EndSession() // ends the read loop
	if got := csh.wndSeq; got != want {
		t.Errorf("the client has the window of datagram %d, the device has sent %d", got, want)
	}
}

// So does the promotion, for the datagram that promotes.
func TestIssue39PromotionPassesTheSequenceNumber(t *testing.T) {
	dev, _ := testDevice()
	mock := newMockConn()
	defer mock.Close()
	srv := NewServer(dev, mock)
	defer srv.Close()
	addr := &net.UDPAddr{IP: net.IPv4(192, 168, 4, 2), Port: 5000}
	keys := readmit(t, srv, mock, addr, 0xA1)
	env, err := Seal(keys.KKcpC2S, true, 7, pushSeg(0x11223344, 0, []byte("x")))
	if err != nil {
		t.Fatal(err)
	}
	srv.handlePacket(env, addr)
	if sh := serverShim(srv); sh.wndSeq != 7 {
		t.Errorf("the device has the window of datagram %d, want 7", sh.wndSeq)
	}
}
