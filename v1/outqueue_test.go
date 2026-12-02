// Copyright (c) 2025-2026 BlackShield LDA
// SPDX-License-Identifier: Apache-2.0

package v1

import (
	"bytes"
	"encoding/binary"
	"math"
	"net"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// The queue between kcp-go and the socket (sessionConn.out).

// gatedShim is a server's shim over a gateConn that writes nowhere.
func gatedShim() (*sessionConn, *gateConn, []byte) {
	g := newGateConn(newMockConn())
	key := bytes.Repeat([]byte{0x11}, 32)
	return newSessionConn(g, &net.UDPAddr{}, append([]byte(nil), key...), false, segConv, 8), g, key
}

// queued is how many datagrams wait for the socket, and whether drain runs.
func queued(c *sessionConn) (int, bool) {
	c.kmu.Lock()
	defer c.kmu.Unlock()
	return len(c.out), c.draining
}

func mustWriteTo(t *testing.T, c *sessionConn, b []byte) {
	t.Helper()
	if n, err := c.WriteTo(b, nil); n != len(b) || err != nil {
		t.Fatalf("WriteTo = %d, %v; want %d, nil", n, err, len(b))
	}
}

// Datagrams leave in the order of their sequence numbers, one write at a time,
// and hold what WriteTo was given: kcp-go uses its buffer again.
func TestOutQueueKeepsTheOrder(t *testing.T) {
	c, g, key := gatedShim()
	var writing, most atomic.Int32
	g.onWrite = func([]byte) {
		most.Store(max(most.Load(), writing.Add(1)))
		runtime.Gosched()
		writing.Add(-1)
	}
	const n = 1000
	buf := segOf(kcpCmdPush, 0, 0, []byte{0})
	for i := range uint32(n) {
		binary.LittleEndian.PutUint32(buf[kcpSnOff:], i)
		mustWriteTo(t, c, buf)
		if i%100 == 0 {
			waitFor(t, "room", func() bool { q, _ := queued(c); return q == 0 })
		}
	}
	waitFor(t, "every write", func() bool { return g.writes() == n })
	for i, env := range g.wrote {
		pt, err := Open(key, false, uint64(i)+1, env)
		if err != nil || seqOf(env) != uint64(i)+1 {
			t.Fatalf("write %d: seq %d, %v", i, seqOf(env), err)
		}
		if sn := binary.LittleEndian.Uint32(pt[kcpSnOff:]); sn != uint32(i) {
			t.Fatalf("write %d carries sn %d", i, sn)
		}
	}
	if most.Load() != 1 {
		t.Fatalf("%d writes of one session at once", most.Load())
	}
}

// A full queue drops what is newest, WriteTo reports success and does not wait,
// and the dropped datagram's sequence number is not used again.
func TestOutQueueFullDropsTheNewest(t *testing.T) {
	c, g, key := gatedShim()
	g.shut()
	mustWriteTo(t, c, segOf(kcpCmdPush, 0, 0, []byte{0}))
	waitFor(t, "a blocked write", func() bool { return g.writes() == 1 })
	for i := 1; i <= c.outMax; i++ {
		mustWriteTo(t, c, segOf(kcpCmdPush, uint32(i), 0, []byte{0}))
	}
	if q, _ := queued(c); q != c.outMax {
		t.Fatalf("%d queued, want %d", q, c.outMax)
	}
	for range 10 {
		mustWriteTo(t, c, segOf(kcpCmdPush, 1000, 0, []byte{0}))
	}
	if q, _ := queued(c); q != c.outMax {
		t.Fatalf("%d queued past the limit of %d", q, c.outMax)
	}
	g.open()
	waitFor(t, "the queue to empty", func() bool { q, d := queued(c); return q == 0 && !d })
	mustWriteTo(t, c, segOf(kcpCmdPush, 2000, 0, []byte{0}))
	waitFor(t, "the last write", func() bool { return g.writes() == c.outMax+2 })
	for i, env := range g.wrote[:c.outMax+1] {
		if seqOf(env) != uint64(i)+1 {
			t.Fatalf("write %d has seq %d", i, seqOf(env))
		}
	}
	last := g.wrote[c.outMax+1]
	if want := uint64(c.outMax) + 1 + 10 + 1; seqOf(last) != want {
		t.Fatalf("after 10 drops: seq %d, want %d", seqOf(last), want)
	}
	if _, err := Open(key, false, seqOf(last), last); err != nil {
		t.Fatal(err)
	}
}

// What a datagram is accounted as is recorded before it can be answered, also
// for one that the full queue drops: to KCP it has been sent.
func TestOutQueueAccountsBeforeTheWrite(t *testing.T) {
	c, g, _ := gatedShim()
	var pushes, early atomic.Int32
	c.onPush = func() { // the last of what WriteTo records
		time.Sleep(20 * time.Millisecond)
		if q, d := queued(c); q != 0 || d || g.writes() != int(pushes.Load()) {
			early.Add(1)
		}
		pushes.Add(1)
	}
	inFlight := func() int {
		c.ledger.mu.Lock()
		defer c.ledger.mu.Unlock()
		return c.ledger.inFlight
	}
	g.onWrite = func([]byte) {
		if inFlight() == 0 {
			early.Add(1)
		}
	}
	for i := range 3 {
		mustWriteTo(t, c, segOf(kcpCmdPush, uint32(i), 0, []byte{1}))
		waitFor(t, "the write", func() bool { _, d := queued(c); return g.writes() == i+1 && !d })
	}
	if early.Load() != 0 {
		t.Fatal("a datagram was queued or written before it was recorded")
	}

	c.onPush = nil
	c.ledger.mu.Lock() // holds WriteTo where it records the datagram
	done := start(func() { mustWriteTo(t, c, segOf(kcpCmdPush, 3, 0, []byte{1})) })
	time.Sleep(20 * time.Millisecond)
	if q, d := queued(c); q != 0 || d || g.writes() != 3 {
		t.Error("a datagram was queued before the ledger knew of it")
	}
	c.ledger.mu.Unlock()
	waitDone(t, "WriteTo", done)
	waitFor(t, "the write", func() bool { _, d := queued(c); return g.writes() == 4 && !d })

	c.onPush = func() { pushes.Add(1) }
	g.shut()
	for i := range c.outMax + 2 {
		mustWriteTo(t, c, segOf(kcpCmdPush, uint32(3+i), 0, []byte{1}))
	}
	if n, want := inFlight(), 3+c.outMax+2; n != want {
		t.Errorf("%d octets in flight with the queue full, want %d", n, want)
	}
	if n, want := int(pushes.Load()), 3+c.outMax+2; n != want {
		t.Errorf("%d PUSHes recorded, want %d", n, want)
	}
	g.open()
}

// wipe discards the queue, and a datagram recorded before it is not queued after it.
func TestOutQueueWipe(t *testing.T) {
	c, g, _ := gatedShim()
	g.shut()
	for i := range uint32(50) {
		mustWriteTo(t, c, segOf(kcpCmdPush, i, 0, []byte{0}))
	}
	waitFor(t, "a blocked write", func() bool { return g.writes() == 1 })
	c.wipe()
	if c.kmu.Lock(); c.out != nil {
		t.Error("wipe left the queue in memory")
	}
	c.kmu.Unlock()
	g.open()
	waitFor(t, "drain to end", func() bool { _, d := queued(c); return !d })
	if n := g.writes(); n != 1 {
		t.Errorf("%d datagrams written after the wipe", n-1)
	}

	c, g, _ = gatedShim()
	c.onPush = c.wipe // between the check of the key and the queue
	mustWriteTo(t, c, segOf(kcpCmdPush, 0, 0, []byte{0}))
	time.Sleep(50 * time.Millisecond)
	if n := g.writes(); n != 0 {
		t.Error("a datagram was written after the wipe")
	}
}

// A datagram that the socket refuses is lost, and those behind it are written.
func TestOutQueueSocketError(t *testing.T) {
	fc := &flakyConn{mockConn: newMockConn(), fail: make(chan struct{}, 1)}
	c := newSessionConn(fc, &net.UDPAddr{}, make([]byte, 32), false, segConv, 8)
	fc.fail <- struct{}{}
	for i := range uint32(3) {
		mustWriteTo(t, c, segOf(kcpCmdPush, i, 0, []byte{0}))
	}
	waitFor(t, "drain to end", func() bool { q, d := queued(c); return q == 0 && !d })
	if n := fc.count(); n != 2 {
		t.Fatalf("%d datagrams written of the 2 not refused", n)
	}
}

// The last sequence number is used once, and the wrap is reported to kcp-go.
func TestOutQueueSeqExhausted(t *testing.T) {
	c, g, key := gatedShim()
	c.seq.next.Store(math.MaxUint64)
	mustWriteTo(t, c, segOf(kcpCmdPush, 0, 0, []byte{0}))
	if _, err := c.WriteTo(segOf(kcpCmdPush, 1, 0, []byte{0}), nil); err != errSeqExhausted {
		t.Fatalf("WriteTo past the last sequence number: %v", err)
	}
	waitFor(t, "the write", func() bool { _, d := queued(c); return g.writes() == 1 && !d })
	if _, err := Open(key, false, math.MaxUint64, g.wrote[0]); err != nil {
		t.Fatal(err)
	}
}

// The queue takes a whole send window twice over, and at least 128 datagrams.
func TestOutQueueSize(t *testing.T) {
	for _, tc := range []struct{ sndWnd, sendQueueMax, want int }{
		{32, 0, 128},           // the defaults: 23 segments
		{128, 256 * 1024, 256}, // docs/tuning.md
		{0, 0, 128},
		{100, 256 * 1024, 200},
		{1000, 256 * 1024, 374}, // clamped to 187
	} {
		srv, cli, cleanup := loopbackPairConf(t, nil, func(s *Server, c *Client) {
			s.Tuning.SndWnd, c.Tuning.SndWnd = tc.sndWnd, tc.sndWnd
			s.SendQueueMax, c.SendQueueMax = tc.sendQueueMax, tc.sendQueueMax
		})
		if err := cli.TakeControlApp(CmdPing, nil); err != nil {
			t.Fatal(err)
		}
		primaryOf(t, srv)
		if s, c := serverShim(srv).outMax, clientShimOf(cli).outMax; s != tc.want || c != tc.want {
			t.Errorf("SndWnd %d, SendQueueMax %d: server %d, client %d, want %d", tc.sndWnd, tc.sendQueueMax, s, c, tc.want)
		}
		cleanup()
	}
}

// An idle session holds no goroutine for its queue, and neither does an ended one
// once the write that was blocked when it ended has ended.
func TestOutQueueLeavesNoGoroutine(t *testing.T) {
	draining := func() int {
		buf := make([]byte, 1<<20)
		return strings.Count(string(buf[:runtime.Stack(buf, true)]), "(*sessionConn).drain(")
	}
	waitFor(t, "earlier tests' goroutines", func() bool { return draining() == 0 })

	srv, cli, g := gatedServer(t)
	if err := echo(srv, cli, 3*time.Second); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "an idle session's goroutine to end", func() bool { return draining() == 0 })
	stall(t, g, serverShim(srv), srv.SendApp)
	if n := draining(); n != 1 {
		t.Errorf("%d goroutines for one blocked session, want 1", n)
	}
	srv.DropPrimary()
	g.open()
	waitFor(t, "the dropped session's goroutine to end", func() bool { return draining() == 0 })

	srv, _, g = gatedServer(t)
	stall(t, g, serverShim(srv), srv.SendApp)
	srv.Close() // closes the socket, which ends the write
	waitFor(t, "the closed server's goroutine to end", func() bool { return draining() == 0 })

	_, cli, g = gatedClient(t)
	stall(t, g, clientShimOf(cli), cli.SendApp)
	_ = cli.EndSession()
	g.open()
	waitFor(t, "the ended session's goroutine to end", func() bool { return draining() == 0 })
	if err := cli.TakeControlApp(CmdPing, nil); err != nil {
		t.Errorf("TakeControlApp on the same socket afterwards: %v", err)
	}
}
