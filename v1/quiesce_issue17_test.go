// Copyright (c) 2025-2026 BlackShield LDA
// SPDX-License-Identifier: Apache-2.0

package v1

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Issue #17: a device's session quiesces on a dead link and resumes (transport 12.4).

// cutConn is a server's socket over a path that can be cut. It records the envelopes
// that pass it, and those the server writes while the path is cut.
type cutConn struct {
	net.PacketConn
	mu          sync.Mutex
	cut         bool
	lose        func() bool // which datagrams are lost while it is not cut; nil for none
	wrote, read [][]byte
}

func (c *cutConn) set(cut bool) {
	c.mu.Lock()
	c.cut = cut
	c.mu.Unlock()
}

func (c *cutConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		n, a, err := c.PacketConn.ReadFrom(p)
		c.mu.Lock()
		cut := c.cut || c.lose != nil && c.lose()
		if err == nil && !cut && classifyDatagram(RoleDevice, p[:n]) == ClassEnvelope {
			c.read = append(c.read, append([]byte(nil), p[:n]...))
		}
		c.mu.Unlock()
		if err != nil || !cut {
			return n, a, err
		}
	}
}

func (c *cutConn) WriteTo(p []byte, a net.Addr) (int, error) {
	c.mu.Lock()
	cut := c.cut || c.lose != nil && c.lose()
	if classifyDatagram(RoleClient, p) == ClassEnvelope {
		c.wrote = append(c.wrote, append([]byte(nil), p...))
	}
	c.mu.Unlock()
	if cut {
		return len(p), nil
	}
	return c.PacketConn.WriteTo(p, a)
}

func (c *cutConn) sent() [][]byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.wrote[:len(c.wrote):len(c.wrote)]
}

// deadLink17 is the threshold of these sessions. A server that has sent nothing has
// kcp-go's first RTO, 200 ms: its kcp-go emits a segment at 0, 0.2, 0.5, 0.9, 1.4 and
// 2.0 s, and takes minutes to get to the threshold of any other session.
const deadLink17 = 4

// quiet17 is longer than kcp-go waits before the emission after the last.
const quiet17 = time.Second

// cutPair is an established pair, the client's end read, whose path is cut.
type cutPair struct {
	srv  *Server
	cli  *Client
	path *cutConn
	shim *sessionConn // the server's
	key  []byte       // of the server's datagrams
	gen  uint32
	got  chan []byte // what the client's application has read
}

func newCutPair(t *testing.T) *cutPair {
	t.Helper()
	p := newCutPairOfServer(t)
	p.shim.ledger.mu.Lock()
	p.shim.ledger.deadLink = deadLink17
	p.shim.ledger.mu.Unlock()
	return p
}

// newCutPairOfServer is newCutPair with the threshold that the server has set.
func newCutPairOfServer(t *testing.T) *cutPair {
	t.Helper()
	p := &cutPair{got: make(chan []byte, 1000)}
	var cleanup func()
	p.srv, p.cli, cleanup = loopbackPairConf(t, func(pc net.PacketConn) net.PacketConn {
		p.path = &cutConn{PacketConn: pc}
		return p.path
	}, nil)
	t.Cleanup(cleanup)
	if err := p.cli.TakeControlApp(CmdPing, nil); err != nil {
		t.Fatalf("admission: %v", err)
	}
	if _, _, err := p.srv.RecvApp(); err != nil {
		t.Fatalf("the promoting message: %v", err)
	}
	p.shim = serverShim(p.srv)
	p.gen, _ = p.srv.PrimaryGen()
	p.key = append([]byte(nil), p.shim.key...)
	go func() {
		for {
			_, b, err := p.cli.RecvApp()
			if err != nil {
				return
			}
			p.got <- b
		}
	}()
	waitLedgerEmpty(t, p.cli)
	p.path.set(true)
	return p
}

// send has the server send message n.
func (p *cutPair) send(t *testing.T, n int) {
	t.Helper()
	if err := p.srv.SendApp(CmdPing, []byte{byte(n), byte(n >> 8)}); err != nil {
		t.Fatalf("message %d: %v", n, err)
	}
}

// want has the client receive message n next.
func (p *cutPair) want(t *testing.T, n int, within time.Duration) {
	t.Helper()
	select {
	case b := <-p.got:
		if want := []byte{byte(n), byte(n >> 8)}; !bytes.Equal(b, want) {
			t.Fatalf("the client read message %d, want %d", binary.LittleEndian.Uint16(b), n)
		}
	case <-time.After(within):
		t.Fatalf("message %d has not arrived after %v", n, within)
	}
}

// settled waits until nothing the server has sent is unacknowledged.
func (p *cutPair) settled(t *testing.T) {
	t.Helper()
	waitFor(t, "the server's data to be acknowledged", func() bool { return p.shim.ledger.queued() == 0 })
}

// quiesce sends message n, with nothing else unacknowledged, and waits for the session to
// quiesce on it.
func (p *cutPair) quiesce(t *testing.T, n int) {
	t.Helper()
	first := len(p.path.sent())
	p.send(t, n)
	p.quiesced(t, first)
}

// quiesced waits for the session to quiesce, and for its last datagram to be written,
// which the drain may do later: datagram first, or one after it, with the transmission
// that makes the link dead.
func (p *cutPair) quiesced(t *testing.T, first int) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); !p.shim.ledger.isQuiesced(); time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("not quiesced after 10 s and %d datagrams", len(p.path.sent()))
		}
	}
	for end := time.Now().Add(2 * time.Second); ; time.Sleep(time.Millisecond) {
		n := transmissions(p.open(t)[first:])
		for _, x := range n {
			if x >= deadLink17 {
				return
			}
		}
		if time.Now().After(end) {
			t.Fatalf("quiesced with transmissions by sn %v, want %d of one", n, deadLink17)
		}
	}
}

// open opens the datagrams the server has written, checks that their seq_full are 1, 2,
// 3, and returns the plaintexts.
func (p *cutPair) open(t *testing.T) [][]byte {
	t.Helper()
	var pts [][]byte
	for i, env := range p.path.sent() {
		pt, err := Open(p.key, false, uint64(i)+1, env)
		if err != nil || seqOf(env) != uint64(i)+1 {
			t.Fatalf("datagram %d of the session: seq_full %d, %v", i+1, seqOf(env), err)
		}
		pts = append(pts, pt)
	}
	return pts
}

// transmissions is how often the PUSH of each sn is in pts.
func transmissions(pts [][]byte) map[uint32]int {
	n := make(map[uint32]int)
	for _, pt := range pts {
		walkSegments(pt, func(seg []byte) {
			if seg[4] == kcpCmdPush {
				n[binary.LittleEndian.Uint32(seg[kcpSnOff:])]++
			}
		})
	}
	return n
}

// seal seals a KCP datagram as the client's next, or as seq if that is not 0.
func (p *cutPair) seal(t *testing.T, seq uint64, pt []byte) []byte {
	t.Helper()
	if seq == 0 {
		seq, _ = p.cli.shim.seq.alloc()
	}
	p.cli.shim.kmu.Lock()
	defer p.cli.shim.kmu.Unlock()
	env, err := Seal(p.cli.shim.key, true, seq, pt)
	if err != nil {
		t.Fatal(err)
	}
	return env
}

// arrive has a datagram arrive from the client's address. The path is cut: Serve, the
// other caller of handlePacket, has nothing to handle.
func (p *cutPair) arrive(env []byte) { p.srv.handlePacket(env, p.shim.raddr) }

// oldSn is the sn of a segment that a session acknowledged long ago, if it had sent any.
const oldSn = 1<<32 - 1

// clientSeg is a segment of the client's: wnd 128, an una that acknowledges nothing, and
// a ts of which kcp-go makes no RTT, being ahead of its clock.
func (p *cutPair) clientSeg(cmd byte, sn uint32, payload []byte) []byte {
	b := segOf(cmd, sn, 0, payload)
	binary.LittleEndian.PutUint32(b, p.cli.convID)
	binary.LittleEndian.PutUint32(b[8:], 1<<30)
	return b
}

// staysQuiet checks that the server sends nothing for quiet17.
func (p *cutPair) staysQuiet(t *testing.T, what string) {
	t.Helper()
	before := len(p.path.sent())
	seq := numbered(p.shim)
	time.Sleep(quiet17)
	if n := len(p.path.sent()) - before; n != 0 {
		t.Fatalf("%s: %d datagrams sent on a quiesced session", what, n)
	}
	if n := numbered(p.shim) - seq; n != 0 {
		t.Fatalf("%s: %d seq_full used on a quiesced session", what, n)
	}
}

// Claims 1 and 2: the fourth transmission is the last datagram, also with new messages
// written; the session, its keys and tuple stay, and no seq_full is used.
func TestIssue17QuiescesOnADeadLink(t *testing.T) {
	t.Parallel()
	p := newCutPair(t)
	p.srv.dev.rec.Lock()
	s := p.srv.primary
	keys := bytes.Join([][]byte{s.kc2s, s.kC2S, s.kS2C, s.tuple}, nil)
	window, conv := s.window, s.convID
	p.srv.dev.rec.Unlock()

	first := len(p.path.sent())
	p.quiesce(t, 0)
	p.staysQuiet(t, "with its segment unacknowledged")
	for i := 1; i < 7; i++ {
		p.send(t, i)
	}
	p.staysQuiet(t, "with more messages written")

	n := transmissions(p.open(t)[first:])
	if len(n) != 1 || n[0] != deadLink17 {
		t.Fatalf("transmissions by sn after the path was cut: %v, want %d of sn 0", n, deadLink17)
	}
	p.srv.dev.rec.Lock()
	defer p.srv.dev.rec.Unlock()
	if p.srv.primary != s || s.gen != p.gen || s.convID != conv || s.window != window ||
		!bytes.Equal(keys, bytes.Join([][]byte{s.kc2s, s.kC2S, s.kS2C, s.tuple}, nil)) {
		t.Fatal("the session, its keys, its tuple or its window changed")
	}
	if !bytes.Equal(p.shim.key, p.key) {
		t.Fatal("the seal key changed")
	}
}

// Claims 3 and 5: the client's message resumes the session. What was queued arrives, in
// order; seq_full goes on without a gap, kcp-go's sn too, and no seq_full is taken twice.
func TestIssue17ResumesWhereItWas(t *testing.T) {
	t.Parallel()
	p := newCutPair(t)
	p.quiesce(t, 0)
	for i := 1; i < 26; i++ {
		p.send(t, i)
	}
	p.staysQuiet(t, "quiesced")
	p.send(t, 26) // kcp-go has emitted since: it has been told of no error
	p.path.mu.Lock()
	old := p.path.read
	p.path.mu.Unlock()
	p.path.set(false)
	start := time.Now()
	if err := p.cli.SendApp(CmdPing, []byte("back")); err != nil {
		t.Fatal(err)
	}
	p.want(t, 0, 200*time.Millisecond)
	t.Logf("the first message after %v", time.Since(start))
	for i := 1; i < 27; i++ {
		p.want(t, i, time.Second)
	}
	if _, b, err := p.srv.RecvApp(); err != nil || string(b) != "back" {
		t.Fatalf("the server read %q, %v", b, err)
	}
	p.settled(t)
	n := transmissions(p.open(t))
	for sn := range uint32(len(n)) {
		if n[sn] == 0 {
			t.Fatalf("sn %d is missing: %v", sn, n)
		}
	}
	if gen, ok := p.srv.PrimaryGen(); !ok || gen != p.gen {
		t.Fatalf("generation %d, %v; want %d", gen, ok, p.gen)
	}
	p.srv.dev.rec.Lock()
	defer p.srv.dev.rec.Unlock()
	for _, env := range old {
		w := p.srv.primary.window
		if w.testAndMark(seqOf(env)) {
			t.Fatalf("seq_full %d of before the cut would be taken again", seqOf(env))
		}
	}
}

// Claim 3: any datagram that is accepted and well-formed resumes the session, also one
// that newer ones have overtaken, or that carries nothing new. Its segments are sent
// within 200 ms, and as often as before: the session does not quiesce at once.
func TestIssue17ResumedByAnyAcceptedDatagram(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		late bool
		pt   func(p *cutPair) []byte
	}{
		{"an acknowledgement of what is acknowledged", false, func(p *cutPair) []byte { return p.clientSeg(kcpCmdAck, oldSn, nil) }},
		{"a window probe", false, func(p *cutPair) []byte { return p.clientSeg(kcpCmdWins-1, 0, nil) }},
		{"a window size", false, func(p *cutPair) []byte { return p.clientSeg(kcpCmdWins, 0, nil) }},
		{"a PUSH received before", false, func(p *cutPair) []byte { return p.clientSeg(kcpCmdPush, 0, []byte("x")) }},
		{"a PUSH past the window", false, func(p *cutPair) []byte { return p.clientSeg(kcpCmdPush, 1<<20, []byte("x")) }},
		{"two segments", false, func(p *cutPair) []byte {
			return append(p.clientSeg(kcpCmdAck, oldSn, nil), p.clientSeg(kcpCmdWins, 0, nil)...)
		}},
		{"a window size of 0", false, func(p *cutPair) []byte {
			b := p.clientSeg(kcpCmdWins, 0, nil)
			binary.LittleEndian.PutUint16(b[kcpWndOff:], 0)
			return b
		}},
		{"an overtaken acknowledgement", true, func(p *cutPair) []byte { return p.clientSeg(kcpCmdAck, oldSn, nil) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p := newCutPair(t)
			seq, _ := p.cli.shim.seq.alloc()
			p.arrive(p.seal(t, 0, p.clientSeg(kcpCmdAck, oldSn, nil))) // has overtaken seq
			if !tc.late {
				seq = 0
			}
			p.quiesce(t, 0)
			first := len(p.path.sent())
			env := p.seal(t, seq, tc.pt(p))
			start := time.Now()
			p.arrive(env)
			for len(transmissions(p.open(t)[first:])) == 0 {
				if time.Since(start) > 200*time.Millisecond {
					t.Fatal("nothing sent within 200 ms of the datagram")
				}
				time.Sleep(time.Millisecond)
			}
			t.Logf("sent after %v", time.Since(start))
			p.quiesced(t, first)
			p.staysQuiet(t, "quiesced again")
			if n := transmissions(p.open(t)[first:]); len(n) != 1 || n[0] != deadLink17 {
				t.Fatalf("transmissions by sn after the resume: %v, want %d of sn 0", n, deadLink17)
			}
		})
	}
}

// Claim 4: what is not authentic, not new, not from the session's client or not
// well-formed for its conv does not resume it.
func TestIssue17NotResumedByAnyOther(t *testing.T) {
	t.Parallel()
	p := newCutPair(t)
	ackSeg := p.clientSeg(kcpCmdAck, oldSn, nil)
	seen := p.seal(t, 0, ackSeg)
	p.arrive(seen)
	p.quiesce(t, 0)
	forged := p.seal(t, 0, ackSeg)
	forged[len(forged)-1] ^= 1
	p.arrive(forged)
	p.arrive(seen)
	p.path.mu.Lock()
	old := p.path.read
	p.path.mu.Unlock()
	for _, env := range old {
		p.arrive(env)
	}
	other := *p.shim.raddr.(*net.UDPAddr)
	other.Port ^= 1
	p.srv.handlePacket(p.seal(t, 0, ackSeg), &other)
	for _, d := range badDatagrams(p.cli.convID) {
		if len(d.b) >= KcpOverhead && len(d.b) <= internalMTU { // else never an envelope (transport 5.7)
			p.arrive(p.seal(t, 0, d.b))
		}
	}
	p.staysQuiet(t, "after datagrams that are not accepted")
	if !p.shim.ledger.isQuiesced() {
		t.Fatal("resumed by a datagram that is not accepted")
	}
	p.arrive(p.seal(t, 0, ackSeg))
	waitFor(t, "an accepted datagram to resume it", func() bool { return !p.shim.ledger.isQuiesced() })
}

// Claim 6: what is written to a quiesced session counts against SendQueueMax, a message
// over it is refused, and once the peer has acknowledged everything the count is 0.
func TestIssue17QuiescedSessionBoundsItsQueue(t *testing.T) {
	t.Parallel()
	p := newCutPair(t)
	p.quiesce(t, 0)
	held := p.shim.ledger.queued()
	// Three fit the cap and kcp-go's window of 23 segments; the cap refuses the fourth.
	msg := make([]byte, 8<<10)
	frame := len(msg) + frameOverhead
	total := 0
	for {
		err := p.srv.SendApp(CmdPing, msg)
		if errors.Is(err, ErrSendQueueFull) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		total += frame
		if n := p.shim.ledger.queued(); n != held+total || n > SendQueueMaxDefault {
			t.Fatalf("%d octets counted, want %d, and at most %d", n, held+total, SendQueueMaxDefault)
		}
	}
	if held+total+frame <= SendQueueMaxDefault {
		t.Fatalf("refused at %d octets: %d more fit the cap of %d", held+total, frame, SendQueueMaxDefault)
	}
	if n := p.shim.ledger.queued(); n != held+total {
		t.Fatalf("%d octets counted after a refusal, want %d", n, held+total)
	}
	p.staysQuiet(t, "with a full queue")
	if n := p.shim.ledger.queued(); n != held+total {
		t.Fatalf("%d octets counted after what kcp-go emitted, want %d", n, held+total)
	}
	p.path.set(false)
	if err := p.cli.SendApp(CmdPing, nil); err != nil {
		t.Fatal(err)
	}
	p.want(t, 0, 200*time.Millisecond)
	for i := range total / frame {
		select {
		case b := <-p.got:
			if len(b) != len(msg) {
				t.Fatalf("message %d: %d octets", i, len(b))
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("queued message %d has not arrived", i)
		}
	}
	p.settled(t)
	p.send(t, 1)
	p.want(t, 1, time.Second)
}

// A session quiesced more than once resumes each time.
func TestIssue17QuiescesAndResumesAgain(t *testing.T) {
	t.Parallel()
	p := newCutPair(t)
	for i := range 3 {
		p.quiesce(t, i)
		p.path.set(false)
		if err := p.cli.SendApp(CmdPing, nil); err != nil {
			t.Fatal(err)
		}
		p.want(t, i, 200*time.Millisecond)
		p.settled(t)
		p.path.set(true)
	}
}

// Nothing that ends a quiesced session waits for it, and a takeover gets a session that
// works.
func TestIssue17EndOfAQuiescedSession(t *testing.T) {
	t.Parallel()
	for name, end := range map[string]func(*testing.T, *cutPair){
		"DropPrimary":   func(t *testing.T, p *cutPair) { p.srv.DropPrimary() },
		"DropPrimaryIf": func(t *testing.T, p *cutPair) { p.srv.DropPrimaryIf(p.gen) },
		"Close":         func(t *testing.T, p *cutPair) { p.srv.Close() },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p := newCutPair(t)
			p.quiesce(t, 0)
			for i := 1; i < 7; i++ {
				p.send(t, i)
			}
			start := time.Now()
			returnsWithin(t, 2*time.Second, name, func() { end(t, p) })
			if d := time.Since(start); d > flushTimeout/2 {
				t.Errorf("%s of a quiesced session took %v", name, d)
			}
			if _, ok := p.srv.PrimaryGen(); ok {
				t.Error("the session is still there")
			}
			if _, err := p.shim.WriteTo(p.clientSeg(kcpCmdPush, 99, []byte("x")), nil); !errors.Is(err, net.ErrClosed) {
				t.Errorf("a write on the ended session: %v, want net.ErrClosed", err)
			}
		})
	}
	t.Run("promotion", func(t *testing.T) {
		t.Parallel()
		p := newCutPair(t)
		p.quiesce(t, 0)
		p.path.set(false)
		cli := anotherClient(t, p.srv)
		if err := cli.TakeControlApp(CmdPing, nil); err != nil {
			t.Fatalf("a takeover of a quiesced session: %v", err)
		}
		gen, ok := p.srv.PrimaryGen()
		if !ok || gen == p.gen {
			t.Fatalf("generation %d, %v after a takeover of %d", gen, ok, p.gen)
		}
		waitFor(t, "the old session's key to be wiped", func() bool {
			p.shim.kmu.Lock()
			defer p.shim.kmu.Unlock()
			return p.shim.wiped && allZero(p.shim.key)
		})
		if err := p.srv.SendApp(CmdPing, []byte("new")); err != nil {
			t.Fatal(err)
		}
		if _, b, err := cli.RecvApp(); err != nil || string(b) != "new" {
			t.Fatalf("the new client read %q, %v", b, err)
		}
		if l := serverShim(p.srv).ledger; l.isQuiesced() || l.deadLink != deadLinkXmit {
			t.Fatalf("the new session: quiesced %v, threshold %d", l.isQuiesced(), l.deadLink)
		}
	})
}

// quiescingShim is a server's shim over a gateConn that writes nowhere, with a threshold
// of 3; resumed counts its resumes.
func quiescingShim() (c *sessionConn, g *gateConn, resumed *int) {
	c, g, _ = gatedShim()
	c.ledger.deadLink = 3
	resumed = new(int)
	c.onResume = func() { *resumed++ }
	return c, g, resumed
}

// arriveAt has a datagram reach kcp-go: what Serve does, and then kcp-go's read loop.
func arriveAt(t *testing.T, c *sessionConn, seq uint64, b []byte) {
	t.Helper()
	if !c.deliver(seq, b) {
		t.Fatal("deliver refused the datagram")
	}
	if _, _, err := c.ReadFrom(make([]byte, internalMTU)); err != nil {
		t.Fatal(err)
	}
}

// Each PUSH is counted by itself, the first transmission included and whatever else the
// datagram carries; an acknowledgement and a probe count for nothing.
func TestIssue17CountsTransmissionsPerSegment(t *testing.T) {
	c, _, _ := quiescingShim()
	one := segOf(kcpCmdPush, 1, 0, []byte{1})
	two := segOf(kcpCmdPush, 2, 0, []byte{2})
	ackSeg := segOf(kcpCmdAck, 1, 0, nil)
	for range 10 {
		mustWriteTo(t, c, ackSeg)
		mustWriteTo(t, c, segOf(kcpCmdWins-1, 1, 0, nil))
	}
	for i, b := range [][]byte{one, append(append([]byte(nil), ackSeg...), two...), one, append(append([]byte(nil), two...), one...)} {
		if c.ledger.isQuiesced() {
			t.Fatalf("quiesced before datagram %d", i)
		}
		mustWriteTo(t, c, b)
	}
	if !c.ledger.isQuiesced() {
		t.Fatal("not quiesced by the third transmission of sn 1")
	}
	if n := numbered(c); n != 24 {
		t.Fatalf("%d seq_full used, want 24: the datagram that makes the link dead is sent", n)
	}
	mustWriteTo(t, c, ackSeg)
	mustWriteTo(t, c, segOf(kcpCmdPush, 3, 0, []byte{3}))
	if n := numbered(c); n != 24 {
		t.Fatalf("%d seq_full used while quiesced", n-24)
	}
	if n := c.ledger.sentSegments(); n != 3 {
		t.Fatalf("%d segments recorded as sent, want 3: sn 0 to 2", n)
	}
}

// What is acknowledged is not counted on: not towards a later count, and not by a
// transmission that kcp-go emitted before it processed the acknowledgement, which would
// quiesce the session with nothing pending and no datagram to come.
func TestIssue17AcknowledgedSegmentsDoNotQuiesce(t *testing.T) {
	c, _, resumed := quiescingShim()
	for sn := range uint32(3) {
		b := segOf(kcpCmdPush, sn, 0, []byte{1})
		mustWriteTo(t, c, b)
		mustWriteTo(t, c, b)
		// Given to kcp-go, and not yet processed: that ends with the next ReadFrom.
		arriveAt(t, c, uint64(sn)+1, segOf(kcpCmdAck, sn, sn+1, nil))
		for range 5 {
			mustWriteTo(t, c, b)
		}
		if c.ledger.isQuiesced() {
			t.Fatalf("sn %d: quiesced by a segment that is acknowledged", sn)
		}
	}
	c.ledger.processed()
	for range 5 {
		mustWriteTo(t, c, segOf(kcpCmdPush, 2, 0, []byte{1}))
	}
	if c.ledger.isQuiesced() || *resumed != 0 {
		t.Fatalf("quiesced %v, %d resumes", c.ledger.isQuiesced(), *resumed)
	}
	if n := len(c.ledger.xmits); n != 0 {
		t.Fatalf("%d counts kept of segments that are acknowledged", n)
	}
	// An acknowledgement of one leaves the others' counts.
	one, two := segOf(kcpCmdPush, 3, 0, []byte{1}), segOf(kcpCmdPush, 4, 0, []byte{1})
	for range 2 {
		mustWriteTo(t, c, one)
		mustWriteTo(t, c, two)
	}
	arriveAt(t, c, 9, segOf(kcpCmdAck, 3, 4, nil))
	mustWriteTo(t, c, two)
	if !c.ledger.isQuiesced() {
		t.Fatal("the third transmission of sn 4 does not quiesce: its count did not outlive an acknowledgement of sn 3")
	}
}

// A resume starts the count of every segment again, and not only of the one that made
// the link dead: the others are as far, and would quiesce the session at once.
func TestIssue17ResumeCountsEverySegmentAgain(t *testing.T) {
	c, _, resumed := quiescingShim()
	segs := [][]byte{segOf(kcpCmdPush, 0, 0, []byte{1}), segOf(kcpCmdPush, 1, 0, []byte{1})}
	for range 2 {
		mustWriteTo(t, c, segs[0])
		mustWriteTo(t, c, segs[1])
	}
	mustWriteTo(t, c, segs[0])
	if !c.ledger.isQuiesced() {
		t.Fatal("not quiesced by the third transmission of sn 0")
	}
	arriveAt(t, c, 1, segOf(kcpCmdAck, oldSn, 0, nil)) // acknowledges nothing
	if *resumed != 1 {
		t.Fatalf("%d resumes, want 1", *resumed)
	}
	for i := range 2 {
		mustWriteTo(t, c, segs[1])
		if c.ledger.isQuiesced() {
			t.Fatalf("quiesced again by transmission %d of sn 1 since the resume", i+1)
		}
	}
	mustWriteTo(t, c, segs[1])
	if !c.ledger.isQuiesced() {
		t.Fatal("not quiesced by the third transmission of sn 1 since the resume")
	}
}

// Across the wrap of sn the count and the rule for what is acknowledged are the same.
func TestIssue17CountsAcrossTheWrapOfSn(t *testing.T) {
	const last = 1<<32 - 1
	c, _, _ := quiescingShim()
	l := c.ledger
	l.una, l.acked, l.next = last, last, last
	high, low := segOf(kcpCmdPush, last, 0, []byte{1}), segOf(kcpCmdPush, 0, 0, []byte{1})
	for range 2 {
		mustWriteTo(t, c, high)
		mustWriteTo(t, c, low)
	}
	arriveAt(t, c, 1, segOf(kcpCmdAck, last, 0, nil)) // una 0: sn last is acknowledged
	for range 3 {
		mustWriteTo(t, c, high)
	}
	if l.isQuiesced() {
		t.Fatal("quiesced by sn 2^32-1, which is acknowledged")
	}
	mustWriteTo(t, c, low)
	if !l.isQuiesced() {
		t.Fatal("not quiesced by the third transmission of sn 0 after the wrap")
	}
}

// With seq_full exhausted nothing is sent, so nothing is recorded as sent: what is written
// stays unsent, on which the client's liveness and the end of a session rest.
func TestIssue17ExhaustedSeqRecordsNothing(t *testing.T) {
	c, g, _ := quiescingShim()
	c.seq.next.Store(0)
	if !c.ledger.charge(1, 10) {
		t.Fatal("an octet refused by an empty ledger")
	}
	for range 2 {
		if _, err := c.WriteTo(segOf(kcpCmdPush, 0, 0, []byte{1}), nil); !errors.Is(err, errSeqExhausted) {
			t.Fatalf("WriteTo: %v, want errSeqExhausted", err)
		}
	}
	if c.ledger.idle() || c.ledger.sentSegments() != 0 || len(c.ledger.xmits) != 0 || g.writes() != 0 {
		t.Fatalf("idle %v, %d segments recorded, %d counts, %d written; want none of it",
			c.ledger.idle(), c.ledger.sentSegments(), len(c.ledger.xmits), g.writes())
	}
}

// A datagram resumes the session before kcp-go sees it, once, and the session is live
// when onResume runs: what kcp-go emits from then on is sent.
func TestIssue17LiveBeforeResetRTO(t *testing.T) {
	c, _, _ := quiescingShim()
	push := segOf(kcpCmdPush, 0, 0, []byte{1})
	arriveAt(t, c, 1, segOf(kcpCmdAck, 0, 0, nil)) // live: resumes nothing
	read := make(chan error, 1)
	readFrom := func() {
		_, _, err := c.ReadFrom(make([]byte, internalMTU))
		read <- err
	}
	go readFrom() // kcp-go's read loop waits there already
	waitFor(t, "a blocked ReadFrom", func() bool {
		b := make([]byte, 1<<20)
		for _, g := range strings.Split(string(b[:runtime.Stack(b, true)]), "\n\n") {
			head, _, _ := strings.Cut(g, "\n")
			if strings.Contains(g, "TestIssue17LiveBeforeResetRTO") && strings.Contains(g, "(*sessionConn).ReadFrom(") && strings.Contains(head, "select") {
				return true
			}
		}
		return false
	})
	for range 4 {
		mustWriteTo(t, c, push)
	}
	if n := numbered(c); n != 3 {
		t.Fatalf("%d datagrams sent, want 3", n)
	}
	resumed := 0
	c.onResume = func() { // deliver, which makes ReadFrom read it, comes after
		resumed++
		for range 2 {
			mustWriteTo(t, c, push)
		}
		if n := numbered(c); n != 5 {
			t.Errorf("%d datagrams sent as onResume runs, want 5", n)
		}
	}
	if !c.deliver(2, segOf(kcpCmdAck, 0, 0, nil)) || !c.deliver(3, segOf(kcpCmdAck, 0, 0, nil)) {
		t.Fatal("deliver refused a datagram")
	}
	for i := range 2 {
		if i > 0 {
			go readFrom()
		}
		if err := <-read; err != nil {
			t.Fatal(err)
		}
		if resumed != 1 {
			t.Fatalf("%d resumes with datagram %d given to kcp-go, want 1", resumed, i+1)
		}
	}
	mustWriteTo(t, c, push)
	if n := numbered(c); n != 6 || !c.ledger.isQuiesced() {
		t.Fatalf("%d datagrams sent, quiesced %v: the counts start again at a resume", n, c.ledger.isQuiesced())
	}
}

// Serve delivers under the device's record lock, where nothing may block: the resume,
// which takes kcp-go's session mutex, is left to kcp-go's read loop.
func TestIssue17DeliverDoesNotResume(t *testing.T) {
	c, _, resumed := quiescingShim()
	for range 3 {
		mustWriteTo(t, c, segOf(kcpCmdPush, 0, 0, []byte{1}))
	}
	if !c.deliver(1, segOf(kcpCmdAck, 0, 0, nil)) {
		t.Fatal("deliver refused the datagram")
	}
	if *resumed != 0 || !c.ledger.isQuiesced() {
		t.Fatal("resumed before kcp-go's read loop has read the datagram")
	}
}

// What waits for a blocked socket when the session quiesces was emitted before, and is
// sent, in order; nothing is after it. It has counted: kcp-go counts what it emits.
func TestIssue17QuiescedOnABlockedSocket(t *testing.T) {
	c, g, _ := quiescingShim()
	g.shut()
	for range 5 {
		mustWriteTo(t, c, segOf(kcpCmdPush, 0, 0, []byte{0}))
	}
	if q, _ := queued(c); q > 3 || !c.ledger.isQuiesced() {
		t.Fatalf("%d datagrams queued, quiesced %v; want at most 3, true", q, c.ledger.isQuiesced())
	}
	g.open()
	waitFor(t, "the queue to empty", func() bool { q, d := queued(c); return q == 0 && !d })
	arriveAt(t, c, 1, segOf(kcpCmdAck, 0, 0, nil))
	mustWriteTo(t, c, segOf(kcpCmdPush, 0, 0, []byte{0}))
	waitFor(t, "the first datagram after the resume", func() bool { return g.writes() == 4 })
	for i, env := range g.wrote {
		if seqOf(env) != uint64(i)+1 {
			t.Fatalf("datagram %d has seq_full %d", i+1, seqOf(env))
		}
	}
}

// What a full queue drops counts too.
func TestIssue17CountsWhatAFullQueueDrops(t *testing.T) {
	c, g, _ := quiescingShim()
	g.shut()
	c.outMax = 1
	mustWriteTo(t, c, segOf(kcpCmdAck, 0, 0, nil))
	waitFor(t, "a blocked write", func() bool { return g.writes() == 1 })
	mustWriteTo(t, c, segOf(kcpCmdAck, 0, 0, nil))
	for range 3 {
		mustWriteTo(t, c, segOf(kcpCmdPush, 0, 0, []byte{0}))
	}
	if !c.ledger.isQuiesced() {
		t.Fatal("not quiesced: the datagrams that a full queue dropped do not count")
	}
	g.open()
}

// The threshold of a server's session, and a client's, which has none and never quiesces.
// Each on its own pair: what the client sends would resume the server's session, and the
// count would start again.
func TestIssue17Threshold(t *testing.T) {
	t.Parallel()
	const threshold = 96 // as README.md, CHANGELOG.md and the comment on Server say
	numberedOf := func(c *sessionConn) uint64 {
		t.Helper()
		push := segOf(kcpCmdPush, 1000, 0, []byte{1})
		binary.LittleEndian.PutUint32(push, c.conv)
		before := numbered(c)
		for range 2 * threshold {
			mustWriteTo(t, c, push)
		}
		return numbered(c) - before
	}
	p := newCutPairOfServer(t)
	if n := numberedOf(p.shim); n != threshold {
		t.Errorf("server: %d of %d transmissions of a segment sent, want %d", n, 2*threshold, threshold)
	}
	p = newCutPairOfServer(t)
	c := clientShimOf(p.cli)
	if n := numberedOf(c); n != 2*threshold {
		t.Errorf("client: %d of %d transmissions of a segment sent, want all", n, 2*threshold)
	}
	c.ledger.mu.Lock()
	defer c.ledger.mu.Unlock()
	if n := len(c.ledger.xmits); n != 0 {
		t.Errorf("the client keeps %d counts", n)
	}
}

// On a path that loses four datagrams of ten each way, with a threshold of 2, the session
// quiesces and resumes over and over, with kcp-go's own writers, timer and read loop.
// Every message arrives, in order, once, and no seq_full is used twice.
func TestIssue17QuiescesAndResumesOnALossyPath(t *testing.T) {
	t.Parallel()
	p := newCutPair(t)
	p.path.set(false)
	var lost atomic.Uint32
	lossy := func() bool { return lost.Add(1)*0x9E3779B1>>16%10 < 4 }
	p.path.mu.Lock()
	p.path.lose = lossy
	p.path.mu.Unlock()
	p.shim.ledger.mu.Lock()
	p.shim.ledger.deadLink = 2
	p.shim.ledger.mu.Unlock()
	var resumes atomic.Int32
	p.srv.dev.rec.Lock() // deliver's, so that kcp-go's read loop sees the hook
	reset := p.shim.onResume
	p.shim.onResume = func() { resumes.Add(1); reset() }
	p.srv.dev.rec.Unlock()

	const n = 200
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { // or the client's window would close, and only its probes resume anything
		for {
			if _, _, err := p.srv.RecvApp(); err != nil {
				return
			}
		}
	}()
	go func() { // the client speaks now and then, as nothing else resumes the session
		defer wg.Done()
		for {
			select {
			case <-done:
				return
			case <-time.After(10 * time.Millisecond):
				_ = p.cli.SendAppPadded(CmdPing, nil)
			}
		}
	}()
	go func() {
		defer wg.Done()
		for i := range n {
			for errors.Is(p.srv.SendApp(CmdPing, []byte{byte(i), byte(i >> 8)}), ErrSendQueueFull) {
			}
			time.Sleep(10 * time.Millisecond) // a segment for each, and not all in one
		}
	}()
	for i := range n {
		p.want(t, i, 20*time.Second)
	}
	close(done)
	wg.Wait()
	p.open(t)
	if resumes.Load() < 10 {
		t.Fatalf("resumed %d times, which shows nothing", resumes.Load())
	}
	t.Logf("%d messages, %d datagrams, %d resumes", n, len(p.path.sent()), resumes.Load())
}
