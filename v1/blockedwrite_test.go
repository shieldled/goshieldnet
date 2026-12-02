// Copyright (c) 2025-2026 BlackShield LDA
// SPDX-License-Identifier: Apache-2.0

package v1

import (
	"bytes"
	"encoding/binary"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	kcp "github.com/xtaci/kcp-go/v5"
)

// Issues #15 and #26: a socket write that blocks holds up its own session only,
// and no call that ends a session waits for it.

// gateConn is a socket whose envelope writes block while it is shut, until it is
// opened or closed, as a *net.UDPConn's do while its send buffer is full. The
// answers to INIT and FINISH are not held.
type gateConn struct {
	net.PacketConn
	mu       sync.Mutex
	gate     chan struct{} // non-nil while shut
	wrote    [][]byte      // every envelope written, as its write began
	closed   chan struct{}
	once     sync.Once
	failNext atomic.Bool // the next write that is let go fails
	// onWrite, when set, runs as an envelope's write begins. Set it before any.
	onWrite func([]byte)
}

func newGateConn(pc net.PacketConn) *gateConn {
	return &gateConn{PacketConn: pc, closed: make(chan struct{})}
}

func (g *gateConn) shut() {
	g.mu.Lock()
	if g.gate == nil {
		g.gate = make(chan struct{})
	}
	g.mu.Unlock()
}

func (g *gateConn) open() {
	g.mu.Lock()
	if g.gate != nil {
		close(g.gate)
		g.gate = nil
	}
	g.mu.Unlock()
}

// writes is how many envelope writes have begun.
func (g *gateConn) writes() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.wrote)
}

func (g *gateConn) WriteTo(p []byte, a net.Addr) (int, error) {
	if classifyDatagram(RoleClient, p) != ClassEnvelope {
		return g.PacketConn.WriteTo(p, a)
	}
	g.mu.Lock()
	gate := g.gate
	g.wrote = append(g.wrote, append([]byte(nil), p...))
	g.mu.Unlock()
	if g.onWrite != nil {
		g.onWrite(p)
	}
	if gate != nil {
		select {
		case <-gate:
		case <-g.closed:
			return 0, net.ErrClosed
		}
	}
	if g.failNext.CompareAndSwap(true, false) {
		return 0, syscall.ENOBUFS
	}
	return g.PacketConn.WriteTo(p, a)
}

func (g *gateConn) Close() error {
	g.once.Do(func() { close(g.closed) })
	return g.PacketConn.Close()
}

// gatedServer is an established app-mode pair whose server writes to a gateConn
// and whose windows take many datagrams.
func gatedServer(t *testing.T) (*Server, *Client, *gateConn) {
	t.Helper()
	var g *gateConn
	srv, cli, cleanup := loopbackPairConf(t, func(pc net.PacketConn) net.PacketConn {
		g = newGateConn(pc)
		return g
	}, streamConf)
	t.Cleanup(func() { g.open(); cleanup() })
	if err := cli.TakeControlApp(CmdPing, nil); err != nil {
		t.Fatalf("admission: %v", err)
	}
	if _, _, err := srv.RecvApp(); err != nil {
		t.Fatalf("the promoting message: %v", err)
	}
	return srv, cli, g
}

// gatedClient is an established app-mode pair whose client's session writes to a
// gateConn; its INIT and FINISH go to the socket directly.
func gatedClient(t *testing.T) (*Server, *Client, *gateConn) {
	t.Helper()
	var g *gateConn
	srv, cli, cleanup := loopbackPairConf(t, nil, streamConf)
	testHookBeforeFirstWrite = func() {
		g = newGateConn(cli.shim.real)
		cli.shim.real = g
	}
	err := cli.TakeControlApp(CmdPing, nil)
	testHookBeforeFirstWrite = nil
	t.Cleanup(func() { g.open(); cleanup() })
	if err != nil {
		t.Fatalf("admission: %v", err)
	}
	if _, _, err := srv.RecvApp(); err != nil {
		t.Fatalf("the promoting message: %v", err)
	}
	return srv, cli, g
}

// streamConf is the streaming set-up of docs/tuning.md on both ends.
func streamConf(s *Server, c *Client) {
	s.SendQueueMax, c.SendQueueMax = 256*1024, 256*1024
	t := KCPTuning{SndWnd: 128, RcvWnd: 64, NoDelay: 1, Interval: 10, Resend: 2, NC: 1}
	s.Tuning, c.Tuning = t, t
}

// stall shuts g, sends until a write has blocked in it and waits for KCP to have
// sent the rest, which it counts in the session's send sequence.
func stall(t *testing.T, g *gateConn, shim *sessionConn, send func(uint32, []byte) error) {
	t.Helper()
	g.shut()
	n := g.writes()
	for range 3 {
		if err := send(CmdPing, make([]byte, 24*1024)); err != nil {
			t.Fatalf("send: %v", err)
		}
	}
	waitFor(t, "a blocked write", func() bool { return g.writes() > n })
	// At the base, kcp-go's sender is in the blocked write and gets no further.
	for deadline := time.Now().Add(200 * time.Millisecond); numbered(shim) < uint64(n)+30 && time.Now().Before(deadline); {
		time.Sleep(time.Millisecond)
	}
}

// numbered is how many datagrams the session has given a sequence number.
func numbered(shim *sessionConn) uint64 { return shim.seq.next.Load() - 1 }

// seqOf is the wire's seq_full of a datagram of a session that has sent fewer
// than 2^32.
func seqOf(env []byte) uint64 { return uint64(binary.BigEndian.Uint32(env[len(env)-EnvelopeLen:])) }

// anotherClient is another client of a loopbackPairConf server, not admitted.
func anotherClient(t *testing.T, srv *Server) *Client {
	t.Helper()
	cli, err := NewClient(srv.real.LocalAddr().String(), bytes.Repeat([]byte{0x33}, 32), srv.dev.DeviceID, nil)
	if err != nil {
		t.Fatal(err)
	}
	cli.skipSrcCheck = true
	t.Cleanup(func() { cli.Close() })
	return cli
}

func serverShim(srv *Server) *sessionConn {
	srv.dev.rec.Lock()
	defer srv.dev.rec.Unlock()
	return srv.primary.shim
}

func clientShimOf(cli *Client) *sessionConn {
	cli.mu.Lock()
	defer cli.mu.Unlock()
	return cli.shim
}

// returnsWithin fails the test if f takes longer than d.
func returnsWithin(t *testing.T, d time.Duration, what string, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); f() }()
	select {
	case <-done:
	case <-time.After(d):
		t.Fatalf("%s has not returned after %v", what, d)
	}
}

// #15 claim 1.
func TestIssue15ServerCloseClosesTheSocket(t *testing.T) {
	srv, _, g := gatedServer(t)
	stall(t, g, serverShim(srv), srv.SendApp)
	returnsWithin(t, time.Second, "Close", func() { srv.Close() })
	select {
	case <-g.closed:
	default:
		t.Fatal("Close returned without closing the socket")
	}
}

// #15 claim 2: the drop returns, and nothing is sealed on the session afterwards.
func TestIssue15DropPrimaryReturns(t *testing.T) {
	for name, drop := range map[string]func(*Server) bool{
		"DropPrimary": (*Server).DropPrimary,
		"DropPrimaryIf": func(s *Server) bool {
			gen, _ := s.PrimaryGen()
			return s.DropPrimaryIf(gen)
		},
	} {
		t.Run(name, func(t *testing.T) {
			srv, _, g := gatedServer(t)
			shim, sess := serverShim(srv), srv.Primary()
			stall(t, g, shim, srv.SendApp)
			dropped := false
			returnsWithin(t, time.Second, name, func() { dropped = drop(srv) })
			if !dropped {
				t.Fatal("nothing was dropped")
			}
			n := numbered(shim)
			_, _ = sess.Write([]byte("data on the dropped session"))
			if _, err := shim.WriteTo(kcpPush(1, []byte{1}), nil); err == nil {
				t.Error("a datagram was sealed on the dropped session")
			}
			time.Sleep(50 * time.Millisecond)
			if m := numbered(shim); m > n {
				t.Errorf("%d datagrams numbered after the drop", m-n)
			}
			select {
			case <-g.closed:
				t.Error("the drop closed the socket")
			default:
			}
		})
	}
}

// #15 claim 3: the read loop handles the promoting datagram and the one after it.
func TestIssue15PromotionReturnsToTheReadLoop(t *testing.T) {
	srv, _, g := gatedServer(t)
	first := srv.Primary()
	stall(t, g, serverShim(srv), srv.SendApp)
	cli2 := anotherClient(t, srv)
	admitted := make(chan error, 1)
	go func() { admitted <- cli2.TakeControlApp(CmdPing, nil) }()
	waitFor(t, "the promotion", func() bool { p := srv.Primary(); return p != nil && p != first })
	// INIT is answered from the read loop.
	probe, err := net.Dial("udp", srv.real.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer probe.Close()
	if _, err := probe.Write(validINIT(srv.dev.kReq, make([]byte, 24), srv.dev.DeviceID)); err != nil {
		t.Fatal(err)
	}
	_ = probe.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := probe.Read(make([]byte, 2048)); err != nil {
		t.Errorf("the read loop does not answer after the promotion: %v", err)
	}
	g.open()
	<-admitted
}

// #15 claim 4, with EndSession and the liveness teardown, which run the same code.
func TestIssue15ClientTeardownReturns(t *testing.T) {
	for name, end := range map[string]func(*Client){
		"Close":      func(c *Client) { c.Close() },
		"EndSession": func(c *Client) { _ = c.EndSession() },
		"liveness":   func(c *Client) { c.teardownIf(c.kcpForTest(), true) },
	} {
		t.Run(name, func(t *testing.T) {
			_, cli, g := gatedClient(t)
			stall(t, g, clientShimOf(cli), cli.SendApp)
			// The longest wait for c.mu while the teardown runs.
			var worst atomic.Int64
			stop := make(chan struct{})
			var wg sync.WaitGroup
			wg.Go(func() {
				for {
					t0 := time.Now()
					cli.mu.Lock()
					cli.mu.Unlock() //lint:ignore SA2001 only the wait matters
					worst.Store(max(worst.Load(), int64(time.Since(t0))))
					select {
					case <-stop:
						return
					case <-time.After(time.Millisecond):
					}
				}
			})
			returnsWithin(t, time.Second, name, func() { end(cli) })
			close(stop)
			wg.Wait()
			if d := time.Duration(worst.Load()); d > 250*time.Millisecond {
				t.Errorf("the client's lock was held for %v", d)
			}
		})
	}
}

func (c *Client) kcpForTest() *kcp.UDPSession {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.kcp
}

// stallPool blocks a write of as many sessions as kcp-go has sender goroutines
// at most, and returns what ends the blocked writes and the pairs.
func stallPool(t *testing.T) (release func(), srvs []*Server, clis []*Client) {
	t.Helper()
	var gates []*gateConn
	for range 8 {
		srv, cli, g := gatedServer(t)
		gates, srvs, clis = append(gates, g), append(srvs, srv), append(clis, cli)
	}
	for i, g := range gates {
		n := g.writes()
		g.shut()
		if err := srvs[i].SendApp(CmdPing, []byte("held up")); err != nil {
			t.Fatal(err)
		}
		waitFor(t, "a blocked write", func() bool { return g.writes() > n })
	}
	release = func() {
		for _, g := range gates {
			g.open()
		}
	}
	t.Cleanup(release)
	return release, srvs, clis
}

// echo sends a message from cli to srv and one back.
func echo(srv *Server, cli *Client, within time.Duration) error {
	if err := cli.SendApp(CmdPing, []byte("ping")); err != nil {
		return err
	}
	p := srv.Primary()
	_ = p.SetReadDeadline(time.Now().Add(within))
	if _, _, err := srv.RecvApp(); err != nil {
		return err
	}
	if err := srv.SendApp(CmdPing, []byte("pong")); err != nil {
		return err
	}
	_ = cli.SetReadDeadline(time.Now().Add(within))
	_, _, err := cli.RecvApp()
	return err
}

// #26 claim 1.
func TestIssue26OtherSessionsSend(t *testing.T) {
	srv, cli, cleanup := loopbackPairApp(t)
	defer cleanup()
	if _, _, err := srv.RecvApp(); err != nil {
		t.Fatal(err)
	}
	stallPool(t)
	if err := echo(srv, cli, time.Second); err != nil {
		t.Fatalf("a session on another socket, with 8 sessions blocked: %v", err)
	}
}

// #26 claim 2.
func TestIssue26OtherClientNotDeclaredDead(t *testing.T) {
	srv, cli, cleanup := loopbackPairApp(t)
	defer cleanup()
	if _, _, err := srv.RecvApp(); err != nil {
		t.Fatal(err)
	}
	stallPool(t)
	for end := time.Now().Add(msDur(SessionDeadMS) + 2*time.Second); time.Now().Before(end); time.Sleep(500 * time.Millisecond) {
		if err := cli.SendApp(CmdPing, []byte("ping")); err != nil {
			t.Fatalf("SendApp: %v", err)
		}
	}
	if cli.SessionDead() {
		t.Fatal("the client was declared dead")
	}
}

// #26 claim 3.
func TestIssue26OtherAdmissionSucceeds(t *testing.T) {
	_, cli, cleanup := loopbackPairIdle(t)
	defer cleanup()
	stallPool(t)
	if err := cli.TakeControlApp(CmdPing, nil); err != nil {
		t.Fatalf("admission over another socket, with 8 sessions blocked: %v", err)
	}
}

// #26 claim 4 (guard).
func TestIssue26BlockedSessionsDeliverOnceReleased(t *testing.T) {
	release, _, clis := stallPool(t)
	time.Sleep(200 * time.Millisecond) // KCP retransmits meanwhile
	release()
	for i, cli := range clis {
		_ = cli.SetReadDeadline(time.Now().Add(5 * time.Second))
		_, got, err := cli.RecvApp()
		if err != nil || string(got) != "held up" {
			t.Errorf("session %d: %q, %v", i, got, err)
		}
	}
}

// A stream larger than any queue still arrives whole and in order once the
// socket takes writes again: what did not fit was lost and is retransmitted.
func TestStallLosesNothing(t *testing.T) {
	srv, cli, g := gatedServer(t)
	g.shut()
	const msgs, size = 10, 20000
	sent := make(chan error, 1)
	go func() {
		for i := range msgs {
			b := make([]byte, size)
			for j := range b {
				b[j] = byte(i + j)
			}
			if err := srv.SendApp(CmdPing, b); err != nil {
				sent <- err
				return
			}
		}
		sent <- nil
	}()
	time.Sleep(time.Second) // dozens of retransmissions of each segment
	g.open()
	_ = cli.SetReadDeadline(time.Now().Add(10 * time.Second))
	for i := range msgs {
		_, got, err := cli.RecvApp()
		if err != nil || len(got) != size || got[0] != byte(i) || got[size-1] != byte((i+size-1)&0xff) {
			t.Fatalf("message %d: %d octets, %v", i, len(got), err)
		}
	}
	if err := <-sent; err != nil {
		t.Fatal(err)
	}
}

// After each call that ends a session, none of what it had queued is written:
// only the write that had begun may complete. The socket works throughout.
func TestNothingLeavesAfterTeardown(t *testing.T) {
	check := func(t *testing.T, g *gateConn, shim *sessionConn, key []byte, c2s bool, before int, end func()) {
		t.Helper()
		n := numbered(shim)
		returnsWithin(t, 3*time.Second, "the teardown", end)
		if n < uint64(before)+20 {
			t.Fatalf("%d datagrams sent by KCP, %d written: too few were queued to tell", n, before)
		}
		g.open()
		time.Sleep(300 * time.Millisecond)
		g.mu.Lock()
		defer g.mu.Unlock()
		for i, d := range g.wrote[before:] {
			if _, err := Open(key, c2s, seqOf(d), d); err == nil {
				t.Errorf("datagram %d written after the teardown is the ended session's, seq %d", i, seqOf(d))
			}
		}
	}
	for name, end := range map[string]func(*testing.T, *Server){
		"Server.Close":  func(_ *testing.T, s *Server) { s.Close() },
		"DropPrimary":   func(_ *testing.T, s *Server) { s.DropPrimary() },
		"DropPrimaryIf": func(_ *testing.T, s *Server) { gen, _ := s.PrimaryGen(); s.DropPrimaryIf(gen) },
		"promotion": func(t *testing.T, s *Server) {
			first := s.Primary()
			cli := anotherClient(t, s)
			go cli.TakeControlApp(CmdPing, nil)
			for deadline := time.Now().Add(2 * time.Second); s.Primary() == first && time.Now().Before(deadline); {
				time.Sleep(time.Millisecond)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			srv, _, g := gatedServer(t)
			shim := serverShim(srv)
			shim.kmu.Lock()
			key := append([]byte(nil), shim.key...)
			shim.kmu.Unlock()
			stall(t, g, shim, srv.SendApp)
			check(t, g, shim, key, false, g.writes(), func() { end(t, srv) })
		})
	}
	for name, end := range map[string]func(*Client){
		"Client.Close": func(c *Client) { c.Close() },
		"EndSession":   func(c *Client) { _ = c.EndSession() },
		"liveness":     func(c *Client) { c.teardownIf(c.kcpForTest(), true) },
		"desync":       func(c *Client) { _ = c.endIfDesync(c.kcpForTest(), ErrDesync) },
		"retake": func(c *Client) { // the new session's writes do not pass the gate
			_ = c.EndSession()
			_ = c.TakeControlApp(CmdPing, nil)
		},
	} {
		t.Run(name, func(t *testing.T) {
			_, cli, g := gatedClient(t)
			shim := clientShimOf(cli)
			shim.kmu.Lock()
			key := append([]byte(nil), shim.key...)
			shim.kmu.Unlock()
			stall(t, g, shim, cli.SendApp)
			check(t, g, shim, key, true, g.writes(), func() { end(cli) })
		})
	}
}
