// Copyright (c) 2025-2026 BlackShield LDA
// SPDX-License-Identifier: Apache-2.0

package v1

import (
	"go/ast"
	"go/parser"
	"go/token"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// Issue #22: what is queued when the liveness timer expires is read before the
// session is ended for it (transport 10.3 rule 4), and the time in which the
// process did not run is not counted.

// expiredPair is an established pair whose client has a message outstanding and
// has its liveness timer expire, once, with hook run between the expiry and the
// decision. The device's answer is held until hook opens the gate.
func expiredPair(t *testing.T, hook func(srv *Server, cli *Client, g *gateConn)) (*Server, *Client) {
	t.Helper()
	srv, cli, g := gatedServer(t)
	waitLedgerEmpty(t, cli)
	g.shut()
	var once sync.Once
	fired := make(chan struct{})
	setPhaseHook(t, func(phase string, _ bool) {
		if phase == "session" {
			once.Do(func() { hook(srv, cli, g); close(fired) })
		}
	})
	if err := cli.SendApp(CmdPing, []byte("x")); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the answer to be held", func() bool {
		sh := serverShim(srv)
		sh.kmu.Lock()
		defer sh.kmu.Unlock()
		return sh.draining
	})
	ageLiveness(cli, 2*SessionDeadMS*time.Millisecond)
	select {
	case <-fired:
	case <-time.After(3 * time.Second):
		t.Error("the timer expired and the read loop did not stop to read")
	}
	return srv, cli
}

// answer lets what the server holds go, and returns when it is in the client's
// socket.
func answer(t *testing.T, srv *Server, g *gateConn) {
	g.open()
	waitFor(t, "the answer to be written", func() bool {
		sh := serverShim(srv)
		sh.kmu.Lock()
		defer sh.kmu.Unlock()
		return !sh.draining
	})
}

// Claims 1, 3 and 4: the read ended by its deadline, the timer has expired and the
// envelope is in the socket. It is processed first, refreshes the session, and
// closes the gate.
func TestIssue22QueuedEnvelopeKeepsTheSession(t *testing.T) {
	var atExpiry int64
	srv, cli := expiredPair(t, func(srv *Server, cli *Client, g *gateConn) {
		atExpiry = cli.lastRx.Load()
		// Behind a datagram that is discarded.
		if _, err := g.PacketConn.WriteTo([]byte{TypeADMIT}, cli.conn.LocalAddr()); err != nil {
			t.Error(err)
		}
		answer(t, srv, g)
	})
	waitFor(t, "the envelope to be accepted", func() bool { return cli.lastRx.Load() > atExpiry })
	waitLedgerEmpty(t, cli)
	ageLiveness(cli, 2*SessionDeadMS*time.Millisecond) // idle from here
	time.Sleep(700 * time.Millisecond)
	if cli.dying.Load() || cli.SessionDead() {
		t.Fatal("a session with its answer in the socket was declared dead")
	}
	if err := cli.SendApp(CmdPing, []byte("again")); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, _, err := srv.RecvApp(); err != nil {
			t.Fatal(err)
		}
	}
}

// Claim 2: nothing is queued, or nothing that is accepted.
func TestIssue22NothingAcceptedIsDead(t *testing.T) {
	junk := func(t *testing.T, srv *Server, cli *Client, b []byte) {
		if _, err := srv.real.(*gateConn).PacketConn.WriteTo(b, cli.conn.LocalAddr()); err != nil {
			t.Error(err)
		}
	}
	for name, hook := range map[string]func(t *testing.T, srv *Server, cli *Client, g *gateConn){
		"nothing": func(*testing.T, *Server, *Client, *gateConn) {},
		"not an envelope": func(t *testing.T, srv *Server, cli *Client, _ *gateConn) {
			junk(t, srv, cli, append(append([]byte(nil), Magic...), make([]byte, AdmitLen)...))
			junk(t, srv, cli, append(append([]byte(nil), Magic...), TypeADMIT))
		},
		"too short": func(t *testing.T, srv *Server, cli *Client, _ *gateConn) {
			junk(t, srv, cli, []byte{TypeADMIT})
		},
		"not authentic": func(t *testing.T, srv *Server, cli *Client, _ *gateConn) {
			b := make([]byte, KcpOverhead+EnvelopeLen)
			b[0] = 0xFF
			junk(t, srv, cli, b)
		},
		"a replay": func(t *testing.T, srv *Server, cli *Client, g *gateConn) {
			g.mu.Lock()
			b := g.wrote[0]
			g.mu.Unlock()
			junk(t, srv, cli, b)
		},
	} {
		t.Run(name, func(t *testing.T) {
			_, cli := expiredPair(t, func(srv *Server, cli *Client, g *gateConn) { hook(t, srv, cli, g) })
			wantReaderDead(t, cli, 3*time.Second)
		})
	}
}

// A datagram that is authentic but no KCP datagram counts, as it does in the loop,
// and the drain goes on after it.
func TestIssue22DrainTreatsADatagramAsTheLoopDoes(t *testing.T) {
	var atExpiry int64
	_, cli := expiredPair(t, func(srv *Server, cli *Client, g *gateConn) {
		atExpiry = cli.lastRx.Load()
		sh := serverShim(srv)
		seq, _ := sh.seq.alloc()
		env, err := Seal(sh.key, false, seq, make([]byte, KcpOverhead))
		if err != nil {
			t.Error(err)
		}
		g.PacketConn.WriteTo(env, cli.conn.LocalAddr())
	})
	waitFor(t, "the envelope to be accepted", func() bool { return cli.lastRx.Load() > atExpiry })
	if cli.dying.Load() {
		t.Error("declared dead")
	}
	if !cli.outstanding.Load() {
		t.Error("a datagram that acknowledges nothing closed the gate")
	}
}

// A stop during the drain, after an envelope has been accepted, is not silence: the
// decision is made at the time the timer was tested, not at a later one.
func TestIssue22StopDuringTheDrain(t *testing.T) {
	const stop = 11000 // ms
	var jumped atomic.Bool
	_, cli := expiredPair(t, func(srv *Server, cli *Client, g *gateConn) {
		sh := serverShim(srv)
		seq, _ := sh.seq.alloc()
		// A window update: it acknowledges nothing, so the gate stays open.
		env, err := Seal(sh.key, false, seq, rawSeg(sh.conv, kcpCmdWins, 0, 0, nil))
		if err != nil {
			t.Error(err)
		}
		// The read loop, which runs this, alone reads onInput. It runs after the
		// envelope's time has been taken, and moves the clock as a stop does.
		onInput := cli.shim.onInput
		cli.shim.onInput = func(shim *sessionConn, pt []byte) {
			onInput(shim, pt)
			if !jumped.Swap(true) {
				cli.stoppedMS.Add(-stop)
			}
		}
		g.PacketConn.WriteTo(env, cli.conn.LocalAddr())
	})
	waitFor(t, "the envelope to be accepted", jumped.Load)
	time.Sleep(700 * time.Millisecond)
	if cli.dying.Load() || cli.SessionDead() {
		t.Error("declared dead after a stop during the drain")
	}
	if !cli.outstanding.Load() {
		t.Error("setup: the gate is closed")
	}
}

// The read loop sets its read's deadline in one place, before it looks at stop. Set
// after that, it would undo the deadline by which a teardown ends the read.
func TestReadLoopSetsOneReadDeadline(t *testing.T) {
	f, err := parser.ParseFile(token.NewFileSet(), "client.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var deadlines, stops []token.Pos
	for _, d := range f.Decls {
		if fn, ok := d.(*ast.FuncDecl); ok && fn.Name.Name == "readLoop" {
			ast.Inspect(fn, func(node ast.Node) bool {
				switch n := node.(type) {
				case *ast.SelectorExpr:
					if n.Sel.Name == "SetReadDeadline" {
						deadlines = append(deadlines, n.Pos())
					}
				case *ast.UnaryExpr:
					if x, ok := n.X.(*ast.Ident); ok && n.Op == token.ARROW && x.Name == "stop" {
						stops = append(stops, n.Pos())
					}
				}
				return true
			})
		}
	}
	if len(deadlines) != 1 || len(stops) != 1 || deadlines[0] > stops[0] {
		t.Errorf("readLoop sets read deadlines at %v and looks at stop at %v, want one of each, in that order", deadlines, stops)
	}
}

// A pass of readPollMS + stoppedOverMS is slow, one that takes longer is a stop, and
// what is taken off is all beyond the poll.
func TestIssue22StopThreshold(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cli, pass := stoppedClient()
		time.Sleep((readPollMS + stoppedOverMS) * time.Millisecond)
		cli.tick(pass)
		if got := cli.stoppedMS.Load(); got != 0 {
			t.Errorf("a pass at the limit: %d ms taken off, want 0", got)
		}
		time.Sleep((readPollMS + stoppedOverMS + 1) * time.Millisecond)
		cli.tick(pass)
		if got := cli.stoppedMS.Load(); got != stoppedOverMS+1 {
			t.Errorf("a pass past the limit: %d ms taken off, want %d", got, stoppedOverMS+1)
		}
	})
}

// stoppedClient is a client with an hour of idleness, data outstanding and no
// connection: what the liveness clock needs.
func stoppedClient() (cli *Client, pass *int64) {
	cli = &Client{base: time.Now()}
	cli.lastRx.Store(cli.monoMS())
	time.Sleep(time.Hour)
	pass = new(int64)
	*pass = cli.monoMS()
	cli.markOutstanding()
	return cli, pass
}

// passesUntilDead runs passes of the read loop, each a poll long and followed by a
// stop, until the timer has expired, and returns the time run.
func passesUntilDead(t *testing.T, cli *Client, pass *int64, stop time.Duration) time.Duration {
	const poll = readPollMS * time.Millisecond
	for ran := time.Duration(0); ; ran += poll {
		if cli.livenessExpired(cli.tick(pass)) {
			return ran
		}
		if ran > 3*SessionDeadMS*time.Millisecond {
			t.Fatal("a dead device is not found")
		}
		time.Sleep(poll + stop)
	}
}

// Claim 5, on a synthetic clock: a stop of any length, at any point, is not silence.
func TestIssue22StopIsNotSilence(t *testing.T) {
	for _, stop := range []time.Duration{11 * time.Second, time.Hour, 30 * 24 * time.Hour} {
		synctest.Test(t, func(t *testing.T) {
			cli, pass := stoppedClient()
			time.Sleep(200 * time.Millisecond)
			time.Sleep(stop)
			if now := cli.tick(pass); cli.livenessExpired(now) {
				t.Errorf("dead after a stop of %v", stop)
			}
			if cli.silentFor(SessionDeadMS) {
				t.Errorf("silent for SESSION_DEAD_MS after a stop of %v, to a reader", stop)
			}
			// stopped between the clock's reading and the decision
			now := cli.tick(pass)
			time.Sleep(stop)
			if cli.livenessExpired(now) {
				t.Errorf("dead after a stop of %v before the decision", stop)
			}
			if now := cli.tick(pass); cli.livenessExpired(now) {
				t.Errorf("dead after a second stop of %v", stop)
			}
			// an envelope accepted, and a write made, after the resume and before
			// the stop is seen
			time.Sleep(stop)
			cli.lastRx.Store(cli.monoMS())
			cli.outstanding.Store(false)
			cli.markOutstanding()
			if ran := passesUntilDead(t, cli, pass, 0); ran < 9*time.Second || ran > 12*time.Second {
				t.Errorf("stop of %v: dead after running for %v more", stop, ran)
			}
		})
	}
}

// Claim 6: a dead device is found after SESSION_DEAD_MS of the time the client has
// run, with or without stops, and a pass that is merely slow counts in full.
func TestIssue22DeadDeviceIsFound(t *testing.T) {
	for stop, want := range map[time.Duration][2]time.Duration{
		0:                      {10 * time.Second, 11 * time.Second},
		400 * time.Millisecond: {5 * time.Second, 7 * time.Second}, // passes of 0.9 s
		2 * time.Second:        {9 * time.Second, 11 * time.Second},
		time.Minute:            {9 * time.Second, 11 * time.Second},
	} {
		synctest.Test(t, func(t *testing.T) {
			cli, pass := stoppedClient()
			if ran := passesUntilDead(t, cli, pass, stop); ran < want[0] || ran > want[1] {
				t.Errorf("stopped for %v in each pass: dead after running for %v, want %v", stop, ran, want)
			}
		})
	}
}

// A stamp that a writer made after the resume is brought back to the clock, also
// when it is stored after the pass that took the stop off.
func TestIssue22StampAheadOfTheClock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cli, pass := stoppedClient()
		time.Sleep(time.Hour)
		since, rx := cli.monoMS(), cli.monoMS() // after the resume
		cli.tick(pass)
		cli.outstandingSince.Store(since)
		cli.lastRx.Store(rx)
		if ran := passesUntilDead(t, cli, pass, 0); ran > 11*time.Second {
			t.Errorf("dead after running for %v", ran)
		}
	})
}

// The drain clears the socket's read deadline on Linux. A teardown that begins
// during it is seen before the next read, which has a deadline of its own.
func TestIssue22TeardownDuringTheDrain(t *testing.T) {
	ended := make(chan error, 1)
	var resumed time.Time
	expiredPair(t, func(srv *Server, cli *Client, g *gateConn) {
		answer(t, srv, g)
		go func() { ended <- cli.EndSession() }()
		waitFor(t, "the teardown to stop the read loop", func() bool {
			cli.mu.Lock()
			defer cli.mu.Unlock()
			return cli.rlStop == nil
		})
		time.Sleep(20 * time.Millisecond) // it has closed stop, and waits
		resumed = time.Now()
	})
	select {
	case err := <-ended:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("EndSession has not returned")
	}
	if d := time.Since(resumed); d > 300*time.Millisecond {
		t.Errorf("EndSession returned %v after the drain: the read loop read once more", d)
	}
}
