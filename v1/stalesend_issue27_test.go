// Copyright (c) 2025-2026 BlackShield LDA
// SPDX-License-Identifier: Apache-2.0

package v1

import (
	"bytes"
	"context"
	"errors"
	"runtime"
	"strings"
	"testing"
	"time"
)

// Issue #27: a send that began on a session that has since ended, and been followed
// by another, leaves the new one alone.

// sends27 are the client's send calls. Those that take a MessageNum are app.
var sends27 = []struct {
	name string
	app  bool
	send func(*Client) error
}{
	{"SendApp", true, func(c *Client) error { return c.SendApp(CmdPing, []byte("stale")) }},
	{"SendAppPaddedContext", true, func(c *Client) error {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		return c.SendAppPaddedContext(ctx, CmdPing, []byte("stale"))
	}},
	{"SendAppBulk", true, func(c *Client) error { return c.SendAppBulk(CmdPing, bytes.Repeat([]byte("stale"), 100)) }},
	{"Send", false, func(c *Client) error { _, err := c.Send([]byte("stale")); return err }},
}

// pair27 is an established pair whose client's clock is a minute old.
func pair27(t *testing.T, app bool) (*Server, *Client) {
	t.Helper()
	srv, cli, cleanup := loopbackPairConf(t, nil, func(_ *Server, c *Client) { c.base = time.Now().Add(-time.Minute) })
	t.Cleanup(cleanup)
	take27(t, cli, app)
	return srv, cli
}

// take27 admits cli and waits until the session is idle: all of it acknowledged.
func take27(t *testing.T, cli *Client, app bool) {
	t.Helper()
	var err error
	if app {
		err = cli.TakeControlApp(CmdPing, nil)
	} else {
		err = cli.TakeControl([]byte("first"))
	}
	if err != nil {
		t.Fatalf("admission: %v", err)
	}
	idle27(t, cli)
}

func idle27(t *testing.T, cli *Client) {
	t.Helper()
	shim := clientShimOf(cli)
	waitFor(t, "the acknowledgement", func() bool {
		shim.ledger.mu.Lock()
		defer shim.ledger.mu.Unlock()
		return shim.ledger.unsent+shim.ledger.inFlight == 0 && !cli.outstanding.Load()
	})
}

// inCall waits until a goroutine is blocked in the client's method of that name.
func inCall(t *testing.T, method string) {
	t.Helper()
	waitFor(t, "a blocked "+method, func() bool {
		b := make([]byte, 1<<20)
		for _, g := range strings.Split(string(b[:runtime.Stack(b, true)]), "\n\n") {
			head, _, _ := strings.Cut(g, "\n")
			if strings.Contains(g, "(*Client)."+method+"(") && (strings.Contains(head, "chan send") || strings.Contains(head, "select")) {
				return true
			}
		}
		return false
	})
}

// held27 runs send, holds it at a point, and has event happen meanwhile.
var held27 = map[string]func(t *testing.T, cli *Client, app bool, send func(*Client) error, event func()) error{
	"waiting for its turn": func(t *testing.T, cli *Client, app bool, send func(*Client) error, event func()) error {
		cli.txMu <- struct{}{}
		done := make(chan error, 1)
		go func() { done <- send(cli) }()
		method := "sendApp"
		if !app {
			method = "Send"
		}
		inCall(t, method)
		event()
		<-cli.txMu
		return <-done
	},
	"before its write": func(t *testing.T, cli *Client, _ bool, send func(*Client) error, event func()) error {
		testHookBeforeSendWrite = event
		defer func() { testHookBeforeSendWrite = nil }()
		return send(cli)
	},
}

func TestIssue27StaleSend(t *testing.T) {
	for point, held := range held27 {
		for _, s := range sends27 {
			t.Run(s.name+" "+point, func(t *testing.T) {
				srv, cli := pair27(t, s.app)
				var tx uint64
				err := held(t, cli, s.app, s.send, func() {
					if err := cli.EndSession(); err != nil {
						t.Fatalf("EndSession: %v", err)
					}
					take27(t, cli, s.app)
					tx = cli.LastTxNum()
				})
				// Claim 6: it fails, as a send on a session torn down does.
				if !errors.Is(err, ErrNotEstablished) {
					t.Errorf("the stale send: %v, want ErrNotEstablished", err)
				}
				// Claim 1 (5 for Send): the new session's gate.
				if cli.outstanding.Load() {
					t.Error("the stale send opened the new session's gate")
				}
				// Claim 3.
				if n := cli.LastTxNum(); n != tx {
					t.Errorf("LastTxNum went from %d to %d", tx, n)
				}
				// Claim 2 (5 for Send): silent and idle for longer than SESSION_DEAD_MS,
				// the session is not dead at the read loop's next tick.
				long := cli.monoMS() - 2*SessionDeadMS
				cli.lastRx.Store(long)
				cli.outstandingSince.Store(long)
				time.Sleep(700 * time.Millisecond)
				if cli.SessionDead() || stateOf(cli) != stEstablished {
					t.Fatal("the new session, idle, was declared dead")
				}
				// Claim 6: a send on the current session is not affected.
				if err := s.send(cli); err != nil {
					t.Errorf("the next send: %v", err)
				}
				if n := cli.LastTxNum(); s.app && n != tx+1 {
					t.Errorf("the next send took MessageNum %d, want %d", n, tx+1)
				}
				idle27(t, cli)
				if !s.app {
					return
				}
				// What the device gets of the new session: its two messages.
				p := primaryOf(t, srv)
				_ = p.SetReadDeadline(time.Now().Add(3 * time.Second))
				for _, want := range []uint64{tx, tx + 1} {
					if _, n, _, err := srv.RecvAppNum(); err != nil || n != want {
						t.Errorf("the device got message %d, err %v, want %d", n, err, want)
					}
				}
			})
		}
	}
}

// Claim 4: a sender whose turn comes between the reset of the counter and the
// framing of the promoting message, which keeps MessageNum 1.
func TestIssue27PromotingMessageNum(t *testing.T) {
	srv, cli := pair27(t, true)
	if err := cli.SendApp(CmdPing, nil); err != nil {
		t.Fatal(err)
	}
	cli.txMu <- struct{}{}
	done := make(chan error, 1)
	go func() { done <- cli.SendApp(CmdPing, []byte("stale")) }()
	inCall(t, "sendApp")
	if err := cli.EndSession(); err != nil {
		t.Fatalf("EndSession: %v", err)
	}
	var stale error
	testHookBeforeFirstFrame = func() {
		<-cli.txMu
		stale = <-done
	}
	defer func() { testHookBeforeFirstFrame = nil }()
	if err := cli.TakeControlApp(CmdPing, []byte("first")); err != nil {
		t.Fatalf("admission: %v", err)
	}
	if !errors.Is(stale, ErrNotEstablished) {
		t.Errorf("the stale send: %v, want ErrNotEstablished", stale)
	}
	if n := cli.LastTxNum(); n != 1 {
		t.Errorf("LastTxNum %d after the admission, want 1", n)
	}
	p := primaryOf(t, srv)
	_ = p.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, n, b, err := srv.RecvAppNum(); err != nil || n != 1 || string(b) != "first" {
		t.Errorf("the promoting message: number %d, %q, err %v, want 1", n, b, err)
	}
}

// The gate is opened under the lock that a teardown clears the session under: a
// sender cannot be held between its check and the gate while a session goes by.
func TestIssue27GateOpenedUnderTheLock(t *testing.T) {
	for _, s := range sends27 {
		_, cli := pair27(t, s.app)
		free := true
		testHookMidMarkOutstanding = func() {
			for range 100 { // the lock may also be held by another for a moment
				if cli.mu.TryLock() {
					cli.mu.Unlock()
					return
				}
				time.Sleep(time.Millisecond)
			}
			free = false
		}
		err := s.send(cli)
		testHookMidMarkOutstanding = nil
		if err != nil || free {
			t.Errorf("%s: err %v, opened the gate with the lock free: %v", s.name, err, free)
		}
	}
}

// The promoting PUSH of an attempt whose session a reader has ended meanwhile: the
// gate of the session admitted after it stays closed.
func TestIssue27StaleFirstWrite(t *testing.T) {
	_, cli, cleanup := loopbackPairIdle(t)
	defer cleanup()
	testHookBeforeFirstWrite = func() {
		testHookBeforeFirstWrite = nil
		cli.mu.Lock()
		sess := cli.kcp
		cli.mu.Unlock()
		cli.teardownIf(sess, false) // as endIfDesync does
		take27(t, cli, true)
	}
	if err := cli.TakeControlApp(CmdPing, nil); err == nil || errors.Is(err, ErrNotIdle) {
		t.Errorf("the attempt whose session ended: %v", err)
	}
	if cli.outstanding.Load() {
		t.Error("it opened the new session's gate")
	}
	if err := cli.SendApp(CmdPing, nil); err != nil {
		t.Errorf("a send on the new session: %v", err)
	}
}

// Claim 6: without a new session too, and the reason is the session's.
func TestIssue27StaleSendNoNewSession(t *testing.T) {
	for point, held := range held27 {
		for _, s := range sends27 {
			for _, dead := range []bool{false, true} {
				_, cli := pair27(t, s.app)
				want := ErrNotEstablished
				if dead {
					want = ErrSessionDead
				}
				err := held(t, cli, s.app, s.send, func() { cli.teardownAs(dead) })
				if !errors.Is(err, want) {
					t.Errorf("%s %s, dead %v: %v, want %v", s.name, point, dead, err, want)
				}
			}
		}
	}
}
