// Copyright (c) 2025-2026 BlackShield LDA
// SPDX-License-Identifier: Apache-2.0

package v1

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"testing"
	"time"
)

// sled 3.3 ties an answer to its command by MessageNum, which every session
// counts from 1. SendAppGen and its siblings keep an answer in the session of its
// command.

type sendGenFunc func(gen uint32, msgType uint32, payload []byte) error

func sendGenFuncs(srv *Server) map[string]sendGenFunc {
	return map[string]sendGenFunc{
		"SendAppGen":           srv.SendAppGen,
		"SendAppPaddedGen":     srv.SendAppPaddedGen,
		"SendAppCompressedGen": srv.SendAppCompressedGen,
	}
}

// secondClient is another controller of srv's device, on its own port.
func secondClient(t *testing.T, srv *Server) *Client {
	t.Helper()
	cli, err := NewClient(srv.real.LocalAddr().String(), bytes.Repeat([]byte{0x33}, 32),
		[]byte{9, 8, 7, 6, 5, 4, 3, 2}, []netip.Prefix{netip.MustParsePrefix("127.0.0.1/8")})
	if err != nil {
		t.Fatal(err)
	}
	cli.skipSrcCheck = true
	t.Cleanup(func() { cli.Close() })
	return cli
}

// readMsg reads one message on srv and returns its number and generation.
func readMsg(t *testing.T, srv *Server) (uint64, uint32) {
	t.Helper()
	srv.Primary().SetReadDeadline(time.Now().Add(5 * time.Second))
	_, num, _, gen, err := srv.RecvAppNumGen()
	if err != nil {
		t.Fatal(err)
	}
	return num, gen
}

// expectMsg reads the next message on cli and requires it to be the session's
// message num with the given payload.
func expectMsg(t *testing.T, cli *Client, num uint64, want string) {
	t.Helper()
	cli.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, n, got, err := cli.RecvAppNum()
	if err != nil || n != num || string(got) != want {
		t.Fatalf("read message %d %q, %v; want message %d %q", n, got, err, num, want)
	}
}

// An answer to a session that another controller's, or its own controller's next
// one, has replaced is refused; nothing of it reaches the new session, which is
// answered as usual.
func TestSendGenRefusedOnceSessionReplaced(t *testing.T) {
	for _, same := range []bool{false, true} {
		t.Run(fmt.Sprintf("same controller %v", same), func(t *testing.T) {
			srv, a, done := loopbackPairApp(t)
			defer done()
			readMsg(t, srv)
			if err := a.SendAppPadded(CmdOff, nil); err != nil {
				t.Fatal(err)
			}
			numA, genA := readMsg(t, srv)

			b := a
			if same {
				a.EndSession()
			} else {
				b = secondClient(t, srv)
			}
			if err := b.TakeControlApp(CmdPing, nil); err != nil {
				t.Fatal(err)
			}
			if err := b.SendAppPadded(CmdOn, nil); err != nil {
				t.Fatal(err)
			}
			for name, send := range sendGenFuncs(srv) {
				if err := send(genA, RespAck, []byte("to A")); !errors.Is(err, ErrSessionClosed) {
					t.Errorf("%s for the replaced session: %v, want ErrSessionClosed", name, err)
				}
			}
			readMsg(t, srv)
			numB, genB := readMsg(t, srv)
			if numA != numB || genA == genB {
				t.Fatalf("numbers %d and %d, generations %d and %d", numA, numB, genA, genB)
			}
			num := uint64(0)
			for name, send := range sendGenFuncs(srv) {
				if err := send(genB, RespAck, []byte(name)); err != nil {
					t.Fatalf("%s for the current session: %v", name, err)
				}
				num++
				expectMsg(t, b, num, name)
			}
		})
	}
}

// Without the session the answer is for, the error is ErrSessionClosed, whatever
// other session there is or was. A send bound to none keeps its own.
func TestSendGenWithoutItsSession(t *testing.T) {
	srv, cli, done := loopbackPairIdle(t)
	defer done()
	refused := func(when string, gen uint32) {
		t.Helper()
		for name, send := range sendGenFuncs(srv) {
			if err := send(gen, RespAck, nil); !errors.Is(err, ErrSessionClosed) {
				t.Errorf("%s, %s: %v, want ErrSessionClosed", when, name, err)
			}
		}
	}
	refused("before any session", 0)
	refused("before any session", 1)
	if err := srv.SendAppPadded(RespAck, nil); !errors.Is(err, ErrNotEstablished) {
		t.Errorf("SendAppPadded before any session: %v", err)
	}
	if err := cli.TakeControlApp(CmdPing, nil); err != nil {
		t.Fatal(err)
	}
	_, gen := readMsg(t, srv)
	refused("no session has generation 0", 0)
	refused("a generation to come", gen+1)
	if err := srv.SendAppPadded(RespAck, []byte("any")); err != nil {
		t.Fatal(err)
	}
	expectMsg(t, cli, 1, "any")
	if !srv.DropPrimaryIf(gen) {
		t.Fatal("not dropped")
	}
	refused("after DropPrimaryIf", gen)
	if err := srv.SendAppPadded(RespAck, nil); !errors.Is(err, ErrNotEstablished) {
		t.Errorf("SendAppPadded after DropPrimaryIf: %v", err)
	}
}

// A send that was waiting for another one when its session was replaced.
func TestSendGenWaitingWhenSessionReplaced(t *testing.T) {
	srv, _, done := loopbackPairApp(t)
	defer done()
	_, genA := readMsg(t, srv)
	srv.dev.rec.Lock()
	pa := srv.primary
	srv.dev.rec.Unlock()
	pa.app.txMu.Lock()
	result := make(chan error, 1)
	go func() { result <- srv.SendAppPaddedGen(genA, RespAck, []byte("to A")) }()
	time.Sleep(50 * time.Millisecond)
	b := secondClient(t, srv)
	err := b.TakeControlApp(CmdPing, nil)
	waitFor(t, "A's session to be closed", func() bool {
		select {
		case <-pa.shim.closed:
			return true
		default:
			return err != nil
		}
	})
	pa.app.txMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if err := <-result; !errors.Is(err, ErrSessionClosed) {
		t.Errorf("the waiting send: %v, want ErrSessionClosed", err)
	}
	_, genB := readMsg(t, srv)
	if err := srv.SendAppPaddedGen(genB, RespAck, []byte("to B")); err != nil {
		t.Fatal(err)
	}
	expectMsg(t, b, 1, "to B")
}

// Each takes the category of the call it is named after: the frames are alike.
func TestSendGenCategories(t *testing.T) {
	srv, cli, done := loopbackPairApp(t)
	defer done()
	_, gen := readMsg(t, srv)
	payload := make([]byte, 600)
	frame := func(err error) int {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 4096)
		cli.SetReadDeadline(time.Now().Add(5 * time.Second))
		n, err := cli.kcp.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	plain := frame(srv.SendApp(RespAck, payload))
	padded := frame(srv.SendAppPadded(RespAck, payload))
	compressed := frame(srv.SendAppCompressed(RespAck, payload))
	if !(compressed < plain && plain < padded) {
		t.Fatalf("frames of %d, %d and %d octets do not tell the calls apart", compressed, plain, padded)
	}
	if n := frame(srv.SendAppGen(gen, RespAck, payload)); n != plain {
		t.Errorf("SendAppGen: %d octets, SendApp %d", n, plain)
	}
	if n := frame(srv.SendAppPaddedGen(gen, RespAck, payload)); n != padded {
		t.Errorf("SendAppPaddedGen: %d octets, SendAppPadded %d", n, padded)
	}
	if n := frame(srv.SendAppCompressedGen(gen, RespAck, payload)); n != compressed {
		t.Errorf("SendAppCompressedGen: %d octets, SendAppCompressed %d", n, compressed)
	}
}

// Two controllers take the device from each other while it answers each message
// after a delay: neither ever reads an answer to the other's.
func TestSendGenDuringTakeovers(t *testing.T) {
	srv, a, done := loopbackPairIdle(t)
	defer done()
	go func() {
		for {
			kind, num, payload, gen, err := srv.RecvAppNumGen()
			if errors.Is(err, ErrNotEstablished) {
				select {
				case <-srv.closed:
					return
				case <-time.After(time.Millisecond):
				}
				continue
			}
			if err != nil {
				continue
			}
			go func() {
				time.Sleep(time.Duration(num%4) * 10 * time.Millisecond)
				srv.SendAppPaddedGen(gen, kind|0x80, payload)
			}()
		}
	}()
	clients := []*Client{a, secondClient(t, srv)}
	answers := 0
	for i := range 12 {
		cli, name := clients[i%2], fmt.Sprintf("session %d", i)
		if err := cli.TakeControlApp(CmdPing, []byte(name)); err != nil {
			t.Fatal(err)
		}
		for range 6 {
			if err := cli.SendAppPadded(CmdPing, []byte(name)); err != nil {
				t.Fatal(err)
			}
		}
		cli.SetReadDeadline(time.Now().Add(25 * time.Millisecond))
		for {
			_, _, got, err := cli.RecvAppNum()
			if err != nil {
				break
			}
			answers++
			if string(got) != name {
				t.Fatalf("%s read %q", name, got)
			}
		}
		cli.EndSession()
	}
	if answers == 0 {
		t.Fatal("no answer was read")
	}
}
