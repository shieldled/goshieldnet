// Copyright (c) 2025-2026 BlackShield LDA
// SPDX-License-Identifier: Apache-2.0

package v1

import (
	"bytes"
	"encoding/binary"
	"math"
	"net"
	"strconv"
	"testing"
	"time"

	kcp "github.com/xtaci/kcp-go/v5"
)

// rawSeg builds one KCP segment whose len field is claimed, whatever the
// payload is.
func rawSeg(conv uint32, cmd byte, sn, claimed uint32, payload []byte) []byte {
	b := kcpPush(conv, payload)
	b[4] = cmd
	binary.LittleEndian.PutUint32(b[kcpSnOff:], sn)
	binary.LittleEndian.PutUint32(b[kcpLenOff:], claimed)
	return b
}

func pushSeg(conv, sn uint32, payload []byte) []byte {
	return rawSeg(conv, kcpCmdPush, sn, uint32(len(payload)), payload)
}

// fecWrapped puts a KCP segment where kcp-go's forward error correction reads
// one: after its 8-octet header, whose type octets are typ.
func fecWrapped(seqid uint32, typ uint16, inner []byte) []byte {
	b := make([]byte, 8, 8+len(inner))
	binary.LittleEndian.PutUint32(b, seqid)
	binary.LittleEndian.PutUint16(b[4:], typ)
	binary.LittleEndian.PutUint16(b[6:], uint16(len(inner)+2))
	return append(b, inner...)
}

type kcpDatagram struct {
	name string
	b    []byte
}

func goodDatagrams(conv uint32) []kcpDatagram {
	cat := func(segs ...[]byte) []byte { return bytes.Join(segs, nil) }
	frg := pushSeg(conv, 0, []byte("x"))
	frg[kcpFrgOff] = 3
	return []kcpDatagram{
		{"PUSH", pushSeg(conv, 3, []byte("x"))},
		{"ACK", rawSeg(conv, kcpCmdAck, 0, 0, nil)},
		{"window probe", rawSeg(conv, 83, 0, 0, nil)},
		{"window size", rawSeg(conv, kcpCmdWins, 0, 0, nil)},
		{"ACK with data", rawSeg(conv, kcpCmdAck, 0, 2, []byte("xy"))},
		{"ACK then PUSH", cat(rawSeg(conv, kcpCmdAck, 0, 0, nil), pushSeg(conv, 0, []byte("x")))},
		{"two PUSHes", cat(pushSeg(conv, 0, []byte("x")), pushSeg(conv, 1, []byte("y")))},
		{"PUSH with a fragment number", frg},
		{"largest", pushSeg(conv, 0, make([]byte, internalMTU-KcpOverhead))},
	}
}

func badDatagrams(conv uint32) []kcpDatagram {
	good := pushSeg(conv, 0, []byte("x"))
	after := func(b []byte) []byte { return append(append([]byte(nil), good...), b...) }
	frg := pushSeg(conv, 0, []byte("x"))
	frg[4], frg[5] = 0xf1, 0
	return []kcpDatagram{
		{"empty", nil},
		{"shorter than a header", good[:KcpOverhead-1]},
		{"larger than the KCP MTU", pushSeg(conv, 0, make([]byte, internalMTU-KcpOverhead+1))},
		{"cmd below PUSH", rawSeg(conv, kcpCmdPush-1, 0, 1, []byte("x"))},
		{"cmd above WINS", rawSeg(conv, kcpCmdWins+1, 0, 1, []byte("x"))},
		{"FEC data", fecWrapped(conv, 0xf1, good)},
		{"FEC parity", fecWrapped(conv, 0xf2, good)},
		{"out of band", fecWrapped(conv, 0xf3, good)},
		{"FEC type as cmd", frg},
		{"another conv", pushSeg(conv+1, 0, []byte("x"))},
		{"len one past the end", rawSeg(conv, kcpCmdPush, 0, 2, []byte("x"))},
		{"len 2^31", rawSeg(conv, kcpCmdPush, 0, 1<<31, []byte("x"))},
		{"len 2^32-1", rawSeg(conv, kcpCmdPush, 0, math.MaxUint32, []byte("x"))},
		{"ACK len 2^31", rawSeg(conv, kcpCmdAck, 0, 1<<31, nil)},
		{"PUSH with no data", pushSeg(conv, 0, nil)},
		{"trailing octet", after([]byte{0})},
		{"trailing partial header", after(good[:KcpOverhead-1])},
		{"second segment: another conv", after(pushSeg(conv+1, 1, []byte("y")))},
		{"second segment: unknown cmd", after(rawSeg(conv, 0xf1, 1, 1, []byte("y")))},
		{"second segment: len past the end", after(rawSeg(conv, kcpCmdPush, 1, 2, []byte("y")))},
		{"second segment: len 2^31", after(rawSeg(conv, kcpCmdPush, 1, 1<<31, []byte("y")))},
		{"second segment: PUSH with no data", after(pushSeg(conv, 1, nil))},
	}
}

// Only whole, known segments of the session's conv are handed to kcp-go, on
// either side. (transport 13)
func TestDeliverPassesWellFormedDatagramsOnly(t *testing.T) {
	const conv = 0xC0DE0007
	for _, c2s := range []bool{true, false} {
		delivered := func(b []byte) bool {
			c := newSessionConn(newMockConn(), &net.UDPAddr{}, bytes.Repeat([]byte{0x11}, 32), c2s, conv, 8)
			seen := 0
			c.onInput = func(sh *sessionConn, pt []byte) {
				seen++
				if sh != c || !bytes.Equal(pt, b) || len(c.inbound) != 0 {
					t.Error("onInput wants this shim and datagram, before it is queued")
				}
			}
			in := append([]byte(nil), b...)
			if ok := c.deliver(1, b); ok != (len(c.inbound) == 1) || ok != (seen == 1) {
				t.Errorf("deliver = %v, with %d queued and onInput called %d times", ok, len(c.inbound), seen)
			}
			if !bytes.Equal(in, b) {
				t.Error("deliver changed the caller's buffer")
			}
			return len(c.inbound) == 1
		}
		for _, d := range goodDatagrams(conv) {
			if !delivered(d.b) {
				t.Errorf("c2s=%v %s: dropped, want it delivered", c2s, d.name)
			}
		}
		for _, d := range badDatagrams(conv) {
			if delivered(d.b) {
				t.Errorf("c2s=%v %s: delivered, want it dropped", c2s, d.name)
			}
		}
	}
}

// deviceSend returns a function that sends a KCP datagram to the client as its
// device would: sealed, in sequence, on the live session.
func deviceSend(t *testing.T, srv *Server) (conv uint32, send func([]byte)) {
	t.Helper()
	srv.dev.rec.Lock()
	defer srv.dev.rec.Unlock()
	p := srv.primary
	return p.convID, func(b []byte) {
		t.Helper()
		if _, err := p.shim.WriteTo(b, nil); err != nil {
			t.Fatal(err)
		}
	}
}

func expectStream(t *testing.T, s *kcp.UDPSession, want string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	s.SetReadDeadline(deadline)
	var got []byte
	buf := make([]byte, 64)
	for len(got) < len(want) {
		n, err := s.Read(buf)
		got = append(got, buf[:n]...)
		if err != nil {
			t.Fatalf("read %q, then %v; want %q", got, err, want)
		}
	}
	if string(got) != want {
		t.Fatalf("read %q, want %q", got, want)
	}
}

// The session has no forward error correction: nothing of a datagram marked as
// such reaches the stream, and the stream goes on.
func TestClientIgnoresForwardErrorCorrection(t *testing.T) {
	for _, typ := range []uint16{0xf1, 0xf2, 0xf3} {
		srv, cli, done := loopbackPairApp(t)
		conv, send := deviceSend(t, srv)
		send(fecWrapped(0, typ, pushSeg(conv, 0, []byte("inner"))))
		time.Sleep(50 * time.Millisecond)
		send(pushSeg(conv, 0, []byte("first")))
		expectStream(t, cli.kcp, "first")
		done()
	}
}

// A fragment number inside such a datagram does not reach the stream either.
func TestClientStreamSurvivesWrappedFragment(t *testing.T) {
	srv, cli, done := loopbackPairApp(t)
	defer done()
	conv, send := deviceSend(t, srv)
	inner := pushSeg(conv, 0, []byte("inner"))
	inner[kcpFrgOff] = 200
	send(fecWrapped(0, 0xf1, inner))
	time.Sleep(50 * time.Millisecond)
	send(pushSeg(conv, 0, []byte("first")))
	expectStream(t, cli.kcp, "first")
}

// A PUSH with no data is dropped, and the stream goes on, on either side.
func TestClientStreamSurvivesEmptyPush(t *testing.T) {
	srv, cli, done := loopbackPairApp(t)
	defer done()
	conv, send := deviceSend(t, srv)
	send(pushSeg(conv, 0, nil))
	time.Sleep(50 * time.Millisecond)
	send(append(pushSeg(conv, 0, []byte("a")), pushSeg(conv, 1, []byte("b"))...))
	expectStream(t, cli.kcp, "ab")
}

func TestServerStreamSurvivesEmptyPush(t *testing.T) {
	srv, cli, done := loopbackPairIdle(t)
	defer done()
	if err := cli.TakeControl([]byte("x")); err != nil {
		t.Fatal(err)
	}
	p := srv.Primary()
	expectStream(t, p, "x")
	if _, err := cli.shim.WriteTo(pushSeg(cli.convID, 1, nil), nil); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	if _, err := cli.shim.WriteTo(pushSeg(cli.convID, 1, []byte("y")), nil); err != nil {
		t.Fatal(err)
	}
	expectStream(t, p, "y")
}

// A len that does not fit a 32-bit int: the datagram is dropped on every
// platform, along with the segments before it.
func TestSegmentLenPastInt32(t *testing.T) {
	srv, cli, done := loopbackPairApp(t)
	defer done()
	conv, send := deviceSend(t, srv)
	for _, claimed := range []uint32{1 << 31, math.MaxUint32} {
		send(rawSeg(conv, kcpCmdPush, 0, claimed, []byte("x")))
		send(append(pushSeg(conv, 0, []byte("stale")), rawSeg(conv, kcpCmdPush, 1, claimed, []byte("x"))...))
		if _, err := cli.shim.WriteTo(rawSeg(cli.convID, kcpCmdPush, 1, claimed, []byte("x")), nil); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(50 * time.Millisecond)
	send(pushSeg(conv, 0, []byte("first")))
	expectStream(t, cli.kcp, "first")
}

// A dropped datagram's una acknowledges nothing, so data stays outstanding, and
// it does not confirm the promotion. It was authenticated all the same, which
// is what the client's liveness clock counts (transport 10.3).
func TestClientDroppedDatagramIsNotAnAcknowledgement(t *testing.T) {
	srv, cli, done := loopbackPairApp(t)
	defer done()
	conv, send := deviceSend(t, srv)
	waitFor(t, "the promoting message to be acknowledged", func() bool { return !cli.outstanding.Load() })
	for _, d := range badDatagrams(conv) {
		if len(d.b) < KcpOverhead || len(d.b) > internalMTU {
			continue // never an envelope (transport 5.7)
		}
		confirmed := make(chan struct{})
		cli.mu.Lock()
		cli.state, cli.firstAck = stAwaitPushAck, confirmed
		cli.mu.Unlock()
		cli.markOutstanding()
		old := cli.monoMS() - 5000
		cli.lastRx.Store(old)

		binary.LittleEndian.PutUint32(d.b[kcpUnaOff:], 1)
		send(d.b)
		waitFor(t, d.name+" to count for liveness", func() bool { return cli.lastRx.Load() != old })
		time.Sleep(20 * time.Millisecond)
		if !cli.outstanding.Load() {
			t.Errorf("%s: its una closed the outstanding gate", d.name)
		}
		select {
		case <-confirmed:
			t.Errorf("%s: it confirmed the promotion", d.name)
			continue
		default:
		}

		ack := rawSeg(conv, kcpCmdAck, 0, 0, nil)
		binary.LittleEndian.PutUint32(ack[kcpUnaOff:], 1)
		send(ack)
		select {
		case <-confirmed:
		case <-time.After(2 * time.Second):
			t.Fatalf("after %s: a well-formed datagram did not confirm the promotion", d.name)
		}
		if cli.outstanding.Load() {
			t.Errorf("after %s: a well-formed acknowledgement left the gate open", d.name)
		}
	}
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(2 * time.Second); !ok(); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

// transport 12.2: a malformed segment after the promoting one does not undo the
// promotion. The datagram itself is not delivered, as it is not on an
// established session; the peer's retransmission is.
func TestPromotionWithMalformedTail(t *testing.T) {
	const conv = 0x11223344
	for _, d := range badDatagrams(conv) {
		first := KcpOverhead + 1 // the promoting segment of those that have a tail
		if len(d.b) <= first || len(d.b) > internalMTU || !wellFormed(d.b[:first], conv) {
			continue
		}
		t.Run(d.name, func(t *testing.T) {
			dev, _ := testDevice()
			mock := newMockConn()
			defer mock.Close()
			srv := NewServer(dev, mock)
			defer srv.Close()
			addr := &net.UDPAddr{IP: net.IPv4(192, 168, 4, 2), Port: 5000}
			keys := readmit(t, srv, mock, addr, 0xA1)
			deliver := func(seq uint64, b []byte) {
				env, err := Seal(keys.KKcpC2S, true, seq, b)
				if err != nil {
					t.Fatal(err)
				}
				srv.handlePacket(env, addr)
			}
			deliver(1, d.b)
			p := srv.Primary()
			if p == nil {
				t.Fatal("not promoted")
			}
			deliver(2, pushSeg(conv, 0, []byte("again")))
			expectStream(t, p, "again")
			deliver(3, d.b)
			deliver(4, pushSeg(conv, 1, []byte("more")))
			expectStream(t, p, "more")
		})
	}
}

// FuzzWellFormed holds wellFormed against kcp-go's parser: what it passes kcp-go
// accepts whole, and what it refuses kcp-go refuses too, except where the rule
// here is the stricter one. kcp-go is not given what is longer than its buffers.
func FuzzWellFormed(f *testing.F) {
	const conv = 0xC0DE0007
	for _, d := range append(goodDatagrams(conv), badDatagrams(conv)...) {
		f.Add(d.b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		ok := wellFormed(b, conv)
		if len(b) > internalMTU {
			if ok {
				t.Fatalf("passed %d octets", len(b))
			}
			return
		}
		segs, rest, emptyPush := 0, len(b), false
		walkSegments(b, func(seg []byte) {
			segs++
			rest -= len(seg)
			emptyPush = emptyPush || (seg[4] == kcpCmdPush && len(seg) == KcpOverhead)
		})
		if ok && (segs == 0 || rest != 0) {
			t.Fatalf("passed %d segments and %d octets that are none of them", segs, rest)
		}
		if !ok && strconv.IntSize == 32 {
			return // kcp-go's len check is for 64-bit platforms
		}
		k := kcp.NewKCP(conv, func([]byte, int) {})
		k.WndSize(128, 1024)
		ret := k.Input(append([]byte(nil), b...), kcp.IKCP_PACKET_REGULAR, false)
		if ok && ret != 0 {
			t.Fatalf("passed a datagram that kcp-go refuses: %d", ret)
		}
		stricter := emptyPush || (rest > 0 && rest < KcpOverhead)
		if !ok && ret == 0 && !stricter {
			t.Fatal("refused a datagram that kcp-go accepts")
		}
		if ok && len(b) >= 6 {
			if m := binary.LittleEndian.Uint16(b[4:]); m >= 0xf1 && m <= 0xf3 {
				t.Fatalf("passed a datagram that kcp-go reads as type %#x", m)
			}
		}
	})
}
