// Copyright (c) 2025-2026 BlackShield LDA
// SPDX-License-Identifier: Apache-2.0

package v1

import (
	"errors"
	"fmt"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// Issue #7: SEND_QUEUE_MAX bounds what a session has written to KCP and not yet
// had acknowledged (transport 12.5), whatever the message sizes.

// frameOverhead is what an uncompressed, unpadded message adds to its payload:
// the 20-octet header and the 16-octet tag.
const frameOverhead = appHeaderSize + 16

// deafConn is the server's socket. While deaf it discards everything that
// arrives, so the server neither takes the client's acknowledgements nor
// acknowledges the client's data.
type deafConn struct {
	net.PacketConn
	deaf atomic.Bool
}

func (d *deafConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		n, a, err := d.PacketConn.ReadFrom(p)
		if err != nil || !d.deaf.Load() {
			return n, a, err
		}
	}
}

// capPair is an established app-mode pair with SendQueueMax q on both ends (0
// for the default), MaxMsgPayload as large as q allows, and send windows that
// only the cap limits. Both ends read until their session ends.
func capPair(t *testing.T, q int) (*Server, *Client, *deafConn) {
	t.Helper()
	var dc *deafConn
	srv, cli, cleanup := loopbackPairConf(t,
		func(pc net.PacketConn) net.PacketConn {
			dc = &deafConn{PacketConn: pc}
			return dc
		},
		func(s *Server, c *Client) {
			s.SendQueueMax, s.MaxMsgPayload = q, q
			c.SendQueueMax, c.MaxMsgPayload = q, q
			s.Tuning.SndWnd, c.Tuning.SndWnd = 4096, 4096
			s.Tuning.RcvWnd, c.Tuning.RcvWnd = 128, 128
		})
	t.Cleanup(cleanup)
	if err := cli.TakeControlApp(CmdPing, nil); err != nil {
		t.Fatalf("admission: %v", err)
	}
	if _, _, err := srv.RecvApp(); err != nil {
		t.Fatalf("the promoting message: %v", err)
	}
	go func() {
		for {
			if _, _, err := srv.RecvApp(); err != nil {
				return
			}
		}
	}()
	go func() {
		for {
			if _, _, err := cli.RecvApp(); err != nil {
				return
			}
		}
	}()
	settle(t, srv, cli)
	return srv, cli, dc
}

// queuesEmpty reports whether both send queues are empty; sendledger_test.go sets
// it. Where the count does not exist (the tests run at the base), settle waits.
var queuesEmpty func(*Server, *Client) bool

// settle sends a message in each direction and waits until both send queues are
// empty.
func settle(t *testing.T, srv *Server, cli *Client) {
	t.Helper()
	if err := cli.SendApp(CmdPing, nil); err != nil {
		t.Fatalf("client send on an idle session: %v", err)
	}
	if err := srv.SendApp(CmdPing, nil); err != nil {
		t.Fatalf("server send on an idle session: %v", err)
	}
	if queuesEmpty == nil {
		time.Sleep(200 * time.Millisecond)
		return
	}
	for deadline := time.Now().Add(5 * time.Second); !queuesEmpty(srv, cli); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the send queues did not drain on a live link")
		}
	}
}

// acceptedBeforeFull sends size-octet payloads until one is refused and returns
// the octets accepted, framing included.
func acceptedBeforeFull(t *testing.T, size, overhead int, send func([]byte) error) int {
	t.Helper()
	total := 0
	for {
		err := send(make([]byte, size))
		if errors.Is(err, ErrSendQueueFull) {
			return total
		}
		if err != nil {
			t.Fatalf("after %d octets: %v", total, err)
		}
		if total += size + overhead; total > 8<<20 {
			t.Fatal("8 MiB accepted from a peer that acknowledges nothing")
		}
	}
}

type capCase struct {
	q, size int
	// least is the least that must be accepted: how much of the cap whole
	// messages of this size fill, where the window is not what stops them.
	least int
}

var capCases = []capCase{
	{0, 20000, 20036},
	{131072, 100000, 100036},
	{131072, 50000, 100072},
	{1 << 20, 1000000, 1000036},
	{0, 16348, 32768}, // two messages fill the cap exactly
	{0, 100, 1},
	{10, 64, 100}, // below the smallest padded message: counts as 100
}

func effectiveCap(q int) int {
	switch {
	case q == 0:
		return SendQueueMaxDefault
	case q < 100:
		return 100
	}
	return q
}

func checkCap(t *testing.T, tc capCase, got int) {
	t.Helper()
	if limit := effectiveCap(tc.q); got > limit {
		t.Errorf("accepted %d octets with no acknowledgement, SEND_QUEUE_MAX is %d", got, limit)
	}
	if got < tc.least {
		t.Errorf("accepted %d octets, %d fit", got, tc.least)
	}
}

func TestIssue7ServerNeverQueuesPastSendQueueMax(t *testing.T) {
	for _, tc := range capCases {
		t.Run(fmt.Sprintf("cap %d, %d-octet payloads", tc.q, tc.size), func(t *testing.T) {
			t.Parallel()
			srv, _, dc := capPair(t, tc.q)
			dc.deaf.Store(true)
			checkCap(t, tc, acceptedBeforeFull(t, tc.size, frameOverhead, func(p []byte) error {
				return srv.SendApp(CmdPing, p)
			}))
		})
	}
}

func TestIssue7ClientNeverQueuesPastSendQueueMax(t *testing.T) {
	for _, tc := range capCases {
		t.Run(fmt.Sprintf("cap %d, %d-octet payloads", tc.q, tc.size), func(t *testing.T) {
			t.Parallel()
			_, cli, dc := capPair(t, tc.q)
			dc.deaf.Store(true)
			checkCap(t, tc, acceptedBeforeFull(t, tc.size, frameOverhead, func(p []byte) error {
				return cli.SendApp(CmdPing, p)
			}))
		})
	}
}

// The deprecated raw write is bounded like the framed ones.
func TestIssue7ClientRawSendNeverQueuesPastSendQueueMax(t *testing.T) {
	tc := capCase{q: 131072, size: 100000, least: 100000}
	_, cli, dc := capPair(t, tc.q)
	dc.deaf.Store(true)
	checkCap(t, tc, acceptedBeforeFull(t, tc.size, 0, func(p []byte) error {
		_, err := cli.Send(p)
		return err
	}))
}

// Raw writes on Primary that were all acknowledged before the first send leave
// the cap as it was.
func TestIssue7AcknowledgedRawPrimaryWritesLeaveTheCap(t *testing.T) {
	const q = 131072
	var dc *deafConn
	srv, cli, cleanup := loopbackPairConf(t,
		func(pc net.PacketConn) net.PacketConn {
			dc = &deafConn{PacketConn: pc}
			return dc
		},
		func(s *Server, c *Client) {
			s.SendQueueMax, s.MaxMsgPayload = q, q
			s.Tuning.SndWnd, c.Tuning.RcvWnd = 4096, 128
		})
	defer cleanup()
	if err := cli.TakeControl([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	const raw = 400000
	got := make(chan int, 1)
	go func() {
		buf, n := make([]byte, 4096), 0
		for n < raw {
			m, err := cli.Recv(buf)
			if err != nil {
				break
			}
			n += m
		}
		got <- n
	}()
	for i := 0; i < raw/4000; i++ {
		if _, err := srv.Primary().Write(make([]byte, 4000)); err != nil {
			t.Fatal(err)
		}
	}
	if n := <-got; n != raw {
		t.Fatalf("the client read %d raw octets, want %d", n, raw)
	}
	time.Sleep(300 * time.Millisecond) // the last acknowledgements
	dc.deaf.Store(true)
	checkCap(t, capCase{q: q, least: 100036}, acceptedBeforeFull(t, 100000, frameOverhead, func(p []byte) error {
		return srv.SendApp(CmdPing, p)
	}))
}

// A queue that was full accepts writes again once it has drained, and no octet
// stays charged: far more than the cap then goes through, in mixed sizes.
func TestIssue7WritesResumeOnceTheQueueDrains(t *testing.T) {
	for _, side := range []string{"server", "client"} {
		t.Run(side, func(t *testing.T) {
			t.Parallel()
			srv, cli, dc := capPair(t, 0)
			send := srv.SendApp
			if side == "client" {
				send = cli.SendApp
			}
			dc.deaf.Store(true)
			acceptedBeforeFull(t, 20000, frameOverhead, func(p []byte) error { return send(CmdPing, p) })
			dc.deaf.Store(false)
			for i, n := range []int{20000, 1, 100, 1320, 1321, 32732, 5000, 0, 32732, 32732} {
				var err error
				for try := 0; try < 4; try++ { // KCP's backed-off retransmission comes first
					if err = send(CmdPing, make([]byte, n)); !errors.Is(err, ErrSendQueueFull) {
						break
					}
				}
				if err != nil {
					t.Fatalf("message %d (%d octets) after the queue drained: %v", i, n, err)
				}
			}
		})
	}
}

// The largest message, header included, fits an empty queue: it is accepted, and
// one octet more is refused for good rather than for now.
func TestIssue7LargestMessageFitsAnEmptyQueue(t *testing.T) {
	for _, q := range []int{0, 8192 + 16, 100, 10} {
		t.Run(fmt.Sprintf("cap %d", q), func(t *testing.T) {
			t.Parallel()
			srv, cli, _ := capPair(t, q)
			largest := effectiveCap(q) - frameOverhead
			for side, send := range map[string]func(uint32, []byte) error{"server": srv.SendApp, "client": cli.SendApp} {
				if err := send(CmdPing, make([]byte, largest+1)); !errors.Is(err, ErrPayloadTooLarge) {
					t.Errorf("%s, %d octets: err = %v, want ErrPayloadTooLarge", side, largest+1, err)
				}
				settle(t, srv, cli)
				if err := send(CmdPing, make([]byte, largest)); err != nil {
					t.Errorf("%s, %d octets on an empty queue: %v", side, largest, err)
				}
			}
		})
	}
}

// A control message can be sent padded under any cap, however small.
func TestIssue7SmallestPaddedMessageAlwaysFits(t *testing.T) {
	srv, cli, _ := capPair(t, 10)
	for side, send := range map[string]func(uint32, []byte) error{"server": srv.SendAppPadded, "client": cli.SendAppPadded} {
		if err := send(CmdPing, make([]byte, 64)); err != nil {
			t.Errorf("%s: %v", side, err)
		}
	}
}

// An explicit MaxMsgPayload below the cap still limits what is sent.
func TestIssue7MaxMsgPayloadStillLimitsSends(t *testing.T) {
	srv, cli, cleanup := loopbackPairConf(t, nil, func(s *Server, c *Client) {
		s.MaxMsgPayload, c.MaxMsgPayload = 4096, 4096
	})
	defer cleanup()
	if err := cli.TakeControlApp(CmdPing, nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := srv.RecvApp(); err != nil {
		t.Fatal(err)
	}
	for side, send := range map[string]func(uint32, []byte) error{"server": srv.SendApp, "client": cli.SendApp} {
		if err := send(CmdPing, make([]byte, 4096-16)); err != nil {
			t.Errorf("%s at MaxMsgPayload: %v", side, err)
		}
		if err := send(CmdPing, make([]byte, 4096-16+1)); !errors.Is(err, ErrPayloadTooLarge) {
			t.Errorf("%s above MaxMsgPayload: err = %v, want ErrPayloadTooLarge", side, err)
		}
	}
}

// The receive bound is not the send limit: an end with the defaults still reads
// a message of Size 32768, which it can no longer send.
func TestIssue7ReceiveBoundUnchanged(t *testing.T) {
	for _, receiver := range []string{"server", "client"} {
		t.Run(receiver, func(t *testing.T) {
			t.Parallel()
			const n = MaxMsgPayloadDefault - 16
			srv, cli, cleanup := loopbackPairConf(t, nil, func(s *Server, c *Client) {
				if receiver == "server" {
					c.SendQueueMax, c.MaxMsgPayload = 1<<17, 1<<17
				} else {
					s.SendQueueMax, s.MaxMsgPayload = 1<<17, 1<<17
				}
			})
			defer cleanup()
			if err := cli.TakeControlApp(CmdPing, nil); err != nil {
				t.Fatal(err)
			}
			if _, _, err := srv.RecvApp(); err != nil {
				t.Fatal(err)
			}
			send, recv := cli.SendApp, srv.RecvApp
			if receiver == "client" {
				send, recv = srv.SendApp, cli.RecvApp
			}
			if err := send(CmdPing, make([]byte, n)); err != nil {
				t.Fatal(err)
			}
			_, p, err := recv()
			if err != nil || len(p) != n {
				t.Fatalf("read %d octets, err %v, want %d", len(p), err, n)
			}
		})
	}
}

// A sender waiting for room writes as soon as acknowledgements make it.
func TestIssue7WaitingSenderIsWokenByRoom(t *testing.T) {
	for _, side := range []string{"server", "client"} {
		t.Run(side, func(t *testing.T) {
			t.Parallel()
			srv, cli, _ := capPair(t, 131072)
			send := srv.SendApp
			if side == "client" {
				send = cli.SendApp
			}
			for i := 0; i < 5; i++ {
				start := time.Now()
				if err := send(CmdPing, make([]byte, 100000)); err != nil {
					t.Fatalf("message %d: %v", i, err)
				}
				if d := time.Since(start); d > msDur(SendBlockedMS)/2 {
					t.Errorf("message %d waited %v on a link that acknowledges at once", i, d)
				}
			}
		})
	}
}

// A refused write has waited SendBlockedMS, no more and no less.
func TestIssue7RefusalComesAfterSendBlockedMS(t *testing.T) {
	srv, _, dc := capPair(t, 131072)
	dc.deaf.Store(true)
	send := func(p []byte) error { return srv.SendApp(CmdPing, p) }
	acceptedBeforeFull(t, 100000, frameOverhead, send)
	start := time.Now()
	if err := send(make([]byte, 100000)); !errors.Is(err, ErrSendQueueFull) {
		t.Fatalf("err = %v, want ErrSendQueueFull", err)
	}
	if d, want := time.Since(start), msDur(SendBlockedMS); d < want-100*time.Millisecond || d > want+time.Second {
		t.Errorf("refused after %v, want %v", d, want)
	}
}

// A sender waiting for room is released when its session ends.
func TestIssue7EndOfSessionReleasesAWaitingSender(t *testing.T) {
	for _, side := range []string{"server", "client"} {
		t.Run(side, func(t *testing.T) {
			t.Parallel()
			srv, cli, dc := capPair(t, 131072)
			dc.deaf.Store(true)
			send, end, want := srv.SendApp, func() { srv.DropPrimary() }, ErrSessionClosed
			if side == "client" {
				send, end, want = cli.SendApp, func() { cli.EndSession() }, ErrNotEstablished
			}
			if err := send(CmdPing, make([]byte, 100000)); err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			time.AfterFunc(300*time.Millisecond, end)
			if err := send(CmdPing, make([]byte, 100000)); !errors.Is(err, want) {
				t.Errorf("err = %v, want %v", err, want)
			}
			if d := time.Since(start); d > msDur(SendBlockedMS)-500*time.Millisecond {
				t.Errorf("the sender waited %v after its session ended", d)
			}
		})
	}
}
