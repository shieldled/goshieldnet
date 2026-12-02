// Copyright (c) 2025-2026 BlackShield LDA
// SPDX-License-Identifier: Apache-2.0

package v1

import (
	"bytes"
	"errors"
	"io"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"strconv"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	kcp "github.com/xtaci/kcp-go/v5"
)

// Issue 6: Serve returned on any read error, and on Windows a datagram larger
// than the read buffer is one (WSAEMSGSIZE).

var (
	errTestRead  = errors.New("test: read failed")
	serveErrPeer = &net.UDPAddr{IP: net.IPv4(192, 168, 4, 2), Port: 5000}
)

// scriptConn is a mockConn whose reads the test scripts: read is called with
// the number of the call, from 1.
type scriptConn struct {
	*mockConn
	n       atomic.Int32
	read    func(n int, p []byte) (int, net.Addr, error)
	onClose func() // called by Close, if set
}

func (c *scriptConn) Close() error {
	if c.onClose != nil {
		c.onClose()
	}
	return c.mockConn.Close()
}

func (c *scriptConn) ReadFrom(p []byte) (int, net.Addr, error) {
	return c.read(int(c.n.Add(1)), p)
}

// block is a read that waits until the socket is closed.
func (c *scriptConn) block(p []byte) (int, net.Addr, error) { return c.mockConn.ReadFrom(p) }

// readDatagram reads datagram into p, and fails when it does not fit, as
// Windows does (WSAEMSGSIZE). Elsewhere the excess is dropped without an error.
func readDatagram(p, datagram []byte) (int, net.Addr, error) {
	n := copy(p, datagram)
	if n < len(datagram) {
		return n, serveErrPeer, errTestRead
	}
	return n, serveErrPeer, nil
}

// truncErrConn makes a real socket read that way on every system.
type truncErrConn struct{ net.PacketConn }

func (c truncErrConn) ReadFrom(p []byte) (int, net.Addr, error) {
	b := make([]byte, 1<<16)
	n, addr, err := c.PacketConn.ReadFrom(b)
	if err != nil {
		return 0, nil, err
	}
	n, _, err = readDatagram(p, b[:n])
	return n, addr, err
}

// serveScript starts Serve over a scriptConn. init is an INIT that the server
// answers; returned is closed when Serve returns. Call it in a synctest bubble.
func serveScript(read func(c *scriptConn, init []byte, n int, p []byte) (int, net.Addr, error)) (srv *Server, c *scriptConn, returned chan struct{}) {
	dev, deviceID := testDevice()
	init := validINIT(dev.kReq, bytes.Repeat([]byte{0xAB}, 24), deviceID)
	c = &scriptConn{mockConn: newMockConn()}
	c.read = func(n int, p []byte) (int, net.Addr, error) { return read(c, init, n, p) }
	srv = NewServer(dev, c)
	return srv, c, startServe(srv)
}

func startServe(srv *Server) (returned chan struct{}) {
	returned = make(chan struct{})
	go func() {
		srv.Serve()
		close(returned)
	}()
	return returned
}

func hasReturned(returned chan struct{}) bool {
	select {
	case <-returned:
		return true
	default:
		return false
	}
}

// Claim 1: after one failed read Serve goes on, the socket stays open and the
// next datagram is answered.
func TestIssue6Claim1ServeContinuesAfterReadError(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv, c, returned := serveScript(func(c *scriptConn, init []byte, n int, p []byte) (int, net.Addr, error) {
			switch n {
			case 1:
				return 0, nil, errTestRead
			case 2:
				return readDatagram(p, init)
			}
			return c.block(p)
		})
		defer srv.Close()
		time.Sleep(time.Second)
		synctest.Wait()
		if hasReturned(returned) {
			t.Fatal("Serve returned after one read error")
		}
		if hasReturned(c.done) {
			t.Fatal("the socket was closed after one read error")
		}
		if c.count() != 1 {
			t.Fatalf("%d replies to the INIT that followed a read error, want 1", c.count())
		}
	})
}

// Guard: a failure that follows a good read is retried without a wait, so that
// failures alternating with datagrams do not slow the datagrams down.
func TestIssue6SingleReadErrorIsRetriedAtOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const rounds = 100
		var last time.Time
		start := time.Now()
		srv, c, _ := serveScript(func(c *scriptConn, init []byte, n int, p []byte) (int, net.Addr, error) {
			switch {
			case n > 2*rounds:
				return c.block(p)
			case n%2 == 1:
				return 0, nil, errTestRead
			}
			last = time.Now()
			return readDatagram(p, init)
		})
		defer srv.Close()
		time.Sleep(time.Minute)
		synctest.Wait()
		if c.count() != rounds {
			t.Fatalf("%d of %d INITs answered", c.count(), rounds)
		}
		if d := last.Sub(start); d != 0 {
			t.Errorf("%d datagrams, each after one failed read, took %s, want no wait", rounds, d)
		}
	})
}

// A datagram longer than WIRE_MTU is dropped before it is copied out of the
// read buffer, so that a sender, who needs no key, makes the server allocate
// no more than that for one.
func TestServeDoesNotCopyDatagramsOverWireMTU(t *testing.T) {
	for _, size := range []int{WireMTU + 1, 65507} {
		t.Run(strconv.Itoa(size), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const datagrams = 10_000
				var before, after runtime.MemStats
				srv, c, _ := serveScript(func(c *scriptConn, init []byte, n int, p []byte) (int, net.Addr, error) {
					switch {
					case n == 1:
						runtime.ReadMemStats(&before)
					case n == datagrams+1:
						runtime.ReadMemStats(&after)
						return readDatagram(p, init)
					case n > datagrams+1:
						return c.block(p)
					}
					return min(size, len(p)), serveErrPeer, nil
				})
				defer srv.Close()
				synctest.Wait()
				if c.count() != 1 {
					t.Fatalf("%d replies to the INIT after the datagrams, want 1", c.count())
				}
				if got, copies := after.TotalAlloc-before.TotalAlloc, uint64(datagrams*size); got > copies/10 {
					t.Errorf("%d datagrams of %d octets allocated %d octets, want far fewer than their own %d", datagrams, size, got, copies)
				}
			})
		})
	}
}

// Guard: such a datagram is a good read, so it resets the wait.
func TestServeOversizedDatagramResetsBackoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const rounds = 100
		var last time.Time
		start := time.Now()
		srv, c, _ := serveScript(func(c *scriptConn, init []byte, n int, p []byte) (int, net.Addr, error) {
			switch {
			case n == 2*rounds+1:
				last = time.Now()
				return readDatagram(p, init)
			case n > 2*rounds+1:
				return c.block(p)
			case n%2 == 1:
				return 0, nil, errTestRead
			}
			return WireMTU + 1, serveErrPeer, nil
		})
		defer srv.Close()
		time.Sleep(time.Minute)
		synctest.Wait()
		if c.count() != 1 {
			t.Fatalf("%d replies, want 1", c.count())
		}
		if d := last.Sub(start); d != 0 {
			t.Errorf("%d failed reads, each followed by an oversized datagram, took %s, want no wait", rounds, d)
		}
	})
}

// Guard (9.4 item 5): oversized datagrams do not delay the valid one that
// follows them, so each must be an ordinary read, not a failed one.
func TestIssue6OversizedDatagramsDoNotDelayAValidOne(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// A run of each. The last two are the most UDP carries, over IPv4 and IPv6.
		sizes := []int{2049, 9000, 65507, 65527}
		var answered time.Duration
		start := time.Now()
		srv, c, _ := serveScript(func(c *scriptConn, init []byte, n int, p []byte) (int, net.Addr, error) {
			switch {
			case n <= 100:
				return readDatagram(p, make([]byte, sizes[n*len(sizes)/101]))
			case n == 101:
				answered = time.Since(start)
				return readDatagram(p, init)
			}
			return c.block(p)
		})
		defer srv.Close()
		time.Sleep(time.Minute)
		synctest.Wait()
		if c.count() != 1 {
			t.Fatalf("%d replies, want 1: to the INIT, and to no oversized datagram", c.count())
		}
		if answered != 0 {
			t.Errorf("100 oversized datagrams delayed the next one by %s, want no delay", answered)
		}
	})
}

// admitOver runs f against a server on a real socket, and again with that
// socket failing a truncated read on every system (truncErrConn).
func admitOver(t *testing.T, f func(t *testing.T, srv *Server, addr *net.UDPAddr, dial func(*testing.T) *Client)) {
	psk := bytes.Repeat([]byte{0x33}, 32)
	deviceID := []byte{9, 8, 7, 6, 5, 4, 3, 2}
	local := []netip.Prefix{netip.MustParsePrefix("127.0.0.1/8")}
	for _, tc := range []struct {
		name string
		wrap func(net.PacketConn) net.PacketConn
	}{
		{"socket", func(c net.PacketConn) net.PacketConn { return c }},
		{"truncation is an error", func(c net.PacketConn) net.PacketConn { return truncErrConn{c} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sconn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			dev := mustDev(NewDevice(psk, deviceID, bytes.Repeat([]byte{0x44}, 32),
				[]byte{0, 1, 2, 3, 4, 5, 6, 7}, local, 8000))
			srv := NewServer(dev, tc.wrap(sconn))
			srv.skipSrcCheck = true
			go srv.Serve()
			defer srv.Close()
			addr := sconn.LocalAddr().(*net.UDPAddr)
			f(t, srv, addr, func(t *testing.T) *Client {
				cli, err := NewClient(addr.String(), psk, deviceID, local)
				if err != nil {
					t.Fatal(err)
				}
				cli.skipSrcCheck = true
				t.Cleanup(func() { cli.Close() })
				return cli
			})
		})
	}
}

// sendFrom sends b to the server from a socket of its own, which has no key and
// no session.
func sendFrom(t *testing.T, addr *net.UDPAddr, b []byte) {
	t.Helper()
	tx, err := net.DialUDP("udp", nil, addr)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Close()
	if _, err := tx.Write(b); err != nil {
		if len(b) > 9216 { // macOS's default limit (net.inet.udp.maxdgram)
			t.Skipf("cannot send %d octets here: %v", len(b), err)
		}
		t.Fatal(err)
	}
}

// Claim 2: a client admits after one unauthenticated datagram larger than the
// 2048-octet buffer Serve had.
func TestIssue6Claim2AdmitAfterOversizedDatagram(t *testing.T) {
	for _, size := range []int{2049, 65507} {
		t.Run(strconv.Itoa(size), func(t *testing.T) {
			admitOver(t, func(t *testing.T, srv *Server, addr *net.UDPAddr, dial func(*testing.T) *Client) {
				sendFrom(t, addr, make([]byte, size))
				if err := dial(t).TakeControl([]byte("after")); err != nil {
					t.Fatalf("take control after a %d-octet datagram: %v", size, err)
				}
			})
		})
	}
}

// Claim 3: an established session survives such a datagram.
func TestIssue6Claim3SessionSurvivesOversizedDatagram(t *testing.T) {
	admitOver(t, func(t *testing.T, srv *Server, addr *net.UDPAddr, dial func(*testing.T) *Client) {
		cli, sess := admitAndOversize(t, srv, addr, dial)
		if _, err := cli.Send([]byte("still here")); err != nil {
			t.Fatalf("send after the oversized datagram: %v", err)
		}
		if got := readN(t, sess, len("still here")); string(got) != "still here" {
			t.Errorf("the device read %q", got)
		}
		if srv.Primary() != sess {
			t.Error("the session was replaced after the oversized datagram")
		}
	})
}

// Guard: the session then still carries datagrams of WIRE_MTU octets, in both
// directions.
func TestIssue6FullSizeDatagramsAfterOversizedOne(t *testing.T) {
	admitOver(t, func(t *testing.T, srv *Server, addr *net.UDPAddr, dial func(*testing.T) *Client) {
		cli, sess := admitAndOversize(t, srv, addr, dial)
		msg := bytes.Repeat([]byte("0123456789abcdef"), 4096/16) // four segments, three of them full
		if _, err := cli.Send(msg); err != nil {
			t.Fatalf("send after the oversized datagram: %v", err)
		}
		if got := readN(t, sess, len(msg)); !bytes.Equal(got, msg) {
			t.Error("the device read another message than the client sent")
		}
		if _, err := sess.Write(msg); err != nil {
			t.Fatalf("device write: %v", err)
		}
		cli.SetReadDeadline(time.Now().Add(5 * time.Second))
		got := make([]byte, len(msg))
		for n := 0; n < len(got); {
			m, err := cli.Recv(got[n:])
			if err != nil {
				t.Fatalf("receive after the oversized datagram: %v", err)
			}
			n += m
		}
		if !bytes.Equal(got, msg) {
			t.Error("the client read another message than the device sent")
		}
	})
}

// admitAndOversize admits a client, then sends the server 2049 octets from
// elsewhere.
func admitAndOversize(t *testing.T, srv *Server, addr *net.UDPAddr, dial func(*testing.T) *Client) (*Client, *kcp.UDPSession) {
	t.Helper()
	cli := dial(t)
	if err := cli.TakeControl([]byte("first")); err != nil {
		t.Fatalf("take control: %v", err)
	}
	sess := primaryOf(t, srv)
	readN(t, sess, len("first"))
	sendFrom(t, addr, make([]byte, 2049))
	return cli, sess
}

// Guard (9.4 item 1): a valid INIT with octets after it gets no reply, so the
// read must not cut a datagram down to a length that is accepted.
func TestIssue6OversizedINITGetsNoReply(t *testing.T) {
	admitOver(t, func(t *testing.T, srv *Server, addr *net.UDPAddr, dial func(*testing.T) *Client) {
		tx, err := net.DialUDP("udp", nil, addr)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Close()
		init := validINIT(srv.dev.kReq, bytes.Repeat([]byte{0xAB}, 24), srv.dev.DeviceID)
		if _, err := tx.Write(append(append([]byte(nil), init...), make([]byte, 2049-len(init))...)); err != nil {
			t.Fatal(err)
		}
		probeINIT(t, srv, addr)
		tx.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		if n, err := tx.Read(make([]byte, 2048)); err == nil {
			t.Errorf("a %d-octet reply to an INIT padded to 2049 octets, want none", n)
		}
	})
}

// probeINIT sends a valid INIT from a socket of its own and waits for the
// RETRY.
func probeINIT(t *testing.T, srv *Server, addr *net.UDPAddr) {
	t.Helper()
	tx, err := net.DialUDP("udp", nil, addr)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Close()
	if _, err := tx.Write(validINIT(srv.dev.kReq, bytes.Repeat([]byte{0xCD}, 24), srv.dev.DeviceID)); err != nil {
		t.Fatal(err)
	}
	tx.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := tx.Read(make([]byte, 2048)); err != nil {
		t.Fatalf("no reply to a valid INIT: %v", err)
	}
}

func readN(t *testing.T, sess *kcp.UDPSession, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	sess.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(sess, b); err != nil {
		t.Fatalf("device read on the session: %v", err)
	}
	return b
}

// Claim 4: Serve returns when the Server or its socket is closed while it
// waits for a datagram, on a real socket, whose error wraps net.ErrClosed.
func TestIssue6Claim4ServeReturnsWhenClosed(t *testing.T) {
	for _, tc := range []struct {
		name  string
		close func(*Server, net.PacketConn)
	}{
		{"Close", func(s *Server, _ net.PacketConn) { s.Close() }},
		{"socket closed by its owner", func(_ *Server, c net.PacketConn) { c.Close() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sconn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			dev, _ := testDevice()
			srv := NewServer(dev, sconn)
			srv.skipSrcCheck = true
			returned := startServe(srv)
			defer srv.Close()
			probeINIT(t, srv, sconn.LocalAddr().(*net.UDPAddr)) // Serve is reading
			tc.close(srv, sconn)
			select {
			case <-returned:
			case <-time.After(5 * time.Second):
				t.Fatal("Serve did not return")
			}
		})
	}
}

// Claim 4, the other way out: Close ends Serve during the wait between failed
// reads, on a connection that never reports net.ErrClosed, and without
// waiting the rest of it.
func TestIssue6Claim4CloseDuringReadErrors(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv, _, returned := serveScript(func(*scriptConn, []byte, int, []byte) (int, net.Addr, error) {
			time.Sleep(time.Microsecond) // a Serve that does not wait would stop the clock
			return 0, nil, errTestRead
		})
		defer srv.Close()
		time.Sleep(time.Minute + time.Millisecond/2)
		synctest.Wait()
		if hasReturned(returned) {
			t.Fatal("Serve returned before Close")
		}
		srv.Close()
		closedAt := time.Now()
		select {
		case <-returned:
		case <-time.After(time.Hour):
			t.Fatal("Serve did not return after Close")
		}
		if d := time.Since(closedAt); d > time.Millisecond {
			t.Errorf("Serve returned %s after Close, want at once", d)
		}
	})
}

// A socket whose Close panics, in a caller that recovers, does not leave Serve
// waiting for it: Serve still ends, and wipes the device.
func TestServeReturnsAfterSocketClosePanics(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const closePanic = "test: Close"
		srv, c, returned := serveScript(func(*scriptConn, []byte, int, []byte) (int, net.Addr, error) {
			time.Sleep(time.Microsecond) // a Serve that does not wait would stop the clock
			return 0, nil, errTestRead
		})
		defer srv.Close() // ends a Serve that did not return
		time.Sleep(time.Minute + time.Millisecond/2)
		synctest.Wait()
		if hasReturned(returned) {
			t.Fatal("Serve returned before Close")
		}
		first := true
		c.onClose = func() {
			if first {
				first = false
				panic(closePanic)
			}
		}
		func() {
			defer func() {
				if r := recover(); r != closePanic {
					t.Errorf("Close panicked with %v, want the socket's %q", r, closePanic)
				}
			}()
			srv.Close()
		}()
		time.Sleep(time.Second)
		synctest.Wait()
		if !hasReturned(returned) {
			t.Fatal("Serve did not return after a Close that panicked")
		}
		if !bytes.Equal(srv.dev.kReq, make([]byte, len(srv.dev.kReq))) {
			t.Error("the device was not wiped")
		}
	})
}

// failingConn is a socket whose reads all fail once failing is set.
type failingConn struct {
	net.PacketConn
	failing  atomic.Bool
	failures atomic.Int32
	closes   atomic.Int32
}

func (c *failingConn) ReadFrom(p []byte) (int, net.Addr, error) {
	var n int
	var addr net.Addr
	var err error
	if !c.failing.Load() {
		n, addr, err = c.PacketConn.ReadFrom(p)
	}
	if c.failing.Load() {
		c.failures.Add(1)
		return 0, nil, errTestRead
	}
	return n, addr, err
}

func (c *failingConn) Close() error {
	c.closes.Add(1)
	return c.PacketConn.Close()
}

// Guard: Serve, leaving the wait because Close was called, does not close the
// socket before Close has retired the session and closed it itself; otherwise
// Close would report that the socket was already closed.
func TestIssue6ServeDoesNotOvertakeClose(t *testing.T) {
	sconn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	c := &failingConn{PacketConn: sconn}
	addr := sconn.LocalAddr().(*net.UDPAddr)
	dev, deviceID := testDevice()
	srv := NewServer(dev, c)
	srv.skipSrcCheck = true
	returned := startServe(srv)
	defer srv.Close()
	cli, err := NewClient(addr.String(), testPSK, deviceID, []netip.Prefix{netip.MustParsePrefix("127.0.0.1/8")})
	if err != nil {
		t.Fatal(err)
	}
	cli.skipSrcCheck = true
	defer cli.Close()
	if err := cli.TakeControl([]byte("first")); err != nil {
		t.Fatalf("take control: %v", err)
	}
	primaryOf(t, srv)

	srv.dev.rec.Lock()
	shim := srv.primary.shim
	srv.dev.rec.Unlock()
	c.failing.Store(true)
	sendFrom(t, addr, []byte("ends the read in progress"))
	shim.kmu.Lock() // holds Close where it wipes the session's key
	closed := make(chan error, 1)
	go func() { closed <- srv.Close() }()
	<-srv.closed
	// Serve goes through more waits with Close in progress.
	seen := c.failures.Load()
	for deadline := time.Now().Add(5 * time.Second); c.failures.Load() < seen+3; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Error("Serve stopped reading while Close was retiring the session")
			break
		}
	}
	if c.closes.Load() != 0 {
		t.Error("the socket was closed while Close was retiring the session")
	}
	shim.kmu.Unlock()
	timeout := time.After(5 * time.Second)
	select {
	case err := <-closed:
		if err != nil {
			t.Errorf("Close: %v", err)
		}
	case <-timeout:
		t.Fatal("Close did not return")
	}
	select {
	case <-returned:
	case <-timeout:
		t.Fatal("Serve did not return after Close")
	}
}

// Claim 5: a read that fails every time is not a busy loop; nor does the wait
// grow until the server is deaf: a datagram that arrives after ten minutes of
// failures is read within a fraction of a second.
func TestIssue6Claim5RepeatedReadErrorDoesNotSpin(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const failFor = 10 * time.Minute
		var recovered time.Duration
		var gaps []time.Duration // between the first reads
		start := time.Now()
		last := start
		srv, c, returned := serveScript(func(c *scriptConn, init []byte, n int, p []byte) (int, net.Addr, error) {
			if d := time.Since(last); n > 1 && len(gaps) < 10 {
				gaps = append(gaps, d)
			}
			last = time.Now()
			d := time.Since(start)
			if recovered == 0 && d >= failFor {
				recovered = d
				return readDatagram(p, init)
			}
			if recovered != 0 || n > 1_000_000 { // a spin is reported, not run for ever
				return c.block(p)
			}
			return 0, nil, errTestRead
		})
		defer srv.Close()
		time.Sleep(failFor / 2)
		synctest.Wait()
		if hasReturned(returned) {
			t.Fatal("Serve returned on a read error")
		}
		n := int(c.n.Load())
		if perSecond := n / int((failFor / 2).Seconds()); perSecond > 20 {
			t.Fatalf("%d failed reads in %s (%d per second): Serve is spinning", n, failFor/2, perSecond)
		}
		ms := time.Millisecond
		want := []time.Duration{0, ms, 2 * ms, 4 * ms, 8 * ms, 16 * ms, 32 * ms, 64 * ms, 100 * ms, 100 * ms}
		if !slices.Equal(gaps, want) {
			t.Errorf("waits between failed reads %v, want %v", gaps, want)
		}
		time.Sleep(failFor)
		synctest.Wait()
		if c.count() != 1 {
			t.Fatalf("%d replies to the INIT that followed the failures, want 1", c.count())
		}
		if late := recovered - failFor; late > 250*time.Millisecond {
			t.Errorf("the first datagram after the failures was read %s late", late)
		}
	})
}
