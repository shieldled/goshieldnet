// Copyright (c) 2025-2026 BlackShield LDA
// SPDX-License-Identifier: Apache-2.0

package v1

import (
	"bytes"
	"errors"
	"net"
	"net/netip"
	"syscall"
	"testing"
	"time"
)

// icmpRig is a client on loopback and the device it addresses, whose socket the
// test opens and closes: a datagram the client sends while it is closed is
// answered by the kernel with a port unreachable, which stays pending on the
// client's connected socket until its next call.
type icmpRig struct {
	t    *testing.T
	dev  *Device
	cli  *Client
	addr *net.UDPAddr
	sock *net.UDPConn
}

func newICMPRig(t *testing.T) *icmpRig {
	t.Helper()
	psk, id := bytes.Repeat([]byte{0x33}, 32), []byte{9, 8, 7, 6, 5, 4, 3, 2}
	local := []netip.Prefix{netip.MustParsePrefix("127.0.0.1/8")}
	r := &icmpRig{t: t, dev: mustDev(NewDevice(psk, id, bytes.Repeat([]byte{0x44}, 32),
		[]byte{0, 1, 2, 3, 4, 5, 6, 7}, local, 8000))}
	r.addr = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}
	r.open()
	r.addr = r.sock.LocalAddr().(*net.UDPAddr)
	cli, err := NewClient(r.addr.String(), psk, id, local)
	if err != nil {
		t.Fatal(err)
	}
	cli.skipSrcCheck = true
	r.cli = cli
	t.Cleanup(func() { cli.Close(); r.sock.Close() })
	return r
}

func (r *icmpRig) open() {
	r.t.Helper()
	sock, err := net.ListenUDP("udp4", r.addr)
	if errors.Is(err, syscall.EADDRINUSE) {
		r.t.Skip("the device's port was taken while its socket was closed")
	}
	if err != nil {
		r.t.Fatal(err)
	}
	r.sock = sock
}

// leaveError closes the device's socket, leaves an ICMP error pending on the
// client's, and opens the device's again. A socket of the test's own shows that
// this kernel reports one at all.
func (r *icmpRig) leaveError() {
	r.t.Helper()
	probe, err := net.DialUDP("udp4", nil, r.addr)
	if err != nil {
		r.t.Fatal(err)
	}
	defer probe.Close()
	r.sock.Close()
	for _, c := range []*net.UDPConn{probe, r.cli.conn} {
		if _, err := c.Write([]byte("x")); err != nil {
			r.t.Fatal(err)
		}
	}
	time.Sleep(50 * time.Millisecond)
	_, err = probe.Write([]byte("x"))
	if !errors.Is(err, syscall.ECONNREFUSED) {
		r.t.Skipf("no pending ICMP error here: %v", err)
	}
	r.open()
}

// read returns the next datagram of the given class, or fails after d.
func (r *icmpRig) read(class Class, d time.Duration) ([]byte, netip.AddrPort) {
	r.t.Helper()
	buf := make([]byte, 2048)
	r.sock.SetReadDeadline(time.Now().Add(d))
	for {
		n, from, err := r.sock.ReadFromUDPAddrPort(buf)
		if err != nil {
			r.t.Fatalf("no datagram of class %v: %v", class, err)
		}
		if classifyDatagram(RoleDevice, buf[:n]) == class {
			return buf[:n], from
		}
	}
}

func (r *icmpRig) reply(b []byte, to netip.AddrPort) {
	r.t.Helper()
	if b == nil {
		r.t.Fatal("the device refused the client's message")
	}
	if _, err := r.sock.WriteToUDPAddrPort(b, to); err != nil {
		r.t.Fatal(err)
	}
}

// serve hands the rest of the admission to a Server on the device's socket and
// returns the client's result.
func (r *icmpRig) serve(result <-chan error) error {
	r.t.Helper()
	srv := NewServer(r.dev, r.sock)
	srv.skipSrcCheck = true
	go srv.Serve()
	r.t.Cleanup(func() { srv.Close() })
	select {
	case err := <-result:
		return err
	case <-time.After(10 * time.Second):
		r.t.Fatal("the attempt did not end")
		return nil
	}
}

// noResend fails the test if an admission timer expires.
func noResend(t *testing.T) {
	setPhaseHook(t, func(phase string, final bool) {
		t.Errorf("the %s timer expired (final %v)", phase, final)
	})
}

func (r *icmpRig) takeControl() <-chan error {
	result := make(chan error, 1)
	go func() { result <- r.cli.TakeControlApp(CmdPing, nil) }()
	return result
}

// transport 9.4 item 4: an ICMP error left on the socket before the attempt
// does not cost the first INIT.
func TestTransport94PendingICMPKeepsFirstINIT(t *testing.T) {
	r := newICMPRig(t)
	noResend(t)
	r.leaveError()
	if err := r.serve(r.takeControl()); err != nil {
		t.Fatalf("TakeControlApp: %v", err)
	}
}

// The same for the first FINISH: the error arrives between the RETRY and it.
func TestTransport94PendingICMPKeepsFirstFINISH(t *testing.T) {
	r := newICMPRig(t)
	noResend(t)
	result := r.takeControl()
	init, from := r.read(ClassINIT, 5*time.Second)
	func() {
		r.cli.mu.Lock() // the client takes the RETRY and waits here before FINISH
		defer r.cli.mu.Unlock()
		r.reply(r.dev.handleINIT(init, from, 8000), from)
		time.Sleep(100 * time.Millisecond)
		r.leaveError()
	}()
	fin, from := r.read(ClassFINISH, 300*time.Millisecond)
	r.reply(r.dev.handleFINISH(fin, from, 8000), from)
	if err := r.serve(result); err != nil {
		t.Fatalf("TakeControlApp: %v", err)
	}
}

// An ICMP error that a read reports changes nothing either, in both phases: the
// reply that follows it is taken, with no retransmission.
func TestTransport94ICMPDuringReadsIsIgnored(t *testing.T) {
	r := newICMPRig(t)
	noResend(t)
	result := r.takeControl()
	init, from := r.read(ClassINIT, 5*time.Second)
	r.leaveError()
	r.reply(r.dev.handleINIT(init, from, 8000), from)
	fin, from := r.read(ClassFINISH, 300*time.Millisecond)
	r.leaveError()
	r.reply(r.dev.handleFINISH(fin, from, 8000), from)
	if err := r.serve(result); err != nil {
		t.Fatalf("TakeControlApp: %v", err)
	}
}

// A session's datagram is sent too, once, rather than left to KCP's retransmission.
func TestTransport94PendingICMPKeepsSessionDatagram(t *testing.T) {
	r := newICMPRig(t)
	for _, pending := range []bool{false, true} {
		if pending {
			r.leaveError()
		}
		want := []byte("an envelope")
		if _, err := (connectedConn{r.cli.conn}).WriteTo(want, r.addr); err != nil {
			t.Fatalf("WriteTo: %v", err)
		}
		buf := make([]byte, 64)
		r.sock.SetReadDeadline(time.Now().Add(time.Second))
		n, err := r.sock.Read(buf)
		if err != nil || !bytes.Equal(buf[:n], want) {
			t.Fatalf("pending %v: received %q, %v", pending, buf[:n], err)
		}
		r.sock.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		if n, err := r.sock.Read(buf); err == nil {
			t.Fatalf("pending %v: a second datagram arrived: %q", pending, buf[:n])
		}
	}
}

// A send that keeps failing is reported, not tried for ever.
func TestTransport94FailedSendIsReported(t *testing.T) {
	r := newICMPRig(t)
	r.cli.conn.Close()
	if _, err := (connectedConn{r.cli.conn}).WriteTo([]byte("x"), r.addr); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("WriteTo on a closed socket: %v", err)
	}
}
