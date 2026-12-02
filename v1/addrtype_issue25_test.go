// Copyright (c) 2025-2026 BlackShield LDA
// SPDX-License-Identifier: Apache-2.0

package v1

import (
	"bytes"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"
)

// Issue #25: a v1.Server runs on a net.PacketConn whose addresses are of a type
// of its own that reads as ip:port.

// ownAddr is such a type.
type ownAddr struct{ netip.AddrPort }

func (ownAddr) Network() string { return "own" }

// ownAddrConn reports the sources that own accepts as an ownAddr, and takes one
// in WriteTo, as a socket with its own address type does.
type ownAddrConn struct {
	*net.UDPConn
	own func(netip.AddrPort) bool

	mu      sync.Mutex
	toOwn   int // writes to an ownAddr
	toOther int // writes to what ReadFrom reports as an ownAddr, under another type
}

func (c *ownAddrConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, ap, err := c.ReadFromUDPAddrPort(p)
	if err != nil {
		return n, nil, err
	}
	ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	if c.own(ap) {
		return n, ownAddr{ap}, nil
	}
	return n, net.UDPAddrFromAddrPort(ap), nil
}

func (c *ownAddrConn) WriteTo(p []byte, a net.Addr) (int, error) {
	ap, err := netip.ParseAddrPort(a.String())
	if err != nil {
		return 0, err
	}
	c.mu.Lock()
	if _, ok := a.(ownAddr); ok {
		c.toOwn++
	} else if c.own(ap) {
		c.toOther++
	}
	c.mu.Unlock()
	return c.WriteToUDPAddrPort(p, ap)
}

// ownAddrPair is an app-mode pair whose server's socket is an ownAddrConn.
func ownAddrPair(t *testing.T, own func(netip.AddrPort) bool) (*Server, *Client, *ownAddrConn) {
	t.Helper()
	var oc *ownAddrConn
	srv, cli, cleanup := loopbackPairConf(t, func(pc net.PacketConn) net.PacketConn {
		oc = &ownAddrConn{UDPConn: pc.(*net.UDPConn), own: own}
		return oc
	}, nil)
	t.Cleanup(cleanup)
	return srv, cli, oc
}

func allOwn(netip.AddrPort) bool { return true }

// Claim 1.
func TestIssue25Claim1MessagesBothWays(t *testing.T) {
	srv, cli, _ := ownAddrPair(t, allOwn)
	if err := cli.TakeControlApp(CmdPing, nil); err != nil {
		t.Fatalf("admission: %v", err)
	}
	if _, _, err := srv.RecvApp(); err != nil {
		t.Fatalf("the promoting message: %v", err)
	}
	for i := range 20 {
		if err := echo(srv, cli, 3*time.Second); err != nil {
			t.Fatalf("exchange %d: %v", i, err)
		}
	}
}

// Claim 1 with the source check on: what it applies to is the address's own.
func TestIssue25Claim1PassesTheSourceCheck(t *testing.T) {
	mock := newMockConn()
	defer mock.Close()
	dev, _ := testDevice()
	dev.SetRandSource(fixedRand(0x42))
	srv := NewServer(dev, mock)
	addr := ownAddr{netip.MustParseAddrPort("192.168.4.2:5000")}
	keys := readmit(t, srv, mock, addr, 0xAB)
	env, err := Seal(keys.KKcpC2S, true, 1, kcpPush(0x11223344, make([]byte, 20)))
	if err != nil {
		t.Fatal(err)
	}
	srv.handlePacket(env, addr)
	if srv.Primary() == nil {
		t.Fatal("not promoted")
	}
}

// Claim 2 (guard for option 1).
func TestIssue25Claim2WritesToTheSocketsAddress(t *testing.T) {
	srv, cli, oc := ownAddrPair(t, allOwn)
	if err := cli.TakeControlApp(CmdPing, nil); err != nil {
		t.Fatalf("admission: %v", err)
	}
	if _, _, err := srv.RecvApp(); err != nil {
		t.Fatal(err)
	}
	if err := echo(srv, cli, 3*time.Second); err != nil {
		t.Fatal(err)
	}
	oc.mu.Lock()
	defer oc.mu.Unlock()
	if oc.toOther != 0 || oc.toOwn == 0 {
		t.Fatalf("%d writes to the socket's address type, %d to another", oc.toOwn, oc.toOther)
	}
}

// Claim 3, in both orders.
func TestIssue25Claim3ReplacesAPrimaryOfAnotherType(t *testing.T) {
	for _, firstOwn := range []bool{false, true} {
		var mu sync.Mutex
		var firstPort uint16
		srv, cli, _ := ownAddrPair(t, func(ap netip.AddrPort) bool {
			mu.Lock()
			defer mu.Unlock()
			return (ap.Port() == firstPort) == firstOwn
		})
		mu.Lock()
		firstPort = uint16(cli.conn.LocalAddr().(*net.UDPAddr).Port)
		mu.Unlock()
		if err := cli.TakeControlApp(CmdPing, nil); err != nil {
			t.Fatalf("first client, own type %v: %v", firstOwn, err)
		}
		first := primaryOf(t, srv)
		cli2 := anotherClient(t, srv)
		if err := cli2.TakeControlApp(CmdPing, nil); err != nil {
			t.Fatalf("second client, own type %v: %v", !firstOwn, err)
		}
		if p := srv.Primary(); p == nil || p == first {
			t.Fatal("the second client did not replace the first")
		}
		if _, _, err := srv.RecvApp(); err != nil {
			t.Fatal(err)
		}
		if err := echo(srv, cli2, 3*time.Second); err != nil {
			t.Fatal(err)
		}
	}
}

// Claim 4 (guard): a *net.UDPAddr reaches RemoteAddr unchanged, zone included.
func TestIssue25Claim4UDPAddrUnchanged(t *testing.T) {
	mock := newMockConn()
	defer mock.Close()
	dev, _ := testDevice()
	dev.SetRandSource(fixedRand(0x42))
	srv := NewServer(dev, mock)
	addr := &net.UDPAddr{IP: net.ParseIP("fe80::2"), Port: 5000, Zone: "eth7"}
	keys := readmit(t, srv, mock, addr, 0xAB)
	env, err := Seal(keys.KKcpC2S, true, 1, kcpPush(0x11223344, []byte("first")))
	if err != nil {
		t.Fatal(err)
	}
	srv.handlePacket(env, addr)
	p := srv.Primary()
	if p == nil {
		t.Fatal("not promoted")
	}
	if p.RemoteAddr() != net.Addr(addr) {
		t.Fatalf("RemoteAddr is %v, want the socket's own %v", p.RemoteAddr(), addr)
	}
	buf := make([]byte, 16)
	_ = p.SetReadDeadline(time.Now().Add(3 * time.Second))
	if n, err := p.Read(buf); err != nil || string(buf[:n]) != "first" {
		t.Fatalf("read %q, %v", buf[:n], err)
	}
}

// A zone of an own address type is kept as well: two links may hold one address.
func TestIssue25OwnTypeKeepsZone(t *testing.T) {
	mock := newMockConn()
	defer mock.Close()
	dev, _ := testDevice()
	dev.SetRandSource(fixedRand(0x42))
	srv := NewServer(dev, mock)
	addr := ownAddr{netip.MustParseAddrPort("[fe80::2%eth7]:5000")}
	keys := readmit(t, srv, mock, addr, 0xAB)
	env, err := Seal(keys.KKcpC2S, true, 1, kcpPush(0x11223344, []byte("first")))
	if err != nil {
		t.Fatal(err)
	}
	srv.handlePacket(env, addr)
	p := srv.Primary()
	if p == nil {
		t.Fatal("not promoted")
	}
	if got, ok := p.RemoteAddr().(*net.UDPAddr); !ok || got.String() != addr.String() {
		t.Fatalf("RemoteAddr is %v, want %v", p.RemoteAddr(), addr)
	}
}

// The source check applies to it whatever its zone, as to a *net.UDPAddr: the
// device's own address is refused.
func TestIssue25OwnTypeZoneSourceCheck(t *testing.T) {
	for _, tc := range []struct {
		addr net.Addr
		want int
	}{
		{ownAddr{netip.MustParseAddrPort("[fe80::1%eth7]:5000")}, 0},
		{&net.UDPAddr{IP: net.ParseIP("fe80::1"), Port: 5000, Zone: "eth7"}, 0},
		{ownAddr{netip.MustParseAddrPort("[fe80::2%eth7]:5000")}, 1},
	} {
		mock := newMockConn()
		dev := mustDev(NewDevice(testPSK, []byte{9, 8, 7, 6, 5, 4, 3, 2}, bytes.Repeat([]byte{0x44}, 32),
			[]byte{0, 1, 2, 3, 4, 5, 6, 7}, []netip.Prefix{netip.MustParsePrefix("fe80::1/64")}, 8000))
		srv := NewServer(dev, mock)
		srv.handlePacket(validINIT(dev.kReq, make([]byte, 24), dev.DeviceID), tc.addr)
		if n := mock.count(); n != tc.want {
			t.Errorf("%T %v: %d answers, want %d", tc.addr, tc.addr, n, tc.want)
		}
		srv.Close()
	}
}
