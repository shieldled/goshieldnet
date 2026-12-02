// Copyright (c) 2025-2026 BlackShield LDA
// SPDX-License-Identifier: Apache-2.0

package discovery

import (
	"bytes"
	"crypto/rand"
	"net"
	"testing"
	"time"

	"github.com/hashicorp/mdns"
	"golang.org/x/net/ipv4"
)

// A device announcing a custom service type is found when Options.Services
// names it, with and without IPv6, and not by the default browse. Skips without
// a multicast-capable interface with an IPv4 address, or when port 5353 cannot
// be bound, or when the responder would not hear this host's questions.
func TestDiscoverAllWithCustomServiceRoundTrip(t *testing.T) {
	ifaces := queryInterfaces(false)
	if len(ifaces) == 0 {
		t.Skip("no multicast-capable IPv4 interface")
	}
	var ip net.IP
	addrs, _ := ifaces[0].Addrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil {
			ip = n.IP.To4()
			break
		}
	}
	if ip == nil {
		t.Skip("interface has no IPv4 address")
	}
	if !heardWithoutLoopback(t, &ifaces[0]) {
		t.Skipf("a member of the group on %s with multicast loopback off, as hashicorp/mdns's responder is, does not hear this host's multicast", ifaces[0].Name)
	}
	const svc = "_sntest-cust._udp"
	zone, err := mdns.NewMDNSService("roundtrip-1", svc, "", "roundtrip-host.local.", 7000, []net.IP{ip}, []string{"caps=pixel"})
	if err != nil {
		t.Fatal(err)
	}
	srv, err := mdns.NewServer(&mdns.Config{Zone: zone, Iface: &ifaces[0]})
	if err != nil {
		t.Skipf("mDNS responder: %v", err)
	}
	defer srv.Shutdown()

	for _, ipv6 := range []bool{false, true} {
		out, err := DiscoverAllWith(1500*time.Millisecond, Options{Services: []string{svc}, IPv6: ipv6})
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, f := range out {
			if f.Instance == "roundtrip-1" && f.Service == svc && f.Port == 7000 && f.TXT["caps"] == "pixel" {
				found = true
			}
		}
		if !found {
			t.Fatalf("IPv6 %v: custom service not found: %+v", ipv6, out)
		}
	}

	out, err := DiscoverAll(1500 * time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range out {
		if f.Instance == "roundtrip-1" {
			t.Fatalf("default browse found the custom service: %+v", f)
		}
	}
}

// heardWithoutLoopback reports whether a member of the IPv4 mDNS group on iface,
// opened as hashicorp/mdns opens its responder (net.ListenMulticastUDP, which
// turns multicast loopback off), hears multicast this host sends there. Windows
// applies that option to receiving, so there it does not. The member uses an
// ephemeral port, not 5353.
func heardWithoutLoopback(t *testing.T, iface *net.Interface) bool {
	t.Helper()
	member, err := net.ListenMulticastUDP("udp4", iface, &net.UDPAddr{IP: group4.IP})
	if err != nil {
		t.Skipf("group member on %s: %v", iface.Name, err)
	}
	defer member.Close()
	from, err := net.ListenUDP("udp4", nil)
	if err != nil {
		t.Skipf("sender: %v", err)
	}
	defer from.Close()
	if err := ipv4.NewPacketConn(from).SetMulticastInterface(iface); err != nil {
		t.Skipf("multicast interface %s: %v", iface.Name, err)
	}
	to := &net.UDPAddr{IP: group4.IP, Port: member.LocalAddr().(*net.UDPAddr).Port}
	var probes [3][16]byte
	for i := range probes {
		rand.Read(probes[i][:])
		if _, err := from.WriteToUDP(probes[i][:], to); err != nil {
			t.Skipf("probe to %v on %s: %v", to, iface.Name, err)
		}
	}
	member.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 1500)
	for {
		n, _, err := member.ReadFromUDP(buf)
		if err != nil {
			return false
		}
		for i := range probes {
			if bytes.Equal(buf[:n], probes[i][:]) {
				return true
			}
		}
	}
}
