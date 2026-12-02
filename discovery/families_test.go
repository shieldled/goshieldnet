// Copyright (c) 2025-2026 BlackShield LDA
// SPDX-License-Identifier: Apache-2.0

package discovery

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/hashicorp/mdns"
)

var (
	errSend4 = errors.New("write udp4: network is unreachable")
	errSend6 = errors.New("write udp6: network is unreachable")
	errFirst = errors.New("first query: no buffer space available")
)

const famSvc = "_sntest-fam._udp"

// record is the part of one device's answer that arrives over one family: an
// address, or the port and TXT, or both.
type record struct {
	instance string
	v4, v6   string
	zone     string
	txt      bool // the SRV and TXT
}

// fakeLink is what one interface does: the families it has no address of, the
// error each family's send gives, the error of a query of both families (a
// failure that does not last), and the records each family hears.
type fakeLink struct {
	no4, no6            bool
	err4, err6, errBoth error
	ans4, ans6          []record
}

// fakeNet stands for queryMDNS in these points: a failed send of the question over
// one family ends the query before an answer is read; a query hears only the
// families it has enabled; the records of one instance heard by one query are
// merged into one entry, delivered once, when it has an address, a port and TXT.
// It also writes to entries after that, and drops one that cannot be handed over
// at once. The order is its own: the records heard over IPv4 come first. The nil
// interface is "".
type fakeNet struct {
	links map[string]fakeLink

	mu    sync.Mutex
	calls []mdns.QueryParam
}

func (n *fakeNet) link(iface *net.Interface) fakeLink {
	if iface == nil {
		return n.links[""]
	}
	return n.links[iface.Name]
}

// families is addrFamilies for the fake's interfaces; the nil one is addrFamilies's.
func (n *fakeNet) families(iface *net.Interface) (v4, v6 bool) {
	if iface == nil {
		return addrFamilies(nil)
	}
	l := n.link(iface)
	return !l.no4, !l.no6
}

func (n *fakeNet) query(_ context.Context, p *mdns.QueryParam) error {
	n.mu.Lock()
	n.calls = append(n.calls, *p)
	n.mu.Unlock()
	l := n.link(p.Interface)
	if p.DisableIPv4 && p.DisableIPv6 {
		return errors.New("no family enabled")
	}
	if !p.DisableIPv4 && !p.DisableIPv6 && l.errBoth != nil {
		return l.errBoth
	}
	if !p.DisableIPv4 && l.err4 != nil {
		return l.err4
	}
	if !p.DisableIPv6 && l.err6 != nil {
		return l.err6
	}
	var heard []record
	if !p.DisableIPv4 {
		heard = append(heard, l.ans4...)
	}
	if !p.DisableIPv6 {
		heard = append(heard, l.ans6...)
	}
	deliver(p, heard)
	return nil
}

// deliver merges the records by instance and sends each entry when it is complete.
func deliver(p *mdns.QueryParam, heard []record) {
	inprogress := map[string]*mdns.ServiceEntry{}
	sent := map[string]bool{}
	for _, r := range heard {
		e := inprogress[r.instance]
		if e == nil {
			e = &mdns.ServiceEntry{Name: r.instance + "." + p.Service + ".local."}
			inprogress[r.instance] = e
		}
		if r.txt {
			e.Port, e.InfoFields = 4000, []string{"k=v"}
		}
		if r.v4 != "" {
			e.AddrV4 = net.ParseIP(r.v4)
		}
		if r.v6 != "" {
			e.AddrV6IPAddr = &net.IPAddr{IP: net.ParseIP(r.v6), Zone: r.zone}
		}
		if sent[r.instance] || e.Port == 0 || e.AddrV4 == nil && e.AddrV6IPAddr == nil {
			continue
		}
		sent[r.instance] = true
		select {
		case p.Entries <- e:
		default:
		}
	}
}

func (n *fakeNet) discover(ipv6 bool, ifaces ...string) ([]Found, error) {
	return n.discoverWith(n.query, ipv6, ifaces...)
}

func (n *fakeNet) discoverWith(do queryFunc, ipv6 bool, ifaces ...string) ([]Found, error) {
	var list []net.Interface
	for i, name := range ifaces {
		list = append(list, net.Interface{Index: i + 1, Name: name})
	}
	return discover(time.Second, Options{IPv6: ipv6, Services: []string{famSvc}}, list, n.families, do)
}

func ans4(instance, ip string) []record {
	return []record{{instance: instance, v4: ip, txt: true}}
}

func ans6(instance, ip, zone string) []record {
	return []record{{instance: instance, v6: ip, zone: zone, txt: true}}
}

// wantHosts fails the test unless out is exactly the instances and hosts given.
func wantHosts(t *testing.T, out []Found, err error, want map[string]string) {
	t.Helper()
	if err != nil {
		t.Errorf("err = %v, want nil", err)
	}
	left := map[string]string{}
	for instance, host := range want {
		left[instance] = host
	}
	for _, f := range out {
		if host, ok := left[f.Instance]; !ok || host != f.Host {
			t.Errorf("found %q at %q, want %v once each", f.Instance, f.Host, want)
		}
		delete(left, f.Instance)
	}
	if len(left) != 0 {
		t.Errorf("not found: %v of %v", left, want)
	}
}

// Issue 3, claim 1: with IPv6, a device on an IPv4-only interface is listed
// beside an interface that has both families.
func TestIssue3IPv4OnlyInterfaceListed(t *testing.T) {
	n := &fakeNet{links: map[string]fakeLink{
		"eth0": {no6: true, err6: errSend6, ans4: ans4("a", "10.0.0.1")},
		"eth1": {ans6: ans6("b", "fd00::2", "")},
	}}
	out, err := n.discover(true, "eth0", "eth1")
	wantHosts(t, out, err, map[string]string{"a": "10.0.0.1", "b": "fd00::2"})
}

// Issue 3, claim 2: a failed IPv6 send does not drop the same interface's IPv4
// answers, though the interface has an IPv6 address.
func TestIssue3IPv6SendFailureKeepsIPv4Answers(t *testing.T) {
	n := &fakeNet{links: map[string]fakeLink{
		"eth0": {err6: errSend6, ans4: ans4("a", "10.0.0.1")},
	}}
	out, err := n.discover(true, "eth0")
	wantHosts(t, out, err, map[string]string{"a": "10.0.0.1"})
}

// Issue 3, claim 3: when every family of every interface fails there is an error.
func TestIssue3EveryFamilyFailsIsAnError(t *testing.T) {
	l := fakeLink{err4: errSend4, err6: errSend6}
	for _, ifaces := range [][]string{{"eth0", "eth1"}, nil} {
		n := &fakeNet{links: map[string]fakeLink{"eth0": l, "eth1": l, "": l}}
		out, err := n.discover(true, ifaces...)
		if err == nil || out != nil {
			t.Errorf("%v: out = %v err = %v, want an error", ifaces, out, err)
		}
	}
}

// Issue 3, claim 4: a failed IPv4 send does not drop the same interface's IPv6
// answers, whether or not the interface has an IPv4 address.
func TestIssue3IPv4SendFailureKeepsIPv6Answers(t *testing.T) {
	for _, no4 := range []bool{false, true} {
		n := &fakeNet{links: map[string]fakeLink{
			"eth0": {no4: no4, err4: errSend4, ans6: ans6("a", "fe80::1", "eth0")},
		}}
		out, err := n.discover(true, "eth0")
		wantHosts(t, out, err, map[string]string{"a": "fe80::1%eth0"})
	}
}

// Issue 3, claim 5: with both families working, a device whose records arrive
// partly over each is listed.
func TestIssue3RecordsSplitAcrossFamiliesListed(t *testing.T) {
	n := &fakeNet{links: map[string]fakeLink{"eth0": {
		ans4: []record{{instance: "a", txt: true}, {instance: "b", v4: "10.0.0.2"}},
		ans6: []record{{instance: "a", v6: "fd00::1"}, {instance: "b", txt: true}},
	}}}
	out, err := n.discover(true, "eth0")
	wantHosts(t, out, err, map[string]string{"a": "fd00::1", "b": "10.0.0.2"})
}

// Issue 3, claim 6: on an interface with addresses of one family only, a failed
// query of that family is an error, though the other family's send succeeds.
func TestIssue3OnlyFamilyFailsIsAnError(t *testing.T) {
	for _, l := range []fakeLink{
		{no4: true, err6: errSend6},
		{no6: true, err4: errSend4},
	} {
		n := &fakeNet{links: map[string]fakeLink{"eth0": l}}
		out, err := n.discover(true, "eth0")
		if want := errors.Join(l.err4, l.err6); err == nil || err.Error() != want.Error() || out != nil {
			t.Errorf("out = %v err = %v, want %v", out, err, want)
		}
	}
}

// The error is each family's own, not the first query's.
func TestIssue3ErrorIsEachFamilys(t *testing.T) {
	n := &fakeNet{links: map[string]fakeLink{
		"eth0": {errBoth: errFirst, err4: errSend4, err6: errSend6},
	}}
	_, err := n.discover(true, "eth0")
	if !errors.Is(err, errSend4) || !errors.Is(err, errSend6) || errors.Is(err, errFirst) {
		t.Errorf("err = %v, want %v and %v", err, errSend4, errSend6)
	}
}

// An interface with an address of neither family is not queried again, and its
// error is the first query's.
func TestIssue3NoAddressReportsFirstError(t *testing.T) {
	n := &fakeNet{links: map[string]fakeLink{
		"eth0": {no4: true, no6: true, errBoth: errFirst},
	}}
	out, err := n.discover(true, "eth0")
	if !errors.Is(err, errFirst) || out != nil || len(n.calls) != 1 {
		t.Errorf("out = %v err = %v after %d queries, want %v after one", out, err, len(n.calls), errFirst)
	}
}

// The system's default interface is taken to have both families.
func TestIssue3DefaultInterfaceHasBothFamilies(t *testing.T) {
	n := &fakeNet{links: map[string]fakeLink{
		"": {errBoth: errFirst, ans4: ans4("a", "10.0.0.1"), ans6: ans6("b", "fd00::2", "")},
	}}
	out, err := n.discover(true)
	wantHosts(t, out, err, map[string]string{"a": "10.0.0.1", "b": "fd00::2"})
}

// Without IPv6, an interface is queried once, over IPv4, and an IPv6 answer is
// not listed; a failure is reported and not followed by another query.
func TestIssue3WithoutIPv6OneIPv4Query(t *testing.T) {
	n := &fakeNet{links: map[string]fakeLink{
		"eth0": {ans4: ans4("a", "10.0.0.1"), ans6: ans6("b", "fd00::2", "")},
	}}
	out, err := n.discover(false, "eth0")
	wantHosts(t, out, err, map[string]string{"a": "10.0.0.1"})
	if len(n.calls) != 1 || n.calls[0].DisableIPv4 || !n.calls[0].DisableIPv6 {
		t.Errorf("queries: %+v, want one over IPv4 only", n.calls)
	}

	n = &fakeNet{links: map[string]fakeLink{
		"eth0": {err4: errSend4, ans6: ans6("b", "fd00::2", "")},
	}}
	out, err = n.discover(false, "eth0")
	if !errors.Is(err, errSend4) || out != nil || len(n.calls) != 1 {
		t.Errorf("out = %v err = %v after %d queries, want %v after one", out, err, len(n.calls), errSend4)
	}
}

// An interface whose query succeeds is queried once, over both families.
func TestIssue3HealthyInterfaceQueriedOnce(t *testing.T) {
	n := &fakeNet{links: map[string]fakeLink{
		"eth0": {ans4: ans4("a", "10.0.0.1"), ans6: ans6("a", "fd00::1", "")},
	}}
	out, err := n.discover(true, "eth0")
	wantHosts(t, out, err, map[string]string{"a": "10.0.0.1"})
	if len(n.calls) != 1 || n.calls[0].DisableIPv4 || n.calls[0].DisableIPv6 {
		t.Errorf("queries: %+v, want one over both families", n.calls)
	}
}

// A dual-stack device is listed once, by its IPv4 address, when the first query
// fails and each family's query succeeds, whichever of them ends first.
func TestIssue3DualStackListedByIPv4(t *testing.T) {
	for _, v6First := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			n := &fakeNet{links: map[string]fakeLink{
				"eth0": {errBoth: errFirst, ans4: ans4("a", "10.0.0.1"), ans6: ans6("a", "fd00::1", "")},
			}}
			ended := make(chan struct{})
			out, err := n.discoverWith(func(ctx context.Context, p *mdns.QueryParam) error {
				if !p.DisableIPv4 && !p.DisableIPv6 {
					return n.query(ctx, p)
				}
				if p.DisableIPv4 == v6First {
					defer close(ended)
					return n.query(ctx, p)
				}
				select {
				case <-ended:
					// Until all that follows the other query's end is done.
					synctest.Wait()
				case <-time.After(5 * time.Second):
					t.Errorf("IPv6 first %v: the other query did not end", v6First)
				}
				return n.query(ctx, p)
			}, true, "eth0")
			wantHosts(t, out, err, map[string]string{"a": "10.0.0.1"})
			if len(n.calls) != 3 {
				t.Errorf("IPv6 first %v: %d queries, want 3", v6First, len(n.calls))
			}
		})
	}
}

// The queries of an interface's two families overlap, each with the caller's
// timeout and otherwise as the first one, so the whole call still takes one timeout.
func TestIssue3FallbackFamiliesQueriedAtOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := &fakeNet{links: map[string]fakeLink{"eth0": {errBoth: errFirst}}}
		both := make(chan struct{})
		var mu sync.Mutex
		started := 0
		_, err := n.discoverWith(func(ctx context.Context, p *mdns.QueryParam) error {
			if p.Timeout != time.Second || p.Service != famSvc || !p.WantUnicastResponse || p.Interface == nil || p.Interface.Name != "eth0" {
				t.Errorf("query %+v, want %s on eth0 for 1s, unicast answers", p, famSvc)
			}
			if !p.DisableIPv4 && !p.DisableIPv6 {
				return n.query(ctx, p)
			}
			mu.Lock()
			if started++; started == 2 {
				close(both)
			}
			mu.Unlock()
			select {
			case <-both:
			case <-time.After(5 * time.Second):
				t.Error("the other family's query had not started")
			}
			return n.query(ctx, p)
		}, true, "eth0")
		if err != nil || len(n.calls) != 3 {
			t.Errorf("err = %v after %d queries, want nil after 3", err, len(n.calls))
		}
	})
}

// A link-local address heard without its zone over IPv4 does not hide the same
// device's answer over IPv6, which has one.
func TestIssue3ZonelessAnswerDoesNotHideZonedOne(t *testing.T) {
	n := &fakeNet{links: map[string]fakeLink{
		"eth0": {errBoth: errFirst, ans4: ans6("a", "fe80::1", ""), ans6: ans6("a", "fe80::1", "eth0")},
	}}
	out, err := n.discover(true, "eth0")
	wantHosts(t, out, err, map[string]string{"a": "fe80::1%eth0"})
}

// An interface's families are those of its IPv4 and unicast IPv6 addresses, a
// link-local one included and the loopback and multicast ones not.
func TestIssue3AddrFamilies(t *testing.T) {
	for _, c := range []struct {
		addrs  []string
		v4, v6 bool
	}{
		{nil, false, false},
		{[]string{"10.0.0.1/8"}, true, false},
		{[]string{"fd00::1/64"}, false, true},
		{[]string{"fe80::1/64"}, false, true},
		{[]string{"127.0.0.1/8", "::1/128"}, true, false},
		{[]string{"ff02::fb/128"}, false, false},
		{[]string{"fe80::1/64", "10.0.0.1/8"}, true, true},
		{[]string{"10.0.0.1/8", "2001:db8::1/64"}, true, true},
	} {
		var addrs []net.Addr
		for _, a := range c.addrs {
			ip, n, err := net.ParseCIDR(a)
			if err != nil {
				t.Fatal(err)
			}
			addrs = append(addrs, &net.IPNet{IP: ip, Mask: n.Mask})
		}
		if v4, v6 := familiesOf(addrs); v4 != c.v4 || v6 != c.v6 {
			t.Errorf("%v: families = %v %v, want %v %v", c.addrs, v4, v6, c.v4, c.v6)
		}
	}
}

// The real interface helper agrees with familiesOf, on the loopback interface.
func TestIssue3AddrFamiliesOfLoopback(t *testing.T) {
	all, err := net.Interfaces()
	if err != nil {
		t.Skip(err)
	}
	for _, i := range all {
		if i.Flags&net.FlagLoopback == 0 {
			continue
		}
		addrs, err := i.Addrs()
		if err != nil {
			t.Skip(err)
		}
		want4, want6 := familiesOf(addrs)
		if !want4 && !want6 {
			continue
		}
		if v4, v6 := addrFamilies(&i); v4 != want4 || v6 != want6 {
			t.Errorf("%s: addrFamilies = %v %v, want %v %v", i.Name, v4, v6, want4, want6)
		}
		return
	}
	t.Skip("no loopback interface with an address")
}
