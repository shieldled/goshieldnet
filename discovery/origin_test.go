// Copyright (c) 2025-2026 BlackShield LDA
// SPDX-License-Identifier: Apache-2.0

package discovery

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"runtime"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/hashicorp/mdns"
	"github.com/miekg/dns"
)

// What was sent to the group is from the link, whatever its source, and so is what came
// in on the interface queried with a TTL of 255 or from a link-local IPv6 address; else
// a source may be in a local subnet.
func TestOriginOf(t *testing.T) {
	var subnets []*net.IPNet
	for _, s := range []string{"10.0.0.7/24", "192.168.1.1/32", "fd00::7/64", "fe80::7/64"} {
		ip, n, err := net.ParseCIDR(s)
		if err != nil {
			t.Fatal(err)
		}
		n.IP = ip // as an interface's address is
		subnets = append(subnets, n)
	}
	for _, c := range []struct {
		src  string
		a    arrival
		want origin
	}{
		{"10.0.0.1", arrival{}, inSubnet},
		{"10.0.0.7", arrival{}, inSubnet},
		{"10.0.1.1", arrival{}, elsewhere},
		{"192.168.1.1", arrival{}, inSubnet}, // this host
		{"192.168.1.2", arrival{}, elsewhere},
		{"169.254.1.1", arrival{}, elsewhere}, // some routers pass these on
		{"10.0.1.1", arrival{ttl: 255}, onLink},
		{"10.0.1.1", arrival{ttl: 255, ifIndex: 3}, onLink},
		{"10.0.1.1", arrival{ttl: 255, ifIndex: 4}, elsewhere},
		{"10.0.0.1", arrival{ttl: 255}, onLink},
		{"10.0.0.1", arrival{ttl: 255, ifIndex: 4}, inSubnet},
		{"10.0.1.1", arrival{ttl: 254}, elsewhere},
		{"10.0.0.1", arrival{ttl: 64, ifIndex: 3}, inSubnet},
		{"10.0.1.1", arrival{dst: group4.IP}, onLink},
		{"10.0.1.1", arrival{dst: group4.IP.To4(), ttl: 1}, onLink},
		{"10.0.1.1", arrival{dst: group4.IP, ifIndex: 3}, onLink},
		{"10.0.1.1", arrival{dst: group4.IP, ifIndex: 4}, elsewhere},
		{"10.0.0.1", arrival{dst: group4.IP, ifIndex: 4}, inSubnet},
		{"10.0.1.1", arrival{dst: net.IPv4(224, 0, 0, 250)}, elsewhere},
		{"10.0.1.1", arrival{dst: net.IPv4(10, 0, 0, 7), ifIndex: 3}, elsewhere},
		{"fd00::1", arrival{}, inSubnet},
		{"fd00:0:0:1::1", arrival{}, elsewhere},
		{"fd00:0:0:1::1", arrival{ttl: 255}, onLink},
		{"fd00:0:0:1::1", arrival{dst: group6.IP}, onLink},
		{"fd00:0:0:1::1", arrival{dst: group6.IP, ifIndex: 4}, elsewhere},
		{"fd00:0:0:1::1", arrival{dst: net.ParseIP("ff05::fb")}, elsewhere},
		{"fe80::1", arrival{ttl: 64}, onLink},
		{"fe80::1", arrival{ttl: 64, ifIndex: 3}, onLink},
		{"fe80::1", arrival{ttl: 64, ifIndex: 4}, elsewhere},
		{"fe80::1%eth3", arrival{ttl: 64}, onLink},
		{"fe80::1%3", arrival{ttl: 64}, onLink},
		{"fe80::1%eth3", arrival{ttl: 64, ifIndex: 4}, elsewhere}, // a name of another interface before
		{"fe80::1%eth4", arrival{ttl: 64, ifIndex: 3}, onLink},
		{"fe80::1%eth4", arrival{ttl: 64, ifIndex: 4}, elsewhere},
		{"fe80::1%eth4", arrival{ttl: 255}, elsewhere},
		{"fe80::1%4", arrival{dst: group6.IP, ifIndex: 4}, elsewhere},
		{"fec0::1", arrival{ttl: 64}, elsewhere},
	} {
		h := hearing{group: group6, iface: &net.Interface{Index: 3, Name: "eth3"}}
		ip, zone, _ := strings.Cut(c.src, "%")
		src := &net.UDPAddr{IP: net.ParseIP(ip), Zone: zone}
		if src.IP.To4() != nil {
			h.group = group4
		}
		if got := originOf(src, c.a, h, subnets); got != c.want {
			t.Errorf("%s, %+v: origin %d, want %d", c.src, c.a, got, c.want)
		}
		if got := originOf(src, c.a, h, nil); got == inSubnet {
			t.Errorf("%s, %+v: in a subnet of none", c.src, c.a)
		}
		// What was sent to the group at another port says nothing.
		toGroup := c.a.dst.Equal(h.group.IP)
		h.own = true
		if got := originOf(src, c.a, h, subnets); toGroup && zone == "" && got == onLink || !toGroup && got != c.want {
			t.Errorf("%s, %+v, own port: origin %d", c.src, c.a, got)
		}
		h.own = false
		// The system's default interface may be any.
		h.iface = nil
		if got := originOf(src, c.a, h, subnets); got != c.want && c.a.ifIndex != 4 && zone != "eth4" || c.a.ttl == 255 && got != onLink || zone != "" && got != onLink {
			t.Errorf("%s, %+v, no interface: origin %d", c.src, c.a, got)
		}
	}
}

// The local subnets are those of an interface's addresses, and of another's the
// addresses alone.
func TestLocalSubnets(t *testing.T) {
	in := func(subnets []*net.IPNet, ip net.IP) bool {
		return slices.ContainsFunc(subnets, func(n *net.IPNet) bool { return n.Contains(ip) })
	}
	lo := loopback(t)
	neighbour, own := net.IPv4(127, 0, 0, 2), net.IPv4(127, 0, 0, 1)
	for _, iface := range []*net.Interface{nil, lo} {
		if s := localSubnets(iface); !in(s, own) || !in(s, neighbour) {
			t.Errorf("%v: %v", iface, s)
		}
	}
	if s := localSubnets(&net.Interface{Index: 1 << 20, Name: "none"}); !in(s, own) || in(s, neighbour) {
		t.Errorf("another interface: %v", s)
	}
}

// sent is an answer as one query received it.
type sent struct {
	records []string
	from    origin
	own     bool // received on the query's own port
	id      int  // with the question's ID, or 0, or another
}

// id of a sent answer
const (
	idZero = iota
	idSame
	idOther
)

// hear is a queryFunc that receives the answers of each interface, in order.
func hear(t *testing.T, on map[string][]sent) queryFunc {
	return func(ctx context.Context, p *mdns.QueryParam) error {
		return hearMsg(t, on[p.Interface.Name])(ctx, p)
	}
}

// hearMsg is a queryFunc that receives the answers, after link, from the link.
func hearMsg(t *testing.T, answers []sent, link ...*dns.Msg) queryFunc {
	return func(_ context.Context, p *mdns.QueryParam) error {
		in := make(chan packet, 64)
		n := 0
		return browse(p, func(q []byte, _ bool) error {
			if n++; n > 1 {
				return nil
			}
			for _, m := range link {
				in <- packet{msg: pack(t, m)}
			}
			for _, s := range answers {
				m := reply(t, s.records...)
				switch id := binary.BigEndian.Uint16(q); s.id {
				case idSame:
					m.Id = id
				case idOther:
					m.Id = id ^ 0x0100
				}
				in <- packet{msg: pack(t, m), from: s.from, own: s.own}
			}
			return nil
		}, in)
	}
}

// discoverSent is discover on the interfaces, with the answers of each.
func discoverSent(t *testing.T, opts Options, ifaces []string, on map[string][]sent) (out []Found) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		var list []net.Interface
		for i, name := range ifaces {
			list = append(list, net.Interface{Index: i + 1, Name: name})
		}
		var err error
		if out, err = discover(time.Second, opts, list, addrFamilies, hear(t, on)); err != nil {
			t.Error(err)
		}
	})
	return out
}

func hosts(out []Found) string {
	s := ""
	for _, f := range out {
		s += fmt.Sprint(f.Instance, " ", f.Addr(), " ", f.TXT["n"], ";")
	}
	return s
}

// An answer is taken from the link and from a local subnet, whatever its ID and
// wherever it was received, and from elsewhere only with the ID of the question, on the
// port that asked it.
func TestAnswerTaken(t *testing.T) {
	for _, from := range []origin{onLink, inSubnet, elsewhere} {
		for _, own := range []bool{false, true} {
			for _, id := range []int{idZero, idSame, idOther} {
				out := discoverSent(t, wireOpts, []string{"eth0"}, map[string][]sent{"eth0": {{device(1), from, own, id}}})
				if got, want := len(out) == 1, from != elsewhere || own && id == idSame; got != want {
					t.Errorf("origin %d, own port %v, ID %d: %+v, want it listed: %v", from, own, id, out, want)
				}
			}
		}
	}
}

// An answer less certain to come from the link does not replace any part of another,
// whichever comes first; it lists another device, and fills in a part that is missing.
// Of two of a kind the last is kept.
func TestRanks(t *testing.T) {
	d := device(1)
	const real = "dev-1 10.0.0.1:7001 1;"
	other := []string{`dev-1.@ 10 IN TXT "n=9"`, "dev-1.@ 10 IN SRV 0 0 9 h9.local.", "h9.local. 10 IN A 10.0.0.9"}
	sameHost := []string{`dev-1.@ 10 IN TXT "n=9"`, "dev-1.@ 10 IN SRV 0 0 9 h1.local.", "h1.local. 10 IN A 10.0.0.9"}
	kinds := []struct {
		name string
		rank int
		sent sent
	}{
		{"link", rankLink, sent{from: onLink}},
		{"link, another ID", rankLink, sent{from: onLink, own: true, id: idOther}},
		{"subnet, ID", rankAnswer, sent{from: inSubnet, own: true, id: idSame}},
		{"subnet", rankUnsure, sent{from: inSubnet, own: true, id: idZero}},
		{"subnet, ID on port 5353", rankUnsure, sent{from: inSubnet, id: idSame}},
		{"elsewhere, ID", rankUnsure, sent{from: elsewhere, own: true, id: idSame}},
	}
	for _, a := range kinds {
		for _, b := range kinds {
			for _, records := range [][]string{other, sameHost, other[:1], other[1:2], sameHost[1:], sameHost[2:]} {
				one, two := a.sent, b.sent
				one.records, two.records = d, records
				ab := hosts(discoverSent(t, wireOpts, []string{"e"}, map[string][]sent{"e": {one, two}}))
				ba := hosts(discoverSent(t, wireOpts, []string{"e"}, map[string][]sent{"e": {two, one}}))
				whole := len(records) == 3
				switch {
				case a.rank < b.rank && (ab != real || ba != real),
					a.rank > b.rank && whole && (ab == real || ba == real || ab != ba),
					a.rank == b.rank && ba != real,
					a.rank == b.rank && whole && ab == real:
					t.Errorf("%s, and %s %q: %s, the other way round %s", a.name, b.name, records, ab, ba)
				}
			}
			// The parts of one device.
			for i := range d {
				one, two := a.sent, b.sent
				one.records = append(append([]string{}, d[:i]...), d[i+1:]...)
				two.records = d[i : i+1]
				if got := hosts(discoverSent(t, wireOpts, []string{"e"}, map[string][]sent{"e": {one, two}})); got != real {
					t.Errorf("%s, and %s for %q: %s", a.name, b.name, d[i], got)
				}
			}
		}
	}
	out := discoverSent(t, wireOpts, []string{"e"}, map[string][]sent{"e": {
		{device(2), elsewhere, true, idSame}, {device(4), inSubnet, true, idSame}, {d, onLink, false, idZero}, {device(3), onLink, false, idZero},
	}})
	if got := hosts(out); got != real+"dev-3 10.0.0.3:7003 3;dev-4 10.0.0.4:7004 4;dev-2 10.0.0.2:7002 2;" {
		t.Errorf("listed %s", got)
	}
}

// The IPv4 address of a later rank does not go before an IPv6 one, unless that is of no
// use: without Options.IPv6, or when it has no zone.
func TestRanksAddressOfAnotherFamily(t *testing.T) {
	d := device(1)
	for _, later := range []sent{
		{[]string{"h1.local. 10 IN A 10.0.0.9"}, inSubnet, true, idSame},
		{[]string{"h1.local. 10 IN A 10.0.0.9"}, elsewhere, true, idSame},
	} {
		for _, c := range []struct {
			aaaa string
			ipv6 bool
			want string
		}{
			{"fd00::1", true, "dev-1 [fd00::1]:7001 1;"},
			{"fd00::1", false, "dev-1 10.0.0.9:7001 1;"},
			{"fe80::1", true, "dev-1 10.0.0.9:7001 1;"},
			{"fe80::1", false, "dev-1 10.0.0.9:7001 1;"},
		} {
			first := sent{records: append(d[:3:3], "h1.local. 10 IN AAAA "+c.aaaa)}
			for _, order := range [][]sent{{first, later}, {later, first}} {
				opts := Options{Services: []string{wireSvc}, IPv6: c.ipv6}
				if got := hosts(discoverSent(t, opts, []string{"e"}, map[string][]sent{"e": order})); got != c.want {
					t.Errorf("%s, IPv6 %v, then origin %d: %s, want %s", c.aaaa, c.ipv6, later.from, got, c.want)
				}
			}
		}
	}
}

// An answer of a later rank on one interface does not go before another of the same
// instance on another interface, nor one that such an answer has filled in.
func TestRanksOnAnotherInterface(t *testing.T) {
	const real = "dev-1 10.0.0.1:7001 1;"
	another := []string{`dev-1.@ 10 IN TXT "n=9"`, "dev-1.@ 10 IN SRV 0 0 9 h9.local.", "h9.local. 10 IN A 10.0.0.9"}
	link := func(records ...string) sent { return sent{records: records} }
	d := device(1)
	for _, from := range []origin{inSubnet, elsewhere} {
		unsure := func(records ...string) sent { return sent{records, from, true, idSame} }
		for _, c := range []struct {
			name  string
			other []sent
			real  []sent
		}{
			{"all of it", []sent{unsure(another...)}, []sent{link(d...)}},
			{"its SRV", []sent{unsure(another[1:2]...), link(another[0], another[2])}, []sent{link(d...)}},
			{"its TXT", []sent{unsure(another[0]), link(another[1:]...)}, []sent{link(d...)}},
			{"its address", []sent{unsure(another[2]), link(another[:2]...)}, []sent{link(d...)}},
			{"the IPv6 address of one with an IPv4 one", []sent{unsure(another...)}, []sent{link(d...), unsure("h1.local. 10 IN AAAA fd00::9")}},
			{"and all of it again", []sent{unsure(another...)}, []sent{unsure(another...), link(d...)}},
		} {
			for range 10 { // the queries end in any order
				for _, ifaces := range [][]string{{"a", "b"}, {"b", "a"}} {
					for _, ipv6 := range []bool{false, true} {
						opts := Options{Services: []string{wireSvc}, IPv6: ipv6}
						if got := hosts(discoverSent(t, opts, ifaces, map[string][]sent{"a": c.other, "b": c.real})); got != real {
							t.Fatalf("%s: %s", c.name, got)
						}
					}
				}
			}
		}
		out := discoverSent(t, Options{Services: []string{wireSvc}, IPv6: true}, []string{"a", "b"}, map[string][]sent{
			"a": {link(d[:3]...), unsure("h1.local. 10 IN AAAA fd00::9")},
			"b": {link(append(d[:3:3], "h1.local. 10 IN AAAA fd00::1")...)},
		})
		if got := hosts(out); got != "dev-1 [fd00::1]:7001 1;" {
			t.Errorf("by IPv6: %s", got)
		}
	}
}

// ranked are the entries of records of each rank.
func ranked(t *testing.T, add func(r *ranks)) string {
	t.Helper()
	r := newRanks(wireSvc + ".local.")
	add(r)
	s := ""
	for _, e := range r.entries() {
		s += fmt.Sprintf("%v %v %q;", e.AddrV4, e.AddrV6IPAddr, e.Info)
	}
	return s
}

// The addresses of a device's entries, which is returned again with one of a family it
// had none of, or none with a zone, of a later rank.
func TestRanksEntries(t *testing.T) {
	d := device(1)
	say := func(r *ranks, rank int, zone string, records ...string) {
		r[rank].add(packet{msg: pack(t, reply(t, records...)), zone: zone})
	}
	for _, c := range []struct {
		name string
		add  func(r *ranks)
		want string
	}{
		{"a zone from a later rank", func(r *ranks) {
			say(r, rankLink, "", append(d[:3:3], "h1.local. 10 IN AAAA fe80::1")...)
			say(r, rankUnsure, "eth0", "h1.local. 10 IN AAAA fe80::1")
		}, `<nil> fe80::1 "";<nil> fe80::1%eth0 "unsure";`},
		{"a zone not needed", func(r *ranks) {
			say(r, rankLink, "", append(d[:3:3], "h1.local. 10 IN AAAA fd00::1")...)
			say(r, rankUnsure, "eth0", "h1.local. 10 IN AAAA fe80::1")
		}, `<nil> fd00::1 "";`},
		{"no zone either", func(r *ranks) {
			say(r, rankLink, "", append(d[:3:3], "h1.local. 10 IN AAAA fe80::1")...)
			say(r, rankUnsure, "", "h1.local. 10 IN AAAA fe80::2")
		}, `<nil> fe80::1 "";`},
		{"no zone in any, the SRV of the last", func(r *ranks) {
			say(r, rankUnsure, "", d[:3]...)
			say(r, rankLink, "", "h1.local. 10 IN AAAA fe80::1")
			say(r, rankAnswer, "", "h1.local. 10 IN AAAA fe80::2")
		}, `<nil> fe80::1 "unsure";`},
		{"a zone from the one rank that has any", func(r *ranks) {
			say(r, rankLink, "eth0", append(d[:3:3], "h1.local. 10 IN AAAA fe80::1")...)
			say(r, rankAnswer, "eth0", "h1.local. 10 IN AAAA fe80::2")
		}, `<nil> fe80::1%eth0 "";`},
		{"each family from a rank", func(r *ranks) {
			say(r, rankLink, "", append(d[:3:3], "h1.local. 10 IN AAAA fd00::1")...)
			say(r, rankAnswer, "", "h1.local. 10 IN A 10.0.0.2", "h1.local. 10 IN AAAA fd00::2")
			say(r, rankUnsure, "", "h1.local. 10 IN A 10.0.0.3", "h1.local. 10 IN AAAA fd00::3")
		}, `<nil> fd00::1 "";10.0.0.2 fd00::1 "answer";`},
		{"the addresses that came with the SRV", func(r *ranks) {
			say(r, rankUnsure, "", append(device(1), "h1.local. 10 IN AAAA fd00::1")...)
			say(r, rankLink, "", "h1.local. 10 IN A 10.0.0.2", "h1.local. 10 IN AAAA fd00::2")
		}, `10.0.0.1 fd00::1 "unsure";`},
		{"the addresses of the first rank", func(r *ranks) {
			say(r, rankUnsure, "", d[:3]...)
			say(r, rankUnsure, "", "h1.local. 10 IN A 10.0.0.3", "h1.local. 10 IN AAAA fd00::3")
			say(r, rankLink, "", "h1.local. 10 IN A 10.0.0.2", "h1.local. 10 IN AAAA fd00::2")
		}, `10.0.0.2 fd00::2 "unsure";`},
		{"once for three ranks", func(r *ranks) {
			for rank := range r {
				say(r, rank, "", device(1)...)
			}
		}, `10.0.0.1 <nil> "";`},
	} {
		if got := ranked(t, c.add); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
}

// The socket that hears the group says where its datagrams were sent to and with what
// TTL, and the query's own with what TTL, whether or not there is an interface to hear
// alone. On loopback.
func TestArrivalTold(t *testing.T) {
	lo := loopback(t)
	for _, network := range []string{"udp4", "udp6"} {
		addr, group := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, group4
		if network == "udp6" {
			addr, group = &net.UDPAddr{IP: net.IPv6loopback}, group6
		}
		for _, iface := range []*net.Interface{nil, lo} {
			var c [2]*net.UDPConn
			for i := range c {
				u, err := net.ListenUDP(network, addr)
				if err != nil {
					t.Skip(network, err)
				}
				defer u.Close()
				c[i] = u
			}
			p := pair{conn: c[0], member: c[1], group: group}
			_ = p.setOptions(iface) // the one to send on may be refused
			for i, u := range c {
				if _, err := u.WriteToUDP([]byte("x"), u.LocalAddr().(*net.UDPAddr)); err != nil {
					t.Fatal(err)
				}
				buf, oob := make([]byte, 10), make([]byte, 256)
				u.SetReadDeadline(time.Now().Add(10 * time.Second))
				_, oobn, _, src, err := u.ReadMsgUDP(buf, oob)
				if err != nil {
					t.Fatal(err)
				}
				a := arrivalOf(oob[:oobn], src)
				t.Logf("%s, socket %d: %+v", network, i, a)
				wrong := !a.dst.Equal(addr.IP) || a.ifIndex != lo.Index
				if runtime.GOOS == "linux" && (wrong || a.ttl == 0) || runtime.GOOS == "windows" && wrong {
					t.Errorf("%s, interface %v, socket %d: %+v", network, iface, i, a)
				}
			}
		}
	}
}

// Of a pair, the query's own socket hears the answers to its port, the member the
// group, alone or not, and both are of the interface queried.
func TestHearings(t *testing.T) {
	iface := &net.Interface{Index: 7}
	for _, alone := range []bool{false, true} {
		conn, member := pair{group: group6, alone: alone}.hearings(iface)
		if want := (hearing{group6, true, iface, false}); conn != want {
			t.Errorf("own %+v, want %+v", conn, want)
		}
		if want := (hearing{group6, false, iface, alone}); member != want {
			t.Errorf("member %+v, want %+v", member, want)
		}
	}
}

// A TXT without data is none, when a later rank has one with data, but the instance is of
// the rank of its first; one empty item is data. Through a whole discovery.
func TestRanksTXTWithoutData(t *testing.T) {
	m := func(data string) *dns.Msg {
		m := reply(t, device(1)[2:]...)
		m.Answer = append(m.Answer, raw("dev-1.@", dns.TypeTXT, data))
		return m
	}
	later := reply(t, device(1)[1])
	for _, c := range []struct {
		name  string
		ranks [numRanks]*dns.Msg
		want  string
	}{
		{"alone", [numRanks]*dns.Msg{m("")}, `[] "";`},
		{"one later", [numRanks]*dns.Msg{m(""), nil, later}, `["n=1"] "";`},
		{"one soon", [numRanks]*dns.Msg{m(""), later, reply(t, `dev-1.@ 10 IN TXT "n=9"`)}, `["n=1"] "";`},
		{"an empty item", [numRanks]*dns.Msg{m("00"), nil, later}, `[""] "";`},
		{"none with data", [numRanks]*dns.Msg{m(""), m("")}, `[] "";`},
		{"all of the device later", [numRanks]*dns.Msg{m(""), reply(t, append(device(1), "h1.local. 10 IN AAAA fd00::1")...)}, `["n=1"] "";["n=1"] "answer";`},
		{"its first TXT later", [numRanks]*dns.Msg{reply(t, device(1)[2:]...), m(""), later}, `["n=1"] "answer";`},
	} {
		r := newRanks(wireSvc + ".local.")
		for rank, m := range c.ranks {
			if m != nil {
				r[rank].add(packet{msg: pack(t, m)})
			}
		}
		got := ""
		for _, e := range r.entries() {
			got += fmt.Sprintf("%q %q;", e.InfoFields, e.Info)
		}
		if got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
	empty := m("")
	out, err := discoverOn(t, time.Second, wireOpts, sends(empty), sends(later))
	if err != nil || hosts(out) != "dev-1 10.0.0.1:7001 1;" {
		t.Errorf("of one rank: %s, %v", hosts(out), err)
	}
}

// The text of a later rank, for a device whose TXT has no data, changes nothing else: not
// the address, nor that the device goes before another of its name on another interface.
// Of a device that the more certain answers do not make whole, the IPv4 address may be of
// a less certain one that does.
func TestRanksPartOfADevice(t *testing.T) {
	link := []string{"dev-1.@ 10 IN SRV 0 0 7001 h1.local.", "h1.local. 10 IN AAAA fd00::1"}
	rest := []string{`dev-1.@ 10 IN TXT "n=1"`, "h1.local. 10 IN A 10.0.0.9"}
	for _, c := range []struct {
		ipv6 bool
		rest []string
		want string
	}{
		{true, rest, "dev-1 10.0.0.9:7001 1;"},
		{false, rest, "dev-1 10.0.0.9:7001 1;"},
		{true, rest[:1], "dev-1 [fd00::1]:7001 1;"},
		{false, rest[:1], ""},
	} {
		one, two := sent{records: link}, sent{c.rest, elsewhere, true, idSame}
		for _, order := range [][]sent{{one, two}, {two, one}} {
			opts := Options{Services: []string{wireSvc}, IPv6: c.ipv6}
			if got := hosts(discoverSent(t, opts, []string{"e"}, map[string][]sent{"e": order})); got != c.want {
				t.Errorf("IPv6 %v, %q: %s, want %s", c.ipv6, c.rest, got, c.want)
			}
		}
	}
}

func TestRanksTXTWithoutDataKeepsTheRest(t *testing.T) {
	link := reply(t, "dev-1.@ 10 IN SRV 0 0 7001 h1.local.", "h1.local. 10 IN AAAA fd00::1")
	link.Answer = append(link.Answer, raw("dev-1.@", dns.TypeTXT, ""))
	text := `dev-1.@ 10 IN TXT "n=9"`
	other := []string{`dev-1.@ 10 IN TXT "n=9"`, "dev-1.@ 10 IN SRV 0 0 9 h9.local.", "h9.local. 10 IN A 10.0.0.9"}
	unsure := func(records ...string) sent { return sent{records, elsewhere, true, idSame} }
	for _, c := range []struct {
		name   string
		on     map[string][]sent
		linkOn string
		want   string
	}{
		{"an address", map[string][]sent{"a": {unsure(text, "h1.local. 10 IN A 10.0.0.9")}}, "a", "dev-1 [fd00::1]:7001 9;"},
		{"another interface", map[string][]sent{"a": {unsure(text)}, "b": {{other, inSubnet, true, idSame}}}, "a", "dev-1 [fd00::1]:7001 9;"},
		{"another interface, without the text", map[string][]sent{"b": {{other, inSubnet, true, idSame}}}, "a", "dev-1 [fd00::1]:7001 ;"},
		{"an address, without the text", map[string][]sent{"a": {unsure("h1.local. 10 IN A 10.0.0.9")}}, "a", "dev-1 [fd00::1]:7001 ;"},
	} {
		for range 10 { // the queries end in any order
			do := hear(t, c.on)
			var out []Found
			synctest.Test(t, func(t *testing.T) {
				var err error
				ifaces := []net.Interface{{Index: 1, Name: "a"}, {Index: 2, Name: "b"}}
				out, err = discover(time.Second, Options{Services: []string{wireSvc}, IPv6: true}, ifaces, addrFamilies,
					func(ctx context.Context, p *mdns.QueryParam) error {
						if p.Interface.Name != c.linkOn {
							return do(ctx, p)
						}
						return hearMsg(t, c.on[c.linkOn], link)(ctx, p)
					})
				if err != nil {
					t.Error(err)
				}
			})
			if got := hosts(out); got != c.want {
				t.Fatalf("%s: %s, want %s", c.name, got, c.want)
			}
		}
	}
}

// An SRV with which the instance is not whole does not hide one of a later rank with
// which it is.
func TestRanksSRVNotWhole(t *testing.T) {
	other := []string{`dev-1.@ 10 IN TXT "n=9"`, "dev-1.@ 10 IN SRV 0 0 9 h9.local.", "h9.local. 10 IN A 10.0.0.9"}
	for name, c := range map[string]struct {
		link []string
		want string
	}{
		"a host without an address": {device(1)[:3], "dev-1 10.0.0.9:9 1;"},
		"port 0":                    {[]string{"dev-1.@ 10 IN SRV 0 0 0 h1.local.", device(1)[3]}, "dev-1 10.0.0.9:9 9;"},
		"whole":                     {device(1), "dev-1 10.0.0.1:7001 1;"},
	} {
		for _, id := range []int{idSame, idZero} {
			for _, order := range [][]sent{
				{{records: c.link}, {other, inSubnet, true, id}},
				{{other, inSubnet, true, id}, {records: c.link}},
			} {
				if got := hosts(discoverSent(t, wireOpts, []string{"e"}, map[string][]sent{"e": order})); got != c.want {
					t.Errorf("%s: %s, want %s", name, got, c.want)
				}
			}
		}
	}
	// The address of a later rank, of the first SRV's host, goes before another SRV of it.
	got := hosts(discoverSent(t, wireOpts, []string{"e"}, map[string][]sent{"e": {
		{records: device(1)[:3]}, {append(other, device(1)[3]), inSubnet, true, idSame},
	}}))
	if got != "dev-1 10.0.0.1:7001 1;" {
		t.Errorf("with the host's address later: %s", got)
	}
}

// Each part is of the first rank that has it, though the rest of the instance is of
// another.
func TestRanksFirstOfEachPart(t *testing.T) {
	other := []string{`dev-1.@ 10 IN TXT "n=9"`, "dev-1.@ 10 IN SRV 0 0 9 h9.local.", "h9.local. 10 IN A 10.0.0.9"}
	for _, c := range []struct {
		first []string
		want  string
	}{
		{device(1)[1:2], "dev-1 10.0.0.9:9 1;"},
		{device(1)[2:], "dev-1 10.0.0.1:7001 9;"},
	} {
		for _, order := range [][]sent{
			{{records: c.first}, {other, inSubnet, true, idSame}},
			{{other, inSubnet, true, idSame}, {records: c.first}},
		} {
			if got := hosts(discoverSent(t, wireOpts, []string{"e"}, map[string][]sent{"e": order})); got != c.want {
				t.Errorf("%q: %s, want %s", c.first, got, c.want)
			}
		}
	}
}
