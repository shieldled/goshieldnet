// Copyright (c) 2025-2026 BlackShield LDA
// SPDX-License-Identifier: Apache-2.0

package discovery

import (
	"encoding/binary"
	"fmt"
	"net"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// Wire format, for datagrams the dns package does not make.
func label(s string) string { return string([]byte{byte(len(s))}) + s }

func octets(n int) string { return string(binary.BigEndian.AppendUint16(nil, uint16(n))) }

func rrWire(name string, rrtype uint16, data string) string {
	return name + octets(int(rrtype)) + octets(dns.ClassINET) + "\x00\x00\x00\x0a" + octets(len(data)) + data
}

// bulk is a datagram of 65000 octets at most, full of what record gives. Two names are in
// its questions: "\xc0\x0c" points at the service, and longName at an instance of 250 octets
// whose presentation is four times that.
func bulk(record func(i int) string) []byte {
	q := label("_sntest-wire") + label("_udp") + label("local") + "\x00\x00\x0c\x00\x01" +
		strings.Repeat(label(strings.Repeat("\x01", 50)), 4) + "\xc0\x0c\x00\x0c\x00\x01"
	msg := message(2, 0, 0, 0, q)
	n := 0
	for {
		r := record(n)
		if len(msg)+len(r) > 65000 {
			break
		}
		msg = append(msg, r...)
		n++
	}
	binary.BigEndian.PutUint16(msg[6:], uint16(n))
	return msg
}

const (
	svcName  = "\xc0\x0c"
	longName = "\xc0\x29"
	badName  = "\xc0\x02" // points at no label
)

// dense are datagrams that make much of few octets, each the k-th of its kind.
func dense(k int) map[string]func() []byte {
	id := func(i int) string { return label(string(binary.BigEndian.AppendUint32(nil, uint32(k*10000+i)))) }
	srv := func(name, target string) string { return rrWire(name, dns.TypeSRV, "\x00\x00\x00\x00\x00\x05"+target) }
	a := func(name string) string { return rrWire(name, dns.TypeA, "\x0a\x00\x00\x01") }
	return map[string]func() []byte{
		"SRVs":               func() []byte { return bulk(func(i int) string { return srv(id(i)+svcName, svcName) }) },
		"SRVs of long names": func() []byte { return bulk(func(i int) string { return srv(id(i)+longName, longName) }) },
		"addresses":          func() []byte { return bulk(func(i int) string { return a(id(i) + "\x00") }) },
		"IPv6 addresses": func() []byte {
			return bulk(func(i int) string { return rrWire(id(i)+"\x00", dns.TypeAAAA, "\xfe\x80            \x00\x01") })
		},
		"addresses, long":  func() []byte { return bulk(func(i int) string { return a(id(i) + longName) }) },
		"addresses of one": func() []byte { return bulk(func(i int) string { return a(longName) }) },
		"an SRV again":     func() []byte { return bulk(func(i int) string { return srv(longName, longName) }) },
		"TXT items": func() []byte {
			return bulk(func(i int) string { return rrWire(id(i)+svcName, dns.TypeTXT, strings.Repeat("\x01a", 700)) })
		},
		"empty TXT items": func() []byte {
			return bulk(func(i int) string { return rrWire(id(i)+svcName, dns.TypeTXT, strings.Repeat("\x00", 9000)) })
		},
		"TXTs": func() []byte { return bulk(func(i int) string { return rrWire(id(i)+svcName, dns.TypeTXT, "") }) },
		"a TXT of 64000": func() []byte {
			return bulk(func(i int) string {
				return rrWire(id(i)+svcName, dns.TypeTXT, strings.Repeat(label(strings.Repeat("\x01", 255)), 250))
			})
		},
		"devices": func() []byte {
			return bulk(func(i int) string {
				n := id(i) + svcName
				return srv(n, id(0)+"\x00") + rrWire(n, dns.TypeTXT, "") + a(id(0)+"\x00")
			})
		},
		"devices, own hosts": func() []byte {
			return bulk(func(i int) string { n := id(i) + svcName; return srv(n, n) + rrWire(n, dns.TypeTXT, "\x03a=b") + a(n) })
		},
		"names of other uses": func() []byte {
			return bulk(func(i int) string { return rrWire(id(i)+longName, dns.TypePTR, longName) })
		},
	}
}

func heapAfterGC() int {
	var m runtime.MemStats
	runtime.GC()
	runtime.GC()
	runtime.ReadMemStats(&m)
	return int(m.HeapAlloc)
}

// What one rank holds, and the devices listed from it, are bounded, whatever it hears.
func TestHeldIsBounded(t *testing.T) {
	for kind := range dense(0) {
		before := heapAfterGC()
		r := newRecords(wireSvc + ".local.")
		for k := range 80 {
			r.add(packet{msg: dense(k)[kind]()})
			for i, n := range r.held {
				if n < 0 || n > maxHeld[i] {
					t.Fatalf("%s: %d held after %d datagrams", kind, r.held, k+1)
				}
			}
		}
		var n [numKinds]int
		for _, rr := range r.srv {
			n[kindSRV] += srvHeld(rr)
		}
		for _, rr := range r.txt {
			n[kindTXT] += txtHeld(rr)
		}
		for name := range r.hosts.a {
			n[kindAddr] += addrSize + 2*len(name)
		}
		for name := range r.hosts.aaaa {
			n[kindAddr] += addrSize + 2*len(name)
		}
		if n != r.held {
			t.Errorf("%s: %d counted as held, the records have %d", kind, r.held, n)
		}
		var out []Found
		seen := map[string]bool{}
		for _, e := range entriesOf(r) {
			out = collect(seen, out, wireSvc, e, true)
		}
		if heap := heapAfterGC() - before; heap > 3<<20 {
			t.Errorf("%s: %d octets of the heap, %d held", kind, heap, r.held)
		}
		if kind == "devices" && len(out) < 800 {
			t.Errorf("%s: %d found", kind, len(out))
		}
		runtime.KeepAlive(r)
		runtime.KeepAlive(out)
	}
}

// realistic is a device as one announces itself: a UUID for a name, eight TXT items of
// 200 octets, a host name of its own, an address of each family.
func realistic(i int) (instance string, m *dns.Msg) {
	instance = fmt.Sprintf("0f8e2c1a-5b3d-4e6f-8a9b-%012x", i)
	name, host := instance+"."+wireSvc+".local.", fmt.Sprintf("shieldled-%012x.local.", i)
	hdr := func(name string, rrtype uint16) dns.RR_Header {
		return dns.RR_Header{Name: name, Rrtype: rrtype, Class: dns.ClassINET, Ttl: 120}
	}
	m = new(dns.Msg)
	m.Response, m.Compress = true, true
	txt := &dns.TXT{Hdr: hdr(name, dns.TypeTXT)}
	for k := range 8 {
		txt.Txt = append(txt.Txt, fmt.Sprintf("key%d=%s", k, strings.Repeat("v", 19)))
	}
	m.Answer = []dns.RR{
		&dns.PTR{Hdr: hdr(wireSvc+".local.", dns.TypePTR), Ptr: name},
		&dns.SRV{Hdr: hdr(name, dns.TypeSRV), Port: 7700, Target: host},
		txt,
		&dns.A{Hdr: hdr(host, dns.TypeA), A: net.IPv4(10, 0, byte(i>>8), byte(i))},
		&dns.AAAA{Hdr: hdr(host, dns.TypeAAAA), AAAA: net.ParseIP("fd00::1")},
	}
	return instance, m
}

// A link of several hundred devices is listed whole, from an answer each, sent three
// times, and from answers with as many as fit in a datagram.
func TestManyDevicesListed(t *testing.T) {
	const n = 800
	var each, together []*dns.Msg
	var want []string
	all := &dns.Msg{MsgHdr: dns.MsgHdr{Response: true}, Compress: true}
	for i := range n {
		instance, m := realistic(i)
		want = append(want, instance)
		each = append(each, m)
		if all.Answer = append(all.Answer, m.Answer...); i%140 == 139 || i == n-1 {
			if size := len(pack(t, all)); size > 65000 {
				t.Fatal(size)
			} else if size < 55000 && i != n-1 {
				t.Fatal("a datagram of", size)
			}
			together = append(together, all)
			all = &dns.Msg{MsgHdr: dns.MsgHdr{Response: true}, Compress: true}
		}
	}
	for name, ms := range map[string][]*dns.Msg{"each": slices.Concat(each, each, each), "together": together} {
		r := newRanks(wireSvc + ".local.")
		for _, m := range ms {
			r[rankAnswer].add(packet{msg: pack(t, m)})
		}
		var got []string
		for _, e := range r.entries() {
			got = append(got, strings.TrimSuffix(e.Name, "."+wireSvc+".local."))
			if len(e.InfoFields) != 8 || e.AddrV4 == nil || e.AddrV6IPAddr == nil {
				t.Errorf("%s: %+v", name, e)
			}
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: %d devices, want %d", name, len(got), n)
		}
	}
}

// Past the limit what was held stays, one of it can still change to something no larger,
// and nothing new is held; the other ranks have room of their own.
func TestHeldIsKept(t *testing.T) {
	for kind := range dense(0) {
		r := newRecords(wireSvc + ".local.")
		r.add(packet{msg: pack(t, reply(t, append(device(1), "h1.local. 10 IN AAAA fd00::1")...))})
		for k := range 80 {
			r.add(packet{msg: dense(k)[kind]()})
		}
		has1 := func(e *dns.SRV) bool { return e != nil && e.Port == 7001 }
		if !has1(r.srv["dev-1."+wireSvc+".local."]) {
			t.Fatalf("%s: the device is gone", kind)
		}
		if len(entriesOf(r)) == 0 {
			t.Fatalf("%s: the device is not listed", kind)
		}
	}
	r := newRecords(wireSvc + ".local.")
	r.add(packet{msg: pack(t, reply(t, device(1)...))})
	r.held = maxHeld
	r.add(packet{msg: pack(t, reply(t, append(device(2), "h1.local. 10 IN AAAA fd00::1")...))})
	long := strings.Repeat("x", 60)
	r.add(packet{msg: pack(t, reply(t, `dev-1.@ 10 IN TXT "n=1" "n=2"`, "dev-1.@ 10 IN SRV 0 0 9 "+long+".local."))})
	if e := entriesOf(r); len(e) != 1 || e[0].Port != 7001 || len(e[0].InfoFields) != 1 || e[0].AddrV6IPAddr != nil || r.held != maxHeld {
		t.Errorf("%d held: %+v", r.held, e)
	}
	if len(r.order) != 1 || len(r.hosts.a) != 1 || len(r.hosts.aaaa) != 0 || len(r.srv) != 1 || len(r.txt) != 1 {
		t.Errorf("records that did not fit are held: %+v", r)
	}
	r.add(packet{msg: pack(t, reply(t, `dev-1.@ 10 IN TXT "n=3"`, "dev-1.@ 10 IN SRV 0 0 8 h1.local.", "h1.local. 10 IN A 10.0.0.8"))})
	if e := entriesOf(r); len(e) != 1 || e[0].Port != 8 || e[0].InfoFields[0] != "n=3" || e[0].AddrV4.String() != "10.0.0.8" || r.held != maxHeld {
		t.Errorf("%d held: %+v", r.held, e)
	}
	r.add(packet{msg: pack(t, reply(t, `dev-1.@ 10 IN TXT "n"`))})
	if less := maxHeld[kindTXT] - 2; r.held[kindTXT] != less {
		t.Errorf("%d held with two octets fewer, want %d", r.held[kindTXT], less)
	}

	all := newRanks(wireSvc + ".local.")
	for k := range 20 {
		all[rankUnsure].add(packet{msg: dense(k)["devices"]()})
	}
	all[rankLink].add(packet{msg: pack(t, reply(t, device(1)...))})
	if e := all.entries(); len(e) < 2 || e[0].Port != 7001 {
		t.Errorf("%d entries, the first %+v", len(e), e[0])
	}
}

// The records of other service types are not held.
func TestHeldOtherTypes(t *testing.T) {
	r := newRecords(wireSvc + ".local.")
	for _, name := range []string{"a._other._udp.local.", wireSvc + ".local.", "x" + wireSvc + ".local.", "a." + wireSvc + ".local.example."} {
		r.add(packet{msg: pack(t, reply(t, name+` 10 IN TXT "n=1"`, name+" 10 IN SRV 0 0 7001 h1.local."))})
	}
	if r.held != [numKinds]int{} || len(r.srv) != 0 || len(r.txt) != 0 {
		t.Errorf("%d held: %+v", r.held, r)
	}
}

// What a record that fits exactly needs is the last there is room for, of its kind.
func TestRoom(t *testing.T) {
	for kind, most := range maxHeld {
		r := newRecords(wireSvc + ".local.")
		for other := range maxHeld {
			if other != kind && !r.room(other, maxHeld[other]) {
				t.Errorf("kind %d: no room", other)
			}
		}
		if !r.room(kind, most) || r.room(kind, 1) || !r.room(kind, 0) || !r.room(kind, -5) || r.held[kind] != most-5 || r.room(kind, 6) || !r.room(kind, 5) {
			t.Errorf("kind %d: %d held", kind, r.held)
		}
	}
}

// The limits, as they are documented.
func TestLimits(t *testing.T) {
	if want := [numKinds]int{671744, 1064960, 360448}; maxHeld != want {
		t.Errorf("maxHeld %d, want %d", maxHeld, want)
	}
	if n := maxHeld[kindSRV] + maxHeld[kindTXT] + maxHeld[kindAddr]; n != 2097152 {
		t.Errorf("all the kinds %d", n)
	}
	for name, v := range map[string][2]int{
		"maxTXT": {maxTXT, 1300}, "maxRead": {maxRead, 262144}, "readSize": {readSize, 32}, "badSize": {badSize, 1024},
		"srvSize": {srvSize, 600}, "txtSize": {txtSize, 150}, "itemSize": {itemSize, 100}, "addrSize": {addrSize, 150},
	} {
		if v[0] != v[1] {
			t.Errorf("%s %d, want %d", name, v[0], v[1])
		}
	}
	// A device of the documentation.
	r := newRecords(wireSvc + ".local.")
	_, m := realistic(1)
	r.add(packet{msg: pack(t, m)})
	n := 0
	for kind, held := range r.held {
		n += held
		if fit := maxHeld[kind] / held; fit < 800 {
			t.Errorf("kind %d: %d held, so %d devices fit", kind, held, fit)
		}
	}
	if n < 2450 || n > 2470 {
		t.Errorf("a device counts for %d", n)
	}
}

// The addresses of hosts that no device has make room for those of one that has, in
// any order of the devices' records but addresses first; those held are counted right.
func TestAddressesOfOthers(t *testing.T) {
	others := func(r *records, from int) {
		for i := from; i < from+3000; i += 50 {
			m := &dns.Msg{MsgHdr: dns.MsgHdr{Response: true}}
			for j := i; j < i+50; j++ {
				hdr := func(rrtype uint16) dns.RR_Header {
					return dns.RR_Header{Name: fmt.Sprintf("phone-%05d.local.", j), Rrtype: rrtype, Class: dns.ClassINET, Ttl: 120}
				}
				m.Answer = append(m.Answer, &dns.A{Hdr: hdr(dns.TypeA), A: net.IPv4(10, 1, 0, 1)}, &dns.AAAA{Hdr: hdr(dns.TypeAAAA), AAAA: net.ParseIP("fd00::2")})
			}
			r.add(packet{msg: pack(t, m)})
		}
	}
	const n = 500
	for _, order := range [][]int{{0, 1, 2}, {1, 0, 2}, {0, 2, 1}} {
		r := newRecords(wireSvc + ".local.")
		others(r, 0)
		full := len(r.spare)
		if full < 500 || len(r.hosts.a) != full {
			t.Fatalf("%d spare hosts, %d held", full, len(r.hosts.a))
		}
		for _, kind := range order {
			for i := range n {
				_, m := realistic(i)
				part := [][]dns.RR{m.Answer[1:2], m.Answer[2:3], m.Answer[3:]}[kind]
				r.add(packet{msg: pack(t, &dns.Msg{MsgHdr: dns.MsgHdr{Response: true}, Answer: part})})
			}
			others(r, 5000)
		}
		whole := 0
		for _, e := range entriesOf(r) {
			if e.AddrV4 != nil && e.AddrV6IPAddr != nil {
				whole++
			}
		}
		if whole != n {
			t.Errorf("%d: %d of %d devices with their addresses", order, whole, n)
		}
		held := 0
		for name := range r.hosts.a {
			held += addrSize + 2*len(name)
		}
		for name := range r.hosts.aaaa {
			held += addrSize + 2*len(name)
		}
		if held != r.held[kindAddr] || held > maxHeld[kindAddr] {
			t.Errorf("%d: %d counted as held, the records have %d", order, r.held[kindAddr], held)
		}
		for host := range r.spare {
			if r.named[host] != 0 || r.hosts.a[host] == nil && r.hosts.aaaa[host] == nil {
				t.Fatalf("%d: %s is spare", order, host)
			}
		}
	}
}

// A host is one of a device as long as an SRV has it, and no more is kept of SRVs that
// come and go.
func TestNamedHosts(t *testing.T) {
	r := newRecords(wireSvc + ".local.")
	add := func(records ...string) { r.add(packet{msg: pack(t, reply(t, records...))}) }
	add("h1.local. 10 IN A 10.0.0.1", "h2.local. 10 IN A 10.0.0.2")
	check := func(what string, h1, h2 int) {
		t.Helper()
		if r.named["h1.local."] != h1 || r.named["h2.local."] != h2 || r.spare["h1.local."] != (h1 == 0) || r.spare["h2.local."] != (h2 == 0) || len(r.named) > 2 || len(r.spare) > 2 {
			t.Errorf("%s: named %v, spare %v", what, r.named, r.spare)
		}
	}
	check("addresses", 0, 0)
	add("dev-1.@ 10 IN SRV 0 0 1 H1.local.")
	check("one SRV", 1, 0)
	add("dev-1.@ 10 IN SRV 0 0 2 h1.local.")
	check("the SRV again", 1, 0)
	add("dev-2.@ 10 IN SRV 0 0 1 h1.local.")
	check("two SRVs", 2, 0)
	add("dev-1.@ 10 IN SRV 0 0 1 h2.local.")
	check("one of another host", 1, 1)
	add("dev-2.@ 10 IN SRV 0 0 1 h2.local.")
	check("both", 0, 2)
	for range 1000 {
		add("dev-2.@ 10 IN SRV 0 0 1 h1.local.")
		add("dev-2.@ 10 IN SRV 0 0 1 h2.local.")
	}
	check("to and fro", 0, 2)
	for i := range 1000 {
		add(fmt.Sprintf("dev-2.@ 10 IN SRV 0 0 1 x%d.local.", i))
	}
	add("dev-2.@ 10 IN SRV 0 0 1 h2.local.")
	check("hosts without addresses", 0, 2)
	r.held = maxHeld
	add("dev-3.@ 10 IN SRV 0 0 1 h1.local.")
	check("no room for the SRV", 0, 2)
	add("h1.local. 10 IN A 10.0.0.9", "h3.local. 10 IN A 10.0.0.3")
	if len(r.hosts.a) != 2 || r.hosts.a["h1.local."].String() != "10.0.0.9" {
		t.Errorf("no room: %v", r.hosts.a)
	}
	r.held = [numKinds]int{}
	r.held[kindAddr] = maxHeld[kindAddr]
	add("dev-2.@ 10 IN SRV 0 0 1 h4.local.", "h4.local. 10 IN A 10.0.0.4")
	if r.hosts.a["h4.local."] == nil || r.hosts.a["h1.local."] != nil || r.hosts.a["h2.local."] == nil {
		t.Errorf("room from a host that no SRV has: %v", r.hosts.a)
	}
}

// A host with an IPv6 address alone, and one written in capitals, are told by name as any.
func TestNamedHostsAsAny(t *testing.T) {
	r := newRecords(wireSvc + ".local.")
	add := func(records ...string) { r.add(packet{msg: pack(t, reply(t, records...))}) }
	add("h1.local. 10 IN AAAA fd00::1", "dev-1.@ 10 IN SRV 0 0 1 h1.local.")
	if r.spare["h1.local."] {
		t.Error("a host with an SRV is spare")
	}
	add("dev-1.@ 10 IN SRV 0 0 1 h2.local.")
	if !r.spare["h1.local."] {
		t.Error("a host with an IPv6 address and no SRV is not spare")
	}
	r.held[kindAddr] = maxHeld[kindAddr]
	add("H2.Local. 10 IN A 10.0.0.2")
	if r.hosts.a["h2.local."] == nil || r.hosts.aaaa["h1.local."] != nil || len(r.spare) != 0 {
		t.Errorf("no room from a host that no SRV has: %v, spare %v", r.hosts, r.spare)
	}
}

// What a host let go of had is counted off, of one family or both.
func TestDrop(t *testing.T) {
	for _, records := range [][]string{
		{"h1.local. 10 IN A 10.0.0.1"}, {"h1.local. 10 IN AAAA fd00::1"}, {"h1.local. 10 IN A 10.0.0.1", "h1.local. 10 IN AAAA fd00::1"},
	} {
		r := newRecords(wireSvc + ".local.")
		r.add(packet{msg: pack(t, reply(t, records...))})
		if want := len(records) * (addrSize + 2*len("h1.local.")); r.held[kindAddr] != want {
			t.Errorf("%q: %d held, want %d", records, r.held, want)
		}
		r.drop("h1.local.")
		if r.held[kindAddr] != 0 || len(r.hosts.a)+len(r.hosts.aaaa)+len(r.spare) != 0 {
			t.Errorf("%q: %d held, %v, %v", records, r.held, r.hosts, r.spare)
		}
	}
}

// Of more devices than there is room for, those whose records are the first of each kind
// are listed, in whatever order the kinds come.
func TestTooManyDevices(t *testing.T) {
	const n = 3000
	var kinds [3][]dns.RR
	for i := range n {
		_, m := realistic(i)
		kinds[0] = append(kinds[0], m.Answer[1])
		kinds[1] = append(kinds[1], m.Answer[2])
		kinds[2] = append(kinds[2], m.Answer[3:]...)
	}
	for _, order := range [][]int{{0, 1, 2}, {0, 2, 1}, {1, 0, 2}, {1, 2, 0}, {2, 0, 1}, {2, 1, 0}} {
		r := newRecords(wireSvc + ".local.")
		for _, kind := range order {
			for part := range slices.Chunk(kinds[kind], 20) {
				r.add(packet{msg: pack(t, &dns.Msg{MsgHdr: dns.MsgHdr{Response: true}, Compress: true, Answer: part})})
			}
		}
		e := entriesOf(r)
		if len(e) < 800 {
			t.Errorf("%d: %d devices listed", order, len(e))
		}
		for i := range e {
			if instance, _ := realistic(i); !strings.HasPrefix(e[i].Name, instance+".") {
				t.Fatalf("%d: device %d is %s", order, i, e[i].Name)
			}
		}
	}
}

// Of a TXT the items that end within maxTXT octets are kept, whatever comes after them;
// one that is malformed within them is left out.
func TestLongTXT(t *testing.T) {
	item := func(n int) string { return label(strings.Repeat("x", n-1)) } // n octets
	ten := strings.Repeat(item(100), 10)                                  // 1000 octets
	for _, c := range []struct {
		name, data string
		want       int // items, -1 for a TXT left out
	}{
		{"short", item(5) + item(6), 2},
		{"the longest", ten + item(200) + item(100), 12},
		{"of one octet more", ten + item(200) + item(101), 11},
		{"of an item more", ten + item(200) + item(100) + item(1), 12},
		{"of an empty item less", ten + item(200) + item(99) + item(1), 13},
		{"long", ten + ten + ten, 13},
		{"empty items", strings.Repeat("\x00", 9000), maxTXT},
		{"an item past the end after them", ten + item(200) + item(100) + "\xff", 12},
		{"an item past the end within them", ten + "\xff", -1},
		{"an item past the end", "\xff", -1},
	} {
		r := newRecords(wireSvc + ".local.")
		name := label("dev-1") + svcName
		i := 0
		r.add(packet{msg: bulk(func(int) string {
			if i++; i > 1 {
				return strings.Repeat("x", 65000)
			}
			return rrWire(name, dns.TypeTXT, c.data)
		})})
		got := -1
		if txt := r.txt["dev-1."+wireSvc+".local."]; txt != nil {
			got = len(txt.Txt)
		}
		if got != c.want {
			t.Errorf("%s: %d items, want %d", c.name, got, c.want)
		}
	}
	_, m := realistic(1)
	txt := m.Answer[2].(*dns.TXT)
	for range 40 {
		txt.Txt = append(txt.Txt, strings.Repeat("x", 250))
	}
	out, err := discoverOn(t, time.Second, wireOpts, sends(m))
	if err != nil || len(out) != 1 || out[0].TXT["key7"] == "" {
		t.Errorf("a device with a long TXT: %+v, %v", out, err)
	}
}

// A datagram is read up to maxRead, as each record counts; the next one is read again.
func TestReadIsBounded(t *testing.T) {
	defer func(most [numKinds]int) { maxHeld = most }(maxHeld)
	maxHeld = [numKinds]int{1 << 30, 1 << 30, 1 << 30} // what is read is kept
	long := 4*(50*4+1) + len(wireSvc+".local.")        // longName written out
	uniq := func(i int) string { return label(fmt.Sprintf("%05d", i)) + longName }
	txt := strings.Repeat(label(strings.Repeat("x", 99)), 12)
	addr := func(i int) string { return rrWire(uniq(i), dns.TypeA, "\x0a\x00\x00\x01") }
	name, target := long+len("00000."), long
	for _, c := range []struct {
		what   string
		record func(i int) string
		before int // what is read before the records that are counted
		each   int // what one of these is
		kept   func(r *records) int
	}{
		{"addresses", addr, 0, readSize + name, func(r *records) int { return len(r.hosts.a) }},
		{"SRVs", func(i int) string { return rrWire(uniq(i), dns.TypeSRV, "\x00\x00\x00\x00\x00\x05"+longName) },
			0, readSize + name + target, func(r *records) int { return len(r.srv) }},
		{"TXTs and addresses", func(i int) string {
			if i < 20 {
				return rrWire(uniq(0), dns.TypeTXT, txt)
			}
			return addr(i)
		}, 20 * (readSize + name + len(txt)), readSize + name, func(r *records) int { return len(r.hosts.a) }},
		{"malformed names and addresses", func(i int) string {
			if i < 100 {
				return rrWire(badName, dns.TypeA, "\x0a\x00\x00\x01")
			}
			return addr(i)
		}, 100 * (readSize + badSize), readSize + name, func(r *records) int { return len(r.hosts.a) }},
		{"SRVs of malformed names and addresses", func(i int) string {
			if i < 100 {
				return rrWire(badName, dns.TypeSRV, "\x00\x00\x00\x00\x00\x05\x00")
			}
			return addr(i)
		}, 100 * (readSize + badSize), readSize + name, func(r *records) int { return len(r.hosts.a) }},
		{"SRVs of malformed hosts and addresses", func(i int) string {
			if i < 100 {
				return rrWire(uniq(i), dns.TypeSRV, "\x00\x00\x00\x00\x00\x05"+badName)
			}
			return addr(i)
		}, 100 * (readSize + name + badSize), readSize + name, func(r *records) int { return len(r.hosts.a) }},
	} {
		r := newRecords(wireSvc + ".local.")
		r.add(packet{msg: bulk(c.record)})
		if got, want := c.kept(r), (maxRead-c.before)/c.each+1; got != want {
			t.Errorf("%s: %d read, want %d", c.what, got, want)
		}
		r.add(packet{msg: pack(t, reply(t, device(1)...))})
		if e := entriesOf(r); len(e) != 1 || e[0].Port != 7001 {
			t.Errorf("%s: the next datagram gave %+v", c.what, e)
		}
	}
}
