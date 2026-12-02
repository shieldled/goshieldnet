// Copyright (c) 2025-2026 BlackShield LDA
// SPDX-License-Identifier: Apache-2.0

package discovery

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/hashicorp/mdns"
	"github.com/miekg/dns"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

func wireParams(timeout time.Duration, entries chan<- *mdns.ServiceEntry) *mdns.QueryParam {
	p := mdns.DefaultParams(wireSvc)
	p.Timeout, p.Entries = timeout, entries
	return p
}

// The question is sent at once and then 1, 3, 7, ... seconds later, the repeats
// twice and from port 5353 too, and the query lasts its timeout; 0 is one second (issue 31,
// claim 5).
func TestIssue31QuestionTimes(t *testing.T) {
	for _, c := range []struct {
		timeout, lasts time.Duration
		at             []time.Duration
	}{
		{0, time.Second, []time.Duration{0}},
		{900 * time.Millisecond, 900 * time.Millisecond, []time.Duration{0}},
		{2 * time.Second, 2 * time.Second, []time.Duration{0, 1 * time.Second}},
		{14 * time.Second, 14 * time.Second, []time.Duration{0, 1 * time.Second, 3 * time.Second, 7 * time.Second}},
	} {
		synctest.Test(t, func(t *testing.T) {
			start := time.Now()
			var own, mdnsPort []time.Duration
			err := browse(wireParams(c.timeout, nil), func(_ []byte, from5353 bool) error {
				at := time.Since(start)
				switch {
				case at == time.Second && c.lasts == time.Second:
					// The end and the first repeat are due at once.
				case from5353:
					mdnsPort = append(mdnsPort, at)
				default:
					own = append(own, at)
				}
				return nil
			}, nil)
			if lasted := time.Since(start); err != nil || lasted != c.lasts {
				t.Errorf("timeout %v: %v after %v", c.timeout, err, lasted)
			}
			twice := slices.Sorted(slices.Values(slices.Concat(c.at, c.at[1:])))
			if !slices.Equal(own, twice) || !slices.Equal(mdnsPort, c.at[1:]) {
				t.Errorf("timeout %v: asked at %v, from port 5353 at %v, want %v", c.timeout, own, mdnsPort, c.at)
			}
		})
	}
}

// The question is the PTR of the service type. The first asks for a unicast answer, if
// wanted, and so does one of the two repeats from the query's own port, while the other
// does not; these have the one ID, not 0. One from port 5353 is for an answer by multicast
// and has 0.
func TestQuestion(t *testing.T) {
	for unicast, class := range map[bool]uint16{false: dns.ClassINET, true: dns.ClassINET | 1<<15} {
		synctest.Test(t, func(t *testing.T) {
			p := wireParams(4*time.Second, nil)
			p.WantUnicastResponse = unicast
			n := 0
			var id uint16
			err := browse(p, func(buf []byte, from5353 bool) error {
				n++
				var m dns.Msg
				if err := m.Unpack(buf); err != nil {
					return err
				}
				want := dns.Question{Name: wireSvc + ".local.", Qtype: dns.TypePTR, Qclass: class}
				if n == 1 {
					id = m.Id
				}
				wantID := id
				if from5353 {
					wantID = 0
				}
				if from5353 || n%3 == 2 {
					want.Qclass = dns.ClassINET
				}
				if len(m.Question) != 1 || m.Question[0] != want || m.Response || m.RecursionDesired || m.Id != wantID || id == 0 {
					t.Errorf("question %d: %v, want %v", n, &m, want)
				}
				return nil
			}, nil)
			if err != nil || n != 7 {
				t.Errorf("%v after %d questions, want 7", err, n)
			}
		})
	}
}

// A device its responder leaves out of the unicast answers, as avahi does past 512
// octets, is listed from the multicast answer to a repeat.
func TestIssue23DeviceOnlyInMulticastAnswer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		in := make(chan packet, 8)
		entries := make(chan *mdns.ServiceEntry, 8)
		err := browse(wireParams(2*time.Second, entries), func(_ []byte, from5353 bool) error {
			records := device(1)
			if from5353 {
				records = append(records, device(2)...)
			}
			in <- packet{msg: pack(t, reply(t, records...))}
			return nil
		}, in)
		if err != nil || len(entries) != 2 {
			t.Errorf("%d devices, %v, want 2", len(entries), err)
		}
	})
}

// A repeat that cannot be sent does not lose the devices heard, nor the questions
// after it; a first question that cannot ends the query at once with its error.
func TestIssue31FailedSend(t *testing.T) {
	for _, c := range []struct {
		fails []int // the sends that fail: 0 the question, 1 to 3 its first repeat
		want  error
		lasts time.Duration
		sends int
	}{
		{[]int{0}, errSend4, 0, 1},
		{[]int{1}, nil, 4 * time.Second, 7},
		{[]int{2}, nil, 4 * time.Second, 7},
		{[]int{3}, nil, 4 * time.Second, 7},
		{[]int{1, 2, 3, 4, 5, 6}, nil, 4 * time.Second, 7},
	} {
		synctest.Test(t, func(t *testing.T) {
			in := make(chan packet, 1)
			in <- packet{msg: pack(t, reply(t, device(1)...))}
			entries := make(chan *mdns.ServiceEntry, 1)
			start, n := time.Now(), 0
			err := browse(wireParams(4*time.Second, entries), func([]byte, bool) error {
				n++
				if slices.Contains(c.fails, n-1) {
					return errSend4
				}
				return nil
			}, in)
			if lasted := time.Since(start); err != c.want || lasted != c.lasts || n != c.sends || (len(entries) == 1) != (c.want == nil) {
				t.Errorf("sends %v fail: %v after %v and %d sends, %d devices", c.fails, err, lasted, n, len(entries))
			}
		})
	}
}

// A link-local address gets the zone of the packet it came in, and one heard
// without a zone does not replace an address heard before; any other does.
func TestRecordsAAAA(t *testing.T) {
	type heard struct{ ip, zone string }
	for _, c := range []struct {
		heard []heard
		want  string
	}{
		{[]heard{{"fe80::1", "eth0"}}, "fe80::1%eth0"},
		{[]heard{{"fe80::1", ""}}, "fe80::1"},
		{[]heard{{"fd00::1", "eth0"}}, "fd00::1"},
		{[]heard{{"fe80::1", "eth0"}, {"fe80::1", ""}}, "fe80::1%eth0"},
		{[]heard{{"fe80::1", ""}, {"fe80::1", "eth0"}}, "fe80::1%eth0"},
		{[]heard{{"fd00::1", ""}, {"fe80::1", ""}}, "fd00::1"},
		{[]heard{{"fe80::1", "eth0"}, {"fd00::1", ""}}, "fd00::1"},
	} {
		r := newRecords(wireSvc + ".local.")
		for _, h := range c.heard {
			r.add(packet{msg: pack(t, reply(t, "h1.local. 10 IN AAAA "+h.ip)), zone: h.zone})
		}
		r.add(packet{msg: pack(t, reply(t, device(1)[:3]...))})
		e := entriesOf(r)
		if len(e) != 1 || e[0].AddrV6IPAddr.String() != c.want || e[0].AddrV4 != nil {
			t.Errorf("%v: %+v, want %s", c.heard, e, c.want)
		}
	}
}

// An instance whose SRV names another host does not keep the first one's address,
// and a zoneless address that came with the SRV does not hide a zoned one.
func TestRecordsOwnAddress(t *testing.T) {
	d := device(1)
	for _, c := range []struct {
		packets []packet
		want    string
	}{
		{[]packet{
			{msg: pack(t, reply(t, d...))},
			{msg: pack(t, reply(t, "dev-1.@ 10 IN SRV 0 0 7001 h2.local."))},
			{msg: pack(t, reply(t, "h2.local. 10 IN A 10.0.0.2"))},
		}, "10.0.0.2"},
		{[]packet{
			{msg: pack(t, reply(t, d...))},
			{msg: pack(t, reply(t, "dev-1.@ 10 IN SRV 0 0 7001 H1.local."))},
			{msg: pack(t, reply(t, "h1.local. 10 IN A 10.0.0.2"))},
		}, "10.0.0.1"},
		{[]packet{
			{msg: pack(t, reply(t, append(d[:3:3], "h1.local. 10 IN AAAA fe80::1")...))},
			{msg: pack(t, reply(t, "h1.local. 10 IN AAAA fe80::1")), zone: "eth0"},
		}, "fe80::1%eth0"},
		{[]packet{
			{msg: pack(t, reply(t, append(d[:3:3], "h1.local. 10 IN AAAA fd00::1")...))},
			{msg: pack(t, reply(t, "dev-1.@ 10 IN SRV 0 0 7001 h2.local."))},
			{msg: pack(t, reply(t, "h2.local. 10 IN AAAA fd00::2"))},
		}, "fd00::2"},
		{[]packet{
			{msg: pack(t, reply(t, append(d[:3:3], "h1.local. 10 IN AAAA fd00::1")...))},
			{msg: pack(t, reply(t, "h1.local. 10 IN AAAA fd00::2"))},
		}, "fd00::1"},
	} {
		r := newRecords(wireSvc + ".local.")
		for _, pkt := range c.packets {
			r.add(pkt)
		}
		e := entriesOf(r)
		if len(e) != 1 || c.want != e[0].AddrV4.String() && c.want != e[0].AddrV6IPAddr.String() {
			t.Errorf("%+v, want %s", e, c.want)
		}
	}
}

// A record without data does not replace one with it, in the same packet or a later
// one; a TXT without data counts as one without items (RFC 6763 section 6.1).
func TestRecordsWithoutData(t *testing.T) {
	d := append(device(1), "h1.local. 10 IN AAAA fd00::1")
	for rrtype, name := range map[uint16]string{
		dns.TypeSRV: "dev-1." + wireSvc + ".local.", dns.TypeTXT: "dev-1." + wireSvc + ".local.",
		dns.TypeA: "h1.local.", dns.TypeAAAA: "h1.local.",
	} {
		// RFC3597 packs the type given, here without data.
		rr := &dns.RFC3597{Hdr: dns.RR_Header{Name: name, Rrtype: rrtype, Class: dns.ClassINET, Ttl: 10}}
		empty := &dns.Msg{Answer: []dns.RR{rr}}
		empty.Response = true
		same := reply(t, d...)
		same.Answer = append(same.Answer, rr)
		for _, ms := range [][]*dns.Msg{{empty, reply(t, d...)}, {reply(t, d...), empty}, {same}} {
			r := newRecords(wireSvc + ".local.")
			for _, m := range ms {
				r.add(packet{msg: pack(t, m)})
			}
			e := entriesOf(r)
			if len(e) != 1 || e[0].Port != 7001 || e[0].AddrV4.String() != "10.0.0.1" ||
				e[0].AddrV6IPAddr.String() != "fd00::1" || !slices.Equal(e[0].InfoFields, []string{"n=1"}) {
				t.Errorf("%s: %+v", dns.TypeToString[rrtype], e)
			}
		}
	}
	r := newRecords(wireSvc + ".local.")
	r.add(packet{msg: pack(t, reply(t, d[0], d[2], d[3]))})
	m := &dns.Msg{Answer: []dns.RR{&dns.RFC3597{Hdr: dns.RR_Header{Name: "dev-1." + wireSvc + ".local.", Rrtype: dns.TypeTXT, Class: dns.ClassINET}}}}
	m.Response = true
	r.add(packet{msg: pack(t, m)})
	if e := entriesOf(r); len(e) != 1 || len(e[0].InfoFields) != 0 {
		t.Errorf("with a TXT without data: %+v", e)
	}
}

// An instance is whole only with an address of its own host.
func TestRecordsHostWithoutAddress(t *testing.T) {
	r := newRecords(wireSvc + ".local.")
	r.add(packet{msg: pack(t, reply(t, append(device(1), device(2)[:3]...)...))})
	if e := entriesOf(r); len(e) != 1 || e[0].Port != 7001 {
		t.Errorf("entries: %+v", e)
	}
}

// entriesOf is the entries of r alone.
func entriesOf(r *records) []*mdns.ServiceEntry {
	all := newRanks(wireSvc + ".local.")
	all[rankLink] = r
	return all.entries()
}

// loopPair is a pair on loopback, and the socket that stands for its group.
func loopPair(t *testing.T) (pair, *net.UDPConn) {
	t.Helper()
	var c [3]*net.UDPConn
	for i := range c {
		u, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { u.Close() })
		c[i] = u
	}
	return pair{conn: c[0], member: c[1], group: c[2].LocalAddr().(*net.UDPAddr)}, c[2]
}

// heardFrom reads one datagram and returns it and the port it came from.
func heardFrom(t *testing.T, c *net.UDPConn) (string, int) {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	buf := make([]byte, 1500)
	n, src, err := c.ReadFromUDP(buf)
	if err != nil {
		t.Fatal(err)
	}
	return string(buf[:n]), src.Port
}

func port(c *net.UDPConn) int { return c.LocalAddr().(*net.UDPAddr).Port }

// A message goes to every family's group, from the socket asked for; a failed send
// over one family is an error, and the other family's is made.
func TestSocketsSend(t *testing.T) {
	a, groupA := loopPair(t)
	b, groupB := loopPair(t)
	s := &sockets{pairs: []pair{a, b}}
	for _, mdnsPort := range []bool{false, true} {
		if err := s.send([]byte("q"), mdnsPort); err != nil {
			t.Fatal(err)
		}
		for c, group := range map[pair]*net.UDPConn{a: groupA, b: groupB} {
			want := port(c.conn)
			if mdnsPort {
				want = port(c.member)
			}
			if msg, from := heardFrom(t, group); msg != "q" || from != want {
				t.Errorf("group got %q from %d, want it from %d", msg, from, want)
			}
		}
	}
	bad, _ := loopPair(t)
	bad.close()
	for _, pairs := range [][]pair{{bad, a}, {a, bad}} {
		s := &sockets{pairs: pairs}
		if err := s.send([]byte("r"), false); !errors.Is(err, net.ErrClosed) {
			t.Errorf("err = %v, want %v", err, net.ErrClosed)
		}
		if msg, _ := heardFrom(t, groupA); msg != "r" {
			t.Errorf("group got %q", msg)
		}
	}
}

// A datagram that is no response, or from another port than the group's, is skipped,
// and close ends the readers.
func TestSocketsRead(t *testing.T) {
	c, group := loopPair(t)
	s := &sockets{pairs: []pair{c}, closed: make(chan struct{})}
	in := make(chan packet)
	var readers sync.WaitGroup
	readers.Go(func() { s.read(c.conn, hearing{group: c.group, own: true}, in) })
	readers.Go(func() { s.read(c.member, hearing{group: c.group}, in) })
	one := pack(t, reply(t, device(1)...))
	to := func(u *net.UDPConn, msg []byte) {
		if _, err := group.WriteToUDP(msg, u.LocalAddr().(*net.UDPAddr)); err != nil {
			t.Fatal(err)
		}
	}
	to(c.conn, []byte("not a message"))
	question := bytes.Clone(one)
	question[2] &^= 0x80
	to(c.member, question)
	for _, u := range []*net.UDPConn{c.conn, c.member} {
		if _, err := c.conn.WriteToUDP(pack(t, reply(t, device(2)...)), u.LocalAddr().(*net.UDPAddr)); err != nil {
			t.Fatal(err)
		}
	}
	to(c.conn, one)
	to(c.member, one)
	for range 2 {
		select {
		case pkt := <-in:
			if !bytes.Equal(pkt.msg, one) || pkt.zone != "" {
				t.Errorf("read %+v", pkt)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("no message")
		}
	}
	s.close()
	waitFor(t, readers.Wait)
}

// A reader that has a message nobody takes ends with the query too.
func TestSocketsReadNobodyTakes(t *testing.T) {
	c, group := loopPair(t)
	s := &sockets{pairs: []pair{c}, closed: make(chan struct{})}
	close(s.closed) // and the socket still open
	one := pack(t, reply(t, device(1)...))
	if _, err := group.WriteToUDP(one, c.conn.LocalAddr().(*net.UDPAddr)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() { s.read(c.conn, hearing{group: c.group}, make(chan packet)) })
}

// waitFor fails the test unless f returns.
func waitFor(t *testing.T, f func()) {
	t.Helper()
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		f()
	}()
	select {
	case <-ended:
	case <-time.After(10 * time.Second):
		t.Fatal("a reader did not end")
	}
}

// flakyReader gives the errors, then one, then that it is closed.
type flakyReader struct {
	errs []error
	one  []byte
}

func (f *flakyReader) ReadMsgUDP(b, _ []byte) (n, oobn, flags int, src *net.UDPAddr, err error) {
	if len(f.errs) > 0 {
		err, f.errs = f.errs[0], f.errs[1:]
		return 0, 0, 0, nil, err
	}
	if f.one == nil {
		return 0, 0, 0, nil, net.ErrClosed
	}
	n, f.one = copy(b, f.one), nil
	return n, 0, 0, &net.UDPAddr{IP: net.ParseIP("fe80::1"), Port: group6.Port, Zone: "eth0"}, nil
}

// A failed read is retried after a wait, and a message is read then, with the zone
// it came from.
func TestSocketsReadAfterError(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		one := pack(t, reply(t, device(1)...))
		s := &sockets{closed: make(chan struct{})}
		in := make(chan packet, 1)
		start := time.Now()
		s.read(&flakyReader{errs: []error{errSend4, errSend6}, one: one}, hearing{group: group6}, in)
		if len(in) != 1 || (<-in).zone != "eth0" || time.Since(start) != 20*time.Millisecond {
			t.Errorf("no message read after %v", time.Since(start))
		}
	})
}

// datagrams are read one after the other, then the connection is closed.
type datagrams [][]byte

func (d *datagrams) ReadMsgUDP(b, _ []byte) (n, oobn, flags int, src *net.UDPAddr, err error) {
	if len(*d) == 0 {
		return 0, 0, 0, nil, net.ErrClosed
	}
	n = copy(b, (*d)[0])
	*d = (*d)[1:]
	return n, 0, 0, &net.UDPAddr{IP: net.IPv4(10, 0, 0, 1), Port: group4.Port}, nil
}

// Each socket of a pair is read as what it is: the query's own, and the member, which
// hears the interface queried alone. On loopback.
func TestSocketsStart(t *testing.T) {
	lo := loopback(t)
	one := pack(t, reply(t, device(1)...))
	for _, iface := range []*net.Interface{lo, {Index: lo.Index + 1000, Name: "none"}} {
		c, group := loopPair(t)
		_ = c.setOptions(lo) // the one to send on may be refused
		if !c.alone {
			t.Skip("the interface is not told")
		}
		s := &sockets{pairs: []pair{c}, closed: make(chan struct{})}
		in := make(chan packet)
		s.start(iface, in)
		heard := func(u *net.UDPConn) *packet {
			if _, err := group.WriteToUDP(one, u.LocalAddr().(*net.UDPAddr)); err != nil {
				t.Fatal(err)
			}
			select {
			case pkt := <-in:
				return &pkt
			case <-time.After(500 * time.Millisecond):
				return nil
			}
		}
		if pkt := heard(c.conn); pkt == nil || !pkt.own {
			t.Errorf("%s, own socket: %+v", iface.Name, pkt)
		}
		if pkt := heard(c.member); iface == lo && (pkt == nil || pkt.own) || iface != lo && pkt != nil {
			t.Errorf("%s, member: %+v", iface.Name, pkt)
		}
		s.close()
	}
}

// A message that waits is not changed by the next one.
func TestSocketsReadSeveral(t *testing.T) {
	one, two := pack(t, reply(t, device(1)...)), pack(t, reply(t, device(2)...))
	in := make(chan packet, 2)
	(&sockets{}).read(&datagrams{one, two}, hearing{group: group4}, in)
	if len(in) != 2 || !bytes.Equal((<-in).msg, one) || !bytes.Equal((<-in).msg, two) {
		t.Error("the messages are not the ones sent")
	}
}

// A datagram that came in on another interface is skipped, and so is one queued
// before the socket was to say its interface. They come in on loopback here.
func TestSocketsReadOtherInterface(t *testing.T) {
	lo := loopback(t)
	other := &net.Interface{Index: lo.Index + 1000}
	for _, network := range []string{"udp4", "udp6"} {
		addr, group := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, group4
		if network == "udp6" {
			addr, group = &net.UDPAddr{IP: net.IPv6loopback}, group6
		}
		msg := pack(t, reply(t, device(1)...))
		for _, c := range []struct {
			name  string
			iface *net.Interface
			early bool
			want  int
		}{
			{"the interface", lo, false, 1},
			{"another", other, false, 0},
			{"any", nil, false, 1},
			{"another, queued early", other, true, 0},
			{"any, queued early", nil, true, 1},
		} {
			member, err := net.ListenUDP(network, addr)
			if err != nil {
				if network == "udp4" {
					t.Fatal(err)
				}
				t.Logf("%s: %v", network, err)
				break
			}
			defer member.Close()
			conn, err := net.ListenUDP(network, addr)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			p := pair{conn: conn, member: member, group: group}
			send := func() { conn.WriteToUDP(msg, member.LocalAddr().(*net.UDPAddr)) }
			if c.early {
				send()
			}
			_ = p.setOptions(c.iface) // the one to send on may be refused
			if !c.early {
				send()
			}
			if c.iface != nil && !p.alone {
				if runtime.GOOS == "linux" || runtime.GOOS == "darwin" {
					t.Errorf("%s: the interface is not told", network)
				}
				continue
			}
			in := make(chan packet, 4)
			s := &sockets{closed: make(chan struct{})}
			s.read(&limited{member, 1}, hearing{group: &net.UDPAddr{Port: port(conn)}, iface: c.iface, alone: p.alone}, in)
			if got := len(in); got != c.want {
				t.Errorf("%s, %s: %d messages, want %d", network, c.name, got, c.want)
			}
		}
	}
}

// limited is a connection that is closed after n reads.
type limited struct {
	*net.UDPConn
	n int
}

func (l *limited) ReadMsgUDP(b, oob []byte) (n, oobn, flags int, src *net.UDPAddr, err error) {
	if l.n == 0 {
		return 0, 0, 0, nil, net.ErrClosed
	}
	l.n--
	return l.UDPConn.ReadMsgUDP(b, oob)
}

// Control messages that say nothing leave the arrival unknown.
func TestArrivalUnknown(t *testing.T) {
	for _, ip := range []string{"10.0.0.1", "fd00::1"} {
		for _, oob := range [][]byte{nil, {1, 2, 3}} {
			if i := arrivalOf(oob, &net.UDPAddr{IP: net.ParseIP(ip)}); i.ifIndex != 0 || i.ttl != 0 || i.dst != nil {
				t.Errorf("%s %v: %+v", ip, oob, i)
			}
		}
	}
}

// With no family that can join the interface, the query is an error.
func TestOpenSocketsErrors(t *testing.T) {
	p := wireParams(time.Second, nil)
	p.Interface = &net.Interface{Index: 1 << 20, Name: "none"}
	if err := queryMDNS(context.Background(), p); err == nil {
		t.Error("the query gave no error")
	}
}

// What the sockets of a query on an interface are set to: the question is sent on
// it, the group is joined on it, and the member hears it alone and is heard on this
// host. On loopback, where the group is joined without a word to any network.
func TestOpenSocketsOnInterface(t *testing.T) {
	lo := loopback(t)
	for _, f := range []struct {
		group    *net.UDPAddr
		no4, no6 bool
	}{{group4, false, true}, {group6, true, false}} {
		joined := func() bool {
			addrs, err := lo.MulticastAddrs()
			if err != nil {
				t.Fatal(err)
			}
			return slices.ContainsFunc(addrs, func(a net.Addr) bool {
				n, ok := a.(*net.IPAddr)
				return ok && n.IP.Equal(f.group.IP)
			})
		}
		before := joined()
		p := wireParams(time.Second, nil)
		p.Interface, p.DisableIPv4, p.DisableIPv6 = lo, f.no4, f.no6
		s, err := openSockets(p)
		if err != nil {
			if f.no6 && runtime.GOOS == "linux" {
				t.Errorf("%v: %v", f.group, err)
			}
			t.Logf("%v: %v", f.group, err)
			continue
		}
		defer s.close()
		if want := localSubnets(lo); fmt.Sprint(s.subnets) != fmt.Sprint(want) {
			t.Errorf("%v: subnets %v, want %v", f.group, s.subnets, want)
		}
		if len(s.pairs) != 1 || s.pairs[0].group != f.group {
			t.Fatalf("%v: sockets %+v", f.group, s.pairs)
		}
		c := s.pairs[0]
		var heardHere bool
		if f.no6 {
			heardHere, _ = ipv4.NewPacketConn(c.member).MulticastLoopback()
		} else {
			// For IPv4 the system does not tell; TestQueryOnLoopback hears it.
			sendsOn, err := ipv6.NewPacketConn(c.conn).MulticastInterface()
			if runtime.GOOS == "linux" && (err != nil || sendsOn == nil || sendsOn.Index != lo.Index) {
				t.Errorf("%v: sends on %v, %v, want %v", f.group, sendsOn, err, lo)
			}
			heardHere, _ = ipv6.NewPacketConn(c.member).MulticastLoopback()
		}
		if runtime.GOOS != "linux" {
			continue
		}
		if !heardHere {
			t.Errorf("%v: a responder on this host does not hear the member", f.group)
		}
		if !c.alone {
			t.Errorf("%v: the member hears any interface", f.group)
		}
		if !before && !joined() {
			t.Errorf("%v: the group is not joined on %v", f.group, lo)
		}
	}
}

// loopback is the loopback interface.
func loopback(t *testing.T) *net.Interface {
	t.Helper()
	all, err := net.Interfaces()
	if err != nil {
		t.Skip(err)
	}
	for _, i := range all {
		if i.Flags&net.FlagLoopback != 0 && i.Flags&net.FlagUp != 0 {
			return &i
		}
	}
	t.Skip("no loopback interface")
	return nil
}

// loopResponder answers the questions for a service type of its own that come in on
// the loopback interface, each with what answer sends. It skips the test where a socket in the
// group does not hear multicast on that interface.
type loopResponder struct {
	lo   *net.Interface
	conn *net.UDPConn
	svc  string

	own, mdnsPort atomic.Int32 // the questions heard, from a port of their own and from 5353
	looped        atomic.Int32 // the messages heard that are no question
}

func newLoopResponder(t *testing.T, answer func(r *loopResponder, src *net.UDPAddr)) *loopResponder {
	t.Helper()
	r := &loopResponder{lo: loopback(t), svc: fmt.Sprintf("_sn%08x._udp", rand.Uint32())}
	conn, err := net.ListenMulticastUDP("udp4", r.lo, group4)
	if err != nil {
		t.Skip(err)
	}
	r.conn = conn
	t.Cleanup(func() { conn.Close() })
	if err := ipv4.NewPacketConn(conn).SetMulticastLoopback(true); err != nil {
		t.Skip(err)
	}
	probe := "probe " + r.svc
	if _, err := conn.WriteToUDP([]byte(probe), group4); err != nil {
		t.Skip(err)
	}
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 65536)
	for n := 0; string(buf[:n]) != probe; {
		if n, _, err = conn.ReadFromUDP(buf); err != nil {
			t.Skip(err)
		}
	}
	conn.SetReadDeadline(time.Time{})
	told := ipv4.NewPacketConn(conn).SetControlMessage(ipv4.FlagInterface, true) == nil
	go func() {
		oob := make([]byte, 256)
		for {
			n, oobn, _, src, err := conn.ReadMsgUDP(buf, oob)
			if err != nil {
				return
			}
			var m dns.Msg
			if m.Unpack(buf[:n]) != nil {
				continue
			}
			if m.Response {
				if len(m.Answer) > 0 && strings.HasSuffix(m.Answer[0].Header().Name, r.svc+".local.") {
					r.looped.Add(1)
				}
				continue
			}
			if len(m.Question) != 1 || m.Question[0].Name != r.svc+".local." || told && arrivalOf(oob[:oobn], src).ifIndex != r.lo.Index {
				continue
			}
			if src.Port == group4.Port {
				r.mdnsPort.Add(1)
			} else {
				r.own.Add(1)
			}
			answer(r, src)
		}
	}()
	return r
}

// device is the packed answer of device i of the responder's type.
func (r *loopResponder) device(t *testing.T, i int) []byte {
	t.Helper()
	records := device(i)
	for k := range records {
		records[k] = strings.ReplaceAll(records[k], "@", r.svc+".local.")
	}
	return pack(t, reply(t, records...))
}

// discover is discover on the loopback interface alone, with real sockets.
func (r *loopResponder) discover(timeout time.Duration) ([]Found, error) {
	return discover(timeout, Options{Services: []string{r.svc}}, []net.Interface{*r.lo}, addrFamilies, queryMDNS)
}

func instances(out []Found) []string {
	var names []string
	for _, f := range out {
		names = append(names, f.Instance)
	}
	slices.Sort(names)
	return names
}

// The whole of a discovery on the loopback interface: the first question comes from
// a port of its own and a repeat also from port 5353, and answers by unicast and by
// multicast are heard.
func TestQueryOnLoopback(t *testing.T) {
	r := newLoopResponder(t, func(r *loopResponder, src *net.UDPAddr) {
		if src.Port == group4.Port {
			r.conn.WriteToUDP(r.device(t, 2), group4)
		} else {
			r.conn.WriteToUDP(r.device(t, 1), src)
		}
	})
	out, err := r.discover(2500 * time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	if got := instances(out); !slices.Equal(got, []string{"dev-1", "dev-2"}) {
		t.Errorf("found %v, want dev-1 and dev-2", got)
	}
	if r.own.Load() != 3 || r.mdnsPort.Load() != 1 {
		t.Errorf("%d questions and %d from port 5353, want 3 and 1", r.own.Load(), r.mdnsPort.Load())
	}
}

// An answer by multicast that came in on another interface than the one queried is
// not listed. The answer stays on this host (TTL 0), and it needs another interface
// where the group is joined; the test skips without one, and joins none itself.
func TestQuerySkipsOtherInterface(t *testing.T) {
	var other *net.Interface
	all, err := net.Interfaces()
	if err != nil {
		t.Skip(err)
	}
	for _, i := range all {
		addrs, err := i.MulticastAddrs()
		if err != nil || i.Flags&net.FlagLoopback != 0 || i.Flags&net.FlagUp == 0 {
			continue
		}
		v4, _ := addrFamilies(&i)
		if v4 && slices.ContainsFunc(addrs, func(a net.Addr) bool { return a.String() == group4.IP.String() }) {
			other = &i
			break
		}
	}
	if other == nil {
		t.Skip("no other interface where the group is joined")
	}
	from, err := net.ListenUDP("udp4", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer from.Close()
	out := ipv4.NewPacketConn(from)
	for _, err := range []error{out.SetMulticastTTL(0), out.SetMulticastLoopback(true), out.SetMulticastInterface(other)} {
		if err != nil {
			t.Skip(err)
		}
	}
	r := newLoopResponder(t, func(r *loopResponder, src *net.UDPAddr) {
		r.conn.WriteToUDP(r.device(t, 1), src)
		from.WriteToUDP(r.device(t, 2), group4)
	})
	found, err := r.discover(500 * time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	if r.looped.Load() == 0 {
		t.Skipf("an answer sent on %s is not heard on this host", other.Name)
	}
	if got := instances(found); !slices.Equal(got, []string{"dev-1"}) {
		t.Errorf("found %v, want dev-1 alone", got)
	}
}

// readers returns the stacks of the readers of a query's sockets.
func readers() []string { return stacks("discovery.(*sockets).read(") }

// stacks returns the stacks, with the goroutines' states, that have a call in them.
func stacks(call string) []string {
	buf := make([]byte, 1<<20)
	var out []string
	for _, g := range strings.Split(string(buf[:runtime.Stack(buf, true)]), "\n\n") {
		if strings.Contains(g, call) {
			out = append(out, g)
		}
	}
	return out
}

// until waits for ok, and fails the test when it does not come.
func until(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); !ok(); time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%s: %s", what, strings.Join(readers(), "\n\n"))
		}
	}
}

// A query leaves no reader, and so no socket it reads, behind: when it ends with
// its readers reading, when one of them has a message that nobody takes, and when
// it fails with its sockets open.
func TestQueryLeavesNothingBehind(t *testing.T) {
	r := newLoopResponder(t, func(*loopResponder, *net.UDPAddr) {})
	until(t, "readers of other tests", func() bool { return len(readers()) == 0 })
	ended := func() bool { return len(readers()) == 0 }
	p := wireParams(50*time.Millisecond, nil)
	p.Service, p.Interface, p.DisableIPv6 = r.svc, r.lo, true

	if _, err := r.discover(p.Timeout); err != nil {
		t.Fatal(err)
	}
	until(t, "readers after a query", ended)

	// While the query hands over an entry it takes nothing from its readers, until one
	// of them cannot hand over a message.
	entries := make(chan *mdns.ServiceEntry)
	p.Entries = entries
	done := make(chan error)
	go func() { done <- queryMDNS(context.Background(), p) }()
	until(t, "no reader that nobody takes from", func() bool {
		r.conn.WriteToUDP(r.device(t, 1), group4)
		in := func(state string) func(string) bool {
			return func(g string) bool { return strings.Contains(g, state) }
		}
		return slices.ContainsFunc(stacks("discovery.browse("), in("[chan send")) && slices.ContainsFunc(readers(), in("[select"))
	})
	for open := true; open; {
		select {
		case <-entries:
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
			open = false
		}
	}
	until(t, "readers after a query with messages left", ended)

	p.Service = strings.Repeat("x", 64)
	if err := queryMDNS(context.Background(), p); err == nil {
		t.Error("no error for a question that cannot be made")
	}
	until(t, "readers after a failed query", ended)
}
