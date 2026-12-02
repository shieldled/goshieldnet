// Copyright (c) 2025-2026 BlackShield LDA
// SPDX-License-Identifier: Apache-2.0

package discovery

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// raw is a record of any type with data as it is on the wire, in hexadecimal.
func raw(name string, rrtype uint16, data string) dns.RR {
	h := dns.RR_Header{Name: strings.ReplaceAll(name, "@", wireSvc+".local."), Rrtype: rrtype, Class: dns.ClassINET, Ttl: 10}
	return &dns.RFC3597{Hdr: h, Rdata: data}
}

// A device is listed whatever the records of the answer that discovery has no use for:
// python-zeroconf 0.47 sends an NSEC with this data.
func TestMalformedRecordNotNeeded(t *testing.T) {
	m := reply(t, device(1)...)
	m.Answer = append([]dns.RR{raw("h1.local.", dns.TypeNSEC, "c00c000000040000")}, m.Answer...)
	m.Answer = append(m.Answer, raw("h1.local.", dns.TypeNSEC, "c00c000000040000"), raw("h1.local.", dns.TypeHINFO, "09"))
	out, err := discoverOn(t, time.Second, wireOpts, sends(m))
	wantDevices(t, out, err, 1, ownHost)
}

// A malformed record of a type that is needed is left out, and the others are read.
func TestMalformedRecordNeeded(t *testing.T) {
	for _, bad := range []dns.RR{
		raw("dev-2.@", dns.TypeSRV, "00"),
		raw("dev-2.@", dns.TypeSRV, "00000000000141"),     // a target without its end
		raw("dev-2.@", dns.TypeSRV, "00000000000100ff"),   // and with more after it
		raw("dev-2.@", dns.TypeTXT, "05616263"),           // an item past the end
		raw("h1.local.", dns.TypeA, "0a0000"),             // of three octets
		raw("h1.local.", dns.TypeA, "0a00000909"),         // of five
		raw("h1.local.", dns.TypeAAAA, "fd000000"),        // of four
		raw("dev-1.@", dns.TypeSRV, "00000000000180"),     // a label of a reserved kind
		raw("dev-1.@", dns.TypeSRV, "000000001b59c0ffc0"), // a pointer past the end
	} {
		m := reply(t, device(1)...)
		for _, at := range []int{0, 2, 4} {
			m := m.Copy()
			m.Answer = slices.Insert(m.Answer, at, bad)
			out, err := discoverOn(t, time.Second, wireOpts, sends(m))
			wantDevices(t, out, err, 1, ownHost)
		}
	}
}

// message is a DNS message of a header with the counts given and what follows.
func message(qd, an, ns, ar int, after string) []byte {
	return append([]byte{0, 0, 0x84, 0, 0, byte(qd), 0, byte(an), 0, byte(ns), 0, byte(ar)}, after...)
}

// The records of the answer and additional sections are read, and of no other; a
// message with malformed sections has none.
func TestEachRecord(t *testing.T) {
	const (
		q = "\x01q\x00\x00\x0c\x00\x01"
		a = "\x01a\x00\x00\x01\x00\x01\x00\x00\x00\x0a\x00\x04\x0a\x00\x00\x01" // A a. 10.0.0.1
		p = "\xc0\x0c\x00\x10\x80\x01\x00\x00\x00\x0a\x00\x00"                  // TXT, the name a pointer, without data
	)
	for _, c := range []struct {
		name           string
		qd, an, ns, ar int
		after          string
		want           []string // type, class and length of the data
	}{
		{"nothing", 0, 0, 0, 0, "", nil},
		{"every section", 1, 1, 1, 1, q + a + a + p, []string{"1 1 4", "16 32769 0"}},
		{"another class", 0, 3, 0, 1, strings.Replace(a, "\x01\x00\x01", "\x01\x00\x03", 1) + p + strings.Replace(p, "\x80\x01", "\x00\xff", 1) + a, []string{"16 32769 0", "1 1 4"}},
		{"authority alone", 0, 0, 1, 0, a, nil},
		{"two of a section", 0, 2, 0, 0, a + p, []string{"1 1 4", "16 32769 0"}},
		{"two questions", 2, 1, 0, 0, q + q + a, []string{"1 1 4"}},
		{"fewer records than counted", 0, 3, 0, 0, a, []string{"1 1 4"}},
		{"more records than counted", 0, 1, 0, 0, a + a, []string{"1 1 4"}},
		{"the data cut", 0, 2, 0, 0, a + a[:len(a)-1], nil},
		{"the fixed part cut", 0, 2, 0, 0, a + a[:12], nil},
		{"the name cut", 0, 2, 0, 0, a + a[:1], nil},
		{"the name's end cut", 0, 2, 0, 0, a + a[:2], nil},
		{"a pointer cut", 0, 2, 0, 0, a + p[:1], nil},
		{"a reserved label", 0, 2, 0, 0, a + "\x40" + strings.Repeat("x", 64) + a[2:], nil},
		{"another", 0, 2, 0, 0, a + "\xbf" + strings.Repeat("x", 191) + a[2:], nil},
		{"the longest label", 0, 1, 0, 0, "\x3f" + strings.Repeat("x", 63) + a[2:], []string{"1 1 4"}},
		{"a question cut", 1, 0, 0, 0, q[:len(q)-1], nil},
		{"a question's name cut", 2, 0, 0, 1, q + "\x05q", nil},
	} {
		var got []string
		eachRecord(message(c.qd, c.an, c.ns, c.ar, c.after), func(rr rawRR) {
			got = append(got, fmt.Sprint(rr.rrtype, " ", rr.class, " ", len(rr.msg)-rr.data))
		})
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: records %q, want %q", c.name, got, c.want)
		}
	}
	for n := range headerLen {
		eachRecord(message(0, 1, 0, 0, "")[:n], func(rawRR) { t.Errorf("a record of %d octets", n) })
	}
}

// A name is found where it is, through pointers too, and none is malformed.
func TestRawName(t *testing.T) {
	m := reply(t, device(1)...)
	m.Compress = true
	n := 0
	eachRecord(pack(t, m), func(rr rawRR) {
		name, key := rr.name()
		if want := m.Answer[n].Header().Name; name != want || key != dns.CanonicalName(want) {
			t.Errorf("name %q, key %q, want %q", name, key, want)
		}
		n++
	})
	if n != 4 {
		t.Errorf("%d records, want 4", n)
	}
	const loop = "\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x0a\x00\x00"
	eachRecord(message(0, 1, 0, 0, loop), func(rr rawRR) {
		if name, key := rr.name(); name != "" || key != "" {
			t.Errorf("a name that points at itself is %q, %q", name, key)
		}
	})
}

// A response is a message with a whole header that is no question, with opcode and
// rcode 0, whatever its other bits.
func TestIsResponse(t *testing.T) {
	m := message(0, 0, 0, 0, "")
	for bit := range 16 {
		m[2], m[3] = 0x84, 0
		m[2+bit/8] ^= 0x80 >> (bit % 8)
		// QR is bit 0, the opcode bits 1 to 4, the rcode bits 12 to 15.
		if got, want := isResponse(m), bit > 4 && bit < 12; got != want {
			t.Errorf("with bit %d changed %v, want %v", bit, got, want)
		}
	}
	m[2], m[3] = 0x84, 0
	if !isResponse(m) || isResponse(m[:headerLen-1]) {
		t.Error("a whole header, or one cut")
	}
}

// An answer with an rcode or an opcode, or whose records are of another class, lists
// no device and does not change one; the class with the cache-flush bit does.
func TestAnswerHeaderAndClass(t *testing.T) {
	other := reply(t, append(device(2), "dev-1.@ 10 IN SRV 0 0 9 h9.local.", "h1.local. 10 IN A 10.0.0.9")...)
	for name, change := range map[string]func(m *dns.Msg){
		"rcode":  func(m *dns.Msg) { m.Rcode = dns.RcodeNameError },
		"opcode": func(m *dns.Msg) { m.Opcode = dns.OpcodeUpdate },
		"class CH": func(m *dns.Msg) {
			for _, rr := range m.Answer {
				rr.Header().Class = dns.ClassCHAOS
			}
		},
		"class ANY": func(m *dns.Msg) {
			for _, rr := range m.Answer {
				rr.Header().Class = dns.ClassANY
			}
		},
	} {
		m := other.Copy()
		change(m)
		out, err := discoverOn(t, time.Second, wireOpts, sends(reply(t, device(1)...), m))
		t.Run(name, func(t *testing.T) { wantDevices(t, out, err, 1, ownHost) })
	}
	m := reply(t, device(1)...)
	for _, rr := range m.Answer {
		rr.Header().Class |= 1 << 15
	}
	out, err := discoverOn(t, time.Second, wireOpts, sends(m))
	wantDevices(t, out, err, 1, ownHost)
}

// A name that points at what follows its record is taken, as the dns package takes it.
func TestRawNameForward(t *testing.T) {
	const rest = "\x00\x01\x80\x01\x00\x00\x00\x0a\x00\x04\x0a\x00\x00\x01"
	first := "\x01a\xc0\x00" + rest // its name goes on where the next one begins
	msg := message(0, 2, 0, 0, first+"\x01b\x00"+rest)
	msg[headerLen+3] = byte(headerLen + len(first))
	var m dns.Msg
	if err := m.Unpack(msg); err != nil || len(m.Answer) != 2 {
		t.Fatalf("%v, %v", err, &m)
	}
	var got []string
	eachRecord(msg, func(rr rawRR) {
		_, key := rr.name()
		got = append(got, key)
	})
	if want := []string{m.Answer[0].Header().Name, m.Answer[1].Header().Name}; want[0] != "a.b." || !slices.Equal(got, want) {
		t.Errorf("names %q, want %q", got, want)
	}
}
