// Copyright (c) 2025-2026 BlackShield LDA
// SPDX-License-Identifier: Apache-2.0

package discovery

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

const wireSvc = "_sntest-wire._udp"

// reply is an answer with the records given, as in a zone file; "@" stands for
// wireSvc and its domain.
func reply(t *testing.T, records ...string) *dns.Msg {
	t.Helper()
	m := new(dns.Msg)
	m.Response = true
	for _, r := range records {
		rr, err := dns.NewRR(strings.ReplaceAll(r, "@", wireSvc+".local."))
		if err != nil {
			t.Fatal(err)
		}
		m.Answer = append(m.Answer, rr)
	}
	return m
}

// pack is m as a datagram.
func pack(t *testing.T, m *dns.Msg) []byte {
	t.Helper()
	buf, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return buf
}

// sends answers every question with ms.
func sends(ms ...*dns.Msg) responder {
	return func(int, dns.Question) []*dns.Msg { return ms }
}

// device is the records of one device, each with its own host name.
func device(i int) []string {
	return []string{
		fmt.Sprintf("@ 10 IN PTR dev-%d.@", i),
		fmt.Sprintf(`dev-%d.@ 10 IN TXT "n=%d"`, i, i),
		fmt.Sprintf("dev-%d.@ 10 IN SRV 0 0 %d h%d.local.", i, 7000+i, i),
		fmt.Sprintf("h%d.local. 10 IN A 10.0.0.%d", i, i),
	}
}

// wantDevices fails the test unless out is exactly devices 1 to n, each with its
// port and TXT and at host(i).
func wantDevices(t *testing.T, out []Found, err error, n int, host func(i int) string) {
	t.Helper()
	if err != nil {
		t.Fatalf("err = %v", err)
	}
	got := map[string]string{}
	for _, f := range out {
		got[f.Instance] = fmt.Sprint(f.Service, " ", f.Addr(), " ", f.TXT)
	}
	want := map[string]string{}
	for i := 1; i <= n; i++ {
		want[fmt.Sprintf("dev-%d", i)] = fmt.Sprintf("%s %s:%d map[n:%d]", wireSvc, host(i), 7000+i, i)
	}
	if len(out) != n || !reflect.DeepEqual(got, want) {
		t.Errorf("found %d: %v, want %v", len(out), got, want)
	}
}

func ownHost(i int) string  { return fmt.Sprintf("10.0.0.%d", i) }
func sharedHost(int) string { return "10.0.0.9" }

var wireOpts = Options{Services: []string{wireSvc}}

// Issue 23, claim 1: two devices in one answer, each with its own host name.
func TestIssue23TwoDevicesInOneAnswer(t *testing.T) {
	out, err := discoverOn(t, time.Second, wireOpts, sends(reply(t, append(device(1), device(2)...)...)))
	wantDevices(t, out, err, 2, ownHost)
}

// Issue 23, claim 2: two devices that share a host name and one address record,
// wherever that record is. The second is avahi's order.
func TestIssue23TwoDevicesOnOneHost(t *testing.T) {
	const addr = "h.local. 10 IN A 10.0.0.9"
	srv1, srv2 := "dev-1.@ 10 IN SRV 0 0 7001 h.local.", "dev-2.@ 10 IN SRV 0 0 7002 h.local."
	ptr1, ptr2 := "@ 10 IN PTR dev-1.@", "@ 10 IN PTR dev-2.@"
	txt1, txt2 := `dev-1.@ 10 IN TXT "n=1"`, `dev-2.@ 10 IN TXT "n=2"`
	for _, records := range [][]string{
		{addr, ptr2, txt2, srv2, ptr1, txt1, srv1},
		{ptr2, txt2, srv2, addr, ptr1, txt1, srv1},
		{ptr2, txt2, srv2, ptr1, txt1, srv1, addr},
		{ptr1, ptr2, srv1, srv2, txt1, txt2, addr},
	} {
		out, err := discoverOn(t, time.Second, wireOpts, sends(reply(t, records...)))
		wantDevices(t, out, err, 2, sharedHost)
	}
}

// Issue 23, claim 3: more than two devices in one answer, and more than the
// channel between a query and its reader holds.
func TestIssue23ManyDevicesInOneAnswer(t *testing.T) {
	for _, n := range []int{3, 40} {
		var records []string
		for i := 1; i <= n; i++ {
			records = append(records, device(i)...)
		}
		out, err := discoverOn(t, time.Second, wireOpts, sends(reply(t, records...)))
		wantDevices(t, out, err, n, ownHost)
	}
}

// Issue 23, claim 4 (guard): one device per answer, from one responder and from
// several, with the records in the answer or the additional section.
func TestIssue23OneDevicePerAnswer(t *testing.T) {
	one := reply(t, device(1)...)
	one.Answer, one.Extra = one.Answer[:1], one.Answer[1:]
	out, err := discoverOn(t, time.Second, wireOpts, sends(one))
	wantDevices(t, out, err, 1, ownHost)
	out, err = discoverOn(t, time.Second, wireOpts, sends(one), sends(reply(t, device(2)...)), sends(reply(t, device(3)...)))
	wantDevices(t, out, err, 3, ownHost)
}

// A device whose records come in several packets, the address first, is listed.
func TestIssue23RecordsAcrossPackets(t *testing.T) {
	d := device(1)
	out, err := discoverOn(t, time.Second, wireOpts, sends(reply(t, d[3]), reply(t, d[0], d[1]), reply(t, d[2])))
	wantDevices(t, out, err, 1, ownHost)
	out, err = discoverOn(t, time.Second, wireOpts, sends(reply(t, strings.ToUpper(d[3])), reply(t, d[0], d[1]),
		reply(t, strings.Replace(d[2], "h1.local", "H1.Local", 1))))
	wantDevices(t, out, err, 1, ownHost)
}

// Two devices with one host name, each answering with its own address, are each
// listed with it, whichever answer comes first and however often.
func TestIssue23SameHostNameTwoAddresses(t *testing.T) {
	one, two := device(1), device(2)
	two[2] = "dev-2.@ 10 IN SRV 0 0 7002 H1.Local."
	two[3] = "h1.local. 10 IN A 10.0.0.2"
	a, b := reply(t, one...), reply(t, two...)
	for _, ms := range [][]*dns.Msg{{a, b}, {b, a}, {a, b, a}} {
		out, err := discoverOn(t, time.Second, wireOpts, sends(ms...))
		wantDevices(t, out, err, 2, ownHost)
	}
}

// The records of a question, such as known answers, are not a device's answer.
func TestKnownAnswersOfAQuestionIgnored(t *testing.T) {
	m := reply(t, device(1)...)
	m.Response = false
	out, err := discoverOn(t, time.Second, wireOpts, sends(m))
	wantDevices(t, out, err, 0, ownHost)
}

// A device heard only in part, or with port 0, is not listed, and does not hide
// a whole one in the same answer.
func TestIssue23PartialDeviceNotListed(t *testing.T) {
	whole := device(1)
	for _, part := range [][]string{
		device(2)[:3], // no address
		{device(2)[0], device(2)[1], device(2)[3]}, // no SRV
		{device(2)[0], device(2)[2], device(2)[3]}, // no TXT
		{device(2)[0], device(2)[1], "dev-2.@ 10 IN SRV 0 0 0 h2.local.", device(2)[3]},
	} {
		for _, records := range [][]string{append(part[:len(part):len(part)], whole...), append(whole[:len(whole):len(whole)], part...)} {
			out, err := discoverOn(t, time.Second, wireOpts, sends(reply(t, records...)))
			wantDevices(t, out, err, 1, ownHost)
		}
	}
}

// Issue 31, claim 1: a device whose service type differs from the one browsed only
// in letter case is listed, under the one browsed.
func TestIssue31ServiceTypeInAnotherCase(t *testing.T) {
	for _, browsed := range []string{"_SNtest-Wire._udp", "_sntest-wire._UDP"} {
		out, err := discoverOn(t, time.Second, Options{Services: []string{browsed}}, sends(reply(t, device(1)...)))
		if err != nil || len(out) != 1 || out[0].Service != browsed || out[0].Instance != "dev-1" {
			t.Errorf("browsing %s: %+v, %v", browsed, out, err)
		}
	}
	records := device(1)
	for i := range records {
		records[i] = strings.ReplaceAll(records[i], "@", "_SNTEST-wire._UDP.Local.")
	}
	out, err := discoverOn(t, time.Second, wireOpts, sends(reply(t, records...)))
	wantDevices(t, out, err, 1, ownHost)
}

// Records of one device whose names differ in letter case belong together, and
// the device is listed once.
func TestIssue31NamesInMixedCase(t *testing.T) {
	out, err := discoverOn(t, time.Second, wireOpts, sends(reply(t,
		"@ 10 IN PTR dev-1.@",
		`DEV-1.@ 10 IN TXT "n=1"`,
		"dev-1.@ 10 IN SRV 0 0 7001 H1.Local.",
		"h1.LOCAL. 10 IN A 10.0.0.1",
	)))
	wantDevices(t, out, err, 1, ownHost)

	d := device(1)
	upper := make([]string, len(d))
	for i := range d {
		upper[i] = strings.Replace(d[i], "dev-1", "DEV-1", 1)
	}
	out, err = discoverOn(t, time.Second, wireOpts, sends(reply(t, d...)), sends(reply(t, upper...)))
	if err != nil || len(out) != 1 {
		t.Errorf("one device in two spellings: %+v, %v", out, err)
	}
	seen := map[string]bool{}
	list := collect(seen, nil, wireSvc, entry(wireSvc, "dev-1", "10.0.0.1"), false)
	if list = collect(seen, list, wireSvc, entry(wireSvc, "DEV-1", "10.0.0.1"), false); len(list) != 1 {
		t.Errorf("one device in two spellings, from two queries: %+v", list)
	}
	two := Options{Services: []string{wireSvc, strings.ToUpper(wireSvc[:8]) + wireSvc[8:]}}
	out, err = discoverOn(t, time.Second, two, sends(reply(t, d...)))
	if err != nil || len(out) != 1 {
		t.Errorf("one device under two spellings of its type: %+v, %v", out, err)
	}
}

// Issue 31, claim 2: Found carries the text sent, control characters escaped.
func TestIssue31NoEscapesInFound(t *testing.T) {
	for _, c := range []struct {
		name, instance string // as packed (zone file syntax), and as found
		txt, value     string
	}{
		{`dev-1`, "dev-1", `x=plain`, "plain"},
		{`Acme\032LED`, "Acme LED", `x=K\195\188che`, "Küche"},
		{`K\195\188che`, "Küche", `x=a\"b\\c`, `a"b\c`},
		{`a\.b\064c\(d\)\;`, "a.b@c(d);", `x=k=v`, "k=v"},
		{`a\\065`, `a\065`, `x=\\195\\188`, `\195\188`},
		{`red\027[31m\007\127`, `red\027[31m\007\127`, `x=\000\010\009`, `\000\010\009`},
		{`c1\194\155x`, `c1\194\155x`, `x=\194\133`, `\194\133`}, // U+009B, U+0085
		{`\252ber`, `\252ber`, `x=\155\195`, `\155\195`},         // not UTF-8
		{`\239\191\189`, "�", `x=\240\159\146\161`, "💡"},
	} {
		out, err := discoverOn(t, time.Second, wireOpts, sends(reply(t,
			"@ 10 IN PTR "+c.name+".@",
			c.name+`.@ 10 IN TXT "`+c.txt+`"`,
			c.name+".@ 10 IN SRV 0 0 7001 h1.local.",
			"h1.local. 10 IN A 10.0.0.1",
		)))
		if err != nil || len(out) != 1 {
			t.Errorf("%s: %+v, %v", c.name, out, err)
			continue
		}
		if f := out[0]; f.Instance != c.instance || f.TXT["x"] != c.value {
			t.Errorf("Instance %q, TXT %q, want %q, %q", f.Instance, f.TXT["x"], c.instance, c.value)
		}
	}
}

// Every octet, in a name and in a TXT item, is given back as sent, but for control
// characters and what is not UTF-8.
func TestIssue31EveryOctet(t *testing.T) {
	for c := range 256 {
		esc := fmt.Sprintf(`\%03d`, c)
		want := string(rune(c))
		if c < ' ' || c > '~' {
			want = esc
		}
		out, err := discoverOn(t, time.Second, wireOpts, sends(reply(t,
			"a"+esc+`z.@ 10 IN TXT "x=`+esc+`"`,
			"a"+esc+"z.@ 10 IN SRV 0 0 7001 h1.local.",
			"h1.local. 10 IN A 10.0.0.1",
		)))
		if err != nil || len(out) != 1 || out[0].Instance != "a"+want+"z" || out[0].TXT["x"] != want {
			t.Errorf("%s: %+v, %v, want %q", esc, out, err, want)
		}
	}
}

// Issue 31, claims 3 and 4: an item without a key is left out, the empty one
// included, and of a key sent twice the first is kept; a key in another letter
// case and an empty value are kept.
func TestIssue31TXTKeys(t *testing.T) {
	const svc = "_sled_l1._udp"
	for _, c := range []struct {
		items []string
		want  map[string]string
	}{
		{[]string{"=novalue", "", "=", "a=1"}, map[string]string{"a": "1"}},
		{[]string{"dup=first", "dup=second", "b="}, map[string]string{"dup": "first", "b": ""}},
		{[]string{"flag", "flag=1", "e=", "e=1"}, map[string]string{"flag": "", "e": ""}},
		{[]string{"Caps=pixel", "caps=pts"}, map[string]string{"Caps": "pixel", "caps": "pts"}},
		{[]string{"caps=pts", "Caps=pixel"}, map[string]string{"Caps": "pixel", "caps": "pts"}},
	} {
		e := entry(svc, "a", "10.0.0.1")
		e.InfoFields = c.items
		out := collect(map[string]bool{}, nil, svc, e, false)
		if len(out) != 1 || !reflect.DeepEqual(out[0].TXT, c.want) {
			t.Errorf("%q: %+v, want %v", c.items, out, c.want)
		}
	}
}

// Issue 31, claim 6: a device that misses the first question and answers a later
// one within the timeout is listed, once.
func TestIssue31LaterQuestionFindsDevice(t *testing.T) {
	missing := func(missed int) responder {
		return func(n int, q dns.Question) []*dns.Msg {
			if n < missed {
				return nil
			}
			return []*dns.Msg{reply(t, device(1)...)}
		}
	}
	for _, missed := range []int{0, 1, 2} {
		out, err := discoverOn(t, 5*time.Second, wireOpts, missing(missed))
		wantDevices(t, out, err, 1, ownHost)
	}
}

// Issue 31, claim 7 (guard): an instance of another service type, or of a name
// that only looks like the one browsed, is skipped.
func TestIssue31OtherServiceTypesSkipped(t *testing.T) {
	for _, name := range []string{
		"a._sntest-wire2._udp.local.", "a._googlecast._tcp.local.", "a._sntest-wire._tcp.local.",
		"a._sntest-wire._udp.local.example.", "a.x_sntest-wire._udp.local.",
		`a\._sntest-wire._udp.local.`, "@",
	} {
		name = strings.ReplaceAll(name, "@", wireSvc+".local.")
		out, err := discoverOn(t, time.Second, wireOpts, sends(reply(t,
			name+` 10 IN TXT "n=1"`, name+" 10 IN SRV 0 0 7001 h1.local.", "h1.local. 10 IN A 10.0.0.1")))
		if err != nil || len(out) != 0 {
			t.Errorf("%s: %+v, %v", name, out, err)
		}
	}
	out, err := discoverOn(t, time.Second, wireOpts, sends(reply(t,
		`a\\.@ 10 IN TXT "n=1"`, `a\\.@ 10 IN SRV 0 0 7001 h1.local.`, "h1.local. 10 IN A 10.0.0.1")))
	if err != nil || len(out) != 1 || out[0].Instance != `a\` {
		t.Errorf("an instance that ends in a backslash: %+v, %v", out, err)
	}
}
