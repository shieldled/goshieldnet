// Copyright (c) 2025-2026 BlackShield LDA
// SPDX-License-Identifier: Apache-2.0

package discovery

import (
	"context"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/hashicorp/mdns"
	"github.com/miekg/dns"
)

// enumerates is an enumeration answer naming the service types, each with ".local.".
func enumerates(t *testing.T, types ...string) *dns.Msg {
	t.Helper()
	var records []string
	for _, s := range types {
		records = append(records, enumName+" 10 IN PTR "+s)
	}
	return reply(t, records...)
}

// sledDevice is the records of device i announcing service, in the letter case given.
func sledDevice(service string, i int) []string {
	return []string{
		fmt.Sprintf("%s.local. 10 IN PTR dev-%d.%[1]s.local.", service, i),
		fmt.Sprintf(`dev-%d.%s.local. 10 IN TXT "n=%[1]d"`, i, service),
		fmt.Sprintf("dev-%d.%s.local. 10 IN SRV 0 0 %d h%[1]d.local.", i, service, 7000+i),
		fmt.Sprintf("h%d.local. 10 IN A 10.0.0.%[1]d", i),
	}
}

// link answers each question with the messages of its name in lower case, and records
// the names asked.
type link struct {
	mu      sync.Mutex
	answers map[string][]*dns.Msg
	asked   []string
	queries map[string]int // by name, the queries that asked it
}

func (l *link) respond(n int, q dns.Question) []*dns.Msg {
	l.mu.Lock()
	defer l.mu.Unlock()
	name := strings.ToLower(q.Name)
	if n == 0 {
		if l.queries == nil {
			l.queries = map[string]int{}
		}
		l.queries[name]++
	}
	if !slices.Contains(l.asked, name) {
		l.asked = append(l.asked, name)
	}
	return l.answers[name]
}

// browsedTypes are the types asked for, beyond the enumeration and ServiceTypes, sorted.
func (l *link) browsedTypes() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []string
	for _, name := range l.asked {
		s := strings.TrimSuffix(name, ".local.")
		if s != enumService && !slices.Contains(ServiceTypes, s) {
			out = append(out, s)
		}
	}
	slices.Sort(out)
	return out
}

func (l *link) wasAsked(service string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Contains(l.asked, strings.ToLower(service)+".local.")
}

// A device of a type enumerated on the link, in any letter case, is found, under the
// type in lower case.
func TestEnumeratedTypeBrowsed(t *testing.T) {
	for _, announced := range []string{"_sled_s3._udp", "_SLED_S3._UDP", "_Sled_S3._udp"} {
		l := &link{answers: map[string][]*dns.Msg{
			enumName:               {enumerates(t, announced+".LOCAL.")},
			"_sled_s3._udp.local.": {reply(t, sledDevice(announced, 1)...)},
		}}
		out, err := discoverOn(t, time.Second, Options{}, l.respond)
		if err != nil || len(out) != 1 || out[0].Service != "_sled_s3._udp" || out[0].Instance != "dev-1" ||
			out[0].Addr() != "10.0.0.1:7001" {
			t.Errorf("%s: %+v, %v", announced, out, err)
		}
	}
}

// An enumerated type that is not a sled one, or is malformed, is not browsed; the sled
// one beside it is.
func TestEnumeratedOtherTypesIgnored(t *testing.T) {
	bad := []string{
		"_googlecast._tcp.local.", "_sled_s4._tcp.local.", "_sledx_s4._udp.local.", "_xsled_s4._udp.local.",
		"_sled_._udp.local.", "_sled_s4-x._udp.local.", "_sled_s_4._udp.local.", "_sled_0123456789a._udp.local.",
		"sled_s4._udp.local.", "_sled_s4._udp.example.", "_sled_s4._udp.local.example.", "_x._sled_s4._udp.local.",
		`_sled_s4\._udp.local.`, `_sled_s\0004._udp.local.`, `_sled_\195\169._udp.local.`, "_sled_s4._udp.",
		"_sled_s4._udp.local.local.", "local.", ".",
	}
	l := &link{answers: map[string][]*dns.Msg{
		enumName: {enumerates(t, append(bad, "_sled_0123456789._udp.local.")...)},
	}}
	if _, err := discoverOn(t, time.Second, Options{}, l.respond); err != nil {
		t.Fatal(err)
	}
	if got := l.browsedTypes(); !slices.Equal(got, []string{"_sled_0123456789._udp"}) {
		t.Errorf("browsed %q, want only _sled_0123456789._udp", got)
	}

	// A PTR of another name, and the records of a question, enumerate nothing.
	other := reply(t, "_sled_s1._udp.local. 10 IN PTR _sled_s5._udp.local.", "_services._dns-sd._udp.example. 10 IN PTR _sled_s6._udp.local.")
	question := enumerates(t, "_sled_s7._udp.local.")
	question.Response = false
	l = &link{answers: map[string][]*dns.Msg{enumName: {other, question}}}
	if _, err := discoverOn(t, time.Second, Options{}, l.respond); err != nil || len(l.browsedTypes()) != 0 {
		t.Errorf("browsed %q, %v", l.browsedTypes(), err)
	}
}

// Of the types enumerated, at most maxEnumerated are browsed, the first heard, from one
// answer, from several, and on several interfaces together.
func TestEnumerationBounded(t *testing.T) {
	var many []string
	for i := range 50 {
		many = append(many, fmt.Sprintf("_sled_t%d._udp.local.", i))
	}
	want := func(from, to int) []string {
		var out []string
		for i := from; i < to; i++ {
			out = append(out, fmt.Sprintf("_sled_t%d._udp", i))
		}
		slices.Sort(out)
		return out
	}

	l := &link{answers: map[string][]*dns.Msg{enumName: {enumerates(t, many...)}}}
	if _, err := discoverOn(t, time.Second, Options{}, l.respond); err != nil {
		t.Fatal(err)
	}
	if got := l.browsedTypes(); !slices.Equal(got, want(0, maxEnumerated)) {
		t.Errorf("one answer: browsed %q", got)
	}

	var each []*dns.Msg
	for _, s := range many {
		each = append(each, enumerates(t, s, strings.ToUpper(s)))
	}
	l = &link{answers: map[string][]*dns.Msg{enumName: each}}
	if _, err := discoverOn(t, time.Second, Options{}, l.respond); err != nil {
		t.Fatal(err)
	}
	if got := l.browsedTypes(); !slices.Equal(got, want(0, maxEnumerated)) {
		t.Errorf("an answer each: browsed %q", got)
	}

	// What one query hands over is bounded too, beyond the bound of the whole discovery.
	l = &link{answers: map[string][]*dns.Msg{enumName: {enumerates(t, many[:5]...), enumerates(t, many[5:]...)}}}
	synctest.Test(t, func(t *testing.T) {
		var told []string
		err := run(wire(l.respond), enumService, &net.Interface{Index: 1}, time.Second, true, false, func(e *mdns.ServiceEntry) {
			told = append(told, e.Name)
		})
		if slices.Sort(told); err != nil || !slices.Equal(told, want(0, maxEnumerated)) {
			t.Errorf("one query told %q, %v", told, err)
		}
	})

	// Two interfaces: t0 to t5 on one, t3 to t49 on the other.
	one := &link{answers: map[string][]*dns.Msg{enumName: {enumerates(t, many[:6]...)}}}
	two := &link{answers: map[string][]*dns.Msg{enumName: {enumerates(t, many[3:]...)}}}
	synctest.Test(t, func(t *testing.T) {
		ifaces := []net.Interface{{Index: 1, Name: "eth0"}, {Index: 2, Name: "eth1"}}
		do := func(ctx context.Context, p *mdns.QueryParam) error {
			if p.Interface.Index == 1 {
				return wire(one.respond)(ctx, p)
			}
			return wire(two.respond)(ctx, p)
		}
		if _, err := discover(time.Second, Options{}, ifaces, addrFamilies, do); err != nil {
			t.Fatal(err)
		}
	})
	got := append(one.browsedTypes(), two.browsedTypes()...)
	slices.Sort(got)
	got = slices.Compact(got)
	all := want(0, len(many))
	if len(got) != maxEnumerated || slices.ContainsFunc(got, func(s string) bool { return !slices.Contains(all, s) }) {
		t.Errorf("two interfaces: browsed %q, %q", one.browsedTypes(), two.browsedTypes())
	}
}

// Of a datagram, the PTR records of no more than maxRead octets are read for types.
func TestEnumerationReadBounded(t *testing.T) {
	long := strings.Repeat("a", 63)
	name := long + "." + long + "." + long + ".local."
	var records []string
	for len(records)*(readSize+len(name)) <= maxRead {
		records = append(records, name+" 10 IN PTR x.local.")
	}
	m := reply(t, records...)
	m.Compress = true
	ptr, _ := dns.NewRR(enumName + " 10 IN PTR _sled_s3._udp.local.")
	if got := sledTypes(pack(t, reply(t, append(records[:1:1], ptr.String())...))); !slices.Equal(got, []string{"_sled_s3._udp"}) {
		t.Fatalf("within the bound: %q", got)
	}
	m.Answer = append(m.Answer, ptr)
	if got := sledTypes(pack(t, m)); len(got) != 0 {
		t.Errorf("past the bound: %q", got)
	}
}

// A PTR whose target is malformed is left out, and the rest of the answer is read.
func TestEnumerationMalformedTarget(t *testing.T) {
	buf := pack(t, enumerates(t, "_sled_s3._udp.local.", "_sled_s4._udp.local."))
	// The first target is the last name before the second record; break its first label.
	i := strings.Index(string(buf), "\x08_sled_s3")
	if i < 0 {
		t.Fatal("no target")
	}
	buf[i] = 0x7F
	if got := sledTypes(buf); !slices.Equal(got, []string{"_sled_s4._udp"}) {
		t.Errorf("got %q", got)
	}
}

// ServiceTypes are browsed when nothing answers the enumeration, and a type of theirs
// that is enumerated is not browsed twice.
func TestDirectTypesWithoutEnumeration(t *testing.T) {
	for _, enumeration := range [][]*dns.Msg{nil, {enumerates(t, "_sled_l1._udp.local.", "_SLED_S1._udp.local.")}} {
		l := &link{answers: map[string][]*dns.Msg{
			enumName:               enumeration,
			"_sled_l1._udp.local.": {reply(t, sledDevice("_sled_l1._udp", 1)...)},
			"_sled_s1._udp.local.": {reply(t, sledDevice("_sled_s1._udp", 2)...)},
			"_sled_x1._udp.local.": {reply(t, sledDevice("_sled_x1._udp", 3)...)},
		}}
		out, err := discoverOn(t, time.Second, Options{}, l.respond)
		got := map[string]string{}
		for _, f := range out {
			got[f.Service] = f.Instance
		}
		want := map[string]string{"_sled_l1._udp": "dev-1", "_sled_s1._udp": "dev-2", "_sled_x1._udp": "dev-3"}
		if err != nil || len(out) != 3 || fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("enumerating %d: %+v, %v", len(enumeration), out, err)
		}
		if b := l.browsedTypes(); len(b) != 0 || !l.wasAsked(enumService) {
			t.Errorf("enumerating %d: asked %q", len(enumeration), l.asked)
		}
		for _, s := range ServiceTypes {
			if n := l.queries[s+".local."]; n != 1 {
				t.Errorf("enumerating %d: %s browsed %d times", len(enumeration), s, n)
			}
		}
	}
}

// With Options.Services nothing is enumerated, and only those types are browsed.
func TestServicesDisableEnumeration(t *testing.T) {
	l := &link{answers: map[string][]*dns.Msg{
		enumName:               {enumerates(t, "_sled_s3._udp.local.")},
		"_sled_s3._udp.local.": {reply(t, sledDevice("_sled_s3._udp", 1)...)},
		wireSvc + ".local.":    {reply(t, device(2)...)},
	}}
	out, err := discoverOn(t, time.Second, wireOpts, l.respond)
	if err != nil || len(out) != 1 || out[0].Instance != "dev-2" {
		t.Errorf("%+v, %v", out, err)
	}
	if !slices.Equal(l.asked, []string{wireSvc + ".local."}) {
		t.Errorf("asked %q", l.asked)
	}
}

// A type enumerated late is browsed in the time left, if there is enough of it, and the
// discovery ends with the timeout.
func TestLateEnumeratedType(t *testing.T) {
	for _, c := range []struct {
		timeout time.Duration
		found   int
	}{{3 * time.Second, 1}, {1050 * time.Millisecond, 0}} {
		l := &link{answers: map[string][]*dns.Msg{
			"_sled_s3._udp.local.": {reply(t, sledDevice("_sled_s3._udp", 1)...)},
		}}
		late := func(n int, q dns.Question) []*dns.Msg {
			if n == 0 || strings.ToLower(q.Name) != enumName {
				return nil
			}
			return []*dns.Msg{enumerates(t, "_sled_s3._udp.local.")} // the repeat, at 1 s
		}
		var out []Found
		var err error
		var took time.Duration
		synctest.Test(t, func(t *testing.T) {
			start := time.Now()
			out, err = discover(c.timeout, Options{}, []net.Interface{{Index: 1, Name: "eth0"}}, addrFamilies, wire(late, l.respond))
			took = time.Since(start)
		})
		if err != nil || len(out) != c.found || took != c.timeout {
			t.Errorf("timeout %v: %+v, %v, took %v", c.timeout, out, err, took)
		}
		if asked := l.wasAsked("_sled_s3._udp"); asked != (c.found == 1) {
			t.Errorf("timeout %v: _sled_s3._udp asked %v", c.timeout, asked)
		}
	}
}

// An enumeration answer is taken only as a device's answer would be.
func TestEnumerationAnswerOrigin(t *testing.T) {
	ptr := []string{enumName + " 10 IN PTR _sled_s3._udp.local."}
	dev := sent{sledDevice("_sled_s3._udp", 1), onLink, false, idZero}
	for _, c := range []struct {
		s     sent
		found int
	}{
		{sent{ptr, onLink, false, idZero}, 1},
		{sent{ptr, inSubnet, true, idSame}, 1},
		{sent{ptr, elsewhere, true, idSame}, 1},
		{sent{ptr, elsewhere, false, idZero}, 0},
		{sent{ptr, elsewhere, true, idOther}, 0},
	} {
		out := discoverSent(t, Options{}, []string{"eth0"}, map[string][]sent{"eth0": {c.s, dev}})
		if len(out) != c.found {
			t.Errorf("%+v: %+v", c.s, out)
		}
	}
}

// With IPv6, when an interface's query fails, as when it cannot send over one family,
// each family enumerates alone, and a type both learn is browsed once, over each family.
func TestEnumerationIPv6Fallback(t *testing.T) {
	l := &link{answers: map[string][]*dns.Msg{
		enumName:               {enumerates(t, "_sled_s3._udp.local.")},
		"_sled_s3._udp.local.": {reply(t, sledDevice("_sled_s3._udp", 1)...)},
	}}
	var out []Found
	var err error
	synctest.Test(t, func(t *testing.T) {
		do := func(ctx context.Context, p *mdns.QueryParam) error {
			if !p.DisableIPv4 && !p.DisableIPv6 {
				return fmt.Errorf("no IPv6 route")
			}
			return wire(l.respond)(ctx, p)
		}
		both := func(*net.Interface) (v4, v6 bool) { return true, true }
		out, err = discover(time.Second, Options{IPv6: true}, []net.Interface{{Index: 1, Name: "eth0"}}, both, do)
	})
	if err != nil || len(out) != 1 || out[0].Service != "_sled_s3._udp" {
		t.Errorf("%+v, %v", out, err)
	}
	if n := l.queries[enumName]; n != 2 {
		t.Errorf("enumerated by %d queries, want 2", n)
	}
	if n := l.queries["_sled_s3._udp.local."]; n != 2 {
		t.Errorf("_sled_s3._udp browsed by %d queries, want 2", n)
	}
}
