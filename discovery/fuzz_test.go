// Copyright (c) 2025-2026 BlackShield LDA
// SPDX-License-Identifier: Apache-2.0

package discovery

import (
	"bytes"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

// FuzzAnswer checks that what any datagram leaves is bounded and what any gives is whole,
// and that of a short datagram that the dns package unpacks, the SRVs and TXTs taken are
// those of the dns package's message.
func FuzzAnswer(f *testing.F) {
	for _, compress := range []bool{false, true} {
		_, m := realistic(1)
		m.Compress = compress
		buf, err := m.Pack()
		if err != nil {
			f.Fatal(err)
		}
		f.Add(buf, buf)
	}
	for _, msg := range dense(0) {
		f.Add(msg()[:400], []byte{})
	}
	f.Fuzz(func(t *testing.T, one, two []byte) {
		r := newRecords(wireSvc + ".local.")
		for _, msg := range [][]byte{one, two} {
			if isResponse(msg) {
				kept := bytes.Clone(msg)
				r.add(packet{msg: msg, zone: "eth0"})
				if !bytes.Equal(kept, msg) {
					t.Fatal("the datagram is changed")
				}
			}
		}
		for i, n := range r.held {
			if n < 0 || n > maxHeld[i] {
				t.Fatalf("%d held", r.held)
			}
		}
		if len(r.order) != len(r.srv) {
			t.Fatalf("%d in order, %d SRVs", len(r.order), len(r.srv))
		}
		var out []Found
		for _, e := range entriesOf(r) {
			if e.Port == 0 || e.AddrV4 == nil && e.AddrV6IPAddr == nil {
				t.Fatalf("%+v", e)
			}
			out = collect(map[string]bool{}, out, wireSvc, e, true)
		}
		for _, f := range out {
			if f.Instance == "" || f.Host == "" {
				t.Fatalf("%+v", f)
			}
		}
		var want dns.Msg
		if !isResponse(one) || len(one) > 400 || want.Unpack(one) != nil {
			return
		}
		a := newRecords(wireSvc + ".local.")
		a.add(packet{msg: one})
		// The names of the SRVs and TXTs it has, none of which it can be too full for.
		srv, txt := map[string]bool{}, map[string]bool{}
		for _, rr := range append(want.Answer, want.Extra...) {
			key := dns.CanonicalName(rr.Header().Name)
			if rr.Header().Class&0x7FFF != dns.ClassINET || !strings.HasSuffix(key, a.suffix) {
				continue
			}
			switch rr := rr.(type) {
			case *dns.SRV:
				if rr.Target != "" {
					srv[key] = true
				}
			case *dns.TXT:
				txt[key] = true
			}
		}
		for key := range a.srv {
			if !srv[key] {
				t.Fatalf("an SRV of %q that the message does not have", key)
			}
		}
		for key := range a.txt {
			if !txt[key] {
				t.Fatalf("a TXT of %q that the message does not have", key)
			}
		}
		if len(a.srv) != len(srv) || len(a.txt) != len(txt) {
			t.Fatalf("%d SRVs and %d TXTs of %d and %d", len(a.srv), len(a.txt), len(srv), len(txt))
		}
	})
}
