// Copyright (c) 2025-2026 BlackShield LDA
// SPDX-License-Identifier: Apache-2.0

package discovery

import (
	"encoding/binary"

	"github.com/miekg/dns"
)

// headerLen is the length of a DNS message's header (RFC 1035 section 4.1.1).
const headerLen = 12

// isResponse reports whether a datagram begins as a response with opcode and rcode 0
// (RFC 6762 sections 18.3 and 18.11). A question is not one: its records, such as
// known answers, are no device's answer.
func isResponse(msg []byte) bool {
	return len(msg) >= headerLen && msg[2]&0xF8 == 0x80 && msg[3]&0x0F == 0
}

// rawRR is a record of a message, not unpacked.
type rawRR struct {
	whole  []byte // the message
	msg    []byte // up to the record's end
	start  int    // of the name
	data   int    // where the data starts
	rrtype uint16
	class  uint16
}

// eachRecord calls f with the records of the answer and additional sections of msg
// that are of class IN, whatever the cache-flush bit (RFC 6762 section 10.2), in
// order. A message whose sections are malformed has none.
func eachRecord(msg []byte, f func(rawRR)) {
	if walk(msg, func(rawRR) {}) {
		walk(msg, f)
	}
}

// walk is eachRecord, except that of a malformed message f gets the records before
// the malformed one; ok is false then.
func walk(msg []byte, f func(rawRR)) (ok bool) {
	if len(msg) < headerLen {
		return false
	}
	count := func(i int) int { return int(binary.BigEndian.Uint16(msg[4+2*i:])) }
	off := headerLen
	for range count(0) {
		if off, ok = skipName(msg, off); !ok || off+4 > len(msg) {
			return false
		}
		off += 4
	}
	for section := 1; section <= 3; section++ {
		for range count(section) {
			if off == len(msg) {
				return true // fewer records than the header says
			}
			rr := rawRR{whole: msg, start: off}
			if off, ok = skipName(msg, off); !ok || off+10 > len(msg) {
				return false
			}
			rr.rrtype = binary.BigEndian.Uint16(msg[off:])
			rr.class = binary.BigEndian.Uint16(msg[off+2:])
			rr.data = off + 10
			off = rr.data + int(binary.BigEndian.Uint16(msg[off+8:]))
			if off > len(msg) {
				return false
			}
			rr.msg = msg[:off]
			if section != 2 && rr.class&0x7FFF == dns.ClassINET {
				f(rr)
			}
		}
	}
	return true
}

// skipName returns where the name at off ends.
func skipName(msg []byte, off int) (end int, ok bool) {
	for off < len(msg) {
		switch c := int(msg[off]); {
		case c == 0:
			return off + 1, true
		case c >= 0xC0: // a pointer
			return off + 2, off+2 <= len(msg)
		case c > 63:
			return 0, false
		default:
			off += 1 + c
		}
	}
	return 0, false
}

// name returns rr's name, and the name in lower case, or "" for a malformed one. Like the
// dns package, it takes a pointer to what follows the record.
func (rr rawRR) name() (name, key string) {
	name, _, err := dns.UnpackDomainName(rr.whole, rr.start)
	if err != nil {
		return "", ""
	}
	return name, dns.CanonicalName(name)
}

// unpack returns the record, whose name is name, or nil when its data is malformed.
func (rr rawRR) unpack(name string) dns.RR {
	h := dns.RR_Header{Name: name, Rrtype: rr.rrtype, Class: rr.class, Rdlength: uint16(len(rr.msg) - rr.data)}
	out, _, err := dns.UnpackRRWithHeader(h, rr.msg, rr.data)
	if err != nil {
		return nil
	}
	return out
}

// cutTXT returns rr, a TXT record, with the items that end within maxTXT octets of data.
func (rr rawRR) cutTXT() rawRR {
	data := rr.msg[rr.data:]
	n := 0
	for n < len(data) {
		next := n + 1 + int(data[n])
		if next > maxTXT {
			rr.msg = rr.msg[:rr.data+n]
			break
		}
		n = next
	}
	return rr
}
