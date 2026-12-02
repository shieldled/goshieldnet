// Copyright (c) 2025-2026 BlackShield LDA
// SPDX-License-Identifier: Apache-2.0

package discovery

import (
	"net"
	"testing"
)

// The control messages of datagrams to 127.0.0.1 and ::1, as Wine 10 gives them.
func TestArrivalOf(t *testing.T) {
	type told struct{ oob4, oob6 string }
	c := map[int]told{
		12: {"\x14\x00\x00\x00\x00\x00\x00\x00\x13\x00\x00\x00\x7f\x00\x00\x01\x01\x00\x00\x00",
			"\x20\x00\x00\x00\x29\x00\x00\x00\x13\x00\x00\x00" + zeros15 + "\x01\x01\x00\x00\x00"},
		16: {"\x18\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x13\x00\x00\x00\x7f\x00\x00\x01\x01\x00\x00\x00",
			"\x24\x00\x00\x00\x00\x00\x00\x00\x29\x00\x00\x00\x13\x00\x00\x00" + zeros15 + "\x01\x01\x00\x00\x00\x00\x00\x00\x00"},
	}[hdrLen]
	for oob, ip := range map[string]net.IP{c.oob4: net.IPv4(127, 0, 0, 1).To4(), c.oob6: net.IPv6loopback} {
		src := &net.UDPAddr{IP: ip}
		if a := arrivalOf([]byte(oob), src); !a.dst.Equal(ip) || a.ifIndex != 1 {
			t.Errorf("%v: %+v", ip, a)
		}
		for n := range hdrLen + len(ip) + 4 {
			if a := arrivalOf([]byte(oob)[:n], src); a.dst != nil || a.ifIndex != 0 {
				t.Errorf("%v, %d octets: %+v", ip, n, a)
			}
		}
		other := []byte(oob)
		other[hdrLen-4]++
		if a := arrivalOf(other, src); a.dst != nil || a.ifIndex != 0 {
			t.Errorf("%v, another message: %+v", ip, a)
		}
	}
}

const zeros15 = "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
