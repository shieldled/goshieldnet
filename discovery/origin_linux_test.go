// Copyright (c) 2025-2026 BlackShield LDA
// SPDX-License-Identifier: Apache-2.0

package discovery

import (
	"encoding/binary"
	"net"
	"syscall"
	"testing"
	"unsafe"
)

// controlMessages are those of a datagram sent to dst that arrived with ttl on
// an interface.
func controlMessages(ttl, ifIndex int, dst net.IP) []byte {
	make1 := func(kind int32, data []byte) []byte {
		b := make([]byte, syscall.CmsgSpace(len(data)))
		h := (*syscall.Cmsghdr)(unsafe.Pointer(&b[0]))
		h.Level, h.Type = syscall.IPPROTO_IP, kind
		h.SetLen(syscall.CmsgLen(len(data)))
		copy(b[syscall.CmsgLen(0):], data)
		return b
	}
	info := append(binary.NativeEndian.AppendUint32(nil, uint32(ifIndex)), 10, 0, 0, 7)
	return append(make1(syscall.IP_TTL, binary.NativeEndian.AppendUint32(nil, uint32(ttl))),
		make1(syscall.IP_PKTINFO, append(info, dst.To4()...))...)
}

// What read hands over says where it comes from: the group, a local subnet, elsewhere;
// and which socket heard it.
func TestReadOrigin(t *testing.T) {
	one := pack(t, reply(t, device(1)...))
	_, subnet, err := net.ParseCIDR("10.0.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		src, dst     string
		ttl, ifIndex int
		want         origin
	}{
		{"10.0.0.1", "10.0.0.7", 64, 7, inSubnet},
		{"10.9.0.1", "10.0.0.7", 64, 7, elsewhere},
		{"10.9.0.1", "10.0.0.7", 255, 7, onLink},
		{"10.9.0.1", "10.0.0.7", 255, 8, elsewhere},
		{"10.9.0.1", "224.0.0.251", 255, 8, elsewhere},
		{"10.9.0.1", "224.0.0.251", 255, 7, onLink},
	} {
		for _, own := range []bool{false, true} {
			s := &sockets{subnets: []*net.IPNet{subnet}, closed: make(chan struct{})}
			in := make(chan packet, 1)
			r := &scriptReader{one: one, src: &net.UDPAddr{IP: net.ParseIP(c.src), Port: 5353}}
			r.oob = controlMessages(c.ttl, c.ifIndex, net.ParseIP(c.dst))
			s.read(r, hearing{group: group4, own: own, iface: &net.Interface{Index: 7}}, in)
			if len(in) != 1 {
				t.Errorf("%+v: nothing read", c)
				continue
			}
			if pkt := <-in; pkt.from != c.want || pkt.own != own {
				t.Errorf("%+v: origin %d, own port %v", c, pkt.from, pkt.own)
			}
		}
	}
}

// scriptReader gives one datagram, then that it is closed.
type scriptReader struct {
	one, oob []byte
	src      *net.UDPAddr
}

func (r *scriptReader) ReadMsgUDP(b, oob []byte) (n, oobn, flags int, src *net.UDPAddr, err error) {
	if r.one == nil {
		return 0, 0, 0, nil, net.ErrClosed
	}
	n, oobn = copy(b, r.one), copy(oob, r.oob)
	r.one = nil
	return n, oobn, 0, r.src, nil
}
