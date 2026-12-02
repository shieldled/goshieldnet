// Copyright (c) 2025-2026 BlackShield LDA
// SPDX-License-Identifier: Apache-2.0

package discovery

import (
	"net"
	"strconv"
)

// origin is what is known of where a datagram comes from.
type origin int

const (
	onLink    origin = iota // the link queried: no router passes such a datagram on
	inSubnet                // an address in a local subnet, or so its sender says
	elsewhere               // any other
)

// originOf returns the origin of a datagram from src, that arrived as a says, to a
// socket that hears h, with the local subnets. RFC 6762 section 11 has what was sent to
// the group, whatever its source, or from an address in a local subnet be from the link.
// A sender elsewhere can claim the latter, so it is an origin of its own here. It cannot
// make a TTL be 255, which section 11 has answers sent with, at their arrival, nor use
// a link-local IPv6 address, which no router passes on. Of another link than the one
// queried none of these says anything, and the group is told on port 5353 alone: Linux
// gives a socket on another port what was sent to a group that any socket has joined.
func originOf(src *net.UDPAddr, a arrival, h hearing, subnets []*net.IPNet) origin {
	if src.IP.To4() == nil && src.IP.IsLinkLocalUnicast() {
		if h.on(a, h.inZone(src.Zone)) {
			return onLink
		}
		return elsewhere // an address of another link, in no subnet of this one
	}
	group := !h.own && a.dst.Equal(h.group.IP)
	if h.on(a, true) && (group || a.ttl == 255) {
		return onLink
	}
	for _, n := range subnets {
		if n.Contains(src.IP) {
			return inSubnet
		}
	}
	return elsewhere
}

// inZone reports whether zone, "" for one not told, is the interface queried. The
// index of an interface is surer: a name may be given to another.
func (h hearing) inZone(zone string) bool {
	return h.iface == nil || zone == "" || zone == h.iface.Name || zone == strconv.Itoa(h.iface.Index)
}

// localSubnets returns the subnets of the addresses of iface, of every interface when it
// is nil, and the host's own addresses, or none when the system does not tell them.
func localSubnets(iface *net.Interface) []*net.IPNet {
	var out []*net.IPNet
	if iface != nil {
		addrs, _ := iface.Addrs()
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok {
				out = append(out, n)
			}
		}
	}
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		n, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		if iface != nil {
			bits := 8 * len(n.IP)
			n = &net.IPNet{IP: n.IP, Mask: net.CIDRMask(bits, bits)}
		}
		out = append(out, n)
	}
	return out
}

// arrival is how a datagram arrived, of which what is zero the system does not tell.
type arrival struct {
	dst     net.IP
	ttl     int // or hop limit
	ifIndex int
}
