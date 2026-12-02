//go:build !windows

// Copyright (c) 2025-2026 BlackShield LDA
// SPDX-License-Identifier: Apache-2.0

package discovery

import (
	"net"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

// tellArrival has c, of the address family of group, say what it can of how a datagram
// arrived; alone is whether it says the interface.
func tellArrival(c *net.UDPConn, group *net.UDPAddr) (alone bool) {
	if group.IP.To4() != nil {
		p := ipv4.NewPacketConn(c)
		_ = p.SetControlMessage(ipv4.FlagTTL, true)
		_ = p.SetControlMessage(ipv4.FlagDst, true)
		return p.SetControlMessage(ipv4.FlagInterface, true) == nil
	}
	p := ipv6.NewPacketConn(c)
	_ = p.SetControlMessage(ipv6.FlagHopLimit, true)
	_ = p.SetControlMessage(ipv6.FlagDst, true)
	return p.SetControlMessage(ipv6.FlagInterface, true) == nil
}

// arrivalOf returns the arrival of a datagram from src, from its control messages.
func arrivalOf(oob []byte, src *net.UDPAddr) arrival {
	if src.IP.To4() != nil {
		var cm ipv4.ControlMessage
		if cm.Parse(oob) != nil {
			return arrival{}
		}
		return arrival{cm.Dst, cm.TTL, cm.IfIndex}
	}
	var cm ipv6.ControlMessage
	if cm.Parse(oob) != nil {
		return arrival{}
	}
	return arrival{cm.Dst, cm.HopLimit, cm.IfIndex}
}
