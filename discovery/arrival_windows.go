// Copyright (c) 2025-2026 BlackShield LDA
// SPDX-License-Identifier: Apache-2.0

package discovery

import (
	"bytes"
	"encoding/binary"
	"net"
	"syscall"
	"unsafe"
)

// IP_PKTINFO and IPV6_PKTINFO (ws2ipdef.h) are the same number.
const pktInfo = 19

// tellArrival has c, of the address family of group, say where a datagram was sent to
// and the interface it arrived on. That is not relied on for hearing one interface alone.
func tellArrival(c *net.UDPConn, group *net.UDPAddr) (alone bool) {
	level := syscall.IPPROTO_IPV6
	if group.IP.To4() != nil {
		level = syscall.IPPROTO_IP
	}
	if raw, err := c.SyscallConn(); err == nil {
		_ = raw.Control(func(fd uintptr) {
			_ = syscall.SetsockoptInt(syscall.Handle(fd), level, pktInfo, 1)
		})
	}
	return false
}

// hdrLen is the length of a WSACMSGHDR: the message's length with it, a SIZE_T, and its
// level and type, of four octets each. The data follow.
const hdrLen = int(unsafe.Sizeof(uintptr(0))) + 8

// arrivalOf returns the arrival of a datagram from src, from its one control message,
// an IN_PKTINFO or IN6_PKTINFO: the address, then the interface's index.
func arrivalOf(oob []byte, src *net.UDPAddr) arrival {
	addrLen := net.IPv6len
	if src.IP.To4() != nil {
		addrLen = net.IPv4len
	}
	if len(oob) < hdrLen+addrLen+4 || binary.NativeEndian.Uint32(oob[hdrLen-4:]) != pktInfo ||
		int(binary.NativeEndian.Uint32(oob)) < hdrLen+addrLen+4 {
		return arrival{}
	}
	data := oob[hdrLen:]
	return arrival{
		dst:     bytes.Clone(data[:addrLen]),
		ifIndex: int(binary.NativeEndian.Uint32(data[addrLen:])),
	}
}
