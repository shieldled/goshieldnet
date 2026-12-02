// Copyright (c) 2025-2026 BlackShield LDA
// SPDX-License-Identifier: Apache-2.0

package discovery

import (
	"context"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/hashicorp/mdns"
	"github.com/miekg/dns"
)

// responder gives the messages a responder sends for the n-th question (from 0).
type responder func(n int, q dns.Question) []*dns.Msg

// wire is a link with responders on it, each message packed as on a network.
func wire(rs ...responder) queryFunc {
	return func(_ context.Context, p *mdns.QueryParam) error {
		in := make(chan packet, 1024)
		n := -1
		return browse(p, func(buf []byte, mdnsPort bool) error {
			if mdnsPort {
				return nil
			}
			n++
			q := new(dns.Msg)
			if err := q.Unpack(buf); err != nil {
				return err
			}
			for _, r := range rs {
				for _, m := range r(n, q.Question[0]) {
					buf, err := m.Pack()
					if err != nil {
						return err
					}
					if isResponse(buf) {
						in <- packet{msg: buf}
					}
				}
			}
			return nil
		}, in)
	}
}

// discoverOn is discover on one link with the responders.
func discoverOn(t *testing.T, timeout time.Duration, opts Options, rs ...responder) (out []Found, err error) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		out, err = discover(timeout, opts, []net.Interface{{Index: 1, Name: "eth0"}}, addrFamilies, wire(rs...))
	})
	return out, err
}
