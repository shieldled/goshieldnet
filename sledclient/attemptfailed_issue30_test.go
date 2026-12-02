// Copyright (c) 2025-2026 BlackShield LDA
// SPDX-License-Identifier: Apache-2.0

package sledclient_test

import (
	"bytes"
	"context"
	"errors"
	"net"
	"testing"

	"github.com/shieldled/goshieldnet/sledclient"
	v1 "github.com/shieldled/goshieldnet/v1"
)

// Claim 5 of issue #30: a program outside package v1 can tell a failed admission.
func TestIssue30Claim5AttemptFailedIsASentinel(t *testing.T) {
	silent, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { silent.Close() })
	addr, psk, id := silent.LocalAddr().String(), bytes.Repeat([]byte{1}, 32), [8]byte{2}
	t.Run("v1", func(t *testing.T) {
		t.Parallel()
		c, err := v1.NewClient(addr, psk, id[:], nil)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if err := c.TakeControlApp(1, nil); !errors.Is(err, v1.ErrAttemptFailed) {
			t.Errorf("TakeControlApp: %v", err)
		}
	})
	t.Run("sledclient", func(t *testing.T) {
		t.Parallel()
		c, err := sledclient.Dial(addr, psk, id, sledclient.Options{AllowSameHost: true})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if err := c.Ping(context.Background()); !errors.Is(err, v1.ErrAttemptFailed) {
			t.Errorf("Ping: %v", err)
		}
	})
}
