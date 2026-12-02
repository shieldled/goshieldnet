// Copyright (c) 2025-2026 BlackShield LDA
// SPDX-License-Identifier: Apache-2.0

package sledclient_test

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/shieldled/goshieldnet/sled"
	"github.com/shieldled/goshieldnet/sledclient/sledclienttest"
	v1 "github.com/shieldled/goshieldnet/v1"
)

// Issue #7: the send limit of v1 is SendQueueMax less the 20-octet header. A
// sledclient has room for that header: what it may send follows the envelope.

const privateKind = 0x61

func bigDevice(t *testing.T, envelope uint32) *sledclienttest.Device {
	t.Helper()
	return sledclienttest.New(t, sledclienttest.Options{
		DeviceInfo:      &sledclienttest.DeviceInfo{Envelope: envelope, Strips: 1, LEDs: 16384, BPP: 4, Caps: []string{"pixel", "x-acme"}},
		AckFor:          map[uint32]uint8{privateKind: sled.AckOK},
		EnforceEnvelope: true,
	})
}

func randomBytes(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

// randomFrame is a PIXEL_FRAME payload of n octets that does not compress.
func randomFrame(t *testing.T, n int) []byte {
	t.Helper()
	b, err := sled.PixelFrame(1, 0, 0, randomBytes(t, n-sled.PixelFrameHeader))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestIssue7LargestPayloadsOfEnvelope32768AreSent(t *testing.T) {
	for _, envelope := range []uint32{32768, 65536} {
		for _, n := range []int{32732, 32733, 32752} {
			for _, bulk := range []bool{false, true} {
				t.Run(fmt.Sprintf("envelope %d, %d octets, bulk %v", envelope, n, bulk), func(t *testing.T) {
					t.Parallel()
					dev := bigDevice(t, envelope)
					c := dial(t, dev, 2*time.Second)
					r, err := c.DoPrivate(context.Background(), "x-acme", privateKind, randomBytes(t, n), bulk)
					if err != nil || r.Err() != nil {
						t.Fatalf("%v %v", err, r.Err())
					}
					got := dev.Received()
					if last := got[len(got)-1]; last.Kind != privateKind || len(last.Payload) != n {
						t.Errorf("the device read kind %#x, %d octets", last.Kind, len(last.Payload))
					}
				})
			}
		}
	}
}

// A frame at sled's own limit for envelope 32768.
func TestIssue7FrameAtTheFrameLimitIsSent(t *testing.T) {
	dev := bigDevice(t, 32768)
	c := dial(t, dev, 2*time.Second)
	if err := c.Send(context.Background(), v1.CmdPixelFrame, randomFrame(t, 32752), true); err != nil {
		t.Fatal(err)
	}
	pingAfter(t, c)
	wantKinds(t, c, dev, v1.CmdGetDeviceInfo, v1.CmdPixelFrame, v1.CmdPing)
}

// The send queue holds 32788 octets for a device that has gone, and, to within the
// 4 octets of a pixel, no more: two frames that fill it exactly are accepted, and
// of two one pixel larger the second is refused.
func TestIssue7SendQueueStaysWithinTheCap(t *testing.T) {
	const headers = 2 * (20 + 16) // the two messages' headers and tags
	for _, tc := range []struct {
		total int
		want  error
	}{
		{32788, nil},
		{32792, v1.ErrSendQueueFull}, // pixel data is a multiple of 4
	} {
		t.Run(fmt.Sprint(tc.total), func(t *testing.T) {
			t.Parallel()
			dev := bigDevice(t, 32768)
			c := dial(t, dev, 2*time.Second)
			pingAfter(t, c) // its answer acknowledges it: the queue is empty
			_ = dev.Server().Close()
			const first = sled.PixelFrameHeader + 4*4082
			if err := c.Send(context.Background(), v1.CmdPixelFrame, randomFrame(t, first), true); err != nil {
				t.Fatalf("first frame: %v", err)
			}
			second := tc.total - headers - first
			if err := c.Send(context.Background(), v1.CmdPixelFrame, randomFrame(t, second), true); !errors.Is(err, tc.want) {
				t.Errorf("second frame, %d octets queued with it: err = %v, want %v", tc.total, err, tc.want)
			}
		})
	}
}

// The larger send queue changes nothing about what is received: Size 32768 is
// read, and Size 32769 ends the session as before.
func TestIssue7ReceiveBoundUnchanged(t *testing.T) {
	for _, tc := range []struct {
		size int
		ok   bool
	}{{32768, true}, {32769, false}} {
		t.Run(fmt.Sprint(tc.size), func(t *testing.T) {
			t.Parallel()
			dev := bigDevice(t, 65536) // the device's own bound lets it send the larger one
			c := dial(t, dev, 2*time.Second)
			pingAfter(t, c)
			if err := dev.Server().SendApp(0x90, make([]byte, tc.size-16)); err != nil {
				t.Fatal(err)
			}
			err := c.Ping(context.Background())
			if tc.ok && err != nil {
				t.Errorf("Ping after a message of Size %d: %v", tc.size, err)
			}
			if !tc.ok && !errors.Is(err, v1.ErrDesync) {
				t.Errorf("Ping after a message of Size %d: err = %v, want ErrDesync", tc.size, err)
			}
		})
	}
}
