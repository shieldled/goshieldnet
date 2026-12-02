// Copyright (c) 2025-2026 BlackShield LDA
// SPDX-License-Identifier: Apache-2.0

package sledclient_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shieldled/goshieldnet/sled"
	"github.com/shieldled/goshieldnet/sledclient"
	"github.com/shieldled/goshieldnet/sledclient/sledclienttest"
	v1 "github.com/shieldled/goshieldnet/v1"
)

// Issue #33: the two size limits of sledclient that are not the device's envelope.

// largeDevice has an envelope above what a sledclient sends.
func largeDevice(t *testing.T) *sledclienttest.Device {
	t.Helper()
	return sledclienttest.New(t, sledclienttest.Options{
		DeviceInfo:      &sledclienttest.DeviceInfo{Envelope: 65536, Strips: 4, LEDs: 4096, BPP: 4, Caps: []string{"pixel", "ext", "x-acme"}},
		AckFor:          map[uint32]uint8{privateKind: sled.AckOK, markedKind: sled.AckOK},
		EnforceEnvelope: true,
	})
}

// wantLimit checks a refusal by a limit that is not the device's envelope: the
// documented error, with that limit in the text and not the one v1's text names.
func wantLimit(t *testing.T, what string, err error, limit string) {
	t.Helper()
	if !errors.Is(err, v1.ErrPayloadTooLarge) || errors.Is(err, sledclient.ErrExceedsEnvelope) {
		t.Errorf("%s: err = %v, want v1.ErrPayloadTooLarge and not ErrExceedsEnvelope", what, err)
		return
	}
	if msg := err.Error(); !strings.Contains(msg, limit) || strings.Contains(msg, "MaxAppPayload") {
		t.Errorf("%s: err = %q, want it to name the limit %q", what, msg, limit)
	}
}

// Claim 1.
func TestIssue33FrameOverTheClientLimitNamesIt(t *testing.T) {
	dev := largeDevice(t)
	c := dial(t, dev, 2*time.Second)
	pingAfter(t, c)
	g, _ := c.Geometry()
	frameLimit, err := sled.FrameLimit(g)
	if err != nil || frameLimit != 65492 {
		t.Fatalf("FrameLimit = %d, %v", frameLimit, err)
	}
	for _, pixels := range []int{32728, frameLimit} {
		for name, b := range map[string][]byte{"zeros": make([]byte, pixels), "random": randomBytes(t, pixels)} {
			p, err := sled.PixelFrame(1, 0, 0, b)
			if err != nil {
				t.Fatal(err)
			}
			wantLimit(t, fmt.Sprintf("Send, %d pixel octets, %s", pixels, name), c.Send(context.Background(), v1.CmdPixelFrame, p, true), "32752")
			_, err = c.Do(context.Background(), v1.CmdPixelFrame, p, true)
			wantLimit(t, fmt.Sprintf("Do, %d pixel octets, %s", pixels, name), err, "32752")
		}
	}
	wantKinds(t, c, dev, v1.CmdGetDeviceInfo, v1.CmdPing)
}

// Claim 1, for the calls and categories other than a frame.
func TestIssue33PayloadOverTheClientLimitNamesIt(t *testing.T) {
	dev := largeDevice(t)
	c := dial(t, dev, 2*time.Second)
	pingAfter(t, c)
	for _, n := range []int{32753, 65520} {
		for _, bulk := range []bool{false, true} {
			what := fmt.Sprintf("%d octets, bulk %v", n, bulk)
			_, err := c.DoPrivate(context.Background(), "x-acme", privateKind, make([]byte, n), bulk)
			wantLimit(t, "DoPrivate, "+what, err, "32752")
			_, err = c.DoExtension(context.Background(), "ext", markedKind, make([]byte, n), bulk, 0)
			wantLimit(t, "DoExtension, "+what, err, "32752")
			wantLimit(t, "Send, "+what, c.Send(context.Background(), markedKind, make([]byte, n), bulk), "32752")
		}
	}
	wantKinds(t, c, dev, v1.CmdGetDeviceInfo, v1.CmdPing)
}

// Claim 1, before DEVICE_INFO is known.
func TestIssue33LegacyPayloadOverTheClientLimitNamesIt(t *testing.T) {
	dev := largeDevice(t)
	c := dialOpts(t, dev, sledclient.Options{LegacyAdmission: true, ReplyTimeout: 2 * time.Second})
	pingAfter(t, c)
	for _, bulk := range []bool{false, true} {
		wantLimit(t, fmt.Sprintf("bulk %v", bulk), c.Send(context.Background(), markedKind, make([]byte, 32753), bulk), "32752")
	}
	wantKinds(t, c, dev, v1.CmdPing)
}

// Guard of claim 1: what the client can send is sent.
func TestIssue33LargestFrameIsSent(t *testing.T) {
	dev := largeDevice(t)
	c := dial(t, dev, 2*time.Second)
	if err := c.Send(context.Background(), v1.CmdPixelFrame, randomFrame(t, 32752), true); err != nil {
		t.Fatal(err)
	}
	wantKinds(t, c, dev, v1.CmdGetDeviceInfo, v1.CmdPixelFrame)
}

// Claim 2.
func TestIssue33LegacyFirstCommandOver64IsRefused(t *testing.T) {
	const limit = "first command"
	for _, n := range []int{65, 70, 200, 32752, 32753, 70000} {
		for _, bulk := range []bool{false, true} {
			t.Run(fmt.Sprintf("%d octets, bulk %v", n, bulk), func(t *testing.T) {
				t.Parallel()
				dev := largeDevice(t)
				c := dialOpts(t, dev, sledclient.Options{LegacyAdmission: true, ReplyTimeout: 2 * time.Second})
				_, err := c.Do(context.Background(), markedKind, make([]byte, n), bulk)
				wantLimit(t, "Do", err, limit)
				wantLimit(t, "Send", c.Send(context.Background(), markedKind, make([]byte, n), bulk), limit)
				if err != nil && !strings.Contains(err.Error(), " 64 ") {
					t.Errorf("err = %v, want it to name 64", err)
				}
				if dev.Server().Primary() != nil {
					t.Error("the refused command admitted a session")
				}
				// The next call admits.
				wantKinds(t, c, dev)
			})
		}
	}
}

// Claim 2, on the device of the issue: the refusal leaves a client that works.
func TestIssue33LegacyRefusedFirstCommandThenSmallEnvelope(t *testing.T) {
	dev := envelope80Device(t)
	c := dialOpts(t, dev, sledclient.Options{LegacyAdmission: true, ReplyTimeout: 2 * time.Second})
	_, err := c.Do(context.Background(), markedKind, make([]byte, 65), false)
	wantLimit(t, "Do", err, "first command")
	if _, err := c.DeviceInfo(context.Background()); err != nil {
		t.Fatalf("DeviceInfo after the refusal: %v", err)
	}
	// Now the envelope is known, and it is the limit that applies.
	if _, err := c.Do(context.Background(), markedKind, make([]byte, 65), false); !errors.Is(err, sledclient.ErrExceedsEnvelope) {
		t.Errorf("65 octets with envelope 80 known: err = %v, want ErrExceedsEnvelope", err)
	}
	wantKinds(t, c, dev, v1.CmdGetDeviceInfo)
}

func envelope80Device(t *testing.T) *sledclienttest.Device {
	t.Helper()
	return sledclienttest.New(t, sledclienttest.Options{
		DeviceInfo:      &sledclienttest.DeviceInfo{Envelope: 80, Strips: 1, LEDs: 8, BPP: 3, Caps: []string{"pixel"}},
		AckFor:          map[uint32]uint8{markedKind: sled.AckOK},
		EnforceEnvelope: true,
	})
}

// Claim 3.
func TestIssue33LegacyFirstCommandUpTo64IsSent(t *testing.T) {
	for _, n := range []int{0, 1, 63, 64} {
		for _, bulk := range []bool{false, true} {
			t.Run(fmt.Sprintf("%d octets, bulk %v", n, bulk), func(t *testing.T) {
				t.Parallel()
				dev := envelope80Device(t)
				c := dialOpts(t, dev, sledclient.Options{LegacyAdmission: true, ReplyTimeout: 2 * time.Second})
				r, err := c.Do(context.Background(), markedKind, make([]byte, n), bulk)
				if err != nil || r.Err() != nil {
					t.Fatalf("%v %v", err, r.Err())
				}
				if got := dev.Received(); len(got) != 1 || got[0].Kind != markedKind || len(got[0].Payload) != n {
					t.Errorf("the device read %v", kinds(got))
				}
			})
		}
	}
}

// Claim 3: padded. The datagrams of an admission whose first command has 1 octet
// are as long as those of one with 64.
func TestIssue33LegacyFirstCommandIsPadded(t *testing.T) {
	one, largest := admissionLengths(t, 1), admissionLengths(t, 64)
	if !reflect.DeepEqual(one, largest) {
		t.Errorf("datagram lengths %v with 1 octet, %v with 64", one, largest)
	}
}

// admissionLengths admits with a first command of n octets and returns the
// different lengths of the datagrams the device has received.
func admissionLengths(t *testing.T, n int) []int {
	t.Helper()
	psk, id := randomBytes(t, 32), [8]byte{1, 2, 3, 4, 5, 6, 0, 0}
	dev, err := v1.NewDeviceFromKDev(v1.DeriveKDev(psk, id[:]), id[:], randomBytes(t, 32), []byte{0, 0, 0, 0, 0, 0, 0, 1}, nil, uint64(time.Now().UnixMilli()))
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.ListenPacket("udp", net.JoinHostPort(sledclienttest.LANIPv4(t), "0"))
	if err != nil {
		t.Fatal(err)
	}
	rec := &lengthRecorder{PacketConn: conn}
	srv := v1.NewServer(dev, rec)
	go srv.Serve()
	defer srv.Close()
	c, err := sledclient.Dial(conn.LocalAddr().String(), psk, id, sledclient.Options{AllowSameHost: true, LegacyAdmission: true})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Send(context.Background(), markedKind, make([]byte, n), false); err != nil {
		t.Fatal(err)
	}
	return rec.lengths()
}

// lengthRecorder is a device's socket that records the lengths it receives.
type lengthRecorder struct {
	net.PacketConn
	mu   sync.Mutex
	seen []int
}

func (r *lengthRecorder) ReadFrom(b []byte) (int, net.Addr, error) {
	n, from, err := r.PacketConn.ReadFrom(b)
	r.mu.Lock()
	defer r.mu.Unlock()
	if err == nil && !slices.Contains(r.seen, n) {
		r.seen = append(r.seen, n)
	}
	return n, from, err
}

func (r *lengthRecorder) lengths() []int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Sorted(slices.Values(r.seen))
}

// Guard of claim 2: only the first command has that limit.
func TestIssue33LegacyLaterCommandOver64IsSent(t *testing.T) {
	for _, bulk := range []bool{false, true} {
		t.Run(fmt.Sprintf("bulk %v", bulk), func(t *testing.T) {
			t.Parallel()
			dev := largeDevice(t)
			c := dialOpts(t, dev, sledclient.Options{LegacyAdmission: true, ReplyTimeout: 2 * time.Second})
			pingAfter(t, c)
			r, err := c.Do(context.Background(), markedKind, randomBytes(t, 32752), bulk)
			if err != nil || r.Err() != nil {
				t.Fatalf("%v %v", err, r.Err())
			}
			wantKinds(t, c, dev, v1.CmdPing, markedKind)
		})
	}
}

// Guard of claim 2: without LegacyAdmission the first command is GET_DEVICE_INFO.
func TestIssue33DefaultFirstCallOver64IsSent(t *testing.T) {
	dev := largeDevice(t)
	c := dial(t, dev, 2*time.Second)
	r, err := c.Do(context.Background(), markedKind, make([]byte, 200), false)
	if err != nil || r.Err() != nil {
		t.Fatalf("%v %v", err, r.Err())
	}
	wantKinds(t, c, dev, v1.CmdGetDeviceInfo, markedKind)
}

// Claim 4, and a payload over both limits: the device's is reported.
func TestIssue33OverTheEnvelopeIsErrExceedsEnvelope(t *testing.T) {
	dev := largeDevice(t)
	c := dial(t, dev, 2*time.Second)
	pingAfter(t, c)
	err := c.Send(context.Background(), v1.CmdPixelFrame, randomFrame(t, sled.PixelFrameHeader+65496), true)
	if !errors.Is(err, sledclient.ErrExceedsEnvelope) || errors.Is(err, v1.ErrPayloadTooLarge) {
		t.Errorf("frame: err = %v, want ErrExceedsEnvelope", err)
	}
	_, err = c.DoPrivate(context.Background(), "x-acme", privateKind, make([]byte, 65521), true)
	if !errors.Is(err, sledclient.ErrExceedsEnvelope) || errors.Is(err, v1.ErrPayloadTooLarge) {
		t.Errorf("DoPrivate: err = %v, want ErrExceedsEnvelope", err)
	}
	wantKinds(t, c, dev, v1.CmdGetDeviceInfo, v1.CmdPing)
}
