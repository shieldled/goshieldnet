// Copyright (c) 2025-2026 BlackShield LDA
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/rand"
	"errors"
	"strings"
	"testing"

	"github.com/shieldled/goshieldnet/sled"
	"github.com/shieldled/goshieldnet/sledclient/sledclienttest"
	v1 "github.com/shieldled/goshieldnet/v1"
)

// Issue #7: the client this example builds sends a message of Size 32768, the
// largest that fits envelope 32768. MaxMsgPayload still refuses a larger one.
func TestIssue7ClientSendsTheLargestMessage(t *testing.T) {
	dev := sledclienttest.New(t, sledclienttest.Options{})
	cli, err := newClient(dev.Addr, dev.PSK, dev.ID[:], nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	if err := cli.TakeControlAppPadded(v1.CmdPing, nil); err != nil {
		t.Fatal(err)
	}
	payload := make([]byte, 32753) // random, so that it does not compress
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	if err := cli.SendAppBulk(v1.CmdPing, payload[:32752]); err != nil {
		t.Errorf("32752 octets: %v", err)
	}
	if err := cli.SendAppBulk(v1.CmdPing, payload); !errors.Is(err, v1.ErrPayloadTooLarge) {
		t.Errorf("32753 octets: err = %v, want ErrPayloadTooLarge", err)
	}
}

func TestLedsPerStripThatFitUsesSpecLimit(t *testing.T) {
	old := geom
	t.Cleanup(func() { geom = old })
	geom = &sled.Geometry{Envelope: 72, Strips: 1, LEDs: 64, BPP: 3}
	if got := ledsPerStripThatFit(1, 64); got != 7 {
		t.Errorf("envelope 72: got %d, want 7", got)
	}
	geom = &sled.Geometry{Envelope: 1200, Strips: 1, LEDs: 1000, BPP: 3}
	if got := ledsPerStripThatFit(1, 1000); got != 289 {
		t.Errorf("envelope 1200: got %d, want 289", got)
	}
}

func TestAckResultNonOKIsError(t *testing.T) {
	if err := ackResult("X", sled.Ack{Status: sled.AckOK}); err != nil {
		t.Errorf("OK ACK: %v", err)
	}
	err := ackResult("X", sled.Ack{Status: sled.AckErrInvalidArg})
	var ae *ackError
	if !errors.As(err, &ae) || ae.status != sled.AckErrInvalidArg {
		t.Fatalf("non-OK ACK: %v", err)
	}
	if !strings.Contains(err.Error(), sled.AckStatusName(sled.AckErrInvalidArg)) {
		t.Errorf("message %q lacks the status name", err)
	}
}
