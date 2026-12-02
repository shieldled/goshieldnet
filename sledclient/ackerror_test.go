// Copyright (c) 2025-2026 BlackShield LDA
// SPDX-License-Identifier: Apache-2.0

package sledclient_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/shieldled/goshieldnet/sled"
	"github.com/shieldled/goshieldnet/sledclient"
	"github.com/shieldled/goshieldnet/sledclient/sledclienttest"
	v1 "github.com/shieldled/goshieldnet/v1"
)

// Error quotes the device's detail, which is any octets the device chose, so
// that the message is one printable line; Detail keeps them as received.
func TestAckErrorQuotesDetail(t *testing.T) {
	name := sled.AckStatusName(sled.AckErrInvalidArg)
	for _, tc := range []struct{ detail, want string }{
		{"", name},
		{"busy", name + `: "busy"`},
		{"não", name + `: "não"`},
		{"two\nlines\r\t", name + `: "two\nlines\r\t"`},
		{"\x1b[2J\a\x00\x7f", name + `: "\x1b[2J\a\x00\x7f"`},
		{"\u202eabc\u2028", name + `: "\u202eabc\u2028"`},
		{"\xff\x9b", name + `: "\xff\x9b"`},
		{`a "quoted" \ one`, name + `: "a \"quoted\" \\ one"`},
	} {
		r := sledclient.Reply{Ack: sled.Ack{Status: sled.AckErrInvalidArg, Detail: []byte(tc.detail)}}
		err := r.Err()
		if err.Error() != tc.want {
			t.Errorf("detail %q: Error() = %q, want %q", tc.detail, err, tc.want)
		}
		var ae *sledclient.AckError
		if !errors.As(err, &ae) || string(ae.Detail) != tc.detail {
			t.Errorf("detail %q: AckError.Detail changed", tc.detail)
		}
	}
}

// The same through a typed call, whose error wraps the refusal.
func TestAckErrorFromDeviceIsOneLine(t *testing.T) {
	const detail = "bad\x1b[31m\nERROR: second line"
	dev := sledclienttest.New(t, sledclienttest.Options{
		ModeDetail: []byte(detail),
		AckFor:     map[uint32]uint8{v1.CmdGetMode: sled.AckErrInvalidArg},
	})
	_, err := dial(t, dev, 0).Mode(context.Background())
	var ae *sledclient.AckError
	if !errors.As(err, &ae) || string(ae.Detail) != detail {
		t.Fatalf("err = %v, want an AckError with the device's detail", err)
	}
	if strings.ContainsAny(err.Error(), "\x1b\n") {
		t.Errorf("Error() = %q carries the device's control characters", err.Error())
	}
}
