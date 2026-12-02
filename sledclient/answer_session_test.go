// Copyright (c) 2025-2026 BlackShield LDA
// SPDX-License-Identifier: Apache-2.0

package sledclient_test

import (
	"testing"
	"time"

	"github.com/shieldled/goshieldnet/sled"
	"github.com/shieldled/goshieldnet/sledclient/sledclienttest"
	v1 "github.com/shieldled/goshieldnet/v1"
)

// The test device answers a command in the session it came in, or not at all: a
// controller admitted meanwhile reads only the answers to its own.
func TestDeviceAnswersOnlyTheSessionThatAsked(t *testing.T) {
	const ext = 0x20
	asked, admitted := make(chan struct{}), make(chan struct{})
	dev := sledclienttest.New(t, sledclienttest.Options{
		DeviceInfo: extInfo(),
		Extension: func(uint32, []byte) (uint32, []byte, uint8, []byte, bool) {
			close(asked)
			<-admitted
			return 0xE0, []byte{1}, sled.AckOK, nil, true
		},
	})
	client := func() *v1.Client {
		cli, err := v1.NewClient(dev.Addr, dev.PSK, dev.ID[:], nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { cli.Close() })
		return cli
	}
	a, b := client(), client()
	if err := a.TakeControlAppPadded(ext, nil); err != nil {
		close(admitted)
		t.Fatal(err)
	}
	<-asked
	err := b.TakeControlAppPadded(v1.CmdPing, nil)
	close(admitted)
	if err != nil {
		t.Fatal(err)
	}
	b.SetReadDeadline(time.Now().Add(5 * time.Second))
	kind, num, p, err := b.RecvAppNum()
	if err != nil {
		t.Fatal(err)
	}
	ack, err := sled.DecodeAck(p)
	if kind != v1.RespAck || num != 1 || err != nil || ack.OrigKind != v1.CmdPing {
		t.Fatalf("B's first message: kind %#x, number %d, ACK %+v, %v; want the ACK to its PING", kind, num, ack, err)
	}
}
