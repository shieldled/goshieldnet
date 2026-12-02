// Copyright (c) 2025-2026 BlackShield LDA
// SPDX-License-Identifier: Apache-2.0

package v1

import (
	"testing"
	"time"
)

// Issue #24 claim 3 (guard): what SetReadDeadline documents about a deadline that
// has already passed. The messages are not lost and the session goes on.
func TestIssue24PassedDeadline(t *testing.T) {
	srv, cli, cleanup := loopbackPairApp(t)
	defer cleanup()
	if _, _, err := srv.RecvApp(); err != nil {
		t.Fatal(err)
	}
	for i := range 5 {
		if err := srv.SendApp(CmdPing, []byte{byte(i)}); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(300 * time.Millisecond) // for all five to be buffered
	_ = cli.SetReadDeadline(time.Now())
	if _, _, err := cli.RecvApp(); !isTimeoutErr(err) {
		t.Fatalf("with the deadline passed: %v, want a timeout", err)
	}
	_ = cli.SetReadDeadline(time.Now().Add(3 * time.Second))
	for i := range 5 {
		if _, got, err := cli.RecvApp(); err != nil || len(got) != 1 || got[0] != byte(i) {
			t.Fatalf("message %d: %v, %v", i, got, err)
		}
	}
	if err := echo(srv, cli, 3*time.Second); err != nil {
		t.Fatal(err)
	}
}

// A deadline set while a read is blocked ends that read.
func TestIssue24DeadlineOfABlockedRead(t *testing.T) {
	_, cli, cleanup := loopbackPairApp(t)
	defer cleanup()
	done := make(chan error, 1)
	go func() {
		_, _, err := cli.RecvApp()
		done <- err
	}()
	time.Sleep(100 * time.Millisecond) // for the read to block
	_ = cli.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	select {
	case err := <-done:
		if !isTimeoutErr(err) {
			t.Fatalf("%v, want a timeout", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the blocked read ignored the deadline")
	}
}
