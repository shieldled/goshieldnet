// Copyright (c) 2025-2026 BlackShield LDA
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package v1

import (
	"bufio"
	"bytes"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Issue #22 with a process that is really stopped.

const stopped22Env = "GOSHIELDNET_TEST_STOPPED_CLIENT"

// TestIssue22StoppedClientProcess is the process that TestIssue22StoppedProcess
// stops: a client of the server at the address in stopped22Env. It sends, makes its
// liveness clock read 7 s without an answer, stops itself and then prints whether
// its session has survived.
func TestIssue22StoppedClientProcess(t *testing.T) {
	addr := os.Getenv(stopped22Env)
	if addr == "" {
		t.Skip("run by TestIssue22StoppedProcess")
	}
	cli, err := NewClient(addr, bytes.Repeat([]byte{0x33}, 32), []byte{9, 8, 7, 6, 5, 4, 3, 2},
		[]netip.Prefix{netip.MustParsePrefix("127.0.0.1/8")})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	cli.skipSrcCheck = true
	if err := cli.TakeControlApp(CmdPing, nil); err != nil {
		t.Fatal(err)
	}
	waitLedgerEmpty(t, cli)
	fmt.Println("\nstate admitted")
	if _, err := os.Stdin.Read(make([]byte, 1)); err != nil { // the device is deaf
		t.Fatal(err)
	}
	if err := cli.SendApp(CmdPing, []byte("x")); err != nil {
		t.Fatal(err)
	}
	ageLiveness(cli, 7*time.Second)
	fmt.Println("\nstate stopping")
	syscall.Kill(os.Getpid(), syscall.SIGSTOP)
	// The stop falls into at most one of these waits, or before them.
	for range 60 {
		time.Sleep(100 * time.Millisecond)
	}
	state := "alive"
	if cli.SessionDead() {
		state = "dead"
	}
	fmt.Println("\nstate", state)
}

// Claims 5 and 6: after a stop that takes the silence past SESSION_DEAD_MS, with no
// datagram waiting, the session of a device that answers goes on, and that of one
// that does not ends.
func TestIssue22StoppedProcess(t *testing.T) {
	for want, deafAfter := range map[string]bool{"alive": false, "dead": true} {
		t.Run(want, func(t *testing.T) {
			var dc deafConn
			srv, _, cleanup := loopbackPairConf(t, dc.wrap, nil)
			defer cleanup()
			cmd := exec.Command(os.Args[0], "-test.run=^TestIssue22StoppedClientProcess$", "-test.v")
			cmd.Env = append(os.Environ(), stopped22Env+"="+srv.real.LocalAddr().String())
			in, err := cmd.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			out, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			kill := time.AfterFunc(60*time.Second, func() { cmd.Process.Kill() })
			defer kill.Stop()
			got := ""
			for lines := bufio.NewScanner(out); lines.Scan(); {
				switch lines.Text() {
				case "state admitted":
					dc.deaf.Store(true)
					in.Write([]byte{1})
				case "state stopping":
					time.Sleep(4 * time.Second)
					dc.deaf.Store(deafAfter)
					cmd.Process.Signal(syscall.SIGCONT)
				default:
					if s, ok := strings.CutPrefix(lines.Text(), "state "); ok {
						got = s
					}
				}
			}
			if err := cmd.Wait(); err != nil {
				t.Errorf("the client process: %v", err)
			}
			if got != want {
				t.Errorf("the session is %q after the stop, want %q", got, want)
			}
		})
	}
}
