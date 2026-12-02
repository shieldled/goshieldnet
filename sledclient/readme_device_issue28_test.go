// Copyright (c) 2025-2026 BlackShield LDA
// SPDX-License-Identifier: Apache-2.0

package sledclient_test

import (
	"bufio"
	"context"
	"encoding/hex"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/shieldled/goshieldnet/sled"
	"github.com/shieldled/goshieldnet/sledclient"
	"github.com/shieldled/goshieldnet/sledclient/sledclienttest"
	v1 "github.com/shieldled/goshieldnet/v1"
)

// Issue #28: the device of the README, built and run as it is printed there,
// but for its address, the source checks (the controller is on the same host) and
// a line that says which port it got.

// readmeDevice starts the program and returns a client of it.
func readmeDevice(t *testing.T) *sledclient.Client {
	t.Helper()
	goTool, err := exec.LookPath("go")
	if err != nil {
		sledclienttest.SkipOrFail(t, "no go command to build the program with")
	}
	dir := t.TempDir()
	src := filepath.Join(dir, "device.go")
	if err := os.WriteFile(src, []byte(readmeDeviceSource(t, sledclienttest.LANIPv4(t))), 0o600); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "device")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	// Built from a directory of this module, whose packages it imports.
	if out, err := exec.Command(goTool, "build", "-o", bin, src).CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}

	psk, id := randomBytes(t, 32), [8]byte{1, 2, 3, 4, 5, 6, 0, 0}
	for name, v := range map[string][]byte{"kdev.hex": v1.DeriveKDev(psk, id[:]), "device-id.hex": id[:]} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(hex.EncodeToString(v)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	dev := exec.Command(bin)
	dev.Dir = dir
	stderr, err := dev.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := dev.Start(); err != nil {
		t.Fatal(err)
	}
	addr := make(chan string, 1)
	read := make(chan struct{})
	var output strings.Builder // of the device, until read is closed
	go func() {
		defer close(read)
		defer close(addr)
		for sc := bufio.NewScanner(stderr); sc.Scan(); {
			if _, a, ok := strings.Cut(sc.Text(), "listening on "); ok {
				addr <- a
			}
			output.WriteString(sc.Text() + "\n")
		}
	}()
	t.Cleanup(func() {
		_ = dev.Process.Kill()
		<-read
		_ = dev.Wait()
		if t.Failed() {
			t.Logf("the device's output:\n%s", output.String())
		}
	})
	a, ok := <-addr
	if !ok {
		t.Fatal("the device ended before it listened")
	}
	c, err := sledclient.Dial(a, psk, id, sledclient.Options{AllowSameHost: true, ReplyTimeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// readmeDeviceSource is the README's device program, listening on ip.
func readmeDeviceSource(t *testing.T, ip string) string {
	t.Helper()
	readme, err := os.ReadFile(filepath.Join("..", "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	var src string
	for _, block := range strings.Split(strings.ReplaceAll(string(readme), "\r\n", "\n"), "```go\n")[1:] {
		code, _, _ := strings.Cut(block, "```")
		if strings.HasPrefix(code, "// A minimal ShieldNet device") {
			src = code
		}
	}
	for _, r := range [][2]string{
		{`"192.168.1.10:32000"`, `"` + net.JoinHostPort(ip, "0") + `"`},
		{`[]netip.Prefix{netip.MustParsePrefix("192.168.1.10/24")}`, `[]netip.Prefix(nil)`},
		{"go srv.Serve()", `log.Printf("listening on %v", conn.LocalAddr()); go srv.Serve()`},
	} {
		if strings.Count(src, r[0]) != 1 {
			t.Fatalf("the README's device program does not have %q once", r[0])
		}
		src = strings.Replace(src, r[0], r[1], 1)
	}
	return src
}

// Claim 1.
func TestIssue28ReadmeDeviceAnswersSetBrightnessWithoutPayload(t *testing.T) {
	c := readmeDevice(t)
	pingAfter(t, c)
	r, err := c.Do(context.Background(), v1.CmdSetBrightness, nil, false)
	if err != nil {
		t.Fatalf("SET_BRIGHTNESS without a payload: %v", err)
	}
	if r.Ack.Status != sled.AckErrInvalidArg {
		t.Errorf("SET_BRIGHTNESS without a payload: status %s, want ERR_INVALID_ARG", sled.AckStatusName(r.Ack.Status))
	}
	pingAfter(t, c)
}

// Claim 2.
func TestIssue28ReadmeDeviceAnswersSetBrightness(t *testing.T) {
	c := readmeDevice(t)
	for _, v := range []uint8{0, 255} {
		if err := c.SetBrightness(context.Background(), v); err != nil {
			t.Errorf("SetBrightness(%d): %v", v, err)
		}
	}
}
