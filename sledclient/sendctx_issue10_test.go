// Copyright (c) 2025-2026 BlackShield LDA
// SPDX-License-Identifier: Apache-2.0

package sledclient_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/shieldled/goshieldnet/sled"
	"github.com/shieldled/goshieldnet/sledclient"
	"github.com/shieldled/goshieldnet/sledclient/sledclienttest"
	v1 "github.com/shieldled/goshieldnet/v1"
)

// Issue #10: a send that waits for room in the send queue ends with the caller's
// context, not only after v1.SendBlockedMS.

// Extension kinds of the test device.
const (
	stallKind  = 0x50 // the device stops reading until released
	fillKind   = 0x51 // never answered
	markedKind = 0x52 // never answered
)

// shortCtx is the context issue #10 is about; soon is far below SendBlockedMS.
const (
	shortCtx = 100 * time.Millisecond
	soon     = 1 * time.Second
)

// stallDevice is a device that stops reading when it reads stallKind, until
// release is called. Its session stays alive: it acknowledges what it receives
// until its receive window is full.
func stallDevice(t *testing.T) (dev *sledclienttest.Device, release func()) {
	t.Helper()
	stalled := make(chan struct{})
	dev = sledclienttest.New(t, sledclienttest.Options{
		DeviceInfo: &sledclienttest.DeviceInfo{Envelope: 32768, Strips: 1, LEDs: 16384, BPP: 4, Caps: []string{"pixel", "x-acme", "acme"}},
		AckFor:     map[uint32]uint8{privateKind: sled.AckOK},
		Silent:     map[uint32]bool{fillKind: true, markedKind: true},
		Extension: func(kind uint32, _ []byte) (uint32, []byte, uint8, []byte, bool) {
			if kind == stallKind {
				<-stalled
			}
			return 0, nil, sled.AckOK, nil, kind == stallKind
		},
	})
	var once sync.Once
	release = func() { once.Do(func() { close(stalled) }) }
	t.Cleanup(release)
	return dev, release
}

// fillQueue sends until neither a large nor the smallest message has room.
func fillQueue(t *testing.T, c *sledclient.Client) {
	t.Helper()
	for _, payload := range [][]byte{randomBytes(t, 20000), nil} {
		for i := 0; ; i++ {
			err := c.Send(context.Background(), fillKind, payload, payload != nil)
			if errors.Is(err, v1.ErrSendQueueFull) {
				break
			}
			if err != nil {
				t.Fatalf("filling the queue: %v", err)
			}
			if i > 1000 {
				t.Fatal("the send queue never filled")
			}
		}
	}
}

// fullClient is an admitted client whose send queue is full because the device
// has gone: nothing is acknowledged.
func fullClient(t *testing.T) *sledclient.Client {
	t.Helper()
	dev, _ := stallDevice(t)
	c := dial(t, dev, 5*time.Second)
	pingAfter(t, c)
	_ = dev.Server().Close()
	if err := c.Send(context.Background(), fillKind, randomBytes(t, 20000), true); err != nil {
		t.Fatal(err)
	}
	for i := 0; ; i++ {
		err := c.Send(context.Background(), fillKind, nil, false)
		if errors.Is(err, v1.ErrSendQueueFull) {
			return c
		}
		if err != nil || i > 1000 {
			t.Fatalf("filling the queue: message %d: %v", i, err)
		}
	}
}

// stalledClient is an admitted client whose send queue is full because the
// device has stopped reading, until release is called.
func stalledClient(t *testing.T, opts sledclient.Options) (c *sledclient.Client, dev *sledclienttest.Device, release func()) {
	t.Helper()
	dev, release = stallDevice(t)
	c = dialOpts(t, dev, opts)
	if err := c.Send(context.Background(), stallKind, nil, false); err != nil {
		t.Fatal(err)
	}
	fillQueue(t, c)
	return c, dev, release
}

// within runs call with a context that ends after shortCtx and returns its
// error, which must come soon.
func within(t *testing.T, what string, ctx context.Context, call func(context.Context) error) error {
	t.Helper()
	start := time.Now()
	err := call(ctx)
	if d := time.Since(start); d < shortCtx/2 || d > soon {
		t.Errorf("%s: returned %v after %v, want about %v", what, err, d.Round(time.Millisecond), shortCtx)
	}
	return err
}

func deadlineCtx(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), shortCtx)
	t.Cleanup(cancel)
	return ctx
}

func cancelledCtx(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	time.AfterFunc(shortCtx, cancel)
	return ctx
}

// wantCutOff checks an error for a send refused because its context ended.
func wantCutOff(t *testing.T, what string, err, want error) {
	t.Helper()
	if !errors.Is(err, want) || !errors.Is(err, v1.ErrSendQueueFull) {
		t.Errorf("%s: err = %v, want %v and ErrSendQueueFull", what, err, want)
	}
}

// Claim 1: Send, at the issue's scenario.
func TestIssue10SendReturnsByTheContextDeadline(t *testing.T) {
	t.Parallel()
	c := fullClient(t)
	_ = within(t, "Send", deadlineCtx(t), func(ctx context.Context) error {
		return c.Send(ctx, v1.CmdPixelFrame, randomFrame(t, 20000), true)
	})
}

// Claim 2: the calls that wait for an answer.
func TestIssue10ExchangesReturnByTheContextDeadline(t *testing.T) {
	for name, call := range map[string]func(*sledclient.Client, context.Context) error{
		"Do": func(c *sledclient.Client, ctx context.Context) error {
			_, err := c.Do(ctx, v1.CmdSetBrightness, []byte{1}, false)
			return err
		},
		"Ping": func(c *sledclient.Client, ctx context.Context) error { return c.Ping(ctx) },
		"DoPrivate": func(c *sledclient.Client, ctx context.Context) error {
			_, err := c.DoPrivate(ctx, "x-acme", privateKind, nil, false)
			return err
		},
		"DoExtension": func(c *sledclient.Client, ctx context.Context) error {
			_, err := c.DoExtension(ctx, "acme", markedKind, nil, false, 0)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := fullClient(t)
			_ = within(t, name, deadlineCtx(t), func(ctx context.Context) error { return call(c, ctx) })
		})
	}
}

// Claim 3: the error, and the session: what was refused never arrives, and the
// session works once the device reads again.
func TestIssue10DeadlineErrorAndTheSessionSurvives(t *testing.T) {
	t.Parallel()
	c, dev, release := stalledClient(t, sledclient.Options{ReplyTimeout: 5 * time.Second})
	err := within(t, "Send", deadlineCtx(t), func(ctx context.Context) error {
		return c.Send(ctx, markedKind, nil, false)
	})
	wantCutOff(t, "Send", err, context.DeadlineExceeded)
	err = within(t, "Do", deadlineCtx(t), func(ctx context.Context) error {
		_, err := c.Do(ctx, markedKind, nil, false)
		return err
	})
	wantCutOff(t, "Do", err, context.DeadlineExceeded)
	release()
	pingAfter(t, c)
	if hasKind(dev.Received(), markedKind) {
		t.Error("a refused message reached the device")
	}
	if err := c.Send(deadlineCtx(t), markedKind, nil, false); err != nil {
		t.Errorf("Send with room: %v", err)
	}
	pingAfter(t, c)
	if !hasKind(dev.Received(), markedKind) {
		t.Error("a message accepted with a short context did not reach the device")
	}
}

// Claim 4: cancelling, for every framing transmit uses.
func TestIssue10CancelEndsTheWait(t *testing.T) {
	for name, tc := range map[string]struct {
		opts    sledclient.Options
		payload []byte
		kind    uint32
		bulk    bool
	}{
		"padded":     {kind: markedKind},
		"bulk":       {kind: markedKind, payload: randomBytes(t, 3000), bulk: true},
		"compressed": {kind: v1.CmdPixelFrame, payload: randomFrame(t, 3000)},
		"plain":      {kind: markedKind, payload: randomBytes(t, 3000), opts: sledclient.Options{LegacyAdmission: true}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c, dev, release := stalledClient(t, tc.opts)
			send := func(ctx context.Context) error { return c.Send(ctx, tc.kind, tc.payload, tc.bulk) }
			wantCutOff(t, "cancelled", within(t, "cancelled", cancelledCtx(t), send), context.Canceled)
			wantCutOff(t, "deadline", within(t, "deadline", deadlineCtx(t), send), context.DeadlineExceeded)
			release()
			pingAfter(t, c)
			if hasKind(dev.Received(), tc.kind) {
				t.Error("a refused message reached the device")
			}
		})
	}
}

// Claim 4, for a call that waits for an answer.
func TestIssue10CancelEndsTheWaitOfDo(t *testing.T) {
	t.Parallel()
	c, _, release := stalledClient(t, sledclient.Options{})
	err := within(t, "Do", cancelledCtx(t), func(ctx context.Context) error {
		_, err := c.Do(ctx, v1.CmdSetBrightness, []byte{1}, false)
		return err
	})
	wantCutOff(t, "Do", err, context.Canceled)
	release()
	pingAfter(t, c)
}

// Claim 5: the DEVICE_INFO retry of a pending admission is bounded by its
// context too, and a context that ends there ends neither the client nor the
// session.
func TestIssue10AdmissionRetryIsBounded(t *testing.T) {
	t.Parallel()
	dev := sledclienttest.New(t, sledclienttest.Options{Silent: map[uint32]bool{v1.CmdGetDeviceInfo: true}})
	c := dial(t, dev, 20*time.Millisecond)
	if err := c.Admit(context.Background()); !errors.Is(err, sledclient.ErrNoAnswer) {
		t.Fatalf("Admit: %v, want ErrNoAnswer", err)
	}
	_ = dev.Server().Close()
	for i := 0; ; i++ {
		start := time.Now()
		err := c.Admit(deadlineCtx(t))
		if errors.Is(err, sledclient.ErrNoAnswer) && i < 1000 {
			continue
		}
		if d := time.Since(start); d > soon {
			t.Errorf("retry %d: %v after %v, want about %v", i, err, d.Round(time.Millisecond), shortCtx)
		}
		wantCutOff(t, "retry", err, context.DeadlineExceeded)
		break
	}
	// Not terminal: the next call tries again, and waits the send's own limit.
	start := time.Now()
	err := c.Admit(context.Background())
	if d := time.Since(start); d < soon || !errors.Is(err, v1.ErrSendQueueFull) || errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("retry after the cut-off one: %v after %v, want ErrSendQueueFull alone after about 2 s", err, d.Round(time.Millisecond))
	}
}

// Claim 7: a longer context changes nothing: ErrSendQueueFull at SendBlockedMS.
func TestIssue10LongerContextKeepsTheSendLimit(t *testing.T) {
	t.Parallel()
	c, _, release := stalledClient(t, sledclient.Options{})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	start := time.Now()
	err := c.Send(ctx, markedKind, nil, false)
	d := time.Since(start)
	if !errors.Is(err, v1.ErrSendQueueFull) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want ErrSendQueueFull alone", err)
	}
	if limit := v1.SendBlockedMS * time.Millisecond; d < limit-200*time.Millisecond || d > limit+time.Second {
		t.Errorf("returned after %v, want about %v", d.Round(time.Millisecond), limit)
	}
	release()
	pingAfter(t, c)
}
