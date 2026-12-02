// Copyright (c) 2025-2026 BlackShield LDA
// SPDX-License-Identifier: Apache-2.0

package v1

import (
	"bytes"
	"net/netip"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/curve25519"
)

// A wiped Device answers nothing and admits nobody: its keys are all zero, so that a
// peer without the PSK knows them.

var wipedSrc = netip.MustParseAddrPort("192.168.4.2:5000")

// wipedFINISH is the FINISH, with epoch_tag tag, of a peer that knows no key but those
// of a wiped device.
func wipedFINISH(d *Device, tag []byte) []byte {
	zero32 := make([]byte, 32)
	nonce := bytes.Repeat([]byte{0xAB}, 24)
	ec, _ := curve25519.X25519(bytes.Repeat([]byte{7}, 32), curve25519.Basepoint)
	cookie := Cookie(zero32, tag, Canonicalize(wipedSrc.Addr(), wipedSrc.Port()), nonce)
	context := Context(nonce, tag, cookie, d.admissionEpoch, d.DeviceID)
	return EncodeFINISH(nonce, tag, cookie, d.admissionEpoch, ec, ClientTag(zero32, context, ec))
}

func pendingUsed(d *Device) (n int) {
	d.rec.Lock()
	defer d.rec.Unlock()
	for i := range d.pending {
		if d.pending[i].used {
			n++
		}
	}
	return n
}

func TestHandleINITOnAWipedDevice(t *testing.T) {
	d, id := testDevice()
	nonce := bytes.Repeat([]byte{0xAB}, 24)
	genuine := validINIT(d.kReq, nonce, id)
	if d.HandleINIT(genuine, wipedSrc, 8000) == nil {
		t.Fatal("setup: a valid INIT is dropped")
	}
	d.Wipe()
	d.Wipe()
	for _, now := range []uint64{8000, 8000 + CookieEpochMS, 8000 + 5*CookieEpochMS} {
		if d.HandleINIT(validINIT(make([]byte, 32), nonce, id), wipedSrc, now) != nil {
			t.Errorf("at %d: a RETRY for an INIT under the key of a wiped device", now)
		}
		if d.HandleINIT(genuine, wipedSrc, now) != nil {
			t.Errorf("at %d: a RETRY for an INIT from before the wipe", now)
		}
		d.Tick(now)
	}
}

func TestHandleFINISHOnAWipedDevice(t *testing.T) {
	d, id := testDevice()
	nonce := bytes.Repeat([]byte{0xAB}, 24)
	retry := d.HandleINIT(validINIT(d.kReq, nonce, id), wipedSrc, 8000)
	genuine, _, _ := clientFINISH(id, nonce, bytes.Repeat([]byte{7}, 32), retry)
	if d.HandleFINISH(genuine, wipedSrc, 8000) == nil {
		t.Fatal("setup: a valid FINISH is dropped")
	}
	d.Wipe()
	d.SetRandSource(func([]byte) { t.Error("a wiped device goes as far as the key agreement") })
	epoch := append([]byte(nil), d.admissionEpoch...)
	for _, c := range []struct {
		what string
		now  uint64
		fin  []byte
	}{
		{"under the keys of a wiped device", 8000, wipedFINISH(d, make([]byte, 8))},
		{"under the keys of a wiped device, an epoch later", 8000 + CookieEpochMS,
			wipedFINISH(d, EpochTag(make([]byte, 32), be4(uint32((8000+CookieEpochMS)/CookieEpochMS))))},
		{"sent again", 8000, genuine},
	} {
		if d.HandleFINISH(c.fin, wipedSrc, c.now) != nil {
			t.Errorf("an ADMIT for a FINISH %s", c.what)
		}
	}
	if n := pendingUsed(d); n != 0 {
		t.Errorf("%d pending records on a wiped device", n)
	}
	if !bytes.Equal(d.admissionEpoch, epoch) {
		t.Error("a wiped device has advanced its admission_epoch")
	}
}

// A wipe between the checks of a FINISH and its commit: nothing is admitted.
func TestWipeDuringHandleFINISH(t *testing.T) {
	d, id := testDevice()
	nonce := bytes.Repeat([]byte{0xAB}, 24)
	retry := d.HandleINIT(validINIT(d.kReq, nonce, id), wipedSrc, 8000)
	fin, _, _ := clientFINISH(id, nonce, bytes.Repeat([]byte{7}, 32), retry)
	d.SetRandSource(func(b []byte) { d.Wipe(); fixedRand(0x42)(b) })
	if d.HandleFINISH(fin, wipedSrc, 8000) != nil {
		t.Error("an ADMIT from a device wiped meanwhile")
	}
	if n := pendingUsed(d); n != 0 {
		t.Errorf("%d pending records on a wiped device", n)
	}
	if !deviceWiped(d) {
		t.Error("the device is not wiped")
	}
}

func TestDeviceKeysWipe(t *testing.T) {
	d, _ := testDevice()
	d.rec.Lock()
	k := d.keysLocked()
	d.rec.Unlock()
	k.wipe()
	for _, b := range [][]byte{k.kDev, k.kReq, k.kResp, k.cookieSecret} {
		if len(b) != 32 || !allZero(b) {
			t.Errorf("a copy of %d octets is left in place", len(b))
		}
	}
	if deviceWiped(d) {
		t.Error("the device's own keys are wiped with the copy")
	}
}

// admissionCase is a device, and an INIT and a FINISH that it takes at 8000.
type admissionCase struct {
	*Device
	init, fin []byte
}

func newAdmissionCase(t *testing.T) admissionCase {
	t.Helper()
	d, id := testDevice()
	nonce := bytes.Repeat([]byte{0xAB}, 24)
	init := validINIT(d.kReq, nonce, id)
	retry := d.HandleINIT(init, wipedSrc, 8000)
	if retry == nil {
		t.Fatal("setup: a valid INIT is dropped")
	}
	fin, _, _ := clientFINISH(id, nonce, bytes.Repeat([]byte{7}, 32), retry)
	return admissionCase{d, init, fin}
}

// A wipe between two copies of the keys, or after the last, yields no reply.
func TestWipeBetweenTheKeyCopies(t *testing.T) {
	for at := 1; at <= 2; at++ {
		c := newAdmissionCase(t)
		n := 0
		c.testHookKeys = func(...[]byte) {
			if n++; n == at {
				c.Wipe()
			}
		}
		if c.HandleINIT(c.init, wipedSrc, 8000) != nil {
			t.Errorf("a RETRY from a device wiped after copy %d", at)
		}
		if n != 2 {
			t.Fatalf("HandleINIT copied keys %d times, want 2", n)
		}
		c = newAdmissionCase(t)
		n = 0
		c.testHookKeys = func(...[]byte) {
			if n++; n == at {
				c.Wipe()
			}
		}
		if c.HandleFINISH(c.fin, wipedSrc, 8000) != nil {
			t.Errorf("an ADMIT from a device wiped after copy %d", at)
		}
		if used := pendingUsed(c.Device); n < at || used != 0 {
			t.Errorf("%d copies, %d pending records on a wiped device", n, used)
		}
	}
}

// Whatever a handler's outcome, its copies of the keys are zero when it returns, and
// so are the session keys of a FINISH that it does not admit.
func TestHandlersZeroTheirKeys(t *testing.T) {
	for _, c := range []struct {
		what     string
		finish   bool
		prepare  func(a admissionCase)
		reply    bool
		copies   int  // calls of the hook
		sessions bool // the last of them has session keys, which stay
	}{
		{"INIT answered", false, func(admissionCase) {}, true, 2, false},
		{"INIT with a wrong MAC", false, func(a admissionCase) { a.init[57] ^= 1 }, false, 1, false},
		{"FINISH admitted", true, func(admissionCase) {}, true, 2, true},
		{"FINISH with a wrong cookie", true, func(a admissionCase) {
			a.cookieSecret[0] ^= 1
		}, false, 1, false},
		{"FINISH whose admission_epoch is taken meanwhile", true, func(a admissionCase) {
			a.SetRandSource(func(b []byte) { a.admissionEpoch[7] ^= 1; fixedRand(0x42)(b) })
		}, false, 2, false},
		{"FINISH at the end of the admission_epoch range", true, nil, false, 2, false},
		{"FINISH on a device wiped meanwhile", true, func(a admissionCase) {
			a.SetRandSource(func(b []byte) { a.Wipe(); fixedRand(0x42)(b) })
		}, false, 2, false},
	} {
		a := newAdmissionCase(t)
		if c.prepare != nil {
			c.prepare(a)
		} else {
			copy(a.admissionEpoch, []byte{0, 255, 255, 255, 255, 255, 255, 255})
			nonce := bytes.Repeat([]byte{0xAB}, 24)
			a.fin, _, _ = clientFINISH(a.DeviceID, nonce, bytes.Repeat([]byte{7}, 32), a.HandleINIT(a.init, wipedSrc, 8000))
		}
		var got [][][]byte
		a.testHookKeys = func(b ...[]byte) {
			for _, k := range b {
				if len(k) != 32 || allZero(k) {
					t.Errorf("%s: setup: a copy of %d octets, zero %v", c.what, len(k), allZero(k))
				}
			}
			got = append(got, b)
		}
		var reply []byte
		if c.finish {
			reply = a.HandleFINISH(a.fin, wipedSrc, 8000)
		} else {
			reply = a.HandleINIT(a.init, wipedSrc, 8000)
		}
		if (reply != nil) != c.reply || len(got) != c.copies {
			t.Fatalf("%s: setup: reply %v, %d copies", c.what, reply != nil, len(got))
		}
		if c.sessions {
			got = got[:len(got)-1]
		}
		for i, ks := range got {
			for j, k := range ks {
				if !allZero(k) {
					t.Errorf("%s: key %d of copy %d is left in place", c.what, j, i)
				}
			}
		}
	}
}

// Wipe while the handlers run: what they return is under the device's own keys, and
// nothing is left of it. The race detector sees the rest.
func TestWipeRacesTheHandlers(t *testing.T) {
	rounds := 300
	if testing.Short() {
		rounds = 30
	}
	for r := range rounds {
		d, id := testDevice()
		nonce := bytes.Repeat([]byte{0xAB}, 24)
		init := validINIT(d.kReq, nonce, id)
		retry := d.HandleINIT(init, wipedSrc, 8000)
		fin, _, _ := clientFINISH(id, nonce, bytes.Repeat([]byte{7}, 32), retry)
		kResp := append([]byte(nil), d.kResp...)
		cs := Canonicalize(wipedSrc.Addr(), wipedSrc.Port())
		var wg sync.WaitGroup
		for i := range 3 {
			now := uint64(8000)
			if i == 2 {
				now += CookieEpochMS // not the cached tag's epoch
			}
			wg.Go(func() {
				for {
					b := d.HandleINIT(init, wipedSrc, now)
					if b == nil {
						return
					}
					f, err := DecodeRETRY(b)
					if err != nil || allZero(f.EpochTag) || !bytes.Equal(f.RetryMAC,
						RetryMAC(kResp, nonce, f.EpochTag, f.Cookie, f.AdmissionEpoch, id, cs)) {
						t.Error("a RETRY that mixes the device's keys with a wiped device's")
						return
					}
				}
			})
		}
		wg.Go(func() { d.HandleFINISH(fin, wipedSrc, 8000) })
		time.Sleep(time.Duration(r%30) * 10 * time.Microsecond)
		d.Wipe()
		if d.HandleINIT(validINIT(make([]byte, 32), nonce, id), wipedSrc, 8000) != nil {
			t.Error("a RETRY from a wiped device")
		}
		wg.Wait()
		if n := pendingUsed(d); n != 0 {
			t.Fatalf("%d pending records on a wiped device", n)
		}
	}
}

// Serve on a Device that its owner has wiped: nothing is sent.
func TestServeOnAWipedDevice(t *testing.T) {
	srv, y := newYieldServer(t)
	done := serveDone(srv)
	y.feed <- initOf(srv, 1)
	waitFor(t, "an answer", func() bool { return y.count() == 1 })
	srv.dev.Wipe()
	bad := validINIT(make([]byte, 32), bytes.Repeat([]byte{2}, 24), srv.dev.DeviceID)
	fin := wipedFINISH(srv.dev, EpochTag(make([]byte, 32), be4(uint32(srv.nowMS()/CookieEpochMS))))
	for _, b := range [][]byte{bad, fin, wipedFINISH(srv.dev, make([]byte, 8)), nil} { // nil: the one before it is handled
		y.feed <- b
	}
	if err := srv.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
	select {
	case y.feed <- nil: // ends the read in progress
	case <-done: // the nil before it was read after Close
	}
	returnsWithin(t, 2*time.Second, "Serve", func() { <-done })
	if n := y.count(); n != 1 {
		t.Errorf("%d datagrams sent by a wiped device", n-1)
	}
	if n := pendingUsed(srv.dev); n != 0 {
		t.Errorf("%d pending records on a wiped device", n)
	}
}
