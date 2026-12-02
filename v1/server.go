// Copyright (c) 2025-2026 BlackShield LDA
// SPDX-License-Identifier: Apache-2.0

package v1

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"

	kcp "github.com/xtaci/kcp-go/v5"
)

// This file is the device/server (§6, §8.5): a
// device-owned master read loop that owns the real UDP socket and does all §5
// demux, plus §8.5 promotion as a kcp-go session swap. Promotion internals differ
// from the C device's raw-ikcp model (kcp-go owns its own flush/goroutine/mutex),
// but the protocol invariants are the same and interoperate with the C side.
//
// All promotion and demux runs in the master loop goroutine, serialised by mu
// (the kcp_lock role). kcp-go's sender workers, a pool shared by every session of
// the process, only call the shim's WriteTo, which, like
// the goroutine that writes its queue to the socket, touches per-session state
// under the shim's own locks.

const internalMTU = WireMTU - EnvelopeLen // 1380 (§8.4)

// KCPTuning is the KCP transport tuning (§8.4/§11). DefaultKCPTuning is the spec's
// §11 recommendation (rcv_wnd 8), sized so two worst-case sessions fit an ESP32.
// Raise RcvWnd, at the end that receives, for a streaming data plane; the two ends
// need not match (transport 13 item 4). See tuning.md.
type KCPTuning struct {
	SndWnd, RcvWnd                int
	NoDelay, Interval, Resend, NC int
}

// DefaultKCPTuning is the Tuning that NewClient and NewServer start with.
var DefaultKCPTuning = KCPTuning{SndWnd: 32, RcvWnd: 8, NoDelay: 1, Interval: 20, Resend: 2, NC: 1}

// clampSendWindow sizes the send window from §9.5's byte cap. It bounds how many
// segments small writes can hold; the octets are bounded by the session's
// sendLedger, because kcp-go admits a Write whenever WaitSnd < snd_wnd and then
// queues the WHOLE buffer. Both roles use this: Client.sendWindowSegments is the
// same computation.
func clampSendWindow(t KCPTuning, sendQueueMax int) KCPTuning {
	q := sendQueueMax
	if q <= 0 {
		q = SendQueueMaxDefault
	}
	w := q / WireMTU
	if w < 1 {
		w = 1
	}
	if t.SndWnd > w {
		t.SndWnd = w
	}
	return t
}

func applyTuning(s *kcp.UDPSession, t KCPTuning) {
	// Message-layer §1.1: "KCP MUST run in stream mode (stream = 1) on both
	// peers." A message of that layer is length-prefixed and may span many
	// MTU-sized KCP items, and a message-mode sender is not interoperable with a
	// bounded firmware receive buffer that reads exact byte counts. The C device
	// sets kcp->stream = 1; without this, Go and C disagree the moment a message
	// exceeds one segment — and only then, which is why every single-segment
	// test passed while an 8 KiB message to the C device vanished.
	//
	// kcp-go marks SetStreamMode deprecated but offers no replacement; it is the
	// only way to set stream = 1.
	s.SetStreamMode(true) //lint:ignore SA1019 no replacement exists; stream mode is mandatory (§1.1)
	s.SetMtu(internalMTU)
	s.SetNoDelay(t.NoDelay, t.Interval, t.Resend, t.NC)
	s.SetWindowSize(t.SndWnd, t.RcvWnd)
}

// WireMTU is WIRE_MTU (§2, default).
const WireMTU = 1400

// deadLinkXmit is the dead-link threshold of a Server's sessions, local by transport 13
// item 4: the transmissions of one segment, the first included, after which the session
// quiesces. It is libshieldnet's SN_KCP_DEAD_LINK. kcp-go waits longer before each one
// than before the last, and does not bound that: at the default tuning, where it is half
// the RTO longer, 96 take about 70 s at an RTO of 30 ms and about 465 s at 200 ms.
const deadLinkXmit = 96

// envelopeLenOK is transport 5.7's length rule for an envelope datagram:
// KCP_OVERHEAD + ENVELOPE_LEN <= n <= WIRE_MTU.
func envelopeLenOK(n int) bool { return n >= KcpOverhead+EnvelopeLen && n <= WireMTU }

type serverSession struct {
	conn *kcp.UDPSession
	shim *sessionConn

	// §8.5(a)4 names four keys, and all four are installed here. kc2s/ks2c seal
	// and open the envelope; kC2S/kS2C key the application message layer inside
	// the KCP stream (§13; spec/message-layer.md). An earlier version copied
	// only the envelope pair, so a promoted session could never open an app-layer
	// frame — the transport came up into a session whose application keys had
	// already been wiped with the pending record.
	kc2s   []byte // k_kcp_c2s — inbound envelope open key
	kC2S   []byte // k_c2s — inbound app-layer key
	kS2C   []byte // k_s2c — outbound app-layer key
	tuple  []byte
	gen    uint32
	convID uint32
	gone   chan struct{} // set by DropPrimary, closed once it has retired the session
	app    appPeer       // §6.2 MessageNum counters for the message layer
	window replayWindow
}

// Server is a responder over kcp-go. It admits clients (§6) and promotes the
// first PUSH into a primary session (§8.5).
//
// A session whose client does not acknowledge quiesces (transport 12.4): once a segment
// has been transmitted deadLinkXmit (96) times the server sends nothing on it, and what
// is written to it waits, as far as the send queue takes it. The session is kept, and any
// datagram accepted for it resumes it: KCP starts sending what waits at its next update, 20 ms by
// default. A client that only listens sends none, and nothing in the protocol makes it.
// Until the session quiesces, what is unacknowledged is sent at kcp-go's timers, ever more
// rarely, whether the client speaks or not.
type Server struct {
	dev  *Device
	real net.PacketConn
	base time.Time

	// The primary and the promotion generation are record state, so they are
	// guarded by §10.1's rec_lock, which lives on Device (see device.go). Server
	// has no mutex of its own: two mutexes over one invariant is how the pending
	// table and the primary came to be mutated from different critical sections.
	primary *serverSession
	// retiring is the session a DropPrimary is flushing. A promotion does not wait
	// for it: it wipes it.
	retiring  *serverSession
	promoGen  uint32
	closed    chan struct{}
	closeOnce sync.Once
	v6Socket  bool // see addrPort: decides the §4.3 mapped-address rule
	// serving is set (under rec) when Serve starts. The Serve goroutine is the
	// only caller of the handlers, and none may be in flight at the wipe, so
	// it wipes the device itself once its loop has ended; Close wipes only if
	// Serve had not started when closed was closed, after which none starts.
	serving bool

	// §9.5/§13 bounds; zero means the default. See Client's fields.
	SendQueueMax  int
	MaxMsgPayload int
	Tuning        KCPTuning
	skipSrcCheck  bool // test-only: bypass §4.3 so loopback works

	// sockClosed is closed once Close has closed the socket, or the socket's
	// Close has panicked. Serve, waiting between failed reads, ends on it and not
	// on closed, so that its own Close does not close the socket before the
	// caller's has.
	sockClosed     chan struct{}
	sockClosedOnce sync.Once

	// MidFrameBudgetMS bounds how long a message may stay partly read (message
	// layer 8 item 2), measured from the arrival of its first octet. Once it has
	// passed, the read returns ErrDesync ("partial message") instead of waiting
	// or reporting a timeout. Zero or negative means MidFrameBudgetMSDefault
	// (10 000). It must exceed the time to receive a MaxMsgPayload-sized message
	// on the slowest link the deployment supports. Time the caller spends not
	// reading counts against it: a frame left staged by a read deadline and
	// resumed after the budget has passed is ErrDesync. Like every ErrDesync
	// from RecvAppNumGen, it ends the session: the primary is dropped.
	MidFrameBudgetMS int
}

// NewServer wraps a Device and a bound UDP socket. The caller supplies the socket
// (so tests can use loopback) and the Device (with its keys and pending table).
//
// A socket may report addresses of a type of its own whose String is ip:port, the
// IP not an IPv4-mapped one. It is written to with the address it reported, while
// Primary().RemoteAddr() is always a *net.UDPAddr.
//
// The socket must be bound to a single interface (transport 7.3); NewServer
// does not check it. The Device must have been built with that interface's
// prefixes and with fresh start-up secrets (see NewDeviceFromKDev).
func NewServer(dev *Device, conn net.PacketConn) *Server {
	s := &Server{
		dev: dev, real: conn, base: time.Now(),
		closed:     make(chan struct{}),
		sockClosed: make(chan struct{}),
		v6Socket:   isV6Socket(conn),
		Tuning:     DefaultKCPTuning,
	}
	// §4.4's cookie epoch is only meaningful against the clock that advances it,
	// and Serve advances it from s.base (see nowMS), not from the wall clock. A
	// device seeded with time.Now().UnixMilli() — the natural thing for an
	// embedder to pass, and what examples/server does — therefore starts thousands
	// of epochs ahead of the first tick, so rollEpochLocked takes neither its
	// "same epoch" nor its "+1" branch and discards the boot tag with
	// prevEpochTag = nil. Every FINISH whose RETRY was minted before that tick
	// then fails step 3a. Re-seed here so the boot tag is the one the first tick
	// shifts, whatever clock the caller used to build the Device.
	dev.RollEpoch(s.nowMS())
	setPMTUProbe(conn)
	return s
}

func (s *Server) nowMS() uint64 { return uint64(time.Since(s.base).Milliseconds()) }

// Primary returns the current established kcp session, or nil. A write on it
// bypasses the message layer and SendQueueMax, which then does not bound exactly
// what is sent behind it either until it has been acknowledged. Between a message
// read and this call the primary may have changed: a write on it can reach another
// controller than the one that sent the message, which SendAppGen never does.
func (s *Server) Primary() *kcp.UDPSession {
	s.dev.rec.Lock()
	defer s.dev.rec.Unlock()
	if s.primary == nil {
		return nil
	}
	return s.primary.conn
}

// TickIntervalMS is how often Serve runs the §9.2 maintenance pass. It must be
// well below COOKIE_EPOCH_MS so the epoch actually rolls, and below
// PENDING_TTL_MS so expired records are reaped rather than merely detected.
const TickIntervalMS = 500

const (
	// maxUDPPayload is at least the largest UDP payload, so that no datagram is
	// too large for the read: on Windows that is a read error (WSAEMSGSIZE).
	maxUDPPayload = 65535

	readBackoffMin = time.Millisecond
	readBackoffMax = 100 * time.Millisecond
)

// Serve runs the master read loop until the socket closes or Close is called,
// and starts the §9.2 maintenance tick. It blocks; run it in its own goroutine.
//
// Any other read error is skipped, a passed read deadline included. The socket
// has closed when a read fails with net.ErrClosed; for a net.PacketConn that
// reports it with another error, call Close.
//
// Called during or after Close, it returns at once and handles nothing; Close may
// still have the socket to close and the device to wipe. Called while another Serve
// of the Server runs, it returns at once too, and that one goes on.
func (s *Server) Serve() {
	s.dev.rec.Lock()
	select {
	case <-s.closed: // Close, which may be running, wipes the device
		s.dev.rec.Unlock()
		return
	default:
	}
	if s.serving { // the handlers are one goroutine's, see serving
		s.dev.rec.Unlock()
		return
	}
	s.serving = true
	s.dev.rec.Unlock()
	// Runs last: no handler can be in flight once the read loop has returned.
	defer s.dev.Wipe()
	go s.tickLoop() // §9.2 maintenance (M1)
	// tickLoop exits only on s.closed, so a Serve that returns on a closed socket
	// without it would leave the tick firing every 500 ms for the life of the
	// process, pinning the Server, the Device and its keys. Close is idempotent
	// (closeOnce), so an embedder calling it as well is fine.
	defer s.Close()
	buf := make([]byte, maxUDPPayload)
	var backoff time.Duration // before the retry of a failed read; none for the first
	for {
		n, addr, err := s.real.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			select {
			case <-s.sockClosed:
				return
			case <-time.After(backoff):
			}
			backoff = min(max(2*backoff, readBackoffMin), readBackoffMax)
			continue
		}
		backoff = 0
		select {
		case <-s.closed: // a datagram of a socket that still yields some
			<-s.sockClosed // as above: the caller's Close closes the socket
			return
		default:
		}
		if n > WireMTU {
			continue // longer than any valid datagram (transport 5): not copied
		}
		s.handlePacket(append([]byte(nil), buf[:n]...), addr)
	}
}

// isV6Socket reports whether the listening socket can deliver GENUINE IPv6
// sources — the only case in which §4.3's ::ffff:0:0/96 rejection should fire.
//
// LocalAddr cannot answer this. Go's wildcard bind returns an AF_INET6
// dual-stack socket whose LocalAddr is "::" even for ListenPacket("udp",
// "0.0.0.0:0"), and on such a socket an ordinary IPv4 peer arrives as
// ::ffff:a.b.c.d. Treating that as a genuine v6 source rejects every IPv4
// controller, permanently and silently (§9.3 forbids a signal) — the exact
// failure §4.3's rationale warns about. Only IPV6_V6ONLY separates the two.
//
// Anything indeterminate returns false, i.e. v4 semantics: unmap and accept.
// That direction fails OPEN by design. Over-rejecting costs every controller;
// under-rejecting costs only the mapped-source case, which needs an attacker
// able to emit a genuine v6 datagram carrying a v4-mapped source address.
func isV6Socket(c net.PacketConn) bool {
	ua, ok := c.LocalAddr().(*net.UDPAddr)
	if !ok {
		return false
	}
	a, ok := netip.AddrFromSlice(ua.IP)
	if !ok || !a.Is6() || a.Is4In6() {
		return false // not AF_INET6 at all
	}
	sc, ok := c.(syscall.Conn)
	if !ok {
		return false
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return false
	}
	v6only := false
	if err := raw.Control(func(fd uintptr) {
		if v, gerr := getsockoptV6Only(fd); gerr == nil {
			v6only = v != 0
		}
	}); err != nil {
		return false
	}
	return v6only
}

// tickLoop runs the device's §9.2 maintenance pass until Close.
func (s *Server) tickLoop() {
	t := time.NewTicker(TickIntervalMS * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-s.closed:
			return
		case <-t.C:
			s.dev.Tick(s.nowMS()) // takes rec itself (§10.1)
		}
	}
}

// DropPrimary retires the current primary, leaving the server listening. It
// reports whether there was one to retire.
//
// A stream that has desynchronised MUST be closed (message layer 8), because
// every later read parses payload bytes as a frame header and the misalignment
// is permanent; RecvAppNumGen now does that itself with DropPrimaryIf. Unlike
// Close, dropping the primary keeps the socket, so the re-admission that is
// supposed to follow can happen.
//
// It waits for the socket to take what the session has sent, for at most 200 ms, or
// until a promotion. It does not wait for an acknowledgement: what has not been
// acknowledged may be lost, in whole or in part.
//
// The device is left with no session; the next §8.5(a)-conforming first PUSH
// promotes a new one.
func (s *Server) DropPrimary() bool {
	return s.dropPrimary(func(*serverSession) bool { return true }, flushTimeout)
}

// PrimaryGen reports the current primary's promotion generation, and whether
// there is a primary. Generations are never reused (§8.5).
func (s *Server) PrimaryGen() (uint32, bool) {
	s.dev.rec.Lock()
	defer s.dev.rec.Unlock()
	if s.primary == nil {
		return 0, false
	}
	return s.primary.gen, true
}

// DropPrimaryIf retires the primary only if it is still generation gen, and
// reports whether it did (C: sn_device_end_primary(d, gen)). Use it to end the
// session a read or write failed on: by the time the caller reacts, a
// re-admission may have promoted a new session, and DropPrimary would kill
// that one instead. RecvAppNumGen returns the generation a message came from. It
// waits as DropPrimary does.
func (s *Server) DropPrimaryIf(gen uint32) bool {
	return s.dropPrimary(func(p *serverSession) bool { return p.gen == gen }, flushTimeout)
}

// dropPrimary retires the primary if it matches, flushing it for at most flush.
func (s *Server) dropPrimary(match func(*serverSession) bool, flush time.Duration) bool {
	s.dev.rec.Lock()
	p := s.primary
	if p != nil && !match(p) {
		p = nil
	}
	if p != nil {
		zero(p.kc2s)
		zero(p.kC2S)
		zero(p.kS2C)
		s.primary = nil
		p.gone = make(chan struct{})
		s.retiring = p
	}
	s.dev.rec.Unlock()
	if p == nil {
		return false
	}
	// §10.1/§10.3: kcp-go's Close takes the session mutex and waits for its sender
	// to finish a pass; it discards what was not sent. It must not run under
	// rec_lock, so it happens here, after the release.
	retireSession(p, flush)
	s.dev.rec.Lock()
	if s.retiring == p {
		s.retiring = nil
	}
	s.dev.rec.Unlock()
	close(p.gone)
	return true
}

// retireSession closes a session that is no longer the primary and wipes its seal
// key. Until then, and for at most flush, it waits for the socket to take what KCP
// had sent; 0 is for a session whose key is wiped already, or that nobody reads.
func retireSession(p *serverSession, flush time.Duration) {
	p.conn.Close()
	p.shim.Close()
	p.shim.flush(flush)
	p.shim.wipe()
}

// retired reports whether p is no longer the primary.
func (s *Server) retired(p *serverSession) bool {
	s.dev.rec.Lock()
	defer s.dev.rec.Unlock()
	return s.primary != p
}

// ended reports whether err, of a read or write on p, is the end of p: p is no
// longer the primary, or the mid-frame watchdog (watchedRead) has closed it, and
// the DropPrimaryIf for the desync is to come.
func (s *Server) ended(p *serverSession, err error) bool {
	return errors.Is(err, io.ErrClosedPipe) || s.retired(p)
}

// Close stops the server and retires the primary, as DropPrimary does, and after
// the same wait. The device's keys are wiped when Serve's loop exits, or here if
// Serve had not started when Close was called: a Serve that starts during or after
// Close does not wipe them, and may return before they are wiped. The Device must
// not be reused afterwards.
func (s *Server) Close() error {
	s.closeOnce.Do(func() { close(s.closed) }) // H3: Close is idempotent
	s.DropPrimary()
	s.dev.rec.Lock()
	p := s.retiring
	s.dev.rec.Unlock()
	if p != nil {
		<-p.gone // a DropPrimary still flushing needs the socket
	}
	defer s.sockClosedOnce.Do(func() { close(s.sockClosed) }) // also if the socket's Close panics
	err := s.real.Close()
	s.dev.rec.Lock()
	serving := s.serving
	s.dev.rec.Unlock()
	if !serving {
		s.dev.Wipe()
	}
	return err
}

func addrPort(addr net.Addr, v6Socket bool) netip.AddrPort {
	if ua, ok := addr.(*net.UDPAddr); ok {
		a, _ := netip.AddrFromSlice(ua.IP)
		// §4.3: "the test is applied to the received source address in its own
		// family, before canonicalisation." Whether a v4-mapped address is a
		// genuine IPv6 source (which §4.3 rejects, because it would canonicalise
		// onto the same tuple as a real IPv4 peer) or merely Go's 16-octet
		// representation of an IPv4 peer is NOT visible from the address — Go's
		// own net.IPv4() produces the mapped form. Only the socket family
		// distinguishes them, so unmap on a v4 socket and preserve the mapping on
		// a v6 one, where source.go's ::ffff:0:0/96 rule then applies.
		if !v6Socket {
			return netip.AddrPortFrom(a.Unmap(), uint16(ua.Port))
		}
		return netip.AddrPortFrom(a, uint16(ua.Port))
	}
	ap, _ := netip.ParseAddrPort(addr.String())
	return netip.AddrPortFrom(ap.Addr().WithZone(""), ap.Port()) // as for a *net.UDPAddr
}

// udpAddr is addr as a *net.UDPAddr, its zone included: itself if it is one.
func udpAddr(addr net.Addr) *net.UDPAddr {
	if ua, ok := addr.(*net.UDPAddr); ok {
		return ua
	}
	ap, _ := netip.ParseAddrPort(addr.String())
	return net.UDPAddrFromAddrPort(ap)
}

// handlePacket runs §5 demux and dispatches. Exposed (unexported) for direct test
// drive as well as the Serve loop.
func (s *Server) handlePacket(datagram []byte, addr net.Addr) {
	ap := addrPort(addr, s.v6Socket)
	class := Classify(RoleDevice, ap.Addr(), s.dev.local, datagram)
	if s.skipSrcCheck {
		class = classifyDatagram(RoleDevice, datagram)
	}
	switch class {
	case ClassINIT:
		// Classify above applied §4.3 (or the test bypassed it on purpose).
		if retry := s.dev.handleINIT(datagram, ap, s.nowMS()); retry != nil {
			s.real.WriteTo(retry, addr)
		}
	case ClassFINISH:
		if admit := s.dev.handleFINISH(datagram, ap, s.nowMS()); admit != nil {
			s.real.WriteTo(admit, addr)
		}
	case ClassEnvelope:
		s.handleEnvelope(datagram, addr, ap)
	default:
		// dropped
	}
}

// tryOpen attempts one §8.1 candidate without marking: reconstruct against hwm,
// range-check, AEAD open. Returns (plaintext, seqFull, ok).
func tryOpen(key []byte, datagram []byte, hwm uint64) ([]byte, uint64, bool) {
	if len(datagram) < KcpOverhead+EnvelopeLen { // §3.6/§7.5; see replayWindow.open
		return nil, 0, false
	}
	seqWire := binary.BigEndian.Uint32(datagram[len(datagram)-EnvelopeLen : len(datagram)-16])
	cand := Reconstruct(seqWire, hwm)
	if !inRange(cand, hwm) {
		return nil, 0, false
	}
	pt, err := Open(key, true, uint64(cand), datagram) // c2s
	if err != nil {
		return nil, 0, false
	}
	return pt, uint64(cand), true
}

func convOf(kcpBytes []byte) uint32 {
	if len(kcpBytes) < 4 {
		return 0
	}
	return binary.LittleEndian.Uint32(kcpBytes[:4])
}

// envCandidate is one §8.1 open candidate: the primary, or a pending record.
type envCandidate struct {
	primary bool
	idx     int // pending slot when !primary
	key     []byte
	hwm     uint64
	gen     uint32
}

func (s *Server) handleEnvelope(datagram []byte, addr net.Addr, ap netip.AddrPort) {
	if !envelopeLenOK(len(datagram)) {
		return
	}
	tuple := Canonicalize(ap.Addr(), ap.Port())
	now32 := uint32(s.nowMS())

	// §10.3: no verification of an UNAUTHENTICATED datagram — its AEAD open
	// included — may run under either lock; that is what stops a flood from
	// holding one. The lock is taken only to look the tuple up and copy each
	// candidate's key and high-water mark out, released for the opens, then
	// re-acquired to commit against a re-checked generation (§8.1 step 3, §8.6).
	//
	// BOTH candidates are collected here, in §8.1 step 2's order — primary before
	// pending — because step 3 requires falling through on failure: "a datagram
	// from a client re-admitting on the tuple its old session still holds fails
	// under the primary's keys and must still reach the pending record, or
	// promotion becomes impossible." §9.5 never destroys a session for
	// inactivity, so the stale primary is removed only BY a promotion; stopping
	// at the primary poisons that tuple until the client changes source port or
	// the device reboots.
	var cands []envCandidate
	s.dev.rec.Lock()
	select {
	case <-s.closed:
		s.dev.rec.Unlock()
		return
	default:
	}
	if s.primary != nil && bytes.Equal(s.primary.tuple, tuple) {
		cands = append(cands, envCandidate{
			primary: true,
			key:     append([]byte(nil), s.primary.kc2s...),
			hwm:     s.primary.window.hwm,
			gen:     s.primary.gen,
		})
	}
	if pi := s.dev.findPending(tuple); pi >= 0 && int32(s.dev.pending[pi].expiry-now32) > 0 {
		cands = append(cands, envCandidate{
			idx: pi,
			key: append([]byte(nil), s.dev.pending[pi].keys.KKcpC2S...),
			hwm: s.dev.pending[pi].c2sWindow.hwm,
			gen: s.dev.pending[pi].generation,
		})
	}
	s.dev.rec.Unlock()

	// §10.1: every copied key is wiped on EVERY exit. A deferred sweep rather
	// than a per-iteration wipe, because a successful open returns early and
	// would otherwise leave the untried candidate's key copy live on the heap —
	// one leaked copy per datagram whenever a pending record shares the tuple
	// with the primary, which is exactly the re-admission case.
	defer func() {
		for _, cand := range cands {
			zero(cand.key)
		}
	}()
	for _, cand := range cands {
		pt, seq, ok := tryOpen(cand.key, datagram, cand.hwm) // UNLOCKED (§10.3)
		if !ok {
			continue // §8.1 step 3: try the next candidate
		}
		s.commitEnvelope(cand, tuple, seq, pt, addr)
		return
	}
}

// commitEnvelope re-acquires rec and applies a datagram that opened under cand,
// re-validating that the candidate is still the one that was snapshotted.
func (s *Server) commitEnvelope(cand envCandidate, tuple []byte, seq uint64, pt []byte, addr net.Addr) {
	// §10.1: rec_lock permits "nothing that can block, ever", and §10.3 forbids
	// holding it across kcp_lock. Retiring a primary means kcp-go's Close, which
	// takes that session's mutex and waits for its sender — so it is registered
	// here and run once rec is released. Defers are LIFO: this one is registered
	// first, so it runs LAST, after the Unlock below.
	var after []func()
	defer func() {
		for _, f := range after {
			f()
		}
	}()
	s.dev.rec.Lock()
	defer s.dev.rec.Unlock()
	select {
	case <-s.closed:
		return
	default:
	}
	if cand.primary {
		// The primary may have been replaced or torn down while the open ran; the
		// generation is what makes that detectable.
		if s.primary == nil || s.primary.gen != cand.gen || !bytes.Equal(s.primary.tuple, tuple) {
			return
		}
		if s.primary.window.testAndMark(seq) && convOf(pt) == s.primary.convID {
			s.primary.shim.deliver(seq, pt) // kcp-go feeds its Input (§8.6)
		}
		return
	}
	// Pending → §8.5 promotion. Re-validate the slot against a freshly read
	// clock: it may have expired, been reaped, or been replaced by another
	// admission while the open ran.
	if cand.idx < 0 || cand.idx >= len(s.dev.pending) {
		return
	}
	r := &s.dev.pending[cand.idx]
	if !r.used || !bytes.Equal(r.tuple, tuple) || r.generation != cand.gen ||
		int32(r.expiry-uint32(s.nowMS())) <= 0 {
		return
	}
	s.promote(cand.idx, tuple, seq, pt, addr, &after)
}

// isPromotingSegment reports whether pt, an opened envelope's plaintext,
// is a KCP PUSH with sn 0: the only first segment that may promote (§8.5 (a)3).
func isPromotingSegment(pt []byte) bool {
	return len(pt) >= KcpOverhead && pt[4] == kcpCmdPush && binary.LittleEndian.Uint32(pt[12:16]) == 0
}

// promote is §8.5 as a kcp-go session swap, under mu (the kcp_lock role).
func (s *Server) promote(pi int, tuple []byte, seq uint64, pt []byte, addr net.Addr, after *[]func()) {
	r := &s.dev.pending[pi]
	// (a)1 re-check (expiry already checked by caller under the same lock)
	// (a)2 accept-test without marking
	if !r.c2sWindow.wouldAccept(seq) {
		return
	}
	// (a)3 require KCP PUSH sn==0 on the first segment; drop without marking
	if !isPromotingSegment(pt) {
		return
	}
	// H3: Close may have run while this datagram was waiting on rec. Installing a
	// primary now would leak a kcp-go session and its goroutine past shutdown,
	// and leave s.primary non-nil after Close returned. Checked BEFORE (a)4 marks
	// the window and takes the four key snapshots: bailing out after them burned a
	// generation and returned with all four still live, which is exactly the
	// promotion buffer §8.5 requires be wiped.
	select {
	case <-s.closed:
		return
	default:
	}

	// (a)4 mark, claim (increment pending_generation), snapshot everything (c) installs
	r.c2sWindow.testAndMark(seq)
	r.generation = s.dev.genCtr
	s.dev.genCtr++
	myClaim := r.generation
	snapKC2S := append([]byte(nil), r.keys.KKcpC2S...)
	snapKS2C := append([]byte(nil), r.keys.KKcpS2C...)
	snapAppC2S := append([]byte(nil), r.keys.KC2S...)
	snapAppS2C := append([]byte(nil), r.keys.KS2C...)
	snapTuple := append([]byte(nil), r.tuple...)
	snapWindow := r.c2sWindow // marked (hwm AND bitmap)

	// (a)5 retire the outgoing primary. Its seal key is wiped now, inside the
	// claim's critical section, so nothing can be sealed on the retired session
	// from the claim on (transport 12.2 item 6): what kcp-go's update goroutine
	// still sends before the retired session's Close, and what the shim's drain
	// holds, fail closed. wipe takes the shim's key lock, so this does not race them.
	retired := s.primary
	s.primary = nil
	if s.retiring != nil { // dropped before this; from here on it sends nothing either
		s.retiring.shim.wipe()
	}
	if retired != nil {
		retired.shim.wipe()
		if testHookRetiredClaimed != nil {
			testHookRetiredClaimed(retired.conn)
		}
	}
	newGen := s.promoGen + 1

	// (b) create the new kcp-go session over a fresh shim, bound to the client conv
	conv := convOf(pt)
	tuning := clampSendWindow(s.Tuning, s.SendQueueMax)
	shim := newSessionConn(s.real, addr, snapKS2C, false, conv, s.Tuning.RcvWnd)
	shim.outMax = outDatagrams(tuning.SndWnd)
	shim.ledger.deadLink = deadLinkXmit
	sess, err := kcp.NewConn3(conv, shim.uaddr, nil, 0, 0, shim)
	if err != nil {
		// allocation-failure branch: discard the claimed record only if unchanged;
		// close the already-retired primary; device ends with no session.
		if r.used && r.generation == myClaim {
			r.wipeKeys()
			r.used = false
		}
		// The Go analog of §8.5's promotion buffer, on the one exit path that
		// reaches neither (c) nor a reaper. All four, not just the envelope pair:
		// (a)4 snapshots the app-layer keys too, and nothing else will free them.
		zero(snapKC2S)
		zero(snapKS2C)
		zero(snapAppC2S)
		zero(snapAppS2C)
		if retired != nil {
			zero(retired.kc2s) // inbound key; no goroutine reads it post-retirement
			zero(retired.kC2S) // app-layer keys: nothing reads them post-retirement
			zero(retired.kS2C)
			// retired.shim.key (k_kcp_s2c) was wiped at (a)5, under the shim's key
			// lock; kcp-go's Close below runs on a shim that refuses to seal.
			ret := retired
			*after = append(*after, func() { retireSession(ret, 0) })
		}
		return
	}
	applyTuning(sess, tuning)
	shim.onResume = sess.ResetRTO

	// (c) install the new primary from the snapshot with the already-marked window
	s.promoGen = newGen
	s.primary = &serverSession{
		conn:   sess,
		shim:   shim,
		kc2s:   snapKC2S,
		kC2S:   snapAppC2S,
		kS2C:   snapAppS2C,
		tuple:  snapTuple,
		gen:    newGen,
		convID: conv,
		window: snapWindow,
	}
	// §8.5 (c): clear the pending record and wipe its key copies, only if its
	// generation still equals the claim. No reaper visits a cleared slot, so
	// unwiped copies would outlive the primary. The generation guard leaves a slot
	// re-claimed by a concurrent FINISH untouched.
	if r.used && r.generation == myClaim {
		r.wipeKeys()
		r.used = false
	}
	// close the retired session (Close discards what it had not sent) and
	// best-effort wipe its keys (§8.5 wipe-before-free; Go cannot guarantee it)
	if retired != nil {
		zero(retired.kc2s) // inbound key; no goroutine reads it post-retirement
		zero(retired.kC2S) // app-layer keys: sendApp/RecvAppNum copy them out under
		zero(retired.kS2C) // rec before use, so nothing reads either post-retirement
		// retired.shim.key was wiped at (a)5; nothing is sealed under it
		ret := retired
		*after = append(*after, func() { retireSession(ret, 0) })
	}
	// feed the first PUSH to the new session's read loop
	shim.deliver(seq, pt)
}

const (
	kcpCmdPush = 81 // IKCP_CMD_PUSH, the lowest cmd
	kcpCmdAck  = 82 // IKCP_CMD_ACK
	kcpCmdWins = 84 // IKCP_CMD_WINS, the highest
)

// testHookRetiredClaimed, when set by a test, runs in promote once the
// outgoing primary is retired, inside the claim's critical section, with that
// primary's kcp-go session.
var testHookRetiredClaimed func(retired *kcp.UDPSession)

// --- application message layer (device side) -------------------------------
//
// The device half of shieldnet-protocol/spec/message-layer.md, mirroring Client's:
// device→client seals under k_s2c and client→device opens under k_c2s. These
// exist so the four keys §8.5(a)4 installs are actually usable from Go — without
// them the app-layer pair was installed on every promotion and unreachable.
//
// The sled responses, PIXEL_FRAME and NTP_SERVER payloads are in the sled package;
// these methods carry an opaque MessageType and payload.

// SendApp frames a message verbatim and writes it to the primary there is at the
// call: it and its two siblings below are for a message that answers none. The
// primary may have changed since a message was read; answer that message with
// SendAppGen, SendAppPaddedGen or SendAppCompressedGen.
func (s *Server) SendApp(msgType uint32, payload []byte) error {
	return s.sendAppPrimary(msgType, payload, false, false)
}

// SendAppPadded pads to a §13 size class: for control and configuration messages,
// which §13 forbids compressing and expects to be padded. See SendApp for which
// session it writes to, and SendAppPaddedGen for an answer.
func (s *Server) SendAppPadded(msgType uint32, payload []byte) error {
	return s.sendAppPrimary(msgType, payload, false, true)
}

// SendAppCompressed requests LZ4, for the two categories §13 permits to compress.
// A conforming sled device never needs it — every device→client message in that
// protocol is control — but the message layer allows it and a non-sled
// application may. See SendApp for which session it writes to.
func (s *Server) SendAppCompressed(msgType uint32, payload []byte) error {
	return s.sendAppPrimary(msgType, payload, true, false)
}

// SendAppGen is SendApp bound to the session of generation gen, the one that
// RecvAppNumGen returned with a message: an answer goes to the controller that
// asked, or nowhere. Called once that session has ended or been replaced, it
// returns ErrSessionClosed with nothing sent (C: sn_primary_send_gen). As with any
// send, a nil error does not mean delivered: a session that is replaced during the
// call, or after it, can take the message with it.
func (s *Server) SendAppGen(gen uint32, msgType uint32, payload []byte) error {
	return s.sendAppGen(gen, msgType, payload, false, false)
}

// SendAppPaddedGen is SendAppPadded bound to the session of generation gen; see
// SendAppGen. A sled device's responses are control messages, so this is the
// usual call for one.
func (s *Server) SendAppPaddedGen(gen uint32, msgType uint32, payload []byte) error {
	return s.sendAppGen(gen, msgType, payload, false, true)
}

// SendAppCompressedGen is SendAppCompressed bound to the session of generation
// gen; see SendAppGen.
func (s *Server) SendAppCompressedGen(gen uint32, msgType uint32, payload []byte) error {
	return s.sendAppGen(gen, msgType, payload, true, false)
}

func (s *Server) sendAppPrimary(msgType uint32, payload []byte, compress, pad bool) error {
	match := func(*serverSession) bool { return true }
	return s.sendApp(match, ErrNotEstablished, msgType, payload, compress, pad)
}

func (s *Server) sendAppGen(gen uint32, msgType uint32, payload []byte, compress, pad bool) error {
	match := func(p *serverSession) bool { return p.gen == gen }
	return s.sendApp(match, ErrSessionClosed, msgType, payload, compress, pad)
}

// sendApp writes to the primary if it matches, and returns none if there is no
// such session. The session is chosen once, so the message is sealed and queued
// on it or not at all.
func (s *Server) sendApp(match func(*serverSession) bool, none error, msgType uint32, payload []byte, compress, pad bool) error {
	s.dev.rec.Lock()
	p := s.primary
	if p != nil && !match(p) {
		p = nil
	}
	var key []byte
	if p != nil {
		key = append([]byte(nil), p.kS2C...) // copy: retirement wipes the original
	}
	s.dev.rec.Unlock()
	if p == nil || len(key) == 0 {
		return none
	}
	defer zero(key)

	p.app.txMu.Lock()
	defer p.app.txMu.Unlock()
	limit := sendQueueCap(s.SendQueueMax)
	frame, err := frameAppWith(key, p.app.nextTx(), msgType, payload, compress, pad, maxSendSize(s.maxMsgPayload(), limit))
	if err != nil {
		return err
	}
	// §9.5: refuse rather than block indefinitely, and never drop silently.
	_, err = p.shim.write(context.Background(), p.conn, frame, limit)
	if errors.Is(err, ErrSendQueueFull) {
		return err
	}
	if err != nil && s.ended(p, err) {
		return ErrSessionClosed
	}
	return err
}

// RecvApp reads one framed message from the established primary and opens it
// under k_c2s. It returns ErrRejected for a frame that failed to authenticate or
// violated §7 — the session survives and the caller should keep reading — and
// ErrDesync when the stream is no longer frame-aligned, which is fatal (§1.2):
// the primary has then been dropped (see RecvAppNumGen).
func (s *Server) RecvApp() (uint32, []byte, error) {
	t, _, p, err := s.RecvAppNum()
	return t, p, err
}

// RecvAppNum is RecvApp, additionally returning the message's MessageNum. A
// device needs it to echo as ACK's orig_message_num: the sled layer correlates a
// response to its command by that field, never by message order. A device that
// answers needs RecvAppNumGen, for the session to answer in.
func (s *Server) RecvAppNum() (uint32, uint64, []byte, error) {
	t, n, b, _, err := s.RecvAppNumGen()
	return t, n, b, err
}

// RecvAppNumGen is RecvAppNum, additionally returning the generation of the
// session the message (or error) came from. SendAppGen and its siblings take it
// to answer the message. On ErrDesync it has already ended that session, as
// DropPrimaryIf(gen) does but without its wait (message layer 8): the server is left
// listening, and a newer session that replaced it is untouched. A read on a
// session that was closed or replaced while it waited returns
// ErrSessionClosed, not ErrDesync.
func (s *Server) RecvAppNumGen() (uint32, uint64, []byte, uint32, error) {
	t, n, b, gen, err := s.recvAppNumGen()
	if errors.Is(err, ErrDesync) {
		// After recvAppNumGen has released p.app.rxMu.
		// The peer's stream is lost: nothing to flush for.
		s.dropPrimary(func(p *serverSession) bool { return p.gen == gen }, 0)
	}
	return t, n, b, gen, err
}

func (s *Server) recvAppNumGen() (uint32, uint64, []byte, uint32, error) {
	s.dev.rec.Lock()
	p := s.primary
	var key []byte
	if p != nil {
		key = append([]byte(nil), p.kC2S...)
	}
	s.dev.rec.Unlock()
	if p == nil || len(key) == 0 {
		return 0, 0, nil, 0, ErrNotEstablished
	}
	defer zero(key)

	p.app.rxMu.Lock()
	defer p.app.rxMu.Unlock()
	// The device's memory bound: a compressed message decompresses to at most
	// its own MaxMsgPayload, which is what sled's envelope promises it.
	t, n, b, err := recvAppWith(p.conn, key, &p.app.rxNum, &p.app.rxStage, s.maxMsgPayload(), msDur(s.MidFrameBudgetMS), s.maxMsgPayload())
	if err != nil && !errors.Is(err, ErrRejected) && s.ended(p, err) {
		return 0, 0, nil, p.gen, ErrSessionClosed
	}
	return t, n, b, p.gen, err
}

// maxMsgPayload is this server's receive bound: MaxMsgPayload, clamped to
// SendQueueMax and floored so a misconfiguration bounds the device rather than
// muting it. What it sends is bounded by maxSendSize of it.
func (s *Server) maxMsgPayload() int {
	q := s.SendQueueMax
	if q <= 0 {
		q = SendQueueMaxDefault
	}
	m := s.MaxMsgPayload
	if m <= 0 {
		m = MaxMsgPayloadDefault
	}
	if m > q {
		m = q
	}
	if m > MaxAppPayload {
		m = MaxAppPayload
	}
	if min := padFloor + 16; m < min {
		m = min
	}
	return m
}
