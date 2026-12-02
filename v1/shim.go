// Copyright (c) 2025-2026 BlackShield LDA
// SPDX-License-Identifier: Apache-2.0

package v1

import (
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"time"
)

// This file is the per-session net.PacketConn shim that sits between kcp-go and
// the real UDP socket (§8.5). One shim per
// promoted session. Its WriteTo queues every outbound datagram for a goroutine of
// the session, which seals it under THAT session's own k_kcp_s2c and seq_full
// allocator — the per-session seal context that closes the retired-session-flush
// nonce-reuse hazard — and writes it. Its ReadFrom blocks until the server's
// master loop feeds it a decrypted KCP datagram.
//
// It is a plain struct on purpose: it MUST NOT expose SyscallConn/ReadMsgUDP, or
// kcp-go's Linux batch read path bypasses ReadFrom and reads the raw socket,
// defeating the demux (design §4).

var errSeqExhausted = errors.New("shieldnet: s2c seq_full exhausted")

type sessionConn struct {
	real  net.PacketConn // the shared UDP socket, for WriteTo
	raddr net.Addr       // the peer's address, as the socket gave it: for WriteTo
	uaddr *net.UDPAddr   // the same for kcp-go, which takes no other type
	// kmu guards key against wipe, which drain can be sealing under: wipe takes
	// kmu, and nothing is sealed after it.
	kmu     sync.Mutex
	key     []byte      // this session's outbound seal key (k_kcp_s2c server / k_kcp_c2s client)
	wiped   bool        // key zeroed; WriteTo refuses (guarded by kmu)
	seq     *sender     // this session's outbound seq_full allocator
	c2s     bool        // seal direction: false = s2c (server), true = c2s (client)
	conv    uint32      // the session's KCP conversation identifier
	inbound chan []byte // master loop pushes decrypted KCP datagrams here
	closed  chan struct{}
	once    sync.Once

	// The datagrams waiting for the socket, oldest first, not sealed; guarded by kmu.
	out      []outDatagram
	outMax   int  // the most that out holds; set before the first WriteTo
	draining bool // drain is running
	// settled, when flush waits, is closed once there is nothing to wait for.
	settled chan struct{}

	// ledger counts the octets written and not yet acknowledged. It needs every
	// datagram to pass ReadFrom and WriteTo.
	ledger *sendLedger

	// Client only (c2s): transport 10.3's "unacknowledged data outstanding",
	// which kcp-go does not export. ackMu makes "record a PUSH sent, then open
	// the gate" (WriteTo) and "record una, then maybe close it" (ackSeen) one
	// critical section each, so a PUSH emitted between a compare and a clear is
	// not lost. They live on the shim, which is per session, so a re-admission
	// starts from nothing.
	ackMu  sync.Mutex
	maxSn  uint32 // highest PUSH sn sent, in serial arithmetic
	sentSn bool   // a PUSH has been sent
	una    uint32 // largest una received of what was sent, in serial arithmetic
	onPush func() // the client's markOutstanding; nil on the server
	// onCharge runs once octets are charged, before they are written: the client's
	// openGate; nil on the server. Set before the first write.
	onCharge func(shim *sessionConn)

	// The window of the newest datagram given to deliver; see keepNewestWnd. Only the
	// goroutine that calls deliver uses them.
	wndSeq uint64 // its seq_full; 0 before the first
	wnd    uint16

	// onResume runs when a datagram resumes a quiesced session, before kcp-go
	// processes that datagram: kcp-go's ResetRTO on a server; nil on the client, whose
	// session never quiesces. Set before the first deliver.
	onResume func()

	// onInput sees each well-formed datagram before kcp-go does: the client's
	// inboundAccepted; nil on the server. Set before the first deliver.
	onInput func(shim *sessionConn, pt []byte)
}

// newSessionConn builds the shim for one session. rcvWnd is the session's KCP
// receive window: inbound holds at least that many datagrams, so a segment the
// window admits is not dropped here (transport 13 item 5).
func newSessionConn(real net.PacketConn, raddr net.Addr, key []byte, c2s bool, conv uint32, rcvWnd int) *sessionConn {
	return &sessionConn{
		real:    real,
		raddr:   raddr,
		uaddr:   udpAddr(raddr),
		key:     key,
		seq:     newSender(),
		c2s:     c2s,
		conv:    conv,
		inbound: make(chan []byte, max(64, rcvWnd)),
		closed:  make(chan struct{}),
		outMax:  minOutDatagrams,
		ledger:  newSendLedger(),
	}
}

// deliver hands a decrypted KCP datagram, received as seq, to kcp-go's read loop,
// and is the only way to it. It drops one that is not wellFormed and reports whether it was.
// Non-blocking on a closed session; drops if the buffer, sized to the receive
// window, is full (KCP retransmits under a fresh outer sequence, §8.2).
func (c *sessionConn) deliver(seq uint64, kcpBytes []byte) bool {
	if !wellFormed(kcpBytes, c.conv) {
		return false
	}
	if c.onInput != nil {
		c.onInput(c, kcpBytes)
	}
	b := append([]byte(nil), kcpBytes...)
	clearFrg(b)
	c.keepNewestWnd(seq, b)
	select {
	case c.inbound <- b:
	case <-c.closed:
	default:
	}
	return true
}

// ReadFrom returns the next datagram for kcp-go, whose one read loop has
// processed the previous one when it calls this again.
func (c *sessionConn) ReadFrom(p []byte) (int, net.Addr, error) {
	c.ledger.processed()
	select {
	case b := <-c.inbound:
		// Transport 12.4. Live first, then ResetRTO, so that what WriteTo has refused is
		// sent again at kcp-go's next update, 20 ms away at most at the default tuning.
		if c.ledger.received(b) {
			c.onResume()
		}
		return copy(p, b), c.uaddr, nil
	case <-c.closed:
		return 0, nil, net.ErrClosed
	}
}

// minOutDatagrams is the least outMax: the send window docs/tuning.md gives for
// streaming.
const minOutDatagrams = 128

// outDatagrams is the outMax for a send window of sndWnd segments, one to a
// datagram at most: twice the window, so that what KCP sends in one flush, all of
// it a second time included, fits a queue that the socket keeps up with.
func outDatagrams(sndWnd int) int { return max(minOutDatagrams, 2*sndWnd) }

// outDatagram is a KCP datagram to be sealed as seq.
type outDatagram struct {
	seq uint64
	kcp []byte
}

// WriteTo queues a KCP datagram from kcp-go to be sealed and sent on the shared
// socket. §8.4: a fresh s2c seq_full per emitted datagram, fail-closed on wrap. It
// is allocated here, where the wrap can be reported, and a datagram that is then
// not sent leaves a gap in the sequence.
//
// On a quiesced session nothing is queued and no seq_full is used, and success is
// reported: kcp-go goes on emitting. Transmissions count here, as kcp-go's own count
// does, whatever becomes of the datagram; one that waits for the socket is sent.
//
// It never waits for the socket: the goroutines that call it send for every
// session of the process, and kcp-go's Close waits for them. A datagram that
// finds the queue full is lost, as it could be on the way, and KCP retransmits
// it. Socket errors are reported to kcp-go as success. kcp-go latches the first
// write error for the life of the session (UDPSession.notifyWriteError) and
// fails every later Write with it, while retransmission carries on underneath,
// so liveness never fires. A transient ENOBUFS, or an ICMP error surfaced on the
// client's connected socket (port unreachable → ECONNREFUSED, spoofed
// frag-needed → EMSGSIZE; §7.6 says ICMP MUST be ignored), would end the
// session's ability to send without ending the session. Treating the datagram
// as lost lets KCP retransmit it, as it would any other loss. Only
// seq exhaustion and a wiped key, which are permanent, are returned.
func (c *sessionConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	c.kmu.Lock()
	wiped := c.wiped
	c.kmu.Unlock()
	if wiped {
		return 0, net.ErrClosed
	}
	if c.ledger.isQuiesced() {
		return len(p), nil
	}
	seq, ok := c.seq.alloc()
	if !ok {
		return 0, errSeqExhausted
	}
	c.ledger.sent(p)
	// Only on a session that can still send: a retired session's PUSHes fail on
	// the wiped key and mark nothing.
	if c.onPush != nil {
		c.pushSent(p)
	}
	// Last: once queued the datagram may be on the wire and answered, and the
	// answer is matched with what was recorded above.
	c.enqueue(seq, p)
	return len(p), nil
}

// enqueue queues a copy of a datagram and sees to it that drain runs. It drops the
// datagram when the queue is full, and once the session is wiped.
func (c *sessionConn) enqueue(seq uint64, p []byte) {
	c.kmu.Lock()
	defer c.kmu.Unlock()
	if c.wiped || len(c.out) >= c.outMax {
		return
	}
	c.out = append(c.out, outDatagram{seq, append([]byte(nil), p...)})
	if !c.draining {
		c.draining = true
		go c.drain()
	}
}

// drain seals the queue and writes it to the socket, in order, and ends once the
// queue is empty. There is at most one per session, and only it waits for the
// socket. Sealing here rather than in WriteTo keeps the time of a seal between two
// writes: measured over loopback, a burst without it outran the reader, whose
// window then closed, and a stream got half the throughput.
func (c *sessionConn) drain() {
	for {
		c.kmu.Lock()
		if len(c.out) == 0 { // wiped, too
			c.out = nil
			c.draining = false
			c.settle()
			c.kmu.Unlock()
			return
		}
		d := c.out[0]
		c.out[0] = outDatagram{}
		c.out = c.out[1:]
		env, err := Seal(c.key, c.c2s, d.seq, d.kcp)
		c.kmu.Unlock()
		if err == nil { // the key is always of the right length
			// See WriteTo: a send error is a lost datagram.
			if _, err := c.real.WriteTo(env, c.raddr); err != nil {
				c.kmu.Lock()
				c.settle()
				c.kmu.Unlock()
			}
		}
	}
}

// flushTimeout bounds the wait of a call that ends a session for the socket to
// take what KCP has sent.
const flushTimeout = 200 * time.Millisecond

// flush waits until the queue has been written, for at most d. It stops waiting
// when a write fails and when the session is wiped. Call it after kcp-go's Close,
// when nothing more is queued, and with no lock held.
func (c *sessionConn) flush(d time.Duration) {
	c.kmu.Lock()
	if d <= 0 || c.wiped || !c.draining {
		c.kmu.Unlock()
		return
	}
	if c.settled == nil {
		c.settled = make(chan struct{})
	}
	settled := c.settled
	c.kmu.Unlock()
	timeout := time.NewTimer(d)
	defer timeout.Stop()
	select {
	case <-settled:
	case <-timeout.C:
	}
}

// settle ends a flush. The caller holds kmu.
func (c *sessionConn) settle() {
	if c.settled != nil {
		close(c.settled)
		c.settled = nil
	}
}

// wipe zeroes the seal key and discards the queue: every later WriteTo fails with
// net.ErrClosed and nothing is sealed any more. It does not wait for drain, whose
// write of the one datagram sealed last may still be to come or to complete.
func (c *sessionConn) wipe() {
	c.kmu.Lock()
	zero(c.key)
	c.wiped = true
	c.out = nil
	c.settle()
	c.kmu.Unlock()
}

// KCP segment layout (ikcp): conv(4) cmd(1) frg(1) wnd(2) ts(4) sn(4) una(4)
// len(4), then len payload octets.
const (
	kcpFrgOff = 5
	kcpWndOff = 6
	kcpSnOff  = 12
	kcpUnaOff = 16
	kcpLenOff = 20
)

// wellFormed reports whether b is a KCP datagram (transport 13) of conv: whole
// segments and nothing else, each with a cmd of KCP's and a len inside the
// datagram. It also refuses a PUSH without data, which carries nothing on a
// stream. The message layer never has KCP send anything else, while kcp-go also
// reads its own framing for options that a session does not use.
func wellFormed(b []byte, conv uint32) bool {
	if len(b) == 0 || len(b) > internalMTU {
		return false
	}
	for len(b) > 0 {
		if len(b) < KcpOverhead {
			return false
		}
		cmd := b[4]
		n := binary.LittleEndian.Uint32(b[kcpLenOff:])
		if convOf(b) != conv || cmd < kcpCmdPush || cmd > kcpCmdWins ||
			uint64(n) > uint64(len(b)-KcpOverhead) || (cmd == kcpCmdPush && n == 0) {
			return false
		}
		b = b[KcpOverhead+int(n):]
	}
	return true
}

// clearFrg zeroes the frg field of every segment in a decrypted KCP datagram.
// Sessions run in stream mode, where frg carries no meaning, but kcp-go keeps a
// peer's frg anyway and PeekSize then waits for frg+1 segments; with the
// lowered rcv_wnd they never all fit, so one segment with frg >= rcv_wnd stalls
// the receive stream for good. libshieldnet's ikcp fork ignores frg in stream
// mode for the same reason.
func clearFrg(b []byte) {
	for off := 0; off+KcpOverhead <= len(b); {
		b[off+kcpFrgOff] = 0
		n := binary.LittleEndian.Uint32(b[off+kcpLenOff:])
		if uint64(n) > uint64(len(b)-off-KcpOverhead) {
			return
		}
		off += KcpOverhead + int(n)
	}
}

// keepNewestWnd gives every segment of a datagram that a newer one has overtaken
// the newer one's window. kcp-go takes the window of every segment as it arrives,
// the late ones too, and a window that the peer has closed since would be open
// again: it would send past the window, and with a second such datagram and a lost
// window update neither send, nor retransmit, nor probe (#39). The order is that of
// seq_full, which the peer allocates as its KCP emits its datagrams. A datagram in
// order is left alone, whatever its window.
func (c *sessionConn) keepNewestWnd(seq uint64, b []byte) {
	stale := seq < c.wndSeq
	walkSegments(b, func(seg []byte) {
		if stale {
			binary.LittleEndian.PutUint16(seg[kcpWndOff:], c.wnd)
		} else {
			c.wndSeq, c.wnd = seq, binary.LittleEndian.Uint16(seg[kcpWndOff:])
		}
	})
}

// pushSent records the highest PUSH sn in an outbound datagram and opens the
// client's outstanding gate. kcp-go numbers data only when it leaves snd_queue,
// which cwnd and the peer's window can delay long after the application's
// write, so the PUSH going out must re-open the gate when it does.
func (c *sessionConn) pushSent(p []byte) {
	sn, ok := maxPushSn(p)
	if !ok {
		return
	}
	c.ackMu.Lock()
	defer c.ackMu.Unlock()
	if !c.sentSn || int32(sn-c.maxSn) > 0 {
		c.maxSn, c.sentSn = sn, true
	}
	// A retransmit of data the peer's una already covers is not outstanding:
	// kcp-go may resend it before it has processed the ACK we have seen, and if
	// the peer's ACK for the duplicate is lost, nothing would ever close the
	// gate again on an idle session.
	if int32(sn-c.una) < 0 {
		return
	}
	c.onPush()
}

// ackSeen records the una of an accepted inbound datagram and calls clear when
// nothing is outstanding: every PUSH sent so far has been acknowledged (una past
// the highest sn sent) and nothing written waits to be sent, as it does behind a
// closed peer window. With no PUSH sent yet there is nothing unacknowledged. A una
// past everything sent is ignored, as in sendLedger.received: kept, it would count
// later PUSHes as acknowledged before they are sent.
func (c *sessionConn) ackSeen(pt []byte, clear func()) {
	c.ackMu.Lock()
	defer c.ackMu.Unlock()
	walkSegments(pt, func(seg []byte) {
		una := binary.LittleEndian.Uint32(seg[kcpUnaOff:])
		if c.sentSn && int32(una-c.una) > 0 && int32(una-(c.maxSn+1)) <= 0 {
			c.una = una
		}
	})
	if (!c.sentSn || c.una == c.maxSn+1) && c.ledger.idle() {
		clear()
	}
}

// maxPushSn returns the highest sn among the well-formed PUSH segments of a KCP
// datagram, in serial arithmetic, and whether there was one.
func maxPushSn(b []byte) (uint32, bool) {
	var max uint32
	found := false
	walkSegments(b, func(seg []byte) {
		if seg[4] != kcpCmdPush {
			return
		}
		sn := binary.LittleEndian.Uint32(seg[kcpSnOff:])
		if !found || int32(sn-max) > 0 {
			max, found = sn, true
		}
	})
	return max, found
}

// walkSegments calls f with each whole segment of a KCP datagram (header and
// payload). It stops at the first segment whose len runs past the datagram,
// as kcp-go's input does, so f never sees a truncated one.
func walkSegments(b []byte, f func(seg []byte)) {
	for off := 0; off+KcpOverhead <= len(b); {
		n := binary.LittleEndian.Uint32(b[off+kcpLenOff:])
		if uint64(n) > uint64(len(b)-off-KcpOverhead) {
			return
		}
		end := off + KcpOverhead + int(n)
		f(b[off:end])
		off = end
	}
}

func (c *sessionConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}

func (c *sessionConn) LocalAddr() net.Addr                { return c.real.LocalAddr() }
func (c *sessionConn) SetDeadline(t time.Time) error      { return nil }
func (c *sessionConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *sessionConn) SetWriteDeadline(t time.Time) error { return nil }
