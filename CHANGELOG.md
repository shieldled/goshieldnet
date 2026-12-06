# Changelog

All notable changes to **goshieldnet** from 1.2.0 on are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project adheres
to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.3.0] - 2026-12-06

### Added

- `discovery.DiscoverAll`, and `DiscoverAllWith` without `Options.Services`, find
  the devices of every family, as spec/application.md section 8 now has them
  announce `_sled_<family>._udp`: they enumerate the service types on each
  interface (RFC 6763 section 9) and browse every `_sled_<family>._udp` heard,
  the family 1 to 10 letters and digits in any letter case, such as the ESP32-S3
  board's `_sled_s3._udp`, which they did not find before. A type is browsed on
  the interface it was heard on, for the rest of the timeout, unless less than
  100 ms are left; at most 16 types beyond `ServiceTypes` are browsed, the first
  heard. An enumeration answer is taken as a device's answer is. `Found.Service`
  is such a type in lower case.

### Changed

- `discovery.ServiceTypes` keeps its value and is now the list browsed whether
  or not it is enumerated, for devices that do not answer the enumeration.
  `Options.Services` still browses exactly the types named, and enumerates
  nothing.

## [1.2.0] - 2026-12-02

### Security

- `v1.Client`, and so `sledclient`: a device the controller has admitted, or a
  party that holds that device's `k_dev` and answers at its address, could
  exhaust the controller's memory with KCP forward-error-correction packets,
  crash a 32-bit controller with a segment whose length field is 2^31 or more,
  or stall the session's receive stream with an empty data segment or a
  fragment number kcp-go does not expect.
- `v1.Server`: a controller it has admitted could crash a 32-bit device process
  with such a segment length, or stall the session's receive stream with an
  empty data segment or a fragment number kcp-go does not expect.
- Both affect 1.0.0 to 1.1.0. Datagrams are now checked before they reach
  kcp-go, on both roles (Fixed, below: whole KCP segments).
- `v1.Server` on Windows: one unauthenticated datagram larger than 2048 octets
  stopped `Serve` for good. Affects 1.0.0 to 1.1.0 (Fixed, below).

### Added

- `v1.ErrAttemptFailed`: the error of a `TakeControl*` whose admission attempt failed,
  now exported for `errors.Is`, through `sledclient` too. Its text is unchanged.
- `v1.Client.SendAppContext`, `SendAppPaddedContext`, `SendAppCompressedContext`
  and `SendAppBulkContext`: the send calls with their waits, for room and behind
  another sender, also bounded by a context. When it ends a wait the message is
  refused, not queued, and the error matches both `ErrSendQueueFull` and the
  context's error (`errors.Is`). The calls without a context are unchanged.
- `v1.Server.SendAppGen`, `SendAppPaddedGen` and `SendAppCompressedGen`: the send
  calls bound to the session that `RecvAppNumGen` returned a message's generation
  of. Called once that session has ended or been replaced, they return
  `ErrSessionClosed` and send nothing. Answer a message with these: `SendApp` and its siblings, which
  are unchanged, write to the session there is at the call, and after a takeover
  between a command and its answer that is another controller's, whose message
  numbers start at 1 again. The server example, the README's device and
  `sledclienttest` use them.

### Changed

- `v1.Server`: a session with a segment that stays unacknowledged now quiesces, as
  transport 12.4 requires of a device. After 96 transmissions of it, at the default
  tuning about 70 s at an RTO of 30 ms and 465 s at 200 ms, nothing is sent on the
  session; it used to be sent on and on, ever more rarely. The session is kept, and the
  client's next datagram resumes it: KCP starts sending what waits at its next update, 20 ms
  by default, where it could wait for a backed-off timer. A client that only listens used to
  receive it by itself after such an outage, and now does once it speaks: nothing in the
  protocol makes it. A shorter outage changes nothing: what waits is sent at KCP's next
  retransmission, up to about 1.4 s (30 ms) or 9.6 s (200 ms) after the path is back.
  `v1.Client` is unchanged.
- `v1`: `SendQueueMax` now bounds what a session queues, on `Server` and `Client`. One more whole message used to be accepted past it, up to twice the cap.
  - The largest message sent, with its 20-octet header, has to fit the cap: its
    `Size` is at most `SendQueueMax` - 20. At the defaults, payloads of 32733 to
    32752 octets, compressible or not, are now refused with `ErrPayloadTooLarge`.
    `sledclient` sets its own cap 20 higher: its largest message is unchanged. What
    is received is unchanged.
  - **Padding:** with `SendQueueMax` from 2^k + 16 to 2^k + 35 (128 octets and
    up) and `MaxMsgPayload` (32768 when unset) 2^k + 16 or more, such as both at
    2^k + 16, the top padding class 2^k no longer fits: messages in it go unpadded
    and leak their length. The defaults are not affected.
  - Large messages sent back to back are slower, and refused with
    `ErrSendQueueFull` more often on slow links: two that do not fit the cap
    together are no longer queued together.

  Raise `SendQueueMax` by 20 for the old largest message and padding class; raise
  it to at least two messages for the old pace. A `SendQueueMax` below 100 counts
  as 100.
- Dependencies: kcp-go v5.7.10, miekg/dns v1.1.73, now required directly, as is
  x/net v0.63.0; golang.org/x/mod, x/sync and x/tools are no longer required.

### Fixed

- `v1.Device`: `HandleINIT` and `HandleFINISH` return nil on a wiped device, and keep
  nothing, also when `Wipe` is called while they run. They went on with keys that were
  all zero, so a peer without the PSK could get a RETRY and an ADMIT, and leave a
  pending record. `Wipe` no longer races with their reads of the keys.
- `v1.Server.Serve`: called while another `Serve` of the server runs, it returns at
  once. Both used to read, and the first to return wiped the keys under the other.
- `v1.Server`: a `Serve` that runs when `Close` is called handles no datagram that it
  reads afterwards, on a socket that still yields datagrams then. A `*net.UDPConn` does
  not once it is closed, but does while `Close` still waits for a session.
- `v1.Client`: a `RecvApp` or `RecvAppNum` that was still waiting for its turn when its
  session ended, and another had been admitted, fails. It used to read what was left of
  the old session as part of the new one, which could end in `ErrRejected`, or in
  `ErrDesync` for a message that the new session was still receiving.
- `v1.Client`: `EndSession`, `Close` and any other end of a session no longer wait up
  to 500 ms for the read loop's poll, and neither does a read blocked on the session. In the 200 ms that `EndSession` and `Close` wait for the socket at most, they
  now also wait for KCP to send what was written before the call, and to acknowledge
  what was received before it,
  which the wait for the poll used to give it time for; `Close` does not read the
  acknowledgements that KCP may need for that. An idle session does not wait. What is
  lost on the way just before the end is no longer sent again: the poll mostly left
  time for that too, though nothing promised it.
- `v1`: a call made while a message that stayed partly read ends its session returns
  `ErrNotEstablished` on a `Client` and `ErrSessionClosed` on a `Server`, not a bare
  `io.ErrClosedPipe`. An admission in that moment still returns `ErrNotIdle`.
- `v1`: the text of `ErrPayloadTooLarge` names no limit; it named `MaxAppPayload`,
  which was mostly not the one that was passed.
- `sledclient`: a call no longer outlasts its context when the send queue is full. It used to wait up to `SendBlockedMS` (2 s) whatever the context, the
  `DEVICE_INFO` retry of a pending admission included. Nothing was sent then, and
  the error matches both `v1.ErrSendQueueFull` and the context's error through
  `errors.Is`: code that compares errors with `==` has to use `errors.Is`, and code
  that takes the context's error for "sent, no answer" should test for
  `v1.ErrSendQueueFull` first. A call whose context has already ended still returns
  the context's error alone. The session is not affected. The wait for the ACK still
  does not end early when the context is cancelled.
- `sledclient`: with `Options.LegacyAdmission` a first command of more than 64
  octets is refused, as sled 3.6 requires, with `v1.ErrPayloadTooLarge`; nothing is
  sent and the next call can still admit. Up to 32752 octets it used to be
  sent, and a device whose envelope could not take it dropped the session; a longer
  one was refused but spent the admission. If your first command is longer, call
  `DeviceInfo`, `Ping` or another short command first.
- `sledclient`: a payload over 32752 octets that the device's envelope allows, or
  sent before the envelope is known, is still refused with `v1.ErrPayloadTooLarge`,
  but the error now names that limit instead of `MaxAppPayload`, and the limit is
  documented. Test for it with `errors.Is`, not `==`.
- `discovery` with `Options.IPv6`: on an interface that cannot send over one
  address family, the devices that answer over the other one it has an address
  of are listed, instead of being lost or the call failing.
- `discovery`: devices that one mDNS answer lists together, or that share a host
  name, are all listed. One of them was, or with avahi none. The mDNS query
  is now this package's own, on `github.com/miekg/dns`, already required before.
  It needs no route for the mDNS group on the interfaces it queries.
- `discovery`:
  - A device whose service type differs from the one browsed only in letter case is
    listed, and one device announced in two spellings is listed once.
  - `Found.Instance` and `Found.TXT` carry the text the device sent ("Küche", not
    `K\195\188che`). Octets of control characters, and any that are not UTF-8, stay
    `\DDD`. Code that undid the escapes itself must stop doing so.
  - A TXT item without a key is left out, and of a key sent twice the first is kept.
  - The question is repeated 1 s, 3 s, 7 s and so on after the first, within the
    timeout, and then sent from port 5353 as well as from an ephemeral port. A
    device that missed the first one, or that a host announcing many left out of its
    first answer, is found by a later answer that is taken (below); use a timeout of
    2 s or more.
  - The documentation says that a timeout of 0 is one second.
- `v1.Server`: a `Serve` that starts during or after `Close` returns at once. On
  a socket that still yields datagrams once closed, which a `*net.UDPConn` does not,
  it handled them with the wiped device: a peer without the PSK could get a RETRY and
  an ADMIT, though no session. Its return does not mean that the device is wiped yet.
- `discovery`: only the records a device is listed from are read, so a malformed
  record of another type no longer loses a whole answer. Devices announced by
  python-zeroconf 0.47 are listed. A malformed record that is needed is left out.
- `discovery`: answers with an opcode or an rcode, and records of a class other than
  IN, are skipped (RFC 6762 sections 18.3, 18.11 and 10.2).
- `discovery`: an answer is read only from UDP port 5353, which responders answer
  from whatever port asked (RFC 6762 section 6). A responder that answers from
  another port is no longer listed; none of avahi, python-zeroconf and
  hashicorp/mdns does.
- `discovery`: where an answer comes from is checked (RFC 6762 sections 6.7 and 11),
  and one that is less certain to come from the link no longer replaces another. The
  package documentation has the rule. A device whose address is outside the subnets of
  the interface queried, on another network or on the same wire, is no longer listed
  unless its answers repeat the ID of the question, or have a TTL of 255, or are sent
  to the mDNS group and heard here. avahi, python-zeroconf and hashicorp/mdns repeat
  the ID; hashicorp/mdns, which never answers by multicast, does when asked for a
  unicast answer. A repeat of the question from the ephemeral port therefore now goes
  out twice, asking for one and not, and has the ID. With `Options.IPv6` a device is
  listed by its IPv6 address when its IPv4 one is less certain to come from the link, and
  may be by its IPv4 one from a less certain answer when the more certain one gave only
  part.
- `discovery`: what a query remembers is bounded, at 2 MiB for each of the three kinds
  of answers that differ in where they come from, in octets that count what a device's
  records and its `Found` take. That is some 800 devices with eight TXT items of 200
  octets in all, fewer with more or longer ones; of more, the first records of each
  type are kept, and a device is listed when all of its own are among them. Addresses
  of hosts that no SRV names make room for those of one that some does. Anyone whose
  answers are taken can fill the room of their kind, and a device that answers later
  is then not listed. Fewer datagrams wait to be read: 8, not 32, beside those being
  handed over.
- `discovery`: of a TXT record longer than 1300 octets, the most RFC 6763 section 6.2
  advises, the items that end within them are read.
- `discovery`: how much of one datagram is read is bounded, at 256 KiB of names as
  they are written out and of TXT. An answer full of devices, of the 9000 octets that
  RFC 6762 allows, stays below it.
- `discovery` on Windows: an answer sent to the mDNS group is told from one sent to this
  host, so that it is taken whatever its source, as elsewhere. Checked on Windows in CI, on loopback.
- `v1.Server.Serve` returns only when the socket is closed or `Close` is called,
  as documented; it used to return on any read error. On Windows one
  unauthenticated datagram larger than 2048 octets is such an error, so it
  stopped the server for good (reproduced under Wine only). Such a datagram is
  now dropped, and any other failed read is retried, with a wait of up to 100 ms
  between consecutive failures. A program that ended `Serve` by another read
  error, such as a read deadline on the socket, must call `Close`. Upgrade a
  device that runs on Windows.
- `v1`: a session, on `Server` and `Client`, passes to KCP only datagrams that are
  whole KCP segments of its own conversation, with data in every PUSH. Any other
  is dropped whole. On a client it neither acknowledges sent data nor confirms the
  admission, but still counts as a sign of life, being authenticated.
- `sledclient`: `AckError.Error` quotes the device's detail, so the message is one
  printable line whatever octets the detail holds. A program that compares the
  message's text has to expect the quotes; `AckError.Detail` is unchanged.
- `v1.Client`: a send that was still waiting when its session ended, and another had
  been admitted by the time its turn came, no longer opens the new session's liveness
  gate or takes one of its MessageNums. The gate could end the new session, idle,
  after 10 s with `ErrSessionDead`. The send still fails: with
  `ErrNotEstablished`, or with `ErrSessionDead` when liveness ended its session and no
  other was admitted.
- `v1.Client`: an ICMP error pending on its socket no longer takes the place of the
  next datagram sent (transport 9.4 item 4). The first INIT or FINISH could be lost
  to one, which delayed the admission by its retransmission interval, and so could
  a session's datagram, which KCP sent again. A write that fails is made once more.
- `v1.Client`: an acknowledgement past everything sent no longer counts for the
  liveness check, which took what was sent later, up to it, as acknowledged: a
  device that then fell silent was not reported dead (transport 10.3).
- README: the complete device answers a `SET_BRIGHTNESS` without a payload with
  `ERR_INVALID_ARG`; it used to panic. If you copied the program, check the
  length of the payload before reading it.
- `v1`: a socket write that blocks, because the socket's send buffer is full, holds
  up only the sessions on that socket. With 8 sessions of a process blocked (2
  on 1 or 2 CPUs) no other could send or be admitted, and a client with data
  outstanding was declared dead after 10 s. Each session now has a queue of 128
  datagrams, or of twice its send window if that is more, in front of the socket. A
  datagram that finds it full is dropped and retransmitted by KCP: see
  `docs/tuning.md`.
- `v1`: `Server.Close`, `DropPrimary`, `DropPrimaryIf`, `Client.Close` and
  `EndSession` wait for at most 200 ms for a socket write that blocks, and the
  promotion that replaces a session, and a session's end by liveness or a desync, do
  not wait. In that time what KCP has sent is written; then, or when a write
  fails, the rest of the queue is discarded. As before, none of them waits for an
  acknowledgement, or (but see the `EndSession` entry above) for what KCP has not sent yet. When a write blocks for longer,
  one datagram already sealed may still be written after the call has returned.
- `v1.Client`: a `TakeControl*` on a socket whose writes block ends at the timers of
  its phases, with a failed attempt. INIT and FINISH are written with the timer's own
  deadline, and one that the socket has not taken by then counts as lost. They had no
  deadline: after an `EndSession` that gave up on a blocked socket, the next attempt
  waited in its write until `Close`; in 1.1.0 `EndSession` itself waited there. The
  one datagram that the ended session may have left in a blocked write is discarded
  at that deadline.
- `v1.Server` works again on a `net.PacketConn` that reports an address type of its
  own whose `String` is `ip:port`, as in 1.0.x. `Primary().RemoteAddr()` is
  then a `*net.UDPAddr` with that address; it was the socket's own type in 1.0.x.
- `v1.Client`: data that waits for the device to make room counts for the liveness
  check. With everything sent acknowledged and the rest queued behind a closed
  window, a device that then vanished was not found dead until the next send, and a
  `RecvApp` without a deadline hung. **A live device whose application has stopped
  reading is now declared dead too**, about 34 s after its window closed (34.6 s
  measured), unless it sends something; only a client that went on sending declared
  it dead before. On a path that loses datagrams it is as early as 10 to 20 s, and on
  one that loses 10 % or more each way sometimes also for a device that only reads
  slowly. A device that can be busy for that long should go on reading, or send
  something meanwhile.
- `v1.Client`: a process stopped for longer than `SESSION_DEAD_MS` with data
  outstanding no longer declares a live device dead when it resumes. What is
  in the socket, up to 64 datagrams, is read before the session is ended (transport
  10.3 rule 4), and the time in which the client did not run is not counted, so a
  device that died meanwhile is found up to 10 s after the resume instead of at
  once. Not changed: a message partly read at the stop ends the session with
  `ErrDesync` (or `ErrSessionDead`) when it outlives `MidFrameBudgetMS`.
- `v1`: on a path that reorders datagrams and loses some, a sender, on `Server` and
  `Client`, no longer stops for good when its peer reads slowly. A late
  acknowledgement could open again a window that the peer had closed since; a client
  then declared the live device dead after 10 s, and a device's data waited until
  the controller sent something. The window in a datagram that a newer one has
  overtaken is not used. No wire change.
- Documentation: a send at the cap waits up to `SendBlockedMS` (2 s) for room
  before it returns `ErrSendQueueFull`; `docs/tuning.md` said it does not block.
  A sender that must not stall, such as a frame loop, should allow for the wait.
- The examples on Windows: a key file named by `SHIELDNET_PSK_FILE` or
  `SHIELDNET_KDEV_FILE` was always refused as readable by group/other. Windows
  has no such mode bits, so its access is no longer checked there.

[Unreleased]: https://github.com/shieldled/goshieldnet/compare/v1.3.0...HEAD
[1.3.0]: https://github.com/shieldled/goshieldnet/releases/tag/v1.3.0
[1.2.0]: https://github.com/shieldled/goshieldnet/releases/tag/v1.2.0
