// Copyright (c) 2025-2026 BlackShield LDA
// SPDX-License-Identifier: Apache-2.0

package discovery

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/hashicorp/mdns"
	"github.com/miekg/dns"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

// The mDNS groups (RFC 6762 section 3).
var (
	group4 = &net.UDPAddr{IP: net.IPv4(224, 0, 0, 251), Port: 5353}
	group6 = &net.UDPAddr{IP: net.ParseIP("ff02::fb"), Port: 5353}
)

// queryMDNS makes the query p in place of mdns.QueryContext, which makes at most
// one entry of each packet: it hands over every instance heard whole, once, at the
// end, and repeats the question (browse). It returns an error, nothing read, when
// the first question could not be sent over a family.
func queryMDNS(_ context.Context, p *mdns.QueryParam) error {
	s, err := openSockets(p)
	if err != nil {
		return err
	}
	defer s.close()
	in := make(chan packet, 8)
	s.start(p.Interface, in)
	return browse(p, s.send, in)
}

// sendFunc sends a message from a port of the query's own, or from port 5353.
type sendFunc func(msg []byte, mdnsPort bool) error

// packet is one response received, as isResponse has it.
type packet struct {
	msg  []byte
	zone string // of the address it came from
	from origin
	own  bool // received on the query's own port, so an answer to its ID
}

// browse sends p's question, again after one second and then after intervals that
// double (RFC 6762 section 5.2), and at the end of p.Timeout (one second when it
// is 0) hands the instances heard from in to p.Entries.
//
// The question goes out from a port of its own and is answered by unicast (section
// 6.7), by some responders in no more than 512 octets, whatever does not fit being
// left out. A repeat is therefore sent from port 5353 too, for an answer by
// multicast, which has no such limit. Unlike the continuous querying of section
// 5.2, the repeats carry no known answers: a browse is short, and an instance heard
// twice is listed once.
//
// A unicast answer repeats the question's ID (section 6.7), which every question from
// the query's own port has, so it shows that its sender heard one. An answer from
// elsewhere than the link is taken with it alone: a relay may have brought the question
// to a device, and a router its answer. A repeat is sent from that port with the
// unicast-response bit, if wanted, and without it: hashicorp/mdns repeats the ID only of
// one with it, and a responder that does not know the bit answers only one without. What
// is less certain to come from the link is kept apart, by rank: see entries.
//
// When p.Service is enumService, browse enumerates service types instead: it hands
// each sled type heard (sledTypes) to p.Entries at once, as an entry whose Name is the
// type, and at most maxEnumerated of them, each once.
func browse(p *mdns.QueryParam, send sendFunc, in <-chan packet) error {
	q := new(dns.Msg)
	q.SetQuestion(p.Service+"."+p.Domain+".", dns.TypePTR)
	q.RecursionDesired = false
	for q.Id == 0 { // the ID of an answer to no question in particular
		q.Id = dns.Id()
	}
	id := q.Id
	if p.WantUnicastResponse {
		q.Question[0].Qclass |= 1 << 15
	}
	question, err := q.Pack()
	if err != nil {
		return err
	}
	q.Question[0].Qclass = dns.ClassINET // section 5.4
	plain, err := q.Pack()
	if err != nil {
		return err
	}
	q.Id = 0 // section 18.1
	multicast, err := q.Pack()
	if err != nil {
		return err
	}
	if err := send(question, false); err != nil {
		return err
	}

	timeout := p.Timeout
	if timeout == 0 {
		timeout = time.Second
	}
	finish := time.After(timeout)
	interval := time.Second
	again := time.NewTimer(interval)
	defer again.Stop()
	service := p.Service + "." + p.Domain + "."
	heard := newRanks(service)
	enumerating := p.Service == enumService
	told := map[string]bool{}
	for {
		select {
		case pkt := <-in:
			answers := pkt.own && binary.BigEndian.Uint16(pkt.msg) == id
			rank, ok := rankOf(pkt.from, answers)
			switch {
			case !ok:
			case !enumerating:
				heard[rank].add(pkt)
			case len(told) < maxEnumerated:
				for _, t := range sledTypes(pkt.msg) {
					if !told[t] && len(told) < maxEnumerated {
						told[t] = true
						p.Entries <- &mdns.ServiceEntry{Name: t, Info: rankInfo[rank]}
					}
				}
			}
		case <-again.C:
			// The first question was sent: what it brought is kept.
			_ = send(plain, false)
			_ = send(question, false)
			_ = send(multicast, true)
			interval *= 2
			again.Reset(interval)
		case <-finish:
			for _, e := range heard.entries() {
				p.Entries <- e
			}
			return nil
		}
	}
}

// enumName is the name whose PTR records enumerate service types (RFC 6763 section 9).
const enumName = enumService + ".local."

// sledTypes returns the sled service types that msg, a response, enumerates: the
// targets of its PTR records of enumName that sledType takes, each once, in order, and
// at most maxEnumerated. Of the records, those within maxRead octets, as records.add
// counts them, are read.
func sledTypes(msg []byte) []string {
	var out []string
	read := 0
	eachRecord(msg, func(rr rawRR) {
		if rr.rrtype != dns.TypePTR || read > maxRead || len(out) == maxEnumerated {
			return
		}
		name, key := rr.name()
		read += readSize + len(name)
		if key != enumName {
			if key == "" {
				read += badSize
			}
			return
		}
		ptr, ok := rr.unpack(name).(*dns.PTR)
		if !ok {
			read += badSize
			return
		}
		read += len(ptr.Ptr)
		if t, ok := sledType(ptr.Ptr); ok && !slices.Contains(out, t) {
			out = append(out, t)
		}
	})
	return out
}

// sledType returns the service type that name, the DNS name of one in presentation
// form, is of, in lower case and without ".local.", when it is validService and of the
// form "_sled_<family>._udp", the family 1 to 10 letters and digits, in any letter case;
// ok is false for any other name.
func sledType(name string) (service string, ok bool) {
	const domain = ".local."
	if len(name) <= len(domain) || !strings.EqualFold(name[len(name)-len(domain):], domain) {
		return "", false
	}
	service = name[:len(name)-len(domain)]
	if !validService(service) {
		return "", false
	}
	service = strings.ToLower(service) // ASCII alone, as validService has it
	family, prefixed := strings.CutPrefix(service, "_sled_")
	family, _ = strings.CutSuffix(family, "._udp")
	if !prefixed || len(family) < 1 || len(family) > 10 {
		return "", false
	}
	for i := 0; i < len(family); i++ {
		if c := family[i]; !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9') {
			return "", false
		}
	}
	return service, true
}

// maxHeld is how much records hold of each kind, in octets as they are counted here:
// those of the names and the data, and what a record, its entry and its part of a Found
// take beside them. A device with a UUID for a name, eight TXT items of 200 octets in
// all, and an address of each family on a host name of its own counts for about 2460, and
// some 800 of them fit, in any order of the kinds. All the kinds are 2 MiB.
var maxHeld = [numKinds]int{kindSRV: 656 << 10, kindTXT: 1040 << 10, kindAddr: 352 << 10}

// The kinds of records held.
const (
	kindSRV = iota
	kindTXT
	kindAddr
	numKinds
)

// What a record counts for beside its names and data.
const (
	srvSize  = 600 // with the host's addresses that came with it
	txtSize  = 150
	itemSize = 100 // of a TXT
	addrSize = 150
)

// maxTXT is how many octets of a TXT's data are read: the items that end within them.
// RFC 6763 section 6.2 advises against a longer TXT.
const maxTXT = 1300

// maxRead is how much of a datagram is read, in octets of names as written out and of
// TXT, and readSize for each record, badSize for a malformed name. An answer full of
// devices, of the 9000 octets that RFC 6762 section 17 allows, stays below it, and so do
// 140 devices of names of 60 octets and 200 of TXT in 61000; one of pointers to long
// names has ten times as much.
const (
	maxRead  = 256 << 10
	readSize = 32
	badSize  = 1024
)

// records are the records heard by one query, the last of each kind for a name: the
// SRV and TXT records of instances of one service type, and the addresses of any
// name. The keys are names in lower case. Past maxHeld a record of the kind that takes
// more is left out, and one that was there before stays, but for addresses: see addrRoom.
type records struct {
	held   [numKinds]int // see maxHeld
	suffix string        // of the instances' keys
	order  []string      // of the keys of srv
	srv    map[string]*dns.SRV
	txt    map[string]*dns.TXT
	hosts  addrs           // by host name
	named  map[string]int  // by host name, the SRVs that have it
	spare  map[string]bool // the names of hosts that no SRV has
	own    addrs           // by instance: its host's, from the packets that had its SRV too
}

// addrs are the addresses of names.
type addrs struct {
	a    map[string]net.IP
	aaaa map[string]*net.IPAddr
}

func newAddrs() addrs {
	return addrs{map[string]net.IP{}, map[string]*net.IPAddr{}}
}

// set sets the addresses of name that are not nil. A zoneless address does not
// replace another.
func (m addrs) set(name string, a net.IP, aaaa *net.IPAddr) {
	if a != nil {
		m.a[name] = a
	}
	if aaaa != nil && (m.aaaa[name] == nil || !zoneless(aaaa)) {
		m.aaaa[name] = aaaa
	}
}

// zoneless reports whether a is a link-local address without the zone it needs, as
// one heard over IPv4 is.
func zoneless(a *net.IPAddr) bool {
	return a.IP.IsLinkLocalUnicast() && a.Zone == ""
}

// newRecords has the instances of service, with its domain.
func newRecords(service string) *records {
	return &records{
		suffix: "." + dns.CanonicalName(service),
		srv:    map[string]*dns.SRV{},
		txt:    map[string]*dns.TXT{},
		hosts:  newAddrs(),
		named:  map[string]int{},
		spare:  map[string]bool{},
		own:    newAddrs(),
	}
}

// room reports whether more octets of a kind can be held, and counts them if so.
func (r *records) room(kind, more int) bool {
	if r.held[kind]+more > maxHeld[kind] {
		return false
	}
	r.held[kind] += more
	return true
}

// name counts an SRV of host for n, 1 or -1.
func (r *records) name(host string, n int) {
	if r.named[host] += n; r.named[host] > 0 {
		delete(r.spare, host)
		return
	}
	delete(r.named, host)
	if r.hosts.a[host] != nil || r.hosts.aaaa[host] != nil {
		r.spare[host] = true
	}
}

// addrRoom is room for an address of host. The addresses of hosts that no SRV has make
// room for those of one that some has.
func (r *records) addrRoom(host string) bool {
	size := addrSize + 2*len(host)
	for !r.room(kindAddr, size) {
		if r.named[host] == 0 || len(r.spare) == 0 {
			return false
		}
		for other := range r.spare {
			r.drop(other)
			break
		}
	}
	if r.named[host] == 0 {
		r.spare[host] = true
	}
	return true
}

// drop lets go of host's addresses.
func (r *records) drop(host string) {
	size := addrSize + 2*len(host)
	if r.hosts.a[host] != nil {
		r.held[kindAddr] -= size
	}
	if r.hosts.aaaa[host] != nil {
		r.held[kindAddr] -= size
	}
	delete(r.hosts.a, host)
	delete(r.hosts.aaaa, host)
	delete(r.spare, host)
}

// srvHeld is what an SRV counts for, 0 when there is none.
func srvHeld(rr *dns.SRV) int {
	if rr == nil {
		return 0
	}
	return srvSize + 2*len(rr.Hdr.Name) + 2*len(rr.Target)
}

// txtHeld is what a TXT counts for, 0 when there is none.
func txtHeld(rr *dns.TXT) int {
	if rr == nil {
		return 0
	}
	n := txtSize + 2*len(rr.Hdr.Name)
	for _, item := range rr.Txt {
		n += itemSize + len(item)
	}
	return n
}

// add takes the records of pkt that can belong to an instance. A link-local IPv6
// address gets pkt's zone. A record without data does not replace one with it, and
// one whose name or data is malformed is left out.
func (r *records) add(pkt packet) {
	var instances []string
	here := newAddrs() // of the hosts of instances
	isHost := map[string]bool{}
	read := 0 // see maxRead
	eachRecord(pkt.msg, func(rr rawRR) {
		if rr.rrtype != dns.TypeSRV && rr.rrtype != dns.TypeTXT || read > maxRead {
			return
		}
		name, key := rr.name()
		read += readSize + len(name)
		if key == "" {
			read += badSize
		}
		if !strings.HasSuffix(key, r.suffix) {
			return
		}
		if rr.rrtype == dns.TypeTXT {
			rr = rr.cutTXT()
			read += len(rr.msg) - rr.data
		}
		switch data := rr.unpack(name).(type) {
		case *dns.SRV:
			read += len(data.Target)
			if data.Target == "" {
				return
			}
			host := dns.CanonicalName(data.Target)
			old := r.srv[key]
			if !r.room(kindSRV, srvHeld(data)-srvHeld(old)) {
				return
			}
			r.name(host, 1)
			if old == nil {
				r.order = append(r.order, key)
			} else {
				before := dns.CanonicalName(old.Target)
				r.name(before, -1)
				if before != host {
					delete(r.own.a, key)
					delete(r.own.aaaa, key)
				}
			}
			r.srv[key] = data
			instances = append(instances, key)
			isHost[host] = true
		case nil:
			read += badSize
		case *dns.TXT:
			old := r.txt[key]
			if (old == nil || len(data.Txt) > 0) && r.room(kindTXT, txtHeld(data)-txtHeld(old)) {
				r.txt[key] = data
			}
		}
	})
	eachRecord(pkt.msg, func(rr rawRR) {
		if rr.rrtype != dns.TypeA && rr.rrtype != dns.TypeAAAA || read > maxRead {
			return
		}
		name, key := rr.name()
		read += readSize + len(name)
		if key == "" {
			read += badSize
			return
		}
		var a net.IP
		var aaaa *net.IPAddr
		held := false
		switch data := rr.unpack(name).(type) {
		case *dns.A:
			a, held = data.A, r.hosts.a[key] != nil
		case *dns.AAAA:
			if data.AAAA == nil {
				return
			}
			aaaa, held = &net.IPAddr{IP: data.AAAA}, r.hosts.aaaa[key] != nil
			if data.AAAA.IsLinkLocalUnicast() {
				aaaa.Zone = pkt.zone
			}
		}
		if a == nil && aaaa == nil {
			return
		}
		if held || r.addrRoom(key) {
			r.hosts.set(key, a, aaaa)
		}
		if isHost[key] {
			here.set(key, a, aaaa)
		}
	})
	for _, key := range instances {
		host := dns.CanonicalName(r.srv[key].Target)
		r.own.set(key, here.a[host], nil)
		if aaaa := here.aaaa[host]; aaaa != nil && !zoneless(aaaa) {
			r.own.set(key, nil, aaaa)
		}
	}
}

// The ranks of answers, the most certain to come from the link first.
const (
	rankLink   = iota // it does
	rankAnswer        // from an address in a local subnet, with the question's ID
	rankUnsure        // one of the two
	numRanks
)

// rankOf returns the rank of an answer from from, which has the question's ID or not;
// ok is false for one that is not taken.
func rankOf(from origin, answers bool) (rank int, ok bool) {
	switch {
	case from == onLink:
		return rankLink, true
	case from == inSubnet && answers:
		return rankAnswer, true
	case from == inSubnet || answers:
		return rankUnsure, true
	}
	return 0, false
}

// rankInfo is the Info of an entry, by the rank of its last part.
var rankInfo = [numRanks]string{rankLink: "", rankAnswer: "answer", rankUnsure: "unsure"}

// ranks are the records heard by one query, by rank.
type ranks [numRanks]*records

func newRanks(service string) *ranks {
	var r ranks
	for i := range r {
		r[i] = newRecords(service)
	}
	return &r
}

// entries returns the instances heard whole, with an SRV with a port, a TXT and
// an address of the SRV's host, by the rank of the last of these and in the order of
// their first SRV. A part comes from the first rank that has it, the text of the TXT from the
// first with data, and the SRV from the first with which the instance is whole. An
// instance is returned again with an address, of the family it had none of, of a later
// rank. An address that came with the SRV goes before one of the same family and host
// name from another packet: devices on two links may have one host name.
func (r *ranks) entries() []*mdns.ServiceEntry {
	var out []*mdns.ServiceEntry
	done := map[string]*mdns.ServiceEntry{}
	for last := range r {
		for _, from := range r[:last+1] {
			for _, key := range from.order {
				if e := r.entry(key, last); e != nil && adds(e, done[key]) {
					done[key] = e
					out = append(out, e)
				}
			}
		}
	}
	return out
}

// adds reports whether e has an address of a family that before, nil for none, does not.
// Of one instance the TXT is the same.
func adds(e, before *mdns.ServiceEntry) bool {
	if before == nil || before.AddrV4 == nil && e.AddrV4 != nil {
		return true
	}
	old := before.AddrV6IPAddr
	return e.AddrV6IPAddr != nil && (old == nil || zoneless(old) && !zoneless(e.AddrV6IPAddr))
}

// entry returns the instance, from the ranks up to last, or nil when it is not whole.
// The text of its TXT may be of a later rank: that changes nothing else of it.
func (r *ranks) entry(key string, last int) *mdns.ServiceEntry {
	first, text := r.txt(key)
	if text == nil || first > last {
		return nil
	}
	for _, rec := range r[:last+1] {
		srv := rec.srv[key]
		if srv == nil || srv.Port == 0 {
			continue
		}
		a, aaaa := rec.own.a[key], rec.own.aaaa[key]
		host := dns.CanonicalName(srv.Target)
		for _, rec := range r[:last+1] {
			if a == nil {
				a = rec.hosts.a[host]
			}
			if other := rec.hosts.aaaa[host]; other != nil && (aaaa == nil || zoneless(aaaa) && !zoneless(other)) {
				aaaa = other
			}
		}
		if a == nil && aaaa == nil {
			continue
		}
		return &mdns.ServiceEntry{
			Name:         srv.Hdr.Name,
			Host:         srv.Target,
			AddrV4:       a,
			AddrV6IPAddr: aaaa,
			Port:         int(srv.Port),
			InfoFields:   text.Txt,
			Info:         rankInfo[last],
		}
	}
	return nil
}

// txt returns the rank of the instance's first TXT, and the first TXT with data, else the
// last, or nil. One without data is as none (RFC 6763 section 6.1).
func (r *ranks) txt(key string) (first int, text *dns.TXT) {
	for i, rec := range r {
		switch txt := rec.txt[key]; {
		case txt == nil:
		case text == nil:
			first, text = i, txt
		case len(text.Txt) == 0:
			text = txt
		}
	}
	return first, text
}

// sockets are the ones of one query, a pair for each family.
type sockets struct {
	pairs   []pair
	subnets []*net.IPNet // local ones
	closed  chan struct{}
}

// pair is a socket on a port of its own and one on port 5353, a member of group.
type pair struct {
	conn, member *net.UDPConn
	group        *net.UDPAddr
	alone        bool // member is to hear its interface alone
}

// openSockets opens the sockets p's query needs. A family whose sockets do not
// open is left out, and with none left there is an error.
func openSockets(p *mdns.QueryParam) (*sockets, error) {
	s := &sockets{subnets: localSubnets(p.Interface), closed: make(chan struct{})}
	var errs []error
	for _, f := range []struct {
		off   bool
		group *net.UDPAddr
	}{{p.DisableIPv4, group4}, {p.DisableIPv6, group6}} {
		if f.off {
			continue
		}
		c, err := openPair(f.group, p.Interface)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		s.pairs = append(s.pairs, c)
	}
	if len(s.pairs) == 0 {
		return nil, fmt.Errorf("discovery: no mDNS socket: %w", errors.Join(errs...))
	}
	for i := range s.pairs {
		if err := s.pairs[i].setOptions(p.Interface); err != nil {
			s.close()
			return nil, err
		}
	}
	return s, nil
}

// openPair opens the pair of group on iface, the system's default when nil.
func openPair(group *net.UDPAddr, iface *net.Interface) (pair, error) {
	network := "udp4"
	if group.IP.To4() == nil {
		network = "udp6"
	}
	member, err := net.ListenMulticastUDP(network, iface, group)
	if err != nil {
		return pair{}, err
	}
	conn, err := net.ListenUDP(network, nil)
	if err != nil {
		member.Close()
		return pair{}, err
	}
	return pair{conn: conn, member: member, group: group}, nil
}

// setOptions makes conn send on iface, unless it is nil, as member does already.
// It lets a responder on this host hear member's question, as it does conn's. Where
// the system can say how a datagram arrived, it has both say what they can, and member
// hear iface alone.
func (c *pair) setOptions(iface *net.Interface) error {
	tellArrival(c.conn, c.group)
	told := tellArrival(c.member, c.group)
	if c.group.IP.To4() != nil {
		_ = ipv4.NewPacketConn(c.member).SetMulticastLoopback(true)
		if iface == nil {
			return nil
		}
		c.alone = told
		return ipv4.NewPacketConn(c.conn).SetMulticastInterface(iface)
	}
	_ = ipv6.NewPacketConn(c.member).SetMulticastLoopback(true)
	if iface == nil {
		return nil
	}
	c.alone = told
	return ipv6.NewPacketConn(c.conn).SetMulticastInterface(iface)
}

func (c pair) close() {
	c.conn.Close()
	c.member.Close()
}

// send is a sendFunc: it sends msg over every family, and returns the errors of
// those that failed.
func (s *sockets) send(msg []byte, mdnsPort bool) error {
	var errs []error
	for _, c := range s.pairs {
		from := c.conn
		if mdnsPort {
			from = c.member
		}
		if _, err := from.WriteToUDP(msg, c.group); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// reader is the part of net.UDPConn that read needs.
type reader interface {
	ReadMsgUDP(b, oob []byte) (n, oobn, flags int, src *net.UDPAddr, err error)
}

// hearing is what a socket read hears.
type hearing struct {
	group *net.UDPAddr
	own   bool           // the answers to the query's own port
	iface *net.Interface // the one queried, nil for the system's default
	alone bool           // what came in on iface, nothing else
}

// start has every socket of a query on iface read, to in.
func (s *sockets) start(iface *net.Interface, in chan<- packet) {
	for _, c := range s.pairs {
		own, member := c.hearings(iface)
		go s.read(c.conn, own, in)
		go s.read(c.member, member, in)
	}
}

// hearings are what conn and member hear in a query on iface.
func (c pair) hearings(iface *net.Interface) (conn, member hearing) {
	return hearing{group: c.group, own: true, iface: iface}, hearing{group: c.group, iface: iface, alone: c.alone}
}

// on reports whether a datagram that arrived as a says came in on the interface queried,
// unknown being what the result is when the system does not tell.
func (h hearing) on(a arrival, unknown bool) bool {
	if h.iface == nil || a.ifIndex == 0 {
		return unknown
	}
	return a.ifIndex == h.iface.Index
}

// read hands the responses c receives from h.group's port, as every response comes
// (RFC 6762 section 6), to in until s is closed. A failed read, such as Windows reports
// for an ICMP error, is retried after a wait, and any other datagram is skipped. So,
// with h.alone, is one that did not come in on h.iface: on Linux a member of the group
// hears it on every interface where any socket has joined it. One queued before the
// socket was to say its interface does not say it, and is skipped too.
func (s *sockets) read(c reader, h hearing, in chan<- packet) {
	buf, oob := make([]byte, 65536), make([]byte, 256)
	for {
		n, oobn, _, src, err := c.ReadMsgUDP(buf, oob)
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			select {
			case <-time.After(10 * time.Millisecond):
			case <-s.closed:
			}
			continue
		}
		a := arrivalOf(oob[:oobn], src)
		if h.alone && !h.on(a, false) || src.Port != h.group.Port || !isResponse(buf[:n]) {
			continue
		}
		pkt := packet{
			msg:  bytes.Clone(buf[:n]),
			zone: src.Zone,
			from: originOf(src, a, h, s.subnets),
			own:  h.own,
		}
		select {
		case in <- pkt:
		case <-s.closed:
			return
		}
	}
}

// close closes the sockets and ends their readers.
func (s *sockets) close() {
	close(s.closed)
	for _, c := range s.pairs {
		c.close()
	}
}
