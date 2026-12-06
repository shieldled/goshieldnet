// Copyright (c) 2025-2026 BlackShield LDA
// SPDX-License-Identifier: Apache-2.0

// Package discovery finds sled devices on the local network over mDNS, by the service
// types they announce, "_sled_<family>._udp" (spec/application.md section 8): those
// enumerated on the link, and ServiceTypes.
//
// Answers arrive as unicast to an ephemeral port, and to a repeated question also
// by multicast, so a stateful host firewall that allows mDNS only by destination
// port 5353 must also accept inbound UDP from LAN source port 5353.
//
// Answers are not authenticated. One is taken from port 5353 only, and by how certain
// it is to come from the local link: first one sent to the mDNS group at port 5353, or
// that came in with a TTL of 255, or from a link-local IPv6 address, on the interface
// queried; then one that repeats the ID of the question, from an address in a subnet of
// the interface queried or from one of this host's own addresses; last one with either
// of the two alone. Any other is not taken. Where the system does not tell the
// interface, any counts as the one queried; Windows does not tell the TTL, so a unicast
// answer is of the second kind there at best, unless it comes from a link-local IPv6
// address.
//
// Of two answers alike the later one counts. A less certain one replaces nothing of
// another; it adds a device, or a part of one that no more certain answer gave (a TXT
// record without data counts as none), or all of one that the more certain answers do
// not make whole. With Options.IPv6 a device may be listed by its IPv4 address from a
// less certain answer when the more certain one gave only part. The address that came
// with a device's SRV is the device's. So a device whose address is outside the subnets of the interface, on another network or
// on the same wire, is listed when its answers repeat the ID, have a TTL of 255 or are
// sent to the group and heard here, and not otherwise. avahi, python-zeroconf and
// hashicorp/mdns repeat the ID.
//
// What each service type on each interface remembers is limited, to 2 MiB for each of
// these three kinds of answers: some 800 devices with eight TXT items of 200 octets in
// all, fewer with more items or longer ones. Of more, the first SRV, the first TXT and
// the first address records are kept, as many as there is room for of each, and a
// device is listed when all of its own are among them. Addresses of a host that no SRV
// has yet been heard for make room for those of one that some has. Anyone whose answers
// are taken can fill the room of their kind, and a device whose records come after that
// is not listed. Of a TXT record the items within its first 1300 octets are read, and
// of a datagram the first 256 KiB of names and TXT, as written out.
package discovery

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/hashicorp/mdns"
	"github.com/miekg/dns"

	"github.com/shieldled/goshieldnet/sledclient"
)

// ServiceTypes are the mDNS service types DiscoverAll browses whether or not they
// are enumerated on the link, for devices that do not answer service type
// enumeration. Sled devices advertise "_sled_<family>._udp" (spec/application.md
// section 8), and DiscoverAll finds the other families by enumeration.
// _sled_l1._udp and _sled_s1._udp are those the spec has a controller browse
// regardless. _sled_x1._udp, which earlier revisions of that section reserved, is
// browsed for this project's host agents, which advertise it. To browse other types, such as a
// custom device's own, set Options.Services rather than changing this variable.
var ServiceTypes = []string{"_sled_x1._udp", "_sled_l1._udp", "_sled_s1._udp"}

// enumService is the service type whose browse enumerates the types on the link (RFC
// 6763 section 9).
const enumService = "_services._dns-sd._udp"

// maxEnumerated is how many service types learnt by enumeration one discovery browses,
// beyond ServiceTypes: the first heard, on any interface.
const maxEnumerated = 16

// minBrowse is the least time left in which a service type learnt by enumeration is
// still browsed.
const minBrowse = 100 * time.Millisecond

// ErrBadService is returned, wrapped, by DiscoverAllWith for an Options.Services
// entry that is not of the form "_<name>._udp".
var ErrBadService = errors.New("discovery: bad service type")

// Found is one device seen on the network. Instance and TXT are the text the
// device sent, without DNS escapes, except that the octets of control characters,
// and any that are not UTF-8, are written "\DDD", three decimal digits.
type Found struct {
	Instance    string // mDNS instance (the device UUID on ShieldLED devices)
	Service     string // the entry browsed, e.g. "_sled_l1._udp", whatever the letter case announced
	Host        string // IPv4 address; with Options.IPv6, an IPv6 address when the entry has no IPv4, or one less certain to come from the link, with "%zone" for a link-local one (a dual-stack device may then be listed by either address, depending on which interface's answer arrives first and which family's query succeeds)
	Port        int
	TXT         map[string]string // "k=v" items; a key without "=" maps to "". An item without a key is left out, and of a key sent twice the first is kept; keys that differ in letter case are different here
	DeviceID    [8]byte           // from Instance (sledclient.DeviceIDFromInstance); zero when HasDeviceID is false
	HasDeviceID bool
}

// Addr is Host and Port as host:port.
func (f Found) Addr() string { return net.JoinHostPort(f.Host, strconv.Itoa(f.Port)) }

// DiscoverAll browses the sled service types on every usable interface within the
// timeout, one second when it is 0, and returns each unique device (by
// service+instance, in any letter case). The question is sent at once, and again
// after 1 s, 3 s, 7 s and so on within the timeout, so a timeout of 2 s or more
// gives a device that missed the first one another chance, and one that a host
// announcing many left out of its first answer.
// Order is per service and per interface, not global arrival order, with what is less
// certain to come from the link after the rest.
//
// The types browsed are every ServiceTypes entry, for the whole timeout, and those
// enumerated on each interface (RFC 6763 section 9, a PTR question for
// _services._dns-sd._udp.local, asked and repeated as a browse is) that are
// "_sled_<family>._udp", the family 1 to 10 letters and digits, in any letter case.
// Such a type is browsed on the interface it was enumerated on, from when it is heard
// to the end of the timeout, unless less than 100 ms are left; Found.Service is then
// the type in lower case. An enumeration answer is taken as a device's is, and at most
// 16 types beyond ServiceTypes are browsed, the first heard: anyone whose answers are
// taken can enumerate 16 types of their own, and a type enumerated after them is not
// browsed.
//
// If at least one query succeeded, the merged results are returned with a nil
// error; the error is non-nil only when every query failed.
//
// It queries over IPv4 only and lists only devices with an IPv4 address; see
// DiscoverAllWith for IPv6.
func DiscoverAll(timeout time.Duration) ([]Found, error) {
	return DiscoverAllWith(timeout, Options{})
}

// Options tunes DiscoverAllWith. The zero value is DiscoverAll's behaviour.
type Options struct {
	// IPv6 also queries over IPv6, on interfaces with any unicast address, and
	// lists a device that has only an IPv6 address (Found.Host). When an
	// interface's query fails, as when it cannot send over one family, each
	// family it has an address of is queried alone, so that the devices on the
	// other one are listed.
	IPv6 bool

	// Services, when not empty, are the mDNS service types to browse instead of
	// ServiceTypes and the types enumerated, such as a custom device's own; then
	// nothing is enumerated. Each is "_<name>._udp" without
	// ".local", the name 1 to 15 letters, digits, '-' or '_'. Found.Service is
	// the entry a device was found under. A malformed entry makes DiscoverAllWith
	// return an error wrapping ErrBadService before anything is sent.
	Services []string
}

// DiscoverAllWith is DiscoverAll with options.
func DiscoverAllWith(timeout time.Duration, opts Options) ([]Found, error) {
	return discover(timeout, opts, queryInterfaces(opts.IPv6), addrFamilies, queryMDNS)
}

// queryFunc makes one mDNS query, as mdns.QueryContext does; the Info of an entry is one
// of rankInfo. For enumService it enumerates service types, as browse does.
type queryFunc func(context.Context, *mdns.QueryParam) error

// discover is DiscoverAllWith on ifaces (the system's default when empty), with
// families as addrFamilies and each query made by do.
func discover(timeout time.Duration, opts Options, ifaces []net.Interface, families func(*net.Interface) (v4, v6 bool), do queryFunc) ([]Found, error) {
	services, err := servicesFor(opts)
	if err != nil {
		return nil, err
	}
	if timeout == 0 {
		timeout = time.Second
	}
	start := time.Now()

	var (
		mu    sync.Mutex
		wg    sync.WaitGroup
		heard []serviceEntry
		errs  []error
		ok    bool
	)
	query := func(service string, iface *net.Interface, timeout time.Duration) {
		defer wg.Done()
		answers := queryFamilies(iface, opts.IPv6, families, func(v4, v6 bool) answer {
			return ask(do, service, iface, timeout, v4, v6)
		})

		mu.Lock()
		defer mu.Unlock()
		for _, a := range answers {
			if a.err != nil {
				errs = append(errs, a.err)
				continue
			}
			ok = true
			for _, e := range a.entries {
				heard = append(heard, serviceEntry{service, e})
			}
		}
	}

	targets := []*net.Interface{nil}
	if len(ifaces) > 0 {
		targets = nil
		for i := range ifaces {
			targets = append(targets, &ifaces[i])
		}
	}
	for _, service := range services {
		for _, iface := range targets {
			wg.Add(1)
			go query(service, iface, timeout)
		}
	}

	// Enumeration, without Options.Services: each sled type learnt on an interface is
	// browsed there for the time left. Its errors are those of the browses.
	if len(opts.Services) == 0 {
		learnt := map[string]bool{}      // the types beyond services
		browsed := map[enumerated]bool{} // and where
		learn := func(service string, iface *net.Interface) {
			mu.Lock()
			defer mu.Unlock()
			at := enumerated{service, 0}
			if iface != nil {
				at.iface = iface.Index
			}
			left := timeout - time.Since(start)
			if browsed[at] || left < minBrowse || slices.ContainsFunc(services, func(s string) bool { return strings.EqualFold(s, service) }) ||
				!learnt[service] && len(learnt) == maxEnumerated {
				return
			}
			learnt[service], browsed[at] = true, true
			wg.Add(1)
			go query(service, iface, left)
		}
		for _, iface := range targets {
			wg.Add(1)
			go func() {
				defer wg.Done()
				queryFamilies(iface, opts.IPv6, families, func(v4, v6 bool) answer {
					return answer{err: run(do, enumService, iface, timeout, v4, v6, func(e *mdns.ServiceEntry) {
						learn(e.Name, iface)
					})}
				})
			}()
		}
	}
	wg.Wait()

	if !ok {
		return nil, errors.Join(errs...)
	}
	seen := map[string]bool{}
	var out []Found
	for _, rank := range rankInfo {
		for _, e := range heard {
			if e.Info == rank {
				out = collect(seen, out, e.service, e.ServiceEntry, opts.IPv6)
			}
		}
	}
	return out, nil
}

// enumerated is a service type learnt by enumeration on the interface of an index, 0
// for the system's default.
type enumerated struct {
	service string
	iface   int
}

// serviceEntry is an entry heard by a query for service.
type serviceEntry struct {
	service string
	*mdns.ServiceEntry
}

// answer is what one query gave: the entries heard, or its error.
type answer struct {
	entries []*mdns.ServiceEntry
	err     error
}

// queryFamilies queries iface with query, over IPv4 and with ipv6 over both
// families at once: one entry is built from the records of both. Such a query
// ends, nothing read, when either family's send fails, so then each family iface
// has an address of is queried alone and their answers returned, IPv4 first: a
// device in both is listed by its IPv4 address, unless that is of a later rank.
func queryFamilies(iface *net.Interface, ipv6 bool, families func(*net.Interface) (v4, v6 bool), query func(v4, v6 bool) answer) []answer {
	first := query(true, ipv6)
	if first.err == nil || !ipv6 {
		return []answer{first}
	}
	v4, v6 := families(iface)
	switch {
	case v4 && v6:
		each := make([]answer, 2)
		var wg sync.WaitGroup
		wg.Go(func() { each[0] = query(true, false) })
		wg.Go(func() { each[1] = query(false, true) })
		wg.Wait()
		return each
	case v4 || v6:
		return []answer{query(v4, v6)}
	}
	return []answer{first}
}

// ask queries service on iface over the families given, for the whole timeout
// unless it fails.
func ask(do queryFunc, service string, iface *net.Interface, timeout time.Duration, v4, v6 bool) answer {
	// The entries are used only once the query has returned.
	var entries []*mdns.ServiceEntry
	err := run(do, service, iface, timeout, v4, v6, func(e *mdns.ServiceEntry) {
		entries = append(entries, e)
	})
	return answer{entries, err}
}

// run is ask, with each entry handed to each as it comes, from one goroutine.
func run(do queryFunc, service string, iface *net.Interface, timeout time.Duration, v4, v6 bool, each func(*mdns.ServiceEntry)) error {
	ch := make(chan *mdns.ServiceEntry, 32)

	// Draining ends with ch and never early, so a query may block on it.
	drained := make(chan struct{})
	go func() {
		defer close(drained)
		for e := range ch {
			each(e)
		}
	}()

	params := mdns.DefaultParams(service)
	params.Entries = ch
	params.Interface = iface
	params.Timeout = timeout
	params.WantUnicastResponse = true
	params.DisableIPv4 = !v4
	params.DisableIPv6 = !v6
	// No deadline context: params.Timeout alone bounds the query.
	err := do(context.Background(), params)
	close(ch)
	<-drained
	return err
}

// servicesFor returns the service types opts browses for the whole timeout:
// opts.Services when it is not empty, each checked by validService, else ServiceTypes.
func servicesFor(opts Options) ([]string, error) {
	if len(opts.Services) == 0 {
		return ServiceTypes, nil
	}
	for _, s := range opts.Services {
		if !validService(s) {
			return nil, fmt.Errorf("%w %q: want _<name>._udp, the name 1 to 15 letters, digits, '-' or '_'", ErrBadService, s)
		}
	}
	return opts.Services, nil
}

// validService reports whether s is "_<name>._udp" (the suffix in any letter
// case), the name 1 to 15 letters, digits, '-' or '_': RFC 6335's length, with
// '_' because the sled types use it.
func validService(s string) bool {
	const suffix = "._udp"
	if len(s) < 1+len(suffix) || s[0] != '_' || !strings.EqualFold(s[len(s)-len(suffix):], suffix) {
		return false
	}
	name := s[1 : len(s)-len(suffix)]
	if len(name) < 1 || len(name) > 15 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// queryInterfaces returns the up, running, multicast-capable, non-loopback
// interfaces that have an IPv4 address, or with ipv6 any unicast IP address.
func queryInterfaces(ipv6 bool) []net.Interface {
	all, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []net.Interface
	for _, i := range all {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagRunning == 0 ||
			i.Flags&net.FlagMulticast == 0 || i.Flags&net.FlagLoopback != 0 {
			continue
		}
		if v4, v6 := addrFamilies(&i); v4 || ipv6 && v6 {
			out = append(out, i)
		}
	}
	return out
}

// addrFamilies reports whether iface has an IPv4 address and whether it has a
// unicast IPv6 one, a link-local one included. The nil interface, the system's
// default, is taken to have both.
func addrFamilies(iface *net.Interface) (v4, v6 bool) {
	if iface == nil {
		return true, true
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return false, false
	}
	return familiesOf(addrs)
}

// familiesOf is addrFamilies of an interface with addrs.
func familiesOf(addrs []net.Addr) (v4, v6 bool) {
	for _, a := range addrs {
		n, isNet := a.(*net.IPNet)
		switch {
		case !isNet:
		case n.IP.To4() != nil:
			v4 = true
		case n.IP.IsGlobalUnicast() || n.IP.IsLinkLocalUnicast():
			v6 = true
		}
	}
	return v4, v6
}

// collect merges one entry into out. A query does not filter by service, so an
// entry whose name is not an instance of service, in any letter case, is skipped.
// Without ipv6 an entry with no IPv4 address is skipped too. With ipv6 its
// IPv6 address is used instead; a link-local one needs the zone it was seen
// on (the query takes it from the packet that carried the AAAA, so an
// answer over IPv4 leaves it empty) and is skipped without one. An entry with
// no usable address is skipped.
func collect(seen map[string]bool, out []Found, service string, e *mdns.ServiceEntry, ipv6 bool) []Found {
	name, ok := instanceName(e.Name, service)
	if !ok {
		return out
	}
	instance := unescape(name)
	host := ""
	switch {
	case e.AddrV4 != nil:
		host = e.AddrV4.String()
	case ipv6 && e.AddrV6IPAddr != nil && e.AddrV6IPAddr.IP != nil:
		a := e.AddrV6IPAddr
		if a.IP.IsLinkLocalUnicast() && a.Zone == "" {
			return out
		}
		host = a.IP.String()
		if a.Zone != "" {
			host += "%" + a.Zone
		}
	default:
		return out
	}
	key := dns.CanonicalName(e.Name)
	if seen[key] {
		return out
	}
	seen[key] = true
	f := Found{
		Instance: instance,
		Service:  service,
		Host:     host,
		Port:     e.Port,
		TXT:      map[string]string{},
	}
	for _, kv := range e.InfoFields {
		k, v, _ := strings.Cut(unescape(kv), "=")
		if _, again := f.TXT[k]; k == "" || again {
			continue
		}
		f.TXT[k] = v
	}
	if id, err := sledclient.DeviceIDFromInstance(instance); err == nil {
		f.DeviceID, f.HasDeviceID = id, true
	}
	return append(out, f)
}

// instanceName returns what precedes service in the DNS name of one of its
// instances, in presentation form; ok is false for any other name.
func instanceName(name, service string) (instance string, ok bool) {
	domain := service + ".local."
	i := len(name) - len(domain)
	// Split: the dot before domain may be an escaped one, inside a label.
	if i < 1 || !strings.EqualFold(name[i:], domain) || !slices.Contains(dns.Split(name), i) {
		return "", false
	}
	return name[:i-1], true
}

// unescape undoes the escapes miekg/dns gives names and TXT strings, "\c" and
// "\DDD" (RFC 1035 section 5.1), except that the octets of a control character,
// and any that are not UTF-8, are left as, or become, "\DDD".
func unescape(s string) string {
	raw := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\\' && i+1 < len(s) {
			i++
			c = s[i]
			if i+2 < len(s) {
				if n, err := strconv.ParseUint(s[i:i+3], 10, 8); err == nil {
					c = byte(n)
					i += 2
				}
			}
		}
		raw = append(raw, c)
	}
	var b strings.Builder
	for len(raw) > 0 {
		r, n := utf8.DecodeRune(raw)
		if r == utf8.RuneError && n == 1 || unicode.IsControl(r) {
			for _, c := range raw[:n] {
				fmt.Fprintf(&b, "\\%03d", c)
			}
		} else {
			b.Write(raw[:n])
		}
		raw = raw[n:]
	}
	return b.String()
}
