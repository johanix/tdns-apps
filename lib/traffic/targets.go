package traffic

import (
	"io"
	"log"
	"net"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

// Transport settings, from the shared flags.
var (
	connsPerTarget int    // --conns
	tlsVerify      bool   // --tls-verify
	serverName     string // --server-name
	dohPath        string // --doh-path
)

// discoverOut is where discovery prints what it found; nil means the
// log, for a run that may be detached.
var discoverOut io.Writer

// target is one address queries go to, with an endpoint for each
// transport in --transport. Queries to it go round-robin over them.
type target struct {
	key  string // the address, or the target as given (discovery)
	eps  []*endpoint
	next atomic.Uint64
}

// pick returns the endpoint for the next query to t, round-robin.
// The names rotate too, nnames of them, so plain k mod transports
// would give a name the same transport every time when the counts
// share a factor (3 zones over 3 transports: each zone always over
// one). So then the rotation shifts by one each time the two line up
// again: every name meets every transport, and each transport still
// gets its share. Counts with no common factor, one name among them,
// meet every pair as they are, and get plain round-robin.
func (t *target) pick(nnames int) *endpoint {
	k := t.next.Add(1) - 1
	n := uint64(len(t.eps))
	nn := uint64(max(nnames, 1))
	g := gcd(nn, n)
	if g == 1 {
		return t.eps[k%n]
	}
	period := nn / g * n
	return t.eps[(k+k/period)%n]
}

func gcd(a, b uint64) uint64 {
	for b != 0 {
		a, b = b, a%b
	}
	return a
}

func targetKeys(ts []*target) []string {
	keys := make([]string, len(ts))
	for i, t := range ts {
		keys[i] = t.key
	}
	return keys
}

// closeTargets closes the connections of targets that are no longer
// used, after the queries still in flight on them have had their time.
func closeTargets(ts []*target, after time.Duration) {
	if len(ts) == 0 {
		return
	}
	go func() {
		time.Sleep(after)
		for _, t := range ts {
			for _, ep := range t.eps {
				ep.close()
			}
		}
	}()
}

// familyOK applies -4 and -6.
func familyOK(ip net.IP) bool {
	v4 := ip.To4() != nil
	return !(ipv4Only && !v4) && !(ipv6Only && v4)
}

// buildTargets expands each target (IP or hostname) into one target
// per address, each with an endpoint per --transport item. Nothing
// connects yet. With probe, each endpoint is sent one query matching
// what the generator will send (same qname and qtype); the probe is
// informational only, and keeps the target whatever comes back, so
// that a slow start does not silently remove an address family. It
// also opens the kept-open connections ahead of the load.
func buildTargets(names []string, qnames []string, probe bool,
	stats *statsTable) []*target {
	specs, disc, err := parseTransports(trafficTransport)
	if err != nil {
		log.Fatalf("bad --transport: %v", err) // checked by the caller
	}
	if disc {
		w := discoverOut
		if w == nil {
			w = log.Writer()
		}
		return discoverTargets(names, qnames, probe, stats, w)
	}

	var targets []*target
	for _, name := range names {
		ips, err := lookupIP(name)
		if err != nil {
			log.Printf("Error resolving target %s: %v", name, err)
			continue
		}
		log.Printf("Target %s resolved to %d address(es): %v",
			name, len(ips), ips)
		// TLS needs a name to send and check: the target's own, or
		// --server-name for a target given as an address.
		sni := serverName
		if net.ParseIP(name) == nil {
			sni = name
		}
		for _, ip := range ips {
			if !familyOK(ip) {
				log.Printf("Skipping %s (-4 or -6 set)", ip)
				continue
			}
			t := &target{key: ip.String()}
			for _, sp := range specs {
				t.eps = append(t.eps, newEndpoint(endpointConfig{
					kind:     sp.kind,
					ip:       ip,
					port:     effectivePort(sp, trafficPort),
					host:     t.key,
					sni:      sni,
					verify:   tlsVerify,
					dohPath:  dohPath,
					httpHost: sni,
					conns:    connsPerTarget,
				}, stats.get(t.key, sp.kind)))
			}
			if probe {
				probeTarget(t, qnames)
			}
			targets = append(targets, t)
		}
	}
	return targets
}

// probeTarget sends one query to each of t's endpoints, with
// --privacy as the load has it, and logs how it went.
func probeTarget(t *target, qnames []string) {
	probeName := "."
	if len(qnames) > 0 {
		probeName = dns.Fqdn(qnames[0])
	}
	probeType, _ := parseQType(trafficQType) // checked by the caller
	if probeType == 0 {
		probeType = dns.TypeA // --qtype random
	}
	for _, ep := range t.eps {
		ceiling.wait()
		m := new(dns.Msg)
		m.SetQuestion(probeName, probeType)
		addPrivacy(m, privacy)
		r, err := ep.exchange(m)
		if err != nil {
			log.Printf("Warning: probe %s %s to %s failed: %v "+
				"— keeping target anyway", probeName,
				dns.TypeToString[probeType], ep.label(), err)
			continue
		}
		log.Printf("Probe %s %s to %s: %s", probeName,
			dns.TypeToString[probeType], ep.label(),
			dns.RcodeToString[r.Rcode])
	}
}
