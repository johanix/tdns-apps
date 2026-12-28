package traffic

import (
	"crypto/x509"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

// Transport settings, from the shared flags.
var (
	connsPerTarget int    // --conns
	tlsVerify      bool   // --tls-verify
	caFile         string // --ca-file
	serverName     string // --server-name
	dohPath        string // --doh-path
)

// rootCAs are the roots --ca-file names, nil for the system's.
var rootCAs *x509.CertPool

// loadRoots reads the CA certificates of --ca-file; "" is nil, the
// system's roots.
func loadRoots(path string) (*x509.CertPool, error) {
	if path == "" {
		return nil, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(b) {
		return nil, fmt.Errorf("%s: no PEM certificate in it", path)
	}
	return pool, nil
}

// discoverOut is where discovery prints what it found; nil means the
// log, for a run that may be detached.
var discoverOut io.Writer

// target is one address queries go to, with an endpoint for each
// transport in --transport. Queries to it go round-robin over them,
// weighted where discovery found an oots signal.
type target struct {
	key  string // the address, or the target as given (discovery)
	eps  []*endpoint
	seq  []int // the order of a weighted round; nil: eps in turn
	next atomic.Uint64
}

// setWeights makes queries go over t's endpoints by weight, one
// weight per endpoint: a smooth weighted round-robin (the kind nginx
// uses), worked out once as the order of one round, so that it is
// deterministic and the endpoints are interleaved rather than taken
// in runs. Equal weights leave plain round-robin.
func (t *target) setWeights(w []int) {
	t.seq = nil
	if len(w) != len(t.eps) || len(w) == 0 {
		return
	}
	g, equal := 0, true
	for _, x := range w {
		if x <= 0 {
			return
		}
		g = int(gcd(uint64(g), uint64(x)))
		equal = equal && x == w[0]
	}
	if equal {
		return
	}
	total := 0
	for i := range w {
		total += w[i] / g
	}
	cur := make([]int, len(w))
	for range total {
		best := 0
		for i := range w {
			cur[i] += w[i] / g
			if cur[i] > cur[best] {
				best = i
			}
		}
		cur[best] -= total
		t.seq = append(t.seq, best)
	}
}

// pick returns the endpoint for the next query to t, round-robin
// over the endpoints, or over the order of a weighted round
// (setWeights). The names rotate too, nnames of them, so plain k mod
// the round would give a name the same endpoint every time when the
// counts share a factor (3 zones over 3 transports: each zone always
// over one). So then the rotation shifts by one each time the two
// line up again: every name meets every endpoint, and each endpoint
// still gets its share. Counts with no common factor, one name among
// them, meet every pair as they are, and get plain round-robin.
func (t *target) pick(nnames int) *endpoint {
	k := t.next.Add(1) - 1
	n := uint64(len(t.eps))
	if len(t.seq) > 0 {
		n = uint64(len(t.seq))
	}
	nn := uint64(max(nnames, 1))
	i := k % n
	if g := gcd(nn, n); g != 1 {
		period := nn / g * n
		i = (k + k/period) % n
	}
	if len(t.seq) > 0 {
		return t.eps[t.seq[i]]
	}
	return t.eps[i]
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
					roots:    rootCAs,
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
