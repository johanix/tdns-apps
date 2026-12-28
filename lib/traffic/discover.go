package traffic

/*
 * --transport discover: ask each target which transports it offers,
 * and send it the load over them by the share each should get.
 *
 * The asking is tdns's discovery package (v2/core/discovery), which
 * dog +discover uses too: it decides resolver or auth server, reads
 * the SVCB signal (alpn for a resolver, oots for an auth server),
 * judges a resolver's endpoints (RFC 9462) and gives each endpoint
 * the share a tdns resolver would. What is left here is the run's
 * flags as its Config, and the target built from what it found: an
 * endpoint per transport and address, sent to by weight (setWeights).
 */

import (
	"context"
	"fmt"
	"io"
	"net"
	"time"

	core "github.com/johanix/tdns/v2/core"
	"github.com/johanix/tdns/v2/core/discovery"
	"github.com/miekg/dns"
)

// ddrStrict refuses a resolver's endpoints that are neither verified
// nor opportunistic (--ddr-strict).
var ddrStrict bool

// What tests stand in for, so that none asks a real server. The zero
// values leave the package's own: its timeout per answer, the first
// nameserver in /etc/resolv.conf, and a PTR asked of that.
var (
	discoverTimeout time.Duration
	systemResolver  func() string
	lookupPTR       func(ctx context.Context, ip net.IP) string
)

// discoverConfig is the run's flags as discovery takes them. Its
// queries carry --privacy and take --max-qps slots, like every other
// query of the run; the handshakes that judge a resolver's endpoints
// are not queries.
func discoverConfig() discovery.Config {
	fam := core.FamilyAny
	switch {
	case ipv4Only:
		fam = core.FamilyIPv4
	case ipv6Only:
		fam = core.FamilyIPv6
	}
	return discovery.Config{
		Port:        trafficPort,
		ServerName:  serverName,
		Family:      fam,
		Timeout:     discoverTimeout,
		DialTimeout: dialTimeout,
		DoHPath:     dohPath,
		RootCAs:     rootCAs,
		Strict:      ddrStrict,
		StrictFlag:  "--ddr-strict",
		NoNameHint:  "give --server-name",
		Prepare:     func(m *dns.Msg) { addPrivacy(m, privacy) },
		Pace:        func() { ceiling.wait() },
		LookupIP: func(_ context.Context, name string) ([]net.IP, error) {
			return lookupIP(name)
		},
		SystemResolver: systemResolver,
		LookupPTR:      lookupPTR,
	}
}

// discoverTargets runs discovery for each target and builds a target
// of each from what it found, printing the findings to w. A target
// whose discovery finds nothing usable is dropped.
func discoverTargets(names []string, qnames []string, probe bool,
	stats *statsTable, w io.Writer) []*target {
	cfg := discoverConfig()
	var targets []*target
	for _, name := range names {
		d, err := discovery.Discover(context.Background(), name, cfg)
		if err != nil {
			fmt.Fprintf(w, "discover %s: failed: %v\n", name, err)
			continue
		}
		d.Print(w)
		t := &target{key: name}
		var weights []int
		for _, e := range d.Usable() {
			t.eps = append(t.eps, newEndpoint(endpointConfig{
				kind:     e.Transport,
				ip:       e.IP,
				port:     e.Port,
				host:     t.key,
				sni:      e.SNI,
				verify:   tlsVerify,
				roots:    rootCAs,
				dohPath:  e.DoHPath,
				httpHost: e.HTTPHost,
				conns:    connsPerTarget,
			}, stats.get(t.key, e.Transport)))
			weights = append(weights, e.Share)
		}
		if len(t.eps) == 0 {
			fmt.Fprintf(w, "discover %s: nothing usable, target dropped\n",
				name)
			continue
		}
		t.setWeights(weights)
		if probe {
			probeTarget(t, qnames)
		}
		targets = append(targets, t)
	}
	return targets
}
