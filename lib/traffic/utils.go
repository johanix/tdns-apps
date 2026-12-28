package traffic

import (
	"crypto/md5"
	"fmt"
	"log"
	"math/rand"
	"net"
	"strings"
	"time"

	"github.com/miekg/dns"
	"github.com/spf13/viper"
)

var maxQPS int
var trafficQName string
var trafficQType string
var trafficTransport string
var targetList []string
var rampUpDuration time.Duration
var sustainDuration time.Duration
var rampDownDuration time.Duration
var cycleDuration time.Duration
var ipv4Only bool
var ipv6Only bool
var trafficPort int
var qpsCeiling int

// weightedQTypes defines the pool and relative weights for --qtype=random.
// The weights produce a realistic-looking distribution where common types
// dominate and exotic types appear occasionally.
var weightedQTypes = []struct {
	qtype  uint16
	weight int
}{
	{dns.TypeA, 40},
	{dns.TypeAAAA, 20},
	{dns.TypeMX, 10},
	{dns.TypeTXT, 8},
	{dns.TypeNS, 5},
	{dns.TypeSOA, 5},
	{dns.TypeCNAME, 4},
	{dns.TypeSRV, 3},
	{dns.TypePTR, 2},
	{dns.TypeDS, 2},
	{dns.TypeDNSKEY, 1},
}

var weightedQTypePool []uint16

func init() {
	for _, wt := range weightedQTypes {
		for i := 0; i < wt.weight; i++ {
			weightedQTypePool = append(weightedQTypePool, wt.qtype)
		}
	}
}

// parseQType resolves the --qtype flag to a miekg/dns type code.
// Accepts names like "A", "AAAA", "MX", "TYPE65" (case-insensitive).
// The special value "random" returns 0 — callers must then use
// pickQType to draw a fresh type for each query.
func parseQType(s string) (uint16, error) {
	s = strings.ToUpper(strings.TrimSpace(s))
	if s == "" {
		return dns.TypeA, nil
	}
	if s == "RANDOM" {
		return 0, nil
	}
	if t, ok := dns.StringToType[s]; ok {
		return t, nil
	}
	return 0, fmt.Errorf("unknown RR type: %s", s)
}

// pickQType returns a weighted-random type from the pool.
func pickQType() uint16 {
	return weightedQTypePool[rand.Intn(len(weightedQTypePool))]
}

// checkQueryFlags fails on query flags that would otherwise only fail
// later: in a running server that is being reconfigured, or mid-run.
func checkQueryFlags() {
	if ipv4Only && ipv6Only {
		log.Fatal("cannot use both -4 and -6")
	}
	if _, err := parseQType(trafficQType); err != nil {
		log.Fatalf("bad --qtype: %v", err)
	}
	if trafficPort < 0 || trafficPort > 65535 {
		log.Fatalf("bad --port %d: want 1-65535, or 0 for the "+
			"transport's own", trafficPort)
	}
	if _, _, err := parseTransports(trafficTransport); err != nil {
		log.Fatalf("bad --transport: %v", err)
	}
	if connsPerTarget < 1 || connsPerTarget > 64 {
		log.Fatalf("bad --conns %d: want 1-64", connsPerTarget)
	}
	roots, err := loadRoots(caFile)
	if err != nil {
		log.Fatalf("bad --ca-file: %v", err)
	}
	rootCAs = roots
	if err := checkMax(maxQPS); err != nil {
		log.Fatalf("bad --max %v", err)
	}
	if qpsCeiling < 0 {
		log.Fatalf("bad --max-qps %d: want 0 (none) or more", qpsCeiling)
	}
	ceiling.set(qpsCeiling)
}

// checkMax checks a --max value. A negative one used to be taken,
// and the run then sent nothing.
func checkMax(n int) error {
	if n < 0 {
		return fmt.Errorf("%d: want 0 or more", n)
	}
	return nil
}

func getNames() []string {
	src := viper.GetStringSlice("traffic.names")
	if trafficQName != "" {
		src = []string{trafficQName}
	}
	names := make([]string, 0, len(src))
	for _, n := range src {
		names = append(names, dns.Fqdn(n))
	}
	return names
}

// lookupIP resolves name, taking two --max-qps slots (A and AAAA) if
// that means asking the resolver: the ceiling counts the queries this
// process causes, not only the ones it sends itself. Two is an
// estimate: the system resolver may send more (search domains,
// retries), and the ceiling does not see those. Lookups are of
// target names, at start and on a reconfigure, not under load.
func lookupIP(name string) ([]net.IP, error) {
	if ip := net.ParseIP(name); ip != nil {
		return []net.IP{ip}, nil
	}
	ceiling.wait()
	ceiling.wait()
	return net.LookupIP(name)
}

// rampSteps returns how many one-second steps a ramp between 0 and top
// qps that lasts d takes: one for each second of d, but no more than
// top, since a step changes the rate by at least 1 qps. So a ramp
// lasts d, or ends early if d is longer than top seconds. A ramp
// under a second is an error.
func rampSteps(top int, d time.Duration) (int, error) {
	secs := int(d / time.Second)
	if secs < 1 {
		return 0, fmt.Errorf("%v is under 1s", d)
	}
	return max(min(secs, top), 0), nil
}

// rampRates returns the rate for each of the n seconds of a ramp
// between 0 and top. Up ends at top and down at 0, wherever top/n
// rounds.
func rampRates(top, n int, up bool) []int {
	rates := make([]int, n)
	for i := range rates {
		k := i + 1 // up: steps 1 to n
		if !up {
			k = n - 1 - i // down: n-1 to 0
		}
		rates[i] = top * k / n
	}
	return rates
}

func rampUp(g *generator, duration time.Duration) {
	fmt.Printf("Ramping up to %d qps over %v\n", maxQPS, duration)
	n, _ := rampSteps(maxQPS, duration) // checked by the caller
	for _, qps := range rampRates(maxQPS, n, true) {
		g.second(qps)
		time.Sleep(time.Second)
	}
}

func sustain(g *generator, duration time.Duration) {
	fmt.Printf("Sustaining traffic at %d qps for %v\n", maxQPS, duration)
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	timeout := time.After(duration)
	for {
		select {
		case <-ticker.C:
			g.second(maxQPS)
		case <-timeout:
			return
		}
	}
}

func rampDown(g *generator, duration time.Duration) {
	fmt.Printf("Ramping down to 0 qps over %v\n", duration)
	n, _ := rampSteps(maxQPS, duration) // checked by the caller
	for _, qps := range rampRates(maxQPS, n, false) {
		g.second(qps)
		time.Sleep(time.Second)
	}
}

var currentnum int

func CurrentDGA(dgaalg, seed, basename string) string {
	var name string
	switch dgaalg {
	case "md5+time":
		currenttime := time.Now().Format("2006-01-02 15:04:05")
		input := seed + currenttime
		md5hash := md5.Sum([]byte(input))

		for i := 0; i < 16; i++ {
			name += string('a' + md5hash[i]%26)
		}
	case "linear":
		currentnum++
		name = fmt.Sprintf("x%07d", currentnum) // Starting with 1, you can increment this number as needed
	default:
		log.Fatalf("Unknown DGA algorithm: %s", dgaalg)
	}
	return under(name, basename)
}

// sendDGAQueries sends one query for name to each target, without
// waiting for the answers.
func sendDGAQueries(s *sender, targets []*target, name string,
	o queryOpts) {
	qt := dns.TypeToString[o.qtype]
	if o.qtype == 0 {
		qt = "random"
	}
	log.Printf("dga: %s %s to %d targets", name, qt, len(targets))
	s.pace(time.Now(), plan{
		targets:   targets,
		names:     []string{name},
		qps:       1,
		queryOpts: o,
	})
}

func ParseDGA(dgaalg string) (string, error) {
	switch alg := strings.ToLower(dgaalg); alg {
	case "linear", "md5+time":
		return alg, nil
	default:
		return "", fmt.Errorf("unknown DGA algorithm: %s (must be md5+time or linear)", dgaalg)
	}
}
