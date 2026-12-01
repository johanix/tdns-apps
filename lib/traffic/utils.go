package traffic

import (
	"crypto/md5"
	"fmt"
	"log"
	"math/rand"
	"net"
	"strconv"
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
	if trafficPort < 1 || trafficPort > 65535 {
		log.Fatalf("bad --port %d: want 1-65535", trafficPort)
	}
	if qpsCeiling < 0 {
		log.Fatalf("bad --max-qps %d: want 0 (none) or more", qpsCeiling)
	}
	ceiling.set(qpsCeiling)
}

// makeClients returns one or two dns.Clients based on the --transport
// flag. For "udp" or "tcp" it returns a single client; for "both" it
// returns two (one UDP, one TCP). Callers round-robin across the slice.
func makeClients(transport string) []*dns.Client {
	switch strings.ToLower(transport) {
	case "tcp":
		return []*dns.Client{{Net: "tcp", Timeout: queryTimeout}}
	case "both":
		return []*dns.Client{
			{Net: "udp", Timeout: queryTimeout},
			{Net: "tcp", Timeout: queryTimeout},
		}
	default:
		return []*dns.Client{{Net: "udp", Timeout: queryTimeout}}
	}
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

// resolveTargets expands each target (IP or hostname) into one or more
// "ip:port" addresses, port being --port. Each address is probed once
// with a query matching what the generator will actually send (same
// qname, same qtype, same port). The probe is informational only —
// addresses are kept in the returned list regardless of the probe
// outcome, so transient failures or firewall quirks at startup do not
// silently remove an entire address family.
func resolveTargets(targets, names []string) []string {
	if ipv4Only && ipv6Only {
		log.Fatal("Cannot specify both -4 and -6")
	}

	// Pick a representative qname/qtype for the probe. These match what
	// the sender will use for real traffic, so a working probe implies
	// the actual workload will be accepted too.
	probeName := "."
	if len(names) > 0 {
		probeName = dns.Fqdn(names[0])
	}
	probeType, err := parseQType(trafficQType)
	if err != nil {
		log.Fatalf("Invalid --qtype: %v", err)
	}
	if probeType == 0 {
		// --qtype=random: just pick A for the probe.
		probeType = dns.TypeA
	}

	var resolved []string
	client := &dns.Client{Timeout: queryTimeout}
	port := strconv.Itoa(trafficPort)
	for _, target := range targets {
		ips, err := lookupIP(target)
		if err != nil {
			log.Printf("Error resolving target %s: %v", target, err)
			continue
		}
		log.Printf("Target %s resolved to %d address(es): %v", target, len(ips), ips)
		for _, ip := range ips {
			isV4 := ip.To4() != nil
			if ipv4Only && !isV4 {
				log.Printf("Skipping %s (--ipv4 set)", ip)
				continue
			}
			if ipv6Only && isV4 {
				log.Printf("Skipping %s (--ipv6 set)", ip)
				continue
			}
			address := net.JoinHostPort(ip.String(), port)
			m := new(dns.Msg)
			m.SetQuestion(probeName, probeType)
			ceiling.wait()
			_, _, err := client.Exchange(m, address)
			if err != nil {
				log.Printf("Warning: probe %s %s to %s failed: %v — keeping target anyway",
					probeName, dns.TypeToString[probeType], address, err)
			} else {
				log.Printf("Probe %s %s to %s succeeded",
					probeName, dns.TypeToString[probeType], address)
			}
			resolved = append(resolved, address)
		}
	}
	return resolved
}

// lookupIP resolves name, taking two --max-qps slots (A and AAAA) if
// that means asking the resolver: the ceiling counts every query this
// process causes, not only the ones it sends itself.
func lookupIP(name string) ([]net.IP, error) {
	if ip := net.ParseIP(name); ip != nil {
		return []net.IP{ip}, nil
	}
	ceiling.wait()
	ceiling.wait()
	return net.LookupIP(name)
}

// rampStep returns how much the rate changes each second for a ramp
// between 0 and top qps that lasts d. It is at least 1, so that a ramp
// lasting longer than top seconds still ends (it then ends early).
// A ramp under a second has no step at all and is an error.
func rampStep(top int, d time.Duration) (int, error) {
	secs := int(d / time.Second)
	if secs < 1 {
		return 0, fmt.Errorf("%v is under 1s", d)
	}
	step := top / secs
	if step < 1 {
		step = 1
	}
	return step, nil
}

func rampUp(g *generator, duration time.Duration) {
	fmt.Printf("Ramping up to %d qps over %v\n", maxQPS, duration)
	step, _ := rampStep(maxQPS, duration) // checked by the caller
	for qps := 0; qps <= maxQPS; qps += step {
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
	step, _ := rampStep(maxQPS, duration) // checked by the caller
	for qps := maxQPS; qps >= 0; qps -= step {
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
	return name + "." + basename
}

// sendDGAQueries sends one query for name to each target, without
// waiting for the answers.
func sendDGAQueries(s *sender, targets []string, name string,
	qtype uint16, clients []*dns.Client) {
	qt := dns.TypeToString[qtype]
	if qtype == 0 {
		qt = "random"
	}
	log.Printf("dga: %s %s to %d targets", name, qt, len(targets))
	s.pace(time.Now(), plan{
		targets: targets,
		names:   []string{name},
		qps:     1,
		clients: clients,
		qtype:   qtype,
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
