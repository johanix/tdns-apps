/*
 * Pins what is left of discovery here: the run's flags as the
 * Config of tdns's discovery package, and the target built from what
 * it found (endpoints, DoH host and URL, the weighted round). How
 * the signal is read, the verdicts and the shares are the package's,
 * and its own tests pin them.
 */

package traffic

import (
	"context"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	core "github.com/johanix/tdns/v2/core"
	"github.com/johanix/tdns/v2/core/discovery"
	"github.com/miekg/dns"
)

// fakeServer answers SVCB queries the way a test needs: with the RA
// bit set or clear, and records per name. It counts the questions it
// was asked.
type fakeServer struct {
	ra      bool
	answers map[string][]string

	mu    sync.Mutex
	asked []string
}

func (f *fakeServer) total() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.asked)
}

// start serves f over UDP on addr, and returns its address.
func (f *fakeServer) start(t *testing.T, addr string) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		t.Skipf("cannot listen on %s: %v", addr, err)
	}
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(
		func(w dns.ResponseWriter, m *dns.Msg) {
			q := strings.ToLower(m.Question[0].Name)
			f.mu.Lock()
			f.asked = append(f.asked, q)
			f.mu.Unlock()
			r := new(dns.Msg).SetReply(m)
			r.RecursionAvailable = f.ra
			for _, l := range f.answers[q] {
				rr, err := dns.NewRR(l)
				if err != nil {
					t.Errorf("%s: %v", l, err)
					continue
				}
				r.Answer = append(r.Answer, rr)
			}
			w.WriteMsg(r)
		})}
	go srv.ActivateAndServe()
	t.Cleanup(func() { srv.Shutdown() })
	return pc.LocalAddr().String()
}

func portOf(t *testing.T, addr string) int {
	_, p, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	var n int
	fmt.Sscan(p, &n)
	return n
}

// withQueryGlobals saves the globals discovery reads, and puts the
// system resolver and the PTR lookup out of reach, so that no test
// asks a real server.
func withQueryGlobals(t *testing.T) {
	savedPort, savedName, savedPath := trafficPort, serverName, dohPath
	saved4, saved6, savedStrict := ipv4Only, ipv6Only, ddrStrict
	savedRes, savedPTR, savedTimeout := systemResolver, lookupPTR, discoverTimeout
	t.Cleanup(func() {
		trafficPort, serverName, dohPath = savedPort, savedName, savedPath
		ipv4Only, ipv6Only, ddrStrict = saved4, saved6, savedStrict
		systemResolver, lookupPTR, discoverTimeout = savedRes, savedPTR, savedTimeout
	})
	systemResolver = func() string { return "" }
	lookupPTR = func(context.Context, net.IP) string { return "" }
	discoverTimeout = 300 * time.Millisecond
}

// target starts f as the target at 127.0.0.1 and points --port at it.
func (f *fakeServer) target(t *testing.T) {
	trafficPort = portOf(t, f.start(t, "127.0.0.1:0"))
}

// The endpoints discovery reports are made with these kinds, so they
// must be the package's transport tokens.
func TestKindsAreDiscoveryTokens(t *testing.T) {
	for _, k := range [][2]string{{kindUDP, discovery.KindUDP},
		{kindTCP, discovery.KindTCP}, {kindDoT, discovery.KindDoT},
		{kindDoQ, discovery.KindDoQ}, {kindDoH, discovery.KindDoH}} {
		if k[0] != k[1] {
			t.Errorf("kind %q, discovery says %q", k[0], k[1])
		}
	}
}

// Each flag discovery uses reaches its Config.
func TestDiscoverConfigFromFlags(t *testing.T) {
	withQueryGlobals(t)
	savedPrivacy := privacy
	t.Cleanup(func() { privacy = savedPrivacy })
	savedRoots := rootCAs
	t.Cleanup(func() { rootCAs = savedRoots })
	rootCAs = x509.NewCertPool()
	trafficPort, serverName, dohPath = 5353, "ns.example.test", "/q"
	ddrStrict, privacy = true, privacyChoice{true, privacyOpportunistic}
	for _, c := range []struct {
		v4, v6 bool
		want   core.AddrFamily
	}{
		{false, false, core.FamilyAny},
		{true, false, core.FamilyIPv4},
		{false, true, core.FamilyIPv6},
	} {
		ipv4Only, ipv6Only = c.v4, c.v6
		if got := discoverConfig().Family; got != c.want {
			t.Errorf("-4 %v -6 %v: family %v, want %v", c.v4, c.v6, got, c.want)
		}
	}
	cfg := discoverConfig()
	if cfg.Port != 5353 || cfg.ServerName != "ns.example.test" ||
		cfg.DoHPath != "/q" || cfg.RootCAs != rootCAs || !cfg.Strict ||
		cfg.StrictFlag != "--ddr-strict" ||
		cfg.NoNameHint != "give --server-name" ||
		cfg.Timeout != discoverTimeout || cfg.DialTimeout != dialTimeout {
		t.Errorf("config %+v", cfg)
	}
	m := new(dns.Msg)
	m.SetQuestion("_dns.resolver.arpa.", dns.TypeSVCB)
	cfg.Prepare(m)
	if opt := m.IsEdns0(); opt == nil || len(opt.Option) != 1 {
		t.Errorf("Prepare left no privacy option: %v", m)
	}
	if ip, err := cfg.LookupIP(context.Background(), "192.0.2.1"); err != nil ||
		len(ip) != 1 || !ip[0].Equal(net.ParseIP("192.0.2.1")) {
		t.Errorf("LookupIP(192.0.2.1) = %v, %v", ip, err)
	}
}

// The report names this tool's flags: --server-name for an auth
// server given as an address with no PTR, --ddr-strict for the
// endpoints it refuses. A target left with nothing usable is dropped.
func TestReportNamesTheFlags(t *testing.T) {
	withQueryGlobals(t)
	f := &fakeServer{} // RA clear: an auth server, no signal
	f.target(t)
	var out strings.Builder
	ts := discoverTargets([]string{"127.0.0.1"}, nil, false, newStatsTable(), &out)
	defer closeTargets(ts, 0)
	if want := "no name (no PTR); give --server-name"; !strings.Contains(out.String(), want) {
		t.Errorf("report lacks %q:\n%s", want, out.String())
	}
	if len(ts) != 1 || len(ts[0].eps) != 1 || ts[0].eps[0].kind != kindUDP {
		t.Errorf("targets %v, want one with udp:\n%s", ts, out.String())
	}

	// A resolver at ::1 that names a DoT endpoint at another address:
	// unverified (the handshake is refused), so --ddr-strict refuses it.
	r := &fakeServer{ra: true, answers: map[string][]string{
		"_dns.resolver.arpa.": {"_dns.resolver.arpa. 60 IN SVCB 1 " +
			"dns.example.test. alpn=dot port=1 ipv4hint=127.0.0.1"}}}
	trafficPort = portOf(t, r.start(t, "[::1]:0"))
	ddrStrict = true
	out.Reset()
	ts = discoverTargets([]string{"::1"}, nil, false, newStatsTable(), &out)
	for _, want := range []string{"1 of 1 endpoint refused (--ddr-strict)",
		"discover ::1: nothing usable, target dropped"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("report lacks %q:\n%s", want, out.String())
		}
	}
	if len(ts) != 0 {
		closeTargets(ts, 0)
		t.Errorf("targets %v, want none", ts)
	}
}

// The DoH Host and URL authority of an endpoint found through
// resolver.arpa is the resolver's address: an IPv6 one in brackets,
// with the port unless it is 443.
func TestDiscoveredDoHHostIsAnAuthority(t *testing.T) {
	withQueryGlobals(t)
	f := &fakeServer{ra: true, answers: map[string][]string{
		"_dns.resolver.arpa.": {
			"_dns.resolver.arpa. 60 IN SVCB 1 . alpn=h2 port=1 " +
				"dohpath=/dns-query{?dns}",
			"_dns.resolver.arpa. 60 IN SVCB 2 . alpn=h2 " +
				"dohpath=/dns-query{?dns}"},
	}}
	trafficPort = portOf(t, f.start(t, "[::1]:0"))
	var out strings.Builder
	ts := discoverTargets([]string{"::1"}, nil, false, newStatsTable(), &out)
	if len(ts) != 1 || len(ts[0].eps) != 2 {
		t.Fatalf("targets %v, want one with two endpoints:\n%s",
			ts, out.String())
	}
	defer closeTargets(ts, 0)
	for i, want := range []string{"[::1]:1", "[::1]"} {
		if got := ts[0].eps[i].httpHost; got != want {
			t.Errorf("endpoint %d: Host %q, want %q", i, got, want)
		}
	}
	if got := ts[0].eps[0].dohURL; got != "https://[::1]:1/dns-query" {
		t.Errorf("URL %q", got)
	}
}

// discoverOOTS discovers an auth server at 127.0.0.1 whose signal is
// oots, and returns its target.
func discoverOOTS(t *testing.T, oots string) (*target, string) {
	t.Helper()
	withQueryGlobals(t)
	o := "_dns.ns1.example.test."
	f := &fakeServer{answers: map[string][]string{
		o: {o + ` 60 IN SVCB 1 . oots="` + oots + `"`}}}
	f.target(t)
	serverName = "ns1.example.test"
	var out strings.Builder
	ts := discoverTargets([]string{"127.0.0.1"}, nil, false, newStatsTable(), &out)
	if len(ts) != 1 {
		t.Fatalf("%s: targets %v:\n%s", oots, ts, out.String())
	}
	t.Cleanup(func() { closeTargets(ts, 0) })
	return ts[0], out.String()
}

// The shares discovery gives become the target's weighted round: in
// a whole number of rounds each transport gets its share exactly,
// and every name meets every endpoint.
func TestPickByWeight(t *testing.T) {
	for _, c := range []struct {
		oots  string
		names int
		want  string // queries per kind in 100 rounds
	}{
		{"doq:50", 1, "udp:50 doq:50"},
		{"dot:30,doq:30", 3, "udp:40 dot:30 doq:30"},
		{"dot:80,doq:60", 2, "dot:57 doq:43"},
		{"udp:20,dot:60", 5, "udp:20 dot:80"},
		{"udp:0,dot:30", 4, "dot:100"},
	} {
		tg, out := discoverOOTS(t, c.oots)
		round := max(len(tg.seq), len(tg.eps))
		// A whole number of rounds that also lines up with the names.
		n := round * c.names * 100
		count := map[string]int{}
		met := map[[2]string]bool{}
		for k := 0; k < n; k++ {
			ep := tg.pick(c.names)
			count[ep.kind]++
			met[[2]string{fmt.Sprint(k % c.names), ep.kind}] = true
		}
		var got []string
		for _, k := range []string{kindUDP, kindDoT, kindDoQ, kindDoH} {
			v, ok := count[k]
			if !ok {
				continue
			}
			got = append(got, fmt.Sprintf("%s:%d", k, (v*100+n/2)/n))
			if v%(c.names*100) != 0 {
				t.Errorf("%s: %s got %d of %d, not whole rounds", c.oots, k, v, n)
			}
		}
		if strings.Join(got, " ") != c.want {
			t.Errorf("%s: %s, want %s\n%s", c.oots, strings.Join(got, " "),
				c.want, out)
		}
		if len(met) != c.names*len(tg.eps) {
			t.Errorf("%s: %d name-endpoint pairs met, want %d", c.oots,
				len(met), c.names*len(tg.eps))
		}
	}
}

// Equal weights are plain round-robin: no weighted round at all.
func TestSetWeightsEqualIsRoundRobin(t *testing.T) {
	tg := &target{eps: []*endpoint{{kind: "a"}, {kind: "b"}, {kind: "c"}}}
	tg.setWeights([]int{2, 2, 2})
	if tg.seq != nil {
		t.Errorf("seq %v for equal weights", tg.seq)
	}
	tg.setWeights([]int{1, 2})
	if tg.seq != nil {
		t.Errorf("seq %v for a weight per endpoint missing", tg.seq)
	}
	// Smooth: the heavy endpoint is spread out, not taken in a run.
	tg.setWeights([]int{3, 1, 1})
	if fmt.Sprint(tg.seq) != "[0 1 0 2 0]" {
		t.Errorf("seq %v, want the smooth order [0 1 0 2 0]", tg.seq)
	}
}

// End to end through discovery: a battery of a whole number of
// rounds hits the shares exactly.
func TestDiscoveredTargetIsWeighted(t *testing.T) {
	tg, out := discoverOOTS(t, "dot:30,doq:30")
	count := map[string]int{}
	for k := 0; k < 1000; k++ {
		count[tg.pick(1).kind]++
	}
	if fmt.Sprint(count) != "map[doq:300 dot:300 udp:400]" {
		t.Errorf("1000 queries: %v\n%s", count, out)
	}
}

// Discovery's queries take --max-qps slots: with a ceiling, asking
// takes its time.
func TestDiscoveryIsPaced(t *testing.T) {
	withQueryGlobals(t)
	saved := ceiling.limit()
	t.Cleanup(func() { ceiling.set(saved) })
	f := &fakeServer{} // auth, no signal, no PTR: one question
	f.target(t)
	serverName = "ns1.example.test" // _dns.<name>, then system resolver: none
	ceiling.set(4)
	start := time.Now()
	for range 3 {
		ts := discoverTargets([]string{"127.0.0.1"}, nil, false,
			newStatsTable(), io.Discard)
		closeTargets(ts, 0)
	}
	if f.total() != 3 {
		t.Fatalf("server asked %d questions, want 3", f.total())
	}
	// 3 queries at 4 qps: at least half a second after the first.
	if d := time.Since(start); d < 400*time.Millisecond {
		t.Errorf("3 queries at --max-qps 4 took %v", d)
	}
}
