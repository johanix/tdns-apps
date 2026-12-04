/*
 * Pins discovery: SVCB reading (mandatory keys, AliasMode, h3,
 * default ports, dohpath), the address choice, the verdicts, and the
 * flow that decides the server type from the RA bit of its answer
 * and asks the question that suits it.
 */

package traffic

import (
	"crypto/x509"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func rrs(t *testing.T, lines ...string) []dns.RR {
	t.Helper()
	var out []dns.RR
	for _, l := range lines {
		rr, err := dns.NewRR(l)
		if err != nil {
			t.Fatalf("%s: %v", l, err)
		}
		out = append(out, rr)
	}
	return out
}

func TestSVCBEndpoints(t *testing.T) {
	owner := "_dns.resolver.arpa."
	answer := rrs(t,
		owner+" 300 IN SVCB 2 dns.example.net. alpn=h2,h3 dohpath=/q{?dns}",
		owner+" 300 IN SVCB 1 dns.example.net. alpn=dot,doq port=8853 ipv4hint=192.0.2.9",
		// Unknown mandatory key: the whole record is skipped.
		owner+" 300 IN SVCB 1 dns.example.net. alpn=dot mandatory=key65000 key65000=x",
		// A mandatory key it does not hold: malformed, skipped.
		owner+" 300 IN SVCB 1 dns.example.net. alpn=dot mandatory=port",
		// h2 without dohpath is not DoH (RFC 9461 section 5).
		owner+" 300 IN SVCB 3 other.example.net. alpn=h2",
		owner+" 300 IN SVCB 4 other.example.net. port=853",
		owner+" 300 IN SVCB 5 other.example.net. alpn=foo",
		"_dns.elsewhere. 300 IN SVCB 1 x.example. alpn=dot",
	)
	extra := rrs(t,
		"dns.example.net. 300 IN A 192.0.2.53",
		"dns.example.net. 300 IN AAAA 2001:db8::53",
		"unrelated.example. 300 IN A 192.0.2.99",
	)
	s := readSignal(answer, extra, owner)
	if s.alias != "" || s.style != styleResolver {
		t.Errorf("alias %q, style %q", s.alias, s.style)
	}
	var got []string
	for _, e := range s.eps {
		got = append(got, fmt.Sprintf("%s:%d %s %s %d/%d", e.kind, e.port,
			e.target, e.path, len(e.extra), len(e.hints)))
	}
	want := []string{
		"dot:8853 dns.example.net.  2/1",
		"doq:8853 dns.example.net.  2/1",
		"doh:443 dns.example.net. /q{?dns} 2/0",
	}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("endpoints\n got %v\nwant %v", got, want)
	}
	for _, w := range []string{"alpn h3", "mandatory key65000",
		"mandatory port absent", "h2 without dohpath", "no alpn",
		"alpn foo"} {
		if !strings.Contains(strings.Join(s.ignored, ","), w) {
			t.Errorf("ignored %v, want it to say %q", s.ignored, w)
		}
	}
}

func TestSVCBAliasAndDotTarget(t *testing.T) {
	owner := "_dns.ns.example."
	s := readSignal(rrs(t,
		owner+" 300 IN SVCB 0 alias.example.",
		owner+" 300 IN SVCB 1 . alpn=dot"), nil, owner)
	if s.alias != "alias.example." {
		t.Errorf("alias %q, want alias.example.", s.alias)
	}
	// The ServiceMode record beside it is read; matches refuses a
	// reply that holds an alias, so it is not used.
	if len(s.eps) != 1 || s.eps[0].target != owner || s.eps[0].port != 853 {
		t.Errorf("\".\" target: %+v, want the owner, port 853", s.eps)
	}
	if (reply{rcode: 0, sig: s}).matches(typeResolver) {
		t.Errorf("a reply holding an alias matched")
	}
}

func TestChooseAddrs(t *testing.T) {
	ip := net.ParseIP
	ips := func(s ...string) []net.IP {
		var out []net.IP
		for _, x := range s {
			out = append(out, ip(x))
		}
		return out
	}
	str := func(a []net.IP) string {
		var s []string
		for _, x := range a {
			s = append(s, x.String())
		}
		return strings.Join(s, " ")
	}
	for _, c := range []struct {
		cands, own []net.IP
		want       string
	}{
		// The target's own address is offered: the load stays there.
		{ips("192.0.2.1", "192.0.2.2"), ips("192.0.2.2"), "192.0.2.2"},
		// A designated resolver elsewhere: its addresses.
		{ips("198.51.100.1"), ips("192.0.2.2"), "198.51.100.1"},
		// Nothing offered: the target itself.
		{nil, ips("192.0.2.2"), "192.0.2.2"},
	} {
		if got := str(chooseAddrs(c.cands, c.own)); got != c.want {
			t.Errorf("chooseAddrs(%v, %v) = %s, want %s",
				str(c.cands), str(c.own), got, c.want)
		}
	}
}

func TestDDRVerdict(t *testing.T) {
	ip := net.ParseIP
	withSAN := &x509.Certificate{IPAddresses: []net.IP{ip("192.0.2.1"),
		ip("2001:db8::1")}}
	noSAN := &x509.Certificate{DNSNames: []string{"dns.example.net"}}
	for _, c := range []struct {
		name          string
		chainOK       bool
		leaf          *x509.Certificate
		resolver, end string
		want          string
	}{
		{"chain and SAN", true, withSAN, "192.0.2.1", "192.0.2.1", verdictVerified},
		{"SAN for v6", true, withSAN, "2001:db8::1", "192.0.2.7", verdictVerified},
		{"no chain", false, withSAN, "192.0.2.1", "192.0.2.1", verdictUnverified},
		{"chain, no SAN", true, noSAN, "192.0.2.1", "192.0.2.1", verdictUnverified},
		{"private, same", false, nil, "10.0.0.1", "10.0.0.1", verdictOpportunistic},
		{"loopback, same", false, noSAN, "127.0.0.1", "127.0.0.1", verdictOpportunistic},
		{"ula, same", false, nil, "fd00::53", "fd00::53", verdictOpportunistic},
		{"private, elsewhere", false, nil, "10.0.0.1", "10.0.0.2", verdictUnverified},
		{"public, same", false, nil, "192.0.2.1", "192.0.2.1", verdictUnverified},
	} {
		if got := ddrVerdict(c.chainOK, c.leaf, ip(c.resolver), ip(c.end)); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
}

// A resolver given by name: verified only with a chain that verifies
// and the name in a dNSName SAN. No opportunistic verdict by name.
func TestNameVerdict(t *testing.T) {
	named := &x509.Certificate{DNSNames: []string{"dns.example.net"}}
	wild := &x509.Certificate{DNSNames: []string{"*.example.net"}}
	ipOnly := &x509.Certificate{IPAddresses: []net.IP{net.ParseIP("10.0.0.1")}}
	for _, c := range []struct {
		desc    string
		chainOK bool
		leaf    *x509.Certificate
		name    string
		want    string
	}{
		{"chain and name", true, named, "dns.example.net", verdictVerified},
		{"trailing dot", true, named, "dns.example.net.", verdictVerified},
		{"wildcard covers it", true, wild, "dns.example.net", verdictVerified},
		{"other name", true, named, "other.example.org", verdictUnverified},
		{"no chain", false, named, "dns.example.net", verdictUnverified},
		{"IP SAN only", true, ipOnly, "dns.example.net", verdictUnverified},
		{"no leaf", true, nil, "dns.example.net", verdictUnverified},
		{"no name", true, named, "", verdictUnverified},
	} {
		if got := nameVerdict(c.chainOK, c.leaf, c.name); got != c.want {
			t.Errorf("%s: %s, want %s", c.desc, got, c.want)
		}
	}
}

// fakeServer answers SVCB queries the way a test needs: with the RA
// bit set or clear, an rcode per name, and records per name. It
// counts the questions it was asked.
type fakeServer struct {
	ra      bool
	silent  bool
	rcodes  map[string]int
	answers map[string][]string
	extra   map[string][]string
	raw     map[string][]dns.RR // records built in code

	mu    sync.Mutex
	asked []string
}

func (f *fakeServer) count(qname string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, q := range f.asked {
		if q == qname {
			n++
		}
	}
	return n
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
			if f.silent {
				return
			}
			r := new(dns.Msg).SetReply(m)
			r.RecursionAvailable = f.ra
			if rc, ok := f.rcodes[q]; ok {
				r.Rcode = rc
			}
			for _, l := range f.answers[q] {
				rr, err := dns.NewRR(l)
				if err != nil {
					t.Errorf("%s: %v", l, err)
					continue
				}
				r.Answer = append(r.Answer, rr)
			}
			r.Answer = append(r.Answer, f.raw[q]...)
			for _, l := range f.extra[q] {
				rr, err := dns.NewRR(l)
				if err != nil {
					t.Errorf("%s: %v", l, err)
					continue
				}
				r.Extra = append(r.Extra, rr)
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
	savedPort, savedName := trafficPort, serverName
	saved4, saved6, savedStrict := ipv4Only, ipv6Only, ddrStrict
	savedRes, savedPTR, savedTimeout := systemResolver, lookupPTR, discoverTimeout
	t.Cleanup(func() {
		trafficPort, serverName = savedPort, savedName
		ipv4Only, ipv6Only, ddrStrict = saved4, saved6, savedStrict
		systemResolver, lookupPTR, discoverTimeout = savedRes, savedPTR, savedTimeout
	})
	systemResolver = func() string { return "" }
	lookupPTR = func(net.IP) string { return "" }
	discoverTimeout = 300 * time.Millisecond
}

// target starts f as the target at 127.0.0.1 and points --port at it.
func (f *fakeServer) target(t *testing.T) {
	trafficPort = portOf(t, f.start(t, "127.0.0.1:0"))
}

// report runs print and returns its lines, checking they fit.
func report(t *testing.T, d *discovery) []string {
	t.Helper()
	var b strings.Builder
	d.print(&b)
	lines := strings.Split(strings.TrimSuffix(b.String(), "\n"), "\n")
	for _, l := range lines {
		if len(l) > 72 {
			t.Errorf("line over 72 columns: %q", l)
		}
	}
	return lines
}

func epsString(d *discovery) string {
	var s []string
	for _, e := range d.eps {
		s = append(s, fmt.Sprintf("%s@%s:%d", e.kind, e.ip, e.port))
	}
	return strings.Join(s, " ")
}

func mustDiscover(t *testing.T, target string) *discovery {
	t.Helper()
	d, err := discover(target)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// RA set, asked as a resolver: the right question, a resolver-style
// answer, judged by address. A loopback resolver designating itself
// is opportunistic, even when the handshake fails.
func TestDiscoverResolverByAddress(t *testing.T) {
	withQueryGlobals(t)
	f := &fakeServer{ra: true, answers: map[string][]string{
		"_dns.resolver.arpa.": {"_dns.resolver.arpa. 60 IN SVCB 1 " +
			"dns.example.test. alpn=dot,h3 port=1 ipv4hint=127.0.0.1,192.0.2.1"},
	}}
	f.target(t)
	d := mustDiscover(t, "127.0.0.1")
	if d.stype != typeResolver || d.judge != judgeByAddress || len(d.eps) != 1 {
		t.Fatalf("discovery %+v", d)
	}
	e := d.eps[0]
	if e.kind != kindDoT || e.port != 1 || e.ip.String() != "127.0.0.1" ||
		e.sni != "dns.example.test" || e.verdict != verdictOpportunistic {
		t.Errorf("endpoint %+v", e)
	}
	if strings.Join(d.ignored, ",") != "alpn h3" {
		t.Errorf("ignored %v, want alpn h3", d.ignored)
	}
	if f.total() != 1 {
		t.Errorf("%d questions, want 1", f.total())
	}
	lines := report(t, d)
	if lines[0] != "discover 127.0.0.1: resolver (RA set): ok: 1 endpoint" ||
		lines[1] != "  asked _dns.resolver.arpa. SVCB: resolver-style signal" {
		t.Errorf("report:\n%s", strings.Join(lines, "\n"))
	}
}

// A resolver-style answer to _dns.resolver.arpa proves a resolver,
// whatever RA says: Quad9 answers it with RA clear. RA still decides
// every other answer.
func TestDiscoverResolverArpaProvesResolver(t *testing.T) {
	withQueryGlobals(t)
	f := &fakeServer{ra: false, answers: map[string][]string{
		"_dns.resolver.arpa.": {"_dns.resolver.arpa. 60 IN SVCB 1 . " +
			"alpn=dot port=1"},
	}}
	f.target(t)
	d := mustDiscover(t, "127.0.0.1")
	if d.stype != typeResolver || d.judge != judgeByAddress ||
		epsString(d) != "dot@127.0.0.1:1" || f.total() != 1 {
		t.Fatalf("discovery %+v after %d questions", d, f.total())
	}
	lines := report(t, d)
	if lines[0] != "discover 127.0.0.1: resolver (answers resolver.arpa): "+
		"ok: 1 endpoint" ||
		lines[1] != "  asked _dns.resolver.arpa. SVCB: resolver-style signal" {
		t.Errorf("report:\n%s", strings.Join(lines, "\n"))
	}

	// A negative answer to it, with RA clear, is still an auth server.
	withQueryGlobals(t)
	g := &fakeServer{rcodes: map[string]int{"_dns.resolver.arpa.": dns.RcodeNameError}}
	g.target(t)
	if d = mustDiscover(t, "127.0.0.1"); d.stype != typeAuth {
		t.Errorf("NXDOMAIN with RA clear: %s", d.stype)
	}

	// From the system resolver it proves nothing about the target.
	withQueryGlobals(t)
	o := "_dns.ns1.example.test."
	h := &fakeServer{rcodes: map[string]int{o: dns.RcodeRefused}}
	h.target(t)
	serverName = "ns1.example.test"
	res := &fakeServer{ra: true, answers: map[string][]string{
		o: {o + " 60 IN SVCB 1 . alpn=dot"}}}
	resAddr := res.start(t, "127.0.0.1:0")
	systemResolver = func() string { return resAddr }
	if d = mustDiscover(t, "127.0.0.1"); d.stype != typeAuth ||
		d.outcome != "no transport signal" {
		t.Errorf("system resolver's answer: %+v", d)
	}
}

// RA set, asked by name: the wrong question, but the resolver
// recursed and gave the public record (RFC 9462 section 5). It is
// used, judged by name, and resolver.arpa is never asked.
// --ddr-strict refuses an unverified endpoint.
func TestDiscoverResolverByName(t *testing.T) {
	withQueryGlobals(t)
	f := &fakeServer{ra: true, answers: map[string][]string{
		"_dns.dns.example.test.": {"_dns.dns.example.test. 60 IN SVCB 1 " +
			"dns.example.test. alpn=dot port=1 ipv4hint=127.0.0.1"},
	}}
	f.target(t)
	serverName = "dns.example.test"
	d := mustDiscover(t, "127.0.0.1")
	if d.judge != judgeByName || len(d.eps) != 1 ||
		d.eps[0].verdict != verdictUnverified {
		t.Fatalf("discovery %+v", d)
	}
	if f.count("_dns.resolver.arpa.") != 0 {
		t.Errorf("resolver.arpa asked although the answer matched")
	}
	ddrStrict = true
	if len(d.usable()) != 0 {
		t.Errorf("--ddr-strict kept %v", d.usable())
	}
	lines := report(t, d)
	if lines[0] != "discover 127.0.0.1: resolver (RA set):" ||
		lines[1] != "  1 of 1 endpoint refused (--ddr-strict)" ||
		lines[3] != "  dot 127.0.0.1:1 100% unverified dns.example.test" {
		t.Errorf("report:\n%s", strings.Join(lines, "\n"))
	}
}

// RA set, the wrong question answered NXDOMAIN: resolver.arpa is
// asked once, and its answer used, judged by address.
func TestDiscoverResolverWrongThenRight(t *testing.T) {
	withQueryGlobals(t)
	f := &fakeServer{ra: true,
		rcodes: map[string]int{"_dns.dns.example.test.": dns.RcodeNameError},
		answers: map[string][]string{
			"_dns.resolver.arpa.": {"_dns.resolver.arpa. 60 IN SVCB 1 . " +
				"alpn=dot port=1"},
		}}
	f.target(t)
	serverName = "dns.example.test"
	d := mustDiscover(t, "127.0.0.1")
	if d.judge != judgeByAddress || epsString(d) != "dot@127.0.0.1:1" {
		t.Fatalf("discovery %+v", d)
	}
	want := []string{
		"asked _dns.dns.example.test. SVCB: NXDOMAIN",
		"asked _dns.resolver.arpa. SVCB: resolver-style signal",
	}
	if strings.Join(d.asked, "|") != strings.Join(want, "|") {
		t.Errorf("asked %q", d.asked)
	}
}

// RA set, the right question answered NXDOMAIN: no signal. The target
// stays with udp on the discovery port, with a warning.
func TestDiscoverResolverNoSignal(t *testing.T) {
	withQueryGlobals(t)
	f := &fakeServer{ra: true,
		rcodes: map[string]int{"_dns.resolver.arpa.": dns.RcodeNameError}}
	f.target(t)
	d := mustDiscover(t, "127.0.0.1")
	if epsString(d) != fmt.Sprintf("udp@127.0.0.1:%d", trafficPort) {
		t.Errorf("endpoints %s", epsString(d))
	}
	lines := report(t, d)
	want := []string{
		"discover 127.0.0.1: resolver (RA set): no transport signal",
		"  asked _dns.resolver.arpa. SVCB: NXDOMAIN",
		fmt.Sprintf("  udp 127.0.0.1:%d 100%%", trafficPort),
		"resolver 127.0.0.1: no transport signal, staying with udp",
	}
	if strings.Join(lines, "\n") != strings.Join(want, "\n") {
		t.Errorf("report:\n%s\nwant:\n%s", strings.Join(lines, "\n"),
			strings.Join(want, "\n"))
	}
}

// RA set, asked by name, an auth-style answer: it contradicts the
// type, so the right question is asked once.
func TestDiscoverContradictingStyle(t *testing.T) {
	withQueryGlobals(t)
	f := &fakeServer{ra: true, answers: map[string][]string{
		"_dns.dns.example.test.": {`_dns.dns.example.test. 60 IN SVCB 1 . oots="dot:50"`},
		"_dns.resolver.arpa.":    {"_dns.resolver.arpa. 60 IN SVCB 1 . alpn=dot port=1"},
	}}
	f.target(t)
	serverName = "dns.example.test"
	d := mustDiscover(t, "127.0.0.1")
	if d.judge != judgeByAddress || epsString(d) != "dot@127.0.0.1:1" {
		t.Fatalf("discovery %+v", d)
	}
	if !strings.HasSuffix(d.asked[0], "auth-style signal, contradicts the type") {
		t.Errorf("asked %q", d.asked)
	}

	// The right question contradicting too: no more rounds.
	withQueryGlobals(t)
	g := &fakeServer{answers: map[string][]string{
		"_dns.ns1.example.test.": {"_dns.ns1.example.test. 60 IN SVCB 1 . alpn=dot"},
	}}
	g.target(t)
	serverName = "ns1.example.test"
	d = mustDiscover(t, "127.0.0.1")
	if d.stype != typeAuth || d.outcome != "no transport signal" || g.total() != 1 {
		t.Errorf("discovery %+v after %d questions", d, g.total())
	}
}

// RA clear, asked by name: the right question, an oots signal. The
// shares are tdns-imr's: dot and doq 30% each, udp the 40% left, at
// the server's own address on the discovery port. tcp is never drawn.
func TestDiscoverAuthSignal(t *testing.T) {
	withQueryGlobals(t)
	o := "_dns.ns1.example.test."
	f := &fakeServer{answers: map[string][]string{
		o: {o + ` 60 IN SVCB 1 . oots="tcp:30,dot:30,doq:30"`},
	}}
	f.target(t)
	serverName = "ns1.example.test"
	d := mustDiscover(t, "127.0.0.1")
	lines := report(t, d)
	want := []string{
		"discover 127.0.0.1: auth server (RA clear): ok: 3 endpoints",
		"  asked _dns.ns1.example.test. SVCB: auth-style signal",
		fmt.Sprintf("  udp 127.0.0.1:%d 40%%", trafficPort),
		"  dot 127.0.0.1:853 30% weight 30 ns1.example.test",
		"  doq 127.0.0.1:853 30% weight 30 ns1.example.test",
		"  ignored: tcp:30 (optional only)",
	}
	if strings.Join(lines, "\n") != strings.Join(want, "\n") {
		t.Errorf("report:\n%s\nwant:\n%s", strings.Join(lines, "\n"),
			strings.Join(want, "\n"))
	}
}

// An auth server answering NOTAUTH or REFUSED may not serve the zone
// its _dns name is in: the system resolver is asked. NXDOMAIN means
// there is no signal, and nobody else is asked.
func TestDiscoverAuthFallsBackToSystemResolver(t *testing.T) {
	o := "_dns.ns1.example.test."
	for _, c := range []struct {
		rcode   int
		signal  bool // the system resolver has one
		asked   int  // questions the system resolver got
		outcome string
	}{
		{dns.RcodeNotAuth, true, 1, ""},
		{dns.RcodeRefused, true, 1, ""},
		{dns.RcodeRefused, false, 1, "no transport signal"},
		{dns.RcodeNameError, true, 0, "no transport signal"},
		{dns.RcodeServerFailure, true, 0, "no transport signal"},
	} {
		withQueryGlobals(t)
		f := &fakeServer{rcodes: map[string]int{o: c.rcode}}
		f.target(t)
		res := &fakeServer{ra: true, rcodes: map[string]int{o: dns.RcodeNameError}}
		if c.signal {
			res.rcodes = nil
			res.answers = map[string][]string{o: {o + ` 60 IN SVCB 1 . oots="dot:50"`}}
		}
		resAddr := res.start(t, "127.0.0.1:0")
		systemResolver = func() string { return resAddr }
		serverName = "ns1.example.test"
		d := mustDiscover(t, "127.0.0.1")
		name := dns.RcodeToString[c.rcode]
		if res.total() != c.asked || d.outcome != c.outcome {
			t.Errorf("%s: system resolver asked %d times, outcome %q",
				name, res.total(), d.outcome)
		}
		if c.outcome == "" && !strings.Contains(epsString(d), "dot@127.0.0.1:853") {
			t.Errorf("%s: endpoints %s", name, epsString(d))
		}
		if c.asked > 0 && !strings.HasPrefix(d.asked[1],
			"asked "+o+" SVCB (system resolver): ") {
			t.Errorf("%s: asked %q", name, d.asked)
		}
	}
}

// An auth server given as an address: the first question, the
// resolver's, is the wrong one. Its PTR names it, and _dns.<name> is
// asked. With no PTR it stays with udp, and says to give a name.
func TestDiscoverAuthByAddress(t *testing.T) {
	withQueryGlobals(t)
	o := "_dns.ns1.example.test."
	f := &fakeServer{
		rcodes:  map[string]int{"_dns.resolver.arpa.": dns.RcodeRefused},
		answers: map[string][]string{o: {o + ` 60 IN SVCB 1 . oots="doq:50"`}},
	}
	f.target(t)
	lookupPTR = func(ip net.IP) string {
		if ip.String() == "127.0.0.1" {
			return "ns1.example.test."
		}
		return ""
	}
	d := mustDiscover(t, "127.0.0.1")
	if d.stype != typeAuth || d.name != "ns1.example.test" ||
		!strings.Contains(epsString(d), "doq@127.0.0.1:853") {
		t.Fatalf("discovery %+v", d)
	}
	want := []string{
		"asked _dns.resolver.arpa. SVCB: REFUSED",
		"asked PTR of 127.0.0.1 (system resolver): ns1.example.test",
		"asked _dns.ns1.example.test. SVCB: auth-style signal",
	}
	if strings.Join(d.asked, "|") != strings.Join(want, "|") {
		t.Errorf("asked %q", d.asked)
	}
	if d.eps[1].sni != "ns1.example.test" {
		t.Errorf("TLS name %q, want the PTR name", d.eps[1].sni)
	}

	lookupPTR = func(net.IP) string { return "" }
	d = mustDiscover(t, "127.0.0.1")
	lines := report(t, d)
	want = []string{
		"discover 127.0.0.1: auth server (RA clear):",
		"  no name (no PTR); give --server-name",
		"  asked _dns.resolver.arpa. SVCB: REFUSED",
		"  asked PTR of 127.0.0.1 (system resolver): none",
		fmt.Sprintf("  udp 127.0.0.1:%d 100%%", trafficPort),
		"auth server 127.0.0.1: no name (no PTR); give --server-name;",
		"  staying with udp",
	}
	if strings.Join(lines, "\n") != strings.Join(want, "\n") {
		t.Errorf("report:\n%s\nwant:\n%s", strings.Join(lines, "\n"),
			strings.Join(want, "\n"))
	}
}

// No response at all, over UDP or TCP: the target misbehaves, and
// stays with udp.
func TestDiscoverNoAnswer(t *testing.T) {
	withQueryGlobals(t)
	f := &fakeServer{silent: true}
	f.target(t)
	d := mustDiscover(t, "127.0.0.1")
	lines := report(t, d)
	want := []string{
		"discover 127.0.0.1: no answer to discovery",
		"  asked _dns.resolver.arpa. SVCB: no answer",
		fmt.Sprintf("  udp 127.0.0.1:%d 100%%", trafficPort),
		"127.0.0.1: no answer to discovery, staying with udp",
	}
	if strings.Join(lines, "\n") != strings.Join(want, "\n") {
		t.Errorf("report:\n%s", strings.Join(lines, "\n"))
	}
}

// A malformed oots value fails the whole message on the fork, but
// the header still says what the server is.
func TestDiscoverMalformedAnswer(t *testing.T) {
	withQueryGlobals(t)
	o := "_dns.ns1.example.test."
	f := &fakeServer{raw: map[string][]dns.RR{o: {&dns.SVCB{
		Hdr:      dns.RR_Header{Name: o, Rrtype: dns.TypeSVCB, Class: dns.ClassINET, Ttl: 60},
		Priority: 1, Target: ".",
		Value: []dns.SVCBKeyValue{&dns.SVCBLocal{KeyCode: dns.SVCB_OOTS,
			Data: []byte{0, 50}}}, // a zero-length token
	}}}}
	f.target(t)
	serverName = "ns1.example.test"
	d := mustDiscover(t, "127.0.0.1")
	if d.stype != typeAuth || d.outcome != "no transport signal" ||
		!strings.Contains(d.asked[0], "malformed answer") {
		t.Errorf("discovery %+v", d)
	}
}

// A signal with no encrypted transport above weight 1 is udp alone:
// not a failure, and no warning.
func TestDiscoverAuthUDPOnly(t *testing.T) {
	for _, sig := range []string{"dot:1", "udp:0", "udp:50,doq:0"} {
		withQueryGlobals(t)
		o := "_dns.ns1.example.test."
		f := &fakeServer{answers: map[string][]string{
			o: {o + ` 60 IN SVCB 1 . oots="` + sig + `"`}}}
		f.target(t)
		serverName = "ns1.example.test"
		d := mustDiscover(t, "127.0.0.1")
		lines := report(t, d)
		if lines[0] != "discover 127.0.0.1: auth server (RA clear): signal: udp only" ||
			epsString(d) != fmt.Sprintf("udp@127.0.0.1:%d", trafficPort) ||
			d.warning() != "" {
			t.Errorf("%s:\n%s", sig, strings.Join(lines, "\n"))
		}
	}
}

// Encrypted transports offered, none usable from here (an IPv6-only
// target with -4): the target stays with udp, and says so.
func TestDiscoverAuthNoUsableTransport(t *testing.T) {
	withQueryGlobals(t)
	o := "_dns.ns1.example.test."
	f := &fakeServer{answers: map[string][]string{
		o: {o + ` 60 IN SVCB 1 dot.example.test. oots="dot:50"`}},
		extra: map[string][]string{
			o: {"dot.example.test. 60 IN AAAA 2001:db8::53"}}}
	f.target(t)
	serverName = "ns1.example.test"
	ipv4Only = true
	d := mustDiscover(t, "127.0.0.1")
	if d.outcome != "no usable transport in signal" ||
		!strings.Contains(strings.Join(d.ignored, ","),
			"dot: no address for dot.example.test") {
		t.Errorf("discovery %+v", d)
	}
	if w := d.warning(); w != "auth server 127.0.0.1: no usable transport "+
		"in signal, staying with udp" {
		t.Errorf("warning %q", w)
	}
}

// _dns.<name> for a named auth server, AliasMode followed once, and a
// "." target that stands for the owner, with its address from the
// hints, and a record port for the transports it names.
func TestDiscoverServerNameWithAlias(t *testing.T) {
	withQueryGlobals(t)
	f := &fakeServer{answers: map[string][]string{
		"_dns.ns.example.test.": {
			"_dns.ns.example.test. 60 IN SVCB 0 alias.example.test."},
		"alias.example.test.": {
			`alias.example.test. 60 IN SVCB 1 . oots="doq:40" port=8853 ` +
				"ipv4hint=127.0.0.1"},
	}}
	f.target(t)
	serverName = "ns.example.test"
	d := mustDiscover(t, "127.0.0.1")
	if d.stype != typeAuth || epsString(d) !=
		fmt.Sprintf("udp@127.0.0.1:%d doq@127.0.0.1:8853", trafficPort) {
		t.Fatalf("discovery %+v", d)
	}
	if d.eps[1].sni != "ns.example.test" || d.eps[1].verdict != "" {
		t.Errorf("endpoint %+v", d.eps[1])
	}
	if d.asked[0] != "asked _dns.ns.example.test. SVCB: alias to alias.example.test" ||
		d.asked[1] != "asked alias.example.test. SVCB (alias): auth-style signal" {
		t.Errorf("asked %q", d.asked)
	}
}

// A resolver.arpa endpoint's DoH Host is the resolver's address. An
// IPv6 one went in bare, which is no URI authority.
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
	defer ts[0].eps[0].close()
	defer ts[0].eps[1].close()
	for i, want := range []string{"[::1]:1", "[::1]"} {
		if got := ts[0].eps[i].httpHost; got != want {
			t.Errorf("endpoint %d: Host %q, want %q", i, got, want)
		}
	}
	if got := ts[0].eps[0].dohURL; got != "https://[::1]:1/dns-query" {
		t.Errorf("URL %q", got)
	}
}

// A named SVCB target with no address, of the family asked for, is
// not used. It used to fall back to the address discovery asked,
// which DNS never gave for it; only "." stands for the target.
func TestNamedTargetWithoutAddressIsLeftOut(t *testing.T) {
	withQueryGlobals(t)
	f := &fakeServer{ra: true, answers: map[string][]string{
		"_dns.resolver.arpa.": {
			"_dns.resolver.arpa. 60 IN SVCB 1 v6only.example.test. " +
				"alpn=dot ipv6hint=2001:db8::53",
			"_dns.resolver.arpa. 60 IN SVCB 2 . alpn=dot port=1"},
	}}
	f.target(t)
	ipv4Only = true
	d := mustDiscover(t, "127.0.0.1")
	if epsString(d) != "dot@127.0.0.1:1" {
		t.Errorf("endpoints %s, want only dot at 127.0.0.1:1", epsString(d))
	}
	if !strings.Contains(strings.Join(d.ignored, ","),
		"no address for v6only.example.test") {
		t.Errorf("ignored %v, want it to name v6only.example.test",
			d.ignored)
	}
}

// A head too long for one line breaks after the type, never inside
// the verdict; a question line breaks after the question.
func TestReportBreaksAfterTheType(t *testing.T) {
	d := &discovery{target: "ns1.long-name.example.com", stype: typeAuth,
		why: "RA clear", udpOnly: true,
		asked: []string{"asked _dns.ns1.long-name.example.com. SVCB: " +
			"alias to _dns.ns1.provider.example.com"},
		eps: []discovered{{kind: kindUDP, ip: net.ParseIP("192.0.2.1"),
			port: 53, weight: 100, share: 1}}}
	lines := report(t, d)
	want := []string{
		"discover ns1.long-name.example.com: auth server (RA clear):",
		"  signal: udp only",
		"  asked _dns.ns1.long-name.example.com. SVCB:",
		"      alias to _dns.ns1.provider.example.com",
		"  udp 192.0.2.1:53 100% weight 100",
	}
	if strings.Join(lines, "\n") != strings.Join(want, "\n") {
		t.Errorf("report:\n%s\nwant:\n%s", strings.Join(lines, "\n"),
			strings.Join(want, "\n"))
	}
}
