/*
 * Pins SVCB parsing for discovery (mandatory keys, AliasMode, h3,
 * default ports, dohpath), the address choice, and the resolver.arpa
 * verdict.
 */

package traffic

import (
	"crypto/x509"
	"fmt"
	"net"
	"strings"
	"testing"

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
	eps, alias, ignored := svcbEndpoints(answer, extra, owner)
	if alias != "" {
		t.Errorf("alias %q from ServiceMode records", alias)
	}
	var got []string
	for _, e := range eps {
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
		if !strings.Contains(strings.Join(ignored, ","), w) {
			t.Errorf("ignored %v, want it to say %q", ignored, w)
		}
	}
}

func TestSVCBAliasAndDotTarget(t *testing.T) {
	owner := "_dns.ns.example."
	eps, alias, _ := svcbEndpoints(rrs(t,
		owner+" 300 IN SVCB 0 alias.example.",
		owner+" 300 IN SVCB 1 . alpn=dot"), nil, owner)
	if alias != "alias.example." {
		t.Errorf("alias %q, want alias.example.", alias)
	}
	// The ServiceMode record beside it is parsed; discover ignores
	// it in favour of the alias.
	if len(eps) != 1 || eps[0].target != owner || eps[0].port != 853 {
		t.Errorf("\".\" target: %+v, want the owner, port 853", eps)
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

// fakeResolver answers SVCB queries from a table, on 127.0.0.1.
func fakeResolver(t *testing.T, answers map[string][]string) int {
	t.Helper()
	return fakeResolverAt(t, "127.0.0.1:0", answers)
}

// fakeResolverAt is fakeResolver on addr, and returns its port.
func fakeResolverAt(t *testing.T, addr string, answers map[string][]string) int {
	t.Helper()
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		t.Skipf("cannot listen on %s: %v", addr, err)
	}
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(
		func(w dns.ResponseWriter, m *dns.Msg) {
			r := new(dns.Msg).SetReply(m)
			for _, l := range answers[strings.ToLower(m.Question[0].Name)] {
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
	return pc.LocalAddr().(*net.UDPAddr).Port
}

func withQueryGlobals(t *testing.T) {
	saved := []any{trafficPort, serverName, ipv4Only, ipv6Only}
	t.Cleanup(func() {
		trafficPort, serverName = saved[0].(int), saved[1].(string)
		ipv4Only, ipv6Only = saved[2].(bool), saved[3].(bool)
	})
}

// A loopback resolver designating itself is opportunistic, even when
// the handshake fails (nothing listens on the DoT port here).
func TestDiscoverResolverArpa(t *testing.T) {
	withQueryGlobals(t)
	trafficPort = fakeResolver(t, map[string][]string{
		"_dns.resolver.arpa.": {
			"_dns.resolver.arpa. 60 IN SVCB 1 dns.example.test. " +
				"alpn=dot,h3 port=1 ipv4hint=127.0.0.1,192.0.2.1"},
	})
	d, err := discover("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if !d.ddr || len(d.eps) != 1 {
		t.Fatalf("discovery %+v, want one resolver.arpa endpoint", d)
	}
	e := d.eps[0]
	if e.kind != kindDoT || e.port != 1 || e.ip.String() != "127.0.0.1" ||
		e.sni != "dns.example.test" || e.verdict != verdictOpportunistic {
		t.Errorf("endpoint %+v", e)
	}
	if strings.Join(d.ignored, ",") != "alpn h3" {
		t.Errorf("ignored %v, want alpn h3", d.ignored)
	}
}

// _dns.<name> for a named server, AliasMode followed once, and a "."
// target that stands for the owner, with its address from the hints.
func TestDiscoverServerNameWithAlias(t *testing.T) {
	withQueryGlobals(t)
	trafficPort = fakeResolver(t, map[string][]string{
		"_dns.ns.example.test.": {
			"_dns.ns.example.test. 60 IN SVCB 0 alias.example.test."},
		"alias.example.test.": {
			"alias.example.test. 60 IN SVCB 1 . alpn=doq port=8853 " +
				"ipv4hint=127.0.0.1"},
	})
	serverName = "ns.example.test"
	d, err := discover("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if d.ddr || d.qname != "_dns.ns.example.test." || len(d.eps) != 1 {
		t.Fatalf("discovery %+v", d)
	}
	e := d.eps[0]
	if e.kind != kindDoQ || e.port != 8853 || e.sni != "ns.example.test" ||
		e.verdict != "" {
		t.Errorf("endpoint %+v", e)
	}
}

// A resolver.arpa endpoint's DoH Host is the resolver's address. An
// IPv6 one went in bare, which is no URI authority.
func TestDiscoveredDoHHostIsAnAuthority(t *testing.T) {
	withQueryGlobals(t)
	trafficPort = fakeResolverAt(t, "[::1]:0", map[string][]string{
		"_dns.resolver.arpa.": {
			"_dns.resolver.arpa. 60 IN SVCB 1 . alpn=h2 port=1 " +
				"dohpath=/dns-query{?dns}",
			"_dns.resolver.arpa. 60 IN SVCB 2 . alpn=h2 " +
				"dohpath=/dns-query{?dns}"},
	})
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
	trafficPort = fakeResolver(t, map[string][]string{
		"_dns.resolver.arpa.": {
			"_dns.resolver.arpa. 60 IN SVCB 1 v6only.example.test. " +
				"alpn=dot ipv6hint=2001:db8::53",
			"_dns.resolver.arpa. 60 IN SVCB 2 . alpn=dot port=1"},
	})
	ipv4Only = true
	d, err := discover("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if len(d.eps) != 1 || d.eps[0].port != 1 ||
		d.eps[0].ip.String() != "127.0.0.1" {
		t.Errorf("endpoints %+v, want only dot at 127.0.0.1:1", d.eps)
	}
	if !strings.Contains(strings.Join(d.ignored, ","),
		"no address for v6only.example.test") {
		t.Errorf("ignored %v, want it to name v6only.example.test",
			d.ignored)
	}
}
