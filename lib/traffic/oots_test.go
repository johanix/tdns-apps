/*
 * Pins how an oots signal is read: the tokens acted on, the records
 * combined as tdns-imr combines them, the shares of tdns-imr's
 * transportPool, and the weighted round that sends them.
 */

package traffic

import (
	"fmt"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

func sharesString(m map[string]int) string {
	var s []string
	for _, k := range sortedKinds(m) {
		s = append(s, fmt.Sprintf("%s:%d", k, m[k]))
	}
	return strings.Join(s, " ")
}

// sharesOf reads one record's oots value as discovery does: combined,
// do53 expanded, and the pool drawn over every encrypted transport.
func sharesOf(t *testing.T, oots string) string {
	t.Helper()
	o := "_dns.ns1.example.test."
	s := readSignal(rrs(t, o+` 60 IN SVCB 1 . oots="`+oots+`"`), nil, o)
	enc := map[string]uint8{}
	for _, e := range s.eps {
		if isEncrypted(e.kind) {
			enc[e.kind] = uint8(e.weight)
		}
	}
	return sharesString(percents(ootsPool(enc, s.udp)))
}

// The shares are tdns-imr's (tdns transportPool, ExpectedShares):
// each encrypted transport with a weight above 1 has that share, udp
// what is left of 100, capped by its own weight.
func TestOOTSShares(t *testing.T) {
	for _, c := range []struct{ oots, want string }{
		{"doq:50", "udp:50 doq:50"},
		{"dot:30,doq:30", "udp:40 dot:30 doq:30"},
		{"dot:80,doq:60", "dot:57 doq:43"},
		{"udp:20,dot:60", "udp:20 dot:80"},
		{"udp:0,dot:30", "dot:100"},
		{"dot:1", "udp:100"},
		{"dot:0,doq:2", "udp:98 doq:2"},
		// do53 reads as udp and tcp; only udp counts here.
		{"do53:20,dot:60", "udp:20 dot:80"},
		// An explicit udp wins over do53.
		{"do53:20,udp:100,dot:60", "udp:40 dot:60"},
		// tcp is never drawn.
		{"tcp:100,dot:30", "udp:70 dot:30"},
		// A weight above 100 reads as 100.
		{"dot:200", "dot:100"},
		// doh needs no dohpath in an oots signal.
		{"dot:20,doq:40,doh:40", "dot:20 doq:40 doh:40"},
	} {
		if got := sharesOf(t, c.oots); got != c.want {
			t.Errorf("oots=%q: %s, want %s", c.oots, got, c.want)
		}
	}
}

func TestOOTSWeights(t *testing.T) {
	raw, skipped := ootsWeights(&dns.SVCBOots{Oots: []dns.SVCBOotsEntry{
		{Proto: "dot", Weight: 30}, {Proto: "h3", Weight: 50},
		{Proto: "doq", Weight: 250}, {Proto: "do53", Weight: 70},
	}})
	if fmt.Sprint(raw) != "map[do53:70 doq:100 dot:30]" ||
		strings.Join(skipped, ",") != `oots token "h3"` {
		t.Errorf("raw %v, skipped %v", raw, skipped)
	}
}

// Records are combined as tdns combineOOTSEndpoints combines them: a
// transport named twice takes weight and endpoint from the lower
// priority, then "." before a target; the record that loses it still
// gives the others it names.
func TestOOTSCombine(t *testing.T) {
	o := "_dns.ns1.example.test."
	s := readSignal(rrs(t,
		o+` 60 IN SVCB 2 . oots="dot:10,doh:40" dohpath=/dns-query{?dns}`,
		o+` 60 IN SVCB 1 dot.example.test. oots="dot:30" port=8853`,
		o+` 60 IN SVCB 1 . oots="doq:20"`,
		o+` 60 IN SVCB 1 doq.example.test. oots="doq:90"`,
	), rrs(t,
		"dot.example.test. 60 IN A 192.0.2.8",
		"doq.example.test. 60 IN A 192.0.2.9",
	), o)
	var got []string
	for _, e := range s.eps {
		got = append(got, fmt.Sprintf("%s:%d@%s:%d", e.kind, e.weight,
			strings.TrimSuffix(e.target, "."), e.port))
	}
	want := "udp:-1@:0 dot:30@dot.example.test:8853 " +
		"doq:20@_dns.ns1.example.test:853 doh:40@_dns.ns1.example.test:443"
	if strings.Join(got, " ") != want {
		t.Errorf("endpoints\n got %s\nwant %s", strings.Join(got, " "), want)
	}
}

// What an auth-style signal leaves out, and why.
func TestOOTSEndpointsIgnored(t *testing.T) {
	o := "_dns.ns1.example.test."
	s := readSignal(rrs(t,
		o+` 60 IN SVCB 1 . oots="do53:50,doh:30,dot:1,tcp:20,foo:5"`,
		o+` 60 IN SVCB 1 udp.example.test. oots="do53:100" port=5353`,
		o+` 60 IN SVCB 1 . alpn=dot`,
	), nil, o)
	want := []string{`oots token "foo"`, "do53 with a target or port",
		"record without oots", "tcp:20 (optional only)", "dot:1 not used"}
	if strings.Join(s.ignored, "|") != strings.Join(want, "|") {
		t.Errorf("ignored\n got %q\nwant %q", s.ignored, want)
	}
	// do53:50 gave udp:50, at "." on the discovery port; the explicit
	// tcp:20 won over it. doh, with no dohpath, is used.
	if len(s.eps) != 2 || s.eps[0].kind != kindUDP || s.eps[0].weight != 50 ||
		s.eps[0].port != 0 || s.udp != 50 || s.offered != 1 ||
		s.eps[1].kind != kindDoH {
		t.Errorf("signal %+v", s)
	}
}

// doh in an oots signal with no dohpath goes to --doh-path, default
// /dns-query, as tdns-imr does (it reads no dohpath), and gets its
// share. A record's own dohpath wins. alpn h2 still needs one.
func TestOOTSDoHWithoutDohpath(t *testing.T) {
	saved := dohPath
	t.Cleanup(func() { dohPath = saved })
	o := "_dns.ns1.example.test."
	for _, c := range []struct{ doh, rec, want string }{
		{"", ` . oots="doh:40"`, "/dns-query"},
		{"/q", ` . oots="doh:40"`, "/q"},
		{"/q", ` . oots="doh:40" dohpath=/own{?dns}`, "/own{?dns}"},
	} {
		dohPath = c.doh
		s := readSignal(rrs(t, o+" 60 IN SVCB 1"+c.rec), nil, o)
		if len(s.eps) != 2 || s.eps[1].kind != kindDoH ||
			s.eps[1].path != c.want || s.eps[1].port != 443 {
			t.Errorf("--doh-path %q, %s: %+v", c.doh, c.rec, s.eps)
		}
	}
	if got := sharesOf(t, "doh:40"); got != "udp:60 doh:40" {
		t.Errorf("doh:40: %s, want udp:60 doh:40", got)
	}
	s := readSignal(rrs(t, "_dns.resolver.arpa. 60 IN SVCB 1 . alpn=h2"),
		nil, "_dns.resolver.arpa.")
	if len(s.eps) != 0 {
		t.Errorf("alpn h2 without dohpath used: %+v", s.eps)
	}
}

// The weighted round sends each endpoint exactly its share, and
// still meets every name with every endpoint.
func TestPickByWeight(t *testing.T) {
	for _, c := range []struct {
		oots  string
		names int
		want  string // queries per kind in 100 rounds of the pool
	}{
		{"doq:50", 1, "udp:50 doq:50"},
		{"dot:30,doq:30", 3, "udp:40 dot:30 doq:30"},
		{"dot:80,doq:60", 2, "dot:57 doq:43"},
		{"udp:20,dot:60", 5, "udp:20 dot:80"},
		{"udp:0,dot:30", 4, "dot:100"},
	} {
		o := "_dns.ns1.example.test."
		s := readSignal(rrs(t, o+` 60 IN SVCB 1 . oots="`+c.oots+`"`), nil, o)
		enc := map[string]uint8{}
		for _, e := range s.eps {
			if isEncrypted(e.kind) {
				enc[e.kind] = uint8(e.weight)
			}
		}
		pool := ootsPool(enc, s.udp)
		tg := &target{}
		var w []int
		for _, k := range sortedKinds(pool) {
			tg.eps = append(tg.eps, &endpoint{kind: k})
			w = append(w, pool[k])
		}
		tg.setWeights(w)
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
		per100 := map[string]int{}
		for k, v := range count {
			per100[k] = (v*100 + n/2) / n
			if v*len(w) == 0 || v%(c.names*100) != 0 {
				t.Errorf("%s: %s got %d of %d, not whole rounds", c.oots, k, v, n)
			}
		}
		if got := sharesString(per100); got != c.want {
			t.Errorf("%s: %s, want %s", c.oots, got, c.want)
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

// End to end through discovery: the shares become the target's
// round, and a battery of a whole number of rounds hits them exactly.
func TestDiscoveredTargetIsWeighted(t *testing.T) {
	withQueryGlobals(t)
	o := "_dns.ns1.example.test."
	f := &fakeServer{answers: map[string][]string{
		o: {o + ` 60 IN SVCB 1 . oots="dot:30,doq:30"`}}}
	f.target(t)
	serverName = "ns1.example.test"
	var out strings.Builder
	ts := discoverTargets([]string{"127.0.0.1"}, nil, false, newStatsTable(), &out)
	if len(ts) != 1 {
		t.Fatalf("targets %v:\n%s", ts, out.String())
	}
	defer closeTargets(ts, 0)
	count := map[string]int{}
	for k := 0; k < 1000; k++ {
		count[ts[0].pick(1).kind]++
	}
	if fmt.Sprint(count) != "map[doq:300 dot:300 udp:400]" {
		t.Errorf("1000 queries: %v\n%s", count, out.String())
	}
}
