/*
 * Pins how an oots signal is read: the tokens acted on, the records
 * combined as tdns-imr combines them, and the shares of tdns-imr's
 * transportPool.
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
		"record without oots", "tcp:20 (optional only)", "dot:1 not used",
		"doh without dohpath"}
	if strings.Join(s.ignored, "|") != strings.Join(want, "|") {
		t.Errorf("ignored\n got %q\nwant %q", s.ignored, want)
	}
	// do53:50 gave udp:50, at "." on the discovery port; the explicit
	// tcp:20 won over it.
	if len(s.eps) != 1 || s.eps[0].kind != kindUDP || s.eps[0].weight != 50 ||
		s.eps[0].port != 0 || s.udp != 50 || s.offered != 1 {
		t.Errorf("signal %+v", s)
	}
}
