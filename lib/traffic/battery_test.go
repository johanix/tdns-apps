/*
 * Pins battery: the names it makes, which target gets which name,
 * and the counts it prints at the end.
 */

package traffic

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestLabelsAndNames(t *testing.T) {
	path := filepath.Join(t.TempDir(), "labels")
	os.WriteFile(path, []byte("# comment\nwww\n\nmail.\n  a.b  \nbad..label\n"), 0644)
	labels, err := loadLabels(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(labels, " ") != "www mail a.b" {
		t.Errorf("labels %v, want www mail a.b", labels)
	}
	got := combineNames(labels, fqdns([]string{"se", "example.com."}))
	want := "www.se. www.example.com. mail.se. mail.example.com. " +
		"a.b.se. a.b.example.com."
	if strings.Join(got, " ") != want {
		t.Errorf("names %v\nwant %s", got, want)
	}
	// The root zone: a on . is "a.", not "a..".
	got = combineNames([]string{"www", "a.b"}, fqdns([]string{"."}))
	if strings.Join(got, " ") != "www. a.b." {
		t.Errorf("names under the root %v, want www. a.b.", got)
	}
	if n := under("x", "example."); n != "x.example." {
		t.Errorf("under(x, example.) = %q", n)
	}
	if _, err := loadLabels(filepath.Join(t.TempDir(), "none")); err == nil {
		t.Error("missing labels file: no error")
	}
}

// With a count of names times targets, every target is asked every
// name exactly once.
func TestBatteryQueryCoversNamesAtEachTarget(t *testing.T) {
	names := []string{"a.", "b.", "c."}
	seen := map[[2]any]int{}
	for j := 0; j < len(names)*2; j++ {
		ti, name := batteryQuery(j, 2, names)
		seen[[2]any{ti, name}]++
	}
	for ti := 0; ti < 2; ti++ {
		for _, n := range names {
			if seen[[2]any{ti, n}] != 1 {
				t.Errorf("target %d name %s: %d queries, want 1",
					ti, n, seen[[2]any{ti, n}])
			}
		}
	}
}

func TestBatteryCounts(t *testing.T) {
	s := newSender(100)
	defer s.stop()
	mk := func(host string) *target {
		t := &target{key: host}
		for _, kind := range []string{kindUDP, kindDoQ} {
			t.eps = append(t.eps, &endpoint{kind: kind, addr: host + ":53",
				host: host, st: s.stats.get(host, kind)})
		}
		return t
	}
	ts := []*target{mk("192.0.2.1"), mk("192.0.2.2")}
	s.exchange = func(ep *endpoint, m *dns.Msg) (*dns.Msg, error) {
		name := m.Question[0].Name
		switch {
		case strings.HasPrefix(name, "lost."):
			return nil, errTimeout
		case strings.HasPrefix(name, "full."):
			return nil, errNoStream
		}
		r := new(dns.Msg).SetReply(m)
		if strings.HasPrefix(name, "nx.") {
			r.Rcode = dns.RcodeNameError
		}
		return r, nil
	}
	names := []string{"ok.example.", "nx.example.", "lost.example.",
		"full.example."}
	// 16 queries: each target asks each name twice, and the
	// rotation over transports is skewed so that each name goes once
	// over udp and once over doq.
	n := batteryLoop(s, ts, names, queryOpts{qtype: dns.TypeA}, 16,
		100000, nil)
	s.wait(time.Second)
	if n != 16 {
		t.Fatalf("sent %d of 16", n)
	}
	c := s.stats.get("192.0.2.1", kindDoQ).snapshot()
	if c.sent != 3 || c.answered != 2 || c.timeouts != 1 || c.skipped != 1 ||
		c.rcodes[dns.RcodeSuccess] != 1 || c.rcodes[dns.RcodeNameError] != 1 {
		t.Errorf("192.0.2.1 doq: %+v", c)
	}

	var out bytes.Buffer
	s.stats.report(&out, "battery", s.notSent.Load())
	text := out.String()
	for _, want := range []string{
		"battery: incomplete: 8 of 12 answered, 4 timeouts, 4 skipped\n",
		"udp                 6        4        2        0        0\n" +
			"  NOERROR 2  NXDOMAIN 2\n",
		"doq                 6        4        2        0        0\n",
		"192.0.2.2:\n  udp               3        2        1        0        0",
		"  doq               3        2        1        0        0\n" +
			"    NOERROR 1  NXDOMAIN 1\n",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("report lacks %q:\n%s", want, text)
		}
	}
	for _, l := range strings.Split(text, "\n") {
		if len(l) > 72 {
			t.Errorf("line over 72 columns: %q", l)
		}
	}
}
