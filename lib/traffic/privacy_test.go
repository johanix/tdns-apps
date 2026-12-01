/*
 * Pins the PRIVACY EDNS(0) option: its encoding (against tdns, the
 * reference), --privacy and battery's +privacy, the OPT RR a query
 * gets, that every kind of query carries it, the reconfigure, and
 * the counts of what comes back.
 */

package traffic

import (
	"bytes"
	"encoding/json"
	"log"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/spf13/pflag"
)

// The values tdns uses: v2/edns0/edns0_defs.go has the code,
// edns0_privacy.go the levels and statuses, edns0_ede.go the EDE.
func TestPrivacyCodepoints(t *testing.T) {
	if privacyOptionCode != 65007 {
		t.Errorf("option code %d, want 65007", privacyOptionCode)
	}
	if privacyNone != 0 || privacyOpportunistic != 1 || privacyStrict != 2 {
		t.Errorf("levels %d %d %d, want 0 1 2", privacyNone,
			privacyOpportunistic, privacyStrict)
	}
	if privacyCleartext != 0 || privacyEncrypted != 1 || privacyCached != 2 {
		t.Error("statuses are not cleartext 0, encrypted 1, cached 2")
	}
	if edePrivacyUnavailable != 526 {
		t.Errorf("EDE %d, want 526", edePrivacyUnavailable)
	}
}

// privacyOctets returns the payload of every PRIVACY option on m.
func privacyOctets(t *testing.T, m *dns.Msg) [][]byte {
	t.Helper()
	opt := m.IsEdns0()
	if opt == nil {
		return nil
	}
	var out [][]byte
	for _, o := range opt.Option {
		if l, ok := o.(*dns.EDNS0_LOCAL); ok && l.Code == privacyOptionCode {
			out = append(out, l.Data)
		}
	}
	return out
}

// On the wire: option code 65007, length 1, the level.
func TestPrivacyOptionOnTheWire(t *testing.T) {
	for _, l := range []privacyLevel{privacyNone, privacyOpportunistic,
		privacyStrict} {
		m := new(dns.Msg).SetQuestion("example.com.", dns.TypeA)
		addPrivacy(m, privacyChoice{on: true, level: l})
		b, err := m.Pack()
		if err != nil {
			t.Fatal(err)
		}
		// The OPT RR is the last record, and the option the whole of
		// its RDATA: code, length, octet.
		tail := b[len(b)-5:]
		if want := []byte{0xfd, 0xef, 0, 1, byte(l)}; !bytes.Equal(tail, want) {
			t.Errorf("%s: option on the wire % x, want % x", l, tail, want)
		}
		r := new(dns.Msg)
		if err := r.Unpack(b); err != nil {
			t.Fatal(err)
		}
		got := privacyOctets(t, r)
		if len(got) != 1 || len(got[0]) != 1 || got[0][0] != byte(l) {
			t.Errorf("%s: unpacked payload %v, want [%d]", l, got, l)
		}
	}
}

// A query with no OPT RR gets one: size 1232, DO clear. One that has
// an OPT keeps it, and any PRIVACY option on it is replaced.
func TestAddPrivacyCreatesOrKeepsTheOPT(t *testing.T) {
	m := new(dns.Msg).SetQuestion("example.com.", dns.TypeA)
	addPrivacy(m, privacyChoice{})
	if m.IsEdns0() != nil {
		t.Error("privacy off: an OPT was added")
	}

	addPrivacy(m, privacyChoice{on: true, level: privacyStrict})
	opt := m.IsEdns0()
	if opt == nil {
		t.Fatal("no OPT made")
	}
	if opt.UDPSize() != 1232 || opt.Do() || len(opt.Option) != 1 {
		t.Errorf("made OPT: size %d DO %v options %d; want 1232, "+
			"false, 1", opt.UDPSize(), opt.Do(), len(opt.Option))
	}

	m = new(dns.Msg).SetQuestion("example.com.", dns.TypeSVCB)
	m.SetEdns0(4096, true)
	opt = m.IsEdns0()
	cookie := &dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE,
		Cookie: "0102030405060708"}
	opt.Option = append(opt.Option, cookie,
		&dns.EDNS0_LOCAL{Code: privacyOptionCode, Data: []byte{0}})
	addPrivacy(m, privacyChoice{on: true, level: privacyOpportunistic})
	if len(m.Extra) != 1 || m.IsEdns0() != opt {
		t.Fatalf("OPT replaced or doubled: %v", m.Extra)
	}
	if opt.UDPSize() != 4096 || !opt.Do() {
		t.Errorf("kept OPT: size %d DO %v, want 4096 true",
			opt.UDPSize(), opt.Do())
	}
	if len(opt.Option) != 2 || opt.Option[0] != cookie {
		t.Errorf("options %v, want the cookie kept", opt.Option)
	}
	if got := privacyOctets(t, m); len(got) != 1 || got[0][0] != 1 {
		t.Errorf("PRIVACY payloads %v, want one, [1]", got)
	}
}

func TestParsePrivacyLevel(t *testing.T) {
	for in, want := range map[string]privacyLevel{
		"0": privacyNone, "none": privacyNone, "No": privacyNone,
		"OFF": privacyNone, "1": privacyOpportunistic,
		"opportunistic": privacyOpportunistic, "opp": privacyOpportunistic,
		"2": privacyStrict, "Strict": privacyStrict, " strict ": privacyStrict,
	} {
		got, err := parsePrivacyLevel(in)
		if err != nil || got != want {
			t.Errorf("parsePrivacyLevel(%q) = %v, %v; want %v", in, got,
				err, want)
		}
	}
	for _, in := range []string{"", "3", "yes", "strictly", "on"} {
		if _, err := parsePrivacyLevel(in); err == nil {
			t.Errorf("parsePrivacyLevel(%q): no error", in)
		}
	}
}

// --privacy: no flag sends nothing, a bare one is strict, =none sends
// the option with 0, and the spellings are tdns's.
func TestPrivacyFlag(t *testing.T) {
	for _, c := range []struct {
		args []string
		want privacyChoice
	}{
		{nil, privacyChoice{}},
		{[]string{"--privacy"}, privacyChoice{true, privacyStrict}},
		{[]string{"--privacy=none"}, privacyChoice{true, privacyNone}},
		{[]string{"--privacy=0"}, privacyChoice{true, privacyNone}},
		{[]string{"--privacy=off"}, privacyChoice{true, privacyNone}},
		{[]string{"--privacy=opp"}, privacyChoice{true, privacyOpportunistic}},
		{[]string{"--privacy=1"}, privacyChoice{true, privacyOpportunistic}},
		{[]string{"--privacy=STRICT"}, privacyChoice{true, privacyStrict}},
		{[]string{"--privacy=2"}, privacyChoice{true, privacyStrict}},
		// The bare flag takes no value from the next argument.
		{[]string{"--privacy", "example.com"},
			privacyChoice{true, privacyStrict}},
	} {
		var p privacyChoice
		fs := pflag.NewFlagSet("t", pflag.ContinueOnError)
		privacyFlag(fs, &p)
		if err := fs.Parse(c.args); err != nil {
			t.Errorf("%v: %v", c.args, err)
			continue
		}
		if p != c.want {
			t.Errorf("%v: %+v, want %+v", c.args, p, c.want)
		}
	}
	var p privacyChoice
	fs := pflag.NewFlagSet("t", pflag.ContinueOnError)
	fs.SetOutput(&bytes.Buffer{})
	privacyFlag(fs, &p)
	if err := fs.Parse([]string{"--privacy=always"}); err == nil {
		t.Error("--privacy=always: no error")
	}
	// The commands have it as registered here.
	for _, c := range []string{"run", "rampup", "dga", "battery"} {
		for _, cmd := range Commands() {
			if cmd.Name() != c {
				continue
			}
			if f := cmd.Flags().Lookup("privacy"); f == nil ||
				f.NoOptDefVal != "strict" {
				t.Errorf("%s: --privacy missing or bare is not strict", c)
			}
		}
	}
}

// "--privacy none" would be strict and an argument "none": refused.
func TestPrivacyLevelNeedsTheEquals(t *testing.T) {
	for _, argv := range [][]string{
		{"battery", "@192.0.2.1", "--privacy", "none", "example.com"},
		{"run", "--privacy", "opp", "-t", "192.0.2.1"},
		{"dga", "--privacy", "2"},
	} {
		err := checkPrivacyArgv(argv)
		if err == nil || !strings.Contains(err.Error(), "--privacy="+argv[afterPrivacy(argv)]) {
			t.Errorf("%v: %v, want a hint to use =", argv, err)
		}
	}
	for _, argv := range [][]string{
		{"battery", "@192.0.2.1", "--privacy=strict", "no"},
		{"battery", "@192.0.2.1", "--privacy", "example.com"},
		{"battery", "@192.0.2.1", "no", "--privacy"},
		{"battery", "@192.0.2.1", "--", "--privacy", "none"},
		{"run", "--privacy=none"},
	} {
		if err := checkPrivacyArgv(argv); err != nil {
			t.Errorf("%v: %v", argv, err)
		}
	}
}

// afterPrivacy returns the index of the argument after --privacy.
func afterPrivacy(argv []string) int {
	for i, a := range argv {
		if a == "--privacy" {
			return i + 1
		}
	}
	return 0
}

// battery takes dog's +privacy and +pr, bare meaning strict, and
// refuses any other + argument rather than take it for a zone.
func TestBatteryPlusArguments(t *testing.T) {
	for _, c := range []struct {
		args         []string
		targets      string
		zones        string
		plus         privacyChoice
		errSubstring string
	}{
		{args: []string{"@192.0.2.1", "example.com"},
			targets: "192.0.2.1", zones: "example.com"},
		{args: []string{"@192.0.2.1", "+privacy", "example.com", "@2001:db8::1"},
			targets: "192.0.2.1 2001:db8::1", zones: "example.com",
			plus: privacyChoice{true, privacyStrict}},
		{args: []string{"+pr", "example.com"}, zones: "example.com",
			plus: privacyChoice{true, privacyStrict}},
		{args: []string{"+PR=opp", "example.com"}, zones: "example.com",
			plus: privacyChoice{true, privacyOpportunistic}},
		{args: []string{"+privacy=none", "a.example", "b.example"},
			zones: "a.example b.example", plus: privacyChoice{true, privacyNone}},
		{args: []string{"+Privacy=2", "+pr=strict", "example.com"},
			zones: "example.com", plus: privacyChoice{true, privacyStrict}},
		{args: []string{"+dnssec", "example.com"},
			errSubstring: "unknown option +dnssec"},
		{args: []string{"+", "example.com"}, errSubstring: "unknown option +"},
		{args: []string{"+privacyx", "example.com"},
			errSubstring: "unknown option +privacyx"},
		{args: []string{"+pr=always"}, errSubstring: "unknown privacy level"},
		{args: []string{"+pr=none", "+pr"}, errSubstring: "already given"},
		{args: []string{"@", "example.com"}, errSubstring: "empty @ target"},
	} {
		targets, zones, plus, err := batteryArgs(c.args)
		if c.errSubstring != "" {
			if err == nil || !strings.Contains(err.Error(), c.errSubstring) {
				t.Errorf("%v: error %v, want %q", c.args, err, c.errSubstring)
			}
			continue
		}
		if err != nil {
			t.Errorf("%v: %v", c.args, err)
			continue
		}
		if strings.Join(targets, " ") != c.targets ||
			strings.Join(zones, " ") != c.zones || plus != c.plus {
			t.Errorf("%v: targets %v zones %v plus %+v; want %s, %s, %+v",
				c.args, targets, zones, plus, c.targets, c.zones, c.plus)
		}
	}

	strict := privacyChoice{true, privacyStrict}
	none := privacyChoice{true, privacyNone}
	for _, c := range []struct {
		flag, plus, want privacyChoice
		ok               bool
	}{
		{privacyChoice{}, privacyChoice{}, privacyChoice{}, true},
		{strict, privacyChoice{}, strict, true},
		{privacyChoice{}, none, none, true},
		{strict, strict, strict, true},
		{strict, none, strict, false},
	} {
		got, err := mergePrivacy(c.flag, c.plus)
		if (err == nil) != c.ok || (c.ok && got != c.want) {
			t.Errorf("merge %+v %+v: %+v, %v", c.flag, c.plus, got, err)
		}
	}
}

// Every query the generator sends carries the option with the level,
// over whatever transport, and none without --privacy.
func TestEveryLoadQueryCarriesIt(t *testing.T) {
	for _, p := range []privacyChoice{{}, {true, privacyNone},
		{true, privacyOpportunistic}, {true, privacyStrict}} {
		s := newSender(100)
		var mu sync.Mutex
		var seen []*dns.Msg
		s.exchange = func(ep *endpoint, m *dns.Msg) (*dns.Msg, error) {
			mu.Lock()
			seen = append(seen, m.Copy())
			mu.Unlock()
			return new(dns.Msg).SetReply(m), nil
		}
		tg := &target{key: "192.0.2.1"}
		for _, kind := range []string{kindUDP, kindTCP, kindDoT, kindDoQ,
			kindDoH} {
			tg.eps = append(tg.eps, &endpoint{kind: kind, host: tg.key,
				addr: "192.0.2.1:53", st: s.stats.get(tg.key, kind)})
		}
		n := batteryLoop(s, []*target{tg}, []string{"example.com."},
			queryOpts{qtype: dns.TypeA, privacy: p}, 10, 100000, nil)
		s.wait(time.Second)
		s.stop()
		mu.Lock()
		msgs := seen
		mu.Unlock()
		if n != 10 || len(msgs) != 10 {
			t.Fatalf("%+v: sent %d, saw %d, want 10", p, n, len(msgs))
		}
		for _, m := range msgs {
			got := privacyOctets(t, m)
			switch {
			case !p.on && m.IsEdns0() != nil:
				t.Errorf("no --privacy: query has an OPT")
			case p.on && (len(got) != 1 || got[0][0] != byte(p.level)):
				t.Errorf("%s: payloads %v", p.level, got)
			}
		}
	}
}

// privacyServer is a UDP server that answers anything, and remembers
// the PRIVACY payloads and the OPT sizes of the queries it got.
type privacyServer struct {
	addr string
	mu   sync.Mutex
	got  []string
}

func newPrivacyServer(t *testing.T) *privacyServer {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("cannot listen: %v", err)
	}
	ps := &privacyServer{addr: pc.LocalAddr().String()}
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(
		func(w dns.ResponseWriter, m *dns.Msg) {
			note := "no OPT"
			if opt := m.IsEdns0(); opt != nil {
				note = "OPT " + strconv.Itoa(int(opt.UDPSize()))
				for _, d := range privacyOctets(t, m) {
					note += " privacy " + strconv.Itoa(int(d[0]))
				}
			}
			ps.mu.Lock()
			ps.got = append(ps.got, note)
			ps.mu.Unlock()
			w.WriteMsg(new(dns.Msg).SetReply(m))
		})}
	go srv.ActivateAndServe()
	t.Cleanup(func() { srv.Shutdown() })
	return ps
}

func (ps *privacyServer) seen() string {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	return strings.Join(ps.got, "; ")
}

// Discovery and the probes are queries of the run too.
func TestDiscoveryAndProbeCarryIt(t *testing.T) {
	saved := privacy
	defer func() { privacy = saved }()
	ps := newPrivacyServer(t)

	privacy = privacyChoice{true, privacyOpportunistic}
	if _, err := svcbQuery(ps.addr, "_dns.resolver.arpa."); err != nil {
		t.Fatal(err)
	}
	host, port, _ := net.SplitHostPort(ps.addr)
	var p int
	for _, ch := range port {
		p = p*10 + int(ch-'0')
	}
	tg := &target{key: host, eps: []*endpoint{newEndpoint(endpointConfig{
		kind: kindUDP, ip: net.ParseIP(host), port: p, host: host},
		&epStats{})}}
	probeTarget(tg, []string{"example.com."})
	privacy = privacyChoice{}
	probeTarget(tg, []string{"example.com."})
	if got, want := ps.seen(),
		"OPT 1232 privacy 1; OPT 1232 privacy 1; no OPT"; got != want {
		t.Errorf("server saw %q, want %q", got, want)
	}
}

// The warning comes for strict over udp or tcp, and only then.
func TestStrictOverCleartextWarns(t *testing.T) {
	strict := privacyChoice{true, privacyStrict}
	for _, c := range []struct {
		p     privacyChoice
		kinds []string
		want  string
	}{
		{strict, []string{kindDoQ, kindDoT, kindDoH}, ""},
		{strict, []string{kindDoQ, kindUDP, kindUDP}, "unencrypted udp:"},
		{strict, []string{kindTCP, kindDoT, kindUDP},
			"unencrypted tcp, udp:"},
		{privacyChoice{true, privacyOpportunistic}, []string{kindUDP}, ""},
		{privacyChoice{true, privacyNone}, []string{kindUDP}, ""},
		{privacyChoice{}, []string{kindUDP}, ""},
	} {
		w := privacyWarning(c.p, c.kinds)
		if c.want == "" && w != "" || c.want != "" &&
			!strings.Contains(w, c.want) {
			t.Errorf("%+v %v: %q, want %q", c.p, c.kinds, w, c.want)
		}
		if len(w) > 72 || w != "" && !strings.HasPrefix(w, "warning: ") {
			t.Errorf("warning %q: not verdict first within 72", w)
		}
	}
}

// A reconfigure carries the level; one without --privacy turns it
// off, and the reply says so. Strict over udp is warned about.
func TestReconfigureCarriesPrivacy(t *testing.T) {
	saved := []any{privacy, targetList, trafficTransport, trafficPort}
	defer func() {
		privacy = saved[0].(privacyChoice)
		targetList = saved[1].([]string)
		trafficTransport, trafficPort = saved[2].(string), saved[3].(int)
	}()
	var buf bytes.Buffer
	log.SetOutput(&buf)
	defer log.SetOutput(os.Stderr)

	targetList, trafficTransport, trafficPort = nil, "udp", 0
	privacy = privacyChoice{true, privacyStrict}
	b, err := json.Marshal(reconfigCommand([]string{"a.example."}))
	if err != nil {
		t.Fatal(err)
	}
	var c ControlCommand
	if err := json.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
	}
	if c.Privacy != "strict" {
		t.Errorf("sent privacy %q, want strict", c.Privacy)
	}

	// The server side, started without it, over udp.
	privacy = privacyChoice{}
	g := &generator{s: newSender(1), targets: testTargets("192.0.2.1:53")}
	applyReconfig(g, c)
	if privacy != (privacyChoice{true, privacyStrict}) || g.opts.privacy != privacy {
		t.Errorf("privacy %+v/%+v, want strict", privacy, g.opts.privacy)
	}
	for _, want := range []string{"privacy off -> strict",
		"warning: strict privacy over unencrypted udp"} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("log lacks %q:\n%s", want, buf.String())
		}
	}

	// Without --privacy: off.
	privacy = privacyChoice{}
	applyReconfig(g, reconfigCommand(nil))
	if privacy.on || g.opts.privacy.on {
		t.Errorf("privacy %+v/%+v, want off", privacy, g.opts.privacy)
	}
	// A bad one is logged, and the old one kept.
	privacy = privacyChoice{true, privacyNone}
	g.opts.privacy = privacy
	applyReconfig(g, ControlCommand{Action: "run", Privacy: "always"})
	if privacy != (privacyChoice{true, privacyNone}) || g.opts.privacy != privacy {
		t.Errorf("privacy %+v, want none kept", privacy)
	}
	if !strings.Contains(buf.String(), "bad privacy") {
		t.Errorf("log lacks the bad privacy:\n%s", buf.String())
	}

	// The reply says when it changes, a turn-off included.
	privacy = privacyChoice{}
	path := filepath.Join(shortSocketDir(t), "c.sock")
	cs, err := listenControl(path, make(chan struct{}),
		make(chan extendReq), make(chan ControlCommand, 5))
	if err != nil {
		t.Fatal(err)
	}
	go cs.serve()
	t.Cleanup(cs.close)
	for _, x := range []struct{ privacy, want string }{
		{"strict", "Reconfigured. privacy off -> strict."},
		{"2", "Reconfigured."},
		{"opp", "Reconfigured. privacy strict -> opportunistic."},
		{"always", `Reconfigured. privacy "always" refused: kept opportunistic.`},
		{"", "Reconfigured. privacy opportunistic -> off."},
	} {
		resp, err := sendCommandTo(path,
			ControlCommand{Action: "run", Privacy: x.privacy})
		if err != nil {
			t.Fatal(err)
		}
		if resp.Message != x.want {
			t.Errorf("privacy %q: reply %q, want %q", x.privacy,
				resp.Message, x.want)
		}
	}
}

// privacyAnswer is an answer with the given PRIVACY payload (nil: no
// option) and EDE codes.
func privacyAnswer(payload []byte, edes ...uint16) *dns.Msg {
	r := new(dns.Msg).SetReply(new(dns.Msg).SetQuestion("example.com.",
		dns.TypeA))
	if payload == nil && len(edes) == 0 {
		return r
	}
	r.SetEdns0(1232, false)
	opt := r.IsEdns0()
	if payload != nil {
		opt.Option = append(opt.Option, &dns.EDNS0_LOCAL{
			Code: privacyOptionCode, Data: payload})
	}
	for _, e := range edes {
		opt.Option = append(opt.Option, &dns.EDNS0_EDE{InfoCode: e})
	}
	return r
}

func TestPrivacyOfAnAnswer(t *testing.T) {
	for _, c := range []struct {
		r     *dns.Msg
		slot  int
		unavl bool
	}{
		{privacyAnswer(nil), privSlotAbsent, false},
		{privacyAnswer([]byte{0}), privacyCleartext, false},
		{privacyAnswer([]byte{1}), privacyEncrypted, false},
		{privacyAnswer([]byte{2}), privacyCached, false},
		{privacyAnswer([]byte{7}), privSlotOther, false},
		{privacyAnswer([]byte{1, 1}), privSlotAbsent, false},
		{privacyAnswer([]byte{}, 526), privSlotAbsent, true},
		{privacyAnswer([]byte{0}, 3, 526), privacyCleartext, true},
		{privacyAnswer(nil, 525), privSlotAbsent, false},
	} {
		// Through the wire, as an answer comes.
		b, err := c.r.Pack()
		if err != nil {
			t.Fatal(err)
		}
		r := new(dns.Msg)
		if err := r.Unpack(b); err != nil {
			t.Fatal(err)
		}
		slot, unavl := privacyOf(r)
		if slot != c.slot || unavl != c.unavl {
			t.Errorf("%v: slot %d unavailable %v, want %d %v",
				c.r.Extra, slot, unavl, c.slot, c.unavl)
		}
	}
}

// battery's counts get a privacy line per transport when --privacy is
// set, and none without it.
func TestPrivacyCounts(t *testing.T) {
	answers := map[string]*dns.Msg{
		"enc.example.":   privacyAnswer([]byte{1}),
		"clear.example.": privacyAnswer([]byte{0}),
		"cache.example.": privacyAnswer([]byte{2}),
		"none.example.":  privacyAnswer(nil),
		"fail.example.":  privacyAnswer(nil, 526),
	}
	names := []string{"enc.example.", "clear.example.", "cache.example.",
		"none.example.", "fail.example.", "enc.example."}
	run := func(p privacyChoice) string {
		s := newSender(100)
		defer s.stop()
		s.exchange = func(ep *endpoint, m *dns.Msg) (*dns.Msg, error) {
			r := answers[m.Question[0].Name].Copy()
			r.Id = m.Id
			if m.Question[0].Name == "fail.example." {
				r.Rcode = dns.RcodeServerFailure
			}
			return r, nil
		}
		tg := &target{key: "192.0.2.1"}
		for _, kind := range []string{kindUDP, kindDoQ} {
			tg.eps = append(tg.eps, &endpoint{kind: kind, host: tg.key,
				addr: "192.0.2.1:53", st: s.stats.get(tg.key, kind)})
		}
		// 12 queries: each name twice, once over each transport.
		batteryLoop(s, []*target{tg}, names,
			queryOpts{qtype: dns.TypeA, privacy: p}, 12, 100000, nil)
		s.wait(time.Second)
		var out bytes.Buffer
		s.stats.report(&out, "battery", s.notSent.Load())
		return out.String()
	}

	text := run(privacyChoice{true, privacyStrict})
	for _, want := range []string{
		"battery: ok: 12 of 12 answered\n",
		"udp                 6        6        0        0        0\n" +
			"  NOERROR 5  SERVFAIL 1\n" +
			"  privacy: encrypted 2  cleartext 1  from cache 1  absent 2\n" +
			"    unavailable EDE 1\n",
		"doq                 6        6        0        0        0\n",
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
	if text := run(privacyChoice{}); strings.Contains(text, "privacy") {
		t.Errorf("no --privacy, yet:\n%s", text)
	}
}
