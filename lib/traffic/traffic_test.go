/*
 * Pins the fixes to the rate model, target removal, extend, the
 * --server child marking, the rampup steps, reconfigure and the
 * checks on --transport and --random-prefix.
 */

package traffic

import (
	"bytes"
	"encoding/json"
	"errors"
	"log"
	"math"
	"os"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestShapesAtEdgesAndMiddle(t *testing.T) {
	cases := map[string][3]float64{ // t = 0, 0.5, 1
		"sawtooth-up":   {0, 0.5, 1},
		"sawtooth-down": {1, 0.5, 0},
		"triangle":      {0, 1, 0},
		"trapezoid":     {0, 1, 0},
		"bowl":          {1, 0, 1},
		"arch":          {0, 1, 0},
		"sine":          {0, 1, 0},
	}
	for name := range shapeRegistry {
		if _, ok := cases[name]; !ok {
			t.Errorf("shape %q has no test case", name)
		}
	}
	for name, want := range cases {
		fn, err := GetShape(name)
		if err != nil {
			t.Fatal(err)
		}
		for i, x := range []float64{0, 0.5, 1} {
			if got := fn(x); math.Abs(got-want[i]) > 1e-9 {
				t.Errorf("%s(%v) = %v, want %v", name, x, got, want[i])
			}
		}
	}
	for n, want := range map[int][3]float64{1: {0, 1, 0}, 2: {0, 0, 0}, 3: {0, 1, 0}} {
		fn := PeaksShape(n)
		for i, x := range []float64{0, 0.5, 1} {
			if got := fn(x); math.Abs(got-want[i]) > 1e-9 {
				t.Errorf("peaks(%d)(%v) = %v, want %v", n, x, got, want[i])
			}
		}
	}
}

func TestShapeListIsSorted(t *testing.T) {
	names := strings.Split(AvailableShapes(), ", ")
	if !sort.StringsAreSorted(names) {
		t.Errorf("AvailableShapes not sorted: %v", names)
	}
	if len(names) != len(shapeRegistry)+1 {
		t.Errorf("AvailableShapes = %v, want the registry plus peaks", names)
	}
	var listed []string
	for _, line := range strings.Split(strings.TrimSpace(ListShapes()), "\n") {
		listed = append(listed, strings.Fields(line)[0])
	}
	if strings.Join(listed, ", ") != AvailableShapes() {
		t.Errorf("ListShapes order %v, want %v", listed, names)
	}
}

// recorder is an exchange that counts queries per target and name.
type recorder struct {
	mu    sync.Mutex
	wg    sync.WaitGroup
	count map[string]map[string]int
	at    []time.Time
}

func newRecorder(expect int) *recorder {
	r := &recorder{count: map[string]map[string]int{}}
	r.wg.Add(expect)
	return r
}

func (r *recorder) exchange(ep *endpoint, m *dns.Msg) (*dns.Msg, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.count[ep.addr] == nil {
		r.count[ep.addr] = map[string]int{}
	}
	r.count[ep.addr][m.Question[0].Name]++
	r.at = append(r.at, time.Now())
	r.wg.Done()
	return new(dns.Msg).SetReply(m), nil
}

// testTargets makes a target with one UDP endpoint of each address,
// keyed by the address itself.
func testTargets(addrs ...string) []*target {
	var ts []*target
	for _, a := range addrs {
		ts = append(ts, &target{key: a, eps: []*endpoint{
			{kind: kindUDP, addr: a, host: a, st: &epStats{}}}})
	}
	return ts
}

func testPlan(targets, names []string, qps, rot int) plan {
	return plan{
		targets:   testTargets(targets...),
		names:     names,
		qps:       qps,
		rot:       rot,
		queryOpts: queryOpts{qtype: dns.TypeA},
	}
}

// The rate is per target, spread over the names in rotation: --max
// 30 with 3 names is 30 queries to each target, 10 per name, not 90.
func TestPaceSplitsTheRateOverNames(t *testing.T) {
	targets := []string{"192.0.2.1:53", "192.0.2.2:53"}
	names := []string{"a.example.", "b.example.", "c.example."}
	r := newRecorder(60)
	s := newSender(100)
	s.exchange = r.exchange
	// A start a second ago makes every slot due at once.
	sent, skipped := s.pace(time.Now().Add(-time.Second), testPlan(targets, names, 30, 0))
	r.wg.Wait()
	if sent != 60 || skipped != 0 {
		t.Fatalf("sent %d skipped %d, want 60 and 0", sent, skipped)
	}
	for _, target := range targets {
		for _, name := range names {
			if got := r.count[target][name]; got != 10 {
				t.Errorf("%s %s: %d queries, want 10", target, name, got)
			}
		}
	}
}

// Rotation picks up where the previous second left off.
func TestNameRotationCarriesAcrossSeconds(t *testing.T) {
	names := []string{"a.example.", "b.example.", "c.example."}
	r := newRecorder(4)
	s := newSender(100)
	s.exchange = r.exchange
	s.pace(time.Now().Add(-time.Second), testPlan([]string{"192.0.2.1:53"}, names, 4, 2))
	r.wg.Wait()
	got := r.count["192.0.2.1:53"]
	if got["c.example."] != 2 || got["a.example."] != 1 || got["b.example."] != 1 {
		t.Errorf("rot 2, qps 4: got %v, want c twice, a and b once", got)
	}

	g := &generator{s: newSender(1), names: names, rot: 2}
	g.second(0) // sends nothing, but moves the rotation
	if g.rot != 2 {
		t.Errorf("rot after 0 qps = %d, want 2", g.rot)
	}
	g.rot = 2
	g.targets = nil // nothing to send to
	g.second(4)
	if g.rot != 0 {
		t.Errorf("rot after 4 qps from 2 over 3 names = %d, want 0", g.rot)
	}
}

func TestPaceSpreadsQueriesOverTheSecond(t *testing.T) {
	if testing.Short() {
		t.Skip("takes a second")
	}
	r := newRecorder(50)
	s := newSender(100)
	s.exchange = r.exchange
	start := time.Now()
	s.pace(start, testPlan([]string{"192.0.2.1:53"}, []string{"a.example."}, 50, 0))
	r.wg.Wait()
	sort.Slice(r.at, func(i, j int) bool { return r.at[i].Before(r.at[j]) })
	first, last := r.at[0].Sub(start), r.at[49].Sub(start)
	if first > 100*time.Millisecond {
		t.Errorf("first query %v after start", first)
	}
	if last < 900*time.Millisecond || last > 1100*time.Millisecond {
		t.Errorf("last query %v after start, want about 980ms", last)
	}
	half := 0
	for _, at := range r.at {
		if at.Sub(start) < 500*time.Millisecond {
			half++
		}
	}
	if half < 22 || half > 28 {
		t.Errorf("%d of 50 queries in the first half second, want ~25", half)
	}
}

// A server that does not answer must not hold the rate down, up to the
// in-flight cap; past it, queries are skipped and counted, not queued.
func TestPaceDoesNotWaitAndStopsAtTheCap(t *testing.T) {
	release := make(chan struct{})
	var mu sync.Mutex
	started := 0
	s := newSender(5)
	s.exchange = func(ep *endpoint, m *dns.Msg) (*dns.Msg, error) {
		mu.Lock()
		started++
		mu.Unlock()
		<-release
		return nil, errTimeout
	}
	done := make(chan struct{})
	var sent, skipped int
	go func() {
		sent, skipped = s.pace(time.Now().Add(-time.Second),
			testPlan([]string{"192.0.2.1:53"}, []string{"a.example."}, 20, 0))
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("pace waited for answers")
	}
	close(release)
	if sent != 5 || skipped != 15 {
		t.Errorf("sent %d skipped %d, want 5 and 15", sent, skipped)
	}
}

// Targets that answer "no route to host" are dropped by the loop that
// owns the list, at the next second, while pacers are still sending to
// the old list. Run with -race.
func TestUnreachableTargetsAreDroppedWithoutARace(t *testing.T) {
	targets := testTargets("192.0.2.1:53", "192.0.2.2:53", "192.0.2.3:53")
	orig := append([]*target(nil), targets...)
	s := newSender(1000)
	noRoute := errors.New("dial udp 192.0.2.2:53: connect: no route to host")
	s.exchange = func(ep *endpoint, m *dns.Msg) (*dns.Msg, error) {
		if ep.addr == "192.0.2.2:53" {
			return nil, noRoute
		}
		return new(dns.Msg).SetReply(m), nil
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.pace(time.Now().Add(-time.Second), plan{targets: targets,
				names: []string{"a.example."}, qps: 50,
				queryOpts: queryOpts{qtype: dns.TypeA}})
		}()
	}
	cur := targets
	for i := 0; i < 50; i++ {
		cur = s.collect(cur)
	}
	wg.Wait()
	time.Sleep(50 * time.Millisecond) // let the last answers come in
	cur = s.collect(cur)

	want := []string{"192.0.2.1:53", "192.0.2.3:53"}
	if got := targetKeys(cur); strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("targets = %v, want %v", got, want)
	}
	for i := range targets {
		if targets[i] != orig[i] {
			t.Errorf("collect changed the slice it was given: %v",
				targetKeys(targets))
		}
	}
}

// --maxtime 1h, extend 10m at minute 50 of the run: the run ends at
// 70 minutes, wherever the current cycle began.
func TestExtendCountsFromRunStart(t *testing.T) {
	start := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	now := start.Add(50 * time.Minute)
	limit := time.Hour + 10*time.Minute
	left := remainingTime(start, limit, now)
	if end := now.Add(left); !end.Equal(start.Add(70 * time.Minute)) {
		t.Errorf("run ends %v after start, want 70m", end.Sub(start))
	}
	if left := remainingTime(start, time.Hour, start.Add(61*time.Minute)); left >= 0 {
		t.Errorf("past the limit, left = %v, want negative", left)
	}
}

func TestDetachedChildMarking(t *testing.T) {
	env := []string{"PATH=/bin", detachedEnv + "=stale", "HOME=/h"}
	got := childEnv(env)
	n := 0
	for _, kv := range got {
		if strings.HasPrefix(kv, detachedEnv+"=") {
			n++
			if kv != detachedEnv+"=1" {
				t.Errorf("marker %q, want %s=1", kv, detachedEnv)
			}
		}
	}
	if n != 1 || len(got) != 3 {
		t.Errorf("childEnv(%v) = %v, want PATH, HOME and one marker", env, got)
	}

	t.Setenv(detachedEnv, "")
	if isDetachedChild() {
		t.Error("unmarked process taken for the child")
	}
	t.Setenv(detachedEnv, "1")
	if !isDetachedChild() {
		t.Error("marked process not taken for the child")
	}
	if isDetachedChild() {
		t.Error("marker not cleared: a grandchild would think so too")
	}
}

// A ramp takes one step a second for its length (it used to take one
// more when the step divided --max), ends at --max going up and at 0
// going down, and ends early when it is longer than --max seconds.
func TestRampLastsItsPhase(t *testing.T) {
	for _, c := range []struct {
		max   int
		d     time.Duration
		steps int
	}{
		{1000, 60 * time.Second, 60},
		{5, time.Second, 1}, // was 2: 0 and 5
		{7, 3 * time.Second, 3},
		{10, 60 * time.Second, 10}, // a step is at least 1 qps
		{0, 10 * time.Second, 0},
	} {
		n, err := rampSteps(c.max, c.d)
		if err != nil || n != c.steps {
			t.Errorf("rampSteps(%d, %v) = %d, %v; want %d",
				c.max, c.d, n, err, c.steps)
			continue
		}
		up, down := rampRates(c.max, n, true), rampRates(c.max, n, false)
		if len(up) != n || len(down) != n {
			t.Errorf("max %d %v: %d up and %d down steps, want %d",
				c.max, c.d, len(up), len(down), n)
			continue
		}
		if n == 0 {
			continue
		}
		if up[n-1] != c.max || down[n-1] != 0 {
			t.Errorf("max %d %v: up ends %d, down ends %d",
				c.max, c.d, up[n-1], down[n-1])
		}
		for i := 1; i < n; i++ {
			if up[i] < up[i-1] || down[i] > down[i-1] {
				t.Errorf("max %d %v: not monotonic: %v %v",
					c.max, c.d, up, down)
				break
			}
		}
	}
	for _, d := range []time.Duration{0, 500 * time.Millisecond} {
		if _, err := rampSteps(1000, d); err == nil {
			t.Errorf("rampSteps(1000, %v): no error for a sub-second phase", d)
		}
	}
}

// An unknown --transport is an error, not udp; a list and discover
// are fine (TestParseTransports has the details).
func TestTransportIsChecked(t *testing.T) {
	for _, in := range []string{"udp", "TCP", " both ", "tcp,udp",
		"doq:8853,dot,udp", "discover"} {
		if _, _, err := parseTransports(in); err != nil {
			t.Errorf("parseTransports(%q): %v", in, err)
		}
	}
	for _, in := range []string{"", " ", "quic", "discover,udp"} {
		if _, _, err := parseTransports(in); err == nil {
			t.Errorf("parseTransports(%q): no error", in)
		}
	}
}

// A second run against a running server used to drop --qtype, -4/-6
// and (being new) --port.
func TestReconfigureCarriesQueryFlags(t *testing.T) {
	saved := []any{trafficQType, ipv4Only, ipv6Only, trafficPort,
		shapeName, peakCount, maxQPS, cycleDuration, trafficTransport,
		targetList, randomPrefixPct, qpsCeiling}
	defer func() {
		qpsCeiling = saved[11].(int)
		ceiling.set(qpsCeiling)
		trafficQType = saved[0].(string)
		ipv4Only, ipv6Only = saved[1].(bool), saved[2].(bool)
		trafficPort = saved[3].(int)
		shapeName, peakCount = saved[4].(string), saved[5].(int)
		maxQPS = saved[6].(int)
		cycleDuration = saved[7].(time.Duration)
		trafficTransport = saved[8].(string)
		targetList = saved[9].([]string)
		randomPrefixPct = saved[10].(int)
	}()

	shapeName, peakCount, maxQPS = "sine", 3, 700
	cycleDuration, trafficTransport = time.Minute, "udp"
	targetList = []string{"127.0.0.1"}
	trafficQType, ipv4Only, ipv6Only, trafficPort = "MX", true, false, 5399
	qpsCeiling = 800

	b, err := json.Marshal(reconfigCommand([]string{"a.example."}))
	if err != nil {
		t.Fatal(err)
	}
	var c ControlCommand
	if err := json.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
	}

	// The server side, started with other values.
	trafficQType, ipv4Only, trafficPort, qpsCeiling = "A", false, 53, 0
	ceiling.set(0)
	g := &generator{s: newSender(1), opts: queryOpts{qtype: dns.TypeA}}
	applyReconfig(g, c)
	if trafficQType != "MX" || g.opts.qtype != dns.TypeMX {
		t.Errorf("qtype %s/%d, want MX", trafficQType, g.opts.qtype)
	}
	if !ipv4Only || ipv6Only {
		t.Errorf("-4 %v -6 %v, want -4 only", ipv4Only, ipv6Only)
	}
	if trafficPort != 5399 {
		t.Errorf("port %d, want 5399", trafficPort)
	}
	if len(g.targets) != 1 || len(g.targets[0].eps) != 1 ||
		g.targets[0].eps[0].label() != "udp 127.0.0.1:5399" {
		t.Errorf("targets %v, want udp 127.0.0.1:5399",
			targetKeys(g.targets))
	}
	if qpsCeiling != 800 || ceiling.limit() != 800 {
		t.Errorf("max-qps %d, ceiling %d, want 800", qpsCeiling,
			ceiling.limit())
	}
	if maxQPS != 700 || shapeName != "sine" {
		t.Errorf("max %d shape %s, want 700 sine", maxQPS, shapeName)
	}
}

// A hand-written reconfigure with values the server cannot use must
// not kill it (an unknown shape used to reach log.Fatal) nor turn an
// unknown transport into udp: each is logged and the old one kept.
func TestBadReconfigureKeepsOldValues(t *testing.T) {
	saved := []any{shapeName, peakCount, trafficTransport, trafficPort,
		randomPrefixPct, maxQPS, ipv4Only, ipv6Only}
	defer func() {
		shapeName, peakCount = saved[0].(string), saved[1].(int)
		trafficTransport, trafficPort = saved[2].(string), saved[3].(int)
		randomPrefixPct, maxQPS = saved[4].(int), saved[5].(int)
		ipv4Only, ipv6Only = saved[6].(bool), saved[7].(bool)
	}()
	var buf bytes.Buffer
	log.SetOutput(&buf)
	defer log.SetOutput(os.Stderr)

	shapeName, peakCount, trafficTransport = "peaks", 2, "tcp"
	trafficPort, randomPrefixPct = 5300, 10
	ipv4Only, ipv6Only = false, false
	old := testTargets("192.0.2.1:5300")
	g := &generator{s: newSender(1), opts: queryOpts{prefixPct: 10},
		targets: old}
	// ::1 with -4 resolves to nothing, without a lookup or a probe.
	fn := applyReconfig(g, ControlCommand{Action: "run", Shape: "nosuch",
		MaxQPS: 50, Transport: "quic", Port: 70000,
		RandomPrefixPct: 150, Targets: []string{"::1"}, IPv4Only: true})
	if shapeName != "peaks" || peakCount != 2 {
		t.Errorf("shape %s/%d, want peaks/2", shapeName, peakCount)
	}
	if fn == nil || math.Abs(fn(0.25)-1) > 1e-9 { // peaks(2) tops at 1/4
		t.Error("returned shape is not the old peaks(2)")
	}
	if trafficTransport != "tcp" {
		t.Errorf("transport %s; want tcp kept", trafficTransport)
	}
	if trafficPort != 5300 {
		t.Errorf("port %d, want 5300 kept", trafficPort)
	}
	if len(g.targets) != 1 || g.targets[0] != old[0] {
		t.Errorf("targets %v, want %v kept", targetKeys(g.targets),
			targetKeys(old))
	}
	if ipv4Only || ipv6Only {
		t.Errorf("-4 %v -6 %v: families taken without the targets",
			ipv4Only, ipv6Only)
	}
	if randomPrefixPct != 10 || g.opts.prefixPct != 10 {
		t.Errorf("prefix %d/%d, want 10 kept", randomPrefixPct,
			g.opts.prefixPct)
	}
	if maxQPS != 50 {
		t.Errorf("max %d, want the valid 50 taken", maxQPS)
	}
	for _, want := range []string{"nosuch", "quic", "70000", "150",
		"no reachable targets"} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("log does not mention %s:\n%s", want, buf.String())
		}
	}

	// A good port and transport go back too when the targets do not
	// resolve: the old endpoints are on the old ones.
	applyReconfig(g, ControlCommand{Action: "run", Shape: "peaks",
		Peaks: 2, MaxQPS: 50, Port: 5399, Targets: []string{"::1"},
		IPv4Only: true, Transport: "doq"})
	if trafficPort != 5300 || ipv4Only || trafficTransport != "tcp" ||
		len(g.targets) != 1 || g.targets[0] != old[0] {
		t.Errorf("port %d -4 %v transport %s targets %v; want 5300, "+
			"false, tcp, %v", trafficPort, ipv4Only, trafficTransport,
			targetKeys(g.targets), targetKeys(old))
	}

	// A good one is taken, transport in lower case, and the
	// connections are rebuilt for it.
	applyReconfig(g, ControlCommand{Action: "run", Shape: "sine",
		MaxQPS: 50, Transport: "BOTH", Port: 5399,
		Targets: []string{"127.0.0.1"}})
	var kinds []string
	for _, tg := range g.targets {
		for _, ep := range tg.eps {
			kinds = append(kinds, ep.label())
		}
	}
	if shapeName != "sine" || trafficTransport != "both" ||
		strings.Join(kinds, ",") != "udp 127.0.0.1:5399,tcp 127.0.0.1:5399" {
		t.Errorf("shape %s transport %s endpoints %v; want sine both "+
			"udp,tcp", shapeName, trafficTransport, kinds)
	}
	closeTargets(g.targets, 0)
}

// A negative --max used to be taken, on the command line and in a
// reconfigure, and the run then sent nothing.
func TestNegativeMaxIsRefused(t *testing.T) {
	if err := checkMax(-1); err == nil {
		t.Error("checkMax(-1): no error")
	}
	if err := checkMax(0); err != nil {
		t.Errorf("checkMax(0): %v", err)
	}

	saved := []any{shapeName, peakCount, maxQPS}
	defer func() {
		shapeName, peakCount = saved[0].(string), saved[1].(int)
		maxQPS = saved[2].(int)
	}()
	var buf bytes.Buffer
	log.SetOutput(&buf)
	defer log.SetOutput(os.Stderr)

	shapeName, peakCount, maxQPS = "sine", 3, 700
	g := &generator{s: newSender(1)}
	applyReconfig(g, ControlCommand{Action: "run", Shape: "sine",
		MaxQPS: -5})
	if maxQPS != 700 {
		t.Errorf("max %d, want 700 kept", maxQPS)
	}
	if !strings.Contains(buf.String(), "bad max -5") {
		t.Errorf("log does not mention bad max -5:\n%s", buf.String())
	}
	applyReconfig(g, ControlCommand{Action: "run", Shape: "sine"})
	if maxQPS != 0 {
		t.Errorf("max %d, want 0 taken", maxQPS)
	}
}

// GetShape("peaks") used to fail with a message that listed peaks.
func TestShapeForPeaks(t *testing.T) {
	if fn, err := shapeFor("Peaks", 2); err != nil || fn == nil {
		t.Errorf("shapeFor(Peaks, 2): %v", err)
	}
	_, err := GetShape("peaks")
	if err == nil || !strings.Contains(err.Error(), "PeaksShape") {
		t.Errorf("GetShape(peaks) = %v, want a pointer to PeaksShape", err)
	}
	if _, err := shapeFor("nosuch", 3); err == nil {
		t.Error("shapeFor(nosuch): no error")
	}
}

// run idles when the last target is dropped, and says so once; the
// per-second line no longer lists every target.
func TestLastTargetDroppedIsLoggedOnce(t *testing.T) {
	var buf bytes.Buffer
	log.SetOutput(&buf)
	defer log.SetOutput(os.Stderr)

	g := &generator{s: newSender(1), names: []string{"a.example."},
		targets: testTargets("192.0.2.1:53")}
	g.s.noteError(g.targets[0].eps[0],
		errors.New("connect: no route to host"))
	g.second(0)
	g.second(0)
	out := buf.String()
	if n := strings.Count(out, "no targets left"); n != 1 {
		t.Errorf("%d \"no targets left\" lines, want 1:\n%s", n, out)
	}
	if strings.Contains(out, "[192.0.2.1:53]") {
		t.Errorf("target list logged every second:\n%s", out)
	}
}
