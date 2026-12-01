/*
 * Pins the fixes to the rate model, target removal, extend, the
 * --server child marking, the rampup step and reconfigure.
 */

package traffic

import (
	"encoding/json"
	"errors"
	"math"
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

func TestRampStepIsClampedAndNeedsASecond(t *testing.T) {
	for _, c := range []struct {
		max  int
		d    time.Duration
		want int
	}{
		{1000, 60 * time.Second, 16},
		{10, 60 * time.Second, 1}, // was 0: an endless ramp
		{0, 10 * time.Second, 1},
		{5, time.Second, 5},
	} {
		got, err := rampStep(c.max, c.d)
		if err != nil || got != c.want {
			t.Errorf("rampStep(%d, %v) = %d, %v; want %d", c.max, c.d, got, err, c.want)
		}
		// The ramp loop must end.
		steps := 0
		for qps := 0; qps <= c.max; qps += got {
			if steps++; steps > c.max+1 {
				t.Fatalf("rampStep(%d, %v): ramp does not end", c.max, c.d)
			}
		}
	}
	for _, d := range []time.Duration{0, 500 * time.Millisecond} {
		if _, err := rampStep(1000, d); err == nil {
			t.Errorf("rampStep(1000, %v): no error for a sub-second phase", d)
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
