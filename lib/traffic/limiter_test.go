/*
 * Pins the --max-qps ceiling: no one-second window over N+1, the
 * plan scaled down to it, and the log only when the cut changes.
 */

package traffic

import (
	"bytes"
	"log"
	"os"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// maxInWindow returns the most of the times at that fall in any
// window of length w.
func maxInWindow(at []time.Time, w time.Duration) int {
	sort.Slice(at, func(i, j int) bool { return at[i].Before(at[j]) })
	most, lo := 0, 0
	for hi := range at {
		for at[hi].Sub(at[lo]) >= w {
			lo++
		}
		most = max(most, hi-lo+1)
	}
	return most
}

// jitterWindow is the second the tests count queries in, less 20ms
// for the scheduler.
const jitterWindow = time.Second - 20*time.Millisecond

func TestLimiterHoldsEveryWindowToNPlusOne(t *testing.T) {
	if testing.Short() {
		t.Skip("takes two seconds")
	}
	const n = 200
	l := &limiter{}
	l.set(n)
	var mu sync.Mutex
	var at []time.Time
	var wg sync.WaitGroup
	stop := time.Now().Add(2 * time.Second)
	// Eight greedy senders, each asking far more than the ceiling.
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for time.Now().Before(stop) {
				if l.take(nil) {
					mu.Lock()
					at = append(at, time.Now())
					mu.Unlock()
				}
			}
		}()
	}
	wg.Wait()
	// The times are taken after take returns, so a goroutine the
	// scheduler (or -race) holds up moves its time later: the window
	// allows 20ms of that.
	if got := maxInWindow(at, jitterWindow); got > n+1 {
		t.Errorf("%d queries in one second, ceiling %d", got, n)
	}
	if len(at) < n {
		t.Errorf("only %d queries in 2s at a ceiling of %d", len(at), n)
	}
}

func TestLimiterOffIsFreeAndRefusesFarSlots(t *testing.T) {
	l := &limiter{}
	start := time.Now()
	for i := 0; i < 10000; i++ {
		if !l.take(nil) {
			t.Fatal("no ceiling, yet take refused")
		}
	}
	if d := time.Since(start); d > 500*time.Millisecond {
		t.Errorf("10000 takes without a ceiling took %v", d)
	}

	// When the next free slot is over a second away, take refuses
	// it rather than queue behind it.
	l.set(2)
	l.mu.Lock()
	l.next = time.Now().Add(1500 * time.Millisecond)
	l.mu.Unlock()
	if l.take(nil) {
		t.Error("slot over a second away taken")
	}
}

func TestCapQPSScalesThePlan(t *testing.T) {
	for _, c := range []struct{ perTarget, ntargets, limit, want int }{
		{5000, 1, 800, 800},
		{5000, 2, 800, 400},
		{300, 2, 800, 300}, // under the ceiling
		{5000, 3, 800, 266},
		{100, 5, 2, 1}, // the limiter does the rest
		{5000, 2, 0, 5000},
	} {
		if got := capQPS(c.perTarget, c.ntargets, c.limit); got != c.want {
			t.Errorf("capQPS(%d, %d, %d) = %d, want %d",
				c.perTarget, c.ntargets, c.limit, got, c.want)
		}
	}
}

func TestCapLogOnlyOnChange(t *testing.T) {
	var buf bytes.Buffer
	log.SetOutput(&buf)
	defer log.SetOutput(os.Stderr)

	var c capLog
	for _, planned := range []int{100, 900, 1000, 1100, 1200, 700, 600} {
		c.note(planned, capQPS(planned, 1, 800), 1, 800)
	}
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 2 ||
		!strings.Contains(lines[0], "planned 900 qps (1 x 900), capped to 1 x 800") ||
		!strings.Contains(lines[1], "max-qps 800: planned 700 qps, not capped") {
		t.Errorf("want one line on capping, one on release, got:\n%s",
			buf.String())
	}
}

// The pacer goes through the ceiling: a plan of 500 qps under a
// ceiling of 100 never has more than 101 queries in a second.
func TestPaceObeysTheCeiling(t *testing.T) {
	if testing.Short() {
		t.Skip("takes two seconds")
	}
	defer ceiling.set(0)
	ceiling.set(100)
	r := newRecorder(0)
	r.wg.Add(1 << 20) // never waited on
	s := newSender(1000)
	defer s.stop()
	s.exchange = r.exchange
	sent, skipped := s.pace(time.Now(), testPlan([]string{"192.0.2.1:53"},
		[]string{"a.example."}, 500, 0))
	time.Sleep(50 * time.Millisecond)
	r.mu.Lock()
	defer r.mu.Unlock()
	if got := maxInWindow(r.at, jitterWindow); got > 101 || got < 90 {
		t.Errorf("%d queries in one second, ceiling 100 "+
			"(sent %d, skipped %d)", got, sent, skipped)
	}
}

// A query the in-flight cap refuses takes no ceiling slot, and one
// the ceiling refuses gives its in-flight slot back. The slot used to
// be taken first, so under the cap the process sent less than the
// ceiling.
func TestCapAndCeilingTakeNothingFromEachOther(t *testing.T) {
	defer ceiling.set(0)
	ceiling.set(10)
	release := make(chan struct{})
	s := newSender(1)
	defer s.stop()
	s.exchange = func(ep *endpoint, m *dns.Msg) (*dns.Msg, error) {
		<-release
		return new(dns.Msg).SetReply(m), nil
	}
	tg := testTargets("192.0.2.1:53")[0]
	o := queryOpts{qtype: dns.TypeA}
	if err := s.send(o, tg, "a.example.", 1); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	for i := 0; i < 5; i++ {
		if err := s.send(o, tg, "a.example.", 1); err != errInFlightCap {
			t.Fatalf("send %d: %v, want the in-flight cap", i, err)
		}
	}
	// Each slot is 100ms: five refusals that took slots waited 500ms.
	if d := time.Since(start); d > 50*time.Millisecond {
		t.Errorf("five refusals took %v: they waited for slots", d)
	}
	ceiling.mu.Lock()
	ahead := time.Until(ceiling.next)
	ceiling.mu.Unlock()
	if ahead > 100*time.Millisecond {
		t.Errorf("next slot %v ahead: refused queries took slots", ahead)
	}
	close(release)
	s.wait(time.Second)

	ceiling.mu.Lock()
	ceiling.next = time.Now().Add(5 * time.Second)
	ceiling.mu.Unlock()
	if err := s.send(o, tg, "a.example.", 1); err != errCeiling {
		t.Fatalf("send with the ceiling 5s behind: %v", err)
	}
	if n := len(s.sem); n != 0 {
		t.Errorf("%d in-flight slots held after the ceiling refused", n)
	}
	if n := s.notSent.Load(); n != 6 {
		t.Errorf("%d counted as not sent, want 6", n)
	}
}

// Raising the ceiling frees a query waiting for a slot at the old
// rate; lowering it gives up the slots reserved at the old rate.
// Both used to wait for, or keep, the old slots.
func TestCeilingChangeTakesEffectAtOnce(t *testing.T) {
	if testing.Short() {
		t.Skip("takes a second")
	}
	l := &limiter{}
	l.set(1)
	l.take(nil) // the next slot is a second away
	start := time.Now()
	waited := make(chan time.Duration, 1)
	go func() { l.wait(); waited <- time.Since(start) }()
	time.Sleep(50 * time.Millisecond)
	l.set(100)
	if d := <-waited; d > 300*time.Millisecond {
		t.Errorf("raised to 100: the waiter took %v", d)
	}

	// Five queries at 10 qps reserve slots 0 to 400ms out; at 20ms
	// the ceiling drops to 1, and only one of the four still waiting
	// goes out before a second has passed.
	l.set(10)
	done := make(chan struct{})
	var mu sync.Mutex
	var at []time.Duration
	var wg sync.WaitGroup
	start = time.Now()
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if l.take(done) {
				mu.Lock()
				at = append(at, time.Since(start))
				mu.Unlock()
			}
		}()
	}
	time.Sleep(20 * time.Millisecond)
	l.set(1)
	time.Sleep(600 * time.Millisecond)
	mu.Lock()
	early := len(at)
	mu.Unlock()
	close(done)
	wg.Wait()
	if early > 2 {
		t.Errorf("lowered to 1: %d queries in 600ms (%v), want 2",
			early, at)
	}
}

// When the in-flight cap cuts a second short, it is not always the
// same targets that lose: the target that goes first moves on.
func TestPaceRotatesTheFirstTarget(t *testing.T) {
	addrs := []string{"192.0.2.1:53", "192.0.2.2:53", "192.0.2.3:53",
		"192.0.2.4:53"}
	var mu sync.Mutex
	got := map[string]int{}
	for lead := range addrs {
		release := make(chan struct{})
		s := newSender(1) // only the first query of the slot is sent
		s.exchange = func(ep *endpoint, m *dns.Msg) (*dns.Msg, error) {
			mu.Lock()
			got[ep.addr]++
			mu.Unlock()
			<-release
			return new(dns.Msg).SetReply(m), nil
		}
		p := testPlan(addrs, []string{"a.example."}, 1, 0)
		p.lead = lead
		if sent, _ := s.pace(time.Now().Add(-time.Second), p); sent != 1 {
			t.Fatalf("lead %d: sent %d, want 1", lead, sent)
		}
		close(release)
		s.wait(time.Second)
		s.stop()
	}
	mu.Lock()
	defer mu.Unlock()
	for _, a := range addrs {
		if got[a] != 1 {
			t.Errorf("%s sent %d of 4 seconds, want 1: %v", a, got[a], got)
		}
	}
}
