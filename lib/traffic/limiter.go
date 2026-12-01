package traffic

import (
	"log"
	"sync"
	"time"
)

// limiter is the --max-qps ceiling: a token bucket with a burst of 1.
// Each query reserves the next free slot, slots being 1/N seconds
// apart, and waits for it. So no one-second window holds more than
// N+1 queries, whatever the plans above it ask for.
type limiter struct {
	mu       sync.Mutex
	rate     int // 0: no ceiling
	interval time.Duration
	next     time.Time     // the next free slot
	changed  chan struct{} // closed when set changes the rate
}

// ceiling is the one limiter of the process: every query it sends,
// probes and discovery included, takes a slot from it.
var ceiling = &limiter{}

// maxLimiterWait is as far ahead as a query may reserve a slot. A plan
// that asks for more than the ceiling would otherwise queue queries
// ever further into the future; past this they are not sent.
const maxLimiterWait = time.Second

// set changes the ceiling; 0 removes it. A change takes effect at
// once, lowered or raised: the bucket starts again at the new rate,
// and the queries waiting for slots reserved at the old rate reserve
// again.
func (l *limiter) set(n int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if n < 0 {
		n = 0
	}
	if n == l.rate {
		return
	}
	l.rate = n
	l.interval = 0
	if n > 0 {
		l.interval = time.Second / time.Duration(n)
	}
	l.next = time.Time{}
	if l.changed != nil {
		close(l.changed)
	}
	l.changed = make(chan struct{})
}

// limit returns the ceiling, 0 if there is none.
func (l *limiter) limit() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.rate
}

// take waits for the next slot. It returns false, and takes nothing,
// if that slot is more than maxLimiterWait away or done is closed
// first.
func (l *limiter) take(done <-chan struct{}) bool {
	return l.reserve(done, maxLimiterWait)
}

// wait waits for the next slot however far away it is: for the few
// queries that must go out (probes, discovery), but under the ceiling.
func (l *limiter) wait() {
	l.reserve(nil, -1)
}

// reserve takes the next slot unless it is more than maxWait away (a
// negative maxWait waits for any), and waits for it. If the ceiling
// changes meanwhile, it reserves again at the new rate.
func (l *limiter) reserve(done <-chan struct{}, maxWait time.Duration) bool {
	for {
		l.mu.Lock()
		if l.rate == 0 {
			l.mu.Unlock()
			return true
		}
		now := time.Now()
		slot := l.next
		if slot.Before(now) {
			slot = now
		}
		if maxWait >= 0 && slot.Sub(now) > maxWait {
			l.mu.Unlock()
			return false
		}
		l.next = slot.Add(l.interval)
		changed := l.changed
		l.mu.Unlock()

		d := time.Until(slot)
		if d <= 0 {
			return true
		}
		t := time.NewTimer(d)
		select {
		case <-t.C:
			return true
		case <-done:
			t.Stop()
			return false
		case <-changed:
			t.Stop() // the slot was at the old rate
		}
	}
}

// capQPS returns the queries per target a second may plan when the
// ceiling is limit: perTarget unless that is over the ceiling for
// ntargets targets, and then the ceiling's share of each, at least 1.
// The limiter still holds the total to the ceiling; scaling the plan
// down keeps it from being the bottleneck every second.
func capQPS(perTarget, ntargets, limit int) int {
	if limit <= 0 || ntargets <= 0 || perTarget*ntargets <= limit {
		return perTarget
	}
	share := limit / ntargets
	if share < 1 {
		share = 1
	}
	return share
}

// capLog logs when the ceiling starts or stops cutting the plan, or
// cuts it to a new rate: not every second, though a shape changes the
// planned rate every second.
type capLog struct {
	capped int // queries per target the ceiling allows; 0: not cutting
}

func (c *capLog) note(planned, allowed, ntargets, limit int) {
	switch {
	case allowed < planned && allowed != c.capped:
		log.Printf("max-qps %d: planned %d qps (%d x %d), capped to %d x %d",
			limit, planned*ntargets, ntargets, planned, ntargets, allowed)
		c.capped = allowed
	case allowed == planned && c.capped != 0:
		log.Printf("max-qps %s: planned %d qps, not capped",
			ceilingString(limit), planned*ntargets)
		c.capped = 0
	}
}
