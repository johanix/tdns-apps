package traffic

import (
	"errors"
	"log"
	"math/rand"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/miekg/dns"
)

// queryTimeout bounds how long one query waits for its answer. It is
// short on purpose: a query that waits holds an in-flight slot and a
// socket, and slots held by a server that has stopped answering are
// slots the generator cannot use to keep up the rate.
const queryTimeout = time.Second

// defaultMaxInFlight is how many queries may await an answer at once,
// unless the open-file limit is lower (each one holds a socket).
const defaultMaxInFlight = 10000

// inFlightCap returns defaultMaxInFlight, lowered to fit the process's
// open-file limit with some room to spare.
func inFlightCap() int {
	n := defaultMaxInFlight
	var rl syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &rl); err == nil {
		if cur := uint64(rl.Cur); cur < uint64(n)+64 {
			n = int(cur) - 64
		}
	}
	if n < 16 {
		n = 16
	}
	return n
}

// queryOpts says what each query asks.
type queryOpts struct {
	qtype       uint16 // 0 means --qtype random: draw one per query
	prefixPct   int    // share of queries that get a random label
	randomLabel bool   // every query gets one (--random-label)
	privacy     privacyChoice
}

// plan is one second's worth of queries.
type plan struct {
	targets []*target // never modified once in a plan
	names   []string  // fully qualified
	qps     int       // queries per target in this second
	rot     int       // index into names of the second's first query
	lead    int       // index into targets of the first slot's first
	queryOpts
}

// generator holds what the loop that drives a run owns: the current
// targets, names and query settings, and where the name rotation is.
// Only that loop touches it; pacers get a copy in a plan.
type generator struct {
	s       *sender
	targets []*target
	names   []string
	opts    queryOpts
	rot     int
	lead    int
	caps    capLog

	// stopWhenEmpty ends the process when the last target is
	// dropped. Only run can be given new targets (a reconfigure);
	// rampup would wait for them forever.
	stopWhenEmpty bool
}

// second starts one second of queries at qps per target, after
// dropping the targets found unreachable since the previous second.
// The --max-qps ceiling cuts qps down to its share of each target.
// It does not wait for the second to pass.
func (g *generator) second(qps int) {
	had := len(g.targets)
	g.targets = g.s.collect(g.targets)
	if had > 0 && len(g.targets) == 0 {
		if g.stopWhenEmpty {
			log.Fatal("no targets left: stopping")
		}
		log.Print("no targets left: idle until reconfigured")
	}
	limit := ceiling.limit()
	allowed := capQPS(qps, len(g.targets), limit)
	g.caps.note(qps, allowed, len(g.targets), limit)
	qps = allowed
	log.Printf("sending %d qps to each of %d targets",
		qps, len(g.targets))
	p := plan{
		targets:   g.targets,
		names:     g.names,
		qps:       qps,
		rot:       g.rot,
		lead:      g.lead,
		queryOpts: g.opts,
	}
	go g.s.pace(time.Now(), p)
	if len(g.names) > 0 {
		g.rot = (g.rot + qps) % len(g.names)
	}
	if len(g.targets) > 0 {
		g.lead = (g.lead + qps) % len(g.targets)
	}
}

// sender sends queries without waiting for their answers, keeping at
// most cap(sem) of them in flight, and remembers the errors they come
// back with until the driving loop collects them.
type sender struct {
	sem   chan struct{}
	done  chan struct{}
	stop  func()
	stats *statsTable

	// exchange does one query; tests replace it.
	exchange func(ep *endpoint, m *dns.Msg) (*dns.Msg, error)

	// Queries never handed to a transport: in-flight cap, ceiling.
	notSent atomic.Int64

	mu          sync.Mutex
	errs        map[string]*errCount // by endpoint
	skips       map[string]int       // no stream free, by endpoint
	unreachable map[string]bool      // by target
}

type errCount struct {
	n    int
	last error
}

func newSender(maxInFlight int) *sender {
	s := &sender{
		sem:         make(chan struct{}, maxInFlight),
		done:        make(chan struct{}),
		stats:       newStatsTable(),
		exchange:    (*endpoint).exchange,
		errs:        map[string]*errCount{},
		skips:       map[string]int{},
		unreachable: map[string]bool{},
	}
	var once sync.Once
	s.stop = func() { once.Do(func() { close(s.done) }) }
	return s
}

// slotOffset is when, into its second, the i-th of n slots is due.
func slotOffset(i, n int) time.Duration {
	return time.Duration(int64(i) * int64(time.Second) / int64(n))
}

// pace sends p.qps queries to each target over the second that begins
// at start: slot i is due at start + i/qps seconds and sends one query
// to every target, taking names in rotation from p.rot on. So each
// target gets p.qps queries, spread over the names. Which target goes
// first moves on by one each slot, from p.lead: when the ceiling or
// the in-flight cap cuts a second short, the same targets do not lose
// every time.
//
// A slot whose time has already come is sent at once, so a late
// wake-up bunches queries up without losing them. pace never waits for
// an answer; a query that finds every in-flight slot taken is not sent
// but counted, and the shortfall is logged. A pacer still going a
// second after its own second ended gives up on the rest of it, rather
// than pile up behind the ones that follow.
func (s *sender) pace(start time.Time, p plan) (sent, skipped int) {
	if p.qps <= 0 || len(p.targets) == 0 || len(p.names) == 0 {
		return 0, 0
	}
	total := p.qps * len(p.targets)
	behind := 0 // of skipped, those the ceiling would not take
	var timer *time.Timer
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	for i := 0; i < p.qps; i++ {
		if d := time.Until(start.Add(slotOffset(i, p.qps))); d > 0 {
			if timer == nil {
				timer = time.NewTimer(d)
			} else {
				timer.Reset(d)
			}
			select {
			case <-timer.C:
			case <-s.done:
				return sent, skipped
			}
		} else if time.Since(start) > 2*time.Second {
			log.Printf("fell behind: %d of %d queries not sent",
				total-sent-skipped, total)
			return sent, skipped
		}
		name := p.names[(p.rot+i)%len(p.names)]
		n := len(p.targets)
		for j := range n {
			target := p.targets[(p.lead+i+j)%n]
			switch s.send(p.queryOpts, target, name, len(p.names)) {
			case nil:
				sent++
			case errCeiling:
				skipped++
				behind++
			default:
				skipped++
			}
		}
	}
	if n := skipped - behind; n > 0 {
		log.Printf("in-flight cap %d reached: %d of %d queries not sent",
			cap(s.sem), n, total)
	}
	if behind > 0 {
		log.Printf("max-qps %d: %d of %d queries not sent",
			ceiling.limit(), behind, total)
	}
	return sent, skipped
}

// Why send did not send a query.
var (
	errInFlightCap = errors.New("in-flight cap reached")
	errCeiling     = errors.New("max-qps ceiling a second behind")
)

// send starts one query and returns at once, once the --max-qps
// ceiling allows it. It sends nothing, and says why, if the in-flight
// cap is reached or the ceiling is a second behind.
//
// The in-flight cap is tried first: a query it refuses must not use
// up a ceiling slot, or under the cap the process sends less than the
// ceiling, and both lines count the same queries.
//
// Every query of a run leaves through here, which is what makes the
// ceiling a guarantee.
func (s *sender) send(o queryOpts, t *target, name string, nnames int) error {
	select {
	case s.sem <- struct{}{}:
	default:
		s.notSent.Add(1)
		return errInFlightCap
	}
	if !ceiling.take(s.done) {
		<-s.sem
		s.notSent.Add(1)
		return errCeiling
	}
	qt := o.qtype
	if qt == 0 {
		qt = pickQType()
	}
	if o.randomLabel || (o.prefixPct > 0 && rand.Intn(100) < o.prefixPct) {
		name = under(randomLabel(8), name)
	}
	ep := t.pick(nnames)
	go func() {
		defer func() { <-s.sem }()
		m := new(dns.Msg)
		m.SetQuestion(name, qt)
		addPrivacy(m, o.privacy)
		r, err := s.exchange(ep, m)
		ep.st.record(r, err)
		if o.privacy.on && err == nil {
			ep.st.recordPrivacy(r)
		}
		switch {
		case errors.Is(err, errNoStream):
			s.noteSkip(ep)
		case err != nil:
			s.noteError(ep, err)
		}
	}()
	return nil
}

// wait waits until no query is in flight, or until d has passed.
func (s *sender) wait(d time.Duration) {
	deadline := time.Now().Add(d)
	for len(s.sem) > 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
}

func (s *sender) noteError(ep *endpoint, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.errs[ep.label()]
	if e == nil {
		e = &errCount{}
		s.errs[ep.label()] = e
	}
	e.n++
	e.last = err
	if strings.Contains(err.Error(), "no route to host") {
		s.unreachable[ep.host] = true
	}
}

func (s *sender) noteSkip(ep *endpoint) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.skips[ep.label()]++
}

// collect logs the query errors seen since it was last called, one
// line per target, and returns targets without those that answered
// "no route to host". Only the loop that owns targets calls it, once a
// second, so a target is dropped from the next second on and never
// while a pacer is using the list. It returns a new slice when it
// drops anything, and never changes the one it was given.
func (s *sender) collect(targets []*target) []*target {
	s.mu.Lock()
	errs, skips, unreachable := s.errs, s.skips, s.unreachable
	s.errs, s.skips = map[string]*errCount{}, map[string]int{}
	s.unreachable = map[string]bool{}
	s.mu.Unlock()

	labels := make([]string, 0, len(skips))
	for l := range skips {
		labels = append(labels, l)
	}
	sort.Strings(labels)
	for _, l := range labels {
		log.Printf("no stream free: %s: %d queries not sent", l, skips[l])
	}

	addrs := make([]string, 0, len(errs))
	for addr := range errs {
		addrs = append(addrs, addr)
	}
	sort.Strings(addrs)
	for _, addr := range addrs {
		log.Printf("query errors: %s: %d, last: %v",
			addr, errs[addr].n, errs[addr].last)
	}

	if len(unreachable) == 0 {
		return targets
	}
	kept := make([]*target, 0, len(targets))
	for _, t := range targets {
		if unreachable[t.key] {
			log.Printf("no route to host: dropping target %s", t.key)
			continue
		}
		kept = append(kept, t)
	}
	if len(kept) == len(targets) {
		return targets
	}
	if len(kept) > 0 {
		log.Printf("targets now: %v", targetKeys(kept))
	}
	return kept
}

// forget drops what collect would have reported, for when the targets
// are replaced wholesale.
func (s *sender) forget() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.errs, s.skips = map[string]*errCount{}, map[string]int{}
	s.unreachable = map[string]bool{}
}
