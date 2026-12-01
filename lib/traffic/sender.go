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

// plan is one second's worth of queries.
type plan struct {
	targets   []string // "addr:port"; never modified once in a plan
	names     []string // fully qualified
	qps       int      // queries per target in this second
	rot       int      // index into names of the second's first query
	clients   []*dns.Client
	qtype     uint16 // 0 means --qtype random: draw one per query
	prefixPct int    // share of queries that get a random label
}

// generator holds what the loop that drives a run owns: the current
// targets, names and query settings, and where the name rotation is.
// Only that loop touches it; pacers get a copy in a plan.
type generator struct {
	s         *sender
	targets   []string
	names     []string
	clients   []*dns.Client
	qtype     uint16
	prefixPct int
	rot       int
	caps      capLog
}

// second starts one second of queries at qps per target, after
// dropping the targets found unreachable since the previous second.
// The --max-qps ceiling cuts qps down to its share of each target.
// It does not wait for the second to pass.
func (g *generator) second(qps int) {
	g.targets = g.s.collect(g.targets)
	limit := ceiling.limit()
	allowed := capQPS(qps, len(g.targets), limit)
	g.caps.note(qps, allowed, len(g.targets), limit)
	qps = allowed
	log.Printf("Sending %d qps to each of %d targets: %v",
		qps, len(g.targets), g.targets)
	p := plan{
		targets:   g.targets,
		names:     g.names,
		qps:       qps,
		rot:       g.rot,
		clients:   g.clients,
		qtype:     g.qtype,
		prefixPct: g.prefixPct,
	}
	go g.s.pace(time.Now(), p)
	if len(g.names) > 0 {
		g.rot = (g.rot + qps) % len(g.names)
	}
}

// sender sends queries without waiting for their answers, keeping at
// most cap(sem) of them in flight, and remembers the errors they come
// back with until the driving loop collects them.
type sender struct {
	sem  chan struct{}
	done chan struct{}
	stop func()
	seq  atomic.Uint64 // rotates through a plan's clients

	// exchange does one query; tests replace it.
	exchange func(c *dns.Client, m *dns.Msg, addr string) error

	mu          sync.Mutex
	errs        map[string]*errCount
	unreachable map[string]bool
}

type errCount struct {
	n    int
	last error
}

func newSender(maxInFlight int) *sender {
	s := &sender{
		sem:         make(chan struct{}, maxInFlight),
		done:        make(chan struct{}),
		exchange:    exchange,
		errs:        map[string]*errCount{},
		unreachable: map[string]bool{},
	}
	var once sync.Once
	s.stop = func() { once.Do(func() { close(s.done) }) }
	return s
}

func exchange(c *dns.Client, m *dns.Msg, addr string) error {
	_, _, err := c.Exchange(m, addr)
	return err
}

// slotOffset is when, into its second, the i-th of n slots is due.
func slotOffset(i, n int) time.Duration {
	return time.Duration(int64(i) * int64(time.Second) / int64(n))
}

// pace sends p.qps queries to each target over the second that begins
// at start: slot i is due at start + i/qps seconds and sends one query
// to every target, taking names in rotation from p.rot on. So each
// target gets p.qps queries, spread over the names.
//
// A slot whose time has already come is sent at once, so a late
// wake-up bunches queries up without losing them. pace never waits for
// an answer; a query that finds every in-flight slot taken is not sent
// but counted, and the shortfall is logged. A pacer still going a
// second after its own second ended gives up on the rest of it, rather
// than pile up behind the ones that follow.
func (s *sender) pace(start time.Time, p plan) (sent, skipped int) {
	if p.qps <= 0 || len(p.targets) == 0 || len(p.names) == 0 ||
		len(p.clients) == 0 {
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
		for _, target := range p.targets {
			switch s.send(p, target, name) {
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
// Every query of a run leaves through here, which is what makes the
// ceiling a guarantee.
func (s *sender) send(p plan, target, name string) error {
	if !ceiling.take(s.done) {
		return errCeiling
	}
	select {
	case s.sem <- struct{}{}:
	default:
		return errInFlightCap
	}
	qt := p.qtype
	if qt == 0 {
		qt = pickQType()
	}
	if p.prefixPct > 0 && rand.Intn(100) < p.prefixPct {
		name = randomLabel(8) + "." + name
	}
	c := p.clients[s.seq.Add(1)%uint64(len(p.clients))]
	go func() {
		defer func() { <-s.sem }()
		m := new(dns.Msg)
		m.SetQuestion(name, qt)
		if err := s.exchange(c, m, target); err != nil {
			s.noteError(target, err)
		}
	}()
	return nil
}

func (s *sender) noteError(target string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.errs[target]
	if e == nil {
		e = &errCount{}
		s.errs[target] = e
	}
	e.n++
	e.last = err
	if strings.Contains(err.Error(), "no route to host") {
		s.unreachable[target] = true
	}
}

// collect logs the query errors seen since it was last called, one
// line per target, and returns targets without those that answered
// "no route to host". Only the loop that owns targets calls it, once a
// second, so a target is dropped from the next second on and never
// while a pacer is using the list. It returns a new slice when it
// drops anything, and never changes the one it was given.
func (s *sender) collect(targets []string) []string {
	s.mu.Lock()
	errs, unreachable := s.errs, s.unreachable
	s.errs, s.unreachable = map[string]*errCount{}, map[string]bool{}
	s.mu.Unlock()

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
	kept := make([]string, 0, len(targets))
	for _, t := range targets {
		if unreachable[t] {
			log.Printf("no route to host: dropping target %s", t)
			continue
		}
		kept = append(kept, t)
	}
	if len(kept) == len(targets) {
		return targets
	}
	if len(kept) == 0 {
		log.Printf("no targets left: idle until reconfigured")
	} else {
		log.Printf("targets now: %v", kept)
	}
	return kept
}

// forget drops what collect would have reported, for when the targets
// are replaced wholesale.
func (s *sender) forget() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.errs, s.unreachable = map[string]*errCount{}, map[string]bool{}
}
