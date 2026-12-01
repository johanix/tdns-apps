package traffic

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/miekg/dns"
)

// epStats counts what became of the queries to one target over one
// transport. Plain counts: no latency, no loss statistics.
type epStats struct {
	sent       atomic.Int64 // handed to the transport
	answered   atomic.Int64
	timeouts   atomic.Int64
	errors     atomic.Int64
	skipped    atomic.Int64 // no QUIC stream or message ID free
	reconnects atomic.Int64
	rcodes     [rcodeSlots]atomic.Int64

	// Answers to queries that carried the PRIVACY option, by the
	// status in the answer (see privacyOf), and those of them with
	// the privacy-unavailable EDE.
	privacy     [privSlots]atomic.Int64
	privUnavail atomic.Int64
}

// rcodeSlots holds the rcodes up to BADCOOKIE (23); the last slot
// takes any higher one.
const rcodeSlots = 25

// record counts one query's outcome. It reports whether the error,
// if any, was a timeout.
func (st *epStats) record(r *dns.Msg, err error) {
	switch {
	case errors.Is(err, errNoStream):
		st.skipped.Add(1)
		return
	case err == nil:
		st.sent.Add(1)
		st.answered.Add(1)
		st.rcodes[min(r.Rcode, rcodeSlots-1)].Add(1)
	case isTimeout(err):
		st.sent.Add(1)
		st.timeouts.Add(1)
	default:
		st.sent.Add(1)
		st.errors.Add(1)
	}
}

// recordPrivacy counts the PRIVACY status and EDE of an answer to a
// query that carried the option.
func (st *epStats) recordPrivacy(r *dns.Msg) {
	if r == nil {
		return
	}
	slot, unavailable := privacyOf(r)
	st.privacy[slot].Add(1)
	if unavailable {
		st.privUnavail.Add(1)
	}
}

func isTimeout(err error) bool {
	if errors.Is(err, errTimeout) || errors.Is(err, os.ErrDeadlineExceeded) ||
		errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

type statsKey struct{ host, kind string }

// statsTable holds an epStats per target and transport. It outlives
// reconfigures, so the totals at the end cover the whole run.
type statsTable struct {
	mu sync.Mutex
	m  map[statsKey]*epStats
}

func newStatsTable() *statsTable {
	return &statsTable{m: map[statsKey]*epStats{}}
}

func (t *statsTable) get(host, kind string) *epStats {
	t.mu.Lock()
	defer t.mu.Unlock()
	k := statsKey{host, kind}
	st := t.m[k]
	if st == nil {
		st = &epStats{}
		t.m[k] = st
	}
	return st
}

// counts is a plain snapshot of an epStats.
type counts struct {
	sent, answered, timeouts, errors, skipped, reconnects int64
	rcodes                                                [rcodeSlots]int64
	privacy                                               [privSlots]int64
	privUnavail                                           int64
}

func (st *epStats) snapshot() counts {
	c := counts{
		sent:       st.sent.Load(),
		answered:   st.answered.Load(),
		timeouts:   st.timeouts.Load(),
		errors:     st.errors.Load(),
		skipped:    st.skipped.Load(),
		reconnects: st.reconnects.Load(),
	}
	for i := range c.rcodes {
		c.rcodes[i] = st.rcodes[i].Load()
	}
	for i := range c.privacy {
		c.privacy[i] = st.privacy[i].Load()
	}
	c.privUnavail = st.privUnavail.Load()
	return c
}

func (c *counts) add(o counts) {
	c.sent += o.sent
	c.answered += o.answered
	c.timeouts += o.timeouts
	c.errors += o.errors
	c.skipped += o.skipped
	c.reconnects += o.reconnects
	for i := range c.rcodes {
		c.rcodes[i] += o.rcodes[i]
	}
	for i := range c.privacy {
		c.privacy[i] += o.privacy[i]
	}
	c.privUnavail += o.privUnavail
}

// transportOrder is the order the report lists transports in.
var transportOrder = map[string]int{
	kindUDP: 0, kindTCP: 1, kindDoT: 2, kindDoQ: 3, kindDoH: 4,
}

// report writes the counts per transport, and per target when there
// is more than one, as a table that fits 72 columns. extraSkipped are
// queries never handed to a transport (in-flight cap, max-qps).
func (t *statsTable) report(w io.Writer, what string, extraSkipped int64) {
	t.mu.Lock()
	keys := make([]statsKey, 0, len(t.m))
	snap := map[statsKey]counts{}
	for k, st := range t.m {
		keys = append(keys, k)
		snap[k] = st.snapshot()
	}
	t.mu.Unlock()
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].host != keys[j].host {
			return keys[i].host < keys[j].host
		}
		return transportOrder[keys[i].kind] < transportOrder[keys[j].kind]
	})

	var total counts
	hosts := map[string]bool{}
	for _, k := range keys {
		total.add(snap[k])
		hosts[k.host] = true
	}
	total.skipped += extraSkipped
	verdict := "ok"
	if total.answered < total.sent || total.skipped > 0 {
		verdict = "incomplete"
	}
	if total.answered == 0 {
		verdict = "failed"
	}
	fmt.Fprintf(w, "%s: %s: %d of %d answered", what, verdict,
		total.answered, total.sent)
	for _, x := range []struct {
		n    int64
		what string
	}{{total.timeouts, "timeouts"}, {total.errors, "errors"},
		{total.skipped, "skipped"}} {
		if x.n > 0 {
			fmt.Fprintf(w, ", %d %s", x.n, x.what)
		}
	}
	fmt.Fprintln(w)

	header := func(indent string) {
		fmt.Fprintf(w, "%s%-*s %8s %8s %8s %8s %8s\n", indent,
			12-len(indent), "", "sent", "answered", "timeouts", "errors",
			"reconn")
	}
	line := func(indent, name string, c counts) {
		fmt.Fprintf(w, "%s%-*s %8d %8d %8d %8d %8d\n", indent,
			12-len(indent), name, c.sent, c.answered, c.timeouts,
			c.errors, c.reconnects)
		if rc := rcodeLine(c.rcodes); rc != "" {
			fmt.Fprintf(w, "%s  %s\n", indent, rc)
		}
		if pl := privacyLine(c); pl != "" {
			fmt.Fprintf(w, "%s  %s\n", indent, pl)
		}
	}

	byKind := map[string]counts{}
	var kinds []string
	for _, k := range keys {
		if _, ok := byKind[k.kind]; !ok {
			kinds = append(kinds, k.kind)
		}
		c := byKind[k.kind]
		c.add(snap[k])
		byKind[k.kind] = c
	}
	sort.Slice(kinds, func(i, j int) bool {
		return transportOrder[kinds[i]] < transportOrder[kinds[j]]
	})
	header("")
	for _, kind := range kinds {
		line("", kind, byKind[kind])
	}
	if len(hosts) > 1 {
		host := ""
		for _, k := range keys {
			if k.host != host {
				host = k.host
				fmt.Fprintf(w, "%s:\n", host)
			}
			line("  ", k.kind, snap[k])
		}
	}
}

// rcodeLine lists the rcodes seen, wrapped well inside 72 columns.
func rcodeLine(rc [rcodeSlots]int64) string {
	var parts []string
	for i, n := range rc {
		if n == 0 {
			continue
		}
		name := dns.RcodeToString[i]
		if i == rcodeSlots-1 {
			name = "other"
		} else if name == "" {
			name = fmt.Sprintf("RCODE%d", i)
		}
		parts = append(parts, fmt.Sprintf("%s %d", name, n))
	}
	return wrapParts(parts)
}

// privacyLine lists the PRIVACY statuses seen in the answers to queries
// that carried the option, and the privacy-unavailable EDEs, or is ""
// when no such query was answered.
func privacyLine(c counts) string {
	var parts []string
	for _, x := range []struct {
		n    int64
		what string
	}{
		{c.privacy[privacyEncrypted], "encrypted"},
		{c.privacy[privacyCleartext], "cleartext"},
		{c.privacy[privacyCached], "from cache"},
		{c.privacy[privSlotOther], "other"},
		{c.privacy[privSlotAbsent], "absent"},
		{c.privUnavail, "unavailable EDE"},
	} {
		if x.n > 0 {
			parts = append(parts, fmt.Sprintf("%s %d", x.what, x.n))
		}
	}
	if len(parts) == 0 {
		return ""
	}
	parts[0] = "privacy: " + parts[0]
	return wrapParts(parts)
}

// wrapParts joins the parts of a count line two spaces apart, wrapped
// well inside 72 columns.
func wrapParts(parts []string) string {
	var b strings.Builder
	col := 0
	for i, p := range parts {
		if i > 0 {
			if col+2+len(p) > 64 {
				b.WriteString("\n    ")
				col = 0
			} else {
				b.WriteString("  ")
				col += 2
			}
		}
		b.WriteString(p)
		col += len(p)
	}
	return b.String()
}
