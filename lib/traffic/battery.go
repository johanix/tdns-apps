package traffic

import (
	"bufio"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/miekg/dns"
	"github.com/spf13/cobra"
)

// Name sources, for run and battery.
var (
	zonesFlag       []string // run --zones
	randomLabelFlag bool     // --random-label
	labelsFile      string   // --labels-file
)

// Volume, for battery.
var (
	batteryCount int
	batteryRate  int
)

var BatteryCmd = &cobra.Command{
	Use:   "battery @ADDR [@ADDR ...] [flags] [+privacy[=LEVEL]] ZONE [ZONE ...]",
	Short: "Send a fixed number of queries under some zones, then count the answers",
	Long: `Send --count queries at --rate qps, dig-style: the targets are the
@ arguments (or -t), the other arguments are zones. The names are the
zones themselves; with --random-label, a random label on a zone for
every query; with --labels-file, every label in the file on every
zone. Queries go round-robin over the targets, and to each target
round-robin over --transport (discover included).

At the end it prints, per transport and per target: sent, answered,
the rcodes, timeouts, errors and reconnects; with --privacy, also the
PRIVACY status of the answers and the privacy-unavailable EDEs.

--privacy[=LEVEL] (or +privacy[=LEVEL], +pr[=LEVEL], as in dog) puts
the PRIVACY EDNS(0) option on every query: strict, opportunistic or
none. Bare means strict.

  tdns-traffic battery @192.0.2.1 --transport doq:1234 \
     --random-label --qtype random --count 10000 \
     se nu co.za example.com`,
	Run: runBattery,
}

// fqdns checks and qualifies zone names.
func fqdns(zones []string) []string {
	out := make([]string, 0, len(zones))
	for _, z := range zones {
		if _, ok := dns.IsDomainName(z); !ok {
			log.Fatalf("bad zone name %q", z)
		}
		out = append(out, dns.Fqdn(z))
	}
	return out
}

// loadLabels reads one label per line. Blank lines and lines starting
// with # are skipped; a label may hold dots (a.b on example.com is
// a.b.example.com).
func loadLabels(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var labels []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		l := strings.TrimSuffix(strings.TrimSpace(sc.Text()), ".")
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		if _, ok := dns.IsDomainName(l); !ok {
			log.Printf("skipping bad label %q", l)
			continue
		}
		labels = append(labels, l)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(labels) == 0 {
		return nil, fmt.Errorf("%s: no labels", path)
	}
	return labels, nil
}

// combineNames puts every label on every zone, label by label, so
// that queries in a row go to different zones.
func combineNames(labels, zones []string) []string {
	names := make([]string, 0, len(labels)*len(zones))
	for _, l := range labels {
		for _, z := range zones {
			names = append(names, dns.Fqdn(under(l, z)))
		}
	}
	return names
}

// under puts label on zone, the root zone too: a on . is "a.", where
// joining them with a dot made "a..".
func under(label, zone string) string {
	if zone == "." {
		return label + "."
	}
	return label + "." + zone
}

// checkNameFlags refuses --random-label together with --labels-file:
// one puts a random label on the zones, the other the file's.
func checkNameFlags() {
	if randomLabelFlag && labelsFile != "" {
		log.Fatal("use --random-label or --labels-file, not both")
	}
}

// withLabels applies --labels-file to the base names.
func withLabels(base []string) []string {
	if labelsFile == "" {
		return base
	}
	labels, err := loadLabels(labelsFile)
	if err != nil {
		log.Fatalf("--labels-file: %v", err)
	}
	return combineNames(labels, base)
}

// batteryQuery is the j-th query of a battery: targets in turn, and
// the next name once every target has had this one. So a count of
// len(names) times the targets asks every target every name once.
func batteryQuery(j, ntargets int, names []string) (int, string) {
	return j % ntargets, names[(j/ntargets)%len(names)]
}

// batteryLoop sends count queries at rate qps, evenly spaced, and
// returns how many it got to before stop closed.
func batteryLoop(s *sender, ts []*target, names []string, o queryOpts,
	count, rate int, stop <-chan struct{}) int {
	start := time.Now()
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	for j := 0; j < count; j++ {
		due := start.Add(time.Duration(int64(j) * int64(time.Second) /
			int64(rate)))
		if d := time.Until(due); d > 0 {
			timer.Reset(d)
			select {
			case <-timer.C:
			case <-stop:
				return j
			}
		} else {
			select {
			case <-stop:
				return j
			default:
			}
		}
		ti, name := batteryQuery(j, len(ts), names)
		s.send(o, ts[ti], name, len(names)) // s counts what it does not send
	}
	return count
}

func runBattery(cmd *cobra.Command, args []string) {
	at, zones, plus, err := batteryArgs(args)
	if err != nil {
		log.Fatal(err)
	}
	targets := append(append([]string(nil), targetList...), at...)
	if err := checkPrivacyArgv(os.Args[1:]); err != nil {
		log.Fatal(err)
	}
	if privacy, err = mergePrivacy(privacy, plus); err != nil {
		log.Fatal(err)
	}
	if len(targets) == 0 {
		log.Fatal("no targets: give @ADDR or -t")
	}
	if len(zones) == 0 {
		log.Fatal("no zones")
	}
	checkQueryFlags()
	checkNameFlags()
	if batteryRate < 1 {
		log.Fatalf("bad --rate %d: want 1 or more", batteryRate)
	}
	if batteryCount < 0 {
		log.Fatalf("bad --count %d", batteryCount)
	}
	names := withLabels(fqdns(zones))

	discoverOut = os.Stdout
	s := newSender(inFlightCap())
	ts := buildTargets(targets, names, false, s.stats)
	if len(ts) == 0 {
		log.Fatal("no targets left to query")
	}

	count := batteryCount
	if count == 0 {
		count = 1000
		if labelsFile != "" {
			count = len(names) * len(ts)
		}
	}
	rate := batteryRate
	if limit := ceiling.limit(); limit > 0 && rate > limit {
		fmt.Printf("battery: --rate %d capped to --max-qps %d\n",
			rate, limit)
		rate = limit
	}
	qtype, _ := parseQType(trafficQType) // checked above
	o := queryOpts{qtype: qtype, randomLabel: randomLabelFlag,
		privacy: privacy}
	fmt.Printf("battery: %d queries at %d qps, %d targets, %d names\n",
		count, rate, len(ts), len(names))
	if privacy.on {
		fmt.Printf("battery: PRIVACY option on every query, level %s\n",
			privacy.level)
		if w := privacyWarning(privacy, endpointKinds(ts)); w != "" {
			fmt.Fprintln(os.Stderr, w)
		}
	}

	stop := make(chan struct{})
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sig)
	finished := make(chan struct{})
	defer close(finished)
	go func() {
		select {
		case <-sig:
			close(stop)
		case <-finished:
		}
	}()
	done := batteryLoop(s, ts, names, o, count, rate, stop)
	if done < count {
		fmt.Printf("battery: interrupted after %d of %d queries\n",
			done, count)
	}
	s.wait(queryTimeout + 200*time.Millisecond)
	s.stats.report(os.Stdout, "battery", s.notSent.Load())
	closeTargets(ts, 0)
}
