package traffic

import (
	"fmt"
	"log"
	"os"
	"time"

	"github.com/miekg/dns"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

var RampUpCmd = &cobra.Command{
	Use:   "rampup",
	Short: "Send DNS queries in a sawtooth pattern (ramp up to max, then drop to zero qps)",
	Run: func(cmd *cobra.Command, args []string) {
		if len(targetList) == 0 {
			log.Fatal("No targets specified")
		}
		checkQueryFlags()
		for _, ph := range []struct {
			flag string
			d    time.Duration
		}{{"--rampup", rampUpDuration}, {"--rampdown", rampDownDuration}} {
			if _, err := rampStep(maxQPS, ph.d); err != nil {
				log.Fatalf("bad %s: %v", ph.flag, err)
			}
		}

		totalPhaseDuration := rampUpDuration + sustainDuration + rampDownDuration
		if cycleDuration <= totalPhaseDuration {
			fmt.Printf("Cycle duration (%v) must be longer than the sum of rampup, sustain, and rampdown durations (%v)\n", cycleDuration, totalPhaseDuration)
			os.Exit(1)
		}

		names := loadNames()
		if len(names) == 0 {
			log.Fatal("No qnames specified (use --qname or config)")
		}
		qtype, _ := parseQType(trafficQType) // checked above
		s := newSender(inFlightCap())
		g := &generator{
			s:       s,
			targets: buildTargets(targetList, names, true, s.stats),
			names:   names,
			opts:    queryOpts{qtype: qtype},
		}
		logEndpoints(g.targets)

		zeroQPSDuration := cycleDuration - totalPhaseDuration
		log.Printf("Zero QPS period between cycles: %v", zeroQPSDuration)

		for {
			rampUp(g, rampUpDuration)
			sustain(g, sustainDuration)
			rampDown(g, rampDownDuration)
			fmt.Printf("Sleeping for %v until next cycle\n", zeroQPSDuration)
			time.Sleep(zeroQPSDuration)
		}
	},
}

var DGACmd = &cobra.Command{
	Use:   "dga",
	Short: "Send DNS queries in a DGA pattern",
	Run: func(cmd *cobra.Command, args []string) {
		if len(targetList) == 0 {
			log.Fatal("No targets specified")
		}
		checkQueryFlags()

		dgaalg, err := ParseDGA(dgaalg)
		if err != nil {
			log.Fatal(err)
		}

		if _, ok := dns.IsDomainName(basename); !ok {
			log.Fatalf("Invalid base name: %s", basename)
		}
		basename = dns.Fqdn(basename)

		// Only md5+time hashes the seed; linear ignores it.
		if dgaalg == "md5+time" && len(seed) < 16 {
			log.Fatalf("md5+time: --seed must be at least 16 characters")
		}

		qtype, _ := parseQType(trafficQType) // checked above
		s := newSender(inFlightCap())
		targets := buildTargets(targetList, nil, true, s.stats)
		logEndpoints(targets)

		changeDGA := time.NewTicker(5 * time.Second)
		defer changeDGA.Stop()
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()

		name := CurrentDGA(dgaalg, seed, basename)

		for {
			select {
			case <-changeDGA.C:
				name = CurrentDGA(dgaalg, seed, basename)
			case <-ticker.C:
				targets = s.collect(targets)
				sendDGAQueries(s, targets, name, qtype)
			}
		}
	},
}

var seed, basename, dgaalg string

// Commands returns the commands this package provides, for the caller to
// place wherever it likes. Returning them rather than attaching them to an
// exported parent is what lets the app decide its own command hierarchy: the
// binary is called tdns-traffic, so its subcommands are `run`, `stop` and so
// on, not `traffic run`.
func Commands() []*cobra.Command {
	return []*cobra.Command{RunCmd, StopCmd, ExtendCmd, StatusCmd, RampUpCmd,
		DGACmd, BatteryCmd}
}

// RegisterFlags attaches the flags shared by every command above to fs, which
// the caller will normally take from its root command's persistent flags.
//
// This is a function rather than an init() because a library that registers
// flags merely by being linked cannot be used twice, cannot be tested without
// global state, and forces its own opinion about which command owns them.
func RegisterFlags(fs *pflag.FlagSet) {
	fs.IntVarP(&maxQPS, "max", "m", 1000, "Peak queries per second per target, over all qnames: the shape's peak, not a ceiling")
	fs.IntVar(&qpsCeiling, "max-qps", 0, "Hard ceiling on queries per second for the whole process: all targets, transports\nand qnames, discovery included; overrides --max, the shape and --rate (0: none)")
	fs.StringVarP(&trafficQName, "qname", "", "", "Domain name to query for")
	fs.StringVarP(&trafficQType, "qtype", "", "A", "RR type to query for (A, AAAA, NS, MX, ...; or 'random' for a mix)")
	fs.StringSliceVarP(&targetList, "targets", "t", []string{}, "List of target IPs or domain names")
	fs.DurationVarP(&rampUpDuration, "rampup", "", 60*time.Second, "Duration of the ramp-up phase")
	fs.DurationVarP(&sustainDuration, "sustain", "", 30*time.Second, "Duration of the sustain phase")
	fs.DurationVarP(&rampDownDuration, "rampdown", "", 10*time.Second, "Duration of the ramp-down phase")
	fs.DurationVarP(&cycleDuration, "cycle", "", 120*time.Second, "Total duration of a cycle")
	fs.BoolVarP(&ipv4Only, "ipv4", "4", false, "Only send queries over IPv4 (like dig -4)")
	fs.BoolVarP(&ipv6Only, "ipv6", "6", false, "Only send queries over IPv6 (like dig -6)")
	fs.StringVar(&trafficTransport, "transport", "udp", "Transports, a comma-separated list of name[:port]: udp, tcp,\ndot, doq, doh; both is udp,tcp. Queries to a target go\nround-robin over them, e.g. doq:8853,dot,udp. Or discover:\nask the target (SVCB) and use every transport it offers")
	fs.IntVar(&trafficPort, "port", 0, "Port for every transport without its own :port\n(default: 53 udp/tcp, 853 dot/doq, 443 doh)")
	fs.IntVar(&connsPerTarget, "conns", 1, "Connections per target per transport (tcp, dot, doq, doh)")
	fs.BoolVar(&tlsVerify, "tls-verify", false, "Verify TLS certificates (default: not, for load by IP)")
	fs.StringVar(&serverName, "server-name", "", "TLS server name (SNI, and the name verified) for targets\ngiven as addresses")
	fs.StringVar(&dohPath, "doh-path", "/dns-query", "DoH path (POST application/dns-message)")
	fs.BoolVar(&ddrStrict, "ddr-strict", false, "With --transport discover via resolver.arpa: refuse\nendpoints that are neither verified nor opportunistic")

	DGACmd.Flags().StringVarP(&seed, "seed", "S", "", "Seed for md5+time (at least 16 characters)")
	DGACmd.Flags().StringVarP(&dgaalg, "alg", "A", "", "DGA algorithm (md5+time or linear)")
	DGACmd.Flags().StringVarP(&basename, "basename", "B", "", "Base name for the DGA algorithm")

	RunCmd.Flags().StringVar(&shapeName, "shape", "trapezoid", "QPS shape (see --help for list)")
	RunCmd.Flags().IntVar(&peakCount, "peaks", 3, "Number of peaks per cycle (only for 'peaks' shape)")
	RunCmd.Flags().StringVar(&qnameFile, "qname-file", "", "File with base qnames (one per line)")
	RunCmd.Flags().IntVar(&randomPrefixPct, "random-prefix", 0, "Percentage of queries whose qname gets a random label (0-100)")
	RunCmd.Flags().BoolVar(&serverMode, "server", false, "Run as a background server (detach from terminal)")
	RunCmd.Flags().StringVar(&logFile, "logfile", "", "Log file (default: stderr; useful with --server)")
	RunCmd.Flags().DurationVar(&maxTime, "maxtime", 0, "Maximum run time (required for --server, e.g. 30m, 2h)")
	RunCmd.Flags().StringSliceVar(&zonesFlag, "zones", nil, "Zones to query under, comma-separated (instead of --qname,\n--qname-file or the config); see --random-label, --labels-file")

	for _, c := range []*cobra.Command{RunCmd, BatteryCmd} {
		c.Flags().BoolVar(&randomLabelFlag, "random-label", false, "Put a random leftmost label on the name of every query")
		c.Flags().StringVar(&labelsFile, "labels-file", "", "File of labels, one per line, each put on every zone (name)")
	}
	BatteryCmd.Flags().IntVar(&batteryCount, "count", 1000, "Total queries (default: one pass over the labels-file names\nat each target, else 1000)")
	BatteryCmd.Flags().IntVar(&batteryRate, "rate", 100, "Queries per second, over all targets (never over --max-qps)")
}
