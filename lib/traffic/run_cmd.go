package traffic

import (
	"bufio"
	"fmt"
	"io"
	"log"
	"math/rand"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/miekg/dns"
	"github.com/spf13/cobra"
)

var (
	shapeName       string
	peakCount       int
	qnameFile       string
	randomPrefixPct int
	serverMode      bool
	logFile         string
	maxTime         time.Duration
)

var RunCmd = &cobra.Command{
	Use:   "run",
	Short: "Run DNS traffic with a configurable QPS shape",
	Long: `Send DNS queries using a QPS shape that varies over each cycle.

If a server instance is already running, the new parameters are sent
to it (reconfiguring the running server) instead of starting a second
instance.

Available shapes:
` + ListShapes(),
	Run: runTraffic,
}

var StopCmd = &cobra.Command{
	Use:   "stop",
	Short: "Stop a running traffic server",
	Run: func(cmd *cobra.Command, args []string) {
		resp, err := SendCommand(ControlCommand{Action: "stop"})
		if err != nil {
			log.Fatalf("Cannot reach server: %v", err)
		}
		fmt.Println(resp.Message)
	},
}

var ExtendCmd = &cobra.Command{
	Use:   "extend <duration>",
	Short: "Extend the running server's remaining time",
	Long: `Add time to the running server, e.g. "tdns-traffic extend 45m".
The time limit counts from when the server started.`,
	Args: cobra.ExactArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		d, err := time.ParseDuration(args[0])
		if err != nil {
			log.Fatalf("Invalid duration %q: %v", args[0], err)
		}
		if d <= 0 {
			log.Fatal("Duration must be positive")
		}
		resp, err := SendCommand(ControlCommand{
			Action:   "extend",
			ExtendBy: Duration(d),
		})
		if err != nil {
			log.Fatalf("Cannot reach server: %v", err)
		}
		fmt.Println(resp.Message)
	},
}

var StatusCmd = &cobra.Command{
	Use:   "status",
	Short: "Check if a traffic server is running",
	Run: func(cmd *cobra.Command, args []string) {
		resp, err := SendCommand(ControlCommand{Action: "status"})
		if err != nil {
			fmt.Println("No server running.")
			return
		}
		fmt.Println(resp.Message)
	},
}

func runTraffic(cmd *cobra.Command, args []string) {
	if len(targetList) == 0 {
		log.Fatal("No targets specified")
	}
	checkQueryFlags()
	if cycleDuration <= 0 {
		log.Fatal("--cycle must be positive")
	}
	if randomPrefixPct < 0 || randomPrefixPct > 100 {
		log.Fatalf("bad --random-prefix %d: want 0-100", randomPrefixPct)
	}

	// Resolve the shape function early (before checking for server).
	shapeFn := resolveShape()

	// Load qnames early so we can send them to a running server.
	names := loadNames()
	if len(names) == 0 {
		log.Fatal("No qnames specified (use --qname, --qname-file, or config)")
	}

	// The child that daemonize starts runs with the same arguments,
	// --server included; this is how it knows not to fork again. Its
	// parent has just found no server running, so it does not look:
	// if one has started since, the control socket says so below.
	child := isDetachedChild()

	// If a server is already running, send new config to it.
	if !child && ServerRunning() {
		fmt.Println("Server already running — sending new configuration.")
		if cmd.Flags().Changed("maxtime") {
			fmt.Println("--maxtime ignored: server already running; use extend")
		}
		if cmd.Flags().Changed("logfile") {
			fmt.Println("--logfile ignored: server already running")
		}
		resp, err := SendCommand(reconfigCommand(names))
		if err != nil {
			log.Fatalf("Failed to reconfigure server: %v", err)
		}
		fmt.Println(resp.Message)
		return
	}

	// Enforce --maxtime for server mode. A reconfigure, above, does
	// not need it.
	if serverMode && maxTime <= 0 {
		log.Fatal("--maxtime is required when using --server (to prevent forgotten runaway processes)")
	}

	// Set up logging to file if requested.
	var logOut *os.File
	if logFile != "" {
		f, err := os.OpenFile(logFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
		if err != nil {
			log.Fatalf("Cannot open log file %s: %v", logFile, err)
		}
		log.SetOutput(f)
		logOut = f
	}

	// Server mode: fork to background.
	if serverMode && !child {
		daemonize(logOut)
	}

	// The parent waits until this run is up, and shows the log up to
	// then, so that a run that cannot start fails where it was started.
	started := func() {}
	if child {
		started = relayStartup(os.NewFile(startupFD, "startup"),
			log.Writer())
	}

	targets := resolveTargets(targetList, names)
	if len(targets) == 0 {
		log.Fatal("No reachable targets")
	}

	qtype, _ := parseQType(trafficQType) // checked above
	s := newSender(inFlightCap())
	defer s.stop()
	g := &generator{
		s:         s,
		targets:   targets,
		names:     names,
		clients:   makeClients(trafficTransport),
		qtype:     qtype,
		prefixPct: randomPrefixPct,
	}

	log.Printf("starting: shape=%s max=%d qps per target cycle=%v",
		shapeName, maxQPS, cycleDuration)
	log.Printf("targets=%d qnames=%d qtype=%s port=%d transport=%s prefix=%d%%",
		len(targets), len(names), trafficQType, trafficPort,
		trafficTransport, randomPrefixPct)
	log.Printf("targets: %v", targets)
	log.Printf("in-flight cap %d queries, query timeout %v",
		cap(s.sem), queryTimeout)
	if maxTime > 0 {
		log.Printf("Maximum run time: %v", maxTime)
	}

	// Control channels. extendCh is unbuffered; see controlServer.
	stopCh := make(chan struct{})
	extendCh := make(chan extendReq)
	reconfigCh := make(chan ControlCommand, 1)

	// Start the control socket listener. A run that cannot does not
	// start, held socket or other error: stop, extend and status
	// could not reach it, and a second run would start a second
	// generator rather than reconfigure this one.
	cs, err := newControlServer(stopCh, extendCh, reconfigCh)
	if err != nil {
		log.Fatalf("not starting: %v", err)
	}
	go cs.serve()
	defer cs.close()
	log.Printf("Control socket: %s", SocketPath)
	started()

	// OS signal handling.
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	// The time limit counts from here. Cycles restart, and a
	// reconfigure restarts the cycle, so neither may move it.
	runStart := time.Now()
	cycleStart := runStart

	var deadline <-chan time.Time
	if maxTime > 0 {
		deadline = time.After(maxTime)
	}

	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-sigCh:
			log.Println("Signal received, shutting down.")
			return

		case <-stopCh:
			log.Println("Stop command received, shutting down.")
			return

		case <-deadline:
			log.Printf("Maximum run time (%v) reached, shutting down.", maxTime)
			return

		case req := <-extendCh:
			if maxTime <= 0 {
				req.reply <- ControlResponse{OK: false,
					Message: "no time limit: nothing to extend"}
				break
			}
			maxTime += req.by
			left := remainingTime(runStart, maxTime, time.Now())
			deadline = time.After(left)
			msg := fmt.Sprintf("extended by %v: maxtime %v, %v left",
				req.by, maxTime, left.Round(time.Second))
			log.Print(msg)
			req.reply <- ControlResponse{OK: true, Message: msg}

		case c := <-reconfigCh:
			shapeFn = applyReconfig(g, c)
			cycleStart = time.Now()

		case now := <-ticker.C:
			elapsed := now.Sub(cycleStart)
			if elapsed >= cycleDuration {
				cycleStart = now
				elapsed = 0
			}
			t := elapsed.Seconds() / cycleDuration.Seconds()
			qps := int(shapeFn(t) * float64(maxQPS))
			if qps < 0 {
				qps = 0
			}
			g.second(qps)
		}
	}
}

// remainingTime is how much of limit is left at now, for a run that
// began at start. It is negative once the limit has passed.
func remainingTime(start time.Time, limit time.Duration, now time.Time) time.Duration {
	return limit - now.Sub(start)
}

// reconfigCommand is the "run" command that hands this invocation's
// flags to a running server. Everything the server would otherwise
// keep from its own command line goes in it.
func reconfigCommand(names []string) ControlCommand {
	return ControlCommand{
		Action:          "run",
		Shape:           shapeName,
		Peaks:           peakCount,
		MaxQPS:          maxQPS,
		Cycle:           Duration(cycleDuration),
		Targets:         targetList,
		Names:           names,
		RandomPrefixPct: randomPrefixPct,
		Transport:       trafficTransport,
		QType:           trafficQType,
		IPv4Only:        ipv4Only,
		IPv6Only:        ipv6Only,
		Port:            trafficPort,
	}
}

// applyReconfig makes a running server take the settings in c, which
// reconfigCommand built from another invocation's flags, and returns
// the new shape. The invoking command checked them before sending;
// whatever is still invalid here (a hand-written command, say) is
// logged and the old value kept, since a bad reconfigure should not
// kill the server.
func applyReconfig(g *generator, c ControlCommand) ShapeFunc {
	log.Printf("reconfiguring: shape=%s max=%d cycle=%v qtype=%s port=%d",
		c.Shape, c.MaxQPS, time.Duration(c.Cycle), c.QType, c.Port)
	shapeFn, err := shapeFor(c.Shape, c.Peaks)
	if err != nil {
		log.Printf("reconfigure: %v; keeping %s", err, shapeName)
		shapeFn, _ = shapeFor(shapeName, peakCount)
	} else {
		shapeName, peakCount = c.Shape, c.Peaks
	}
	if err := checkMax(c.MaxQPS); err != nil {
		log.Printf("reconfigure: bad max %v; keeping %d", err, maxQPS)
	} else {
		maxQPS = c.MaxQPS
	}
	if c.Cycle > 0 {
		cycleDuration = time.Duration(c.Cycle)
	}
	if c.RandomPrefixPct < 0 || c.RandomPrefixPct > 100 {
		log.Printf("reconfigure: bad random prefix %d%%, keeping %d%%",
			c.RandomPrefixPct, randomPrefixPct)
	} else {
		randomPrefixPct = c.RandomPrefixPct
		g.prefixPct = c.RandomPrefixPct
	}
	if len(c.Names) > 0 {
		g.names = c.Names
	}
	if c.QType != "" {
		if qt, err := parseQType(c.QType); err != nil {
			log.Printf("reconfigure: bad qtype %q, keeping %s",
				c.QType, trafficQType)
		} else {
			trafficQType = c.QType
			g.qtype = qt
		}
	}
	if c.Transport != "" {
		if t, err := parseTransport(c.Transport); err != nil {
			log.Printf("reconfigure: %v; keeping %s",
				err, trafficTransport)
		} else {
			trafficTransport = t
			g.clients = makeClients(t)
		}
	}
	if len(c.Targets) > 0 {
		applyTargets(g, c)
	} else if c.Port > 0 && c.Port != trafficPort ||
		c.IPv4Only != ipv4Only || c.IPv6Only != ipv6Only {
		log.Printf("reconfigure: port and -4/-6 go with targets; " +
			"keeping them")
	}
	return shapeFn
}

// applyTargets makes c's targets, resolved on c's port and address
// families, the new targets. The port and families say which
// endpoints the targets become, so they are taken with the targets:
// if none of the targets resolves, all three are kept.
func applyTargets(g *generator, c ControlCommand) {
	port, v4, v6 := trafficPort, ipv4Only, ipv6Only
	switch {
	case c.Port > 65535 || c.Port < 0:
		log.Printf("reconfigure: bad port %d, keeping %d", c.Port, port)
	case c.Port > 0:
		trafficPort = c.Port
	}
	if c.IPv4Only && c.IPv6Only {
		log.Printf("reconfigure: both -4 and -6, keeping families")
	} else {
		ipv4Only, ipv6Only = c.IPv4Only, c.IPv6Only
	}
	t := resolveTargets(c.Targets, g.names)
	if len(t) == 0 {
		trafficPort, ipv4Only, ipv6Only = port, v4, v6
		log.Printf("reconfigure: no reachable targets; keeping %d, "+
			"port %d", len(g.targets), port)
		return
	}
	g.targets = t
	g.s.forget()
	log.Printf("targets: %v", t)
}

// resolveShape returns the ShapeFunc for the current shapeName/peakCount.
func resolveShape() ShapeFunc {
	fn, err := shapeFor(shapeName, peakCount)
	if err != nil {
		log.Fatal(err)
	}
	return fn
}

// shapeFor returns the shape called name; peaks is the count for
// "peaks", the one shape that takes one.
func shapeFor(name string, peaks int) (ShapeFunc, error) {
	if strings.ToLower(name) == "peaks" {
		return PeaksShape(peaks), nil
	}
	return GetShape(name)
}

// loadNames returns qnames from --qname-file, --qname flag, or config,
// fully qualified.
func loadNames() []string {
	if qnameFile != "" {
		return loadQnameFile(qnameFile)
	}
	return getNames()
}

// loadQnameFile reads a text file with one qname per line.
// Blank lines and lines starting with # are skipped.
func loadQnameFile(path string) []string {
	f, err := os.Open(path)
	if err != nil {
		log.Fatalf("Cannot open qname file %s: %v", path, err)
	}
	defer f.Close()

	var names []string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if _, ok := dns.IsDomainName(line); !ok {
			log.Printf("Skipping invalid domain name: %s", line)
			continue
		}
		names = append(names, dns.Fqdn(line))
	}
	if err := scanner.Err(); err != nil {
		log.Fatalf("Error reading qname file: %v", err)
	}
	log.Printf("Loaded %d qnames from %s", len(names), path)
	return names
}

const labelChars = "abcdefghijklmnopqrstuvwxyz0123456789"

// randomLabel returns n random characters. It goes on queries, at the
// query rate, and needs to be unpredictable to a cache, not to an
// attacker: math/rand is enough.
func randomLabel(n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = labelChars[rand.Intn(len(labelChars))]
	}
	return string(b)
}

// detachedEnv marks the child that daemonize starts. The child gets
// the parent's arguments unchanged: stripping --server from them once
// missed --server=true, and every child forked another.
const detachedEnv = "TDNS_TRAFFIC_DETACHED"

// childEnv returns env with the detached marker set, exactly once.
func childEnv(env []string) []string {
	out := make([]string, 0, len(env)+1)
	for _, kv := range env {
		if !strings.HasPrefix(kv, detachedEnv+"=") {
			out = append(out, kv)
		}
	}
	return append(out, detachedEnv+"=1")
}

// isDetachedChild reports whether this process is the child that
// daemonize started, and clears the marker so that it goes no further.
func isDetachedChild() bool {
	if os.Getenv(detachedEnv) != "1" {
		return false
	}
	os.Unsetenv(detachedEnv)
	return true
}

// selfPath returns the binary to re-execute. os.Args[0] will not do:
// for a binary found through $PATH it is a bare name, and StartProcess
// does not search $PATH.
func selfPath() (string, error) {
	if p, err := os.Executable(); err == nil {
		return p, nil
	}
	return exec.LookPath(os.Args[0])
}

// startupFD is where a detached child finds the pipe on which it
// reports its startup to the parent.
const startupFD = 3

// startupDone is the last line of a startup report: the run is up.
const startupDone = "tdns-traffic: started"

// relayStartup sends the log to pipe as well as to out, until the
// function it returns is called: that ends the report with startupDone
// and puts the log back on out alone. If the parent has gone, writes
// to pipe fail and out still gets every line.
func relayStartup(pipe io.WriteCloser, out io.Writer) func() {
	log.SetOutput(io.MultiWriter(out, pipe))
	return func() {
		log.SetOutput(out)
		fmt.Fprintln(pipe, startupDone)
		pipe.Close()
	}
}

// awaitStartup copies a detached child's startup report from r to w
// and reports whether the child got as far as startupDone. A child
// that exits first closes its end, and r ends without it.
func awaitStartup(r io.Reader, w io.Writer) bool {
	br := bufio.NewReader(r)
	for {
		line, err := br.ReadString('\n')
		if strings.TrimSuffix(line, "\n") == startupDone {
			return true
		}
		io.WriteString(w, line)
		if err != nil {
			return false
		}
	}
}

// daemonize starts a detached copy of this process, waits until the
// copy is up and exits. The copy writes to logOut, the --logfile, or
// to /dev/null if there is none: the terminal it was started from may
// be long gone. Until it is up it also reports its log to this process
// on a pipe, so a copy that cannot start says why here, and this
// process exits 1.
func daemonize(logOut *os.File) {
	exe, err := selfPath()
	if err != nil {
		log.Fatalf("cannot detach: %v", err)
	}
	devnull, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		log.Fatalf("cannot detach: %v", err)
	}
	out := logOut
	if out == nil {
		out = devnull
	}
	r, w, err := os.Pipe()
	if err != nil {
		log.Fatalf("cannot detach: %v", err)
	}

	attr := &os.ProcAttr{
		Dir:   ".",
		Env:   childEnv(os.Environ()),
		Files: []*os.File{devnull, out, out, w}, // w is startupFD
		Sys: &syscall.SysProcAttr{
			Setsid: true,
		},
	}

	proc, err := os.StartProcess(exe, os.Args, attr)
	if err != nil {
		log.Fatalf("cannot detach: %v", err)
	}
	w.Close()
	if !awaitStartup(r, os.Stderr) {
		fmt.Fprintf(os.Stderr, "not started: pid %d exited\n", proc.Pid)
		os.Exit(1)
	}

	if logFile != "" {
		fmt.Printf("detached: pid %d, logging to %s\n", proc.Pid, logFile)
	} else {
		fmt.Printf("detached: pid %d, output to %s (no --logfile)\n",
			proc.Pid, os.DevNull)
	}
	proc.Release()
	os.Exit(0)
}
