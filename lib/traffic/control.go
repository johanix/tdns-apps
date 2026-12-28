package traffic

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"sync"
	"syscall"
	"time"
)

// SocketPath follows the binary name: an operator looking for the control
// socket of tdns-traffic should not have to know it used to be called
// traffic-cli.
const SocketPath = "/tmp/tdns-traffic.sock"

// ControlCommand is the JSON message sent over the unix socket.
type ControlCommand struct {
	Action string `json:"action"` // "run", "stop", "extend", "status"

	// For "run": new traffic parameters.
	Shape           string   `json:"shape,omitempty"`
	Peaks           int      `json:"peaks,omitempty"`
	MaxQPS          int      `json:"max_qps,omitempty"`
	Cycle           Duration `json:"cycle,omitempty"`
	Targets         []string `json:"targets,omitempty"`
	Names           []string `json:"names,omitempty"`
	RandomPrefixPct int      `json:"random_prefix_pct,omitempty"`

	// For "run": a random label on every query (--random-label). The
	// names already carry --zones and --labels-file.
	RandomLabel bool `json:"random_label,omitempty"`

	// For "run": the --transport list, and how to connect. An empty
	// Transport, DoHPath or zero Conns keeps the server's own. Like
	// Port and the families, they go with Targets: they are taken
	// only with targets that resolve.
	Transport  string `json:"transport,omitempty"`
	Conns      int    `json:"conns,omitempty"`
	TLSVerify  bool   `json:"tls_verify,omitempty"`
	CAFile     string `json:"ca_file,omitempty"` // absolute; "": the system's roots
	ServerName string `json:"server_name,omitempty"`
	DoHPath    string `json:"doh_path,omitempty"`
	DDRStrict  bool   `json:"ddr_strict,omitempty"`

	// For "run": what to ask and where. An empty QType keeps the
	// server's own. Port (0: each transport's own) and the address
	// families go with Targets: they are taken only with targets
	// that resolve.
	QType    string `json:"qtype,omitempty"`
	IPv4Only bool   `json:"ipv4_only,omitempty"`
	IPv6Only bool   `json:"ipv6_only,omitempty"`
	Port     int    `json:"port,omitempty"`

	// For "run": the --max-qps ceiling. Always taken: 0 removes it.
	QPSCeiling int `json:"qps_ceiling"`

	// For "run": the --privacy level, "" for no PRIVACY option.
	// Always taken: a reconfigure without --privacy turns it off.
	Privacy string `json:"privacy,omitempty"`

	// For "extend": additional time.
	ExtendBy Duration `json:"extend_by,omitempty"`
}

// ControlResponse is sent back from the server.
type ControlResponse struct {
	OK      bool   `json:"ok"`
	Message string `json:"message"`
}

// Duration wraps time.Duration for JSON marshaling.
type Duration time.Duration

func (d Duration) MarshalJSON() ([]byte, error) {
	return json.Marshal(time.Duration(d).String())
}

func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	parsed, err := time.ParseDuration(s)
	if err != nil {
		return err
	}
	*d = Duration(parsed)
	return nil
}

// ServerRunning checks whether a server is listening on the socket.
func ServerRunning() bool {
	return answersAt(SocketPath)
}

// answersAt reports whether something accepts connections on the unix
// socket at path. It connects and hangs up without sending anything;
// the server takes that for a probe and does not log it.
func answersAt(path string) bool {
	conn, err := net.DialTimeout("unix", path, time.Second)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

// SendCommand sends a control command to a running server and returns the response.
func SendCommand(cmd ControlCommand) (*ControlResponse, error) {
	return sendCommandTo(SocketPath, cmd)
}

func sendCommandTo(path string, cmd ControlCommand) (*ControlResponse, error) {
	conn, err := net.Dial("unix", path)
	if err != nil {
		return nil, fmt.Errorf("no server running (cannot connect to %s): %v", path, err)
	}
	defer conn.Close()

	conn.SetDeadline(time.Now().Add(5 * time.Second))

	enc := json.NewEncoder(conn)
	if err := enc.Encode(cmd); err != nil {
		return nil, fmt.Errorf("sending command: %v", err)
	}

	var resp ControlResponse
	dec := json.NewDecoder(conn)
	if err := dec.Decode(&resp); err != nil {
		return nil, fmt.Errorf("reading response: %v", err)
	}
	return &resp, nil
}

// extendReq asks the run loop for more time. The loop answers on
// reply, since only it knows the limit and how much of it is left.
type extendReq struct {
	by    time.Duration
	reply chan ControlResponse
}

// extendWait is how long an extend waits for the run loop to take it.
var extendWait = 3 * time.Second

// controlServer is the server-side state that handles incoming commands.
type controlServer struct {
	listener net.Listener

	// lock is held for as long as the server runs: whoever holds it
	// owns the socket. See listenControl.
	lock *os.File

	// Channels for communicating with the run loop. extendCh is
	// unbuffered: an extend the loop has taken is one it answers at
	// once, and one it has not taken is not applied.
	stopCh     chan struct{}
	extendCh   chan extendReq
	reconfigCh chan ControlCommand

	// stopOnce closes stopCh: two stop commands may arrive at once,
	// and a second close would panic.
	stopOnce sync.Once

	// runMu orders the reconfigures, and sentCeiling is the
	// --max-qps they leave the run with. A reply says how the
	// ceiling moves from there: the limiter may not have taken the
	// reconfigures still queued for the loop.
	runMu       sync.Mutex
	sentCeiling int
	sentPrivacy string // as privacyChoice.String has it
}

// errSocketInUse is returned by newControlServer when another process
// holds the control socket.
var errSocketInUse = errors.New("in use by another tdns-traffic")

func newControlServer(stopCh chan struct{}, extendCh chan extendReq, reconfigCh chan ControlCommand) (*controlServer, error) {
	return listenControl(SocketPath, stopCh, extendCh, reconfigCh)
}

// listenControl takes the unix socket at path, or refuses with
// errSocketInUse. Taking it is one step: a lock on path+".lock", held
// until close, decides who owns the socket. Of two runs starting at
// once one gets it, and the other neither listens nor removes the
// socket the first has just made. A socket file the lock holder finds
// is stale and is replaced, unless something answers on it (a
// tdns-traffic from before the lock).
func listenControl(path string, stopCh chan struct{}, extendCh chan extendReq,
	reconfigCh chan ControlCommand) (*controlServer, error) {
	lock, err := lockControl(path)
	if err != nil {
		return nil, err
	}
	if answersAt(path) {
		lock.Close()
		return nil, fmt.Errorf("%s: %w", path, errSocketInUse)
	}
	os.Remove(path)

	listener, err := net.Listen("unix", path)
	if err != nil {
		lock.Close()
		return nil, fmt.Errorf("cannot listen on %s: %v", path, err)
	}

	return &controlServer{
		listener:    listener,
		lock:        lock,
		stopCh:      stopCh,
		extendCh:    extendCh,
		reconfigCh:  reconfigCh,
		sentCeiling: ceiling.limit(),
		sentPrivacy: privacy.String(),
	}, nil
}

// lockControl takes the lock that guards the socket at path, without
// waiting. The kernel drops it when the process dies, so a run that
// was killed leaves no lock behind; the lock file itself stays, for
// any user's next run to take.
//
// The directory may be anyone's (/tmp), so the file may not be one
// this created: a symlink is not followed, O_NONBLOCK keeps a FIFO
// from hanging the open, and anything but a regular file is refused.
func lockControl(path string) (*os.File, error) {
	f, err := os.OpenFile(path+".lock", os.O_RDONLY|os.O_CREATE|
		syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0644)
	if err != nil {
		return nil, fmt.Errorf("control lock: %v", err)
	}
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		f.Close()
		return nil, fmt.Errorf("control lock %s.lock: not a regular file",
			path)
	}
	// Readable by all whatever the umask, so that another user's run
	// can take it after this one. Fails, harmlessly, if not ours.
	_ = f.Chmod(0644)
	err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, fmt.Errorf("%s: %w", path, errSocketInUse)
		}
		return nil, fmt.Errorf("control lock %s.lock: %v", path, err)
	}
	return f, nil
}

// serve accepts connections until close. An accept that fails for any
// other reason (out of descriptors, say) is retried: a server that
// stopped listening could no longer be stopped.
func (cs *controlServer) serve() {
	for {
		conn, err := cs.listener.Accept()
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			log.Printf("control: accept: %v", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		go cs.handleConn(conn)
	}
}

// close closes the listener, which removes the socket file, and then
// drops the lock. In that order the file removed is this server's: no
// other run can make its own until the lock is free.
func (cs *controlServer) close() {
	cs.listener.Close()
	cs.lock.Close()
}

func (cs *controlServer) handleConn(conn net.Conn) {
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))

	var cmd ControlCommand
	dec := json.NewDecoder(conn)
	if err := dec.Decode(&cmd); err != nil {
		// A clean EOF before any bytes is a probe (ServerRunning),
		// not a bad command.
		if !errors.Is(err, io.EOF) {
			log.Printf("Control: bad command: %v", err)
		}
		return
	}

	var resp ControlResponse

	switch cmd.Action {
	case "stop":
		resp = ControlResponse{OK: true, Message: "Shutting down."}
		json.NewEncoder(conn).Encode(resp)
		cs.stopOnce.Do(func() { close(cs.stopCh) })
		return

	case "extend":
		d := time.Duration(cmd.ExtendBy)
		if d <= 0 {
			resp = ControlResponse{OK: false, Message: "extend_by must be positive"}
			break
		}
		req := extendReq{by: d, reply: make(chan ControlResponse, 1)}
		select {
		case cs.extendCh <- req:
			// Taken, so applied: the loop answers at once.
			resp = <-req.reply
		case <-time.After(extendWait):
			resp = ControlResponse{OK: false,
				Message: "not extended: run loop busy; try again"}
		}

	case "run":
		msg := "Reconfigured."
		// A reconfigure takes every value, the ceiling too: say so
		// when that lifts or moves it, since forgetting --max-qps is
		// how a client gets itself blocked.
		// So does --privacy: a reconfigure without it turns the
		// option off.
		cs.runMu.Lock()
		old, now := cs.sentCeiling, max(cmd.QPSCeiling, 0)
		cs.sentCeiling = now
		oldP, nowP := cs.sentPrivacy, cs.sentPrivacy
		p, perr := parsePrivacyChoice(cmd.Privacy)
		if perr == nil {
			nowP = p.String()
			cs.sentPrivacy = nowP
		}
		cs.reconfigCh <- cmd
		cs.runMu.Unlock()
		if old != now {
			msg += fmt.Sprintf(" max-qps %s -> %s.",
				ceilingString(old), ceilingString(now))
		}
		switch {
		case perr != nil:
			msg += fmt.Sprintf(" privacy %q refused: kept %s.",
				cmd.Privacy, privacyShown(oldP))
		case oldP != nowP:
			msg += fmt.Sprintf(" privacy %s -> %s.",
				privacyShown(oldP), privacyShown(nowP))
		}
		resp = ControlResponse{OK: true, Message: msg}

	case "status":
		resp = ControlResponse{OK: true, Message: "Running."}

	default:
		resp = ControlResponse{OK: false, Message: fmt.Sprintf("Unknown action: %s", cmd.Action)}
	}

	json.NewEncoder(conn).Encode(resp)
}

// ceilingString shows a --max-qps value.
func ceilingString(n int) string {
	if n <= 0 {
		return "none"
	}
	return fmt.Sprint(n)
}
