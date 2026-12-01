/*
 * Pins the control socket fixes: two stops at once, the probe that
 * ServerRunning makes, a second run that found the socket taken, two
 * runs taking it at once, an extend the run loop is too busy for, and
 * the startup report a detached run sends its parent.
 */

package traffic

import (
	"bytes"
	"errors"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// shortSocketDir returns a directory for a unix socket: t.TempDir() on
// macOS can exceed the 104-byte limit on a socket path.
func shortSocketDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "tt")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

func startControl(t *testing.T, path string) (*controlServer, chan struct{}) {
	t.Helper()
	stopCh := make(chan struct{})
	cs, err := listenControl(path, stopCh, make(chan extendReq, 1),
		make(chan ControlCommand, 1))
	if err != nil {
		t.Fatal(err)
	}
	go cs.serve()
	t.Cleanup(cs.close)
	return cs, stopCh
}

// Two stop commands at the same moment used to close stopCh twice.
func TestTwoStopsDoNotPanic(t *testing.T) {
	path := filepath.Join(shortSocketDir(t), "c.sock")
	_, stopCh := startControl(t, path)

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := sendCommandTo(path,
				ControlCommand{Action: "stop"}); err != nil {
				t.Errorf("stop: %v", err)
			}
		}()
	}
	wg.Wait()
	select {
	case <-stopCh:
	case <-time.After(time.Second):
		t.Fatal("stopCh not closed")
	}
}

// A connection that hangs up before sending a byte is ServerRunning's
// probe; logging it as a bad command made every run look like an error.
func TestProbeIsNotLogged(t *testing.T) {
	var buf bytes.Buffer
	log.SetOutput(&buf)
	defer log.SetOutput(os.Stderr)

	cs := &controlServer{}
	for _, send := range []string{"", "{\"action\":"} {
		client, server := net.Pipe()
		go func() {
			client.Write([]byte(send))
			client.Close()
		}()
		cs.handleConn(server)
	}
	out := buf.String()
	if n := strings.Count(out, "bad command"); n != 1 {
		t.Errorf("want one bad command (the truncated one), got %d:\n%s",
			n, out)
	}
}

// A second run must not delete the socket of a run that answers on it,
// but a stale socket file nobody answers on is cleared.
func TestControlSocketIsNotStolen(t *testing.T) {
	path := filepath.Join(shortSocketDir(t), "c.sock")
	startControl(t, path)

	_, err := listenControl(path, make(chan struct{}),
		make(chan extendReq, 1), make(chan ControlCommand, 1))
	if !errors.Is(err, errSocketInUse) {
		t.Fatalf("second listener: err %v, want errSocketInUse", err)
	}
	resp, err := sendCommandTo(path, ControlCommand{Action: "status"})
	if err != nil || !resp.OK {
		t.Fatalf("first server gone after the second tried: %v %v",
			resp, err)
	}

	// A socket file left behind by a process that died.
	stale := filepath.Join(filepath.Dir(path), "s.sock")
	l, err := net.Listen("unix", stale)
	if err != nil {
		t.Fatal(err)
	}
	l.(*net.UnixListener).SetUnlinkOnClose(false)
	l.Close()
	if _, err := os.Stat(stale); err != nil {
		t.Fatalf("no stale socket file to test with: %v", err)
	}
	startControl(t, stale)
	if !answersAt(stale) {
		t.Error("stale socket file not replaced")
	}
}

// Of runs taking the socket at once, exactly one gets it, and it keeps
// it: the others used to remove its socket file and listen in its
// place, leaving it running with no socket.
func TestConcurrentStartsGetOneSocket(t *testing.T) {
	dir := shortSocketDir(t)
	for round := 0; round < 20; round++ {
		path := filepath.Join(dir, "c.sock")
		var (
			mu   sync.Mutex
			won  []*controlServer
			wg   sync.WaitGroup
			gate = make(chan struct{})
		)
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-gate
				cs, err := listenControl(path, make(chan struct{}),
					make(chan extendReq), make(chan ControlCommand, 1))
				if err != nil {
					if !errors.Is(err, errSocketInUse) {
						t.Errorf("round %d: %v", round, err)
					}
					return
				}
				go cs.serve()
				mu.Lock()
				won = append(won, cs)
				mu.Unlock()
			}()
		}
		close(gate)
		wg.Wait()
		if len(won) != 1 {
			t.Fatalf("round %d: %d runs got the socket, want 1",
				round, len(won))
		}
		if !answersAt(path) {
			t.Fatalf("round %d: the winner has no socket", round)
		}
		won[0].close()
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("round %d: socket file left after close: %v",
				round, err)
		}
	}
}

// Anyone can put something at the lock's path in /tmp. A FIFO there
// must not hang the run, and is refused, as is a directory.
func TestLockFileMustBeRegular(t *testing.T) {
	dir := shortSocketDir(t)
	fifo := filepath.Join(dir, "f.sock")
	if err := syscall.Mkfifo(fifo+".lock", 0644); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		f, err := lockControl(fifo)
		if err == nil {
			f.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "regular") {
			t.Errorf("FIFO lock: err %v, want not a regular file", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("FIFO at the lock path hangs the run")
	}

	sub := filepath.Join(dir, "d.sock")
	if err := os.Mkdir(sub+".lock", 0755); err != nil {
		t.Fatal(err)
	}
	if f, err := lockControl(sub); err == nil {
		f.Close()
		t.Error("directory at the lock path taken for a lock")
	}
}

// A tdns-traffic from before the lock answers on the socket without
// holding it; that socket is not taken over either.
func TestUnlockedServerIsNotStolen(t *testing.T) {
	path := filepath.Join(shortSocketDir(t), "c.sock")
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	_, err = listenControl(path, make(chan struct{}),
		make(chan extendReq), make(chan ControlCommand, 1))
	if !errors.Is(err, errSocketInUse) {
		t.Fatalf("err %v, want errSocketInUse", err)
	}
	// And the refusal let go of the lock.
	f, err := lockControl(filepath.Join(filepath.Dir(path), "c.sock"))
	if err != nil {
		t.Fatalf("lock still held after the refusal: %v", err)
	}
	f.Close()
}

// An extend the run loop does not take in time is not applied, and
// the reply says so; one it takes is answered.
func TestExtendBusyIsNotApplied(t *testing.T) {
	defer func(d time.Duration) { extendWait = d }(extendWait)
	extendWait = 100 * time.Millisecond
	path := filepath.Join(shortSocketDir(t), "c.sock")
	extendCh := make(chan extendReq)
	cs, err := listenControl(path, make(chan struct{}), extendCh,
		make(chan ControlCommand, 1))
	if err != nil {
		t.Fatal(err)
	}
	go cs.serve()
	defer cs.close()

	ext := ControlCommand{Action: "extend", ExtendBy: Duration(time.Minute)}
	resp, err := sendCommandTo(path, ext)
	if err != nil {
		t.Fatal(err)
	}
	if resp.OK || !strings.HasPrefix(resp.Message, "not extended") {
		t.Errorf("busy loop: %+v, want not extended", resp)
	}
	select {
	case req := <-extendCh:
		t.Errorf("abandoned extend of %v still reached the loop", req.by)
	default:
	}

	go func() {
		req := <-extendCh
		req.reply <- ControlResponse{OK: true, Message: "extended"}
	}()
	if resp, err = sendCommandTo(path, ext); err != nil || !resp.OK {
		t.Errorf("listening loop: %+v %v, want OK", resp, err)
	}
}

// A detached run reports its log to the parent until it is up. The
// parent shows it, and tells a run that got up from one that exited.
func TestStartupReport(t *testing.T) {
	defer log.SetOutput(os.Stderr)
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	var shown bytes.Buffer
	up := make(chan bool)
	go func() { up <- awaitStartup(r, &shown) }() // the parent

	var out bytes.Buffer
	started := relayStartup(w, &out)
	log.Print("resolved 1 target")
	long := strings.Repeat("x", 100000) // longer than a Scanner line
	log.Print(long)
	started()
	log.Print("after startup")

	select {
	case ok := <-up:
		if !ok {
			t.Fatalf("startup not seen; parent showed:\n%.200s",
				shown.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("parent still waiting after startupDone")
	}
	if !strings.Contains(shown.String(), "resolved 1 target") ||
		!strings.Contains(shown.String(), long) {
		t.Errorf("parent did not show the startup log")
	}
	if strings.Contains(shown.String(), "after startup") ||
		strings.Contains(shown.String(), startupDone) {
		t.Errorf("parent showed more than the startup log")
	}
	if !strings.Contains(out.String(), "resolved 1 target") ||
		!strings.Contains(out.String(), "after startup") {
		t.Errorf("the run's own log lost lines:\n%.200s", out.String())
	}

	// A run that dies before it is up.
	shown.Reset()
	if awaitStartup(strings.NewReader("no reachable targets\n"), &shown) {
		t.Error("a run that exited was taken for started")
	}
	if shown.String() != "no reachable targets\n" {
		t.Errorf("parent showed %q", shown.String())
	}
}

// A reconfigure's reply says how it moves the ceiling from where the
// reconfigures before it leave it. It read the limiter, which a
// reconfigure still queued for the run loop has not reached.
func TestReconfigureReplyCountsQueuedCeiling(t *testing.T) {
	defer ceiling.set(0)
	ceiling.set(0)
	path := filepath.Join(shortSocketDir(t), "c.sock")
	cs, err := listenControl(path, make(chan struct{}),
		make(chan extendReq), make(chan ControlCommand, 2))
	if err != nil {
		t.Fatal(err)
	}
	go cs.serve()
	t.Cleanup(cs.close)
	// Nothing takes from reconfigCh: both stay queued.
	for _, c := range []struct {
		ceiling int
		want    string
	}{
		{100, "Reconfigured. max-qps none -> 100."},
		{200, "Reconfigured. max-qps 100 -> 200."},
	} {
		resp, err := sendCommandTo(path,
			ControlCommand{Action: "run", QPSCeiling: c.ceiling})
		if err != nil {
			t.Fatal(err)
		}
		if resp.Message != c.want {
			t.Errorf("reply %q, want %q", resp.Message, c.want)
		}
	}
}
