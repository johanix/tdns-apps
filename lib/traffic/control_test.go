/*
 * Pins the control socket fixes: two stops at once, the probe that
 * ServerRunning makes, and a second run that found the socket taken.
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
