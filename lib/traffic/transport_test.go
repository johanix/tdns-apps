/*
 * Pins --transport parsing, the port precedence, the DoH path, and
 * the kept-open stream connection: pipelined, matched by ID, one
 * connection for many queries, and redialed when the server hangs up.
 */

package traffic

import (
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
)

func TestParseTransports(t *testing.T) {
	for _, c := range []struct {
		in       string
		want     []transportSpec
		discover bool
	}{
		{"udp", []transportSpec{{kindUDP, 0}}, false},
		{"both", []transportSpec{{kindUDP, 0}, {kindTCP, 0}}, false},
		{"doq:8853,dot:853,udp", []transportSpec{{kindDoQ, 8853},
			{kindDoT, 853}, {kindUDP, 0}}, false},
		{" DoH , tcp:5300 ", []transportSpec{{kindDoH, 0},
			{kindTCP, 5300}}, false},
		{"discover", nil, true},
	} {
		got, disc, err := parseTransports(c.in)
		if err != nil {
			t.Errorf("%q: %v", c.in, err)
			continue
		}
		if disc != c.discover || len(got) != len(c.want) {
			t.Errorf("%q = %v %v, want %v %v", c.in, got, disc,
				c.want, c.discover)
			continue
		}
		for i := range got {
			if got[i] != c.want[i] {
				t.Errorf("%q[%d] = %v, want %v", c.in, i, got[i], c.want[i])
			}
		}
	}
	for _, bad := range []string{"", "quic", "dot:0", "dot:70000", "udp:x",
		"udp,,tcp", "discover,udp", "discover:53", "h3",
		"discover,discover"} {
		if _, _, err := parseTransports(bad); err == nil {
			t.Errorf("%q: no error", bad)
		}
	}
}

func TestPortPrecedence(t *testing.T) {
	for _, c := range []struct {
		spec     transportSpec
		portFlag int
		want     int
	}{
		{transportSpec{kindDoQ, 8853}, 5300, 8853}, // the item's own wins
		{transportSpec{kindDoQ, 0}, 5300, 5300},    // then --port
		{transportSpec{kindDoQ, 0}, 0, 853},        // then the default
		{transportSpec{kindDoT, 0}, 0, 853},
		{transportSpec{kindDoH, 0}, 0, 443},
		{transportSpec{kindUDP, 0}, 0, 53},
		{transportSpec{kindTCP, 0}, 0, 53},
	} {
		if got := effectivePort(c.spec, c.portFlag); got != c.want {
			t.Errorf("effectivePort(%v, %d) = %d, want %d",
				c.spec, c.portFlag, got, c.want)
		}
	}
}

func TestExpandDoHPath(t *testing.T) {
	for in, want := range map[string]string{
		"":                        "/dns-query",
		"/dns-query":              "/dns-query",
		"/dns-query{?dns}":        "/dns-query",
		"/q{?dns}":                "/q",
		"/x/{?dns,other}":         "/x/",
		"/resolve?a=1{&dns}":      "/resolve?a=1",
		"dns-query{?dns}":         "/dns-query",
		"/broken{?dns":            "/broken",
		"/a{?dns}/b{?dns}":        "/a/b",
		"/plain/path/no/template": "/plain/path/no/template",
	} {
		if got := expandDoHPath(in); got != want {
			t.Errorf("expandDoHPath(%q) = %q, want %q", in, got, want)
		}
	}
}

// streamServer is a TCP DNS server that answers in reverse order of
// arrival, in batches of two, so answers only match by ID. It counts
// connections, and hangs up after hangupAfter queries on a connection
// if that is set.
type streamServer struct {
	ln          net.Listener
	conns       atomic.Int64
	queries     atomic.Int64
	hangupAfter int
	single      bool // answer each query at once; set before a dial
}

func newStreamServer(t *testing.T, hangupAfter int) *streamServer {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &streamServer{ln: ln, hangupAfter: hangupAfter}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s.conns.Add(1)
			go s.serve(c)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return s
}

func (s *streamServer) serve(c net.Conn) {
	defer c.Close()
	var held [][]byte
	n := 0
	for {
		var l [2]byte
		if _, err := io.ReadFull(c, l[:]); err != nil {
			return
		}
		buf := make([]byte, binary.BigEndian.Uint16(l[:]))
		if _, err := io.ReadFull(c, buf); err != nil {
			return
		}
		s.queries.Add(1)
		n++
		m := new(dns.Msg)
		m.Unpack(buf)
		r := new(dns.Msg).SetReply(m)
		b, _ := r.Pack()
		held = append(held, b)
		if len(held) == 2 || s.single {
			for i := len(held) - 1; i >= 0; i-- {
				w := make([]byte, 2+len(held[i]))
				binary.BigEndian.PutUint16(w, uint16(len(held[i])))
				copy(w[2:], held[i])
				c.Write(w)
			}
			held = nil
		}
		if s.hangupAfter > 0 && n >= s.hangupAfter && held == nil {
			return
		}
	}
}

func tcpEndpoint(t *testing.T, addr string, conns int) *endpoint {
	host, port, _ := net.SplitHostPort(addr)
	var p int
	for _, ch := range port {
		p = p*10 + int(ch-'0')
	}
	ep := newEndpoint(endpointConfig{kind: kindTCP, ip: net.ParseIP(host),
		port: p, host: host, conns: conns}, &epStats{})
	t.Cleanup(ep.close)
	return ep
}

func TestStreamPipelinesOverOneConnection(t *testing.T) {
	srv := newStreamServer(t, 0)
	ep := tcpEndpoint(t, srv.ln.Addr().String(), 2)

	var wg sync.WaitGroup
	var bad atomic.Int64
	for i := 0; i < 200; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			m := new(dns.Msg)
			name := dns.Fqdn(randomLabel(6) + ".example")
			m.SetQuestion(name, dns.TypeA)
			r, err := ep.exchange(m)
			if err != nil || r.Question[0].Name != name {
				bad.Add(1)
			}
		}(i)
	}
	wg.Wait()
	if bad.Load() != 0 {
		t.Errorf("%d of 200 queries failed or got another's answer",
			bad.Load())
	}
	if n := srv.conns.Load(); n != 2 {
		t.Errorf("%d connections for 200 queries, want 2 (--conns 2)", n)
	}
}

func TestStreamRedialsAndCountsReconnects(t *testing.T) {
	srv := newStreamServer(t, 2) // hangs up after every 2 queries
	ep := tcpEndpoint(t, srv.ln.Addr().String(), 1)
	var ok atomic.Int64
	for i := 0; i < 6; i++ {
		var wg sync.WaitGroup
		for j := 0; j < 2; j++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				m := new(dns.Msg)
				m.SetQuestion("a.example.", dns.TypeA)
				if _, err := ep.exchange(m); err == nil {
					ok.Add(1)
				}
			}()
		}
		wg.Wait()
		time.Sleep(20 * time.Millisecond) // let the hang-up land
	}
	if ok.Load() < 10 {
		t.Errorf("%d of 12 queries answered", ok.Load())
	}
	if srv.conns.Load() < 3 {
		t.Errorf("%d connections, want a new one after each hang-up",
			srv.conns.Load())
	}
	if ep.st.reconnects.Load() != srv.conns.Load()-1 {
		t.Errorf("%d reconnects counted for %d connections",
			ep.st.reconnects.Load(), srv.conns.Load())
	}
}

// A refused dial backs off: the queries during the backoff fail at
// once instead of each dialing again.
func TestDialBackoff(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close() // nothing listens there now
	ep := tcpEndpoint(t, addr, 1)
	m := new(dns.Msg)
	m.SetQuestion("a.example.", dns.TypeA)
	if _, err := ep.exchange(m); err == nil {
		t.Fatal("exchange with nothing listening worked")
	}
	start := time.Now()
	_, err := ep.exchange(m)
	if err == nil || time.Since(start) > 50*time.Millisecond {
		t.Errorf("second query: %v after %v, want an at-once backoff "+
			"error", err, time.Since(start))
	}
}

// Round-robin over the transports, with names rotating beside it:
// each transport gets its share, and every name meets every
// transport, whatever the two counts.
func TestPickSpreadsNamesOverTransports(t *testing.T) {
	for _, c := range []struct{ names, transports int }{
		{3, 3}, {4, 2}, {6, 3}, {1, 3}, {5, 3}, {2, 4},
	} {
		tg := &target{}
		for i := 0; i < c.transports; i++ {
			tg.eps = append(tg.eps, &endpoint{kind: fmt.Sprint(i)})
		}
		rounds := c.names * c.transports * 4
		met := map[[2]string]int{}
		share := map[string]int{}
		for k := 0; k < rounds; k++ {
			name := fmt.Sprint(k % c.names)
			ep := tg.pick(c.names)
			met[[2]string{name, ep.kind}]++
			share[ep.kind]++
		}
		if len(met) != c.names*c.transports {
			t.Errorf("%d names, %d transports: %d pairs met, want %d",
				c.names, c.transports, len(met), c.names*c.transports)
		}
		for kind, n := range share {
			if n != rounds/c.transports {
				t.Errorf("%d names, %d transports: transport %s got "+
					"%d of %d", c.names, c.transports, kind, n, rounds)
			}
		}
	}
}

// Counts with no common factor, one name among them, get plain
// round-robin: one name over udp,tcp went U T T U U T T U.
func TestPickIsPlainRoundRobinForCoprimeCounts(t *testing.T) {
	for _, c := range []struct{ names, transports int }{
		{1, 2}, {1, 3}, {5, 3}, {3, 4},
	} {
		tg := &target{}
		for i := 0; i < c.transports; i++ {
			tg.eps = append(tg.eps, &endpoint{kind: fmt.Sprint(i)})
		}
		for k := 0; k < 4*c.names*c.transports; k++ {
			if got, want := tg.pick(c.names).kind,
				fmt.Sprint(k%c.transports); got != want {
				t.Errorf("%d names, %d transports: query %d over %s, "+
					"want %s", c.names, c.transports, k, got, want)
				break
			}
		}
	}
}

// quic-go returns its stream limit error as a pointer; the skip must
// see it either way, or a full peer shows as errors.
func TestStreamLimitIsSeen(t *testing.T) {
	for _, err := range []error{&quic.StreamLimitReachedError{},
		quic.StreamLimitReachedError{},
		fmt.Errorf("open: %w", &quic.StreamLimitReachedError{})} {
		if !isStreamLimit(err) {
			t.Errorf("%T %v: not taken for the stream limit", err, err)
		}
	}
	if isStreamLimit(errTimeout) {
		t.Error("a timeout taken for the stream limit")
	}
}

// pipeServer is the far end of a net.Pipe: it hands over the queries
// a streamSession writes, and writes the answers it is given.
type pipeServer struct {
	conn    net.Conn
	queries chan *dns.Msg
}

func newPipeSession(t *testing.T) (*streamSession, *pipeServer) {
	cli, srv := net.Pipe()
	s := newStreamSession(cli)
	ps := &pipeServer{conn: srv, queries: make(chan *dns.Msg, 8)}
	go func() {
		for {
			var l [2]byte
			if _, err := io.ReadFull(srv, l[:]); err != nil {
				return
			}
			buf := make([]byte, binary.BigEndian.Uint16(l[:]))
			if _, err := io.ReadFull(srv, buf); err != nil {
				return
			}
			m := new(dns.Msg)
			if m.Unpack(buf) == nil {
				ps.queries <- m
			}
		}
	}()
	t.Cleanup(func() { s.kill(errClosed); srv.Close() })
	return s, ps
}

func (ps *pipeServer) answer(t *testing.T, q *dns.Msg, rcode int) {
	t.Helper()
	b, err := new(dns.Msg).SetRcode(q, rcode).Pack()
	if err != nil {
		t.Fatal(err)
	}
	w := make([]byte, 2+len(b))
	binary.BigEndian.PutUint16(w, uint16(len(b)))
	copy(w[2:], b)
	if _, err := ps.conn.Write(w); err != nil {
		t.Fatal(err)
	}
}

// A query that times out keeps its ID: once the IDs have wrapped, a
// late answer to it used to complete a later query given the same ID
// and asking the same question, the generator's usual traffic.
func TestLateAnswerIsNotTakenForAnother(t *testing.T) {
	s, ps := newPipeSession(t)
	m1 := new(dns.Msg)
	m1.SetQuestion("a.example.", dns.TypeA)
	if _, err := s.exchange(m1, time.Now().Add(50*time.Millisecond)); err != errTimeout {
		t.Fatalf("first query: %v, want a timeout", err)
	}
	q1 := <-ps.queries
	s.mu.Lock()
	s.nextID = q1.Id - 1 // the IDs have wrapped
	s.mu.Unlock()

	type result struct {
		r   *dns.Msg
		err error
	}
	done := make(chan result, 1)
	go func() {
		m2 := new(dns.Msg)
		m2.SetQuestion("a.example.", dns.TypeA)
		r, err := s.exchange(m2, time.Now().Add(2*time.Second))
		done <- result{r, err}
	}()
	q2 := <-ps.queries
	if q2.Id == q1.Id {
		t.Fatalf("timed-out ID %d given to the next query", q1.Id)
	}
	ps.answer(t, q1, dns.RcodeNameError) // late
	ps.answer(t, q2, dns.RcodeSuccess)
	res := <-done
	if res.err != nil || res.r.Rcode != dns.RcodeSuccess {
		t.Fatalf("second query: %v rcode %v, want its own answer",
			res.err, res.r)
	}
	s.mu.Lock()
	_, held := s.pending[q1.Id]
	late := s.late
	s.mu.Unlock()
	if held || late != 0 {
		t.Errorf("late answer came: ID held %v, %d late, want freed",
			held, late)
	}
}

// A connection that holds lateLimit IDs for answers that never came
// is replaced, and closed once its queries in flight have had their
// time.
func TestWornSessionIsReplaced(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for the query timeout")
	}
	srv := newStreamServer(t, 0)
	srv.single = true
	ep := tcpEndpoint(t, srv.ln.Addr().String(), 1)
	m := new(dns.Msg)
	m.SetQuestion("a.example.", dns.TypeA)
	if _, err := ep.exchange(m); err != nil {
		t.Fatal(err)
	}
	r := ep.conns[0].(*streamConduit).r
	r.mu.Lock()
	old := r.cur
	r.mu.Unlock()
	old.mu.Lock()
	old.late = lateLimit
	old.mu.Unlock()

	if _, err := ep.exchange(m); err != nil {
		t.Fatal(err)
	}
	if srv.conns.Load() != 2 || ep.st.reconnects.Load() != 1 {
		t.Errorf("%d connections, %d reconnects; want 2 and 1",
			srv.conns.Load(), ep.st.reconnects.Load())
	}
	if old.isDead() {
		t.Error("worn connection closed under its queries in flight")
	}
	time.Sleep(queryTimeout + 200*time.Millisecond)
	if !old.isDead() {
		t.Error("worn connection not closed")
	}
}

func TestDoHHost(t *testing.T) {
	for _, c := range []struct {
		host string
		port int
		want string
	}{
		{"", 443, ""},
		{"", 8443, ""},
		{"dns.example", 443, "dns.example"},
		{"dns.example", 8443, "dns.example:8443"},
		{"192.0.2.1", 443, "192.0.2.1"},
		{"2001:db8::1", 443, "[2001:db8::1]"},
		{"2001:db8::1", 8443, "[2001:db8::1]:8443"},
	} {
		if got := dohHost(c.host, c.port); got != c.want {
			t.Errorf("dohHost(%q, %d) = %q, want %q",
				c.host, c.port, got, c.want)
		}
	}
}

// DoH to an IPv6 address with the address as Host: the peer sees a
// bracketed authority, and answers.
func TestDoHOverIPv6WithAddressHost(t *testing.T) {
	ln, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		t.Skipf("no IPv6 loopback: %v", err)
	}
	var host atomic.Value
	srv := httptest.NewUnstartedServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			host.Store(r.Host + " " + r.Proto)
			b, _ := io.ReadAll(r.Body)
			m := new(dns.Msg)
			if err := m.Unpack(b); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			out, _ := new(dns.Msg).SetReply(m).Pack()
			w.Header().Set("Content-Type", "application/dns-message")
			w.Write(out)
		}))
	srv.Listener.Close()
	srv.Listener = ln
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	ep := newEndpoint(endpointConfig{kind: kindDoH, ip: net.ParseIP("::1"),
		port: port, host: "::1", httpHost: "::1", conns: 1}, &epStats{})
	defer ep.close()
	m := new(dns.Msg)
	m.SetQuestion("a.example.", dns.TypeA)
	if _, err := ep.exchange(m); err != nil {
		t.Fatalf("DoH to [::1]: %v", err)
	}
	want := fmt.Sprintf("[::1]:%d HTTP/2.0", port)
	if got, _ := host.Load().(string); got != want {
		t.Errorf("server saw %q, want %q", got, want)
	}
}

// A refused DoH connect backs off too: it used to be tried again by
// every query, and net/http gave it no backoff of its own.
func TestDoHDialBackoff(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close() // nothing listens there now
	ep := newEndpoint(endpointConfig{kind: kindDoH,
		ip: net.ParseIP("127.0.0.1"), port: port, host: "127.0.0.1",
		conns: 1}, &epStats{})
	defer ep.close()
	m := new(dns.Msg)
	m.SetQuestion("a.example.", dns.TypeA)
	if _, err := ep.exchange(m); err == nil || errors.Is(err, errBackoff) {
		t.Fatalf("first query: %v, want a refused connect", err)
	}
	start := time.Now()
	_, err := ep.exchange(m)
	if !errors.Is(err, errBackoff) || time.Since(start) > 50*time.Millisecond {
		t.Errorf("second query: %v after %v, want an at-once backoff "+
			"error", err, time.Since(start))
	}
}

// --ca-file: with --tls-verify, a DoH endpoint whose certificate only
// that CA vouches for answers; without the file it is refused.
func TestCAFileIsTrustedByTLSVerify(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			m := new(dns.Msg)
			if err := m.Unpack(b); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			out, _ := new(dns.Msg).SetReply(m).Pack()
			w.Header().Set("Content-Type", "application/dns-message")
			w.Write(out)
		}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	addr := srv.Listener.Addr().(*net.TCPAddr)

	path := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o644); err != nil {
		t.Fatal(err)
	}
	roots, err := loadRoots(path)
	if err != nil || roots == nil {
		t.Fatalf("loadRoots: %v, %v", roots, err)
	}
	for _, c := range []struct {
		roots *x509.CertPool
		ok    bool
	}{{roots, true}, {nil, false}} {
		ep := newEndpoint(endpointConfig{kind: kindDoH, ip: addr.IP,
			port: addr.Port, host: "127.0.0.1", verify: true,
			roots: c.roots, conns: 1}, &epStats{})
		m := new(dns.Msg)
		m.SetQuestion("a.example.", dns.TypeA)
		_, err := ep.exchange(m)
		ep.close()
		if (err == nil) != c.ok {
			t.Errorf("roots %v: %v, want ok %v", c.roots != nil, err, c.ok)
		}
	}
}

// --ca-file "" is the system's roots; a file with no PEM certificate,
// or none at all, is an error.
func TestLoadRoots(t *testing.T) {
	if p, err := loadRoots(""); p != nil || err != nil {
		t.Errorf(`loadRoots(""): %v, %v`, p, err)
	}
	junk := filepath.Join(t.TempDir(), "junk.pem")
	os.WriteFile(junk, []byte("not a certificate\n"), 0o644)
	for _, path := range []string{junk, junk + ".missing"} {
		if _, err := loadRoots(path); err == nil {
			t.Errorf("loadRoots(%s): no error", path)
		}
	}
}

// A reconfigure carries --ca-file as an absolute path, so that a
// server in another directory reads the same file.
func TestReconfigureCarriesCAFile(t *testing.T) {
	saved := caFile
	defer func() { caFile = saved }()
	caFile = "ca.pem"
	c := reconfigCommand(nil)
	if !filepath.IsAbs(c.CAFile) || filepath.Base(c.CAFile) != "ca.pem" {
		t.Errorf("CAFile %q, want an absolute path to ca.pem", c.CAFile)
	}
	caFile = ""
	if c := reconfigCommand(nil); c.CAFile != "" {
		t.Errorf("CAFile %q for no --ca-file", c.CAFile)
	}
}
