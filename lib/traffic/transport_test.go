/*
 * Pins --transport parsing, the port precedence, the DoH path, and
 * the kept-open stream connection: pipelined, matched by ID, one
 * connection for many queries, and redialed when the server hangs up.
 */

package traffic

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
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
		{"", []transportSpec{{kindUDP, 0}}, false},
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
	for _, bad := range []string{"quic", "dot:0", "dot:70000", "udp:x",
		"udp,,tcp", "discover,udp", "discover:53", "h3"} {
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
		if len(held) == 2 {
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
