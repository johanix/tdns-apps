package traffic

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
)

// dialTimeout bounds a connection set-up, the TLS or QUIC handshake
// included. It is longer than queryTimeout: a query gives up waiting
// for a connection after its own timeout, but the dial carries on, so
// that the queries after it find the connection up.
const dialTimeout = 5 * time.Second

// Backoff between failed dials of one connection.
const (
	minBackoff = 100 * time.Millisecond
	maxBackoff = 5 * time.Second
)

var (
	// errNoStream: the query got no stream (the peer's QUIC stream
	// limit) or no message ID (65536 in flight on one connection).
	// It was not sent, and counts as skipped, like the in-flight cap.
	errNoStream = errors.New("no stream free")
	errTimeout  = errors.New("timeout")
	errClosed   = errors.New("connection closed")
	errBackoff  = errors.New("connection down, retrying")
)

// endpoint is one transport to one address: where the queries of a
// target go when the round-robin over its transports picks this one.
type endpoint struct {
	kind     string
	addr     string         // ip:port
	host     string         // the target this endpoint belongs to
	sni      string         // TLS server name: a hostname, or the IP itself
	verify   bool           // verify the certificate against sni
	roots    *x509.CertPool // what verify trusts; nil: the system's roots
	dohURL   string         // the URL a DoH POST goes to
	httpHost string         // the Host for DoH, "" for the URL's
	conns    []conduit
	next     atomic.Uint64
	st       *epStats
}

// conduit is one connection, or for UDP one way of sending.
type conduit interface {
	exchange(m *dns.Msg, deadline time.Time) (*dns.Msg, error)
	close()
}

// label is how logs name the endpoint.
func (ep *endpoint) label() string {
	return ep.kind + " " + ep.addr
}

// exchange sends m over the next of the endpoint's connections and
// waits for the answer until queryTimeout has passed.
func (ep *endpoint) exchange(m *dns.Msg) (*dns.Msg, error) {
	if len(ep.conns) == 0 {
		return nil, errClosed
	}
	c := ep.conns[(ep.next.Add(1)-1)%uint64(len(ep.conns))]
	return c.exchange(m, time.Now().Add(queryTimeout))
}

func (ep *endpoint) close() {
	for _, c := range ep.conns {
		c.close()
	}
}

// endpointConfig is what an endpoint is built from.
type endpointConfig struct {
	kind     string
	ip       net.IP
	port     int
	host     string // target key, for counts and logs
	sni      string // "" means the IP
	verify   bool
	roots    *x509.CertPool // nil: the system's roots
	dohPath  string         // a path or URI template; POST expands it empty
	httpHost string         // name or address for the DoH Host; see dohHost
	conns    int
}

// newEndpoint sets up an endpoint, without connecting: connections are
// opened by the first query that needs them.
func newEndpoint(cfg endpointConfig, st *epStats) *endpoint {
	addr := net.JoinHostPort(cfg.ip.String(), fmt.Sprint(cfg.port))
	sni := cfg.sni
	if sni == "" {
		sni = cfg.ip.String()
	}
	ep := &endpoint{
		kind:     cfg.kind,
		addr:     addr,
		host:     cfg.host,
		sni:      sni,
		verify:   cfg.verify,
		roots:    cfg.roots,
		httpHost: dohHost(cfg.httpHost, cfg.port),
		st:       st,
	}
	n := max(cfg.conns, 1)
	if cfg.kind == kindUDP {
		n = 1 // a new socket per query anyway
	}
	for i := 0; i < n; i++ {
		switch cfg.kind {
		case kindUDP:
			ep.conns = append(ep.conns, &udpConduit{addr: addr,
				c: &dns.Client{Net: "udp", Timeout: queryTimeout}})
		case kindTCP, kindDoT:
			ep.conns = append(ep.conns, newStreamConduit(ep))
		case kindDoQ:
			ep.conns = append(ep.conns, newDoQConduit(ep))
		case kindDoH:
			ep.dohURL = "https://" + addr + expandDoHPath(cfg.dohPath)
			ep.conns = append(ep.conns, newDoHConduit(ep))
		}
	}
	return ep
}

// dohHost is the Host of a DoH request to host on port, as a URI
// authority: an IPv6 literal in brackets, and the port unless it is
// 443 (RFC 3986 section 3.2.2). A bare IPv6 address is no authority,
// and the peer may refuse it. "" stays "": the URL's own.
func dohHost(host string, port int) string {
	switch {
	case host == "":
		return ""
	case port != 443:
		return net.JoinHostPort(host, strconv.Itoa(port))
	case strings.Contains(host, ":"):
		return "[" + host + "]"
	}
	return host
}

// expandDoHPath expands a dohpath URI template (RFC 9461 section 5)
// for a POST, where the dns variable is undefined: every expression
// expands to nothing, so "/dns-query{?dns}" is "/dns-query".
func expandDoHPath(tmpl string) string {
	if tmpl == "" {
		tmpl = "/dns-query"
	}
	var b strings.Builder
	for {
		i := strings.IndexByte(tmpl, '{')
		if i < 0 {
			b.WriteString(tmpl)
			break
		}
		b.WriteString(tmpl[:i])
		j := strings.IndexByte(tmpl[i:], '}')
		if j < 0 {
			break // unterminated: drop the rest
		}
		tmpl = tmpl[i+j+1:]
	}
	p := b.String()
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return p
}

// tlsConfig is the client TLS config for ep: no verification unless
// --tls-verify, since load usually goes to servers by IP; then
// against --ca-file, or the system's roots.
func tlsConfig(ep *endpoint, alpn ...string) *tls.Config {
	return &tls.Config{
		ServerName:         ep.sni,
		InsecureSkipVerify: !ep.verify,
		RootCAs:            ep.roots,
		NextProtos:         alpn,
		MinVersion:         tls.VersionTLS12,
	}
}

// udpConduit sends each query from a new socket, as a stub would.
type udpConduit struct {
	addr string
	c    *dns.Client
}

func (u *udpConduit) exchange(m *dns.Msg, _ time.Time) (*dns.Msg, error) {
	r, _, err := u.c.Exchange(m, u.addr)
	return r, err
}

func (u *udpConduit) close() {}

// redialer keeps one connection of type C up: the first query that
// finds it down dials it, the queries that come meanwhile wait for
// that dial (up to their own deadline), and failed dials back off.
type redialer[C any] struct {
	ep    *endpoint
	dial  func() (C, error)
	alive func(C) bool
	drop  func(C)

	mu       sync.Mutex
	cur      C
	have     bool
	dialing  chan struct{} // closed when the dial in progress ends
	backoff  time.Duration
	nextDial time.Time
	lastErr  error // of the last dial, nil if it worked
	dials    int   // successful ones
	closed   bool
}

func (r *redialer[C]) get(deadline time.Time) (C, error) {
	var zero C
	for {
		r.mu.Lock()
		if r.closed {
			r.mu.Unlock()
			return zero, errClosed
		}
		if r.have && r.alive(r.cur) {
			c := r.cur
			r.mu.Unlock()
			return c, nil
		}
		if r.have {
			r.drop(r.cur)
			r.cur, r.have = zero, false
		}
		if r.dialing == nil {
			if time.Now().Before(r.nextDial) {
				err := r.lastErr
				r.mu.Unlock()
				return zero, fmt.Errorf("%w: %v", errBackoff, err)
			}
			r.dialing = make(chan struct{})
			go r.redial(r.dialing)
		}
		ch := r.dialing
		r.mu.Unlock()

		t := time.NewTimer(time.Until(deadline))
		select {
		case <-ch:
			t.Stop()
		case <-t.C:
			return zero, errTimeout
		}
		r.mu.Lock()
		err := r.lastErr
		r.mu.Unlock()
		if err != nil {
			return zero, fmt.Errorf("dial: %w", err)
		}
	}
}

func (r *redialer[C]) redial(done chan struct{}) {
	c, err := r.dial()
	r.mu.Lock()
	defer r.mu.Unlock()
	defer close(done)
	r.dialing = nil
	r.lastErr = err
	if err != nil {
		r.backoff = min(max(2*r.backoff, minBackoff), maxBackoff)
		r.nextDial = time.Now().Add(r.backoff)
		return
	}
	if r.closed {
		r.drop(c)
		return
	}
	r.backoff = 0
	r.cur, r.have = c, true
	r.dials++
	if r.dials > 1 {
		r.ep.st.reconnects.Add(1)
	}
}

func (r *redialer[C]) close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.closed = true
	if r.have {
		r.drop(r.cur)
		var zero C
		r.cur, r.have = zero, false
	}
}

// streamConduit is a kept-open TCP or DoT connection with the queries
// pipelined over it and the answers matched by message ID (RFC 7766).
type streamConduit struct {
	r *redialer[*streamSession]
}

func newStreamConduit(ep *endpoint) *streamConduit {
	dial := func() (*streamSession, error) {
		d := &net.Dialer{Timeout: dialTimeout}
		var conn net.Conn
		var err error
		if ep.kind == kindDoT {
			conn, err = (&tls.Dialer{NetDialer: d,
				Config: tlsConfig(ep, "dot")}).Dial("tcp", ep.addr)
		} else {
			conn, err = d.Dial("tcp", ep.addr)
		}
		if err != nil {
			return nil, err
		}
		return newStreamSession(conn), nil
	}
	return &streamConduit{r: &redialer[*streamSession]{
		ep:    ep,
		dial:  dial,
		alive: func(s *streamSession) bool { return !s.isDead() && !s.worn() },
		drop:  (*streamSession).retire,
	}}
}

func (c *streamConduit) exchange(m *dns.Msg, deadline time.Time) (*dns.Msg, error) {
	s, err := c.r.get(deadline)
	if err != nil {
		return nil, err
	}
	return s.exchange(m, deadline)
}

func (c *streamConduit) close() { c.r.close() }

// streamSession is one open stream connection.
type streamSession struct {
	conn net.Conn
	wmu  sync.Mutex // one writer at a time

	mu      sync.Mutex
	pending map[uint16]*pendingQuery
	nextID  uint16
	late    int // pending queries that timed out
	dead    bool
	err     error
}

// pendingQuery holds a message ID. A query that times out keeps it:
// its answer may still come, and the generator asks the same question
// over and over, so once the IDs had wrapped a late answer would pass
// for the answer to a later query that was given the same ID.
type pendingQuery struct {
	q    dns.Question
	ch   chan *dns.Msg // buffered; nil sent when the session dies
	late bool          // timed out: the ID is held until its answer
}

// lateLimit is how many timed-out queries a session holds IDs for
// before it is replaced by a new connection: half the ID space, so
// a query always finds a free ID.
const lateLimit = 1 << 15

func newStreamSession(conn net.Conn) *streamSession {
	s := &streamSession{conn: conn, pending: map[uint16]*pendingQuery{}}
	go s.read()
	return s
}

func (s *streamSession) isDead() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.dead
}

// worn reports whether the session holds lateLimit IDs for answers
// that may never come, and should be replaced.
func (s *streamSession) worn() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.late >= lateLimit
}

// retire closes a session that is no longer used. A worn one may
// still have queries in flight, so it is closed when they have had
// their time; any other at once.
func (s *streamSession) retire() {
	if s.isDead() {
		return
	}
	if s.worn() {
		log.Printf("%s: %d queries unanswered: new connection",
			s.conn.RemoteAddr(), lateLimit)
		time.AfterFunc(queryTimeout, func() { s.kill(errClosed) })
		return
	}
	s.kill(errClosed)
}

// kill fails every pending query and closes the connection.
func (s *streamSession) kill(err error) {
	s.mu.Lock()
	if s.dead {
		s.mu.Unlock()
		return
	}
	s.dead, s.err = true, err
	for id, p := range s.pending {
		p.ch <- nil
		delete(s.pending, id)
	}
	s.mu.Unlock()
	s.conn.Close()
}

func (s *streamSession) read() {
	var l [2]byte
	for {
		if _, err := io.ReadFull(s.conn, l[:]); err != nil {
			s.kill(err)
			return
		}
		buf := make([]byte, binary.BigEndian.Uint16(l[:]))
		if _, err := io.ReadFull(s.conn, buf); err != nil {
			s.kill(err)
			return
		}
		r := new(dns.Msg)
		if err := r.Unpack(buf); err != nil {
			continue // not ours to match; its query times out
		}
		s.mu.Lock()
		if p := s.pending[r.Id]; p != nil && sameQuestion(p.q, r) {
			delete(s.pending, r.Id)
			if p.late {
				// Its query was counted as a timeout: the
				// answer is dropped, and the ID is free.
				s.late--
			} else {
				p.ch <- r
			}
		}
		s.mu.Unlock()
	}
}

func sameQuestion(q dns.Question, r *dns.Msg) bool {
	return len(r.Question) == 1 && r.Question[0].Qtype == q.Qtype &&
		strings.EqualFold(r.Question[0].Name, q.Name)
}

func (s *streamSession) exchange(m *dns.Msg, deadline time.Time) (*dns.Msg, error) {
	p := &pendingQuery{q: m.Question[0], ch: make(chan *dns.Msg, 1)}
	s.mu.Lock()
	if s.dead {
		s.mu.Unlock()
		return nil, errClosed
	}
	id, ok := s.freeID()
	if !ok {
		s.mu.Unlock()
		return nil, errNoStream
	}
	s.pending[id] = p
	s.mu.Unlock()

	m.Id = id
	b, err := m.Pack()
	if err != nil {
		s.forget(id)
		return nil, err
	}
	w := make([]byte, 2+len(b))
	binary.BigEndian.PutUint16(w, uint16(len(b)))
	copy(w[2:], b)
	s.wmu.Lock()
	s.conn.SetWriteDeadline(deadline)
	_, err = s.conn.Write(w)
	s.wmu.Unlock()
	if err != nil {
		s.kill(err)
		return nil, err
	}

	t := time.NewTimer(time.Until(deadline))
	defer t.Stop()
	select {
	case r := <-p.ch:
		if r == nil {
			return nil, fmt.Errorf("connection lost: %v", s.deathCause())
		}
		return r, nil
	case <-t.C:
		s.expire(id, p)
		return nil, errTimeout
	}
}

// expire marks p, the query that holds id, as timed out. It keeps the
// ID until the answer comes or the session ends.
func (s *streamSession) expire(id uint16, p *pendingQuery) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pending[id] == p && !p.late {
		p.late = true
		s.late++
	}
}

func (s *streamSession) deathCause() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.err
}

// freeID returns a message ID not in flight on this session, nor held
// for a late answer. The caller holds s.mu.
func (s *streamSession) freeID() (uint16, bool) {
	for i := 0; i < 1<<16; i++ {
		s.nextID++
		if _, busy := s.pending[s.nextID]; !busy {
			return s.nextID, true
		}
	}
	return 0, false
}

func (s *streamSession) forget(id uint16) {
	s.mu.Lock()
	delete(s.pending, id)
	s.mu.Unlock()
}

// doqConduit is one QUIC connection, with a new bidirectional stream
// for each query (RFC 9250).
type doqConduit struct {
	r *redialer[*quic.Conn]
}

func newDoQConduit(ep *endpoint) *doqConduit {
	dial := func() (*quic.Conn, error) {
		ctx, cancel := context.WithTimeout(context.Background(), dialTimeout)
		defer cancel()
		return quic.DialAddr(ctx, ep.addr, tlsConfig(ep, "doq"),
			&quic.Config{
				HandshakeIdleTimeout: dialTimeout,
				MaxIdleTimeout:       30 * time.Second,
				KeepAlivePeriod:      10 * time.Second,
			})
	}
	return &doqConduit{r: &redialer[*quic.Conn]{
		ep:    ep,
		dial:  dial,
		alive: func(c *quic.Conn) bool { return c.Context().Err() == nil },
		// DOQ_NO_ERROR (RFC 9250 section 4.3).
		drop: func(c *quic.Conn) { c.CloseWithError(0, "") },
	}}
}

func (c *doqConduit) exchange(m *dns.Msg, deadline time.Time) (*dns.Msg, error) {
	conn, err := c.r.get(deadline)
	if err != nil {
		return nil, err
	}
	// OpenStream does not wait: at the peer's stream limit the
	// query is skipped, rather than hold up the queries behind it.
	st, err := conn.OpenStream()
	if err != nil {
		if isStreamLimit(err) {
			return nil, errNoStream
		}
		return nil, err
	}
	st.SetDeadline(deadline)
	m.Id = 0 // RFC 9250 section 4.2.1
	b, err := m.Pack()
	if err != nil {
		st.CancelWrite(0)
		return nil, err
	}
	w := make([]byte, 2+len(b))
	binary.BigEndian.PutUint16(w, uint16(len(b)))
	copy(w[2:], b)
	if _, err := st.Write(w); err != nil {
		st.CancelRead(0)
		return nil, err
	}
	st.Close() // FIN: no more from us on this stream
	var l [2]byte
	if _, err := io.ReadFull(st, l[:]); err != nil {
		st.CancelRead(0)
		return nil, streamErr(err)
	}
	buf := make([]byte, binary.BigEndian.Uint16(l[:]))
	if _, err := io.ReadFull(st, buf); err != nil {
		st.CancelRead(0)
		return nil, streamErr(err)
	}
	r := new(dns.Msg)
	if err := r.Unpack(buf); err != nil {
		return nil, err
	}
	return r, nil
}

// isStreamLimit reports whether OpenStream failed at the peer's
// stream limit. quic-go returns a *StreamLimitReachedError, but
// documents the type: take either.
func isStreamLimit(err error) bool {
	var p *quic.StreamLimitReachedError
	var v quic.StreamLimitReachedError
	return errors.As(err, &p) || errors.As(err, &v)
}

func streamErr(err error) error {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return errTimeout
	}
	return err
}

func (c *doqConduit) close() { c.r.close() }

// dohConduit is one HTTP/2 connection with keep-alive: its own
// transport, allowed a single connection to the host, so --conns
// counts connections and not transports. net/http opens it again
// when it is lost; failed connects back off as for the other
// transports, so a server that is down is not asked at every query.
type dohConduit struct {
	ep     *endpoint
	client *http.Client
	tr     *http.Transport
	dials  atomic.Int64

	mu       sync.Mutex
	backoff  time.Duration
	nextDial time.Time
	lastErr  error
}

func newDoHConduit(ep *endpoint) *dohConduit {
	c := &dohConduit{ep: ep}
	d := &net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second}
	c.tr = &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if err := c.held(); err != nil {
				return nil, err
			}
			conn, err := d.DialContext(ctx, network, addr)
			c.dialed(err)
			if err != nil {
				return nil, err
			}
			if c.dials.Add(1) > 1 {
				ep.st.reconnects.Add(1)
			}
			return conn, nil
		},
		TLSClientConfig:     tlsConfig(ep),
		ForceAttemptHTTP2:   true,
		MaxConnsPerHost:     1,
		MaxIdleConnsPerHost: 1,
		IdleConnTimeout:     90 * time.Second,
		TLSHandshakeTimeout: dialTimeout,
	}
	c.client = &http.Client{Transport: c.tr}
	return c
}

func (c *dohConduit) exchange(m *dns.Msg, deadline time.Time) (*dns.Msg, error) {
	m.Id = 0 // RFC 8484 section 4.1
	b, err := m.Pack()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		c.ep.dohURL, bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	if c.ep.httpHost != "" {
		req.Host = c.ep.httpHost
	}
	resp, err := c.client.Do(req)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, errTimeout
		}
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 65535))
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, errTimeout
		}
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("http %d", resp.StatusCode)
	}
	r := new(dns.Msg)
	if err := r.Unpack(body); err != nil {
		return nil, err
	}
	return r, nil
}

// held returns errBackoff while a failed connect backs off.
func (c *dohConduit) held() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if time.Now().Before(c.nextDial) {
		return fmt.Errorf("%w: %v", errBackoff, c.lastErr)
	}
	return nil
}

// dialed notes how a connect went: a failure doubles the backoff,
// from minBackoff to maxBackoff, and a success clears it.
func (c *dohConduit) dialed(err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.lastErr = err
	if err != nil {
		c.backoff = min(max(2*c.backoff, minBackoff), maxBackoff)
		c.nextDial = time.Now().Add(c.backoff)
		return
	}
	c.backoff = 0
}

func (c *dohConduit) close() { c.tr.CloseIdleConnections() }

// logEndpoints logs where queries will go, one line per endpoint.
func logEndpoints(targets []*target) {
	for _, t := range targets {
		for _, ep := range t.eps {
			extra := ""
			if ep.kind != kindUDP {
				extra = fmt.Sprintf(", %d conns", len(ep.conns))
			}
			if ep.kind == kindDoH {
				extra += ", " + ep.dohURL
			}
			log.Printf("endpoint: %s (target %s%s)", ep.label(), t.key, extra)
		}
	}
}
