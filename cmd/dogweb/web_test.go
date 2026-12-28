/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/johanix/tdns/v2/core"
	"github.com/johanix/tdns/v2/dog/dogjson"
	"github.com/miekg/dns"
)

const site = "https://dog.example.net"

func testServer(t *testing.T, config string) (*server, *bytes.Buffer) {
	t.Helper()
	cfg, err := parseConfig([]byte("publicurl: " + site + "\ncontact: test\n" + config))
	if err != nil {
		t.Fatal(err)
	}
	var logged bytes.Buffer
	s := newServer(cfg, log.New(&logged, "", 0))
	s.resolver = func(core.AddrFamily) (string, error) { return "127.0.0.1", nil }
	return s, &logged
}

func post(ctx context.Context, s *server, command string, change func(*http.Request)) (int, dogjson.Response) {
	b, _ := json.Marshal(map[string]string{"command": command})
	r := httptest.NewRequestWithContext(ctx, "POST", "/query", bytes.NewReader(b))
	r.Header.Set("Origin", site)
	r.Header.Set("Content-Type", "application/json")
	if change != nil {
		change(r)
	}
	w := httptest.NewRecorder()
	s.handler().ServeHTTP(w, r)
	var resp dogjson.Response
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	return w.Code, resp
}

func answer(q *dns.Msg, rrs ...string) *dns.Msg {
	r := new(dns.Msg).SetReply(q)
	for _, s := range rrs {
		rr, err := dns.NewRR(s)
		if err != nil {
			panic(err)
		}
		r.Answer = append(r.Answer, rr)
	}
	return r
}

// dnsServer answers over UDP, on the port it returns.
func dnsServer(t *testing.T, h dns.HandlerFunc) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	srv := &dns.Server{PacketConn: pc, Handler: h, NotifyStartedFunc: func() { close(started) }}
	go func() { _ = srv.ActivateAndServe() }()
	<-started
	t.Cleanup(func() { _ = srv.Shutdown() })
	return strconv.Itoa(pc.LocalAddr().(*net.UDPAddr).Port)
}

func TestQuery(t *testing.T) {
	port := dnsServer(t, func(w dns.ResponseWriter, q *dns.Msg) {
		_ = w.WriteMsg(answer(q, `secret-name.example. 300 IN TXT "<script>alert(1)</script>"`))
	})
	s, logged := testServer(t, "privateaddresses: true\nports: [ "+port+" ]\n")
	code, resp := post(t.Context(), s, "dog @127.0.0.1:"+port+" secret-name.example TXT", nil)
	if code != 200 || resp.Error != "" || resp.Answer == nil || !strings.Contains(resp.Text, "<script>alert(1)</script>") {
		t.Fatalf("%d %+v", code, resp)
	}
	if l := logged.String(); strings.Contains(l, "secret-name") || !strings.Contains(l, "servers [127.0.0.1] transport Do53: ok") {
		t.Errorf("logged %q", l)
	}
}

// A server's address is refused over every transport and by every option that
// makes connections of its own, and nothing tells what the address was.
func TestSpecialAddressIsRefusedAndNotShown(t *testing.T) {
	s, _ := testServer(t, "limits: { burst: 100 }\n")
	for _, options := range []string{"", "+tcp", "+dot", "+doh", "+h3", "+doq", "+sigchase", "+sigchase +dot", "+discover", "+discover +tlsa", "+dot +showpin", "+doq +showpin", "+short", "-v"} {
		servers := []string{"127.0.0.2", "localhost", "[::1]", "[::ffff:127.0.0.2]"}
		if strings.Contains(options, "+tlsa") {
			servers = []string{"localhost"} // dog takes only a name with it
		}
		for _, server := range servers {
			line := "@" + server + " example.com " + options
			_, resp := post(t.Context(), s, line, nil)
			if resp.Error != errSpecial.Error() || resp.Text != "" || len(resp.Warnings) != 0 || resp.Discovery != nil {
				t.Errorf("%q: %+v", line, resp)
			}
		}
	}
}

func TestPort(t *testing.T) {
	s, _ := testServer(t, "privateaddresses: true\n")
	for line, port := range map[string]string{"@127.0.0.1:25 example.com": "25", "@127.0.0.1 -p 25 example.com +tcp": "25",
		"https://127.0.0.1:8443/ example.com": "8443", "@127.0.0.1:5353 +discover": "5353", "@127.0.0.1:5353 example.com +discover=dot": "5353"} {
		if _, resp := post(t.Context(), s, line, nil); resp.Error != "port "+port+" cannot be used here" {
			t.Errorf("%q: %+v", line, resp)
		}
	}
}

// A port that discovery finds is closed too, and that is what the page says,
// but only when the command failed because of it.
func TestPortFromDiscovery(t *testing.T) {
	port := dnsServer(t, func(w dns.ResponseWriter, q *dns.Msg) {
		r := answer(q, "example.com. 300 IN A 192.0.2.7")
		if q.Question[0].Qtype == dns.TypeSVCB {
			r = answer(q, "_dns.resolver.arpa. 300 IN SVCB 1 dns.example. alpn=dot port=5853 ipv4hint=127.0.0.1")
		}
		r.RecursionAvailable = true
		_ = w.WriteMsg(r)
	})
	s, _ := testServer(t, "privateaddresses: true\nports: [ "+port+" ]\n")
	for options, want := range map[string]string{"example.com +discover=dot": "port 5853 cannot be used here", "+discover": "", "example.com": ""} {
		if _, resp := post(t.Context(), s, "@127.0.0.1:"+port+" "+options, nil); resp.Error != want {
			t.Errorf("%q: error %q, want %q: %+v", options, resp.Error, want, resp)
		}
	}
}

func TestRefusedRequests(t *testing.T) {
	s, _ := testServer(t, "limits: { burst: 100 }\n")
	for name, tc := range map[string]struct {
		change func(*http.Request)
		want   int
	}{
		"another site": {func(r *http.Request) { r.Header.Set("Origin", "https://evil.example") }, 403},
		"no origin":    {func(r *http.Request) { r.Header.Del("Origin") }, 403},
		"a form":       {func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") }, 415},
		"too long":     {func(r *http.Request) { r.Body = io.NopCloser(strings.NewReader(strings.Repeat("a", maxBody+1))) }, 400},
		"not JSON":     {func(r *http.Request) { r.Body = io.NopCloser(strings.NewReader("example.com")) }, 400},
		"GET":          {func(r *http.Request) { r.Method = "GET" }, 405},
		"an option":    {nil, 400},
	} {
		if code, _ := post(t.Context(), s, "example.com +opcode=UPDATE", tc.change); code != tc.want {
			t.Errorf("%s: %d, want %d", name, code, tc.want)
		}
	}
}

func TestLimits(t *testing.T) {
	asked := make(chan struct{}, 10)
	port := dnsServer(t, func(dns.ResponseWriter, *dns.Msg) { asked <- struct{}{} })
	s, _ := testServer(t, "privateaddresses: true\nports: [ "+port+" ]\nlimits: { running: 1, total: 2 }\n")
	from := func(addr string) func(*http.Request) {
		return func(r *http.Request) { r.RemoteAddr = addr + ":1234" }
	}
	ctx, cancel := context.WithCancel(t.Context())
	line := "@127.0.0.1:" + port + " example.com"
	done := make(chan dogjson.Response, 2)
	for _, client := range []string{"192.0.2.1", "192.0.2.2"} {
		go func() {
			_, resp := post(ctx, s, line, from(client))
			done <- resp
		}()
		<-asked
	}
	if code, _ := post(t.Context(), s, line, from("192.0.2.1")); code != 429 {
		t.Errorf("a client's second command at once: %d", code)
	}
	if code, _ := post(t.Context(), s, line, from("192.0.2.3")); code != 503 {
		t.Errorf("a third command at once: %d", code)
	}
	cancel()
	for range 2 {
		select {
		case resp := <-done:
			if !resp.Cancelled {
				t.Errorf("cancelled: %+v", resp)
			}
		case <-time.After(time.Second):
			t.Fatal("a cancelled command goes on")
		}
	}
}

func TestTimeLimit(t *testing.T) {
	port := dnsServer(t, func(dns.ResponseWriter, *dns.Msg) {})
	s, _ := testServer(t, "privateaddresses: true\nports: [ "+port+" ]\nlimits: { seconds: 1 }\n")
	start := time.Now()
	_, resp := post(t.Context(), s, "@127.0.0.1:"+port+" example.com +time=5 +tries=3", nil)
	if !strings.Contains(resp.Error, "stopped after 1 seconds") || time.Since(start) > 3*time.Second {
		t.Errorf("after %v: %+v", time.Since(start), resp)
	}
}

func TestDoHRunsLeaveNothingBehind(t *testing.T) {
	doh := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if r.Method == "GET" {
			b, _ = base64.RawURLEncoding.DecodeString(r.URL.Query().Get("dns"))
		}
		q := new(dns.Msg)
		if err := q.Unpack(b); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		out, _ := answer(q, "example.com. 300 IN A 192.0.2.7").Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(out)
	}))
	doh.EnableHTTP2 = true
	doh.StartTLS()
	defer doh.Close()
	_, port, _ := net.SplitHostPort(doh.Listener.Addr().String())
	s, _ := testServer(t, "privateaddresses: true\nports: [ "+port+" ]\nlimits: { burst: 100, perserver: 100 }\n")
	before := runtime.NumGoroutine()
	for range 20 {
		if _, resp := post(t.Context(), s, "https://127.0.0.1:"+port+"/dns-query example.com", nil); resp.Answer == nil {
			t.Fatalf("%+v", resp)
		}
	}
	for end := time.Now().Add(3 * time.Second); runtime.NumGoroutine() > before+5; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%d goroutines before, %d after 20 runs", before, runtime.NumGoroutine())
		}
	}
}

func TestClient(t *testing.T) {
	s, _ := testServer(t, "trustedproxies: [ 127.0.0.1, \"::1\" ]\n")
	for _, tc := range []struct{ remote, forwarded, want string }{
		{"192.0.2.1:1", "", "192.0.2.1"},
		{"192.0.2.1:1", "198.51.100.1", "192.0.2.1"}, // not from a proxy of ours
		{"127.0.0.1:1", "198.51.100.1", "198.51.100.1"},
		{"[::1]:1", "2001:db8::1", "2001:db8::1"},
		{"127.0.0.1:1", "10.0.0.1, 198.51.100.1", "198.51.100.1"}, // the first one is the client's own
		{"127.0.0.1:1", "198.51.100.1, 127.0.0.1", "198.51.100.1"},
		{"127.0.0.1:1", "junk", "127.0.0.1"},
		{"127.0.0.1:1", "", "127.0.0.1"},
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = tc.remote
		if tc.forwarded != "" {
			r.Header.Set("X-Forwarded-For", tc.forwarded)
		}
		if got := s.client(r); got.String() != tc.want {
			t.Errorf("%s, forwarded %q: %s, want %s", tc.remote, tc.forwarded, got, tc.want)
		}
	}
}

func TestPage(t *testing.T) {
	s, _ := testServer(t, "")
	for path, want := range map[string]string{"/": "The name you ask for is not logged", "/dogweb.js": "textContent", "/dogweb.css": "body"} {
		w := httptest.NewRecorder()
		s.handler().ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != 200 || !strings.Contains(w.Body.String(), want) || w.Header().Get("Content-Security-Policy") == "" {
			t.Errorf("%s: %d %.80s", path, w.Code, w.Body.String())
		}
	}
}

func TestConfig(t *testing.T) {
	for name, tc := range map[string]struct {
		text string
		ok   bool
	}{
		"minimal":          {"publicurl: https://dog.example.net\ncontact: a", true},
		"no contact":       {"publicurl: https://dog.example.net", false},
		"no publicurl":     {"contact: a", false},
		"a path":           {"publicurl: https://example.net/dog\ncontact: a", false},
		"an unknown key":   {"publicurl: https://dog.example.net\ncontact: a\nprivateaddress: true", false},
		"a limit of zero":  {"publicurl: https://dog.example.net\ncontact: a\nlimits: { total: 0 }", false},
		"not an address":   {"publicurl: https://dog.example.net\ncontact: a\ntrustedproxies: [ localhost ]", false},
		"other limits":     {"publicurl: https://dog.example.net\ncontact: a\nlimits: { rate: 0.5 }", true},
		"a prefix is fine": {"publicurl: https://dog.example.net\ncontact: a\ntrustedproxies: [ 10.0.0.0/8 ]", true},
	} {
		if _, err := parseConfig([]byte(tc.text)); (err == nil) != tc.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := loadConfig("tdns-dogweb.sample.yaml"); err != nil {
		t.Errorf("the sample: %v", err)
	}
}
