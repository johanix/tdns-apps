package main

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	tdns "github.com/johanix/tdns/v2"
)

// TestResolveFromAuthConfigWithoutAKeyUsesTheSocket: a server config with no
// apikey is reached over the socket its apiserver.socket names, and the
// result names the config it came from, so every request can say which
// daemon it is meant for. addresses and certfile are still there, as they are
// on a server that also takes certificate clients over TCP; they must not
// pull this onto the API key path.
func TestResolveFromAuthConfigWithoutAKeyUsesTheSocket(t *testing.T) {
	p := write(t, "tdns-auth.yaml", `
apiserver:
   addresses:  [ "127.0.0.1:8989" ]
   socket:     /var/run/tdns/example.sock
   certfile:   /etc/tdns/certs/server.crt
   keyfile:    /etc/tdns/certs/server.key
zones:
   - name: example.
`)
	s, origin, err := ResolveApiServer(&Config{}, ApiOptions{AuthFile: p})
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if s.BaseUrl != "unix:///var/run/tdns/example.sock" {
		t.Errorf("baseurl = %q, want the socket", s.BaseUrl)
	}
	if s.ApiKey != "" || s.RootCAFile != "" {
		t.Errorf("a socket connection takes no key and no CA, got %+v", s)
	}
	if s.ConfigFile != p {
		t.Errorf("configfile = %q, want %q", s.ConfigFile, p)
	}
	if !strings.Contains(origin, "derived from") {
		t.Errorf("origin should say it was derived, got %q", origin)
	}
}

// TestResolveFromAuthConfigWithAKeyKeepsTheKeyPath: the apikey decides. A
// config that has one still gets the API key connection over TCP, even when
// it names a socket too: a server that predates the socket ignores the key it
// does not know, and needs the key it does.
func TestResolveFromAuthConfigWithAKeyKeepsTheKeyPath(t *testing.T) {
	p := write(t, "tdns-auth.yaml", `
apiserver:
   addresses:  [ "127.0.0.1:8989" ]
   apikey:     the-key
   socket:     /var/run/tdns/example.sock
   certfile:   /etc/tdns/certs/server.crt
`)
	s, _, err := ResolveApiServer(&Config{}, ApiOptions{AuthFile: p})
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if s.BaseUrl != "https://127.0.0.1:8989/api/v1" || s.ApiKey != "the-key" {
		t.Errorf("with an apikey the connection is the API key one, got %+v", s)
	}
	if s.ConfigFile != "" {
		t.Errorf("configfile is for socket connections only, got %q", s.ConfigFile)
	}
}

// TestResolveSocketRefusals: with no apikey the socket is the only way in, so
// a config that does not name a usable one is refused, saying what is wrong.
// The default socket name is NOT worked out: that is the daemon's rule.
func TestResolveSocketRefusals(t *testing.T) {
	cases := []struct {
		name string
		body string
		want string
	}{
		{"no socket", "apiserver:\n   addresses: [ \"127.0.0.1:8989\" ]\n",
			"apiserver.socket is not set"},
		// No addresses either: the complaint is still the socket, which is
		// what a server without keys is reached through.
		{"nothing at all", "apiserver:\n   certfile: /etc/tdns/certs/server.crt\n",
			"apiserver.socket is not set"},
		{"socket off", "apiserver:\n   socket: none\n", `"none"`},
		{"socket off, any case", "apiserver:\n   socket: None\n", `"none"`},
		{"relative", "apiserver:\n   socket: run/tdns.sock\n", "not an absolute path"},
		{"too long", "apiserver:\n   socket: /" + strings.Repeat("s", maxSocketPathLen) + "\n",
			"serves no socket on a path longer"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := write(t, "tdns-auth.yaml", tc.body)
			_, _, err := ResolveApiServer(&Config{}, ApiOptions{AuthFile: p})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want an error containing %q, got %v", tc.want, err)
			}
			if !strings.Contains(err.Error(), p) {
				t.Errorf("the error should name the config, got %v", err)
			}
		})
	}
}

// fakeKeystore is a keystore API on a unix socket, enough for EnsureKeys and
// CollectDS: list and generate.
type fakeKeystore struct {
	sock string

	mu      sync.Mutex
	keys    map[string]tdns.DnssecKey
	headers []http.Header
	paths   []string
	// redirect, when set, sends every request on the keystore path on to
	// movedPath with a 307, as a plain redirect does: no body, no type.
	redirect bool
	// refuse, when set, answers every request with this plain-text status
	// and text, as the daemon's http.Error refusals do.
	refuse     int
	refuseText string
	// failGenerate, when set, answers generate with a JSON keystore error.
	failGenerate string
}

// shortTempDir is a directory for a socket. t.TempDir can be too long for a
// unix socket path on macOS, whose TMPDIR is deep.
func shortTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "zgs")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	if len(dir)+len("/auth.sock") > maxSocketPathLen {
		t.Skipf("temporary directory %s is too long for a unix socket", dir)
	}
	return dir
}

func startFakeKeystore(t *testing.T) *fakeKeystore {
	t.Helper()
	f := &fakeKeystore{
		sock: filepath.Join(shortTempDir(t), "auth.sock"),
		keys: map[string]tdns.DnssecKey{},
	}
	ln, err := net.Listen("unix", f.sock)
	if err != nil {
		t.Fatalf("listen on %s: %v", f.sock, err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/keystore", f.serve)
	mux.HandleFunc(movedPath, f.serve)
	srv := &http.Server{Handler: mux}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return f
}

// movedPath is where a redirecting fakeKeystore sends its requests.
const movedPath = "/api/v1/keystore-moved"

func (f *fakeKeystore) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.headers = append(f.headers, r.Header.Clone())
	f.paths = append(f.paths, r.URL.Path)
	if f.redirect && r.URL.Path != movedPath {
		http.Redirect(w, r, movedPath, http.StatusTemporaryRedirect)
		return
	}
	if f.refuse != 0 {
		http.Error(w, f.refuseText, f.refuse)
		return
	}
	var post tdns.KeystorePost
	if err := json.NewDecoder(r.Body).Decode(&post); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	resp := tdns.KeystoreResponse{}
	status := http.StatusOK
	switch {
	case post.Command == "dnssec-mgmt" && post.SubCommand == "list":
		resp.Dnskeys = f.keys
	case post.Command == "dnssec-mgmt" && post.SubCommand == "generate" && f.failGenerate != "":
		resp.Error, resp.ErrorMsg = true, f.failGenerate
		status = http.StatusBadRequest
	case post.Command == "dnssec-mgmt" && post.SubCommand == "generate":
		flags := uint16(256)
		if post.KeyType == "KSK" {
			flags = 257
		}
		k := &dns.DNSKEY{
			Hdr:       dns.RR_Header{Name: post.Zone, Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 3600},
			Flags:     flags,
			Protocol:  3,
			Algorithm: post.Algorithm,
		}
		if _, err := k.Generate(256); err != nil {
			resp.Error, resp.ErrorMsg = true, err.Error()
			break
		}
		f.keys[fmt.Sprintf("%s::%d", post.Zone, k.KeyTag())] = tdns.DnssecKey{
			State:     post.State,
			Keyid:     k.KeyTag(),
			Flags:     flags,
			Algorithm: dns.AlgorithmToString[post.Algorithm],
			Keystr:    k.String(),
		}
	default:
		resp.Error, resp.ErrorMsg = true, "unexpected command "+post.Command+" "+post.SubCommand
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(resp)
}

func (f *fakeKeystore) seen() []http.Header {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]http.Header(nil), f.headers...)
}

func (f *fakeKeystore) seenPaths() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.paths...)
}

// socketAuthConfig is a server config with no apikey whose socket is sock.
func socketAuthConfig(t *testing.T, sock string) string {
	return write(t, "tdns-auth.yaml", `
apiserver:
   addresses:  [ "127.0.0.1:8989" ]
   socket:     `+sock+`
   certfile:   /etc/tdns/certs/server.crt
`)
}

func socketKeyManager(t *testing.T, cfg string) *KeyManager {
	t.Helper()
	s, _, err := ResolveApiServer(&Config{}, ApiOptions{AuthFile: cfg})
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	km, err := NewKeyManager(s)
	if err != nil {
		t.Fatalf("key manager: %v", err)
	}
	return km
}

// TestKeyManagerOverTheSocket runs the two things this tool does with a
// keystore, creating keys and reading back the DS, over the socket. Every
// request carries the config file it was resolved from, and no credential.
func TestKeyManagerOverTheSocket(t *testing.T) {
	f := startFakeKeystore(t)
	cfg := socketAuthConfig(t, f.sock)
	km := socketKeyManager(t, cfg)
	if km.BaseUrl() != "unix://"+f.sock {
		t.Errorf("the keystore is reported as %q, want the socket", km.BaseUrl())
	}

	n, err := km.EnsureKeys("example.", "ED25519", "ED25519")
	if err != nil {
		t.Fatalf("ensure keys: %v", err)
	}
	if n != 2 {
		t.Errorf("created %d keys, want a KSK and a ZSK", n)
	}
	// Idempotent over the socket as over TCP.
	if n, err := km.EnsureKeys("example.", "ED25519", "ED25519"); err != nil || n != 0 {
		t.Errorf("a second run created %d keys (%v), want none", n, err)
	}

	ds, err := km.CollectDS("example.")
	if err != nil {
		t.Fatalf("collect DS: %v", err)
	}
	if len(ds) != 1 {
		t.Fatalf("got %d DS, want one for the one KSK: %v", len(ds), ds)
	}
	var ksk tdns.DnssecKey
	f.mu.Lock()
	for _, k := range f.keys {
		if k.Flags == 257 {
			ksk = k
		}
	}
	f.mu.Unlock()
	rr, err := dns.NewRR(ksk.Keystr)
	if err != nil {
		t.Fatal(err)
	}
	want := rr.(*dns.DNSKEY).ToDS(dns.SHA256)
	if !strings.HasSuffix(want.String(), ds[0]) {
		t.Errorf("DS %q is not the KSK's (%s)", ds[0], want)
	}

	headers := f.seen()
	if len(headers) == 0 {
		t.Fatal("the fake keystore saw no request")
	}
	for i, h := range headers {
		if got := h.Get(configFileHeader); got != cfg {
			t.Errorf("request %d: %s = %q, want %q", i, configFileHeader, got, cfg)
		}
		if h.Get("X-API-Key") != "" || h.Get("Authorization") != "" {
			t.Errorf("request %d carries a credential; the socket takes none: %v", i, h)
		}
	}
}

// TestSocketRefusalCarriesTheDaemonsText: a daemon refuses with plain text
// (a 412 when it runs another config than the one named). The error must say
// what the daemon said, not that the body was not JSON.
func TestSocketRefusalCarriesTheDaemonsText(t *testing.T) {
	f := startFakeKeystore(t)
	f.refuse = http.StatusPreconditionFailed
	f.refuseText = "this daemon runs /etc/other/tdns-auth.yaml,\nnot the one named"
	km := socketKeyManager(t, socketAuthConfig(t, f.sock))

	_, err := km.EnsureKeys("example.", "ED25519", "ED25519")
	if err == nil {
		t.Fatal("a refused request must be an error")
	}
	for _, want := range []string{"HTTP 412", "this daemon runs /etc/other/tdns-auth.yaml, not the one named", f.sock} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q should contain %q", err, want)
		}
	}
}

// TestSocketKeystoreErrorIsTheKeystores: a JSON answer is the keystore's own,
// whatever its status, and reaches the caller as the keystore said it.
func TestSocketKeystoreErrorIsTheKeystores(t *testing.T) {
	f := startFakeKeystore(t)
	f.failGenerate = "algorithm not supported here"
	km := socketKeyManager(t, socketAuthConfig(t, f.sock))

	_, err := km.EnsureKeys("example.", "ED25519", "ED25519")
	if err == nil || !strings.Contains(err.Error(), "algorithm not supported here") {
		t.Fatalf("want the keystore's error, got %v", err)
	}
	if strings.Contains(err.Error(), "refused the request") {
		t.Errorf("a JSON answer is not a refusal: %v", err)
	}
}

// TestSocketNobodyThere: no daemon on the socket is an error that names it.
func TestSocketNobodyThere(t *testing.T) {
	sock := filepath.Join(shortTempDir(t), "auth.sock")
	km := socketKeyManager(t, socketAuthConfig(t, sock))
	_, err := km.EnsureKeys("example.", "ED25519", "ED25519")
	if err == nil || !strings.Contains(err.Error(), sock) {
		t.Fatalf("want an error naming %s, got %v", sock, err)
	}
}

// TestConfiguredSocketEntry: an apiservers: entry may name a socket as tdns's
// client does, unix:///path. It names no server config, so its requests carry
// no config file header. A unix:// URL with a relative path is refused rather
// than dialled.
func TestConfiguredSocketEntry(t *testing.T) {
	f := startFakeKeystore(t)
	own := &Config{ApiServers: []ApiServerConf{{Name: "own", BaseUrl: "unix://" + f.sock}}}
	s, _, err := ResolveApiServer(own, ApiOptions{})
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	km, err := NewKeyManager(s)
	if err != nil {
		t.Fatalf("key manager: %v", err)
	}
	if _, err := km.EnsureKeys("example.", "ED25519", "ED25519"); err != nil {
		t.Fatalf("ensure keys: %v", err)
	}
	for i, h := range f.seen() {
		if got := h.Get(configFileHeader); got != "" {
			t.Errorf("request %d: %s = %q, want none", i, configFileHeader, got)
		}
	}

	if _, err := NewKeyManager(ApiServerConf{Name: "rel", BaseUrl: "unix://run/auth.sock"}); err == nil {
		t.Error("a unix:// URL with a relative path must be refused")
	}
}

// TestSocketRedirectIsFollowed: a redirect is not a refusal. The plain-text
// refusal handling must leave a 3xx to the client, which follows it, and the
// request it sends on still names the config.
func TestSocketRedirectIsFollowed(t *testing.T) {
	f := startFakeKeystore(t)
	f.redirect = true
	cfg := socketAuthConfig(t, f.sock)
	km := socketKeyManager(t, cfg)

	if _, err := km.EnsureKeys("example.", "ED25519", "ED25519"); err != nil {
		t.Fatalf("ensure keys through a redirect: %v", err)
	}
	var moved int
	for _, p := range f.seenPaths() {
		if p == movedPath {
			moved++
		}
	}
	if moved == 0 {
		t.Fatalf("no request reached %s: %v", movedPath, f.seenPaths())
	}
	for i, h := range f.seen() {
		if got := h.Get(configFileHeader); got != cfg {
			t.Errorf("request %d: %s = %q, want %q", i, configFileHeader, got, cfg)
		}
	}
}

// TestSocketDaemonThatNeverAnswers: a daemon that takes the connection and
// never answers is an error once the request times out, not a hang, and the
// error names the socket rather than the placeholder URL.
func TestSocketDaemonThatNeverAnswers(t *testing.T) {
	sock := filepath.Join(shortTempDir(t), "auth.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen on %s: %v", sock, err)
	}
	var mu sync.Mutex
	var held []net.Conn
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			held = append(held, c)
			mu.Unlock()
		}
	}()
	t.Cleanup(func() {
		ln.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range held {
			c.Close()
		}
	})

	old := socketRequestTimeout
	socketRequestTimeout = 200 * time.Millisecond
	t.Cleanup(func() { socketRequestTimeout = old })
	km := socketKeyManager(t, socketAuthConfig(t, sock))

	done := make(chan error, 1)
	go func() {
		_, err := km.EnsureKeys("example.", "ED25519", "ED25519")
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "no answer from the daemon on "+sock) {
			t.Fatalf("want a timeout that names the socket %s, got %v", sock, err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("a daemon that never answers held the request past its timeout")
	}
}

// TestSocketRelativeConfigPathIsSentAbsolute: --tdns-auth may be a relative
// path, but the daemon compares the header with its own config as a file, so
// what is sent must be absolute and name the same file.
func TestSocketRelativeConfigPathIsSentAbsolute(t *testing.T) {
	f := startFakeKeystore(t)
	dir := t.TempDir()
	body := "apiserver:\n   socket: " + f.sock + "\n"
	if err := os.WriteFile(filepath.Join(dir, "tdns-auth.yaml"), []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	km := socketKeyManager(t, "tdns-auth.yaml")

	if _, err := km.EnsureKeys("example.", "ED25519", "ED25519"); err != nil {
		t.Fatalf("ensure keys: %v", err)
	}
	want, err := os.Stat(filepath.Join(dir, "tdns-auth.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	headers := f.seen()
	if len(headers) == 0 {
		t.Fatal("the fake keystore saw no request")
	}
	for i, h := range headers {
		got := h.Get(configFileHeader)
		if !filepath.IsAbs(got) {
			t.Fatalf("request %d: %s = %q, want an absolute path", i, configFileHeader, got)
		}
		fi, err := os.Stat(got)
		if err != nil || !os.SameFile(fi, want) {
			t.Errorf("request %d: %s = %q is not the config that was named (%v)",
				i, configFileHeader, got, err)
		}
	}
}
