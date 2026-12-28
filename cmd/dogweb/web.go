/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package main

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log"
	"mime"
	"net/http"
	"net/netip"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	"github.com/johanix/tdns/v2/core"
	"github.com/johanix/tdns/v2/dog"
	"github.com/johanix/tdns/v2/dog/dogjson"
	"github.com/miekg/dns"
)

const maxBody = 4096

//go:embed static
var static embed.FS

var index = template.Must(template.ParseFS(static, "static/index.html"))

type server struct {
	cfg     *Config
	clients *limiter
	servers *limiter
	slots   chan struct{} // one for each command that is running
	log     *log.Logger

	// resolver is the host's resolver, of a family.
	resolver func(core.AddrFamily) (string, error)
}

// setup is what the page is given to make its controls of.
type setup struct {
	Options []dog.Option      `json:"options"`
	Rules   []dog.Rule        `json:"rules"`
	Types   []string          `json:"types"`
	Buttons map[string]string `json:"buttons"`
}

func newSetup(cfg *Config) setup {
	st := setup{Rules: append(slices.Clone(dog.Rules), ownRules...), Buttons: cfg.Buttons}
	for _, o := range dog.Options {
		if allowedOptions[o.Name] {
			st.Options = append(st.Options, o)
		}
	}
	for _, t := range dog.TypeNames() {
		if t != "AXFR" && t != "IXFR" {
			st.Types = append(st.Types, t)
		}
	}
	return st
}

func newServer(cfg *Config, logger *log.Logger) *server {
	l := cfg.Limits
	return &server{
		cfg:      cfg,
		clients:  newLimiter(l.Rate, l.Burst, l.Running),
		servers:  newLimiter(l.PerServer, l.PerServer, 0),
		slots:    make(chan struct{}, l.Total),
		log:      logger,
		resolver: dog.ParseResolvConfFamily,
	}
}

func (s *server) handler() http.Handler {
	mux := http.NewServeMux()
	st := newSetup(s.cfg)
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_ = index.Execute(w, map[string]any{"Contact": s.cfg.Contact, "LogDays": logDays, "Setup": st})
	})
	mux.HandleFunc("GET /dogweb.js", asset("dogweb.js", "text/javascript"))
	mux.HandleFunc("GET /question.js", asset("question.js", "text/javascript"))
	mux.HandleFunc("GET /dogweb.css", asset("dogweb.css", "text/css"))
	mux.HandleFunc("POST /query", s.query)
	mux.HandleFunc("POST /parse", s.parse)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; "+
			"connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-cache")
		mux.ServeHTTP(w, r)
	})
}

func asset(name, contentType string) http.HandlerFunc {
	b, err := static.ReadFile("static/" + name)
	return func(w http.ResponseWriter, r *http.Request) {
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", contentType+"; charset=utf-8")
		_, _ = w.Write(b)
	}
}

func reply(w http.ResponseWriter, status int, resp any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(resp)
}

func refuse(w http.ResponseWriter, status int, why string) {
	reply(w, status, dogjson.Failed(why))
}

// fromPage says whether r is from our own page, and if not refuses it.
func (s *server) fromPage(w http.ResponseWriter, r *http.Request) bool {
	// Another site must not send commands with its visitors' browsers. A
	// browser says in Origin which site a POST is from, and asks first
	// before it sends JSON to another one.
	if r.Header.Get("Origin") != s.cfg.origin {
		refuse(w, http.StatusForbidden, "commands can only be sent from "+s.cfg.origin)
		return false
	}
	if t, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); t != "application/json" {
		refuse(w, http.StatusUnsupportedMediaType, "the command must be sent as JSON")
		return false
	}
	return true
}

// command reads the dog command in the body, {"command": "..."}, or refuses
// the request and returns nil.
func command(w http.ResponseWriter, r *http.Request) *dog.Command {
	// Read to its end: only then does the server notice, and cancel the
	// request, when the browser goes away.
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if err != nil {
		refuse(w, http.StatusBadRequest, "the command is too long, or did not arrive")
		return nil
	}
	var in struct {
		Command string `json:"command"`
	}
	if err := json.Unmarshal(body, &in); err != nil {
		refuse(w, http.StatusBadRequest, "the request is not JSON")
		return nil
	}
	cmd, err := dog.ParseLine(in.Command)
	if err != nil {
		refuse(w, http.StatusBadRequest, err.Error())
		return nil
	}
	return cmd
}

// parsed is what the page sets its controls from.
type parsed struct {
	Names     []string          `json:"names"`
	Reverse   []string          `json:"reverse"`
	Type      string            `json:"type"` // "" if none was given
	Server    string            `json:"server"`
	Port      string            `json:"port"`
	Path      string            `json:"path"`
	Transport string            `json:"transport"`
	Options   []dog.GivenOption `json:"options"`
	IPv4Only  bool              `json:"ipv4Only"`
	IPv6Only  bool              `json:"ipv6Only"`
	Verbose   bool              `json:"verbose"`
	// Refused is why the command cannot be asked here as it is.
	Refused string `json:"refused,omitempty"`
}

// parse says what a command means, without running it. It contacts nothing, so
// it has no limits.
func (s *server) parse(w http.ResponseWriter, r *http.Request) {
	if !s.fromPage(w, r) {
		return
	}
	c := command(w, r)
	if c == nil {
		return
	}
	p := parsed{Names: append([]string{}, c.Names...), Reverse: append([]string{}, c.Request.Reverse...),
		Server: c.Server, Port: c.Port, Path: c.Path, Transport: c.Transport,
		Options:  append([]dog.GivenOption{}, c.Options...),
		IPv4Only: c.Request.IPv4Only, IPv6Only: c.Request.IPv6Only, Verbose: c.Request.Verbose}
	if c.Type != dns.TypeNone {
		p.Type = dns.Type(c.Type).String()
	}
	if c.Request.Short {
		p.Options = append(p.Options, dog.GivenOption{Name: "+short"})
	}
	if _, err := checkCommand(c); err != nil {
		p.Refused = err.Error()
	}
	reply(w, http.StatusOK, p)
}

// query runs the dog command in the body.
func (s *server) query(w http.ResponseWriter, r *http.Request) {
	if !s.fromPage(w, r) {
		return
	}
	client := s.client(r)
	key := clientKey(client)
	if !s.clients.start(key, time.Now()) {
		s.log.Printf("client %s refused: over its limit", client)
		refuse(w, http.StatusTooManyRequests, "that was many commands in a short time; try again shortly")
		return
	}
	defer s.clients.end(key)

	cmd := command(w, r)
	if cmd == nil {
		return
	}
	rq, err := checkCommand(cmd)
	if err != nil {
		refuse(w, http.StatusBadRequest, err.Error())
		return
	}

	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	default:
		s.log.Printf("client %s refused: %d commands are running", client, cap(s.slots))
		refuse(w, http.StatusServiceUnavailable, "many people are using this at the moment; try again shortly")
		return
	}
	reply(w, http.StatusOK, s.run(r.Context(), client, cmd, rq))
}

// run runs rq, the request checkCommand made of cmd.
func (s *server) run(ctx context.Context, client netip.Addr, cmd *dog.Command, rq dog.Request) (resp dogjson.Response) {
	g := &guard{ports: s.cfg.Ports, private: s.cfg.PrivateAddresses, servers: s.servers}
	start := time.Now()
	outcome := "ok"
	defer func() {
		if p := recover(); p != nil {
			// Not p itself, which may have the name asked for in it.
			s.log.Printf("panic in a command:\n%s", debug.Stack())
			resp, outcome = dogjson.Failed("dog failed; this is a bug"), "panic"
		}
		s.log.Printf("client %s servers %v transport %s: %s, %d ms", client, g.addresses(), cmd.Transport,
			outcome, time.Since(start).Milliseconds())
	}()

	family := core.FamilyAny
	switch {
	case rq.IPv4Only && !rq.IPv6Only:
		family = core.FamilyIPv4
	case rq.IPv6Only && !rq.IPv4Only:
		family = core.FamilyIPv6
	}
	// Given to dog, although dog would read the same file, so that the
	// address asked is the one the guard lets through.
	resolver, err := s.resolver(family)
	if err == nil {
		var a netip.Addr
		if a, err = netip.ParseAddr(resolver); err == nil {
			g.resolver = netip.AddrPortFrom(a.Unmap(), 53)
			rq.Resolver = resolver
		}
	}
	if err != nil && cmd.Server == "" {
		outcome = "no resolver"
		return dogjson.Failed("this host has no resolver that can be used; name a server, as in @9.9.9.9")
	}

	limit := time.Duration(s.cfg.Limits.Seconds) * time.Second
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	var out, errOut strings.Builder
	results, err := rq.Run(core.WithDialCheck(ctx, g.check), &out, &errOut)
	if no := g.verdict(results); no != nil {
		outcome = "address refused"
		return dogjson.Failed(no.Error())
	}
	resp = dogjson.New(results, out.String(), errOut.String())
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		outcome = "time limit"
		resp.Error = fmt.Sprintf("the command was stopped after %d seconds", s.cfg.Limits.Seconds)
	case ctx.Err() != nil:
		outcome = "cancelled"
		resp.Cancelled = true
	case g.closedPort(results, err) != 0:
		outcome = "port refused"
		resp.Error = fmt.Sprintf("port %d cannot be used here", g.closedPort(results, err))
	case err != nil:
		outcome = "error"
		resp.Error = err.Error()
	}
	return resp
}

// client is the address of the browser: the last one in X-Forwarded-For that
// is not a proxy of ours, if the connection is from one.
func (s *server) client(r *http.Request) netip.Addr {
	ap, _ := netip.ParseAddrPort(r.RemoteAddr)
	addr := ap.Addr().Unmap()
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for _, hop := range slices.Backward(hops) {
		if !slices.ContainsFunc(s.cfg.proxies, func(p netip.Prefix) bool { return p.Contains(addr) }) {
			break
		}
		a, err := netip.ParseAddr(strings.TrimSpace(hop))
		if err != nil {
			break
		}
		addr = a.Unmap()
	}
	return addr
}
