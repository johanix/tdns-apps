/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package main

import (
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/johanix/tdns/v2/dog"
	"github.com/miekg/dns"
)

// What dogweb lets a command do, and which addresses it may contact.
// Everyone on the internet may send it commands.

const (
	maxTries   = 3
	maxTimeout = 5 * time.Second
)

// allowedOptions are the +options a command may have. One that is added to dog
// is refused until it is added here. Left out are those that name a file on
// this host (+cert, +key, +cafile), +opcode, which can send an UPDATE, and
// those about zone transfers (+zonemd, +ignoreserial).
var allowedOptions = map[string]bool{
	"+dnssec": true, "+cd": true, "+adflag": true, "+noadflag": true, "+recurse": true, "+norecurse": true,
	"+compact": true, "+deleg": true, "+bufsize": true, "+oots": true, "+er": true, "+privacy": true,
	"+tcp": true, "+dot": true, "+doh": true, "+h3": true, "+doq": true, "+discover": true, "+ddrstrict": true,
	"+time": true, "+tries": true, "+retry": true,
	"+pin": true, "+tlsa": true, "+showpin": true,
	"+sigchase": true, "+algchase": true,
	"+short": true, "+multi": true, "+width": true,
}

// ownRules are combinations that dogweb refuses beside those that dog does.
var ownRules = []dog.Rule{
	// dog ignores them without saying so (johanix/tdns#1411).
	{Option: "+sigchase", Not: []string{"+pin", "+tlsa"}, Why: whyChase},
	{Option: "+algchase", Not: []string{"+pin", "+tlsa"}, Why: whyChase},
}

const whyChase = "A chase does not verify the server's certificate."

// checkCommand returns the request to run for c, or why dogweb refuses it.
func checkCommand(c *dog.Command) (dog.Request, error) {
	given := map[string]bool{}
	for _, o := range c.Options {
		if !allowedOptions[o.Name] {
			return dog.Request{}, fmt.Errorf("%s cannot be used here; install dog to use it", o.Name)
		}
		given[o.Name] = true
	}

	// Only these fields may be set. A field that is added to Request is
	// refused until it is added here.
	in := c.Request
	rq := dog.Request{Args: in.Args, Reverse: in.Reverse, Port: in.Port, Short: in.Short,
		IPv4Only: in.IPv4Only, IPv6Only: in.IPv6Only, Verbose: in.Verbose}
	switch {
	case in.TsigKey != "":
		return dog.Request{}, errors.New("-y cannot be used here: do not type a TSIG secret into a public web page")
	case in.TrustAnchorFile != "":
		return dog.Request{}, errors.New("-k cannot be used here; install dog to use it")
	case !reflect.DeepEqual(in, rq):
		return dog.Request{}, errors.New("the command has a flag that cannot be used here")
	}

	switch {
	case c.Type == dns.TypeAXFR || c.Type == dns.TypeIXFR:
		return dog.Request{}, errors.New("zone transfers cannot be made here")
	case len(c.Queries) > 1:
		return dog.Request{}, errors.New("ask for one name at a time")
	case len(c.Queries) == 0 && !given["+showpin"] && !given["+discover"]:
		return dog.Request{}, errors.New("there is no name to ask for")
	case c.Tries > maxTries:
		return dog.Request{}, fmt.Errorf("at most %d attempts can be made here", maxTries)
	case c.Timeout > maxTimeout:
		return dog.Request{}, fmt.Errorf("+time can be at most %d here", int(maxTimeout.Seconds()))
	}
	for _, r := range ownRules {
		if given[r.Option] && slices.ContainsFunc(r.Not, func(o string) bool { return given[o] }) {
			return dog.Request{}, fmt.Errorf("%s Leave out %s.", r.Why, strings.Join(r.Not, " and "))
		}
	}
	return rq, nil
}

func prefixes(ss ...string) []netip.Prefix {
	ps := make([]netip.Prefix, len(ss))
	for i, s := range ss {
		ps[i] = netip.MustParsePrefix(s)
	}
	return ps
}

// The addresses that are not a host on the internet: the IANA registries of
// special-purpose addresses, multicast, and what is reserved. For IPv6 that is
// all but global unicast, of which some parts are special too.
var (
	special4 = prefixes("0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
		"172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15",
		"198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4")
	global6 = netip.MustParsePrefix("2000::/3")
	// 2002::/16 (6to4) and 2001::/32 (Teredo) have an IPv4 address inside.
	special6 = prefixes("2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20")
)

func isSpecial(a netip.Addr) bool {
	a = a.Unmap()
	in := func(p netip.Prefix) bool { return p.Contains(a) }
	if a.Is4() {
		return slices.ContainsFunc(special4, in)
	}
	return !global6.Contains(a) || slices.ContainsFunc(special6, in)
}

var (
	errSpecial = errors.New("dogweb does not send queries to that address: it is private, or reserved for a special use")
	errBusy    = errors.New("that server gets many queries from here at the moment; try again shortly")
)

// guard decides which addresses one command may contact, and notes which it
// did. Its check is the command's core.DialCheck.
type guard struct {
	ports    []uint16
	private  bool // special addresses are allowed
	resolver netip.AddrPort
	servers  *limiter

	mu        sync.Mutex
	contacted []netip.Addr
	refused   error  // errSpecial or errBusy
	closed    uint16 // the first port refused for not being in ports
}

func (g *guard) check(a netip.AddrPort) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	// The host's own resolver, which may well be on loopback. It is not
	// limited: it is what everyone asks who names no server.
	if a == g.resolver {
		g.note(a.Addr())
		return nil
	}
	if !g.private && isSpecial(a.Addr()) {
		g.refused = errSpecial
		return errSpecial
	}
	if !slices.Contains(g.ports, a.Port()) {
		if g.closed == 0 {
			g.closed = a.Port()
		}
		return fmt.Errorf("port %d cannot be used here", a.Port())
	}
	if !slices.Contains(g.contacted, a.Addr()) && !g.servers.take(a.Addr(), time.Now()) {
		if g.refused == nil {
			g.refused = errBusy
		}
		return errBusy
	}
	g.note(a.Addr())
	return nil
}

func (g *guard) note(a netip.Addr) {
	if !slices.Contains(g.contacted, a) {
		g.contacted = append(g.contacted, a)
	}
}

// verdict is why the result must not be shown, or nil. After errSpecial
// nothing dog printed may be: it can have the address in it, and would tell
// what names mean inside this network. Discovery also lists addresses it did
// not contact.
func (g *guard) verdict(results []dog.Result) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.refused != nil || g.private {
		return g.refused
	}
	for _, r := range results {
		if r.Discovery == nil {
			continue
		}
		for _, e := range r.Discovery.Endpoints {
			if a, ok := netip.AddrFromSlice(e.IP); ok && a.Unmap() != g.resolver.Addr() && isSpecial(a) {
				return errSpecial
			}
		}
	}
	return nil
}

// closedPort is the closed port that made the command fail with err, or 0.
// Discovery whose own questions went to it is no error to dog, which says
// that there was no answer.
func (g *guard) closedPort(results []dog.Result, err error) uint16 {
	g.mu.Lock()
	defer g.mu.Unlock()
	if err != nil || slices.ContainsFunc(results, func(r dog.Result) bool {
		return r.Discovery != nil && strings.HasSuffix(r.Discovery.Server, fmt.Sprintf(":%d", g.closed))
	}) {
		return g.closed
	}
	return 0
}

func (g *guard) addresses() []netip.Addr {
	g.mu.Lock()
	defer g.mu.Unlock()
	return slices.Clone(g.contacted)
}
