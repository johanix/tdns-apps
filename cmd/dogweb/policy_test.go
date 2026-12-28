/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package main

import (
	"net"
	"net/netip"
	"testing"

	"github.com/johanix/tdns/v2/core/discovery"
	"github.com/johanix/tdns/v2/dog"
)

func TestCheckCommand(t *testing.T) {
	for _, tc := range []struct {
		line string
		ok   bool
	}{
		{"example.com", true},
		{"dog @9.9.9.9 example.com MX +dnssec +multi", true},
		{"https://dns.example/dns-query example.com +pin=AAAA", true},
		{"-x 192.0.2.1", true},
		{"-4 -p 53 example.com", true},
		{"@9.9.9.9 +discover", true},
		{"@dns.example example.com +discover +tlsa", true},
		{"@9.9.9.9 +dot +showpin", true},
		{"example.com +sigchase +algchase", true},
		{"example.com +tries=3 +time=5", true},

		{"", false},
		{"@9.9.9.9", false},
		{"example.com example.net", false},
		{"-x 192.0.2.1 -x 192.0.2.2", false},
		{"-x 192.0.2.1 example.com", false},
		{"example.com +tries=4", false},
		{"example.com +retry=3", false},
		{"example.com +time=6", false},
		{"example.com +timeout=6", false},
		{"example.com AXFR", false},
		{"example.com axfr +dot", false},
		{"example.com IXFR=1", false},
		{"example.com IXFR", false},
		{"example.com +zonemd", false},
		{"example.com +zmd", false},
		{"example.com +ignser", false},
		{"example.com +opcode=UPDATE", false},
		{"example.com +OPCODE=notify", false},
		{"example.com +dot +cafile=/etc/passwd", false},
		{"example.com +dot +cert=/a +key=/b", false},
		{"example.com -k /etc/passwd", false},
		{"example.com --trust-anchor=/etc/passwd", false},
		{"example.com -y name:c2VjcmV0", false},
		{"example.com --tsig name:c2VjcmV0", false},
		{"example.com -d", false},
		{"example.com +sigchase +dot +pin=AAAA", false},
		{"example.com +sc +dot +tlsa", false},
		{"example.com +algchase +dot +pin=AAAA", false},
		{"@dns.example example.com +ac +dot +tlsa", false},
		{"example.com +nosuchoption", false},
	} {
		cmd, err := dog.ParseLine(tc.line)
		if err == nil {
			_, err = checkCommand(cmd)
		}
		if (err == nil) != tc.ok {
			t.Errorf("%q: %v", tc.line, err)
		}
	}
}

// Every option of dog's is either allowed or left out on purpose.
func TestEveryOptionIsDecided(t *testing.T) {
	refused := map[string]bool{"+cert": true, "+key": true, "+cafile": true, "+opcode": true, "+zonemd": true, "+ignoreserial": true}
	for _, o := range dog.Options {
		if allowedOptions[o.Name] == refused[o.Name] {
			t.Errorf("%s: allowed %v, refused %v", o.Name, allowedOptions[o.Name], refused[o.Name])
		}
	}
}

func TestIsSpecial(t *testing.T) {
	for _, s := range []string{"0.0.0.0", "10.1.2.3", "100.64.0.1", "127.0.0.1", "169.254.169.254", "172.31.255.255",
		"192.0.0.1", "192.0.2.1", "192.168.1.1", "198.18.0.1", "198.51.100.1", "203.0.113.1", "224.0.0.251", "255.255.255.255",
		"::", "::1", "::ffff:10.1.2.3", "::ffff:127.0.0.1", "64:ff9b::a01:203", "100::1", "2001::1", "2001:db8::1",
		"2002:a01:203::1", "3fff::1", "fc00::1", "fd12::1", "fe80::1", "fe80::1%lo0", "ff02::fb"} {
		if !isSpecial(netip.MustParseAddr(s)) {
			t.Errorf("%s is let through", s)
		}
	}
	for _, s := range []string{"9.9.9.9", "172.32.0.1", "100.128.0.1", "::ffff:9.9.9.9", "2620:fe::fe", "2a00::1"} {
		if isSpecial(netip.MustParseAddr(s)) {
			t.Errorf("%s is refused", s)
		}
	}
}

func testGuard() *guard {
	return &guard{ports: []uint16{53, 443, 853}, resolver: netip.MustParseAddrPort("127.0.0.1:53"), servers: newLimiter(1, 1, 0)}
}

func TestGuard(t *testing.T) {
	for addr, ok := range map[string]bool{
		"9.9.9.9:53": true, "9.9.9.9:853": true, "9.9.9.9:25": false,
		"127.0.0.1:53": true, "127.0.0.1:853": false, "127.0.0.2:53": false, "[::1]:53": false,
	} {
		if err := testGuard().check(netip.MustParseAddrPort(addr)); (err == nil) != ok {
			t.Errorf("%s: %v", addr, err)
		}
	}
}

func TestGuardLimitsCommandsPerServer(t *testing.T) {
	a, b := testGuard(), testGuard()
	b.servers = a.servers
	server := netip.MustParseAddrPort("9.9.9.9:53")
	for range 3 { // one command counts once, however many queries it takes
		if err := a.check(server); err != nil {
			t.Fatal(err)
		}
	}
	if err := b.check(server); err != errBusy {
		t.Errorf("the second command: %v", err)
	}
	if err := b.check(netip.MustParseAddrPort("9.9.9.10:53")); err != nil {
		t.Errorf("another server: %v", err)
	}
}

func TestVerdictOnDiscoveredAddresses(t *testing.T) {
	found := func(ip string) []dog.Result {
		return []dog.Result{{Discovery: &discovery.Result{Endpoints: []discovery.Endpoint{{IP: net.ParseIP(ip)}}}}}
	}
	for ip, want := range map[string]error{"9.9.9.9": nil, "127.0.0.1": nil, "10.1.2.3": errSpecial, "fd12::1": errSpecial} {
		if err := testGuard().verdict(found(ip)); err != want {
			t.Errorf("%s: %v", ip, err)
		}
	}
}
