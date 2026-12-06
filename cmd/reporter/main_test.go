package main

import (
	"context"
	"net"
	"slices"
	"testing"
	"time"

	tdns "github.com/johanix/tdns/v2"
	"github.com/miekg/dns"
)

func TestSetAppDetails(t *testing.T) {
	setAppDetails()

	if got := tdns.Globals.App.Type; got != tdns.AppTypeReporter {
		t.Errorf("App.Type = %v (%s), want AppTypeReporter", got, tdns.AppTypeToString[got])
	}
	if want, got := "/etc/tdns/"+appName+".yaml", tdns.GetDefaultConfigFile(); got != want {
		t.Errorf("default config file = %q, want %q", got, want)
	}
}

func TestActiveReporters(t *testing.T) {
	for _, tc := range []struct {
		name         string
		active       []string
		notify, ecan bool
	}{
		{"unset means notify only", nil, true, false},
		{"empty means notify only", []string{}, true, false},
		{"notify", []string{"notify"}, true, false},
		{"errorchannel", []string{"errorchannel"}, false, true},
		{"both", []string{"notify", "errorchannel"}, true, true},
		{"unknown names start nothing", []string{"bogus"}, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			notify, ecan := activeReporters(tc.active)
			if notify != tc.notify || ecan != tc.ecan {
				t.Errorf("activeReporters(%q) = notify %v, errorchannel %v; want %v, %v",
					tc.active, notify, ecan, tc.notify, tc.ecan)
			}
		})
	}
}

func TestSetErrorChannelListener(t *testing.T) {
	var conf tdns.Config
	conf.Listeners.Addresses = []string{"192.0.2.1:53"}
	setErrorChannelListener(&conf, "127.0.0.1:9999")
	if !slices.Equal(conf.Listeners.Addresses, []string{"127.0.0.1:9999"}) {
		t.Errorf("addresses = %q, want only the error channel address", conf.Listeners.Addresses)
	}
	if !slices.Equal(conf.Listeners.Transports, []string{"do53"}) {
		t.Errorf("transports = %q, want [do53] when the config names none", conf.Listeners.Transports)
	}

	conf.Listeners.Transports = []string{"do53", "dot"}
	setErrorChannelListener(&conf, "127.0.0.1:9999")
	if !slices.Equal(conf.Listeners.Transports, []string{"do53", "dot"}) {
		t.Errorf("transports = %q, want the configured ones kept", conf.Listeners.Transports)
	}
}

// The error channel, set up as main sets it up (setErrorChannelListener,
// registerErrorChannelHandler, DnsEngine), answers over the wire as the
// tdns v1 reporter did: an error channel report (RFC 9567) NOERROR, any
// other query REFUSED. Without the registered handler the engine REFUSES
// the report too, and answers the id.server CH query itself.
func TestErrorChannelEngine(t *testing.T) {
	setAppDetails()

	addr := freeLoopbackAddr(t)
	var conf tdns.Config
	setErrorChannelListener(&conf, addr)
	if err := registerErrorChannelHandler(); err != nil {
		t.Fatalf("registerErrorChannelHandler: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	// DnsEngine returns once its UDP sockets are bound; the servers run on
	// until ctx is cancelled.
	if err := tdns.DnsEngine(ctx, &conf); err != nil {
		t.Fatalf("DnsEngine: %v", err)
	}

	client := &dns.Client{Net: "udp", Timeout: 2 * time.Second}
	for _, tc := range []struct {
		qname string
		qtype uint16
		class uint16
		rcode int
	}{
		{"_er.1.www.example.com.18._er.agent.example.", dns.TypeTXT, dns.ClassINET, dns.RcodeSuccess},
		{"www.example.com.", dns.TypeA, dns.ClassINET, dns.RcodeRefused},
		{"id.server.", dns.TypeTXT, dns.ClassCHAOS, dns.RcodeRefused},
	} {
		t.Run(tc.qname, func(t *testing.T) {
			m := new(dns.Msg)
			m.SetQuestion(tc.qname, tc.qtype)
			m.Question[0].Qclass = tc.class
			r, _, err := client.Exchange(m, addr)
			if err != nil {
				t.Fatalf("query to %s: %v", addr, err)
			}
			if r.Rcode != tc.rcode {
				t.Errorf("rcode = %s, want %s", dns.RcodeToString[r.Rcode], dns.RcodeToString[tc.rcode])
			}
		})
	}
}

// freeLoopbackAddr returns a 127.0.0.1 address with a port that was free
// for UDP a moment ago.
func freeLoopbackAddr(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("finding a free port: %v", err)
	}
	addr := pc.LocalAddr().String()
	pc.Close()
	return addr
}
