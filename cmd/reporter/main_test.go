package main

import (
	"context"
	"net"
	"slices"
	"testing"

	tdns "github.com/johanix/tdns/v2"
	edns0 "github.com/johanix/tdns/v2/edns0"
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

// The handler registerErrorChannelHandler adds answers as the tdns v1 DNS
// engine did for a reporter: an error channel report (RFC 9567) NOERROR,
// any other query REFUSED.
func TestErrorChannelHandler(t *testing.T) {
	setAppDetails()
	if err := registerErrorChannelHandler(); err != nil {
		t.Fatalf("registerErrorChannelHandler: %v", err)
	}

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
			r := new(dns.Msg)
			r.SetQuestion(tc.qname, tc.qtype)
			r.Question[0].Qclass = tc.class
			opts, err := edns0.ExtractFlagsAndEDNS0Options(r)
			if err != nil {
				t.Fatalf("ExtractFlagsAndEDNS0Options: %v", err)
			}
			w := &recordingWriter{}
			err = tdns.DefaultQueryHandler(context.Background(), &tdns.DnsQueryRequest{
				ResponseWriter: w, Msg: r, Qname: tc.qname, Qtype: tc.qtype, Options: opts,
			})
			if err != nil {
				t.Fatalf("handler returned %v, want the query handled", err)
			}
			if w.msg == nil {
				t.Fatal("handler wrote no answer")
			}
			if w.msg.Rcode != tc.rcode {
				t.Errorf("rcode = %s, want %s", dns.RcodeToString[w.msg.Rcode], dns.RcodeToString[tc.rcode])
			}
		})
	}
}

// recordingWriter is a dns.ResponseWriter that keeps the message written.
type recordingWriter struct{ msg *dns.Msg }

func (w *recordingWriter) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 53}
}
func (w *recordingWriter) RemoteAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5300}
}
func (w *recordingWriter) WriteMsg(m *dns.Msg) error   { w.msg = m; return nil }
func (w *recordingWriter) Write(b []byte) (int, error) { return len(b), nil }
func (w *recordingWriter) Close() error                { return nil }
func (w *recordingWriter) TsigStatus() error           { return nil }
func (w *recordingWriter) TsigTimersOnly(bool)         {}
func (w *recordingWriter) Hijack()                     {}
