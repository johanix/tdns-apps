package traffic

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
)

// ddrStrict refuses resolver.arpa endpoints that are neither verified
// nor opportunistic (--ddr-strict).
var ddrStrict bool

// resolverArpa is the name a resolver is asked about itself under
// (RFC 9462 section 4).
const resolverArpa = "resolver.arpa."

// What discovery says of an endpoint found through resolver.arpa.
const (
	verdictVerified      = "verified"      // RFC 9462 section 4.2
	verdictOpportunistic = "opportunistic" // RFC 9462 section 4.3
	verdictUnverified    = "unverified"
)

// svcbEP is one transport offered by a ServiceMode SVCB record, with
// the addresses the answer itself gives for its target name.
type svcbEP struct {
	kind   string
	port   int
	target string // the TargetName, "." replaced by the owner
	prio   uint16
	path   string // dohpath, for doh
	hints  []net.IP
	extra  []net.IP // A and AAAA for target in the additional section
}

// svcbUnderstood are the keys a record may make mandatory and still
// be used: the ones svcbEndpoints acts on.
var svcbUnderstood = map[dns.SVCBKey]bool{
	dns.SVCB_MANDATORY:       true,
	dns.SVCB_ALPN:            true,
	dns.SVCB_NO_DEFAULT_ALPN: true, // does not apply to dns (RFC 9461 4.1)
	dns.SVCB_PORT:            true,
	dns.SVCB_IPV4HINT:        true,
	dns.SVCB_IPV6HINT:        true,
	dns.SVCB_DOHPATH:         true,
}

// svcbEndpoints reads the SVCB records for owner in an answer: the
// transports its ServiceMode records offer, the target of an AliasMode
// record if there is one, and what it left out and why. A record with
// a mandatory key it does not understand is skipped whole (RFC 9462
// section 3), and so is one with a mandatory key it does not hold,
// which is malformed (RFC 9460 section 8); alpn h3 and unknown alpns
// are left out, and so is h2 without a dohpath (RFC 9461 section 5).
func svcbEndpoints(answer, extra []dns.RR, owner string) (eps []svcbEP,
	alias string, ignored []string) {
	for _, rr := range answer {
		sv, ok := rr.(*dns.SVCB)
		if !ok || !strings.EqualFold(sv.Hdr.Name, owner) {
			continue
		}
		if sv.Priority == 0 {
			if alias == "" {
				alias = dns.Fqdn(sv.Target)
			}
			continue
		}
		var alpns []string
		var port int
		var hints []net.IP
		var path string
		usable := true
		var mandatory []dns.SVCBKey
		present := map[dns.SVCBKey]bool{}
		for _, kv := range sv.Value {
			present[kv.Key()] = true
			switch v := kv.(type) {
			case *dns.SVCBMandatory:
				mandatory = v.Code
				for _, k := range v.Code {
					if !svcbUnderstood[k] {
						ignored = append(ignored, "mandatory "+k.String())
						usable = false
					}
				}
			case *dns.SVCBAlpn:
				alpns = v.Alpn
			case *dns.SVCBPort:
				port = int(v.Port)
			case *dns.SVCBIPv4Hint:
				hints = append(hints, v.Hint...)
			case *dns.SVCBIPv6Hint:
				hints = append(hints, v.Hint...)
			case *dns.SVCBDoHPath:
				path = v.Template
			}
		}
		for _, k := range mandatory {
			if !present[k] {
				ignored = append(ignored, "mandatory "+k.String()+
					" absent")
				usable = false
			}
		}
		if !usable {
			continue
		}
		if len(alpns) == 0 {
			ignored = append(ignored, "no alpn") // RFC 9461 4.1
			continue
		}
		target := dns.Fqdn(sv.Target)
		if target == "." {
			target = dns.Fqdn(owner)
		}
		var addrs []net.IP
		for _, x := range extra {
			if !strings.EqualFold(x.Header().Name, target) {
				continue
			}
			switch a := x.(type) {
			case *dns.A:
				addrs = append(addrs, a.A)
			case *dns.AAAA:
				addrs = append(addrs, a.AAAA)
			}
		}
		for _, a := range alpns {
			kind := ""
			switch a {
			case "dot":
				kind = kindDoT
			case "doq":
				kind = kindDoQ
			case "h2":
				if path == "" {
					ignored = append(ignored, "h2 without dohpath")
					continue
				}
				kind = kindDoH
			default:
				ignored = append(ignored, "alpn "+a)
				continue
			}
			p := port
			if p == 0 {
				p = defaultPort(kind)
			}
			eps = append(eps, svcbEP{kind: kind, port: p, target: target,
				prio: sv.Priority, path: path, hints: hints, extra: addrs})
		}
	}
	sort.SliceStable(eps, func(i, j int) bool { return eps[i].prio < eps[j].prio })
	return eps, alias, dedup(ignored)
}

func dedup(s []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, x := range s {
		if !seen[x] {
			seen[x] = true
			out = append(out, x)
		}
	}
	return out
}

// chooseAddrs picks where an endpoint's queries go: the target's own
// addresses among the candidates, if any, so the load stays where it
// was aimed; else the candidates; else the target's own, which only
// a "." or resolver.arpa target, standing for the target, reaches.
func chooseAddrs(candidates, own []net.IP) []net.IP {
	var both []net.IP
	for _, c := range candidates {
		for _, o := range own {
			if c.Equal(o) {
				both = append(both, c)
			}
		}
	}
	switch {
	case len(both) > 0:
		return both
	case len(candidates) > 0:
		return candidates
	default:
		return own
	}
}

// ddrVerdict judges an endpoint discovered through resolver.arpa at
// resolverIP. Verified (RFC 9462 section 4.2): the certificate chain
// verifies and the certificate names resolverIP in an iPAddress
// subjectAltName. Opportunistic (section 4.3): resolverIP is private
// or local, and the endpoint is at that same address. Otherwise
// unverified.
func ddrVerdict(chainOK bool, leaf *x509.Certificate, resolverIP,
	endpointIP net.IP) string {
	if chainOK && leaf != nil {
		for _, ip := range leaf.IPAddresses {
			if ip.Equal(resolverIP) {
				return verdictVerified
			}
		}
	}
	if isPrivateOrLocal(resolverIP) && endpointIP.Equal(resolverIP) {
		return verdictOpportunistic
	}
	return verdictUnverified
}

func isPrivateOrLocal(ip net.IP) bool {
	return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast()
}

// discovered is one endpoint discovery found, at one address.
type discovered struct {
	kind     string
	ip       net.IP
	port     int
	sni      string // "" for the IP
	httpHost string
	path     string
	verdict  string // resolver.arpa only
	note     string
}

// discovery is what was found for one target.
type discovery struct {
	target  string
	qname   string
	ddr     bool
	eps     []discovered
	ignored []string
}

// plainPort is the port discovery asks on: --port if given, else 53.
func plainPort() string {
	if trafficPort > 0 {
		return strconv.Itoa(trafficPort)
	}
	return "53"
}

// svcbQuery asks server for qname SVCB over UDP, and again over TCP
// if the answer is truncated. Each query takes a --max-qps slot, and
// carries --privacy like every other query of the run.
func svcbQuery(server, qname string) (*dns.Msg, error) {
	m := new(dns.Msg)
	m.SetQuestion(qname, dns.TypeSVCB)
	m.SetEdns0(ednsUDPSize, false)
	addPrivacy(m, privacy)
	c := &dns.Client{Net: "udp", Timeout: 2 * time.Second}
	ceiling.wait()
	r, _, err := c.Exchange(m, server)
	if err == nil && r.Truncated {
		c.Net = "tcp"
		ceiling.wait()
		r, _, err = c.Exchange(m, server)
	}
	if err != nil {
		return nil, err
	}
	if r.Rcode != dns.RcodeSuccess {
		return r, fmt.Errorf("%s", dns.RcodeToString[r.Rcode])
	}
	return r, nil
}

// systemResolver is the first nameserver in /etc/resolv.conf.
func systemResolver() string {
	cc, err := dns.ClientConfigFromFile("/etc/resolv.conf")
	if err != nil || len(cc.Servers) == 0 {
		return ""
	}
	return net.JoinHostPort(cc.Servers[0], cc.Port)
}

// askSVCB asks the target, and for a server name (not resolver.arpa)
// the system resolver if the target has no usable answer: an
// authoritative server need not serve the zone its _dns name is in.
func askSVCB(server, qname string, ddr bool) (*dns.Msg, string, error) {
	r, err := svcbQuery(server, qname)
	if err == nil && hasSVCB(r, qname) || ddr {
		return r, server, err
	}
	if res := systemResolver(); res != "" && res != server {
		if r2, err2 := svcbQuery(res, qname); err2 == nil && hasSVCB(r2, qname) {
			return r2, res, nil
		}
	}
	if err == nil {
		err = fmt.Errorf("no SVCB")
	}
	return r, server, err
}

func hasSVCB(r *dns.Msg, qname string) bool {
	for _, rr := range r.Answer {
		if sv, ok := rr.(*dns.SVCB); ok && strings.EqualFold(sv.Hdr.Name, qname) {
			return true
		}
	}
	return false
}

// discover finds the encrypted transports target offers. A target
// given as an address with no --server-name is asked about itself as
// a resolver, _dns.resolver.arpa (RFC 9462 section 4); otherwise
// _dns.<name> is asked for, the tdns transport signal (RFC 9461
// naming, as in RFC 9462 section 5), name being the target or
// --server-name.
func discover(target string) (*discovery, error) {
	own, err := lookupIP(target)
	if err != nil {
		return nil, err
	}
	var fam []net.IP
	for _, ip := range own {
		if familyOK(ip) {
			fam = append(fam, ip)
		}
	}
	if len(fam) == 0 {
		return nil, fmt.Errorf("no address of the family asked for")
	}
	own = fam

	d := &discovery{target: target}
	name := serverName
	if net.ParseIP(target) == nil {
		name = target
	}
	if name == "" {
		d.ddr = true
		d.qname = "_dns." + resolverArpa
	} else {
		d.qname = "_dns." + dns.Fqdn(name)
	}
	server := net.JoinHostPort(own[0].String(), plainPort())

	owner := d.qname
	r, from, err := askSVCB(server, owner, d.ddr)
	if err != nil {
		return d, fmt.Errorf("%s SVCB: %v", d.qname, err)
	}
	eps, alias, ignored := svcbEndpoints(r.Answer, r.Extra, owner)
	d.ignored = ignored
	if alias != "" && alias != "." {
		// AliasMode is followed once, from where it came.
		owner = alias
		if r, _, err = askSVCB(from, owner, d.ddr); err != nil {
			return d, fmt.Errorf("alias %s SVCB: %v", owner, err)
		}
		var more []string
		eps, alias, more = svcbEndpoints(r.Answer, r.Extra, owner)
		d.ignored = dedup(append(d.ignored, more...))
		if alias != "" {
			d.ignored = append(d.ignored, "second alias "+alias)
		}
	}

	for _, ep := range eps {
		cands := ep.extra
		if len(cands) == 0 {
			cands = ep.hints
		}
		// Never ask A or AAAA for resolver.arpa (RFC 9462 section
		// 4), nor for the _dns owner a "." target stands for: those
		// stand for the target itself.
		named := !strings.EqualFold(ep.target, owner) &&
			!dns.IsSubDomain(resolverArpa, ep.target)
		if len(cands) == 0 && named {
			cands, _ = lookupIP(ep.target)
		}
		var ok []net.IP
		for _, ip := range cands {
			if familyOK(ip) {
				ok = append(ok, ip)
			}
		}
		if len(ok) == 0 && named {
			// The service is at its target's addresses: with
			// none, of the family asked for, it is not used, not
			// sent to the address discovery asked.
			d.ignored = append(d.ignored, "no address for "+
				strings.TrimSuffix(ep.target, "."))
			continue
		}
		// TLS sends and checks the target name, never resolver.arpa
		// (RFC 9462 section 6.3), nor a _dns owner name.
		sni := strings.TrimSuffix(ep.target, ".")
		if strings.EqualFold(ep.target, owner) ||
			dns.IsSubDomain(resolverArpa, ep.target) {
			sni = strings.TrimSuffix(name, ".")
		}
		httpHost := sni
		if d.ddr {
			// The URI host is the resolver's own address
			// (RFC 9462 section 6.3); newEndpoint brackets an
			// IPv6 one and adds the port.
			httpHost = own[0].String()
		}
		for _, ip := range chooseAddrs(ok, own) {
			d.eps = append(d.eps, discovered{kind: ep.kind, ip: ip,
				port: ep.port, sni: sni, httpHost: httpHost, path: ep.path})
		}
	}
	d.ignored = dedup(d.ignored)
	if d.ddr {
		for i := range d.eps {
			judge(&d.eps[i], own[0])
		}
	}
	return d, nil
}

// judge handshakes with a resolver.arpa endpoint and sets its verdict.
// The handshake is not a query, and takes no --max-qps slot.
func judge(e *discovered, resolverIP net.IP) {
	certs, err := peerCerts(e)
	if err != nil {
		e.verdict = ddrVerdict(false, nil, resolverIP, e.ip)
		e.note = "handshake: " + err.Error()
		return
	}
	chainOK := false
	if len(certs) > 0 {
		inter := x509.NewCertPool()
		for _, c := range certs[1:] {
			inter.AddCert(c)
		}
		_, verr := certs[0].Verify(x509.VerifyOptions{Intermediates: inter})
		chainOK = verr == nil
		if verr != nil {
			e.note = "chain: " + verr.Error()
		}
		e.verdict = ddrVerdict(chainOK, certs[0], resolverIP, e.ip)
		if chainOK && e.verdict != verdictVerified {
			e.note = "no iPAddress SAN " + resolverIP.String()
		}
		return
	}
	e.verdict = ddrVerdict(false, nil, resolverIP, e.ip)
}

func peerCerts(e *discovered) ([]*x509.Certificate, error) {
	addr := net.JoinHostPort(e.ip.String(), strconv.Itoa(e.port))
	sni := e.sni
	if sni == "" {
		sni = e.ip.String()
	}
	cfg := &tls.Config{ServerName: sni, InsecureSkipVerify: true}
	switch e.kind {
	case kindDoQ:
		cfg.NextProtos = []string{"doq"}
		ctx, cancel := context.WithTimeout(context.Background(), dialTimeout)
		defer cancel()
		conn, err := quic.DialAddr(ctx, addr, cfg, nil)
		if err != nil {
			return nil, err
		}
		defer conn.CloseWithError(0, "")
		return conn.ConnectionState().TLS.PeerCertificates, nil
	case kindDoH:
		cfg.NextProtos = []string{"h2", "http/1.1"}
	default:
		cfg.NextProtos = []string{"dot"}
	}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: dialTimeout},
		"tcp", addr, cfg)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	return conn.ConnectionState().PeerCertificates, nil
}

// usable returns the endpoints load may go to: all of them, or with
// --ddr-strict those that are verified or opportunistic.
func (d *discovery) usable() []discovered {
	if !d.ddr || !ddrStrict {
		return d.eps
	}
	var ok []discovered
	for _, e := range d.eps {
		if e.verdict != verdictUnverified {
			ok = append(ok, e)
		}
	}
	return ok
}

// print writes what was found: verdict first, then a line per
// endpoint, all within 72 columns.
func (d *discovery) print(w io.Writer) {
	n := map[string]int{}
	for _, e := range d.eps {
		n[e.verdict]++
	}
	head := fmt.Sprintf("discover %s: ", d.target)
	switch {
	case len(d.eps) == 0:
		head += "none found"
	case d.ddr && n[verdictUnverified] == 0:
		head += fmt.Sprintf("ok: %d endpoints", len(d.eps))
	case d.ddr && ddrStrict:
		head += fmt.Sprintf("%d of %d endpoints refused (--ddr-strict)",
			n[verdictUnverified], len(d.eps))
	case d.ddr:
		head += fmt.Sprintf("warning: %d of %d endpoints unverified",
			n[verdictUnverified], len(d.eps))
	default:
		head += fmt.Sprintf("ok: %d endpoints", len(d.eps))
	}
	fmt.Fprintln(w, head)
	fmt.Fprintf(w, "  asked %s SVCB\n", d.qname)
	for _, e := range d.eps {
		addr := net.JoinHostPort(e.ip.String(), strconv.Itoa(e.port))
		line := fmt.Sprintf("  %s %s", e.kind, addr)
		if e.verdict != "" {
			line += " " + e.verdict
		}
		for _, more := range []string{e.sni, e.path} {
			if more == "" {
				continue
			}
			if len(line)+1+len(more) > 72 {
				fmt.Fprintln(w, line)
				line = "     "
			}
			line += " " + more
		}
		fmt.Fprintln(w, line)
		if e.note != "" {
			note := e.note
			if len(note) > 66 {
				note = note[:63] + "..."
			}
			fmt.Fprintf(w, "      %s\n", note)
		}
	}
	if len(d.ignored) > 0 {
		fmt.Fprintf(w, "  ignored: %s\n", strings.Join(d.ignored, ", "))
	}
}

// discoverTargets runs discovery for each target and builds a target
// of each from what it found, printing the findings to w.
func discoverTargets(names []string, qnames []string, probe bool,
	stats *statsTable, w io.Writer) []*target {
	var targets []*target
	for _, name := range names {
		d, err := discover(name)
		if err != nil {
			fmt.Fprintf(w, "discover %s: failed: %v\n", name, err)
			if d != nil && len(d.ignored) > 0 {
				fmt.Fprintf(w, "  ignored: %s\n", strings.Join(d.ignored, ", "))
			}
			continue
		}
		d.print(w)
		t := &target{key: name}
		for _, e := range d.usable() {
			t.eps = append(t.eps, newEndpoint(endpointConfig{
				kind:     e.kind,
				ip:       e.ip,
				port:     e.port,
				host:     t.key,
				sni:      e.sni,
				verify:   tlsVerify,
				dohPath:  e.path,
				httpHost: e.httpHost,
				conns:    connsPerTarget,
			}, stats.get(t.key, e.kind)))
		}
		if len(t.eps) == 0 {
			fmt.Fprintf(w, "discover %s: nothing usable, target dropped\n",
				name)
			continue
		}
		if probe {
			probeTarget(t, qnames)
		}
		targets = append(targets, t)
	}
	return targets
}
