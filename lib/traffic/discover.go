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

// ddrStrict refuses a resolver's endpoints that are neither verified
// nor opportunistic (--ddr-strict).
var ddrStrict bool

// resolverArpa is the name a resolver is asked about itself under
// (RFC 9462 section 4).
const resolverArpa = "resolver.arpa."

// What discovery says of a resolver's endpoint.
const (
	verdictVerified      = "verified"      // RFC 9462 section 4.2 or 5
	verdictOpportunistic = "opportunistic" // RFC 9462 section 4.3
	verdictUnverified    = "unverified"
)

// The two kinds of server, told apart by the RA bit of the answer to
// the first question.
const (
	typeResolver = "resolver"
	typeAuth     = "auth server"
)

// The two kinds of signal, told apart by their data.
const (
	styleAuth     = "auth-style"     // ServiceMode records with oots
	styleResolver = "resolver-style" // alpn, and no oots
)

// How a resolver's endpoints are judged.
const (
	judgeByAddress = "address" // found through resolver.arpa
	judgeByName    = "name"    // found through _dns.<name>
)

// discoverTimeout is how long discovery waits for each answer.
var discoverTimeout = 2 * time.Second

// svcbEP is one transport a signal offers, with the addresses the
// answer itself gives for its target name.
type svcbEP struct {
	kind   string
	port   int    // 0: the port discovery asked on (udp at ".")
	target string // the TargetName, "." replaced by the owner
	prio   uint16
	path   string // dohpath, for doh
	hints  []net.IP
	extra  []net.IP // A and AAAA for target in the additional section
	weight int      // oots weight; -1 for none
}

// svcbUnderstood are the keys a record may make mandatory and still
// be used: the ones readSignal acts on.
var svcbUnderstood = map[dns.SVCBKey]bool{
	dns.SVCB_MANDATORY:       true,
	dns.SVCB_ALPN:            true,
	dns.SVCB_NO_DEFAULT_ALPN: true, // does not apply to dns (RFC 9461 4.1)
	dns.SVCB_PORT:            true,
	dns.SVCB_IPV4HINT:        true,
	dns.SVCB_IPV6HINT:        true,
	dns.SVCB_DOHPATH:         true,
	dns.SVCB_OOTS:            true,
}

// svcbRecord is one ServiceMode record, read.
type svcbRecord struct {
	sv     *dns.SVCB
	usable bool // no mandatory key it cannot honour
	target string
	dot    bool // the TargetName is "."
	alpns  []string
	port   int
	hints  []net.IP
	extra  []net.IP
	path   string
	oots   *dns.SVCBOots
}

// readRecord reads one ServiceMode record of owner. A record with a
// mandatory key it does not understand is not usable (RFC 9462
// section 3), and nor is one with a mandatory key it does not hold,
// which is malformed (RFC 9460 section 8).
func readRecord(sv *dns.SVCB, extra []dns.RR, owner string) (svcbRecord,
	[]string) {
	r := svcbRecord{sv: sv, usable: true}
	var ignored []string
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
					r.usable = false
				}
			}
		case *dns.SVCBAlpn:
			r.alpns = v.Alpn
		case *dns.SVCBPort:
			r.port = int(v.Port)
		case *dns.SVCBIPv4Hint:
			r.hints = append(r.hints, v.Hint...)
		case *dns.SVCBIPv6Hint:
			r.hints = append(r.hints, v.Hint...)
		case *dns.SVCBDoHPath:
			r.path = v.Template
		case *dns.SVCBOots:
			r.oots = v
		}
	}
	for _, k := range mandatory {
		if !present[k] {
			ignored = append(ignored, "mandatory "+k.String()+" absent")
			r.usable = false
		}
	}
	r.target = dns.Fqdn(sv.Target)
	if r.target == "." {
		r.dot, r.target = true, dns.Fqdn(owner)
	}
	for _, x := range extra {
		if !strings.EqualFold(x.Header().Name, r.target) {
			continue
		}
		switch a := x.(type) {
		case *dns.A:
			r.extra = append(r.extra, a.A)
		case *dns.AAAA:
			r.extra = append(r.extra, a.AAAA)
		}
	}
	return r, ignored
}

// svcbSignal is what an answer says for one owner.
type svcbSignal struct {
	style   string // styleAuth, styleResolver, or "": none
	records int    // ServiceMode records of the owner
	eps     []svcbEP
	alias   string // the target of an AliasMode record, "" if none
	ignored []string
	// For an auth-style signal: udp's weight (-1 when the signal
	// names none), and how many encrypted transports it offers with
	// a weight above 1.
	udp     int
	offered int
}

// readSignal reads the SVCB records for owner in an answer. Records
// that carry oots make an auth-style signal, read as tdns-imr reads
// it (ootsEndpoints); records with alpn and no oots make a
// resolver-style one, read by alpn (alpnEndpoints). An AliasMode
// record is returned for the caller to follow; the ServiceMode
// records beside it do not count (RFC 9460 section 2.4.1).
func readSignal(answer, extra []dns.RR, owner string) svcbSignal {
	s := svcbSignal{udp: -1}
	var recs []svcbRecord
	for _, rr := range answer {
		sv, ok := rr.(*dns.SVCB)
		if !ok || !strings.EqualFold(sv.Hdr.Name, owner) {
			continue
		}
		if sv.Priority == 0 {
			if s.alias == "" {
				s.alias = dns.Fqdn(sv.Target)
			}
			continue
		}
		s.records++
		r, ign := readRecord(sv, extra, owner)
		s.ignored = append(s.ignored, ign...)
		recs = append(recs, r)
		if r.oots != nil {
			s.style = styleAuth
		}
	}
	if s.style == "" {
		for _, r := range recs {
			if len(r.alpns) > 0 {
				s.style = styleResolver
			}
		}
	}
	var ign []string
	switch s.style {
	case styleAuth:
		s.eps, s.udp, s.offered, ign = ootsEndpoints(recs)
	case styleResolver:
		s.eps, ign = alpnEndpoints(recs)
	default:
		for _, r := range recs {
			if r.usable {
				ign = append(ign, "no alpn")
			}
		}
	}
	s.ignored = append(s.ignored, ign...)
	sort.SliceStable(s.eps, func(i, j int) bool { return s.eps[i].prio < s.eps[j].prio })
	s.ignored = dedup(s.ignored)
	return s
}

// alpnEndpoints are the transports of a resolver-style signal: alpn
// dot, doq, and h2 (DoH) where the record has a dohpath (RFC 9461
// section 5). h3 and unknown alpns are left out.
func alpnEndpoints(recs []svcbRecord) (eps []svcbEP, ignored []string) {
	for _, r := range recs {
		if !r.usable {
			continue
		}
		if len(r.alpns) == 0 {
			ignored = append(ignored, "no alpn") // RFC 9461 4.1
			continue
		}
		for _, a := range r.alpns {
			kind := ""
			switch a {
			case "dot":
				kind = kindDoT
			case "doq":
				kind = kindDoQ
			case "h2":
				if r.path == "" {
					ignored = append(ignored, "h2 without dohpath")
					continue
				}
				kind = kindDoH
			default:
				ignored = append(ignored, "alpn "+a)
				continue
			}
			p := r.port
			if p == 0 {
				p = defaultPort(kind)
			}
			eps = append(eps, svcbEP{kind: kind, port: p, target: r.target,
				prio: r.sv.Priority, path: r.path, hints: r.hints,
				extra: r.extra, weight: -1})
		}
	}
	return eps, ignored
}

// ootsEndpoints are the transports of an auth-style signal that may
// get a share of the load: udp, and each encrypted transport with a
// weight above 1. doh goes to its record's dohpath, or with none to
// --doh-path (default /dns-query), as tdns-imr does. The records are combined as tdns-imr combines them
// (ootsCombine). do53 is dropped from a record with a target or a
// port, which it never carries. udp with no weight in the signal is
// at the server's own address, on the port discovery asked on; its
// weight is then the default, 100. tcp is never drawn (ootsPool).
func ootsEndpoints(recs []svcbRecord) (eps []svcbEP, udp, offered int,
	ignored []string) {
	var in []ootsRecord
	for i, r := range recs {
		if !r.usable {
			continue
		}
		if r.oots == nil {
			ignored = append(ignored, "record without oots")
			continue
		}
		raw, skipped := ootsWeights(r.oots)
		ignored = append(ignored, skipped...)
		if _, ok := raw["do53"]; ok && (!r.dot || r.port != 0) {
			delete(raw, "do53")
			ignored = append(ignored, "do53 with a target or port")
		}
		if len(raw) == 0 {
			continue
		}
		in = append(in, ootsRecord{rec: i, raw: raw,
			priority: r.sv.Priority, rdata: svcbRdata(r.sv)})
	}
	weights, from := ootsCombine(in)
	udp = -1
	if w, ok := weights[kindUDP]; ok {
		udp = int(w)
	}
	ep := func(kind string, r svcbRecord, w int) svcbEP {
		p := r.port
		if p == 0 && (!r.dot || isEncrypted(kind)) {
			p = defaultPort(kind)
		}
		e := svcbEP{kind: kind, port: p, target: r.target,
			prio: r.sv.Priority, hints: r.hints, extra: r.extra, weight: w}
		if kind == kindDoH {
			e.path = r.path
			if e.path == "" {
				// tdns-imr reads no dohpath and posts to /dns-query
				// (tdns v2/core/dnsclient.go, exchangeDoH): the
				// --doh-path default.
				e.path = dohPath
				if e.path == "" {
					e.path = "/dns-query"
				}
			}
		}
		return e
	}
	if udp >= 0 {
		eps = append(eps, ep(kindUDP, recs[from[kindUDP]], udp))
	} else {
		eps = append(eps, svcbEP{kind: kindUDP, weight: -1})
	}
	for _, k := range sortedKinds(weights) {
		w := weights[k]
		switch {
		case k == kindUDP:
		case k == kindTCP:
			ignored = append(ignored, fmt.Sprintf("tcp:%d (optional only)", w))
		case w <= 1:
			ignored = append(ignored, fmt.Sprintf("%s:%d not used", k, w))
		default:
			offered++
			eps = append(eps, ep(k, recs[from[k]], int(w)))
		}
	}
	return eps, udp, offered, ignored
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

// nameVerdict judges an endpoint of a resolver given by name and
// found through _dns.<name> (RFC 9462 section 5): verified when the
// certificate chain verifies and the certificate holds name in a
// dNSName subjectAltName (a wildcard that covers it counts), else
// unverified.
func nameVerdict(chainOK bool, leaf *x509.Certificate, name string) string {
	name = strings.TrimSuffix(name, ".")
	if chainOK && leaf != nil && name != "" && net.ParseIP(name) == nil &&
		leaf.VerifyHostname(name) == nil {
		return verdictVerified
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
	weight   int // oots weight; -1 for none
	share    int // its weight in the draw over the target's endpoints
	verdict  string
	note     string
}

// discovery is what was found for one target, and how.
type discovery struct {
	target  string
	own     []net.IP // the target's addresses, of the family asked for
	server  string   // own[0] at the discovery port
	name    string   // the name asked about, "" for none
	stype   string   // typeResolver, typeAuth, or "": no answer
	why     string   // what told the type
	asked   []string // a line per question asked, and its outcome
	judge   string   // judgeByAddress, judgeByName, or "": none
	eps     []discovered
	ignored []string
	udpOnly bool   // an auth-style signal that leaves udp alone
	outcome string // why the target stays with udp, "" if it does not
}

// plainPort is the port discovery asks on: --port if given, else 53.
func plainPort() string {
	if trafficPort > 0 {
		return strconv.Itoa(trafficPort)
	}
	return "53"
}

func plainPortNum() int {
	p, _ := strconv.Atoi(plainPort())
	return p
}

// dnsQuery asks server for qname of qtype with RD set, over UDP, and
// over TCP when the answer is truncated or none comes. Each try takes
// a --max-qps slot and carries --privacy, like every other query of
// the run. Any rcode is an answer. A response that does not unpack in
// full (a malformed SvcParam fails the whole message) still has its
// header, and is returned with the error: the RA bit and the rcode
// can be read off it. Only no response at all leaves r nil.
func dnsQuery(server, qname string, qtype uint16) (*dns.Msg, error) {
	m := new(dns.Msg)
	m.SetQuestion(qname, qtype) // sets RD
	m.SetEdns0(ednsUDPSize, false)
	addPrivacy(m, privacy)
	c := &dns.Client{Net: "udp", Timeout: discoverTimeout}
	ceiling.wait()
	r, _, err := c.Exchange(m, server)
	if r != nil && err != nil && r.Response && r.Id == m.Id {
		return r, err // malformed; over TCP it would be the same
	}
	if err == nil && !r.Truncated {
		return r, nil
	}
	c.Net = "tcp"
	ceiling.wait()
	r2, _, err2 := c.Exchange(m, server)
	switch {
	case err2 == nil:
		return r2, nil
	case r2 != nil && r2.Response && r2.Id == m.Id:
		return r2, err2
	case err == nil:
		return r, nil // truncated, and TCP failed: what UDP gave
	}
	return nil, err
}

// svcbQuery asks server for qname SVCB (dnsQuery).
func svcbQuery(server, qname string) (*dns.Msg, error) {
	return dnsQuery(server, qname, dns.TypeSVCB)
}

// systemResolver is the first nameserver in /etc/resolv.conf, "" for
// none. A variable, so that tests can stand in for it.
var systemResolver = func() string {
	cc, err := dns.ClientConfigFromFile("/etc/resolv.conf")
	if err != nil || len(cc.Servers) == 0 {
		return ""
	}
	return net.JoinHostPort(cc.Servers[0], cc.Port)
}

// lookupPTR is the first name the system resolver has for ip, "" for
// none. A variable, so that tests can stand in for it.
var lookupPTR = func(ip net.IP) string {
	res := systemResolver()
	rev, err := dns.ReverseAddr(ip.String())
	if res == "" || err != nil {
		return ""
	}
	r, err := dnsQuery(res, rev, dns.TypePTR)
	if err != nil || r.Rcode != dns.RcodeSuccess {
		return ""
	}
	for _, rr := range r.Answer {
		if p, ok := rr.(*dns.PTR); ok {
			return p.Ptr
		}
	}
	return ""
}

// reply is what came of one question: the rcode of the last response
// (-1 for none, -2 for one that did not unpack), an AliasMode record
// followed, and the signal read from it.
type reply struct {
	qname string // as asked
	owner string // whose records were read: qname, or the alias target
	rcode int
	err   error
	sig   svcbSignal
}

const (
	rcodeNoAnswer  = -1
	rcodeMalformed = -2
)

// matches says whether the reply is a signal whose style agrees with
// the server type. A reply that still holds an AliasMode record, the
// second one, or one to ".", is none: the ServiceMode records beside
// it do not count (RFC 9460 section 2.4.1).
func (r reply) matches(stype string) bool {
	if r.rcode != dns.RcodeSuccess || r.sig.alias != "" {
		return false
	}
	switch r.sig.style {
	case styleAuth:
		return stype == typeAuth
	case styleResolver:
		return stype == typeResolver
	}
	return false
}

// note adds a line on a question and its outcome.
func (d *discovery) note(qname, via, outcome string) {
	q := "asked " + qname + " SVCB"
	if via != "" {
		q += " (" + via + ")"
	}
	d.asked = append(d.asked, q+": "+outcome)
}

// describe says what a reply is, for its line.
func (d *discovery) describe(r reply) string {
	switch {
	case r.rcode == rcodeNoAnswer:
		return "no answer"
	case r.rcode == rcodeMalformed:
		return "malformed answer: " + r.err.Error()
	case r.rcode != dns.RcodeSuccess:
		if s, ok := dns.RcodeToString[r.rcode]; ok {
			return s
		}
		return "rcode " + strconv.Itoa(r.rcode)
	case r.sig.alias == ".":
		return "alias to ., no service"
	case r.sig.alias != "":
		return "alias again, to " + strings.TrimSuffix(r.sig.alias, ".") +
			"; not followed"
	case r.sig.records == 0:
		return "no SVCB"
	case r.sig.style == "":
		return "SVCB without alpn or oots"
	case r.matches(d.stype):
		return r.sig.style + " signal"
	}
	return r.sig.style + " signal, contradicts the type"
}

// ask asks server for qname SVCB and reads the reply (read). via
// names a server other than the target.
func (d *discovery) ask(server, qname, via string) reply {
	r, err := svcbQuery(server, qname)
	return d.read(server, qname, via, r, err)
}

// read reads the response r to qname, follows an AliasMode record in
// it once, from the same server, and notes each question asked and
// what came of it.
func (d *discovery) read(server, qname, via string, r *dns.Msg,
	err error) reply {
	rep := reply{qname: qname, owner: qname}
	rep.take(r, err)
	if a := rep.sig.alias; a != "" && a != "." {
		d.note(qname, via, "alias to "+strings.TrimSuffix(a, "."))
		alias := "alias"
		if via != "" {
			alias = via + ", alias"
		}
		r, err = svcbQuery(server, a)
		rep = reply{qname: qname, owner: a}
		rep.take(r, err)
		d.proveResolver(server, rep)
		d.note(a, alias, d.describe(rep))
		return rep
	}
	d.proveResolver(server, rep)
	d.note(qname, via, d.describe(rep))
	return rep
}

// proveResolver makes the target a resolver when it gave a
// resolver-style answer to _dns.resolver.arpa, whatever its RA bit
// said: only a resolver answers that special-use name (RFC 9462
// section 4). Quad9 answers it with RA clear. It counts only for an
// answer from the target itself, first question or second.
func (d *discovery) proveResolver(server string, rep reply) {
	if server != d.server || d.stype == typeResolver ||
		!strings.EqualFold(rep.qname, "_dns."+resolverArpa) ||
		!rep.matches(typeResolver) {
		return
	}
	d.stype, d.why = typeResolver, "answers resolver.arpa"
}

// take fills in the reply from response r and error err.
func (rep *reply) take(r *dns.Msg, err error) {
	switch {
	case r == nil:
		rep.rcode, rep.err = rcodeNoAnswer, err
	case err != nil:
		rep.rcode, rep.err = rcodeMalformed, err
	default:
		rep.rcode = r.Rcode
		if r.Rcode == dns.RcodeSuccess {
			rep.sig = readSignal(r.Answer, r.Extra, rep.owner)
		}
	}
}

// discover finds the transports target offers, and decides from the
// server's answer what kind of server it is:
//
//  1. The first question is a guess: _dns.<name> SVCB for a target
//     with a name (a hostname, or --server-name), else
//     _dns.resolver.arpa SVCB (RFC 9462 section 4).
//  2. The RA bit of the response, whatever its rcode, gives the type:
//     set, a resolver; clear, an auth server. But a resolver-style
//     answer to _dns.resolver.arpa proves a resolver, whatever RA says
//     (proveResolver).
//  3. The right question for a resolver is _dns.resolver.arpa, for an
//     auth server _dns.<name>.
//  4. A positive answer whose style agrees with the type is used,
//     whichever question it answered. A resolver given by name that
//     recursed for _dns.<name> answers with the public record (RFC
//     9462 section 5), and its endpoints are judged by that name.
//  5. A negative answer to the right question leaves the target with
//     udp, but first an auth server that said NOTAUTH or REFUSED,
//     which it says for a zone it does not serve, has the system
//     resolver asked the same question.
//  6. A negative or contradicting answer to the wrong question has
//     the right question asked once. An auth server given as an
//     address is named by its PTR.
//  7. No response at all leaves the target with udp.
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
	d := &discovery{target: target, own: fam,
		server: net.JoinHostPort(fam[0].String(), plainPort()),
		name:   strings.TrimSuffix(serverName, ".")}
	if net.ParseIP(target) == nil {
		d.name = strings.TrimSuffix(target, ".")
	}
	first := "_dns." + resolverArpa
	if d.name != "" {
		first = "_dns." + dns.Fqdn(d.name)
	}

	r, err := svcbQuery(d.server, first)
	if r == nil {
		d.note(first, "", "no answer")
		d.stayUDP("no answer to discovery")
		return d, nil
	}
	d.stype, d.why = typeAuth, "RA clear"
	if r.RecursionAvailable {
		d.stype, d.why = typeResolver, "RA set"
	}
	got := d.read(d.server, first, "", r, err)

	right := "_dns." + resolverArpa
	if d.stype == typeAuth {
		right = ""
		if d.name != "" {
			right = "_dns." + dns.Fqdn(d.name)
		}
	}
	if strings.EqualFold(right, first) {
		d.settle(got)
		return d, nil
	}
	if got.matches(d.stype) {
		d.use(got)
		return d, nil
	}
	if right == "" {
		name := strings.TrimSuffix(lookupPTR(fam[0]), ".")
		found := name
		if found == "" {
			found = "none"
		}
		d.asked = append(d.asked, fmt.Sprintf(
			"asked PTR of %s (system resolver): %s", fam[0], found))
		if name == "" {
			d.stayUDP("no name (no PTR); give --server-name")
			return d, nil
		}
		d.name, right = name, "_dns."+dns.Fqdn(name)
	}
	d.settle(d.ask(d.server, right, ""))
	return d, nil
}

// settle takes the answer to the right question: a signal that
// matches the type is used. Otherwise an auth server that said
// NOTAUTH or REFUSED has the system resolver asked the same question,
// and failing that, the target stays with udp.
func (d *discovery) settle(got reply) {
	if got.matches(d.stype) {
		d.use(got)
		return
	}
	if d.stype == typeAuth && (got.rcode == dns.RcodeNotAuth ||
		got.rcode == dns.RcodeRefused) {
		res := systemResolver()
		switch {
		case res == "":
			d.asked = append(d.asked, "no system resolver to ask")
		case res != d.server:
			if alt := d.ask(res, got.qname, "system resolver"); alt.matches(d.stype) {
				d.use(alt)
				return
			}
		}
	}
	d.stayUDP("no transport signal")
}

// stayUDP gives the target the one endpoint it has without a signal:
// udp at its own address, on --port or 53. why says what was missing.
func (d *discovery) stayUDP(why string) {
	d.outcome, d.judge = why, ""
	d.eps = []discovered{{kind: kindUDP, ip: d.own[0], port: plainPortNum(),
		weight: -1, share: 1}}
}

// warning is the line that says the target stays with udp, and why;
// "" when it does not.
func (d *discovery) warning() string {
	if d.outcome == "" {
		return ""
	}
	who := d.target
	if d.stype != "" {
		who = d.stype + " " + who
	}
	sep := ", "
	if strings.Contains(d.outcome, ";") {
		sep = "; "
	}
	return who + ": " + d.outcome + sep + "staying with udp"
}

// use turns a signal into the target's endpoints: the addresses of
// each one's target name, its TLS name, and its share of the load.
// A resolver's endpoints are judged: by address when they came
// through resolver.arpa, else by the name asked about.
func (d *discovery) use(got reply) {
	ddr := dns.IsSubDomain(resolverArpa, got.qname)
	if d.stype == typeResolver {
		d.judge = judgeByName
		if ddr {
			d.judge = judgeByAddress
		}
	}
	d.ignored = append(d.ignored, got.sig.ignored...)
	owner := got.owner
	for _, ep := range got.sig.eps {
		if ep.target == "" {
			// udp the signal does not name: the server itself.
			d.eps = append(d.eps, discovered{kind: kindUDP, ip: d.own[0],
				port: plainPortNum(), weight: -1})
			continue
		}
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
			d.ignored = append(d.ignored, ep.kind+": no address for "+
				strings.TrimSuffix(ep.target, "."))
			continue
		}
		// TLS sends and checks the target name, never resolver.arpa
		// (RFC 9462 section 6.3), nor a _dns owner name.
		sni := strings.TrimSuffix(ep.target, ".")
		if !named {
			sni = d.name
		}
		httpHost := sni
		if ddr {
			// The URI host is the resolver's own address
			// (RFC 9462 section 6.3); newEndpoint brackets an
			// IPv6 one and adds the port.
			httpHost = d.own[0].String()
		}
		port := ep.port
		if port == 0 {
			port = plainPortNum()
		}
		for _, ip := range chooseAddrs(ok, d.own) {
			d.eps = append(d.eps, discovered{kind: ep.kind, ip: ip,
				port: port, sni: sni, httpHost: httpHost, path: ep.path,
				weight: ep.weight})
		}
	}
	d.ignored = dedup(d.ignored)
	if got.sig.style == styleAuth {
		d.shareOOTS(got.sig)
	} else {
		for i := range d.eps {
			d.eps[i].share = 1
		}
	}
	if len(d.eps) == 0 {
		d.stayUDP("no usable transport in signal")
		return
	}
	if d.judge != "" {
		for i := range d.eps {
			judge(&d.eps[i], d.judge, d.own[0], d.name)
		}
	}
}

// shareOOTS gives the endpoints of an auth-style signal their shares,
// tdns-imr's (ootsPool) over the transports that have an endpoint
// here: one with no address of the family asked for is left out, as
// if the signal did not name it. A transport at several addresses
// shares its part among them. Endpoints with no share are dropped.
// With no encrypted transport in the pool, udp has it all; if the
// signal offered some and none is usable, the target stays with udp.
func (d *discovery) shareOOTS(sig svcbSignal) {
	enc := map[string]uint8{}
	n := map[string]int{}
	for _, e := range d.eps {
		n[e.kind]++
		if isEncrypted(e.kind) {
			enc[e.kind] = uint8(e.weight)
		}
	}
	pool := ootsPool(enc, sig.udp)
	if len(pool) == 0 || (len(pool) == 1 && pool[kindUDP] > 0) {
		if sig.offered > 0 {
			d.eps = nil // stayUDP says why
			return
		}
		d.udpOnly = true
		pool = map[string]int{kindUDP: poolScale}
		if n[kindUDP] == 0 {
			// udp:0 and nothing else: udp stays the last resort,
			// at the server itself.
			d.eps = append(d.eps, discovered{kind: kindUDP, ip: d.own[0],
				port: plainPortNum(), weight: sig.udp})
			n[kindUDP] = 1
		}
	}
	var kept []discovered
	for _, e := range d.eps {
		if w := pool[e.kind]; w > 0 {
			e.share = max(w/n[e.kind], 1)
			kept = append(kept, e)
		}
	}
	d.eps = kept
}

// judge handshakes with a resolver's endpoint and sets its verdict:
// by address (ddrVerdict) or by name (nameVerdict). The handshake is
// not a query, and takes no --max-qps slot.
func judge(e *discovered, how string, resolverIP net.IP, name string) {
	verdict := func(chainOK bool, leaf *x509.Certificate) string {
		if how == judgeByName {
			return nameVerdict(chainOK, leaf, name)
		}
		return ddrVerdict(chainOK, leaf, resolverIP, e.ip)
	}
	certs, err := peerCerts(e)
	if err != nil {
		e.verdict = verdict(false, nil)
		e.note = "handshake: " + err.Error()
		return
	}
	if len(certs) == 0 {
		e.verdict = verdict(false, nil)
		return
	}
	inter := x509.NewCertPool()
	for _, c := range certs[1:] {
		inter.AddCert(c)
	}
	_, verr := certs[0].Verify(x509.VerifyOptions{Intermediates: inter})
	chainOK := verr == nil
	if verr != nil {
		e.note = "chain: " + verr.Error()
	}
	e.verdict = verdict(chainOK, certs[0])
	if chainOK && e.verdict != verdictVerified {
		if how == judgeByName {
			e.note = "no dNSName SAN " + name
		} else {
			e.note = "no iPAddress SAN " + resolverIP.String()
		}
	}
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
// --ddr-strict a resolver's that are verified or opportunistic.
func (d *discovery) usable() []discovered {
	if d.judge == "" || !ddrStrict {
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

// verdict is what the first line says came of discovery.
func (d *discovery) verdict() string {
	if d.outcome != "" {
		return d.outcome
	}
	if d.udpOnly {
		return "signal: udp only"
	}
	n := 0
	for _, e := range d.eps {
		if e.verdict == verdictUnverified {
			n++
		}
	}
	total := fmt.Sprintf("%d endpoints", len(d.eps))
	if len(d.eps) == 1 {
		total = "1 endpoint"
	}
	switch {
	case n == 0:
		return "ok: " + total
	case ddrStrict:
		return fmt.Sprintf("%d of %s refused (--ddr-strict)", n, total)
	}
	return fmt.Sprintf("warning: %d of %s unverified", n, total)
}

// fit writes line, within 72 columns where it can: a line that is
// wider is broken after the last of seps that fits, and the rest goes
// on a line of its own, indented by indent.
func fit(w io.Writer, line, indent string, seps ...string) {
	if len(line) > 72 {
		cut := -1
		for _, sep := range seps {
			cut = max(cut, strings.LastIndex(line[:72], sep))
		}
		if cut > 0 {
			fmt.Fprintln(w, line[:cut+1])
			fmt.Fprintln(w, indent+line[cut+2:])
			return
		}
	}
	fmt.Fprintln(w, line)
}

// fitPair writes first and rest on one line when that fits in 72
// columns, else rest on a line of its own, indented by indent.
func fitPair(w io.Writer, first, rest, indent string) {
	if len(first)+1+len(rest) <= 72 {
		fmt.Fprintln(w, first+" "+rest)
		return
	}
	fmt.Fprintln(w, first)
	fmt.Fprintln(w, indent+rest)
}

// print writes what was found: the type and the verdict first, then a
// line per question asked, a line per endpoint with its share of the
// load, what was left out, and the warning if the target stays with
// udp. All within 72 columns.
func (d *discovery) print(w io.Writer) {
	head := "discover " + d.target + ": "
	if d.stype != "" {
		head += d.stype + " (" + d.why + "): "
	}
	fitPair(w, strings.TrimSuffix(head, " "), d.verdict(), "  ")
	for _, a := range d.asked {
		// The question holds no ": ", the outcome may.
		q, outcome, _ := strings.Cut(a, ": ")
		fitPair(w, "  "+q+":", outcome, "      ")
	}
	total := 0
	for _, e := range d.eps {
		total += e.share
	}
	for _, e := range d.eps {
		addr := net.JoinHostPort(e.ip.String(), strconv.Itoa(e.port))
		line := fmt.Sprintf("  %s %s", e.kind, addr)
		if total > 0 {
			line += fmt.Sprintf(" %d%%", (e.share*100+total/2)/total)
		}
		if e.weight >= 0 {
			line += fmt.Sprintf(" weight %d", e.weight)
		}
		if e.verdict != "" {
			line += " " + e.verdict
		}
		var more []string
		if e.kind != kindUDP && e.kind != kindTCP {
			more = append(more, e.sni, e.path)
		}
		for _, m := range more {
			if m == "" {
				continue
			}
			if len(line)+1+len(m) > 72 {
				fmt.Fprintln(w, line)
				line = "     "
			}
			line += " " + m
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
		line := "  ignored:"
		for i, x := range d.ignored {
			if i > 0 {
				line += ","
			}
			if len(line)+1+len(x) > 72 {
				fmt.Fprintln(w, line)
				line = "   "
			}
			line += " " + x
		}
		fmt.Fprintln(w, line)
	}
	if wl := d.warning(); wl != "" {
		fit(w, wl, "  ", "; ", ", ")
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
			continue
		}
		d.print(w)
		t := &target{key: name}
		var weights []int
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
			weights = append(weights, e.share)
		}
		if len(t.eps) == 0 {
			fmt.Fprintf(w, "discover %s: nothing usable, target dropped\n",
				name)
			continue
		}
		t.setWeights(weights)
		if probe {
			probeTarget(t, qnames)
		}
		targets = append(targets, t)
	}
	return targets
}
