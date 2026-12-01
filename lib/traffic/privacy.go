package traffic

import (
	"fmt"
	"log"
	"os"
	"strings"

	"github.com/miekg/dns"
	"github.com/spf13/pflag"
)

// The PRIVACY EDNS(0) option, encoded here rather than imported. The
// reference is tdns, v2/edns0/edns0_privacy.go and edns0_defs.go
// (EDNS0_PRIVACY_OPTION_CODE), and the "+privacy" option of dog in
// cmdv2/dog/dog.go. Importing github.com/johanix/tdns/v2/edns0 is not
// possible: its go.mod requires tdns/v2/core at a zero pseudo-version
// behind a local replace, which no other module can resolve.
//
// The payload is exactly one octet. In a query it is the level the
// client asks for; in a response it is what the resolver did.
const privacyOptionCode = 65007

// ednsUDPSize is the UDP payload size of the OPT RR a query gets when
// it carries the option and had no OPT of its own.
const ednsUDPSize = 1232

// privacyLevel is the query octet: how much the client cares that the
// resolver fetches its data over an encrypted transport.
type privacyLevel uint8

const (
	privacyNone          privacyLevel = 0 // no opinion, sent as such
	privacyOpportunistic privacyLevel = 1 // encrypted if available
	privacyStrict        privacyLevel = 2 // encrypted or fail
)

func (l privacyLevel) String() string {
	switch l {
	case privacyNone:
		return "none"
	case privacyOpportunistic:
		return "opportunistic"
	case privacyStrict:
		return "strict"
	}
	return fmt.Sprintf("unknown(%d)", uint8(l))
}

// parsePrivacyLevel takes the spellings tdns's ParsePrivacyLevel takes:
// the number or the name, in any case.
func parsePrivacyLevel(s string) (privacyLevel, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "0", "none", "no", "off":
		return privacyNone, nil
	case "1", "opportunistic", "opp":
		return privacyOpportunistic, nil
	case "2", "strict":
		return privacyStrict, nil
	}
	return privacyNone, fmt.Errorf("unknown privacy level %q (want "+
		"none|opportunistic|strict, or 0|1|2)", s)
}

// The response octet: what the resolver did to get the answer.
const (
	privacyCleartext = 0 // fetched over an unencrypted transport
	privacyEncrypted = 1 // fetched over an encrypted transport
	privacyCached    = 2 // from cache: nothing said about transport
)

// edePrivacyUnavailable is the tdns private EDE code
// EDEPrivacyRequestedUnavailable: privacy was asked for, but only an
// unencrypted transport was available. In edns0_ede.go it is the 14th
// entry of the block that starts at 513 + iota.
const edePrivacyUnavailable = 526

// privacyChoice is what --privacy asked for: whether queries carry the
// option at all, and with which level. The zero value sends nothing.
type privacyChoice struct {
	on    bool
	level privacyLevel
}

// privacy is --privacy, or battery's +privacy.
var privacy privacyChoice

// String is the level's name, or "" when the option is not sent: the
// form a reconfigure carries it in.
func (p *privacyChoice) String() string {
	if !p.on {
		return ""
	}
	return p.level.String()
}

// Set takes a --privacy value. A bare --privacy comes here as
// "strict", its NoOptDefVal.
func (p *privacyChoice) Set(s string) error {
	l, err := parsePrivacyLevel(s)
	if err != nil {
		return err
	}
	*p = privacyChoice{on: true, level: l}
	return nil
}

func (p *privacyChoice) Type() string { return "level" }

// privacyFlag registers --privacy on fs, bound to p. A bare --privacy
// is strict, as a bare +privacy is in dog.
func privacyFlag(fs *pflag.FlagSet, p *privacyChoice) {
	f := fs.VarPF(p, "privacy", "", "PRIVACY EDNS(0) option on every "+
		"query:\nstrict, opportunistic or none. A bare\n--privacy is "+
		"strict; a level needs the =")
	f.NoOptDefVal = "strict"
}

// parsePrivacyChoice is the inverse of String: "" is off.
func parsePrivacyChoice(s string) (privacyChoice, error) {
	if s == "" {
		return privacyChoice{}, nil
	}
	var p privacyChoice
	err := p.Set(s)
	return p, err
}

// privacyShown names a choice in a reply or a log line.
func privacyShown(s string) string {
	if s == "" {
		return "off"
	}
	return s
}

// addPrivacy puts the option on m with p's level, replacing any it had,
// and gives m an OPT RR if it has none (UDP size 1232, DO clear). The
// OPT m already has keeps its size, flags and other options. With p
// off, m is left as it is.
func addPrivacy(m *dns.Msg, p privacyChoice) {
	if !p.on {
		return
	}
	opt := m.IsEdns0()
	if opt == nil {
		m.SetEdns0(ednsUDPSize, false)
		opt = m.IsEdns0()
	}
	var kept []dns.EDNS0
	for _, o := range opt.Option {
		if l, ok := o.(*dns.EDNS0_LOCAL); ok && l.Code == privacyOptionCode {
			continue
		}
		kept = append(kept, o)
	}
	opt.Option = append(kept, &dns.EDNS0_LOCAL{Code: privacyOptionCode,
		Data: []byte{byte(p.level)}})
}

// Slots of the privacy counts: the response octet, then a value that
// is none of the three, then no well-formed option at all.
const (
	privSlotOther  = 3
	privSlotAbsent = 4
	privSlots      = 5
)

// privacyOf reads the PRIVACY status and the privacy-unavailable EDE
// off a response. A PRIVACY option whose length is not 1 is skipped,
// as tdns skips it: a malformed one alone counts as absent.
func privacyOf(r *dns.Msg) (slot int, unavailable bool) {
	slot = privSlotAbsent
	opt := r.IsEdns0()
	if opt == nil {
		return slot, false
	}
	for _, o := range opt.Option {
		switch v := o.(type) {
		case *dns.EDNS0_LOCAL:
			if v.Code != privacyOptionCode || len(v.Data) != 1 ||
				slot != privSlotAbsent {
				continue
			}
			switch v.Data[0] {
			case privacyCleartext, privacyEncrypted, privacyCached:
				slot = int(v.Data[0])
			default:
				slot = privSlotOther
			}
		case *dns.EDNS0_EDE:
			if v.InfoCode == edePrivacyUnavailable {
				unavailable = true
			}
		}
	}
	return slot, unavailable
}

// unencryptedKinds lists the cleartext transports among kinds, once
// each, in the order they first appear.
func unencryptedKinds(kinds []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, k := range kinds {
		if (k == kindUDP || k == kindTCP) && !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	return out
}

func endpointKinds(ts []*target) []string {
	var kinds []string
	for _, t := range ts {
		for _, ep := range t.eps {
			kinds = append(kinds, ep.kind)
		}
	}
	return kinds
}

// privacyWarning is the warning dog gives for a strict request over an
// unencrypted hop to the resolver itself, or "" when none is due: the
// query names travel to the target in cleartext. Opportunistic gets
// none, as in dog: accepting cleartext is what it asked for. It warns
// and does not refuse.
func privacyWarning(p privacyChoice, kinds []string) string {
	if !p.on || p.level != privacyStrict {
		return ""
	}
	plain := unencryptedKinds(kinds)
	if len(plain) == 0 {
		return ""
	}
	return fmt.Sprintf("warning: strict privacy over unencrypted %s: "+
		"names leak", strings.Join(plain, ", "))
}

// isPrivacyLevelWord reports whether a stray argument is a level, as
// left behind by "--privacy none": --privacy takes its level only
// after "=", so the "none" is an argument and the level is strict.
func isPrivacyLevelWord(s string) bool {
	_, err := parsePrivacyLevel(s)
	return err == nil
}

// checkPrivacyArgv refuses "--privacy LEVEL" written with a space. The
// bare flag means strict, so "--privacy none" would send strict and
// take "none" for an argument: for battery a zone, for the others
// nothing at all. argv is the command line after the program name.
func checkPrivacyArgv(argv []string) error {
	for i, a := range argv {
		if a == "--" {
			return nil
		}
		if a == "--privacy" && i+1 < len(argv) &&
			isPrivacyLevelWord(argv[i+1]) {
			return fmt.Errorf("--privacy %s: write --privacy=%s; a "+
				"bare --privacy is strict", argv[i+1], argv[i+1])
		}
	}
	return nil
}

// checkPrivacyFlag is the start-up check of --privacy for run, rampup
// and dga: the flag itself was parsed by pflag.
func checkPrivacyFlag() {
	if err := checkPrivacyArgv(os.Args[1:]); err != nil {
		log.Fatal(err)
	}
}

// dogOption takes one of battery's dig-style "+" arguments. Only
// +privacy and +pr are known, with an optional =level; bare is strict,
// as in dog.
func dogOption(arg string) (privacyChoice, error) {
	name, val, hasVal := strings.Cut(arg[1:], "=")
	switch strings.ToLower(name) {
	case "privacy", "pr":
	default:
		return privacyChoice{}, fmt.Errorf("unknown option %s: battery "+
			"takes +privacy[=level], +pr[=level]", arg)
	}
	if !hasVal {
		return privacyChoice{on: true, level: privacyStrict}, nil
	}
	l, err := parsePrivacyLevel(val)
	if err != nil {
		return privacyChoice{}, fmt.Errorf("%s: %v", arg, err)
	}
	return privacyChoice{on: true, level: l}, nil
}

// logPrivacy logs the level the queries carry, and the warning for a
// strict request over a cleartext transport when one is due.
func logPrivacy(ts []*target) {
	if !privacy.on {
		return
	}
	log.Printf("privacy: PRIVACY option on every query, level %s",
		privacy.level)
	if w := privacyWarning(privacy, endpointKinds(ts)); w != "" {
		log.Print(w)
	}
}

// batteryArgs splits battery's arguments, dig-style: @ADDR targets,
// +privacy or +pr options, and zones. Any other "+" argument is an
// error rather than a zone name.
func batteryArgs(args []string) (targets, zones []string,
	plus privacyChoice, err error) {
	for _, a := range args {
		switch {
		case strings.HasPrefix(a, "@"):
			if a == "@" {
				return nil, nil, plus, fmt.Errorf("empty @ target")
			}
			targets = append(targets, a[1:])
		case strings.HasPrefix(a, "+"):
			p, err := dogOption(a)
			if err != nil {
				return nil, nil, plus, err
			}
			if plus.on && p != plus {
				return nil, nil, plus, fmt.Errorf("%s: privacy "+
					"already given as %s", a, plus.level)
			}
			plus = p
		default:
			zones = append(zones, a)
		}
	}
	return targets, zones, plus, nil
}

// mergePrivacy combines --privacy and a +privacy argument: either
// alone, or both if they agree.
func mergePrivacy(flag, plus privacyChoice) (privacyChoice, error) {
	switch {
	case !plus.on:
		return flag, nil
	case flag.on && flag != plus:
		return flag, fmt.Errorf("--privacy=%s and +privacy=%s disagree",
			flag.level, plus.level)
	}
	return plus, nil
}
