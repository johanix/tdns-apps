package traffic

/*
 * The oots SvcParam (SvcParamKey 12): the transport signal of an
 * authoritative server. It is read the way tdns-imr reads it, so that
 * a load test sends a server the mix a tdns resolver would: records
 * are combined as tdns combineOOTSEndpoints does, and the shares are
 * those of tdns transportPool (tdns v2/imr/dnslookup.go), without
 * privacy.
 */

import (
	"bytes"
	"cmp"
	"slices"
	"sort"
	"strconv"

	"github.com/miekg/dns"
)

// ootsTokens are the tokens of an oots value that discovery acts on,
// as tdns-imr does: udp, tcp, dot, doq, doh, and do53, the deprecated
// shorthand for udp and tcp. Others are skipped.
var ootsTokens = map[string]bool{
	"udp": true, "tcp": true, "dot": true, "doq": true, "doh": true,
	"do53": true,
}

// isEncrypted says whether a transport is one the shares are drawn
// over by weight.
func isEncrypted(kind string) bool {
	return kind == kindDoT || kind == kindDoQ || kind == kindDoH
}

// ootsWeights reads an oots value: its tokens and their weights, a
// weight above 100 read as 100, and the tokens it skipped. The codec
// keeps every entry; leaving out the ones it does not act on is the
// consumer's job.
func ootsWeights(v *dns.SVCBOots) (raw map[string]uint8, skipped []string) {
	raw = map[string]uint8{}
	for _, e := range v.Oots {
		if !ootsTokens[e.Proto] {
			skipped = append(skipped, "oots token "+strconv.Quote(e.Proto))
			continue
		}
		raw[e.Proto] = min(e.Weight, 100)
	}
	return raw, skipped
}

// ootsRecord is one ServiceMode record of an auth-style signal.
type ootsRecord struct {
	rec      int              // the record's index in readSignal
	raw      map[string]uint8 // its tokens and weights
	priority uint16
	rdata    []byte // for the tie-break
}

// svcbRdata is rr's RDATA in wire form, which is also its canonical
// form (RFC 4034 section 6.2 lowercases no SVCB field), as tdns
// svcbRdata has it. nil when rr does not pack.
func svcbRdata(rr *dns.SVCB) []byte {
	bare := &dns.SVCB{
		Hdr:      dns.RR_Header{Name: ".", Rrtype: dns.TypeSVCB, Class: dns.ClassINET},
		Priority: rr.Priority,
		Target:   rr.Target,
		Value:    rr.Value,
	}
	buf := make([]byte, dns.Len(bare))
	off, err := dns.PackRR(bare, buf, 0, nil, false)
	if err != nil {
		return nil
	}
	return buf[11:off] // the root owner, type, class, TTL and RDLENGTH
}

// ootsCombine merges the records of a signal into one, as tdns
// combineOOTSEndpoints does: a transport named in several records
// takes its weight and its endpoint from the record that wins the
// tie-break (the lower priority, then the lower RDATA in canonical
// order, so "." before a target on equal priority). do53 then reads
// as udp and tcp, an explicit udp or tcp winning over it; the caller
// has already dropped it from a record with a target or a port.
// weights holds the tokens named, without absence defaults; from
// says which record each one's endpoint is.
func ootsCombine(recs []ootsRecord) (weights map[string]uint8,
	from map[string]int) {
	ranked := slices.Clone(recs)
	slices.SortStableFunc(ranked, func(a, b ootsRecord) int {
		if a.priority != b.priority {
			return cmp.Compare(a.priority, b.priority)
		}
		if (a.rdata == nil) != (b.rdata == nil) {
			if a.rdata == nil {
				return 1
			}
			return -1
		}
		return bytes.Compare(a.rdata, b.rdata)
	})
	weights, from = map[string]uint8{}, map[string]int{}
	for _, r := range ranked {
		for k, w := range r.raw {
			if _, taken := weights[k]; !taken {
				weights[k], from[k] = w, r.rec
			}
		}
	}
	if w, ok := weights["do53"]; ok {
		src := from["do53"]
		delete(weights, "do53")
		delete(from, "do53")
		for _, k := range []string{kindUDP, kindTCP} {
			if _, explicit := weights[k]; !explicit {
				weights[k], from[k] = w, src
			}
		}
	}
	return weights, from
}

// poolScale is what ootsPool scales weights by, as tdns does, so that
// a udp weight cut to its cap rounds down, never above it.
const poolScale = 100

// ootsPool is tdns transportPool without privacy: the weight each
// transport has in the draw, for a signal's weights (enc, the
// encrypted transports that are used, and udp's, -1 when the signal
// names none). Each encrypted transport with a weight above 1 is in
// the pool with it. udp has what they leave of 100, cut so that its
// share of the draw is no more than its own weight: udp:20,dot:60
// gives udp 20% and dot 80%, and udp:0 gives udp nothing. A signal
// that names no udp weight has 100, which caps nothing. tcp is never
// drawn: its weight caps the TCP a resolver chooses to start, and it
// chooses none. An empty pool means udp alone.
func ootsPool(enc map[string]uint8, udp int) map[string]int {
	pool := map[string]int{}
	sum := 0
	for k, w := range enc {
		if isEncrypted(k) && w > 1 {
			pool[k] = int(w) * poolScale
			sum += int(w)
		}
	}
	share := (100 - sum) * poolScale
	if udp >= 0 && udp < 100 {
		// udp's share is u/(u+sum); at most udp/100 means
		// u <= udp*sum/(100-udp).
		share = min(share, udp*sum*poolScale/(100-udp))
	}
	if share > 0 {
		pool[kindUDP] = share
	}
	return pool
}

// percents are the shares of a pool in percent, rounded, as tdns
// ExpectedShares gives them; an empty pool is udp alone.
func percents(pool map[string]int) map[string]int {
	if len(pool) == 0 {
		return map[string]int{kindUDP: 100}
	}
	total := 0
	for _, w := range pool {
		total += w
	}
	out := map[string]int{}
	for k, w := range pool {
		out[k] = (w*100 + total/2) / total
	}
	return out
}

// sortedKinds lists the kinds of m in the order the stats use.
func sortedKinds[V any](m map[string]V) []string {
	var ks []string
	for k := range m {
		ks = append(ks, k)
	}
	sort.Slice(ks, func(i, j int) bool { return transportOrder[ks[i]] < transportOrder[ks[j]] })
	return ks
}
