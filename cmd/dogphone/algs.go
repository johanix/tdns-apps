/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package main

import (
	"github.com/johanix/dnssec-algorithms/cross_rsdpg_128_small"
	"github.com/johanix/dnssec-algorithms/falcon1024"
	"github.com/johanix/dnssec-algorithms/falcon512"
	"github.com/johanix/dnssec-algorithms/mayo1"
	"github.com/johanix/dnssec-algorithms/mayo2"
	"github.com/johanix/dnssec-algorithms/mayo3"
	"github.com/johanix/dnssec-algorithms/mayo5"
	"github.com/johanix/dnssec-algorithms/mldsa65"
	"github.com/johanix/dnssec-algorithms/mldsa87"
	"github.com/johanix/dnssec-algorithms/registry"
	"github.com/johanix/dnssec-algorithms/slhdsa128s"
	"github.com/johanix/dnssec-algorithms/snova24_5_4"
	"github.com/johanix/dnssec-algorithms/snova25_8_3"
	"github.com/johanix/dnssec-algorithms/snova37_17_2"
	"github.com/johanix/tdns/v2/algorithms"
	"github.com/miekg/dns"
)

// linked are the algorithms of the registry that the app can validate with:
// three written in Go, and the ten of liboqs. The others need C libraries that
// have not been built for iOS: the app knows their names, and says that it
// cannot check their signatures.
var linked = map[string]func() dns.Algorithm{
	"MLDSA65":    func() dns.Algorithm { return mldsa65.New() },
	"MLDSA87":    func() dns.Algorithm { return mldsa87.New() },
	"SLHDSA128S": func() dns.Algorithm { return slhdsa128s.New() },

	"CROSSRSDPG128SMALL": func() dns.Algorithm { return cross_rsdpg_128_small.New() },
	"FALCON1024":         func() dns.Algorithm { return falcon1024.New() },
	"FALCON512":          func() dns.Algorithm { return falcon512.New() },
	"MAYO1":              func() dns.Algorithm { return mayo1.New() },
	"MAYO2":              func() dns.Algorithm { return mayo2.New() },
	"MAYO3":              func() dns.Algorithm { return mayo3.New() },
	"MAYO5":              func() dns.Algorithm { return mayo5.New() },
	"SNOVA24_5_4":        func() dns.Algorithm { return snova24_5_4.New() },
	"SNOVA25_8_3":        func() dns.Algorithm { return snova25_8_3.New() },
	"SNOVA37_17_2":       func() dns.Algorithm { return snova37_17_2.New() },
}

func init() {
	for _, a := range registry.Algorithms {
		if a.Name == "MLDSA44" { // built into tdns, at the codepoint it got from IANA
			continue
		}
		caps, facts := algorithms.Capabilities(a.Caps), algorithms.Facts(registry.AlgorithmFacts[a.Name])
		if impl, ok := linked[a.Name]; ok {
			algorithms.Register(a.Codepoint, impl(), caps, facts)
		} else {
			algorithms.RegisterMetadata(a.Codepoint, a.Name, caps, facts)
		}
	}
}
