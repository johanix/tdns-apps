/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package main

import (
	"github.com/johanix/dnssec-algorithms/mldsa65"
	"github.com/johanix/dnssec-algorithms/mldsa87"
	"github.com/johanix/dnssec-algorithms/registry"
	"github.com/johanix/dnssec-algorithms/slhdsa128s"
	"github.com/johanix/tdns/v2/algorithms"
	"github.com/miekg/dns"
)

// goAlgs are the algorithms of the registry that are written in Go. The others
// need C libraries that have not been built for iOS: the app knows their
// names, and says that it cannot check their signatures.
var goAlgs = map[string]func() dns.Algorithm{
	"MLDSA65":    func() dns.Algorithm { return mldsa65.New() },
	"MLDSA87":    func() dns.Algorithm { return mldsa87.New() },
	"SLHDSA128S": func() dns.Algorithm { return slhdsa128s.New() },
}

func init() {
	for _, a := range registry.Algorithms {
		if a.Name == "MLDSA44" { // built into tdns, at the codepoint it got from IANA
			continue
		}
		caps, facts := algorithms.Capabilities(a.Caps), algorithms.Facts(registry.AlgorithmFacts[a.Name])
		if impl, ok := goAlgs[a.Name]; ok {
			algorithms.Register(a.Codepoint, impl(), caps, facts)
		} else {
			algorithms.RegisterMetadata(a.Codepoint, a.Name, caps, facts)
		}
	}
}
