module tdns-dogphone

go 1.27

require (
	github.com/johanix/dnssec-algorithms v0.0.0-20261227080333-5d154198d00e
	github.com/johanix/tdns/v2 v2.0.0-20261227083935-601809d24624
	github.com/johanix/tdns/v2/algorithms v0.0.0-20261227083935-601809d24624
	github.com/miekg/dns v1.1.70
)

require (
	github.com/cloudflare/circl v1.6.3 // indirect
	github.com/johanix/tdns/v2/cache v0.0.0-20261227083935-601809d24624 // indirect
	github.com/johanix/tdns/v2/core v0.0.0-20261227083935-601809d24624 // indirect
	github.com/johanix/tdns/v2/edns0 v0.0.0-20261227083935-601809d24624 // indirect
	github.com/johanix/tdns/v2/imr v0.0.0-20261227083935-601809d24624 // indirect
	github.com/kr/text v0.2.0 // indirect
	github.com/open-quantum-safe/liboqs-go v0.0.0-20260310140033-75451133b94a // indirect
	github.com/quic-go/qpack v0.6.0 // indirect
	github.com/quic-go/quic-go v0.59.1 // indirect
	github.com/spf13/pflag v1.0.6 // indirect
	golang.org/x/crypto v0.52.0 // indirect
	golang.org/x/mod v0.35.0 // indirect
	golang.org/x/net v0.55.0 // indirect
	golang.org/x/sync v0.20.0 // indirect
	golang.org/x/sys v0.45.0 // indirect
	golang.org/x/text v0.37.0 // indirect
	golang.org/x/tools v0.44.0 // indirect
	gopkg.in/yaml.v3 v3.0.1 // indirect
)

// The johanix fork of miekg/dns, at the tag tdns/v2 is built with. A replace
// applies only in the main module, so the one in tdns/v2's go.mod does not
// reach here.
replace github.com/miekg/dns => github.com/johanix/dns v1.1.72-johanix.6
