package traffic

import (
	"fmt"
	"strconv"
	"strings"
)

// The transports a query can go over.
const (
	kindUDP = "udp"
	kindTCP = "tcp"
	kindDoT = "dot"
	kindDoQ = "doq"
	kindDoH = "doh"
)

// transportSpec is one item of --transport: a transport and the port
// it was given, 0 if none.
type transportSpec struct {
	kind string
	port int
}

// defaultPort is the port a transport uses when neither the
// --transport item nor --port names one.
func defaultPort(kind string) int {
	switch kind {
	case kindDoT, kindDoQ:
		return 853
	case kindDoH:
		return 443
	default:
		return 53
	}
}

// effectivePort applies the precedence: the item's own port, then an
// explicitly given --port (portFlag > 0), then the transport default.
func effectivePort(spec transportSpec, portFlag int) int {
	if spec.port > 0 {
		return spec.port
	}
	if portFlag > 0 {
		return portFlag
	}
	return defaultPort(spec.kind)
}

// parseTransports parses --transport: a comma-separated list of
// name[:port] items, where both is udp,tcp, or the single word
// discover. Duplicates are kept: doq,doq sends twice as many queries
// over DoQ as over anything else listed once. An empty list is an
// error, not udp: a value that names nothing should not pass for one.
func parseTransports(s string) (specs []transportSpec, discover bool, err error) {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return nil, false, fmt.Errorf("no transport given")
	}
	for _, item := range strings.Split(s, ",") {
		item = strings.TrimSpace(item)
		name, portStr, hasPort := strings.Cut(item, ":")
		port := 0
		if hasPort {
			port, err = strconv.Atoi(portStr)
			if err != nil || port < 1 || port > 65535 {
				return nil, false, fmt.Errorf("%q: bad port", item)
			}
		}
		switch name {
		case kindUDP, kindTCP, kindDoT, kindDoQ, kindDoH:
			specs = append(specs, transportSpec{kind: name, port: port})
		case "both":
			specs = append(specs, transportSpec{kindUDP, port},
				transportSpec{kindTCP, port})
		case "discover":
			if hasPort {
				return nil, false, fmt.Errorf("%q: discover takes no port", item)
			}
			if discover {
				return nil, false, fmt.Errorf("discover given twice")
			}
			discover = true
		case "":
			return nil, false, fmt.Errorf("empty item in %q", s)
		default:
			return nil, false, fmt.Errorf("%q: unknown transport "+
				"(udp, tcp, dot, doq, doh, both, discover)", name)
		}
	}
	if discover && len(specs) > 0 {
		return nil, false, fmt.Errorf("discover cannot be mixed with " +
			"other transports")
	}
	return specs, discover, nil
}
