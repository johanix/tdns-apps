# tdns-traffic — DNS Traffic Generator

A DNS query load generator with configurable QPS shapes, designed
for testing nameserver performance under various traffic patterns,
over UDP, TCP, DoT, DoQ and DoH with kept-open connections.

## Build

```
cd cmd/traffic && make
```

Produces the `tdns-traffic` binary (statically linked, CGO disabled), or build
the whole repo's packaged apps with `make -C cmd pkg`.

## Structure

`cmd/traffic/main.go` is the entire app: it wires up cobra and nothing else.
Everything it does lives in `lib/traffic`, which is where a second consumer
would reach it -- the reason the code is a library rather than a `package main`
is that `tdns-zonegen` generates the zones this is pointed at, and the two are
meant to be usable together.

The library hands its commands back rather than attaching them to a parent it
owns, so the app decides its own hierarchy: `tdns-traffic run`, not
`tdns-traffic traffic run` as the standalone tool used to require.

## Quick Start

```
# Simple run (foreground, trapezoid shape):
tdns-traffic run --shape trapezoid --max 5000 --cycle 2m \
   -t 192.0.2.1 --qname example.com

# With a qname file, a random prefix on 20% of the queries and a
# mix of query types:
tdns-traffic run --shape arch --max 3000 --cycle 90s \
   -t ns1.example.com --qname-file names.txt --random-prefix 20 \
   --qtype random

# Against a server on another port, over TCP:
tdns-traffic run --max 500 -t 127.0.0.1 --port 5300 \
   --transport tcp --qname example.com

# Over DoQ, DoT and UDP in turn, two connections each for DoQ and
# DoT (UDP takes a new socket per query), and never more than 800
# queries a second in all:
tdns-traffic run --max 5000 --max-qps 800 -t 192.0.2.1 \
   --transport doq:8853,dot,udp --conns 2 --qname example.com

# Over whatever transports the server says it offers, in the shares
# its transport signal gives:
tdns-traffic run --max 1000 -t ns1.example.com \
   --transport discover --zones example.com --random-label

# A fixed battery of 10000 queries, then the counts:
tdns-traffic battery @192.0.2.1 --transport doq:1234 \
   --random-label --qtype random --count 10000 \
   example.com example.net example.org

# Every query asking the resolver for strict privacy, and the
# PRIVACY status of the answers counted:
tdns-traffic battery @2001:db8::53 --transport dot,doq \
   --privacy --count 300 example.com

# As a background server (requires --maxtime):
tdns-traffic run --server --maxtime 1h --shape sine \
   --max 2000 -t 192.0.2.1 --qname example.com \
   --logfile /tmp/traffic.log
```

## Commands

### `run`

The main command. Sends DNS queries to one or more target
nameservers, varying the rate over time according to the selected
shape.

| Flag | Description |
|------|-------------|
| `--shape NAME` | QPS shape (default: `trapezoid`) |
| `--peaks N` | Number of peaks per cycle (for `peaks` shape, default: 3) |
| `-m, --max N` | The shape's peak: queries per second per target, over all qnames (default: 1000); see [Rate](#rate). Not a ceiling: that is `--max-qps` |
| `--max-qps N` | Hard ceiling on the queries per second of the whole process, over all targets, transports and qnames; see [The ceiling](#the-ceiling---max-qps) (default: 0, none) |
| `--cycle DUR` | Duration of one cycle (default: 2m) |
| `-t, --targets` | Target nameserver IPs or hostnames (comma-separated or repeated); a hostname means all its addresses |
| `--port N` | Port for every transport that has no `:port` of its own (default: the transport's: 53, 853 or 443) |
| `-4`, `-6` | Only the IPv4, or only the IPv6, addresses of the targets |
| `--qname NAME` | Single domain name to query |
| `--qname-file FILE` | File with base qnames, one per line |
| `--zones A,B,...` | Zones to query under, instead of `--qname`, `--qname-file` or the config |
| `--random-label` | A random leftmost label on the name of every query |
| `--labels-file FILE` | Labels, one per line (`#` comments), each put on every zone (or qname) |
| `--qtype TYPE` | RR type to ask for (default: `A`); `random` draws a type per query from a weighted mix of A, AAAA, MX, TXT, NS, SOA, CNAME, SRV, PTR, DS and DNSKEY |
| `--transport LIST` | `name[:port]` items, comma-separated: `udp` (default), `tcp`, `dot`, `doq`, `doh`; `both` is `udp,tcp`; or `discover`. Anything else is an error. See [Transports](#transports) |
| `--conns N` | Connections per target per transport, for tcp, dot, doq and doh (default: 1) |
| `--tls-verify` | Verify TLS certificates (default: not verified) |
| `--ca-file FILE` | PEM file of the CA certificates that `--tls-verify` and discovery's verdicts trust (default: the system's roots) |
| `--server-name NAME` | TLS server name, and the name discovery asks about first, for targets given as addresses |
| `--doh-path PATH` | DoH path (default: `/dns-query`) |
| `--ddr-strict` | With `discover`, refuse a resolver's unverified endpoints |
| `--privacy[=LEVEL]` | The PRIVACY EDNS(0) option on every query: `strict`, `opportunistic` or `none`; bare `--privacy` is strict. See [Privacy](#privacy---privacy) |
| `--random-prefix N` | Prepend a random 8-character label to the qname of N% of the queries (0-100, default: 0); a value outside 0-100 is an error |
| `--server` | Detach to the background once started (requires `--maxtime`); see [Server Mode](#server-mode-and-control) |
| `--maxtime DUR` | Maximum run time, counted from the start of the run (required with `--server`) |
| `--logfile FILE` | Log to file instead of stderr |

#### Rate

Each second the shape gives a fraction of `--max`, and that many
queries go to **each target** during that second, in total over all
the qnames. The qnames are taken in rotation: with `--max 3000` and
three qnames, each target gets 3000 qps at the peak, about 1000 per
name. Two targets get 3000 qps each.

The queries of a second are spread evenly over it rather than sent in
a burst, and the generator does not wait for one answer before it
sends the next query, so a slow server does not lower the rate it is
offered. Each query waits at most 1s for its answer, and at most
10000 queries wait at once (fewer if the open-file limit is lower,
since a UDP query holds a socket). A query that would go past that
cap is not sent, and the log says how many were not sent in that
second:

```
in-flight cap 10000 reached: 1834 of 12000 queries not sent
```

Query errors are logged once a second per endpoint (transport and
address), as a count and the last error. When the run ends it logs
the counts per transport: sent, answered, rcodes, timeouts, errors
and reconnects, and with `--privacy` the PRIVACY status of the
answers (see [Counts](#counts)).

A target that answers "no route to host" is dropped from the next
second on. When none is left, `run` idles until it is reconfigured,
and `rampup` and `dga` stop.

#### The ceiling: `--max-qps`

Many networks block a client that sends too many queries.
`--max-qps N` is a hard ceiling for that: the queries per second of
the whole process, over all targets, transports and qnames, in every
command, the probes, discovery and target lookups included (a lookup
of a target name counts as two, A and AAAA, an estimate: the system
resolver may send more, for search domains or retries, and those
the ceiling does not see). It overrides everything
else that sets a rate: `--max`, the shape, `battery --rate`. TLS and
QUIC handshakes are not queries and do not count.

The two are different things:

- `--max` is the shape's peak, **per target**. Two targets at
  `--max 3000` get 6000 qps between them at the peak.
- `--max-qps` is the **total** for the process, whatever the shape,
  the targets and the transports.

It is enforced where every query leaves: a token bucket with a burst
of 1, so no one-second window holds more than N+1 queries. Each
second's plan is also cut to the ceiling's share per target, so the
bucket is a guarantee rather than the bottleneck. The log says when
the ceiling starts or stops cutting the plan, not every second:

```
max-qps 800: planned 4991 qps (1 x 4991), capped to 1 x 800
```

A query whose slot would be more than a second away is not sent,
and counted. When the ceiling or the in-flight cap cuts a second
short, the target that goes first moves on every slot, so it is not
always the same targets that lose. A ceiling changed by a reconfigure
takes effect at once: the queries waiting for slots at the old rate
take new ones at the new rate.

#### Reconfiguring a running server

If a server instance is already running, `run` sends it the new
settings instead of starting a second instance. Shape, peaks, max,
max-qps, cycle, targets, qnames (with `--zones` and `--labels-file`
applied), random label, qtype, port, transport list, conns,
tls-verify, ca-file, server-name, doh-path, ddr-strict, random
prefix, privacy and `-4`/`-6` all take the new invocation's values,
defaults included. The `--ca-file` path is sent made absolute, and
the server reads the file.
The targets are resolved (or discovered) and probed again, new
connections are opened, and the old ones are closed once the queries
in flight on them are done. `--maxtime` and `--logfile` are ignored
on a reconfigure, and `run` says so; use `extend` to change the time
limit. `--server` needs no `--maxtime` on a reconfigure.

The running server logs any value it cannot use (an unknown shape
or transport, a port or prefix out of range, a `--ca-file` it cannot
read, targets none of which resolve) and keeps the one it had. The
port, `-4`/`-6` and the connection settings (transport list, conns,
tls-verify, ca-file, server-name, doh-path, ddr-strict) go with the
targets, since they say which
endpoints the targets become: if none of the new targets resolves,
or discovery finds nothing usable, the server keeps its targets and
all of these. `run` checks its flags before it sends them, so this
is mostly for hand-written control commands.

Defaults included means a reconfigure without `--max-qps` lifts the
ceiling, and one without `--privacy` turns the PRIVACY option off.
The reply says so whenever either changes:

```
Reconfigured. max-qps 800 -> none. privacy strict -> off.
```

A level the server cannot use (a hand-written command) is refused
in the reply, and the old one kept.

#### Transports

`--transport` is a comma-separated list of `name[:port]` items:

| Transport | What | Default port |
|-----------|------|--------------|
| `udp` | plain DNS over UDP | 53 |
| `tcp` | plain DNS over TCP | 53 |
| `dot` | DNS over TLS (RFC 7858) | 853 |
| `doq` | DNS over QUIC (RFC 9250) | 853 |
| `doh` | DNS over HTTPS, HTTP/2 (RFC 8484) | 443 |

`both` stays as a name for `udp,tcp`. An item's own port wins; else
an explicitly given `--port`; else the transport's default. So
`--transport doq:8853,dot,udp --port 5300` sends DoQ to 8853, and DoT
and UDP to 5300.

Queries to each target go round-robin over the list, so each
transport gets an equal share; list one twice to give it twice the
share. When the number of names and the number of transports share
a factor, the rotation shifts by one each time it lines up with the
rotation over the names again, so that every name meets every
transport (with 3 zones and 3 transports, plain round-robin would
send each zone over one transport only). Otherwise, one name among
them, it is plain round-robin.

Connections are kept open, so a load test measures queries and not
handshakes:

- **tcp** and **dot**: one kept-open connection, the queries
  pipelined over it and the answers matched by ID (RFC 7766). A
  query that times out keeps its ID until its answer comes, and that
  late answer is dropped; a connection holding 32768 such IDs is
  replaced by a new one.
- **doq**: one QUIC connection, with a new bidirectional stream per
  query: a 2-byte length prefix, message ID 0, and a FIN after the
  query (RFC 9250). Streams are opened without waiting: a query that
  finds the peer's stream limit reached is not sent, and counted as
  skipped, like the in-flight cap.
- **doh**: `POST application/dns-message` to `--doh-path`, over
  `net/http` with keep-alive and HTTP/2.
- **udp**: a new socket per query, as a stub resolver would.

`--conns N` opens N connections per target per transport (default
1; UDP has none to keep). A connection that fails or is closed by
the server is opened again by the next query that needs it, with
backoff between failed attempts (100ms doubling to 5s), and each
reopening is counted as a reconnect. For DoH, `net/http` opens it
again, and the backoff covers the connect, not the TLS handshake.

Certificates are not verified by default, since load is usually sent
to servers by address. `--tls-verify` turns verification on. The
name sent in SNI, and verified, is the target's hostname, or
`--server-name` for a target given as an address. The certificate is
verified against the system's roots, or against the CA certificates
in `--ca-file` (PEM) for servers with certificates from a CA of
their own, such as a test CA.

#### Discovery

`--transport discover` asks each target what kind of server it is
and which transports it offers, over plain DNS (`--port`, else 53),
and uses **every** transport it offers, not only the one of the
highest priority. The kind of server is decided from its answer,
not from how the target was written. The asking is tdns's discovery
package (`github.com/johanix/tdns/v2/core/discovery`), which
`dog +discover` uses too, so the two read a server the same way.

1. **The first question is a guess.** A target with a name (a
   hostname, or an address with `--server-name`) is asked for
   `_dns.<name> SVCB`; a bare address for `_dns.resolver.arpa. SVCB`
   (RFC 9462 section 4). It goes with RD set, over UDP, then over TCP
   if the answer is truncated or none comes. A truncated answer that
   no complete TCP answer replaces gives its header only: its records
   are not used. Like every discovery query it takes a `--max-qps`
   slot and carries `--privacy`.
2. **The RA bit of the response, whatever its rcode, gives the
   type:** set, a resolver; clear, an auth server. One exception: a
   resolver-style answer to `_dns.resolver.arpa.` proves a resolver,
   whatever RA says, since only resolvers answer that special-use
   name (RFC 9462). Quad9 answers it with RA clear. The report then
   says `resolver (answers resolver.arpa)`.
3. **The right question** for a resolver is `_dns.resolver.arpa.`,
   for an auth server `_dns.<its name>`.
4. **A positive answer is used when its style agrees with the type,**
   whichever question it answered. ServiceMode records that carry the
   oots SvcParam (key 12) are an auth-style signal; records with
   `alpn` and no oots a resolver-style one. A resolver given by name
   that recursed for `_dns.<name>` answers with the public record:
   that is RFC 9462 section 5, and it is used. A style that
   contradicts the type is said, and counts as no answer.
5. **A negative answer to the right question** (NXDOMAIN, NODATA,
   SERVFAIL, NOTAUTH, REFUSED, or no SVCB of that owner) leaves the
   target with **udp**, at its own address on `--port` or 53, with a
   warning; it is not dropped. An auth server that answered NOTAUTH
   or REFUSED may not serve the zone its `_dns` name is in, so the
   system resolver (the first in `/etc/resolv.conf`) is asked the
   same question first. Other rcodes say the signal does not exist.
6. **A negative or contradicting answer to the wrong question** has
   the right question asked once, and steps 4 and 5 applied to that.
   An auth server given as a bare address has no name to ask with: it
   is named by its PTR, through the system resolver. With no PTR it
   stays with udp, and the warning says to give `--server-name`.
7. **No response at all** leaves the target with udp, and a warning.

A CNAME chain in the answer is followed. Where the answer leads on,
by AliasMode or by a CNAME chain that ends at a name with no SVCB in
the answer, that name is asked once more, of the same server: one
step, whichever kind, and the report names it. A record that makes
a key mandatory that tdns-traffic does not understand is skipped (RFC
9462 section 3), and so is one that makes mandatory a key it does
not hold (RFC 9460 section 8); a skipped record does not decide the
style of the signal. An oots value that does not decode
(empty, cut short, a token twice) makes the whole message unreadable;
its header still gives the type, and the answer counts as negative.

**A resolver-style signal.** From ServiceMode records it takes alpn
`dot`, `doq` and `h2` (DoH; an `h2` record without `dohpath` is not
used, RFC 9461 section 5), `port` (default per alpn),
`ipv4hint`/`ipv6hint` and `dohpath` (a URI template, expanded for
POST: `/dns-query{?dns}` is `/dns-query`). `h3` and unknown alpns are
left out. The transports found share the load equally, round-robin.

**An auth-style signal** (the oots SvcParam, the tdns transport
signal) is read as tdns-imr reads it, so that a load test sends the
server the mix a tdns resolver would:

- The tokens are `udp`, `tcp`, `dot`, `doq` and `doh`, read
  lowercased, each with a weight from 0 to 100 (above 100 reads as
  100). `do53:N` reads as `udp:N` and `tcp:N`; it carries no target
  or port, and is ignored in a record that has one. An explicit `udp`
  or `tcp` wins over it. Other tokens are skipped. A record whose
  oots offers nothing after that (only other tokens, or only `do53`
  on a record with a target) is no signal, as for tdns-imr; a
  resolver-style record beside it is then read by alpn.
- A transport named in several records takes its weight and endpoint
  from the record of the lowest priority, then the lowest RDATA, so
  `.` before a target on equal priority (tdns
  `combineOOTSEndpoints`).
- An endpoint is the record's TargetName (the server's own address
  for `.`) on the record's `port`, else the transport's default. The
  port applies to every transport the record names. udp at `.` with
  no port is on the port discovery asked on. Reached through an
  AliasMode record, `.` names the alias target's host (the owner at
  the end of the alias without its `_dns.` label), as tdns-imr reads
  it: unless that host is the server itself, its addresses are looked
  up, and it is the endpoint's TLS name.
- **The shares are tdns-imr's** (tdns `transportPool`, without
  privacy). Each encrypted transport with a weight above 1 has that
  weight as its percentage of the target's queries; udp has what is
  left of 100, and no more than its own weight's share: `udp:20` caps
  udp at 20% of the queries. With no udp weight, udp's default is
  100, which caps nothing; `udp:0` sends none. tcp is never in the
  mix: its weight caps only the TCP a resolver chooses to start, and
  it chooses none.

  | Signal | udp | Encrypted |
  |--------|-----|-----------|
  | `doq:50` | 50% | doq 50% |
  | `dot:30,doq:30` | 40% | dot 30%, doq 30% |
  | `dot:80,doq:60` | 0% | dot 57%, doq 43% |
  | `udp:20,dot:60` | 20% | dot 80% |
  | `udp:0,dot:30` | 0% | dot 100% |
  | `dot:1` | 100% | none |

- `doh` goes to its record's `dohpath`, or, with none, to
  `--doh-path` (default `/dns-query`), as tdns-imr does: it reads no
  `dohpath`, and posts to `/dns-query`. (An alpn `h2` record still
  needs a `dohpath`, RFC 9461 section 5.)
- A transport with no address of the family asked for is left out,
  as if the signal did not name it, and the shares are worked out
  over the rest. A transport at several addresses splits its share
  evenly among them, without changing its part of the whole.
- No encrypted transport above weight 1: the target gets udp alone,
  and the report says `signal: udp only`, which is not a failure.
  Encrypted transports offered and none usable from here: the target
  stays with udp, and says so.

The queries go over the endpoints by a smooth weighted round-robin
(the kind nginx uses): deterministic, interleaved, every endpoint
getting exactly its share over a whole round, and mixed with the
rotation over the names as round-robin is, so that every name meets
every endpoint. `--max-qps` still caps the total.

The addresses of the target name come from the additional section,
then the hints, then by resolving the name, never for resolver.arpa;
`-4` and `-6` filter each source before the next is tried. When the
target's own address is among them, only that is used, so the load
stays where it was aimed. A target
name with no address left is not used, and listed as ignored; only
a `.` target (and one under resolver.arpa) stands for the address
that was asked, and falls back to it. TargetNames are honoured
without DNSSEC validation, which tdns-imr would require: this is a
load generator, pointed at servers by its operator.

The TLS name (SNI) and the DoH host: a resolver found by name is
authenticated by that name whatever the TargetName (RFC 9462 section
5), and that name is its SNI and its DoH host (RFC 9461 sections 3
and 5). A resolver found through resolver.arpa gets the TargetName as
SNI and its own address as the DoH host (RFC 9462 section 6.3). An
auth server's endpoint gets the TargetName, or the server's name for
`.`.

A resolver's endpoints get a verdict, from a handshake that counts
as no query. Found through resolver.arpa:

- **verified** (RFC 9462 section 4.2): the certificate chain verifies,
  and the certificate holds the resolver's address in an iPAddress
  subjectAltName;
- **opportunistic** (section 4.3): the resolver's address is private
  or local, and the endpoint is at that same address;
- **unverified**: neither.

Found through `_dns.<name>` (a resolver given by name, RFC 9462
section 5): **verified** when the chain verifies and the certificate
holds that name in a dNSName subjectAltName, else **unverified**. The
chain is verified against `--ca-file`, else the system's roots. An
unverified endpoint is warned about and used anyway; `--ddr-strict`
refuses it.

What was found is printed with the type and the verdict first, then
a line per question asked, a line per endpoint with its share of the
target's queries (and its oots weight, where there is one), and what
was left out:

```
discover 192.0.2.1: resolver (RA set): ok: 3 endpoints
  asked _dns.resolver.arpa. SVCB: resolver-style signal
  dot 192.0.2.1:853 33% verified dns.example.net
  doq 192.0.2.1:853 33% verified dns.example.net
  doh 192.0.2.1:443 33% verified dns.example.net /dns-query{?dns}
  ignored: alpn h3
```

```
discover ns1.example.com: auth server (RA clear): ok: 3 endpoints
  asked _dns.ns1.example.com. SVCB: auth-style signal
  udp 192.0.2.53:53 40%
  dot 192.0.2.53:853 30% weight 30 ns1.example.com
  doq 192.0.2.53:853 30% weight 30 ns1.example.com
  ignored: tcp:30 (optional only)
```

```
discover 192.0.2.53: auth server (RA clear): no transport signal
  asked _dns.resolver.arpa. SVCB: REFUSED
  asked PTR of 192.0.2.53 (system resolver): ns1.example.com
  asked _dns.ns1.example.com. SVCB: REFUSED
  asked _dns.ns1.example.com. SVCB (system resolver): NXDOMAIN
  udp 192.0.2.53:53 100%
auth server 192.0.2.53: no transport signal, staying with udp
```

`run` writes it to the log, `battery` to stdout.

#### Privacy: `--privacy`

`--privacy[=LEVEL]` puts the PRIVACY EDNS(0) option (code 65007) on
every query, as `dog +privacy` does. The option asks a resolver to
fetch the data over an encrypted transport between itself and the
authoritative servers. Only tdns-imr implements it today; any other
server ignores the option.

| Level | Octet | Asks for |
|-------|-------|----------|
| `none` (`0`, `no`, `off`) | 0 | nothing; the option is sent with 0 |
| `opportunistic` (`1`, `opp`) | 1 | encrypted if available, else cleartext |
| `strict` (`2`) | 2 | encrypted, or fail |

- A **bare `--privacy` is strict**, as a bare `+privacy` is in dog.
- A level needs the `=`: `--privacy=none`. `--privacy none` would be
  strict with an argument `none`, so it is refused with a hint.
- With no `--privacy` the option is not sent at all.
  `--privacy=none` sends it with 0, as dog does.
- `run`, `rampup`, `dga` and `battery` take it. `battery` also takes
  dog's `+privacy[=LEVEL]` and `+pr[=LEVEL]` as arguments.

Every query of the run carries it, over every transport: the load,
the probes and the discovery queries. A query with no OPT RR gets
one (UDP size 1232, DO clear); a query that already has one keeps
its size, flags and other options.

There is no warning for strict over **udp** or **tcp**: tdns-traffic
generates load, usually for random names, not private lookups. The
answers are counted by their PRIVACY status (see
[Counts](#counts)).

### `battery`

```
tdns-traffic battery @ADDR [@ADDR ...] [flags] ZONE [ZONE ...]
```

Sends a fixed number of queries and counts what came back. Dig-style:
the `@` arguments are the targets (`-t` works too), and the other
arguments are the zones the names are made from.

| Flag | Description |
|------|-------------|
| `--random-label` | A random leftmost label on a zone for every query |
| `--labels-file FILE` | Every label in the file on every zone |
| `--count N` | Total queries (default: one pass over the `--labels-file` names at each target, else 1000) |
| `--rate R` | Queries per second over all targets (default: 100), never over `--max-qps` |
| `--privacy[=LEVEL]` | The PRIVACY EDNS(0) option on every query; bare is strict. See [Privacy](#privacy---privacy) |

With neither `--random-label` nor `--labels-file`, the zones
themselves are asked. `--qtype random` gives the mix of query types,
and `--transport` (`discover` included), `--port`, `--conns`, `-4`/`-6`
and the TLS flags work as for `run`. Queries go round-robin over the
targets; a name goes to every target before the next name, so a
count of names times targets asks every target every name once.
There is no server mode; ^C stops early and still prints the counts.

```
tdns-traffic battery @192.0.2.1 --transport doq:1234 \
   --random-label --qtype random --count 10000 \
   example.com example.net example.org
```

As in dog, `+privacy[=LEVEL]` or `+pr[=LEVEL]` among the arguments
is `--privacy[=LEVEL]`; bare is strict. Given both ways, they must
agree. Any other `+` argument is an error, not a zone name.

```
tdns-traffic battery @192.0.2.1 +pr=opportunistic example.com
```

#### Counts

`battery` prints, at the end, per transport, and per target when there
are several: queries sent, answered, the rcodes, timeouts, errors and
reconnects. Plain counts: no latency, no loss statistics. Queries not
sent at all (in-flight cap, `--max-qps`, no QUIC stream free) are
counted as skipped.

```
battery: ok: 3000 of 3000 answered
                 sent answered timeouts   errors   reconn
udp              1000     1000        0        0        0
  NOERROR 667  NXDOMAIN 333
dot              1000     1000        0        0        0
  NOERROR 666  NXDOMAIN 334
doq              1000     1000        0        0        0
  NOERROR 667  NXDOMAIN 333
```

With `--privacy`, each transport (and target) also gets a line with
the PRIVACY status of the answers to the queries that carried the
option: **encrypted**, **cleartext**, **from cache** (the resolver
says nothing of the transport), **other** (a status it does not
know) or **absent** (no well-formed option in the answer). Then
**unavailable EDE**: the answers that carry tdns's EDE 526,
privacy requested but only an unencrypted transport available,
which strict gets with SERVFAIL. Only the counts that are not zero
are shown:

```
battery: ok: 30 of 30 answered
                 sent answered timeouts   errors   reconn
dot                15       15        0        0        0
  NOERROR 12  SERVFAIL 3
  privacy: encrypted 2  from cache 10  absent 3  unavailable EDE 3
doq                15       15        0        0        0
  NOERROR 15
  privacy: from cache 15
```

`run` logs the same lines when it ends.

### `stop`

Tells a running server to shut down gracefully.

### `extend <duration>`

Adds time to a running server's time limit. The limit counts from
when the server started: `--maxtime 1h` extended by 10m at minute 50
ends at minute 70. The reply says how much time is left. If the run
loop is too busy to take the extend within 3s (it is probing new
targets, say), the reply says it was not extended, and it was not.

```
tdns-traffic extend 45m
```

### `status`

Checks whether a server instance is running.

### `rampup` (legacy)

The original sawtooth command with explicit `--rampup`, `--sustain`,
and `--rampdown` phase durations. A ramp takes one step a second for
its length, and each step changes the rate by `--max` divided by the
ramp's length in seconds, but by at least 1 qps, so a ramp longer
than `--max` seconds ends early. The ramp up ends at `--max` and the
ramp down at 0. The ramp phases must be at least 1s. The rate means
the same as for `run`, and `--privacy` works as for `run`. Still
works, but `run` with `--shape` is preferred.

### `dga`

Domain Generation Algorithm mode. Generates query names
algorithmically using MD5+time or linear numbering, and each second
sends one query for the current name to each target, honouring
`--qtype`, `--port`, `--transport`, `--privacy` and `--max-qps`. The
name changes every 5 seconds.

| Flag | Description |
|------|-------------|
| `-S, --seed` | Seed string, at least 16 characters; md5+time only (linear ignores it) |
| `-A, --alg` | Algorithm: `md5+time` or `linear` |
| `-B, --basename` | Base domain for generated names |

## QPS Shapes

Shapes define how QPS varies over each cycle. The time `t` goes
from 0 (cycle start) to 1 (cycle end), and the shape function
returns a fraction of `--max` QPS.

| Shape | Description |
|-------|-------------|
| `sawtooth-up` | Linear rise, vertical drop |
| `sawtooth-down` | Vertical rise, linear drop |
| `triangle` | Linear rise then linear drop (symmetric) |
| `trapezoid` | Rise, sustain at max, drop (default) |
| `bowl` | Parabolic: high at edges, low in middle |
| `arch` | Parabolic: low at edges, high in middle |
| `sine` | Smooth sine wave (one full cycle) |
| `peaks` | Repeated parabolic peaks (use `--peaks N`) |

## Qname File Format

A plain text file with one domain name per line. Blank lines and
lines starting with `#` are ignored.

```
# Production zones
example.com
example.net

# Test zones
test.example.org
```

## Server Mode and Control

When started with `--server`, the process starts a detached copy of
itself; the copy listens on a unix socket (`/tmp/tdns-traffic.sock`)
for control commands. The copy logs to `--logfile`; without one its
output goes to `/dev/null`, and `run` says so when it detaches. The
`--maxtime` flag is mandatory to prevent forgotten runaway processes.

`run` waits until the copy is up, showing the copy's log until then,
and then exits. A copy that cannot start (no target resolves, or the
control socket is held by another run) says why in that log, and
`run` exits non-zero.

A run that cannot take the control socket, for whatever reason,
does not start, in the foreground either: `stop` could not reach
it, and a second `run` would start a second generator instead of
reconfiguring it. A lock on `/tmp/tdns-traffic.sock.lock`, held
while a run is up, decides which of two runs started at once gets
the socket; the file stays behind and can be ignored. Anything but
a regular file at that path is refused.

The control socket enables:
- **Reconfiguration**: running `tdns-traffic run` again sends the new
  parameters to the existing server
- **Extension**: `tdns-traffic extend 30m` adds time
- **Shutdown**: `tdns-traffic stop` or SIGINT/SIGTERM
- **Status**: `tdns-traffic status` checks if a server is running

## Configuration File

Optional YAML config at `/etc/tdns/tdns-traffic.yaml` (`--config`
names another file; `make install` puts a sample next to it as
`tdns-traffic.sample.yaml`):

```yaml
traffic:
   names:
      - example.com
      - example.net
```

Names from the config file are used when none of `--zones`,
`--qname` and `--qname-file` is specified.

## License

2-clause BSD. See [LICENSE](LICENSE).
