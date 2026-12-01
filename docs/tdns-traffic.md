# tdns-traffic — DNS Traffic Generator

A DNS query load generator with configurable QPS shapes, designed
for testing nameserver performance under various traffic patterns.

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
   -t 10.0.0.1 --qname example.com

# With a qname file, a random prefix on 20% of the queries and a
# mix of query types:
tdns-traffic run --shape arch --max 3000 --cycle 90s \
   -t ns1.example.com --qname-file names.txt --random-prefix 20 \
   --qtype random

# Against a server on another port, over TCP:
tdns-traffic run --max 500 -t 127.0.0.1 --port 5300 \
   --transport tcp --qname example.com

# As a background server (requires --maxtime):
tdns-traffic run --server --maxtime 1h --shape sine \
   --max 2000 -t 10.0.0.1 --qname example.com \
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
| `-m, --max N` | Peak queries per second per target, over all qnames (default: 1000); see [Rate](#rate) |
| `--cycle DUR` | Duration of one cycle (default: 2m) |
| `-t, --targets` | Target nameserver IPs or hostnames (comma-separated or repeated); a hostname means all its addresses |
| `--port N` | Port to send to on every target (default: 53) |
| `-4`, `-6` | Only the IPv4, or only the IPv6, addresses of the targets |
| `--qname NAME` | Single domain name to query |
| `--qname-file FILE` | File with base qnames, one per line |
| `--qtype TYPE` | RR type to ask for (default: `A`); `random` draws a type per query from a weighted mix of A, AAAA, MX, TXT, NS, SOA, CNAME, SRV, PTR, DS and DNSKEY |
| `--transport T` | `udp` (default), `tcp`, or `both` (alternating per query); anything else is an error |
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
since each holds a socket). A query that would go past that cap is
not sent, and the log says how many were not sent in that second:

```
in-flight cap 10000 reached: 1834 of 12000 queries not sent
```

Query errors are logged once a second per target, as a count and the
last error. Answers are not otherwise checked or counted.

A target that answers "no route to host" is dropped from the next
second on. When none is left, `run` idles until it is reconfigured,
and `rampup` and `dga` stop.

#### Reconfiguring a running server

If a server instance is already running, `run` sends it the new
settings instead of starting a second instance. Shape, peaks, max,
cycle, targets, qnames, qtype, port, transport, random prefix and
`-4`/`-6` all take the new invocation's values, defaults included,
and the targets are resolved and probed again. `--maxtime` and
`--logfile` are ignored on a reconfigure, and `run` says so; use
`extend` to change the time limit. `--server` needs no `--maxtime`
on a reconfigure.

The running server logs any value it cannot use (an unknown shape
or transport, a port or prefix out of range, targets none of which
resolve) and keeps the one it had. The port and `-4`/`-6` go with
the targets: if none of the new targets resolves, the server keeps
its targets, port and address families. `run` checks its flags
before it sends them, so this is mostly for hand-written control
commands.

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
the same as for `run`. Still works, but `run` with `--shape` is
preferred.

### `dga`

Domain Generation Algorithm mode. Generates query names
algorithmically using MD5+time or linear numbering, and each second
sends one query for the current name to each target, honouring
`--qtype`, `--port` and `--transport`. The name changes every 5
seconds.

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

Names from the config file are used when neither `--qname` nor
`--qname-file` is specified.

## License

2-clause BSD. See [LICENSE](LICENSE).
