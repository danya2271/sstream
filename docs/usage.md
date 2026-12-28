---
title: Usage instructions
nav_order: 30
---

# Usage instructions

slipstream is designed to tunnel TCP traffic over DNS messages.
Since DNS is a distributed system, we can abuse existing DNS infrastructure in the tunnel.
For example, the figure below shows multiple network routes using a public DNS resolver to pass through the local or country scoped firewall.
This is especially useful when a network mandates the use of a DNS resolver as assigned in the DHCP configuration.

![DNS tunnel network setup](/slipstream/assets/network.png)

slipstream consists of a server and client binary.

#### Server

The server is the one to be placed on the outside of the restricted network.
It will act as the authoritative nameserver for a given domain.
It will forward received connections to a TCP service specified in the CLI arguments.

```shell
$ slipstream-server
  --target-address=x.x.x.x:yy \ # TCP address of the service to access
  --domain=test.com
```

By default the server listens on all IPv4 interfaces. If a local stub resolver
already uses UDP/53 on loopback, set `--dns-listen-ipv4 192.0.2.2` to the
server interface's local IPv4 address (the private address behind NAT). This
option is incompatible with `--dns-listen-ipv6`. A failed bind will not fall
back to another interface.

The server reserves connection-table capacity for 1,024 tunnel clients by
default. Deployments that need a different limit can set
`SLIPSTREAM_MAX_CONNECTIONS` to a value from 1 through 65,535.

The server sweeps unfinished handshakes after 30 seconds from their start
and expires sessions after 60 seconds without a received QUIC packet. The
sweep also runs without DNS traffic. It closes the abandoned session's TCP
sockets, not those of active peers. `SStream cleanup` reports retired and
remaining sessions. Keepalives and active polling count as QUIC activity;
clients with both disabled must reconnect after a long idle period.

The server monitors nonblocking TCP sockets using epoll on Linux and poll
elsewhere. Both peers advance QUIC stream credit as the local TCP socket
accepts data. Output queues are limited to 128 KiB per stream and 64 MiB
per process (not including kernel buffers or QUIC state). A queue allocation
failure or 60 seconds without write progress resets only the affected stream.
With an Adaptive peer the server also reduces response size independently on
paths with persistent loss, then gradually restores it after clean intervals.
The configured MTU and each DNS response's size budget still apply.

For opt-in per-path reply trials, start the server with `SSTREAM_ADAPTIVE_MTU=1`
and `--mtu 1080`. The initial 650-byte ceiling and ordinary discovery up
to 850 are unchanged. Only a validated Adaptive path with sustained traffic
can try 930, 1000 and 1080 bytes. Each step needs an acknowledged QUIC
PMTU probe and at least 2% more acknowledged bytes/s in a short comparison.
Loss, insufficient delivery or a timeout reject the step. If replies stop
advancing despite continued sends, boosted paths fall back to 850 without
waiting for a full PTO. A rejected step gets a 30-second cooldown. The
QNAME budget still limits each packet to 1232 DNS bytes, including overhead.
Other profiles keep the 850 ceiling in this mode. To disable the trials and
restore that ceiling, set `--mtu 850` (without the variable, MTU is static).

#### Client

The client is placed inside the restricted network.


```shell
$ slipstream-client \
  --resolver=x.x.x.x:yy \
  --domain=test.com
```

Repeat `--resolver` to supply an ordered catalogue of same-family DNS endpoints.
The client staggers QUIC handshakes (160 ms by default, shorter in Adaptive)
with at most six handshakes in flight. Once connected, validated paths and
probes share the current profile budget (up to twelve). A silent candidate
gets 3 seconds, or 1.5 seconds during a large Adaptive search. A single
candidate or a progressing handshake gets 10 seconds. Only a silent timeout
can reduce the connection MTU. `SSTREAM handshake` reports early close or
incomplete handshake separately, with elapsed time and numeric QUIC errors.
While searching, retries after these events back off from 1 to 8 seconds per
candidate. An Android physical-network change can wake a waiting search.
With at least two active Adaptive paths and recent progress outside bulk
uploads, the client prefers previously verified peers for background probes.
The client starts retries of unproven peers 500 ms apart and only while
fewer than two probes are running. First attempts keep racing. A removed
path that carried data can retry once after 5 s instead of 15 s. Failure
still increases its backoff.
A physical network change clears this history but preserves ownership of
in-flight attempts. These hints never replace path validation.

The first confirmed connection owns the local streams. Other candidates must
pass an independent handshake and QUIC path validation before being counted.
Healthy paths share the session; replacing a path does not replay TCP data.
Adaptive can first lower the route's priority for new short requests for
250 ms after at least three unanswered packets and 350 ms or three smoothed
RTTs of silence (whichever is longer), while another path has made progress
within 200 ms. An authenticated reply clears the hint. This does not delay
polls or trigger retransmissions.
During a transfer the client can revalidate a silent route and requeue its
outstanding packets on the same connection. `SSTREAM recheck index=N pto=P`
requires a PTO or three sends without QUIC progress, at least 750 ms and
six smoothed RTTs of silence, and newer QUIC activity on another validated
route within 1.8 s. An empty DNS reply can delay this check but cannot
qualify a route, confirm delivery or reset the connection watchdog.
If all paths stall under load, a fresh connection is needed and applications
must reconnect any streams already assigned to the old connection.

New peers advertise path IDs 0–11. Adaptive needs both peers updated for
12 paths; a six-path client or server still limits the tunnel to six (three
for older builds). Balanced and low-latency retain their six-path budget.
The multipath ACK formatter prioritizes the oldest pending acknowledgement
and skips unchanged ranges, so even a short DNS query can make progress.
Battery saving races at most two initial candidates and keeps one active path.
`SSTREAM searching` and `SSTREAM ready index=N rtt_ms=M verified=K total=T` on
stderr distinguish local port startup from a confirmed tunnel. N is one-based
in the launch list; K counts recently verified paths, not additional backups.
Neither event guarantees that the upstream application is reachable.

Run the three-client regression test with Python 3.9+, OpenSSL and Linux user
namespaces. It checks first-only and last-only reachability, plus simultaneous
loss of three out of six working paths while retaining a single TCP stream:

```sh
unshare --user --map-root-user --net sh -c 'ip link set lo up && python3 scripts/test-resolver-pool.py build/slipstream-server build/slipstream-client'
```

For the 12-path duplex regression (18 local resolvers, short streams, a
17-second idle interval, resumed traffic and three simultaneous failures):

```sh
unshare --user --map-root-user --net sh -c 'ip link set lo up && python3 scripts/test-duplex.py build/slipstream-server build/slipstream-client'
```

Pass `6` as the final argument when testing one previous-generation peer.
Pass `3` for two working paths, a third returning during a network change
and simultaneous short streams during the same bidirectional transfer.

### Power profiles and diagnostics

The client supports four power profiles:

* `adaptive` (default) targets one active path when idle, up to three for
  interactive traffic and up to twelve after 8 KiB in a one-second window
  or two consecutive samples of at least 4 KiB/s in the same direction.
  The bulk tier lasts eight seconds after the last qualifying activity;
  twelve seconds without activity (nine in low power) returns to one path.
  Stale standby routes are revalidated when the budget grows. These are
  limits, not guaranteed path counts. A larger pool helps when resolvers
  have independent capacity, not when they share one bottleneck.
  The default keepalive is five seconds. A short 12 ms polling interval
  (35 ms in low power) follows recent activity, then backs off on empty
  replies. In low power an idle ACK no longer triggers another immediate
  poll. The idle backoff ceiling is 4.5 seconds; an idle, acknowledged
  stream can wait two background keepalives (16 s), not a pending upload.
  During sustained transfers Adaptive measures delivered bytes separately
  for upload and download, shares eligible paths by goodput while retaining
  at least a quarter share for recovery, and can briefly try a smaller
  pool when adding paths does not improve delivery. Path selection
  never overrides QUIC pacing, congestion control or retransmission priority.
  Both endpoints lower the priority of a stream after a 16 KiB burst and
  restore it after 500 ms of inactivity. One or two responsive paths prefer
  short requests and retain headroom by reducing their bulk weights. Slow
  or lossy paths receive support traffic. During small-pool downloads with
  adaptive polling, short requests prefer interactive, then bulk, then
  support paths. Upload weights and pacing are unchanged. Sustained high loss can
  put a secondary path in reserve for three seconds before another trial.
  Linux servers check for ready upstream data again without blocking before
  replying to the current DNS batch, and skip unchanged priority scans.
  On Android, screen off or battery saver raises idle backoff and extends the
  keepalive; charging lowers the idle backoff. Screen-on and network changes
  reset the idle state. A physical network handoff rechecks standby paths on
  the existing session and lets the health watchdog reconnect only if data
  stops flowing. Android sets the local SStream listener to loopback only
  and keeps the local tun2socks-to-Xray SOCKS login separate from the remote
  SStream credentials.
  SStream Android Xray uses XUDP inside authenticated TCP for UDP; TCP streams
  remain separate QUIC streams. Xray parallel DNS avoids waiting for a failed
  split-DNS server; split-only entries do not become fallbacks for unrelated
  names. The TUN DNS address is separate from the DNS list used to reach
  resolvers, so a LAN operator resolver is never sent back through the tunnel.
  The automatic controller setting compares measured rates in the same
  direction, can try the alternate controller on a later launch, and records
  a failed automatic attempt for that network and server. Manual selection
  is unchanged. Actual phone battery use still requires a device-side test.
* `low-latency` keeps short idle polling and the fastest resolver health checks.
* `balanced` uses moderate idle backoff and resolver maintenance intervals.
* `battery-saving` backs off empty polls, disables standby multipath probing by
  default, and keeps resolver failover available through a controlled reconnect.

`--congestion-control` accepts `dcubic` (default) or `bbr`. Select a
controller at launch; the client does not switch it during a session.
`SSTREAM stats` on stderr reports the active path count separately from
`verified`, the primary path's loss in parts per thousand and query MTU in
bytes, interval TCP payload counters (`tx`, `rx`, `elapsed_ms`) and a list
of `index:rtt_ms:loss` samples. Indices refer to the current launch only.
`rates` lists `index:role:upload_Bps:download_Bps:gap_us:reply_qps:reply_size`.
The last two fields are optional for older clients. They describe a recent
bulk download sample: authenticated replies/s and the largest QUIC size
step reached at least four times (both zero without a sample). The first
two byte rates are smoothed
QUIC estimates, not application byte totals. Roles are I (interactive), B
(bulk), S (support), R (reserve), N (non-Adaptive or not yet ranked).
`direction` is a bit mask: 1 upload, 2 download, 3 concurrent. `queries`,
`responses`, `empty`, `empty_permille`, `repeats` and `tx_per_query` cover
the reporting interval. The last is TCP input per encoded DNS request,
not confirmed delivery. `limit` reports the local policy (loss, standby,
idle, paths, none), not an inferred provider limit. No resolver IPs are
needed to correlate the per-launch indices.

Loss is the QUIC estimate for the outgoing path: newly declared lost bytes
as a fraction of lost plus acknowledged bytes, excluding checksum overhead.
It is not a measurement of DNS packet loss or of the download direction.
Query limit reductions require three consecutive high-loss windows with
MTU-loss evidence and a mean lost packet size of at least 90% of the limit.
Sustained delivery suppresses reductions unless estimated loss reaches 90%.
A retransmission timeout alone does not reset the limit to the default.

Adaptive compares single-direction bulk windows above a dynamic threshold
(one third of the previous rate, bounded to 4–32 KiB/s). Stable DNS reply
rates and persistent query deficits can trigger a smaller-pool trial. The
first interval settles outstanding queries. The next two compare TCP bytes/s,
replies/s, bytes/query, estimated missing replies and mean path RTT. Reject
trials with a throughput drop greater than 6%, a large RTT increase, or no
measurable gain. Reopen after at most 30 seconds of a confirmed reduction,
earlier on changed conditions. Duplex traffic uses independent delivery
weights without either single-direction cap or trial. These estimates do not
prove that an operator imposes a particular limit.

An optional `tuned=kind:bytes_per_second:bytes_per_query` field in `SSTREAM
stats` describes an observed single-direction result: `shared` for a useful
reduction, `scaling` for growth with more paths and `open` for an unrestricted
local pool without evidence of a shared bottleneck. Android caches each
direction separately for up to 24 hours after session validation, scoped to
physical provider DNS, transport and server. Explicit resolver lists bypass
history. Previously active candidates can be preferred but never add a new
address to the catalog. Only a shared result can supply a temporary launch
hint (`SSTREAM_UP_HINT` or `SSTREAM_DOWN_HINT`, `count:bytes_per_second`).
The hint is rechecked after about 3.5 seconds of qualifying traffic. Network
changes and reconnects clear the in-process estimates. No wire changes.

Android remembers recent successful reply sizes, rates, losses and RTTs
in six-hour slots, scoped to the same provider, transport and server, for
at most 24 hours. `SSTREAM_WARM_PATHS` can supply up to two comma-separated,
one-based indices from this launch. The first configured resolver retains
its place; recent peers may start sooner, never skipping authentication or
forcing a packet size. Neither explicit DNS lists nor manual fallback lists
use this warm race. Reconnects and network changes clear the hint.

A separate upload control samples active paths between packet batches, at
most once every 400 ms, from 5 kB/s even during downloads. A reduced pool
also spaces bulk traffic using its observed aggregate response rate to avoid
bursts from newly promoted reserves. Sampling schedules no extra wakeups.

During an Adaptive multipath upload, a short interactive request can be
lost behind bulk traffic. The client can repeat up to three contiguous
STREAM fragments (224 bytes total per burst, at most one burst per 125 ms)
on a different active path. It reads data from QUIC's pending queue only,
16–110 ms after the burst starts. It keeps the original stream offsets and
skips acknowledged ranges, retired packets and reset streams. A repeat is
sent alongside new bulk stream data, or instead of an already scheduled
empty poll on another path during a two- or three-path bulk download. No
extra timer or packet is scheduled. Normal QUIC loss recovery stays active.
No server update is required.

If only two paths are verified and either RTT is unknown or one RTT is at
least four times the other, retain ordinary polling and request priority.
Do not replace an empty poll with a repeat for this pair.

During bulk downloads with two or three active paths, the client compares
per-path sends with authenticated 1-RTT replies every 400 ms. A deficit of at least
20% with eight sends and four replies can space optional empty polls at
52% of the estimated reply interval (64% for deficits of at least half,
up to 40 ms). This is an estimate,
not an exact DNS loss count. If a queried path shows fewer than two replies
in a sample, all paths resume ordinary polling for 3.2 s. The next sample
can extend that window. ACKs, stream frames, retransmissions and PTO
probes are not suppressed. DNS label lengths and MTU limits are unchanged.

The individual path control needs at least four MTUs of acknowledged QUIC
bytes, more than one MTU of lost bytes and at least 12.5% estimated loss.
New bulk sends are spaced at 85% of the observed delivery interval,
smoothed with the previous sample and capped at 48 ms. Spacing decreases
by 25% on a loss-free sample or 15% for lesser losses. Standby, stale
samples, cessation of uploads or a new network reset the interval. QUIC still
controls pacing, congestion windows and retransmissions. Check the sample
and wakeup rules with `meson test -C build upload-pacing path-wake short-repeat` on a native build.

To check the Adaptive transitions, slow receivers in both directions and
eight concurrent echo streams on one session, run:

```sh
unshare --user --map-root-user --net sh -c 'ip link set lo up && python3 scripts/test-adaptive.py build/slipstream-server build/slipstream-client'
```

To test an early server-busy response, a network change during search and
an in-session DNS request-size limit with a byte-checked TCP echo, run:

```sh
unshare --user --map-root-user --net sh -c 'ip link set lo up && python3 scripts/test-resolver-recovery.py build/slipstream-server build/slipstream-client'
```

To check idle cleanup while a separate stream stays active (about 75 seconds):

```sh
unshare --user --map-root-user --net sh -c 'ip link set lo up && python3 scripts/test-session-cleanup.py build/slipstream-server build/slipstream-client'
```

For a reproducible desktop baseline, enable counters explicitly:

```shell
$ slipstream-client \
  --resolver=1.1.1.1 \
  --domain=test.com \
  --power-profile=battery-saving \
  --metrics
```

The process prints DNS query/response counts and bytes, empty responses,
poll requests, event-loop wakeups, stream bytes, elapsed time, and process CPU
time on exit. These counters measure the proxy process; phone battery results
still require a device-side run with Android battery statistics or Perfetto.


### Configuration of DNS records

Keep the parent zone on authoritative DNS servers. Delegate only the tunnel
subdomain to slipstream-server. For example, in the `example.net.` zone:

```dns
ns-tunnel  IN  A   192.0.2.20
a          IN  NS  ns-tunnel.example.net.
```

Replace the documentation IP with the server's public IP. Use `--domain a.example.net`
on the server and client. The server needs UDP port 53; the A record contains only
an address. The client continues to use its recursive resolver. Do not use the
tunnel server as the authoritative server for the whole parent zone.

To test the delegation with a strict QNAME-minimizing recursive BIND and no
external network, run the following on Linux with user/network namespaces,
BIND (`named`, `dig`), iproute2, OpenSSL, Python 3 and curl:

```sh
./scripts/test-dns-delegation.sh builddir-linux/slipstream-server builddir-linux/slipstream-client
```

### Direct connection

It is also possible to setup a direct connection between the client and the server.
This allows to impersonate DNS traffic on port 53 without actually using any public infrastructure.
This is a similar trick to using WireGuard on port 53, additionally encoding as DNS traffic.

```shell
$ slipstream-client \
  --congestion-control=bbr \ # Faster better than dcubic in direct connections
  --resolver-address=x.x.x.x:yy \ # Address of slipstream server
  --domain=test.com
```

## Example data transfer

An example of a sending data from the client to the server over a direct slipstream connection.

```shell
$ nc -l -p 5201
$ slipstream-server \
  --dns-listen-port=8853 \
  --target-address=127.0.0.1:5201 \
  --domain=test.com
```

```shell
$ slipstream-client \
  --congestion-control=bbr \
  --tcp-listen-port=7000 \
  --resolver=127.0.0.1:8853 \
  --domain=test.com
Adding 127.0.0.1:8853
Starting connection to 127.0.0.1
Initial connection ID: 54545454
Listening on port 7000...
Connection completed, almost ready.
Connection confirmed.
```

You can then connect to the slipstream client on port 7000 as if you were connecting to the nc client on port 5201.

```shell
$ base64 /dev/urandom | head -c 5000000 | nc 127.0.0.1 7000

# slipstream client wakes up
[0:9] accept: connection
[0:9] wakeup
[0:9] activate: stream
[0:9] recv->quic_send: empty, disactivate
[0:9] wakeup
[0:9] activate: stream
[0:9] recv->quic_send: empty, disactivate
[0:9] wakeup
[0:9] activate: stream
[0:9] recv->quic_send: empty, disactivate
[0:9] recv: closed stream
```
```shell
# base64 data arrives on the server
S9w3u5up+c39u6vrkBtxKbSxOJA2UElczDgc3x4h3TtZtzvgMX05Ig4whEYDvY5MP8g4dJ1QsXX1
fSDm0y6mOlQ4fQhYchkyKt18fV0tpBkLrPwv6MkW+IaksKe7Qo61s3gxu2jrPBlC1yxML+rYZU93
MYNB7rFC6s3a0eHmfdsfbtBbFIF809X91fqd6gYiKPtWAHc0J5OsEyqMI3QcUGSDJd4Sw+iAC5X7
```
