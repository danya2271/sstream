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

The server monitors nonblocking TCP sockets using epoll on Linux and poll
elsewhere. Both peers advance QUIC stream credit as the local TCP socket
accepts data. Output queues are limited to 128 KiB per stream and 64 MiB
per process (not including kernel buffers or QUIC state). A queue allocation
failure or 60 seconds without write progress resets only the affected stream.
With an Adaptive peer the server also reduces response size independently on
paths with persistent loss, then gradually restores it after clean intervals.
The configured MTU and each DNS response's size budget still apply.

#### Client

The client is placed inside the restricted network.


```shell
$ slipstream-client \
  --resolver=x.x.x.x:yy \
  --domain=test.com
```

Repeat `--resolver` to supply an ordered catalogue of same-family DNS endpoints.
The client staggers QUIC handshakes (160 ms by default, shorter in Adaptive)
with a combined budget of six paths and in-flight probes. A silent candidate
gets 3 seconds, or 1.5 seconds during a large Adaptive search. A single
candidate or a progressing handshake gets 10 seconds. Only a silent timeout
can reduce the connection MTU. `SSTREAM handshake` reports early close or
incomplete handshake separately, with elapsed time and numeric QUIC errors.
While searching, retries after these events back off from 1 to 8 seconds per
candidate. An Android physical-network change can wake a waiting search.
The first confirmed connection owns the local streams. Other candidates must
pass an independent handshake and QUIC path validation before being counted.
Healthy paths share the session; replacing a path does not replay TCP data.
During a transfer the client can revalidate a silent route and requeue its
outstanding packets on the same connection. `SSTREAM recheck index=N pto=P`
requires a PTO or three sends without QUIC progress, at least 750 ms and
six smoothed RTTs of silence, and newer QUIC activity on another validated
route within 1.8 s. An empty DNS reply can delay this check but cannot
qualify a route, confirm delivery or reset the connection watchdog.
If all paths stall under load, a fresh connection is needed and applications
must reconnect any streams already assigned to the old connection.

New peers advertise path IDs 0–5. Older servers may only negotiate three paths.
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

### Power profiles and diagnostics

The client supports four power profiles:

* `adaptive` (default) targets one active path when idle, up to three for
  interactive traffic and up to six after 8 KiB in a one-second window.
  The bulk tier lasts eight seconds after the last qualifying activity;
  twelve seconds without activity returns to one path. Slow or lossy paths
  can remain on standby. These are limits, not guaranteed path counts.
  The default keepalive is five seconds. A short 12 ms polling interval
  after activity backs off on empty replies.
  During sustained transfers Adaptive measures delivered bytes separately
  for upload and download, shares eligible paths by goodput while retaining
  at least a quarter share for recovery, and may reduce the number of active
  paths for a minute when adding paths lowers throughput. Path selection
  never overrides QUIC pacing, congestion control or retransmission priority.
  Small streams get higher priority than a stream that has already sent 32 KiB
  in the last half second. These priorities are applied between packet batches.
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
Loss is the QUIC estimate for the outgoing path: newly declared lost bytes
as a fraction of lost plus acknowledged bytes, excluding checksum overhead.
It is not a measurement of DNS packet loss or of the download direction.
Query limit reductions require three consecutive high-loss windows with
MTU-loss evidence and a mean lost packet size of at least 90% of the limit.
Sustained delivery suppresses reductions unless estimated loss reaches 90%.
A retransmission timeout alone does not reset the limit to the default.

Adaptive uses delivery weights for bulk uploads from 8 KiB/s, without
lowering the threshold for path-count trials. A separate upload control
samples active paths between packet batches, at most once every 400 ms.
It only operates in the bulk tier when upload exceeds download and reaches
5 kB/s. It does not schedule extra wakeups for sampling.

Each path needs at least four MTUs of acknowledged QUIC bytes, more than
one MTU of lost bytes and at least 12.5% estimated loss before spacing is
applied. New bulk sends are spaced at 85% of the observed delivery interval,
smoothed with the previous sample and capped at 48 ms. Spacing decreases
by 25% on a loss-free sample or 15% for lesser losses. Standby, stale
samples, a change of direction or network reset the interval. QUIC still
controls pacing, congestion windows and retransmissions. Check the sample
and wakeup rules with `meson test -C build upload-pacing` on a native build.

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
