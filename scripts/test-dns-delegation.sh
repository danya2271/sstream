#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 2 ]]; then
    echo "Usage: $0 /path/to/slipstream-server /path/to/slipstream-client" >&2
    exit 2
fi
for tool in unshare nsenter ip named dig openssl python3 curl; do
    command -v "$tool" >/dev/null || { echo "Missing $tool" >&2; exit 2; }
done
server=$(realpath "$1")
client=$(realpath "$2")
[[ -x "$server" && -x "$client" ]] || { echo 'Build both Slipstream binaries first.' >&2; exit 2; }
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

unshare --user --map-root-user --net bash -s -- "$server" "$client" "$work" <<'LAB'
set -euo pipefail
server=$1
client=$2
cd "$3"
cleanup() {
    local status=$?
    if (( status != 0 )); then
        tail -n 25 ./*.log 2>/dev/null || true
    fi
    local pids
    pids=$(jobs -pr)
    if [[ -n "$pids" ]]; then
        kill $pids 2>/dev/null || true
    fi
    wait || true
}
trap cleanup EXIT

ip link set lo up
ip addr add 127.0.0.2/8 dev lo
# Keep the server on a non-loopback peer so BIND follows a real referral.
unshare --net sleep 60 &
peer=$!
for ((i = 0; i < 50; i++)); do
    [[ $(readlink "/proc/$peer/ns/net") != "$(readlink /proc/self/ns/net)" ]] && break
    sleep .05
done
node=(nsenter --net --target "$peer")
ip link add lab type veth peer node
ip link set node netns "$peer"
ip addr add 192.0.2.1/24 dev lab
ip link set lab up
"${node[@]}" ip link set lo up
"${node[@]}" ip addr add 192.0.2.2/24 dev node
"${node[@]}" ip link set node up

mkdir public
printf 'delegated DNS tunnel smoke test\n' >public/probe
cat >zone <<'ZONE'
$TTL 300
@ IN SOA ns1.example.net. hostmaster.example.net. (1 600 60 86400 60)
@ IN NS ns1.example.net.
ns1 IN A 127.0.0.1
ns-tunnel IN A 192.0.2.2
a IN NS ns-tunnel.example.net.
ZONE

for role in auth recursive; do
    if [[ "$role" == auth ]]; then
        listen=127.0.0.1
        recursion=no
        zone='type primary; file "zone";'
    else
        listen=127.0.0.2
        recursion=yes
        zone='type static-stub; server-addresses { 127.0.0.1; };'
    fi
    cat >"$role.conf" <<CFG
options {
    directory "$PWD";
    recursion $recursion;
    listen-on { $listen; };
    listen-on-v6 { none; };
    allow-query { any; };
    dnssec-validation no;
    pid-file "$PWD/$role.pid";
    session-keyfile none;
    empty-zones-enable no;
    qname-minimization strict;
};
controls {};
zone "example.net" { $zone };
CFG
    named -4 -g -n 1 -c "$PWD/$role.conf" >"$role.log" 2>&1 &
done
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -keyout key -out cert \
    -subj '/CN=a.example.net' 2>/dev/null
"${node[@]}" python3 -m http.server 18888 --bind 127.0.0.1 --directory public >http.log 2>&1 &

# DNS can be ready before the upstream Python process under parallel load.
# Verify the fixture separately, retaining the actual tunnel timeout below.
"${node[@]}" curl --max-time 2 --retry 4 --retry-connrefused --retry-max-time 8 \
    --noproxy '*' -sfS http://127.0.0.1:18888/probe | cmp public/probe -

for ((i = 0; i < 20; i++)); do
    resolved=$(dig @127.0.0.2 ns-tunnel.example.net A +short +tries=1 +time=1) || continue
    [[ "$resolved" == 192.0.2.2 ]] && break
done
[[ "$resolved" == 192.0.2.2 ]]
dig @127.0.0.1 a.example.net NS +norecurse +noall +authority +tries=1 +time=1 |
    grep -q 'ns-tunnel.example.net\.'

for domain in 'a.example.net' '*.example.net'; do
    listen=()
    if [[ $domain == '*.example.net' ]]; then
        # Like systemd-resolved on Ubuntu: keep both loopback sockets open.
        "${node[@]}" python3 - <<'PY' &
import pathlib, socket, select
sockets = [socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for _ in range(2)]
for sock, address in zip(sockets, ('127.0.0.53', '127.0.0.54')):
    sock.bind((address, 53))
pathlib.Path('stub.ready').touch()
while True:
    for sock in select.select(sockets, [], [])[0]:
        data, peer = sock.recvfrom(1024)
        sock.sendto(data, peer)
PY
        for ((i = 0; i < 50; i++)); do [[ -f stub.ready ]] && break; sleep .05; done
        [[ -f stub.ready ]]
        listen=(--dns-listen-ipv4 192.0.2.2)
    fi
    "${node[@]}" "$server" "${listen[@]}" --domain "$domain" --target-address 127.0.0.1:18888 \
        --cert "$PWD/cert" --key "$PWD/key" --mtu 850 >server.log 2>&1 &
    server_pid=$!
    result=
    for ((i = 0; i < 10; i++)); do
        result=$(dig @192.0.2.2 a.example.net A +norecurse +noall +comments +tries=1 +time=1) && break
    done
    grep -q 'status: NOERROR' <<<"$result"
    grep -q 'ANSWER: 0' <<<"$result"
    for type in A AAAA NS; do
        dig @192.0.2.2 label.a.example.net "$type" +norecurse +noall +comments +tries=1 +time=1 |
            grep -q 'status: NOERROR'
    done
    dig @192.0.2.2 notexample.net A +norecurse +noall +comments +tries=1 +time=1 |
        grep -q 'status: NXDOMAIN'

    "$client" --resolver 127.0.0.2 --domain a.example.net --tcp-listen-port 17000 >client.log 2>&1 &
    client_pid=$!
    curl --max-time 8 --retry 4 --retry-connrefused --retry-max-time 12 \
        --noproxy '*' -sfS http://127.0.0.1:17000/probe | cmp public/probe -
    if [[ -f stub.ready ]]; then
        "${node[@]}" python3 - <<'PY'
import socket
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.settimeout(1)
    for address in ('127.0.0.53', '127.0.0.54'):
        sock.sendto(b'stub', (address, 53))
        assert sock.recvfrom(1024) == (b'stub', (address, 53))
PY
        echo 'PASS: both local UDP/53 stubs still respond'
    fi
    kill "$client_pid" "$server_pid"
    wait "$client_pid" "$server_pid"
    echo "PASS: $domain through strict recursive DNS"
done
LAB
