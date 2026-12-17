#!/usr/bin/env bash
# Root-only integration test. All nftables changes occur in temporary namespaces.
set -euo pipefail
if [ "$(id -u)" -ne 0 ]; then echo 'Run as root on an isolated Linux test server.' >&2; exit 1; fi
package_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
for dependency in ip nft python3; do command -v "$dependency" >/dev/null; done
test_dir="$(mktemp -d -t dh-netns-XXXXXXXX)"
suffix="${test_dir##*-}"
server_ns="dh-s-$suffix"
client_ns="dh-c-$suffix"
backend_ns="dh-b-$suffix"
server_created=false
client_created=false
backend_created=false
server_pid=''
backend_pid=''
cleanup() {
  if [ -n "$server_pid" ]; then kill "$server_pid" 2>/dev/null || true; wait "$server_pid" 2>/dev/null || true; fi
  if [ -n "$backend_pid" ]; then kill "$backend_pid" 2>/dev/null || true; wait "$backend_pid" 2>/dev/null || true; fi
  if [ "$backend_created" = true ]; then ip netns delete "$backend_ns"; fi
  if [ "$client_created" = true ]; then ip netns delete "$client_ns"; fi
  if [ "$server_created" = true ]; then ip netns delete "$server_ns"; fi
  echo "Test artifacts retained at $test_dir"
}
trap cleanup EXIT
ip netns add "$server_ns"
server_created=true
ip netns add "$client_ns"
client_created=true
ip netns add "$backend_ns"
backend_created=true
ip -n "$server_ns" link add dhs type veth peer name dhc netns "$client_ns"
ip -n "$server_ns" link add dhb type veth peer name dhbackend netns "$backend_ns"
ip -n "$server_ns" addr add 192.0.2.1/24 dev dhs
ip -n "$client_ns" addr add 192.0.2.2/24 dev dhc
ip -n "$server_ns" addr add 198.51.100.1/24 dev dhb
ip -n "$backend_ns" addr add 198.51.100.2/24 dev dhbackend
ip -n "$server_ns" link set dhs up
ip -n "$server_ns" link set dhb up
ip -n "$client_ns" link set dhc up
ip -n "$backend_ns" link set dhbackend up
ip -n "$server_ns" link set lo up
ip -n "$client_ns" link set lo up
ip -n "$backend_ns" link set lo up
ip netns exec "$server_ns" sysctl -q -w net.ipv4.ip_forward=1
ip -n "$client_ns" route add 198.51.100.0/24 via 192.0.2.1
ip -n "$backend_ns" route add 192.0.2.0/24 via 198.51.100.1
cat > "$test_dir/server.py" <<'PY'
import http.server, threading, time
for port in (18090,18091):
    server=http.server.ThreadingHTTPServer(('0.0.0.0',port),http.server.SimpleHTTPRequestHandler)
    threading.Thread(target=server.serve_forever,daemon=True).start()
while True: time.sleep(1)
PY
ip netns exec "$server_ns" python3 "$test_dir/server.py" > "$test_dir/server.log" 2>&1 &
server_pid=$!
cat > "$test_dir/backend.py" <<'PY'
import http.server, time
server=http.server.ThreadingHTTPServer(('0.0.0.0',18092),http.server.SimpleHTTPRequestHandler)
server.serve_forever()
PY
ip netns exec "$backend_ns" python3 "$test_dir/backend.py" > "$test_dir/backend.log" 2>&1 &
backend_pid=$!
cat > "$test_dir/client.py" <<'PY'
import sys, urllib.request
target,port,expected=sys.argv[1],int(sys.argv[2]),sys.argv[3]
try:
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(f'http://{target}:{port}',timeout=1) as response: reached=response.status==200
except OSError: reached=False
assert reached==(expected=='allow'), f'port {port}: expected {expected}, reachable={reached}'
print('PASS',port,expected)
PY
sleep 1
ip netns exec "$server_ns" nft -f - <<'NFT'
table inet operator_test {
 chain input { type filter hook input priority 0; policy accept; tcp dport 18091 drop; }
}
NFT
cp "$package_dir/host.json" "$test_dir/host.json"
"$package_dir/donghuang-host" --config "$test_dir/host.json" --print-network-rules > "$test_dir/observe.nft"
ip netns exec "$server_ns" nft --check -f "$test_dir/observe.nft"
ip netns exec "$server_ns" nft -f "$test_dir/observe.nft"
ip netns exec "$client_ns" python3 "$test_dir/client.py" 192.0.2.1 18090 allow
ip netns exec "$client_ns" python3 "$test_dir/client.py" 192.0.2.1 18091 deny
ip netns exec "$client_ns" python3 "$test_dir/client.py" 198.51.100.2 18092 allow
python3 - "$test_dir/host.json" <<'PY'
import json,sys
p=sys.argv[1]
c=json.load(open(p));c['mode']='enforce';c['management_allowlist']=['192.0.2.99/32']
with open(p,'w') as f: json.dump(c,f)
PY
"$package_dir/donghuang-host" --config "$test_dir/host.json" --print-network-rules > "$test_dir/enforce.nft"
ip netns exec "$server_ns" nft delete table inet donghuang_host
ip netns exec "$server_ns" nft --check -f "$test_dir/enforce.nft"
ip netns exec "$server_ns" nft -f "$test_dir/enforce.nft"
# Each denial consumes up to one second. Keep both probes inside the same TTL.
ip netns exec "$server_ns" nft add element inet donghuang_host blocked_v4 '{ 192.0.2.2 timeout 5s }'
ip netns exec "$client_ns" python3 "$test_dir/client.py" 192.0.2.1 18090 deny
ip netns exec "$client_ns" python3 "$test_dir/client.py" 198.51.100.2 18092 deny
sleep 6
ip netns exec "$client_ns" python3 "$test_dir/client.py" 192.0.2.1 18090 allow
ip netns exec "$client_ns" python3 "$test_dir/client.py" 198.51.100.2 18092 allow
ip netns exec "$client_ns" python3 "$test_dir/client.py" 192.0.2.1 18091 deny
ip netns exec "$server_ns" nft delete table inet donghuang_host
ip netns exec "$client_ns" python3 "$test_dir/client.py" 192.0.2.1 18090 allow
ip netns exec "$client_ns" python3 "$test_dir/client.py" 198.51.100.2 18092 allow
ip netns exec "$client_ns" python3 "$test_dir/client.py" 192.0.2.1 18091 deny
ip netns exec "$server_ns" nft list table inet operator_test > "$test_dir/operator-table-after.nft"
echo 'PASS isolated IPv4 INPUT/FORWARD rules, operator firewall coexistence, TTL expiry and scoped rollback.'
echo 'This test does not validate journald acquisition, IPv6, real containers, sustained load or intrusion detection quality.'
