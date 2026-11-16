#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────
#  NetSnitch — Testbed Smoke Test
#
#  Checks that the lab is up, and that attacker <-> victim
#  traffic really is routed through (and visible to) the sensor.
#  Run from the repository root:  make smoke-test
# ─────────────────────────────────────────────────────────────
set -uo pipefail

# Must match compose.yaml
ATTACKER_IP=172.28.10.10
SENSOR_WAN_IP=172.28.10.2
SENSOR_LAN_IP=172.28.20.2
VICTIM_IP=172.28.20.10

pass=0
fail=0
ok()   { printf '  \033[32m✓\033[0m %s\n' "$1"; pass=$((pass + 1)); }
bad()  { printf '  \033[31m✗\033[0m %s\n' "$1"; fail=$((fail + 1)); }
step() { printf '\n[%s] %s\n' "$1" "$2"; }
dc()   { docker compose exec -T "$@"; }

echo "═══════════════════════════════════════════════════════"
echo "  NetSnitch Smoke Test"
echo "═══════════════════════════════════════════════════════"

# ── 1. Containers ───────────────────────────────────────────
step 1/7 "Containers running"
for svc in sensor victim attacker redis prometheus grafana; do
    if [ -n "$(docker compose ps -q --status running "$svc" 2>/dev/null)" ]; then
        ok "$svc"
    else
        bad "$svc is not running (see: docker compose logs $svc)"
    fi
done

# ── 2. Redis ────────────────────────────────────────────────
step 2/7 "Redis connectivity from sensor"
if dc sensor python -c \
    "import os, redis; redis.from_url(os.environ['NETSNITCH_REDIS_URL']).ping()" >/dev/null 2>&1; then
    ok "PONG received"
else
    bad "sensor cannot reach Redis"
fi

# ── 3. Python dependencies ──────────────────────────────────
step 3/7 "Sensor dependencies"
if deps=$(dc sensor python - <<'EOF' 2>&1
import importlib
from importlib.metadata import version
for pkg in ("nfstream", "onnxruntime", "redis", "prometheus_client", "numpy", "polars"):
    importlib.import_module(pkg)
    print(f"{pkg} {version(pkg)}")
EOF
); then
    while read -r line; do ok "$line"; done <<< "$deps"
else
    bad "dependency import failed:"
    echo "$deps" | sed 's/^/      /'
fi

# ── 4. Gateway configuration ────────────────────────────────
step 4/7 "Sensor gateway configuration"
if [ "$(dc sensor cat /proc/sys/net/ipv4/ip_forward 2>/dev/null)" = "1" ]; then
    ok "IP forwarding enabled"
else
    bad "IP forwarding disabled"
fi
if net_env=$(dc sensor cat /run/netsnitch/net.env 2>/dev/null); then
    while read -r line; do ok "$line"; done <<< "$net_env"
else
    bad "interface discovery did not run (check: make logs)"
fi

# ── 5. Routing tables ───────────────────────────────────────
step 5/7 "Routes point through the sensor"
if dc attacker ip route get "$VICTIM_IP" 2>/dev/null | grep -qF "via $SENSOR_WAN_IP "; then
    ok "attacker -> victim via $SENSOR_WAN_IP"
else
    bad "attacker has no route to $VICTIM_IP via the sensor"
fi
if dc victim ip route get "$ATTACKER_IP" 2>/dev/null | grep -qF "via $SENSOR_LAN_IP "; then
    ok "victim -> attacker via $SENSOR_LAN_IP"
else
    bad "victim has no return route to $ATTACKER_IP via the sensor"
fi

# ── 6. Hop count ────────────────────────────────────────────
# Linux starts at TTL 64; one routed hop (the sensor) leaves 63.
step 6/7 "Traffic crosses exactly one routed hop"
ttl=$(dc attacker ping -c 1 -W 2 victim 2>/dev/null | sed -n 's/.*ttl=\([0-9]*\).*/\1/p')
case "$ttl" in
    63) ok "reply TTL 63 (forwarded by sensor)" ;;
    64) bad "reply TTL 64: traffic is bypassing the sensor" ;;
    "") bad "victim unreachable from attacker" ;;
    *)  bad "unexpected reply TTL $ttl" ;;
esac

# ── 7. Sensor visibility ────────────────────────────────────
step 7/7 "Sensor captures attacker -> victim traffic"
cap=$(mktemp)
trap 'rm -f "$cap"' EXIT
dc sensor sh -c ". /run/netsnitch/net.env && \
    timeout 10 tcpdump -i \"\$NETSNITCH_INTERFACE\" -nn -l -c 6 'host $VICTIM_IP and tcp port 80'" \
    >"$cap" 2>/dev/null &
cap_pid=$!
sleep 2   # give tcpdump time to attach
http=$(dc attacker curl -s -o /dev/null -w '%{http_code}' --max-time 5 http://victim/ 2>/dev/null)
wait "$cap_pid" 2>/dev/null
pkts=$(grep -c ' IP ' "$cap" || true)

if [ "$http" = "200" ]; then ok "attacker received HTTP 200 from victim"; else bad "HTTP request failed (code: ${http:-none})"; fi
if [ "$pkts" -gt 0 ]; then ok "sensor captured $pkts packets of the flow"; else bad "sensor saw no packets"; fi

# ── Summary ─────────────────────────────────────────────────
echo
echo "═══════════════════════════════════════════════════════"
if [ "$fail" -eq 0 ]; then
    printf '  \033[32m✓ All %d checks passed.\033[0m\n' "$pass"
else
    printf '  \033[31m✗ %d failed\033[0m, %d passed.\n' "$fail" "$pass"
fi
echo "═══════════════════════════════════════════════════════"
[ "$fail" -eq 0 ]
