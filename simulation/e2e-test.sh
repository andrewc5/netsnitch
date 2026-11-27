#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────
#  NetSnitch — End-to-End Integration Test
#
#  Verifies that a live attack in the Docker Compose lab triggers
#  NFStream capture -> Redis Streams -> ONNX/Fast-Path detection
#  -> Prometheus metrics & target health.
# ─────────────────────────────────────────────────────────────
set -uo pipefail

pass=0
fail=0
ok()   { printf '  \033[32m✓\033[0m %s\n' "$1"; pass=$((pass + 1)); }
bad()  { printf '  \033[31m✗\033[0m %s\n' "$1"; fail=$((fail + 1)); }
step() { printf '\n[%s] %s\n' "$1" "$2"; }

metric_value() {
    local metric="$1"
    curl -sf http://localhost:9090/metrics | awk -v m="$metric" '$1 == m {print $2; exit}'
}

sum_metric_prefix() {
    local prefix="$1"
    curl -sf http://localhost:9090/metrics | awk -v p="$prefix" '
        index($1, p) == 1 && $1 !~ /^#/ { sum += $2 }
        END { printf "%.0f\n", sum + 0 }
    '
}

echo "═══════════════════════════════════════════════════════"
echo "  NetSnitch End-to-End Integration Test"
echo "═══════════════════════════════════════════════════════"

step 1/4 "Prometheus metrics endpoint & scrape target"
if curl -sf http://localhost:9090/metrics >/dev/null; then
    ok "sensor :9090/metrics reachable"
else
    bad "sensor :9090/metrics unreachable"
fi

if curl -sf http://localhost:9091/api/v1/targets | grep -q '"health":"up"'; then
    ok "Prometheus target netsnitch-sensor is UP"
else
    bad "Prometheus target netsnitch-sensor is not UP (may still be within 15s initial scrape)"
fi

step 2/4 "Triggering simulated SYN port scan (attacker -> victim)"
before_flows=$(metric_value "netsnitch_flows_processed_total")
before_flows=${before_flows:-0}
docker compose exec -T attacker nmap -sS -T4 -p 1-200 victim >/dev/null 2>&1
ok "nmap scan completed"

step 3/4 "Waiting for flow expiry & pipeline evaluation"
sleep 4
after_flows=$(metric_value "netsnitch_flows_processed_total")
after_flows=${after_flows:-0}
threats=$(sum_metric_prefix "netsnitch_threats_detected_total")

if awk "BEGIN {exit !($after_flows > $before_flows)}"; then
    ok "flows processed increased ($before_flows -> $after_flows)"
else
    bad "no new flows processed ($before_flows -> $after_flows)"
fi

if [ "${threats:-0}" -gt 0 ]; then
    ok "threats detected counter = $threats"
else
    bad "no threats detected yet (netsnitch_threats_detected_total=$threats)"
fi

step 4/4 "Grafana health check"
if curl -sf http://localhost:3000/api/health | grep -q '"database":"ok"'; then
    ok "Grafana healthy at http://localhost:3000"
else
    bad "Grafana health check failed"
fi

echo
echo "═══════════════════════════════════════════════════════"
if [ "$fail" -eq 0 ]; then
    printf '  \033[32m✓ All %d E2E checks passed.\033[0m\n' "$pass"
else
    printf '  \033[31m✗ %d failed\033[0m, %d passed.\n' "$fail" "$pass"
fi
echo "═══════════════════════════════════════════════════════"
[ "$fail" -eq 0 ]
