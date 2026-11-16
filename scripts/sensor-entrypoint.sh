#!/bin/sh
# ─────────────────────────────────────────────────────────────
#  NetSnitch — Sensor Entrypoint
#
#  Docker does not guarantee the order in which a multi-homed
#  container's interfaces are named (eth0/eth1/eth2), so we look
#  them up by their assigned IP addresses instead.
#
#  Results are exported for the main process and written to
#  /run/netsnitch/net.env so `docker compose exec` sessions can
#  source them (e.g. `. /run/netsnitch/net.env`).
# ─────────────────────────────────────────────────────────────
set -eu

: "${NETSNITCH_WAN_IP:?NETSNITCH_WAN_IP must be set}"
: "${NETSNITCH_LAN_IP:?NETSNITCH_LAN_IP must be set}"

iface_for_ip() {
    ip -o -4 addr show | awk -v ip="$1" '{
        split($4, addr, "/")
        if (addr[1] == ip) { sub(/@.*/, "", $2); print $2; exit }
    }'
}

NETSNITCH_WAN_IFACE="$(iface_for_ip "$NETSNITCH_WAN_IP")"
NETSNITCH_LAN_IFACE="$(iface_for_ip "$NETSNITCH_LAN_IP")"

if [ -z "$NETSNITCH_WAN_IFACE" ] || [ -z "$NETSNITCH_LAN_IFACE" ]; then
    echo "[entrypoint] ERROR: could not map interfaces to IPs" >&2
    echo "[entrypoint]   WAN $NETSNITCH_WAN_IP -> '${NETSNITCH_WAN_IFACE}'" >&2
    echo "[entrypoint]   LAN $NETSNITCH_LAN_IP -> '${NETSNITCH_LAN_IFACE}'" >&2
    ip -o -4 addr show >&2
    exit 1
fi

# Capture on the untrusted side by default; it sees both directions
# of every flow that crosses the gateway.
NETSNITCH_INTERFACE="${NETSNITCH_INTERFACE:-$NETSNITCH_WAN_IFACE}"

export NETSNITCH_WAN_IFACE NETSNITCH_LAN_IFACE NETSNITCH_INTERFACE

mkdir -p /run/netsnitch
cat > /run/netsnitch/net.env <<EOF
NETSNITCH_WAN_IFACE=$NETSNITCH_WAN_IFACE
NETSNITCH_LAN_IFACE=$NETSNITCH_LAN_IFACE
NETSNITCH_INTERFACE=$NETSNITCH_INTERFACE
EOF

if [ "$(cat /proc/sys/net/ipv4/ip_forward)" != "1" ]; then
    echo "[entrypoint] WARNING: net.ipv4.ip_forward is disabled; traffic will not be routed" >&2
fi

echo "[entrypoint] WAN $NETSNITCH_WAN_IFACE ($NETSNITCH_WAN_IP) | LAN $NETSNITCH_LAN_IFACE ($NETSNITCH_LAN_IP) | capture on $NETSNITCH_INTERFACE"

exec "$@"
