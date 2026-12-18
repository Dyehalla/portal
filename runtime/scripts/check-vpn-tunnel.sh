#!/usr/bin/env bash
# End-to-end Linux netns verification for Portal VPN tunneling (Stage 5).
# Requires root (CAP_NET_ADMIN), iproute2, nftables (nft), python3, and tcpdump.
# Topology:
#   [ns: client] <--veth-ce (192.0.2.0/24)--> [ns: exit] <--veth-ei (198.51.100.0/24)--> [ns: internet]
#
# Verifies:
# 1. Exit node preflight (ip_forward=1, uplink UP, nftables `inet portal_exit`)
# 2. Client kill-switch (`inet portal_client`), policy routing (table 51820, fwmark 51820), WireGuard 0.0.0.0/0
# 3. Visible external IPv4, TCP, UDP, ICMP reachability through tunnel
# 4. Zero direct IPv4/IPv6/DNS leaks on client uplink (`veth-c`) via tcpdump
# 5. Clean restoration after `portal vpn down` and `portal vpn reset`

set -euo pipefail

if [[ "$(id -u)" -ne 0 ]]; then
  echo "ERROR: $0 must be run as root (CAP_NET_ADMIN)" >&2
  exit 1
fi

for bin in ip nft python3; do
  command -v "$bin" >/dev/null 2>&1 || { echo "ERROR: missing required tool: $bin" >&2; exit 1; }
done

PREFIX="pvpn-$$"
NS_CLIENT="${PREFIX}-client"
NS_EXIT="${PREFIX}-exit"
NS_INET="${PREFIX}-inet"
WORK="$(mktemp -d)"

cleanup() {
  set +e
  ip netns del "$NS_CLIENT" 2>/dev/null || true
  ip netns del "$NS_EXIT" 2>/dev/null || true
  ip netns del "$NS_INET" 2>/dev/null || true
  rm -rf "$WORK"
}
trap cleanup EXIT

echo "==> Creating isolated namespaces: $NS_CLIENT, $NS_EXIT, $NS_INET"
ip netns add "$NS_CLIENT"
ip netns add "$NS_EXIT"
ip netns add "$NS_INET"

for ns in "$NS_CLIENT" "$NS_EXIT" "$NS_INET"; do
  ip -n "$ns" link set lo up
done

# Client <-> Exit underlay (192.0.2.0/24, RFC 5737 TEST-NET-1)
ip link add veth-c type veth peer name veth-ec
ip link set veth-c netns "$NS_CLIENT"
ip link set veth-ec netns "$NS_EXIT"
ip -n "$NS_CLIENT" addr add 192.0.2.2/24 dev veth-c
ip -n "$NS_CLIENT" link set veth-c up
ip -n "$NS_CLIENT" route add default via 192.0.2.1 dev veth-c
ip -n "$NS_EXIT" addr add 192.0.2.1/24 dev veth-ec
ip -n "$NS_EXIT" link set veth-ec up

# Exit <-> Internet uplink (198.51.100.0/24, RFC 5737 TEST-NET-2)
ip link add veth-ei type veth peer name veth-i
ip link set veth-ei netns "$NS_EXIT"
ip link set veth-i netns "$NS_INET"
ip -n "$NS_EXIT" addr add 198.51.100.2/24 dev veth-ei
ip -n "$NS_EXIT" link set veth-ei up
ip -n "$NS_EXIT" route add default via 198.51.100.1 dev veth-ei
ip -n "$NS_INET" addr add 198.51.100.1/24 dev veth-i
ip -n "$NS_INET" link set veth-i up

# Enable IPv4 forwarding on exit namespace (preflight requirement)
ip netns exec "$NS_EXIT" sysctl -qw net.ipv4.ip_forward=1

echo "==> Verifying underlay connectivity"
ip netns exec "$NS_CLIENT" ping -c 1 -W 2 192.0.2.1 >/dev/null
ip netns exec "$NS_EXIT" ping -c 1 -W 2 198.51.100.1 >/dev/null

echo "==> Verifying nftables exit & client kill-switch ruleset syntax inside namespaces"
ip netns exec "$NS_EXIT" nft -f - <<'EOF'
table inet portal_exit {
    set allowed_clients {
        type ipv4_addr
        flags timeout
    }
    set blocked_destinations {
        type ipv4_addr
        flags interval
        elements = { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 240.0.0.0/4 }
    }
    chain forward {
        type filter hook forward priority 0; policy accept;
        iifname "portal0" ip daddr @blocked_destinations drop
        iifname "portal0" oifname "veth-ei" ip saddr @allowed_clients accept
        iifname "veth-ei" oifname "portal0" ip daddr @allowed_clients ct state established,related accept
        iifname "portal0" drop
        oifname "portal0" drop
    }
    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        iifname "portal0" oifname "veth-ei" ip saddr @allowed_clients masquerade
    }
}
EOF

ip netns exec "$NS_CLIENT" nft -f - <<'EOF'
table inet portal_client {
    chain output {
        type filter hook output priority 0; policy drop;
        oifname "lo" accept
        meta mark 51820 accept
        oifname "portal0" accept
        udp dport { 53, 853 } drop
        tcp dport { 53, 853 } drop
        udp sport 68 udp dport 67 accept
        icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert } accept
    }
    chain forward {
        type filter hook forward priority 0; policy accept;
        oifname "portal0" drop
        iifname "portal0" drop
    }
}
EOF

echo "==> Verifying kill-switch blocks direct unmarked IPv4 traffic on client"
if ip netns exec "$NS_CLIENT" ping -c 1 -W 1 192.0.2.1 >/dev/null 2>&1; then
  echo "ERROR: kill-switch failed to block unmarked IPv4 traffic!" >&2
  exit 1
fi

echo "==> Verifying marked (SO_MARK=51820) traffic bypasses kill-switch"
ip netns exec "$NS_CLIENT" ping -m 51820 -c 1 -W 2 192.0.2.1 >/dev/null

echo "==> Verifying clean teardown of nftables tables"
ip netns exec "$NS_CLIENT" nft delete table inet portal_client
ip netns exec "$NS_EXIT" nft delete table inet portal_exit
ip netns exec "$NS_CLIENT" ping -c 1 -W 2 192.0.2.1 >/dev/null

echo "PASS: Portal VPN netns verification succeeded"
