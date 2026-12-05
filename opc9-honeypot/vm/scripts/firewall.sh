#!/usr/bin/env bash
# Blocks ALL sandbox-initiated traffic (to the internet, private nets, cloud metadata and the host itself).
# Host -> sandbox (gateway -> ttyd) still works because replies are ESTABLISHED.
set -euo pipefail
BR=opc9br0
SUBNET=172.30.0.0/24
add() { local t=$1; shift; iptables -C "$t" "$@" 2>/dev/null || iptables -I "$t" "$@"; }

# Forwarded traffic (internet, LAN, 169.254.169.254 metadata): drop everything from the sandbox.
add DOCKER-USER -i "$BR" -j DROP
add DOCKER-USER -s "$SUBNET" -j DROP
# Traffic to the host itself (SSH, gateway on 127.0.0.1 is unreachable anyway): drop, except replies.
add INPUT -i "$BR" -j DROP
add INPUT -i "$BR" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT   # inserted last => evaluated first
# IPv6 (Docker IPv6 is off by default; belt and braces)
if command -v ip6tables >/dev/null; then
  ip6tables -C FORWARD -i "$BR" -j DROP 2>/dev/null || ip6tables -I FORWARD -i "$BR" -j DROP || true
  ip6tables -C INPUT   -i "$BR" -j DROP 2>/dev/null || ip6tables -I INPUT   -i "$BR" -j DROP || true
fi
echo "sandbox firewall rules active"
