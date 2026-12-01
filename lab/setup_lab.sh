#!/usr/bin/env bash
# Builds the demo lab with Linux network namespaces (run with sudo).
#
#   fw-attacker  10.10.1.2  --veth--  10.10.1.1  (this machine = victim + firewall)
#   fw-client    10.10.2.2  --veth--  10.10.2.1
#
# Nothing here touches the real network: the namespaces only reach this machine.
set -e
"$(dirname "$0")/teardown_lab.sh" >/dev/null 2>&1 || true

make_host () {  # name, host-side iface, host ip, ns ip
  ip netns add "$1"
  ip link add "$2" type veth peer name eth0 netns "$1"
  ip addr add "$3/24" dev "$2"
  ip link set "$2" up
  ip -n "$1" addr add "$4/24" dev eth0
  ip -n "$1" link set eth0 up
  ip -n "$1" link set lo up
  ip -n "$1" route add default via "$3"
}
make_host fw-attacker veth-att 10.10.1.1 10.10.1.2
make_host fw-client   veth-cli 10.10.2.1 10.10.2.2
echo "Lab ready:"
echo "  attacker 10.10.1.2  (sudo ip netns exec fw-attacker <cmd>)"
echo "  client   10.10.2.2  (sudo ip netns exec fw-client <cmd>)"
echo "  victim   10.10.1.1 / 10.10.2.1  (this machine)"
