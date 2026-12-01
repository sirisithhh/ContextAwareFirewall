#!/usr/bin/env bash
# Removes the demo lab and the firewall's iptables chain (run with sudo).
ip netns del fw-attacker 2>/dev/null
ip netns del fw-client   2>/dev/null
ip link del veth-att 2>/dev/null
ip link del veth-cli 2>/dev/null
iptables -D INPUT -j CTX_FW 2>/dev/null
iptables -F CTX_FW 2>/dev/null
iptables -X CTX_FW 2>/dev/null
pkill -f lab/victim_server.py 2>/dev/null
echo "Lab removed."
