"""
Context-Aware Adaptive Firewall - stateful enforcement engine.

This is the enforcement layer that sits on top of the ML detector
(DNN probabilities) and the context risk engine (src/context/risk_engine.py).

For every incoming flow the firewall:

  1. Checks the active rule table. If the source host is currently
     blocked/quarantined, the flow is dropped by the rule itself
     (no ML inference needed -> fast path).
  2. Computes the per-flow context risk  (ML probability + context features).
  3. Combines it with the source host's reputation (EWMA of past risk)
     and its connection-rate context.
  4. Compares against an ADAPTIVE threshold that tightens for hosts with
     prior violations and relaxes for hosts with a long clean history.
  5. Decides ALLOW / MONITOR / RATE_LIMIT / BLOCK and, for BLOCK, installs
     a time-limited host rule. Repeat offenders get exponentially longer
     blocks and are finally QUARANTINED.
  6. Emits the rule changes as real nftables commands (dry-run by default).
"""

from __future__ import annotations

import math
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Optional


# ------------------------------------------------------------------
# Policy configuration
# ------------------------------------------------------------------

@dataclass
class FirewallConfig:
    # Adaptive thresholds
    block_threshold: float = 0.70          # base threshold (same as risk engine)
    monitor_threshold: float = 0.60
    strike_tightening: float = 0.05        # threshold drop per prior strike
    min_block_threshold: float = 0.55
    trusted_relaxation: float = 0.10       # threshold increase for trusted hosts
    trusted_min_flows: int = 20            # clean flows needed to become trusted
    trusted_max_reputation: float = 0.15

    # Risk fusion
    flow_weight: float = 0.75
    reputation_weight: float = 0.25
    reputation_alpha: float = 0.30         # EWMA smoothing for host reputation
    rate_window_s: float = 10.0
    rate_limit_fps: float = 5.0            # flows/s above which rate context kicks in
    rate_penalty_max: float = 0.10

    # Rule lifetimes (seconds, simulated clock)
    base_block_ttl: float = 60.0
    max_block_ttl: float = 3600.0
    rate_limit_ttl: float = 30.0
    quarantine_strikes: int = 3            # strikes before permanent quarantine
    quarantine_min_reputation: float = 0.50
    host_rule_min_reputation: float = 0.40  # below this, first alert = flow drop only
    # False-positive controls (None / 0.0 = disabled, i.e. original behaviour)
    ban_min_reputation: float = 0.0         # never ban a host below this reputation
    ban_exempt_below: Optional[float] = None  # during a ban, let very-low-risk flows pass
    first_alert_rate_limit_below: Optional[float] = None  # reputable host: rate-limit, not drop
    monitor_escalation: int = 4            # MONITOR events that trigger a block
    monitor_window_s: float = 120.0
    strike_decay_s: float = 600.0          # one strike forgiven per clean period

    # Whether existing rules are enforced (False = stateless per-flow mode)
    stateful: bool = True


# ------------------------------------------------------------------
# Per-host state
# ------------------------------------------------------------------

@dataclass
class HostState:
    ip: str
    reputation: float = 0.0
    flows_seen: int = 0
    clean_flows: int = 0
    strikes: int = 0
    blocked_until: float = 0.0
    rate_limited_until: float = 0.0
    quarantined: bool = False
    last_strike: float = 0.0
    recent: deque = field(default_factory=lambda: deque(maxlen=200))
    monitor_times: deque = field(default_factory=deque)

    def flow_rate(self, now: float, window: float) -> float:
        while self.recent and now - self.recent[0] > window:
            self.recent.popleft()
        return len(self.recent) / window


@dataclass
class Rule:
    rule_id: str
    ip: str
    action: str               # BLOCK | QUARANTINE | RATE_LIMIT
    created: float
    expires: Optional[float]  # None = permanent
    reason: str
    risk: float
    hits: int = 0


@dataclass
class Decision:
    action: str               # ALLOW | MONITOR | RATE_LIMIT | BLOCK | DROP_BY_RULE
    risk: float
    threshold: float
    reason: str
    rule_id: Optional[str]
    latency_us: float

    @property
    def dropped(self) -> bool:
        return self.action in ("BLOCK", "DROP_BY_RULE")


# ------------------------------------------------------------------
# nftables backend
# ------------------------------------------------------------------

class NftablesBackend:
    """
    Translates rule changes into nftables commands.

    Uses a dedicated table so the firewall never touches the host's
    existing rules:

        table inet ctx_firewall {
            set blocked     { type ipv4_addr; flags timeout; }
            set ratelimited { type ipv4_addr; flags timeout; }
            chain input {
                type filter hook input priority -10; policy accept;
                ip saddr @blocked drop
                ip saddr @ratelimited limit rate over 10/second drop
            }
        }

    Timed blocks use nftables native element timeouts, so the kernel
    expires rules itself.
    """

    TABLE = "inet ctx_firewall"

    def __init__(self, apply: bool = False):
        self.apply = apply
        self.commands: list[str] = []

    def bootstrap(self) -> list[str]:
        return [
            f"add table {self.TABLE}",
            f"add set {self.TABLE} blocked {{ type ipv4_addr; flags timeout; }}",
            f"add set {self.TABLE} ratelimited {{ type ipv4_addr; flags timeout; }}",
            f"add chain {self.TABLE} input "
            "{ type filter hook input priority -10; policy accept; }",
            f"add rule {self.TABLE} input ip saddr @blocked counter drop",
            f"add rule {self.TABLE} input ip saddr @ratelimited "
            "limit rate over 10/second counter drop",
        ]

    def block(self, ip: str, ttl: Optional[float]) -> str:
        if ttl is None:
            return f"add element {self.TABLE} blocked {{ {ip} }}"
        return f"add element {self.TABLE} blocked {{ {ip} timeout {int(ttl)}s }}"

    def rate_limit(self, ip: str, ttl: float) -> str:
        return f"add element {self.TABLE} ratelimited {{ {ip} timeout {int(ttl)}s }}"

    def emit(self, cmd: str):
        self.commands.append(cmd)
        if self.apply:
            import subprocess
            subprocess.run(["nft", cmd], check=True)

    def ruleset_script(self) -> str:
        return "\n".join(self.bootstrap() + self.commands) + "\n"


# ------------------------------------------------------------------
# Firewall engine
# ------------------------------------------------------------------

class ContextAwareFirewall:

    def __init__(self, config: FirewallConfig | None = None,
                 backend: NftablesBackend | None = None):
        self.cfg = config or FirewallConfig()
        self.backend = backend or NftablesBackend(apply=False)
        self.hosts: dict[str, HostState] = {}
        self.rules: dict[str, Rule] = {}          # active rules by ip
        self.rule_history: list[Rule] = []
        self._rule_seq = 0

        if self.backend.apply:
            for cmd in self.backend.bootstrap():
                self.backend.emit(cmd)

    # ---------------- helpers ----------------

    def _host(self, ip: str) -> HostState:
        h = self.hosts.get(ip)
        if h is None:
            h = self.hosts[ip] = HostState(ip)
        return h

    def _new_rule(self, ip, action, now, ttl, reason, risk) -> Rule:
        self._rule_seq += 1
        rule = Rule(
            rule_id=f"FW-{self._rule_seq:06d}",
            ip=ip,
            action=action,
            created=now,
            expires=None if ttl is None else now + ttl,
            reason=reason,
            risk=round(float(risk), 4),
        )
        self.rules[ip] = rule
        self.rule_history.append(rule)
        return rule

    def _expire(self, host: HostState, now: float):
        rule = self.rules.get(host.ip)
        if rule and rule.expires is not None and now >= rule.expires:
            del self.rules[host.ip]

    def adaptive_threshold(self, host: HostState) -> tuple[float, str]:
        c = self.cfg
        th = c.block_threshold
        tag = "base"
        if host.strikes > 0:
            th = max(c.min_block_threshold,
                     th - c.strike_tightening * host.strikes)
            tag = f"tightened({host.strikes} strikes)"
        elif (host.clean_flows >= c.trusted_min_flows
              and host.reputation <= c.trusted_max_reputation):
            th = min(0.95, th + c.trusted_relaxation)
            tag = "relaxed(trusted host)"
        return th, tag

    # ---------------- main entry point ----------------

    def inspect(self, ip: str, now: float, flow_risk: float) -> Decision:
        """
        ip         : source address of the flow
        now        : flow timestamp (seconds)
        flow_risk  : per-flow context-aware risk from risk_engine
                     (0.70 * ML probability + 0.30 * context score)
        """
        t0 = time.perf_counter()
        c = self.cfg
        host = self._host(ip)
        host.flows_seen += 1
        host.recent.append(now)

        # 1. Fast path: existing rule
        if c.stateful:
            self._expire(host, now)
            rule = self.rules.get(ip)
            if rule and rule.action in ("BLOCK", "QUARANTINE"):
                # still learn from what the blocked host is sending
                host.reputation = ((1 - c.reputation_alpha) * host.reputation
                                   + c.reputation_alpha * flow_risk)
                # soft ban: flows the model is confident are benign pass,
                # protecting legitimate users behind a shared/NAT address
                if (c.ban_exempt_below is not None
                        and flow_risk < c.ban_exempt_below):
                    return Decision("ALLOW", flow_risk, 0.0,
                                    "low-risk flow exempt from host ban",
                                    rule.rule_id,
                                    (time.perf_counter() - t0) * 1e6)
                rule.hits += 1
                return Decision("DROP_BY_RULE", flow_risk, 0.0,
                                f"active {rule.action} rule", rule.rule_id,
                                (time.perf_counter() - t0) * 1e6)

        # strike decay: hosts that behave are gradually forgiven
        if c.stateful and host.strikes and not host.quarantined:
            forgiven = int((now - host.last_strike) // c.strike_decay_s)
            if forgiven:
                host.strikes = max(0, host.strikes - forgiven)
                host.last_strike = now

        # 2. Context fusion with host reputation and rate
        if c.stateful:
            rate = host.flow_rate(now, c.rate_window_s)
            rate_pen = 0.0
            if rate > c.rate_limit_fps:
                rate_pen = min(c.rate_penalty_max,
                               c.rate_penalty_max * (rate / c.rate_limit_fps - 1))
            risk = (c.flow_weight * flow_risk
                    + c.reputation_weight * host.reputation
                    + rate_pen)
            risk = min(1.0, risk)
            threshold, th_tag = self.adaptive_threshold(host)
            # Context may only ESCALATE: a flow that already exceeds the
            # base per-flow threshold is never suppressed by good reputation.
            if flow_risk >= c.block_threshold:
                risk = max(risk, flow_risk)
                threshold = min(threshold, c.block_threshold)
        else:
            risk = flow_risk
            threshold, th_tag = c.block_threshold, "static"

        # update reputation after scoring
        host.reputation = ((1 - c.reputation_alpha) * host.reputation
                           + c.reputation_alpha * flow_risk)

        # 3. Decision
        rule_id = None
        if risk >= threshold:
            action = "BLOCK"
            reason = f"risk {risk:.2f} >= {th_tag} threshold {threshold:.2f}"
            if c.stateful:
                host.strikes += 1
                host.last_strike = now
                # quarantine only consistently malicious hosts, not hosts
                # with a few isolated (possibly false-positive) alerts
                if ((host.strikes < 2
                        and host.reputation < c.host_rule_min_reputation)
                        or host.reputation < c.ban_min_reputation):
                    # graduated response: alert from a reputable host ->
                    # act on this flow only, no host-wide ban
                    if (c.first_alert_rate_limit_below is not None
                            and risk < c.first_alert_rate_limit_below):
                        action = "RATE_LIMIT"
                        reason += " (rate-limited, host reputation good)"
                        host.strikes -= 1
                    else:
                        reason += " (flow drop only, host reputation good)"
                elif (host.strikes >= c.quarantine_strikes
                        and host.reputation >= c.quarantine_min_reputation):
                    rule = self._new_rule(ip, "QUARANTINE", now, None,
                                          "repeat offender", risk)
                    host.quarantined = True
                    self.backend.emit(self.backend.block(ip, None))
                else:
                    ttl = min(c.max_block_ttl,
                              c.base_block_ttl * (2 ** (host.strikes - 1)))
                    rule = self._new_rule(ip, "BLOCK", now, ttl, reason, risk)
                    self.backend.emit(self.backend.block(ip, ttl))
                if host.ip in self.rules and self.rules[host.ip].created == now:
                    rule_id = self.rules[host.ip].rule_id
            host.clean_flows = 0
        elif risk >= c.monitor_threshold:
            if c.stateful and host.reputation >= c.monitor_threshold:
                action = "RATE_LIMIT"
                reason = "sustained elevated risk from host"
                rule = self._new_rule(ip, "RATE_LIMIT", now,
                                      c.rate_limit_ttl, reason, risk)
                self.backend.emit(self.backend.rate_limit(ip, c.rate_limit_ttl))
                rule_id = rule.rule_id
            else:
                action = "MONITOR"
                reason = "elevated risk, logged for review"
            if c.stateful:
                # fail2ban-style escalation: repeated suspicious flows
                host.monitor_times.append(now)
                while (host.monitor_times
                       and now - host.monitor_times[0] > c.monitor_window_s):
                    host.monitor_times.popleft()
                if len(host.monitor_times) >= c.monitor_escalation:
                    host.monitor_times.clear()
                    host.strikes += 1
                    host.last_strike = now
                    ttl = min(c.max_block_ttl,
                              c.base_block_ttl * (2 ** (host.strikes - 1)))
                    reason = (f"{c.monitor_escalation} suspicious flows in "
                              f"{int(c.monitor_window_s)}s -> escalated")
                    rule = self._new_rule(ip, "BLOCK", now, ttl, reason, risk)
                    self.backend.emit(self.backend.block(ip, ttl))
                    rule_id = rule.rule_id
                    action = "BLOCK"
        else:
            action = "ALLOW"
            reason = "risk below threshold"
            host.clean_flows += 1

        return Decision(action, risk, threshold, reason, rule_id,
                        (time.perf_counter() - t0) * 1e6)
