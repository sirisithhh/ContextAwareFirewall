"""
Shared firewall runtime for the dashboard.

Both the replay feeder and the live-capture feeder push scored flows into one
FirewallRuntime, which runs them through the real ContextAwareFirewall engine
(src/firewall/engine.py) and produces:
  * a per-flow event  (for the live feed)
  * a rolling snapshot (stats, active rules, top hosts)  for the UI

The engine logic, thresholds and FP controls are exactly those used in the
offline CSE-CIC-IDS2018 evaluation, so the dashboard shows the same behaviour.
"""

import json
import threading
import time
from collections import deque, defaultdict

from src.firewall.engine import ContextAwareFirewall, FirewallConfig, NftablesBackend
from src.live.context import ContextEnricher

# FP-control config selected on validation (results/firewall_cic/selected_adaptive_config.json)
_SEL_PATH = "results/firewall_cic/selected_adaptive_config.json"


def default_config():
    cfg = dict(block_threshold=0.79, monitor_threshold=0.60, min_block_threshold=0.60)
    try:
        sel = json.load(open(_SEL_PATH)).get("config", {})
        cfg.update({k: v for k, v in sel.items() if v is not None})
    except (OSError, ValueError):
        pass
    return FirewallConfig(**cfg)


class FirewallRuntime:
    """Thread-safe wrapper around the firewall engine for streaming use."""

    def __init__(self, config=None, apply_rules=False, context_mode="display"):
        # context_mode: "combine" (fuse context into the decision),
        #               "display" (compute + show, decide on model risk),
        #               "off" (no context layer)
        self.cfg = config or default_config()
        self.backend = NftablesBackend(apply=apply_rules)
        self.fw = ContextAwareFirewall(self.cfg, self.backend)
        self.context_mode = context_mode
        self.enricher = None if context_mode == "off" else ContextEnricher()
        self.lock = threading.Lock()
        self.feed = deque(maxlen=400)       # recent flow events for the UI
        self.counts = dict(total=0, ALLOW=0, MONITOR=0, RATE_LIMIT=0,
                           BLOCK=0, DROP_BY_RULE=0)
        self.confusion = dict(tp=0, fp=0, tn=0, fn=0)   # vs. true label
        self.timeline = deque(maxlen=180)   # (bucket, action-counter) over time
        self._bucket = None
        self._seq = 0
        self.started = time.time()
        self._clock = None   # engine clock of the last flow (sim seconds in replay, wall time live)
        # --- extra state for the Flows / Hosts / Analytics views ---
        self.all_events = deque(maxlen=2500)            # full events, searchable
        self.by_class = defaultdict(lambda: [0, 0])     # label -> [total, dropped]
        self.risk_hist = [0] * 20                       # decision-risk histogram
        self.host_rep_hist = defaultdict(lambda: deque(maxlen=80))  # ip -> rep samples
        self.lat_samples = deque(maxlen=2500)

    def step(self, ip, now, flow_risk, true_label=None, predicted=None,
             attack_prob=None, meta=None, protocol=None, dport=None, failed=False,
             fingerprint=None):
        """Score one flow. Returns the event dict."""
        with self.lock:
            self._clock = now
            context = None
            model_risk = float(flow_risk)
            decision_risk = model_risk
            if self.enricher is not None:
                cscore, context = self.enricher.enrich(
                    ip, now, protocol=protocol, dport=dport, failed=failed,
                    fingerprint=fingerprint)
                if self.context_mode == "combine":
                    decision_risk = self.enricher.combine(model_risk, cscore)
            d = self.fw.inspect(ip, now, decision_risk)
            self._seq += 1
            dropped = d.action in ("BLOCK", "DROP_BY_RULE")
            self.counts["total"] += 1
            self.counts[d.action] = self.counts.get(d.action, 0) + 1
            if true_label is not None:
                attack = true_label != "Benign" and true_label != 0
                key = ("tp" if dropped else "fn") if attack else \
                      ("fp" if dropped else "tn")
                self.confusion[key] += 1
            rule = self.fw.rules.get(ip)
            event = {
                "seq": self._seq,
                "t": round(now, 2),
                "ip": ip,
                "risk": round(d.risk * 100, 1),
                "threshold": round(d.threshold * 100, 1),
                "action": d.action,
                "reason": d.reason,
                "rule_id": d.rule_id or (rule.rule_id if rule else None),
                "true_label": true_label,
                "predicted": predicted,
                "dropped": dropped,
                "latency_us": round(d.latency_us, 2),
                "model_risk": round(model_risk * 100, 1),
                "context": context,
            }
            if meta:
                event.update(meta)
            self.feed.appendleft(event)
            self.all_events.append(event)
            # per-class block rate (keyed on the true label, else prediction)
            label = true_label or predicted or "unknown"
            self.by_class[label][0] += 1
            if dropped:
                self.by_class[label][1] += 1
            # decision-risk histogram + latency + per-host reputation trace
            self.risk_hist[min(19, int(d.risk * 20))] += 1
            self.lat_samples.append(d.latency_us)
            host = self.fw.hosts.get(ip)
            if host is not None:
                self.host_rep_hist[ip].append(round(host.reputation * 100, 1))
            self._tick(now, d.action)
            return event

    def _tick(self, now, action):
        b = int(now)
        if b != self._bucket:
            self._bucket = b
            self.timeline.append({"t": b, "ALLOW": 0, "MONITOR": 0,
                                  "RATE_LIMIT": 0, "BLOCK": 0, "DROP_BY_RULE": 0})
        if self.timeline:
            self.timeline[-1][action] = self.timeline[-1].get(action, 0) + 1

    def snapshot(self, now=None):
        now = now if now is not None else time.time()
        with self.lock:
            # rule expiry is in the engine's clock (sim seconds during replay), not wall time
            clock = self._clock if self._clock is not None else now
            active = []
            for ip, r in self.fw.rules.items():
                if r.action not in ("BLOCK", "QUARANTINE", "RATE_LIMIT"):
                    continue
                remaining = None if r.expires is None else max(0, round(r.expires - clock))
                active.append({"rule_id": r.rule_id, "ip": ip, "action": r.action,
                               "reason": r.reason, "risk": round(r.risk * 100, 1),
                               "hits": r.hits, "remaining": remaining})
            active.sort(key=lambda x: (x["action"] != "QUARANTINE",
                                       x["remaining"] if x["remaining"] is not None else 1e9))
            hosts = sorted(self.fw.hosts.values(),
                           key=lambda h: (h.reputation, h.strikes), reverse=True)
            top = []
            for h in hosts[:12]:
                row = {"ip": h.ip, "reputation": round(h.reputation * 100, 1),
                       "strikes": h.strikes, "flows": h.flows_seen,
                       "quarantined": h.quarantined}
                hc = self.enricher.hosts.get(h.ip) if self.enricher else None
                if hc is not None:
                    geo = self.enricher.geo.lookup(h.ip)
                    row["country"] = geo["country"]
                    row["region"] = geo["region"]
                    row["geo_anomaly"] = round(geo["anomaly"] * 100)
                    row["trusted"] = hc.trusted
                    row["failed_rate"] = round(100 * hc.failed / hc.total) if hc.total else 0
                    row["ports"] = len(hc.ports)
                    row["device_os"] = hc.os_class or "—"
                top.append(row)
            c = self.confusion
            tp, fp, fn, tn = c["tp"], c["fp"], c["fn"], c["tn"]
            recall = tp / (tp + fn) if tp + fn else 0.0
            fpr = fp / (fp + tn) if fp + tn else 0.0
            precision = tp / (tp + fp) if tp + fp else 0.0
            return {
                "counts": dict(self.counts),
                "active_rules": active,
                "active_rule_count": len(active),
                "quarantined": sum(h.quarantined for h in self.fw.hosts.values()),
                "hosts_seen": len(self.fw.hosts),
                "top_hosts": top,
                "metrics": {"recall": round(recall * 100, 1),
                            "fpr": round(fpr * 100, 1),
                            "precision": round(precision * 100, 1),
                            **c},
                "timeline": list(self.timeline),
                "uptime": round(now - self.started, 1),
                "context_mode": self.context_mode,
                "geoip": self.enricher.geo.mode if self.enricher else "off",
            }

    def recent(self, after_seq=0, limit=60):
        with self.lock:
            out = [e for e in self.feed if e["seq"] > after_seq]
        out.sort(key=lambda e: e["seq"])
        return out[:limit]

    # ---------------- Flows view ----------------
    def flows_query(self, q="", action="", limit=200):
        q = (q or "").strip().lower()
        with self.lock:
            evs = list(self.all_events)
        out = []
        for e in reversed(evs):
            if action and e["action"] != action:
                continue
            if q:
                hay = f"{e['ip']} {e.get('true_label') or ''} {e.get('predicted') or ''} " \
                      f"{e.get('category') or ''}".lower()
                if q not in hay:
                    continue
            out.append(e)
            if len(out) >= limit:
                break
        return out

    def hosts_list(self, limit=50, sort="reputation"):
        with self.lock:
            hosts = list(self.fw.hosts.values())
            rows = []
            for h in hosts:
                hc = self.enricher.hosts.get(h.ip) if self.enricher else None
                geo = self.enricher.geo.lookup(h.ip) if self.enricher else {}
                rows.append({
                    "ip": h.ip, "reputation": round(h.reputation * 100, 1),
                    "strikes": h.strikes, "flows": h.flows_seen,
                    "quarantined": h.quarantined,
                    "country": geo.get("country"), "region": geo.get("region"),
                    "device_os": (hc.os_class if hc else None) or "—",
                    "failed_rate": round(100 * hc.failed / hc.total) if hc and hc.total else 0,
                    "blocked": h.ip in self.fw.rules,
                })
        key = {"reputation": lambda r: r["reputation"], "flows": lambda r: r["flows"],
               "strikes": lambda r: r["strikes"]}.get(sort, lambda r: r["reputation"])
        rows.sort(key=key, reverse=True)
        return {"hosts": rows[:limit], "total": len(rows)}

    # ---------------- Host drill-down ----------------
    def host_detail(self, ip):
        with self.lock:
            host = self.fw.hosts.get(ip)
            flows = [e for e in reversed(self.all_events) if e["ip"] == ip][:60]
            rep_hist = list(self.host_rep_hist.get(ip, []))
            rule = self.fw.rules.get(ip)
            history = [r for r in self.fw.rule_history if r.ip == ip]
            hc = self.enricher.hosts.get(ip) if self.enricher else None
            geo = self.enricher.geo.lookup(ip) if self.enricher else {}
        if host is None:
            return None
        dropped = sum(1 for e in flows if e["dropped"])
        return {
            "ip": ip,
            "reputation": round(host.reputation * 100, 1),
            "strikes": host.strikes,
            "flows_seen": host.flows_seen,
            "quarantined": host.quarantined,
            "device_os": (hc.os_class if hc else None) or "—",
            "country": geo.get("country"), "region": geo.get("region"),
            "trusted": hc.trusted if hc else None,
            "failed_rate": round(100 * hc.failed / hc.total) if hc and hc.total else 0,
            "ports": len(hc.ports) if hc else 0,
            "fingerprints": len(hc.fingerprints) if hc else 0,
            "flows_shown": len(flows), "flows_dropped": dropped,
            "rep_hist": rep_hist,
            "active_rule": (None if rule is None else
                            {"rule_id": rule.rule_id, "action": rule.action,
                             "reason": rule.reason}),
            "rule_history": [{"rule_id": r.rule_id, "action": r.action,
                              "reason": r.reason, "risk": round(r.risk * 100, 1),
                              "hits": r.hits} for r in history],
            "flows": flows,
        }

    # ---------------- Analytics ----------------
    def analytics(self):
        with self.lock:
            by_class = [{"label": k, "flows": v[0], "dropped": v[1],
                         "rate": round(100 * v[1] / v[0], 1) if v[0] else 0}
                        for k, v in self.by_class.items()]
            risk_hist = list(self.risk_hist)
            lat = sorted(self.lat_samples)
            conf = dict(self.confusion)
            timeline = list(self.timeline)
            counts = dict(self.counts)
        by_class.sort(key=lambda r: r["flows"], reverse=True)

        def pct(a, b):
            return round(100 * a / b, 1) if b else 0.0

        def q(p):
            return round(lat[int(p * (len(lat) - 1))], 2) if lat else 0.0
        tp, fp, fn, tn = conf["tp"], conf["fp"], conf["fn"], conf["tn"]
        return {
            "by_class": by_class,
            "risk_hist": risk_hist,
            "latency": {"mean": round(sum(lat) / len(lat), 2) if lat else 0,
                        "p50": q(0.5), "p99": q(0.99), "n": len(lat)},
            "confusion": {"tp": tp, "fp": fp, "fn": fn, "tn": tn,
                          "recall": pct(tp, tp + fn), "fpr": pct(fp, fp + tn),
                          "precision": pct(tp, tp + fp),
                          "accuracy": pct(tp + tn, tp + tn + fp + fn)},
            "timeline": timeline,
            "counts": counts,
        }
