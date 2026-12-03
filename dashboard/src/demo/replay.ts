import { DemoData } from "@/data";
import type {
  ActiveRule,
  Analytics,
  ClassRate,
  FlowEvent,
  HostDetail,
  HostSummary,
  Snapshot,
  Status,
  TimelineBucket,
} from "@/types/firewall";

/**
 * Client-side replay of the exported engine output. It re-streams the real exported flow events
 * (fresh sequence numbers, same decisions) and keeps every counter, metric, timeline bucket,
 * rule countdown and analytics aggregate moving exactly the way the server-side runtime does.
 * Base state is the real snapshot/analytics captured after 22,000 replayed test flows.
 */

const FLOWS_PER_SIM_SECOND = 20; // the exported replay advanced ~20 flows per second of engine time
const BASE_BLOCK_TTL = DemoData.results.selected_adaptive_config.config.base_block_ttl; // seconds

function pool(): FlowEvent[] {
  const seen = new Set<number>();
  const all: FlowEvent[] = [];
  const push = (e: FlowEvent) => {
    if (!seen.has(e.seq)) {
      seen.add(e.seq);
      all.push(e);
    }
  };
  DemoData.flows.forEach(push);
  Object.values(DemoData.host_details).forEach((h) => h.flows.forEach(push));
  return all.sort((a, b) => a.seq - b.seq);
}

const POOL = pool();
const clone = <T,>(v: T): T => JSON.parse(JSON.stringify(v)) as T;

export interface ReplayState {
  status: Status;
  snapshot: Snapshot;
  analytics: Analytics;
  feed: FlowEvent[]; // newest first
}

export class ReplayEngine {
  private s!: ReplayState;
  private cursor = 0;
  private seq = 0;
  private clock = 0;
  private ruleSeq = 0;
  private strikes = new Map<string, number>();
  private carry = 0;
  private classIndex = new Map<string, ClassRate>();

  constructor() {
    this.reset();
  }

  reset() {
    const snap = clone(DemoData.snapshot);
    const ana = clone(DemoData.analytics);
    this.s = {
      status: { ...clone(DemoData.status), paused: false, fps: 40 },
      snapshot: snap,
      analytics: ana,
      feed: clone(DemoData.flows).slice(0, 60),
    };
    this.seq = this.s.feed[0]?.seq ?? DemoData.meta.flows_processed;
    this.clock = this.s.feed[0]?.t ?? snap.timeline.at(-1)?.t ?? 0;
    this.ruleSeq = Math.max(0, ...snap.active_rules.map((r) => Number(r.rule_id.replace(/\D/g, "")) || 0));
    this.cursor = 0;
    this.carry = 0;
    this.strikes.clear();
    this.classIndex = new Map(ana.by_class.map((c) => [c.label, c]));
  }

  get state(): ReplayState {
    return this.s;
  }

  setPaused(p: boolean) {
    this.s = { ...this.s, status: { ...this.s.status, paused: p } };
  }

  setFps(fps: number) {
    this.s = { ...this.s, status: { ...this.s.status, fps: Math.max(2, Math.min(400, fps)) } };
  }

  /** Advance by `dtMs` of wall time. Returns the new events (oldest first). */
  tick(dtMs: number): FlowEvent[] {
    const st = this.s.status;
    const snapshot = { ...this.s.snapshot, uptime: this.s.snapshot.uptime + dtMs / 1000 };
    if (st.paused) {
      this.s = { ...this.s, snapshot };
      return [];
    }
    this.carry += (st.fps * dtMs) / 1000;
    const n = Math.min(400, Math.floor(this.carry));
    this.carry -= n;
    if (n === 0) {
      this.s = { ...this.s, snapshot };
      return [];
    }

    const counts = { ...snapshot.counts };
    const metrics = { ...snapshot.metrics };
    const timeline: TimelineBucket[] = snapshot.timeline.slice(-179).map((b) => ({ ...b }));
    let rules: ActiveRule[] = snapshot.active_rules.map((r) => ({ ...r }));
    const ruleByIp = new Map(rules.map((r) => [r.ip, r]));
    const hostFlows = new Map<string, number>();
    const riskHist = [...this.s.analytics.risk_hist];
    const out: FlowEvent[] = [];
    let position = st.position;

    for (let i = 0; i < n; i++) {
      const src = POOL[this.cursor % POOL.length]!;
      this.cursor++;
      this.clock += 1 / FLOWS_PER_SIM_SECOND;
      const jitter = src.action === "DROP_BY_RULE" ? 0 : Math.round((Math.random() - 0.5) * 8) / 10;
      const risk = Math.max(0, Math.min(100, Math.round((src.risk + jitter) * 10) / 10));
      const ev: FlowEvent = { ...src, seq: ++this.seq, t: Math.round(this.clock * 100) / 100, risk };

      // rule bookkeeping
      const existing = ruleByIp.get(ev.ip);
      if (ev.action === "DROP_BY_RULE" && existing) {
        existing.hits += 1;
        ev.rule_id = existing.rule_id;
      } else if (ev.action === "BLOCK" && !existing) {
        const k = (this.strikes.get(ev.ip) ?? 0) + 1;
        this.strikes.set(ev.ip, k);
        const quarantine = k >= 3;
        const rule: ActiveRule = {
          rule_id: `FW-${String(++this.ruleSeq).padStart(6, "0")}`,
          ip: ev.ip,
          action: quarantine ? "QUARANTINE" : "BLOCK",
          reason: quarantine ? "repeat offender" : ev.reason,
          risk: ev.risk,
          hits: 0,
          remaining: quarantine ? null : Math.min(3600, BASE_BLOCK_TTL * 2 ** (k - 1)),
        };
        rules.push(rule);
        ruleByIp.set(ev.ip, rule);
        ev.rule_id = rule.rule_id;
      }

      counts.total += 1;
      counts[ev.action] += 1;
      const attack = ev.true_label !== null && ev.true_label !== "Benign";
      if (ev.true_label !== null) {
        if (attack) ev.dropped ? metrics.tp++ : metrics.fn++;
        else ev.dropped ? metrics.fp++ : metrics.tn++;
      }
      const bucket = Math.floor(ev.t);
      const last = timeline.at(-1);
      if (!last || last.t !== bucket) {
        timeline.push({ t: bucket, ALLOW: 0, MONITOR: 0, RATE_LIMIT: 0, BLOCK: 0, DROP_BY_RULE: 0 });
        if (timeline.length > 180) timeline.shift();
      }
      timeline[timeline.length - 1]![ev.action] += 1;
      riskHist[Math.min(19, Math.floor(ev.risk / 5))]! += 1;
      const label = ev.true_label ?? ev.predicted ?? "unknown";
      const cls = this.classIndex.get(label);
      if (cls) {
        cls.flows += 1;
        if (ev.dropped) cls.dropped += 1;
        cls.rate = Math.round((1000 * cls.dropped) / cls.flows) / 10;
      }
      hostFlows.set(ev.ip, (hostFlows.get(ev.ip) ?? 0) + 1);
      position += 1;
      out.push(ev);
    }

    // expire rules on engine time
    const simDt = n / FLOWS_PER_SIM_SECOND;
    rules = rules
      .map((r) => (r.remaining === null ? r : { ...r, remaining: Math.max(0, Math.round((r.remaining - simDt) * 10) / 10) }))
      .filter((r) => r.remaining === null || r.remaining > 0)
      .sort((a, b) => Number(a.action !== "QUARANTINE") - Number(b.action !== "QUARANTINE") || (a.remaining ?? 1e9) - (b.remaining ?? 1e9));

    const tp = metrics.tp, fp = metrics.fp, fn = metrics.fn, tn = metrics.tn;
    const r1 = (x: number) => Math.round(x * 1000) / 10;
    metrics.recall = tp + fn ? r1(tp / (tp + fn)) : 0;
    metrics.fpr = fp + tn ? r1(fp / (fp + tn)) : 0;
    metrics.precision = tp + fp ? r1(tp / (tp + fp)) : 0;

    const topHosts = snapshot.top_hosts.map((h) => (hostFlows.has(h.ip) ? { ...h, flows: h.flows + (hostFlows.get(h.ip) ?? 0) } : h));

    const total = st.total;
    const wrapped = position >= total;
    if (wrapped) {
      this.reset();
      return out;
    }

    const lat = this.s.analytics.latency;
    this.s = {
      status: { ...st, position, percent: Math.round((1000 * position) / total) / 10 },
      snapshot: {
        ...snapshot,
        counts,
        metrics,
        timeline,
        active_rules: rules,
        active_rule_count: rules.length,
        quarantined: Math.max(snapshot.quarantined, rules.filter((r) => r.action === "QUARANTINE").length),
        top_hosts: topHosts,
      },
      analytics: {
        ...this.s.analytics,
        counts,
        timeline,
        risk_hist: riskHist,
        by_class: [...this.classIndex.values()].sort((a, b) => b.flows - a.flows),
        confusion: {
          ...metrics,
          accuracy: tp + tn + fp + fn ? r1((tp + tn) / (tp + tn + fp + fn)) : 0,
        },
        latency: { ...lat, n: lat.n + n },
      },
      feed: [...out.reverse(), ...this.s.feed].slice(0, 400),
    };
    return out;
  }

  hosts(sort: "reputation" | "flows" | "strikes"): HostSummary[] {
    const rules = new Set(this.s.snapshot.active_rules.map((r) => r.ip));
    const map = new Map<string, HostSummary>();
    for (const h of this.s.snapshot.top_hosts) {
      map.set(h.ip, {
        ip: h.ip, reputation: h.reputation, strikes: h.strikes, flows: h.flows, quarantined: h.quarantined,
        blocked: rules.has(h.ip), country: h.country ?? null, region: h.region ?? null,
        device_os: h.device_os ?? "—", failed_rate: h.failed_rate ?? 0,
      });
    }
    for (const d of Object.values(DemoData.host_details)) {
      if (!map.has(d.ip))
        map.set(d.ip, {
          ip: d.ip, reputation: d.reputation, strikes: d.strikes, flows: d.flows_seen, quarantined: d.quarantined,
          blocked: rules.has(d.ip) || d.active_rule !== null, country: d.country, region: d.region,
          device_os: d.device_os, failed_rate: d.failed_rate,
        });
    }
    return [...map.values()].sort((a, b) => b[sort] - a[sort]);
  }

  host(ip: string): HostDetail | null {
    const recent = this.s.feed.filter((e) => e.ip === ip);
    const base = DemoData.host_details[ip];
    if (base) {
      const flows = [...recent, ...base.flows.filter((f) => !recent.some((r) => r.seq === f.seq))].slice(0, 60);
      return { ...base, flows, flows_shown: flows.length, flows_dropped: flows.filter((f) => f.dropped).length };
    }
    const top = this.s.snapshot.top_hosts.find((h) => h.ip === ip);
    if (!top && recent.length === 0) return null;
    const rule = this.s.snapshot.active_rules.find((r) => r.ip === ip) ?? null;
    const ctx = recent[0]?.context ?? null;
    return {
      ip,
      reputation: top?.reputation ?? 0,
      strikes: top?.strikes ?? 0,
      flows_seen: top?.flows ?? recent.length,
      quarantined: top?.quarantined ?? rule?.action === "QUARANTINE",
      device_os: top?.device_os ?? ctx?.device_os ?? "—",
      country: top?.country ?? ctx?.country ?? null,
      region: top?.region ?? ctx?.region ?? null,
      trusted: top?.trusted ?? null,
      failed_rate: top?.failed_rate ?? 0,
      ports: top?.ports ?? 0,
      fingerprints: 0,
      flows_shown: recent.length,
      flows_dropped: recent.filter((f) => f.dropped).length,
      rep_hist: top ? [top.reputation] : [],
      active_rule: rule ? { rule_id: rule.rule_id, action: rule.action, reason: rule.reason } : null,
      rule_history: rule ? [{ rule_id: rule.rule_id, action: rule.action, reason: rule.reason, risk: rule.risk, hits: rule.hits }] : [],
      flows: recent.slice(0, 60),
    };
  }
}
