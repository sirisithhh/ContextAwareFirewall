import { useCallback, useEffect, useRef, useState } from "react";
import type { Analytics, Control, FlowEvent, HostDetail, HostSummary, Snapshot, Status } from "@/types/firewall";
import { api, probeLive } from "./api";
import { ReplayEngine } from "./replay";

export type Source = "replay" | "live";
export type Connection = "probing" | "live" | "offline";

export interface KpiHistory {
  flows: number[];
  recall: number[];
  fpr: number[];
  rules: number[];
  quarantined: number[];
  latency: number[];
}

export interface Firewall {
  source: Source;
  connection: Connection;
  liveAvailable: boolean;
  status: Status;
  snapshot: Snapshot;
  analytics: Analytics;
  feed: FlowEvent[];
  kpi: KpiHistory;
  latencyMean: number;
  setSource: (s: Source) => void;
  control: (c: Control) => void;
  hosts: (sort: "reputation" | "flows" | "strikes") => Promise<{ total: number; hosts: HostSummary[] }>;
  host: (ip: string) => Promise<HostDetail | null>;
  flows: (q: string, action: string) => Promise<FlowEvent[]>;
}

const HIST = 40;
const FEED_MAX = 400;
const emptyKpi = (): KpiHistory => ({ flows: [], recall: [], fpr: [], rules: [], quarantined: [], latency: [] });
const push = (arr: number[], v: number) => [...arr.slice(-(HIST - 1)), v];

function mean(feed: FlowEvent[]) {
  const sample = feed.slice(0, 200);
  return sample.length ? sample.reduce((a, e) => a + e.latency_us, 0) / sample.length : 0;
}

function withKpi(k: KpiHistory, snap: Snapshot, lat: number): KpiHistory {
  return {
    flows: push(k.flows, snap.counts.total),
    recall: push(k.recall, snap.metrics.recall),
    fpr: push(k.fpr, snap.metrics.fpr),
    rules: push(k.rules, snap.active_rule_count),
    quarantined: push(k.quarantined, snap.quarantined),
    latency: push(k.latency, lat),
  };
}

export function useFirewall(): Firewall {
  const engine = useRef<ReplayEngine>(null as unknown as ReplayEngine);
  if (!engine.current) engine.current = new ReplayEngine();

  const [source, setSourceState] = useState<Source>("replay");
  const [connection, setConnection] = useState<Connection>("probing");
  const [liveAvailable, setLiveAvailable] = useState(false);
  const [status, setStatus] = useState<Status>(engine.current.state.status);
  const [snapshot, setSnapshot] = useState<Snapshot>(engine.current.state.snapshot);
  const [analytics, setAnalytics] = useState<Analytics>(engine.current.state.analytics);
  const [feed, setFeed] = useState<FlowEvent[]>(engine.current.state.feed);
  const [kpi, setKpi] = useState<KpiHistory>(emptyKpi);
  const lastSeq = useRef(0);
  const lastTotal = useRef(0);
  const feedRef = useRef<FlowEvent[]>(feed);
  feedRef.current = feed;

  // Probe the Flask runtime once; use it when it answers.
  useEffect(() => {
    let alive = true;
    probeLive().then((ok) => {
      if (!alive) return;
      setLiveAvailable(ok);
      setConnection(ok ? "live" : "offline");
      if (ok) setSourceState("live");
    });
    return () => {
      alive = false;
    };
  }, []);

  const resetClient = useCallback(() => {
    lastSeq.current = 0;
    lastTotal.current = 0;
    setFeed([]);
    setKpi(emptyKpi());
  }, []);

  const setSource = useCallback(
    (s: Source) => {
      if (s === "live" && !liveAvailable) return;
      resetClient();
      if (s === "replay") {
        engine.current.reset();
        const st = engine.current.state;
        setStatus(st.status);
        setSnapshot(st.snapshot);
        setAnalytics(st.analytics);
        setFeed(st.feed);
      }
      setSourceState(s);
    },
    [liveAvailable, resetClient],
  );

  // ---------------- replay loop ----------------
  useEffect(() => {
    if (source !== "replay") return;
    const e = engine.current;
    let last = performance.now();
    let kpiTick = 0;
    const id = window.setInterval(() => {
      const now = performance.now();
      e.tick(now - last);
      last = now;
      const st = e.state;
      setStatus(st.status);
      setSnapshot(st.snapshot);
      setFeed(st.feed);
      if (++kpiTick % 4 === 0) {
        setAnalytics(st.analytics);
        setKpi((k) => withKpi(k, st.snapshot, mean(st.feed)));
      }
    }, 200);
    return () => window.clearInterval(id);
  }, [source]);

  // ---------------- live polling ----------------
  useEffect(() => {
    if (source !== "live") return;
    let alive = true;
    const timers: number[] = [];
    const loop = (fn: () => Promise<void>, ms: number) => {
      const run = async () => {
        if (!alive) return;
        try {
          await fn();
          setConnection("live");
        } catch {
          setConnection("offline");
        }
        if (alive) timers.push(window.setTimeout(run, ms));
      };
      run();
    };
    loop(async () => {
      const evs = await api.events(lastSeq.current);
      if (evs.length) {
        lastSeq.current = evs[evs.length - 1]!.seq;
        setFeed((f) => [...[...evs].reverse(), ...f].slice(0, FEED_MAX));
      }
    }, 350);
    loop(async () => {
      const snap = await api.snapshot();
      if (snap.counts.total < lastTotal.current) {
        // the backend replay restarted
        lastSeq.current = 0;
        setFeed([]);
        setKpi(emptyKpi());
      }
      lastTotal.current = snap.counts.total;
      setSnapshot(snap);
      setKpi((k) => withKpi(k, snap, mean(feedRef.current)));
    }, 900);
    loop(async () => setStatus(await api.status()), 1300);
    loop(async () => setAnalytics(await api.analytics()), 1400);
    return () => {
      alive = false;
      timers.forEach((t) => window.clearTimeout(t));
    };
  }, [source]);

  const control = useCallback(
    (c: Control) => {
      if (source === "live") {
        void api.control(c).then(() => api.status().then(setStatus).catch(() => undefined));
        if (c.action === "restart") resetClient();
        return;
      }
      const e = engine.current;
      if (c.action === "pause") e.setPaused(true);
      else if (c.action === "resume") e.setPaused(false);
      else if (c.action === "speed") e.setFps(c.fps);
      else if (c.action === "restart") {
        const fps = e.state.status.fps;
        e.reset();
        e.setFps(fps);
        setKpi(emptyKpi());
      }
      const st = e.state;
      setStatus(st.status);
      setSnapshot(st.snapshot);
      setFeed(st.feed);
      setAnalytics(st.analytics);
    },
    [source, resetClient],
  );

  const hosts = useCallback(
    async (sort: "reputation" | "flows" | "strikes") => {
      if (source === "live") return api.hosts(sort);
      const list = engine.current.hosts(sort);
      return { total: Math.max(list.length, engine.current.state.snapshot.hosts_seen), hosts: list };
    },
    [source],
  );

  const host = useCallback(
    async (ip: string) => (source === "live" ? api.host(ip) : engine.current.host(ip)),
    [source],
  );

  const flows = useCallback(
    async (q: string, action: string) => {
      if (source === "live") return api.flows(q, action);
      const needle = q.trim().toLowerCase();
      return engine.current.state.feed
        .filter((e) => (!action || e.action === action))
        .filter((e) => !needle || `${e.ip} ${e.true_label ?? ""} ${e.predicted ?? ""} ${e.category ?? ""}`.toLowerCase().includes(needle))
        .slice(0, 200);
    },
    [source],
  );

  return {
    source, connection, liveAvailable, status, snapshot, analytics, feed, kpi,
    latencyMean: mean(feed),
    setSource, control, hosts, host, flows,
  };
}
