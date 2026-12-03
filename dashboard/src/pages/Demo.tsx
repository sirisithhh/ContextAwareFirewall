import { useCallback, useEffect, useRef, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { Activity, BarChart3, Info, LayoutDashboard, ListFilter, Server, ShieldBan } from "lucide-react";
import type { FlowEvent } from "@/types/firewall";
import { useFirewall } from "@/demo/useFirewall";
import { usePageMeta } from "@/lib/usePageMeta";
import { int } from "@/lib/format";
import { cn } from "@/lib/utils";
import { ControlBar } from "@/components/demo/ControlBar";
import { Overview } from "@/components/demo/Overview";
import { FlowsTab } from "@/components/demo/FlowsTab";
import { HostDetailView, HostsTab } from "@/components/demo/HostsTab";
import { RulesTab } from "@/components/demo/RulesTab";
import { AnalyticsTab } from "@/components/demo/AnalyticsTab";
import { FlowDrawer } from "@/components/demo/FlowDrawer";

const TABS = [
  { id: "overview", label: "Overview", icon: LayoutDashboard },
  { id: "flows", label: "Flows", icon: ListFilter },
  { id: "hosts", label: "Hosts", icon: Server },
  { id: "rules", label: "Firewall rules", icon: ShieldBan },
  { id: "analytics", label: "Analytics", icon: BarChart3 },
] as const;
type Tab = (typeof TABS)[number]["id"];

export default function Demo() {
  usePageMeta(
    "Live demo · Context-Aware Adaptive Firewall",
    "Operations console: live firewall decisions, decision paths, host reputation, the active rule set and analytics on held-out CSE-CIC-IDS2018 flows.",
  );
  const fw = useFirewall();
  const [params, setParams] = useSearchParams();
  const tab = (TABS.find((t) => t.id === params.get("tab"))?.id ?? "overview") as Tab;
  const hostIp = params.get("host");
  const [flow, setFlow] = useState<FlowEvent | null>(null);
  const searchRef = useRef<HTMLInputElement>(null);

  const go = useCallback(
    (t: Tab, host?: string) => {
      const next = new URLSearchParams();
      if (t !== "overview") next.set("tab", t);
      if (host) next.set("host", host);
      setParams(next, { replace: false });
    },
    [setParams],
  );
  const openHost = useCallback(
    (ip: string) => {
      setFlow(null);
      go("hosts", ip);
      window.scrollTo({ top: 0 });
    },
    [go],
  );

  // keyboard: Space pause/resume · 1-5 views · / search flows · Esc close drawer
  const paused = fw.status.paused;
  const { control } = fw;
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const el = e.target as HTMLElement | null;
      const typing = el && (el.tagName === "INPUT" || el.tagName === "TEXTAREA" || el.isContentEditable);
      if (e.key === "Escape") {
        setFlow(null);
        if (typing) el.blur();
        return;
      }
      if (typing || e.metaKey || e.ctrlKey || e.altKey) return;
      if (e.key === " " && el?.tagName !== "BUTTON") {
        e.preventDefault();
        control({ action: paused ? "resume" : "pause" });
      } else if (/^[1-5]$/.test(e.key)) {
        go(TABS[Number(e.key) - 1]!.id);
      } else if (e.key === "/") {
        e.preventDefault();
        go("flows");
        window.setTimeout(() => searchRef.current?.focus(), 50);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [control, paused, go]);

  const counts: Partial<Record<Tab, number>> = {
    flows: fw.snapshot.counts.total,
    hosts: fw.snapshot.hosts_seen,
    rules: fw.snapshot.active_rule_count,
  };

  return (
    <div className="mx-auto w-full max-w-[1400px] px-4 py-6 sm:px-6">
      <div className="mb-4 flex flex-col gap-1 sm:flex-row sm:items-end sm:justify-between">
        <div className="min-w-0">
          <p className="num text-[11px] uppercase tracking-[0.14em] text-brand">Operations console</p>
          <h1 className="text-2xl font-semibold tracking-tight text-foreground">Live demo</h1>
        </div>
        <p className="hidden text-[11px] text-faint md:block">
          <kbd>Space</kbd> pause · <kbd>1</kbd>–<kbd>5</kbd> views · <kbd>/</kbd> search · <kbd>Esc</kbd> close
        </p>
      </div>

      <div className="mb-4 flex items-start gap-2 rounded-md border border-border bg-surface-1 px-3 py-2 text-xs text-muted-foreground" role="note">
        <Info className="mt-0.5 size-3.5 shrink-0 text-brand" aria-hidden />
        {fw.source === "live" ? (
          <span>
            Connected to the firewall runtime (<span className="num">/api</span>). Every decision is made by the real engine in <span className="num">src/live/runtime.py</span>.
          </span>
        ) : (
          <span>
            Replay of real exported engine output from the held-out CSE-CIC-IDS2018 test set. Run <span className="num">python -m src.web.app</span> to drive this console from the live engine.
          </span>
        )}
      </div>

      <ControlBar fw={fw} />

      <nav className="mt-4 flex gap-1 overflow-x-auto overflow-y-hidden border-b border-border" aria-label="Console views" role="tablist">
        {TABS.map((t, i) => (
          <button
            key={t.id}
            type="button"
            role="tab"
            aria-selected={tab === t.id}
            onClick={() => go(t.id)}
            className={cn(
              "-mb-px inline-flex shrink-0 items-center gap-2 border-b-2 px-3 py-2.5 text-sm transition-colors",
              tab === t.id ? "border-brand text-foreground" : "border-transparent text-muted-foreground hover:text-foreground",
            )}
          >
            <t.icon className="size-4" aria-hidden />
            {t.label}
            {counts[t.id] !== undefined && <span className="num rounded bg-surface-3 px-1.5 text-[10px] text-muted-foreground">{int(counts[t.id] ?? 0)}</span>}
            <span className="num hidden text-[10px] text-faint lg:inline">{i + 1}</span>
          </button>
        ))}
      </nav>

      <section className="mt-4" aria-live="off">
        {tab === "overview" && <Overview fw={fw} onOpen={setFlow} onOpenHost={openHost} />}
        {tab === "flows" && <FlowsTab ref={searchRef} fw={fw} onOpen={setFlow} />}
        {tab === "hosts" && (hostIp ? <HostDetailView fw={fw} ip={hostIp} onBack={() => go("hosts")} onOpen={setFlow} /> : <HostsTab fw={fw} onOpenHost={openHost} />)}
        {tab === "rules" && <RulesTab fw={fw} onOpenHost={openHost} />}
        {tab === "analytics" && <AnalyticsTab fw={fw} />}
      </section>

      {fw.source === "replay" && fw.connection === "offline" && (
        <p className="mt-6 flex items-center gap-2 text-[11px] text-faint">
          <Activity className="size-3.5" aria-hidden /> Offline replay · no backend detected on this origin.
        </p>
      )}

      {flow && <FlowDrawer flow={flow} onClose={() => setFlow(null)} onOpenHost={openHost} />}
    </div>
  );
}
