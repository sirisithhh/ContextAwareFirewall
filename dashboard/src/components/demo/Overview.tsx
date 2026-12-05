import { useMemo, useState } from "react";
import { Pin, PinOff } from "lucide-react";
import type { Firewall } from "@/demo/useFirewall";
import type { FlowEvent } from "@/types/firewall";
import { ACTION_COLOR, ACTION_LABEL, FLOW_ACTIONS, reputationColor } from "@/lib/tokens";
import { int } from "@/lib/format";
import { Card, CardHeader } from "@/components/site/Card";
import { ActionBadge } from "@/components/site/ActionBadge";
import { DecisionPath } from "./DecisionPath";
import { ContextMeters } from "./FlowDrawer";
import { TimelineChart } from "./TimelineChart";
import { Empty, RiskBar, Sparkline, Td, Th } from "./primitives";

function Kpi({ label, value, unit, sub, spark, color }: { label: string; value: string; unit?: string; sub: string; spark: number[]; color?: string }) {
  return (
    <Card className="flex flex-col gap-1 p-3">
      <span className="truncate text-[11px] font-medium text-muted-foreground">{label}</span>
      <span className="num truncate text-2xl font-semibold tracking-tight text-foreground">
        {value}
        {unit && <span className="ml-1 text-sm font-normal text-muted-foreground">{unit}</span>}
      </span>
      <span className="truncate text-[11px] text-faint">{sub}</span>
      <Sparkline values={spark} color={color} className="mt-1" />
    </Card>
  );
}

export function KpiRow({ fw }: { fw: Firewall }) {
  const { snapshot: s, kpi } = fw;
  const m = s.metrics;
  return (
    <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
      <Kpi label="Flows processed" value={int(s.counts.total)} sub={`${int(s.hosts_seen)} hosts seen`} spark={kpi.flows} />
      <Kpi label="Attacks blocked" value={m.recall.toFixed(1)} unit="%" sub={`${int(m.tp)} of ${int(m.tp + m.fn)} attacks`} spark={kpi.recall} color={ACTION_COLOR.ALLOW} />
      <Kpi label="Benign blocked (FPR)" value={m.fpr.toFixed(1)} unit="%" sub={`${int(m.fp)} of ${int(m.fp + m.tn)} benign`} spark={kpi.fpr} color={ACTION_COLOR.BLOCK} />
      <Kpi label="Active rules" value={int(s.active_rule_count)} sub="block · rate-limit · quarantine" spark={kpi.rules} color={ACTION_COLOR.RATE_LIMIT} />
      <Kpi label="Quarantined hosts" value={int(s.quarantined)} sub={`of ${int(s.hosts_seen)} hosts`} spark={kpi.quarantined} color={ACTION_COLOR.QUARANTINE} />
      <Kpi label="Decision latency" value={fw.latencyMean.toFixed(1)} unit="µs" sub="mean runtime per flow (excl. model)" spark={kpi.latency} color="var(--muted-foreground)" />
    </div>
  );
}

export function LiveFeed({ feed, onOpen, max = 60 }: { feed: FlowEvent[]; onOpen: (f: FlowEvent) => void; max?: number }) {
  const rows = feed.slice(0, max);
  return (
    <Card className="flex min-h-0 flex-col overflow-hidden">
      <CardHeader title="Live decisions" meta="newest first · click for the decision path" />
      {rows.length === 0 ? (
        <Empty>Waiting for flows…</Empty>
      ) : (
        <ul className="max-h-[420px] divide-y divide-border overflow-y-auto" aria-label="Live decision feed">
          {rows.map((f) => (
            <li key={f.seq}>
              <button type="button" onClick={() => onOpen(f)} className="grid w-full grid-cols-[minmax(0,1fr)_auto] items-center gap-x-3 gap-y-1 px-4 py-2 text-left hover:bg-surface-2 sm:grid-cols-[3.5rem_8.5rem_minmax(0,1fr)_6rem_auto]">
                <span className="num hidden text-[11px] text-faint sm:block">{f.seq}</span>
                <span className="num truncate text-xs font-medium text-foreground">{f.ip}</span>
                <span className="order-last col-span-2 min-w-0 truncate text-xs text-muted-foreground sm:order-none sm:col-span-1">
                  {f.true_label ?? "—"}
                  {f.category && <span className="text-faint"> · {f.category}</span>}
                </span>
                <span className="hidden items-center gap-2 sm:flex">
                  <span className="num w-8 text-right text-[11px] text-foreground">{f.risk.toFixed(0)}</span>
                  <RiskBar value={f.risk} color={ACTION_COLOR[f.action]} />
                </span>
                <ActionBadge action={f.action} />
              </button>
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}

function ActionMix({ fw }: { fw: Firewall }) {
  const c = fw.snapshot.counts;
  const total = c.total || 1;
  return (
    <Card>
      <CardHeader title="Action mix" meta={`${int(c.total)} decisions`} />
      <div className="p-4">
        <div className="flex h-3 overflow-hidden rounded-full bg-surface-3" role="img" aria-label="Share of each firewall action">
          {FLOW_ACTIONS.map((a) => (
            <div key={a} style={{ width: `${(100 * c[a]) / total}%`, backgroundColor: ACTION_COLOR[a] }} />
          ))}
        </div>
        <ul className="mt-4 grid grid-cols-2 gap-x-4 gap-y-2 sm:grid-cols-3">
          {FLOW_ACTIONS.map((a) => (
            <li key={a} className="flex min-w-0 items-center gap-2 text-xs">
              <span className="size-2 shrink-0 rounded-sm" style={{ backgroundColor: ACTION_COLOR[a] }} aria-hidden />
              <span className="truncate text-muted-foreground">{ACTION_LABEL[a]}</span>
              <span className="num ml-auto text-foreground">{int(c[a])}</span>
              <span className="num w-11 text-right text-faint">{((100 * c[a]) / total).toFixed(1)}%</span>
            </li>
          ))}
        </ul>
      </div>
    </Card>
  );
}

function ContextAnalyzer({ fw, onOpen }: { fw: Firewall; onOpen: (f: FlowEvent) => void }) {
  const [pinned, setPinned] = useState<FlowEvent | null>(null);
  const latest = useMemo(() => fw.feed.find((f) => f.action !== "ALLOW" && f.context) ?? null, [fw.feed]);
  const flow = pinned ?? latest;
  return (
    <Card>
      <CardHeader
        title="Context analyzer"
        meta={flow ? (pinned ? "pinned flow" : "latest flagged flow") : undefined}
        right={
          flow && (
            <button type="button" onClick={() => setPinned(pinned ? null : flow)} className="inline-flex h-7 items-center gap-1.5 rounded-md border border-border px-2 text-[11px] text-muted-foreground hover:bg-surface-3 hover:text-foreground" aria-pressed={!!pinned}>
              {pinned ? <PinOff className="size-3.5" /> : <Pin className="size-3.5" />}
              {pinned ? "Unpin" : "Pin"}
            </button>
          )
        }
      />
      {!flow ? (
        <Empty>No flagged flow yet.</Empty>
      ) : (
        <div className="space-y-4 p-4">
          <button type="button" onClick={() => onOpen(flow)} className="flex w-full min-w-0 items-center gap-2 text-left">
            <span className="num truncate text-sm font-semibold text-foreground hover:underline">{flow.ip}</span>
            <span className="truncate text-xs text-muted-foreground">{flow.true_label}</span>
            <ActionBadge action={flow.action} className="ml-auto" />
          </button>
          <DecisionPath flow={flow} />
          <ContextMeters ctx={flow.context} />
        </div>
      )}
    </Card>
  );
}

function TopHosts({ fw, onOpenHost }: { fw: Firewall; onOpenHost: (ip: string) => void }) {
  const hosts = fw.snapshot.top_hosts;
  return (
    <Card className="overflow-hidden">
      <CardHeader title="Top hosts" meta="by reputation (higher = more hostile)" />
      <div className="overflow-x-auto">
        <table className="w-full">
          <thead className="border-b border-border">
            <tr>
              <Th>Host</Th>
              <Th>Reputation</Th>
              <Th className="text-right">Flows</Th>
              <Th className="text-right">Strikes</Th>
              <Th>Status</Th>
            </tr>
          </thead>
          <tbody className="divide-y divide-border">
            {hosts.map((h) => (
              <tr key={h.ip} className="cursor-pointer hover:bg-surface-2" onClick={() => onOpenHost(h.ip)}>
                <Td className="num font-medium">
                  <button type="button" className="hover:underline" onClick={() => onOpenHost(h.ip)}>{h.ip}</button>
                </Td>
                <Td>
                  <span className="flex min-w-28 items-center gap-2">
                    <span className="num w-9 text-right">{h.reputation.toFixed(0)}</span>
                    <RiskBar value={h.reputation} color={reputationColor(h.reputation)} />
                  </span>
                </Td>
                <Td className="num text-right">{int(h.flows)}</Td>
                <Td className="num text-right">{h.strikes}</Td>
                <Td>{h.quarantined ? <ActionBadge action="QUARANTINE" /> : h.trusted ? <span className="text-[11px] text-action-allow">trusted</span> : <span className="text-[11px] text-faint">watching</span>}</Td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Card>
  );
}

export function Overview({ fw, onOpen, onOpenHost }: { fw: Firewall; onOpen: (f: FlowEvent) => void; onOpenHost: (ip: string) => void }) {
  return (
    <div className="space-y-4">
      <KpiRow fw={fw} />
      <div className="grid gap-4 xl:grid-cols-[minmax(0,1.5fr)_minmax(0,1fr)]">
        <LiveFeed feed={fw.feed} onOpen={onOpen} />
        <ContextAnalyzer fw={fw} onOpen={onOpen} />
      </div>
      <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_minmax(0,1.5fr)]">
        <ActionMix fw={fw} />
        <Card>
          <CardHeader title="Decisions over time" meta="per second of engine time" />
          <div className="p-3">
            <TimelineChart data={fw.snapshot.timeline} />
          </div>
        </Card>
      </div>
      <TopHosts fw={fw} onOpenHost={onOpenHost} />
    </div>
  );
}
