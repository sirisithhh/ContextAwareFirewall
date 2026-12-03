import { useEffect, useState } from "react";
import { ArrowLeft } from "lucide-react";
import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import type { Firewall } from "@/demo/useFirewall";
import type { FlowEvent, HostDetail, HostSummary } from "@/types/firewall";
import { CHART, TOOLTIP_STYLE, reputationColor } from "@/lib/tokens";
import { int } from "@/lib/format";
import { Card, CardHeader } from "@/components/site/Card";
import { ActionBadge } from "@/components/site/ActionBadge";
import { Chip, Empty, RiskBar, Stat } from "./primitives";
import { FlowTable } from "./FlowsTab";

type Sort = "reputation" | "flows" | "strikes";

function StatusBadge({ h }: { h: Pick<HostSummary, "quarantined" | "blocked" | "reputation"> & { trusted?: boolean | null } }) {
  if (h.quarantined) return <ActionBadge action="QUARANTINE" />;
  if (h.blocked) return <ActionBadge action="BLOCK" />;
  if (h.trusted) return <span className="rounded-md border border-action-allow/25 bg-action-allow/10 px-2 py-0.5 text-[11px] text-action-allow">Trusted</span>;
  return <span className="rounded-md border border-border px-2 py-0.5 text-[11px] text-muted-foreground">Watching</span>;
}

export function HostsTab({ fw, onOpenHost }: { fw: Firewall; onOpenHost: (ip: string) => void }) {
  const [sort, setSort] = useState<Sort>("reputation");
  const [data, setData] = useState<{ total: number; hosts: HostSummary[] } | null>(null);
  const { hosts } = fw;

  useEffect(() => {
    let alive = true;
    const load = () => hosts(sort).then((d) => alive && setData(d)).catch(() => undefined);
    load();
    const id = window.setInterval(load, 1400);
    return () => {
      alive = false;
      window.clearInterval(id);
    };
  }, [hosts, sort]);

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <span className="text-xs text-muted-foreground">Sort by</span>
        {(["reputation", "flows", "strikes"] as const).map((s) => (
          <Chip key={s} active={sort === s} onClick={() => setSort(s)}>
            {s}
          </Chip>
        ))}
        {data && <span className="num ml-auto text-[11px] text-faint">{int(data.hosts.length)} shown · {int(data.total)} hosts seen</span>}
      </div>
      {!data ? (
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
          {Array.from({ length: 6 }, (_, i) => (
            <div key={i} className="h-32 animate-pulse rounded-[10px] border border-border bg-surface-1" />
          ))}
        </div>
      ) : data.hosts.length === 0 ? (
        <Card>
          <Empty>No hosts yet.</Empty>
        </Card>
      ) : (
        <ul className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
          {data.hosts.map((h) => (
            <li key={h.ip}>
              <button type="button" onClick={() => onOpenHost(h.ip)} className="block w-full rounded-[10px] border border-border bg-surface-1 p-4 text-left transition-colors hover:border-border-strong hover:bg-surface-2">
                <div className="flex min-w-0 items-center gap-2">
                  <span className="num truncate text-sm font-semibold text-foreground">{h.ip}</span>
                  <span className="ml-auto">
                    <StatusBadge h={h} />
                  </span>
                </div>
                <p className="mt-1 truncate text-[11px] text-faint">
                  {h.country ?? "—"} · {h.region ?? "—"} · {h.device_os}
                </p>
                <div className="mt-3 flex items-center gap-2">
                  <span className="text-[11px] text-muted-foreground">Reputation</span>
                  <RiskBar value={h.reputation} color={reputationColor(h.reputation)} />
                  <span className="num w-8 text-right text-xs text-foreground">{h.reputation.toFixed(0)}</span>
                </div>
                <div className="num mt-3 grid grid-cols-3 gap-2 text-[11px] text-muted-foreground">
                  <span>
                    <span className="text-foreground">{int(h.flows)}</span> flows
                  </span>
                  <span>
                    <span className="text-foreground">{h.strikes}</span> strikes
                  </span>
                  <span>
                    <span className="text-foreground">{h.failed_rate}%</span> failed
                  </span>
                </div>
              </button>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

export function HostDetailView({ fw, ip, onBack, onOpen }: { fw: Firewall; ip: string; onBack: () => void; onOpen: (f: FlowEvent) => void }) {
  const [d, setD] = useState<HostDetail | null | undefined>(undefined);
  const { host } = fw;

  useEffect(() => {
    let alive = true;
    const load = () => host(ip).then((r) => alive && setD(r)).catch(() => alive && setD(null));
    load();
    const id = window.setInterval(load, 1400);
    return () => {
      alive = false;
      window.clearInterval(id);
    };
  }, [host, ip]);

  return (
    <div className="space-y-4">
      <button type="button" onClick={onBack} className="inline-flex items-center gap-1.5 text-xs text-muted-foreground hover:text-foreground">
        <ArrowLeft className="size-3.5" /> All hosts
      </button>
      {d === undefined ? (
        <div className="h-40 animate-pulse rounded-[10px] border border-border bg-surface-1" />
      ) : d === null ? (
        <Card>
          <Empty>
            No data for <span className="num">{ip}</span> yet.
          </Empty>
        </Card>
      ) : (
        <>
          <Card className="p-4">
            <div className="flex flex-wrap items-center gap-3">
              <h2 className="num text-xl font-semibold text-foreground">{d.ip}</h2>
              <StatusBadge h={{ quarantined: d.quarantined, blocked: d.active_rule !== null, reputation: d.reputation, trusted: d.trusted }} />
              <span className="text-xs text-muted-foreground">
                {d.country ?? "—"} · {d.region ?? "—"}
              </span>
            </div>
            <div className="mt-4 grid grid-cols-2 gap-2 sm:grid-cols-4 lg:grid-cols-8">
              <Stat label="Reputation" value={<span style={{ color: reputationColor(d.reputation) }}>{d.reputation.toFixed(1)}</span>} />
              <Stat label="Flows seen" value={int(d.flows_seen)} />
              <Stat label="Dropped (shown)" value={`${d.flows_dropped}/${d.flows_shown}`} />
              <Stat label="Strikes" value={d.strikes} />
              <Stat label="Failed conns" value={`${d.failed_rate}%`} />
              <Stat label="Ports" value={d.ports} />
              <Stat label="Fingerprints" value={d.fingerprints} />
              <Stat label="Device" value={d.device_os} />
            </div>
          </Card>
          <div className="grid gap-4 lg:grid-cols-[minmax(0,1.4fr)_minmax(0,1fr)]">
            <Card>
              <CardHeader title="Reputation history" meta="0–100, higher = more hostile" />
              <div className="h-52 p-3">
                {d.rep_hist.length < 2 ? (
                  <Empty>Not enough samples yet.</Empty>
                ) : (
                  <ResponsiveContainer width="100%" height="100%">
                    <AreaChart data={d.rep_hist.map((v, i) => ({ i, v }))} margin={{ top: 4, right: 4, left: -22, bottom: 0 }}>
                      <CartesianGrid stroke={CHART.grid} vertical={false} />
                      <XAxis dataKey="i" hide />
                      <YAxis domain={[0, 100]} tick={{ fill: CHART.axis, fontSize: 10 }} tickLine={false} axisLine={false} />
                      <Tooltip formatter={(v: number) => [v.toFixed(1), "reputation"]} labelFormatter={() => ""} {...TOOLTIP_STYLE} />
                      <Area dataKey="v" type="monotone" stroke={reputationColor(d.reputation)} fill={reputationColor(d.reputation)} fillOpacity={0.15} strokeWidth={1.5} isAnimationActive={false} />
                    </AreaChart>
                  </ResponsiveContainer>
                )}
              </div>
            </Card>
            <Card>
              <CardHeader title="Rule timeline" meta={`${d.rule_history.length} rules issued`} />
              {d.rule_history.length === 0 ? (
                <Empty>No rules issued for this host.</Empty>
              ) : (
                <ol className="space-y-2 p-4">
                  {d.rule_history.map((r) => {
                    const active = d.active_rule?.rule_id === r.rule_id;
                    return (
                      <li key={r.rule_id} className={`rounded-md border p-2.5 ${active ? "border-brand/50 bg-brand/5" : "border-border"}`}>
                        <div className="flex items-center gap-2">
                          <span className="num text-xs font-medium text-foreground">{r.rule_id}</span>
                          <ActionBadge action={r.action} />
                          {active && <span className="num ml-auto text-[10px] uppercase tracking-wide text-brand">active</span>}
                        </div>
                        <p className="num mt-1 break-words text-[11px] text-muted-foreground">{r.reason}</p>
                        <p className="num mt-1 text-[11px] text-faint">
                          risk {r.risk.toFixed(0)} · {int(r.hits)} hits
                        </p>
                      </li>
                    );
                  })}
                </ol>
              )}
            </Card>
          </div>
          <Card className="overflow-hidden">
            <CardHeader title="Flows from this host" meta="newest first" />
            <FlowTable rows={d.flows} onOpen={onOpen} compact />
          </Card>
        </>
      )}
    </div>
  );
}
