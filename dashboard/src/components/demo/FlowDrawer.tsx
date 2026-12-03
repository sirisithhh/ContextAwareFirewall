import { useEffect, useRef } from "react";
import { AlertTriangle, ArrowRight, X } from "lucide-react";
import type { FlowContext, FlowEvent } from "@/types/firewall";
import { ActionBadge } from "@/components/site/ActionBadge";
import { DecisionPath } from "./DecisionPath";
import { Meter, Stat } from "./primitives";

export const CONTEXT_METERS: { key: keyof FlowContext; label: string; hint?: string }[] = [
  { key: "geographic_anomaly", label: "Geo anomaly" },
  { key: "device_trust", label: "Device untrust", hint: "Higher = less trusted" },
  { key: "temporal_anomaly", label: "Temporal anomaly" },
  { key: "behavioral_score", label: "Behaviour" },
  { key: "connection_frequency", label: "Conn. frequency" },
  { key: "failed_connection_rate", label: "Failed conns" },
  { key: "service_deviation", label: "Port deviation" },
  { key: "protocol_deviation", label: "Protocol deviation" },
];

export function ContextMeters({ ctx }: { ctx: FlowContext | null }) {
  if (!ctx) return <p className="text-xs text-muted-foreground">No context analysis for this flow (context layer off).</p>;
  return (
    <div className="grid grid-cols-2 gap-x-4 gap-y-3">
      {CONTEXT_METERS.map((m) => (
        <Meter key={m.key} label={m.label} hint={m.hint} value={Number(ctx[m.key]) || 0} />
      ))}
    </div>
  );
}

export function FlowDrawer({ flow, onClose, onOpenHost }: { flow: FlowEvent; onClose: () => void; onOpenHost: (ip: string) => void }) {
  const closeRef = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    closeRef.current?.focus();
  }, [flow.seq]);
  const match = flow.true_label !== null && flow.predicted !== null ? flow.true_label === flow.predicted : null;
  const ctx = flow.context;

  return (
    <div className="fixed inset-0 z-50 flex justify-end" role="dialog" aria-modal="true" aria-labelledby="flow-drawer-title">
      <button type="button" aria-label="Close flow details" className="absolute inset-0 bg-black/50" onClick={onClose} />
      <aside className="animate-drawer-in relative flex h-full w-full max-w-md flex-col border-l border-border bg-surface-1 shadow-2xl">
        <header className="flex items-center gap-3 border-b border-border px-5 py-4">
          <div className="min-w-0">
            <p className="num text-[11px] text-faint">flow #{flow.seq} · t={flow.t.toFixed(2)}s</p>
            <h2 id="flow-drawer-title" className="num truncate text-base font-semibold text-foreground">{flow.ip}</h2>
          </div>
          <ActionBadge action={flow.action} className="ml-auto" />
          <button ref={closeRef} type="button" onClick={onClose} aria-label="Close" className="inline-flex size-8 items-center justify-center rounded-md border border-border text-muted-foreground hover:bg-surface-3 hover:text-foreground">
            <X className="size-4" />
          </button>
        </header>

        <div className="flex-1 space-y-6 overflow-y-auto px-5 py-5">
          <section>
            <h3 className="mb-3 text-xs font-semibold uppercase tracking-wide text-faint">Decision path</h3>
            <DecisionPath flow={flow} />
          </section>

          <section className="rounded-md border border-border bg-surface-2 p-3">
            <p className="text-[11px] text-faint">Reason</p>
            <p className="num mt-1 break-words text-xs text-foreground">{flow.reason}</p>
            <p className="mt-2 text-[11px] text-faint">
              Rule <span className="num text-foreground">{flow.rule_id ?? "none"}</span> · latency <span className="num text-foreground">{flow.latency_us.toFixed(1)} µs</span>
            </p>
          </section>

          <section className="grid grid-cols-2 gap-2">
            <Stat label="True label" value={flow.true_label ?? "—"} sub={flow.category ?? undefined} />
            <Stat
              label="Predicted"
              value={flow.predicted ?? "—"}
              sub={match === null ? undefined : match ? <span className="text-action-allow">match</span> : <span className="text-action-block">mismatch</span>}
            />
            <Stat label="Origin" value={ctx ? `${ctx.country} · ${ctx.region}` : "—"} />
            <Stat label="Device" value={ctx?.device_os ?? "—"} sub={ctx ? `context score ${(ctx.context_score * 100).toFixed(0)}` : undefined} />
          </section>

          {ctx?.fingerprint_changed && (
            <p className="flex items-center gap-2 rounded-md border border-action-monitor/30 bg-action-monitor/10 px-3 py-2 text-xs text-action-monitor">
              <AlertTriangle className="size-4 shrink-0" /> Device fingerprint changed for this host.
            </p>
          )}

          <section>
            <h3 className="mb-3 text-xs font-semibold uppercase tracking-wide text-faint">Context analyzer</h3>
            <ContextMeters ctx={ctx} />
          </section>
        </div>

        <footer className="border-t border-border px-5 py-3">
          <button type="button" onClick={() => onOpenHost(flow.ip)} className="inline-flex h-9 w-full items-center justify-center gap-2 rounded-md bg-primary text-sm font-medium text-primary-foreground hover:bg-primary/90">
            Open host <span className="num">{flow.ip}</span> <ArrowRight className="size-4" />
          </button>
        </footer>
      </aside>
    </div>
  );
}
