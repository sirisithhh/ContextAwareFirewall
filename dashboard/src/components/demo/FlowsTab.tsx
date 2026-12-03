import { forwardRef, useEffect, useState } from "react";
import { Search } from "lucide-react";
import type { Firewall } from "@/demo/useFirewall";
import type { FlowAction, FlowEvent } from "@/types/firewall";
import { ACTION_COLOR, ACTION_LABEL, FLOW_ACTIONS } from "@/lib/tokens";
import { Card } from "@/components/site/Card";
import { ActionBadge } from "@/components/site/ActionBadge";
import { Chip, Empty, RiskBar, Td, Th } from "./primitives";

export function FlowTable({ rows, onOpen, compact = false }: { rows: FlowEvent[]; onOpen: (f: FlowEvent) => void; compact?: boolean }) {
  if (rows.length === 0) return <Empty>No flows match.</Empty>;
  return (
    <div className="overflow-x-auto">
      <table className="w-full">
        <thead className="border-b border-border">
          <tr>
            <Th>Seq</Th>
            <Th>t</Th>
            {!compact && <Th>Source</Th>}
            {!compact && <Th>Region</Th>}
            <Th>True label</Th>
            <Th>Predicted</Th>
            <Th className="text-right">ML risk</Th>
            <Th>Decision risk</Th>
            <Th className="text-right">Thr</Th>
            <Th>Action</Th>
            <Th>Rule</Th>
            <Th>Reason</Th>
          </tr>
        </thead>
        <tbody className="divide-y divide-border">
          {rows.map((f) => {
            const mismatch = f.true_label !== null && f.predicted !== null && f.true_label !== f.predicted;
            return (
              <tr key={f.seq} className="cursor-pointer hover:bg-surface-2" onClick={() => onOpen(f)} onKeyDown={(e) => e.key === "Enter" && onOpen(f)} tabIndex={0} aria-label={`Flow ${f.seq} from ${f.ip}, ${ACTION_LABEL[f.action]}`}>
                <Td className="num text-faint">{f.seq}</Td>
                <Td className="num text-muted-foreground">{f.t.toFixed(1)}</Td>
                {!compact && <Td className="num font-medium">{f.ip}</Td>}
                {!compact && <Td className="text-muted-foreground">{f.context?.region ?? "—"}</Td>}
                <Td>{f.true_label ?? "—"}</Td>
                <Td className={mismatch ? "text-action-block" : ""}>{f.predicted ?? "—"}</Td>
                <Td className="num text-right text-muted-foreground">{f.model_risk === null ? "—" : f.model_risk.toFixed(0)}</Td>
                <Td>
                  <span className="flex min-w-28 items-center gap-2">
                    <span className="num w-8 text-right">{f.risk.toFixed(0)}</span>
                    <RiskBar value={f.risk} color={ACTION_COLOR[f.action]} />
                  </span>
                </Td>
                <Td className="num text-right text-muted-foreground">{f.threshold === 0 ? "rule" : f.threshold.toFixed(0)}</Td>
                <Td>
                  <ActionBadge action={f.action} />
                </Td>
                <Td className="num text-muted-foreground">{f.rule_id ?? "—"}</Td>
                <Td className="max-w-[16rem] truncate text-muted-foreground" title={f.reason}>
                  {f.reason}
                </Td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

export const FlowsTab = forwardRef<HTMLInputElement, { fw: Firewall; onOpen: (f: FlowEvent) => void }>(function FlowsTab({ fw, onOpen }, searchRef) {
  const [q, setQ] = useState("");
  const [action, setAction] = useState<FlowAction | "">("");
  const [rows, setRows] = useState<FlowEvent[]>([]);
  const [error, setError] = useState(false);
  const { flows } = fw;

  useEffect(() => {
    let alive = true;
    const load = () =>
      flows(q, action)
        .then((r) => {
          if (alive) {
            setRows(r);
            setError(false);
          }
        })
        .catch(() => alive && setError(true));
    load();
    const id = window.setInterval(load, 1400);
    return () => {
      alive = false;
      window.clearInterval(id);
    };
  }, [flows, q, action]);

  return (
    <Card className="overflow-hidden">
      <div className="flex flex-col gap-3 border-b border-border p-3 md:flex-row md:items-center">
        <label className="relative flex min-w-0 flex-1 items-center">
          <Search className="pointer-events-none absolute left-2.5 size-3.5 text-faint" aria-hidden />
          <input
            ref={searchRef}
            value={q}
            onChange={(e) => setQ(e.target.value)}
            placeholder="Search IP, attack type or category  ( / )"
            aria-label="Search flows"
            className="h-8 w-full rounded-md border border-border bg-surface-2 pl-8 pr-3 text-xs text-foreground placeholder:text-faint focus:border-border-strong focus:outline-none"
          />
        </label>
        <div className="flex gap-1.5 overflow-x-auto" role="group" aria-label="Filter by action">
          <Chip active={action === ""} onClick={() => setAction("")}>All</Chip>
          {FLOW_ACTIONS.map((a) => (
            <Chip key={a} active={action === a} onClick={() => setAction(a)} color={ACTION_COLOR[a]}>
              {ACTION_LABEL[a]}
            </Chip>
          ))}
        </div>
      </div>
      {error ? <Empty>Could not load flows from the API.</Empty> : <FlowTable rows={rows} onOpen={onOpen} />}
      <p className="border-t border-border px-4 py-2 text-[11px] text-faint">Newest first · up to 200 · predicted label in red when it differs from the true label.</p>
    </Card>
  );
});
