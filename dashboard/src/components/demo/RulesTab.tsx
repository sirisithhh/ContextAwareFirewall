import { useMemo, useState } from "react";
import { Search } from "lucide-react";
import type { Firewall } from "@/demo/useFirewall";
import type { RuleAction } from "@/types/firewall";
import { ACTION_COLOR, ACTION_LABEL } from "@/lib/tokens";
import { duration, int } from "@/lib/format";
import { Card } from "@/components/site/Card";
import { ActionBadge } from "@/components/site/ActionBadge";
import { Chip, Empty, Td, Th } from "./primitives";

const RULE_ACTIONS: RuleAction[] = ["QUARANTINE", "BLOCK", "RATE_LIMIT"];

export function RulesTab({ fw, onOpenHost }: { fw: Firewall; onOpenHost: (ip: string) => void }) {
  const [filter, setFilter] = useState<RuleAction | "">("");
  const [q, setQ] = useState("");
  const rules = fw.snapshot.active_rules;
  const counts = useMemo(() => {
    const c: Record<RuleAction, number> = { QUARANTINE: 0, BLOCK: 0, RATE_LIMIT: 0 };
    rules.forEach((r) => (c[r.action] += 1));
    return c;
  }, [rules]);
  const needle = q.trim().toLowerCase();
  const rows = rules.filter((r) => (!filter || r.action === filter) && (!needle || `${r.rule_id} ${r.ip} ${r.reason}`.toLowerCase().includes(needle)));

  return (
    <Card className="overflow-hidden">
      <div className="flex flex-col gap-3 border-b border-border p-3 md:flex-row md:items-center">
        <div className="flex gap-1.5 overflow-x-auto" role="group" aria-label="Filter rules by action">
          <Chip active={filter === ""} onClick={() => setFilter("")}>
            All <span className="num text-faint">{rules.length}</span>
          </Chip>
          {RULE_ACTIONS.map((a) => (
            <Chip key={a} active={filter === a} onClick={() => setFilter(a)} color={ACTION_COLOR[a]}>
              {ACTION_LABEL[a]} <span className="num text-faint">{counts[a]}</span>
            </Chip>
          ))}
        </div>
        <label className="relative flex min-w-0 flex-1 items-center md:max-w-xs md:ml-auto">
          <Search className="pointer-events-none absolute left-2.5 size-3.5 text-faint" aria-hidden />
          <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Rule ID, IP or reason" aria-label="Search rules" className="h-8 w-full rounded-md border border-border bg-surface-2 pl-8 pr-3 text-xs text-foreground placeholder:text-faint focus:border-border-strong focus:outline-none" />
        </label>
      </div>
      {rows.length === 0 ? (
        <Empty>No active rules match.</Empty>
      ) : (
        <div className="max-h-[640px] overflow-auto">
          <table className="w-full">
            <thead className="sticky top-0 border-b border-border bg-surface-1">
              <tr>
                <Th>Rule</Th>
                <Th>Source</Th>
                <Th>Action</Th>
                <Th>Reason</Th>
                <Th className="text-right">Risk</Th>
                <Th className="text-right">Hits</Th>
                <Th className="text-right">Expires in</Th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border">
              {rows.map((r) => (
                <tr key={r.rule_id} className="cursor-pointer hover:bg-surface-2" onClick={() => onOpenHost(r.ip)} tabIndex={0} onKeyDown={(e) => e.key === "Enter" && onOpenHost(r.ip)}>
                  <Td className="num font-medium">{r.rule_id}</Td>
                  <Td className="num">{r.ip}</Td>
                  <Td>
                    <ActionBadge action={r.action} />
                  </Td>
                  <Td className="max-w-[18rem] truncate text-muted-foreground" title={r.reason}>
                    {r.reason}
                  </Td>
                  <Td className="num text-right">{r.risk.toFixed(0)}</Td>
                  <Td className="num text-right">{int(r.hits)}</Td>
                  <Td className="num text-right">{r.remaining === null ? <span className="text-action-quarantine">permanent</span> : duration(r.remaining)}</Td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <p className="border-t border-border px-4 py-2 text-[11px] text-faint">
        Rules the engine generates. In replay they are dry-run (nothing is installed); they are applied to nftables only with --apply-rules. Expiry counts down in engine time. BLOCK TTLs double with each strike (up to 3,600 s); quarantine is permanent.
      </p>
    </Card>
  );
}
