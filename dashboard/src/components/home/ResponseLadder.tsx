import type { Action } from "@/types/firewall";
import { ACTION_COLOR } from "@/lib/tokens";
import { ActionBadge } from "@/components/site/ActionBadge";

const STEPS: { action: Action; text: string }[] = [
  { action: "ALLOW", text: "Risk below the monitor threshold; the flow passes." },
  { action: "MONITOR", text: "Flagged and watched. 4 monitors within 120 s escalate to a block." },
  { action: "RATE_LIMIT", text: "Throttled, not dropped. Used for a reputable host's first alert." },
  { action: "BLOCK", text: "Risk at or above the adaptive threshold; a host rule with a TTL that doubles per strike, up to 3,600 s." },
  { action: "QUARANTINE", text: "After 3 strikes with reputation ≥ 0.5, the host is isolated permanently." },
];

export function ResponseLadder() {
  return (
    <ol className="grid gap-3 md:grid-cols-5">
      {STEPS.map((s, i) => (
        <li key={s.action} className="flex flex-col rounded-[10px] border border-border bg-surface-1">
          <div className="h-1 rounded-t-[10px]" style={{ backgroundColor: ACTION_COLOR[s.action], opacity: 0.35 + i * 0.16 }} aria-hidden />
          <div className="flex flex-1 flex-col gap-3 p-4">
            <div className="flex items-center justify-between gap-2">
              <ActionBadge action={s.action} />
              <span className="num text-[11px] text-faint">L{i}</span>
            </div>
            <p className="text-xs leading-relaxed text-muted-foreground">{s.text}</p>
          </div>
        </li>
      ))}
    </ol>
  );
}
