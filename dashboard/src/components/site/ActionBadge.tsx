import type { Action } from "@/types/firewall";
import { ACTION_LABEL } from "@/lib/tokens";
import { cn } from "@/lib/utils";

const STYLE: Record<Action, string> = {
  ALLOW: "text-action-allow bg-action-allow/12 border-action-allow/25",
  MONITOR: "text-action-monitor bg-action-monitor/12 border-action-monitor/25",
  RATE_LIMIT: "text-action-rate-limit bg-action-rate-limit/12 border-action-rate-limit/25",
  BLOCK: "text-action-block bg-action-block/12 border-action-block/25",
  DROP_BY_RULE: "text-action-drop bg-action-drop/12 border-action-drop/30",
  QUARANTINE: "text-action-quarantine bg-action-quarantine/12 border-action-quarantine/25",
};

export function ActionBadge({ action, className }: { action: Action; className?: string }) {
  return (
    <span
      className={cn(
        "inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-md border px-2 py-0.5 text-[11px] font-medium",
        STYLE[action],
        className,
      )}
    >
      <span aria-hidden className="size-1.5 rounded-full bg-current" />
      {ACTION_LABEL[action]}
    </span>
  );
}
