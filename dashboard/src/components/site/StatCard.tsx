import type { ReactNode } from "react";
import { Card } from "./Card";

interface StatCardProps {
  label: string;
  before?: string;
  value: string;
  unit?: string;
  delta?: string;
  caption: ReactNode;
  tone?: "good" | "neutral";
}

export function StatCard({ label, before, value, unit, delta, caption, tone = "good" }: StatCardProps) {
  return (
    <Card className="flex flex-col gap-3 p-4">
      <div className="flex items-center justify-between gap-2">
        <span className="text-xs font-medium text-muted-foreground">{label}</span>
        {delta && (
          <span
            className={
              tone === "good"
                ? "num rounded border border-action-allow/25 bg-action-allow/10 px-1.5 py-0.5 text-[11px] text-action-allow"
                : "num rounded border border-border px-1.5 py-0.5 text-[11px] text-muted-foreground"
            }
          >
            {delta}
          </span>
        )}
      </div>
      <div className="flex flex-wrap items-baseline gap-x-2 gap-y-1">
        {before && (
          <>
            <span className="num text-base text-faint line-through decoration-faint/60">{before}</span>
            <span aria-hidden className="text-faint">→</span>
          </>
        )}
        <span className="num text-3xl font-semibold tracking-tight text-foreground">{value}</span>
        {unit && <span className="num text-sm text-muted-foreground">{unit}</span>}
      </div>
      <p className="text-xs leading-relaxed text-muted-foreground">{caption}</p>
    </Card>
  );
}
