import type { ReactNode } from "react";
import { cn } from "@/lib/utils";
import { meterColor } from "@/lib/tokens";

export function Sparkline({ values, color = "var(--accent-brand)", className }: { values: number[]; color?: string; className?: string }) {
  const w = 100;
  const h = 28;
  if (values.length < 2) return <div className={cn("h-7", className)} aria-hidden />;
  const min = Math.min(...values);
  const max = Math.max(...values);
  const span = max - min || 1;
  const pts = values.map((v, i) => `${(i / (values.length - 1)) * w},${h - 2 - ((v - min) / span) * (h - 4)}`).join(" ");
  return (
    <svg viewBox={`0 0 ${w} ${h}`} preserveAspectRatio="none" className={cn("h-7 w-full", className)} aria-hidden>
      <polyline points={`0,${h} ${pts} ${w},${h}`} fill={color} opacity={0.08} stroke="none" />
      <polyline points={pts} fill="none" stroke={color} strokeWidth={1.5} vectorEffect="non-scaling-stroke" strokeLinejoin="round" />
    </svg>
  );
}

export function RiskBar({ value, color, className }: { value: number; color: string; className?: string }) {
  return (
    <span className={cn("block h-1.5 min-w-10 flex-1 rounded-full bg-surface-3", className)} aria-hidden>
      <span className="block h-1.5 rounded-full" style={{ width: `${Math.max(2, Math.min(100, value))}%`, backgroundColor: color }} />
    </span>
  );
}

/** 0..1 context dimension meter. */
export function Meter({ label, value, hint }: { label: string; value: number; hint?: string }) {
  const pctVal = Math.round(value * 100);
  return (
    <div className="min-w-0">
      <div className="mb-1 flex items-baseline justify-between gap-2 text-xs">
        <span className="truncate text-muted-foreground" title={hint}>{label}</span>
        <span className="num text-foreground">{pctVal}</span>
      </div>
      <div className="h-1.5 rounded-full bg-surface-3" role="meter" aria-label={label} aria-valuemin={0} aria-valuemax={100} aria-valuenow={pctVal}>
        <div className="h-1.5 rounded-full" style={{ width: `${Math.max(2, pctVal)}%`, backgroundColor: meterColor(value) }} />
      </div>
    </div>
  );
}

export function Chip({ active, onClick, children, color }: { active: boolean; onClick: () => void; children: ReactNode; color?: string }) {
  return (
    <button
      type="button"
      onClick={onClick}
      aria-pressed={active}
      className={cn(
        "inline-flex h-7 shrink-0 items-center gap-1.5 rounded-md border px-2.5 text-xs transition-colors",
        active ? "border-border-strong bg-surface-3 text-foreground" : "border-border text-muted-foreground hover:bg-surface-2 hover:text-foreground",
      )}
    >
      {color && <span className="size-1.5 rounded-full" style={{ backgroundColor: color }} aria-hidden />}
      {children}
    </button>
  );
}

export function Empty({ children }: { children: ReactNode }) {
  return <div className="px-4 py-10 text-center text-sm text-muted-foreground">{children}</div>;
}

export function Th({ children, className }: { children?: ReactNode; className?: string }) {
  return <th className={cn("whitespace-nowrap px-3 py-2 text-left text-[11px] font-medium uppercase tracking-wide text-faint", className)}>{children}</th>;
}

export function Td({ children, className, title }: { children?: ReactNode; className?: string; title?: string }) {
  return <td title={title} className={cn("whitespace-nowrap px-3 py-2 text-xs text-foreground", className)}>{children}</td>;
}

export function Stat({ label, value, sub }: { label: string; value: ReactNode; sub?: ReactNode }) {
  return (
    <div className="min-w-0 rounded-md border border-border bg-surface-2 px-3 py-2">
      <p className="truncate text-[11px] text-faint">{label}</p>
      <p className="num mt-0.5 truncate text-sm font-semibold text-foreground">{value}</p>
      {sub && <p className="truncate text-[11px] text-muted-foreground">{sub}</p>}
    </div>
  );
}
