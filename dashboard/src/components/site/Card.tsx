import type { HTMLAttributes, ReactNode } from "react";
import { cn } from "@/lib/utils";

export function Card({ className, ...props }: HTMLAttributes<HTMLDivElement>) {
  return <div className={cn("min-w-0 rounded-[10px] border border-border bg-surface-1", className)} {...props} />;
}

export function CardHeader({ title, meta, right, className }: { title: string; meta?: ReactNode; right?: ReactNode; className?: string }) {
  return (
    <div className={cn("flex min-w-0 items-center gap-2 border-b border-border px-4 py-3", className)}>
      <h3 className="shrink-0 text-sm font-semibold text-foreground">{title}</h3>
      {meta && <span className="min-w-0 truncate text-xs text-muted-foreground">{meta}</span>}
      {right && <div className="ml-auto flex shrink-0 items-center gap-2">{right}</div>}
    </div>
  );
}
