import type { ReactNode } from "react";

export function SectionHeader({ eyebrow, title, children }: { eyebrow: string; title: string; children?: ReactNode }) {
  return (
    <div className="mb-8 max-w-2xl">
      <p className="num mb-2 text-[11px] uppercase tracking-[0.14em] text-brand">{eyebrow}</p>
      <h2 className="text-2xl font-semibold tracking-tight text-foreground sm:text-3xl">{title}</h2>
      {children && <p className="mt-3 text-sm leading-relaxed text-muted-foreground sm:text-base">{children}</p>}
    </div>
  );
}
