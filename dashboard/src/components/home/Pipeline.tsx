import { Activity, Brain, Gauge, Layers, ShieldCheck, Terminal, type LucideIcon } from "lucide-react";

const STEPS: { icon: LucideIcon; title: string; text: string }[] = [
  { icon: Activity, title: "Network flow", text: "77 CICFlowMeter features per flow." },
  { icon: Layers, title: "Context features", text: "+14 contextual features, plus a per-source context analyzer." },
  { icon: Brain, title: "DNN", text: "Context-enhanced DNN outputs an attack probability." },
  { icon: Gauge, title: "Risk engine", text: "Model risk 0–100 fused with host reputation (EWMA, α = 0.3)." },
  { icon: ShieldCheck, title: "Stateful firewall", text: "Adaptive threshold picks ALLOW, MONITOR, RATE_LIMIT, BLOCK or QUARANTINE." },
  { icon: Terminal, title: "nftables", text: "Rules with TTL and escalation, dry-run unless --apply." },
];

export function Pipeline() {
  return (
    <ol className="grid gap-px overflow-hidden rounded-[10px] border border-border bg-border sm:grid-cols-2 lg:grid-cols-6">
      {STEPS.map((s, i) => (
        <li key={s.title} className="relative flex flex-col gap-3 bg-surface-1 p-4">
          <div className="flex items-center justify-between">
            <span className="inline-flex size-8 items-center justify-center rounded-md border border-border bg-surface-2 text-brand">
              <s.icon className="size-4" aria-hidden />
            </span>
            <span className="num text-[11px] text-faint">0{i + 1}</span>
          </div>
          <div>
            <h3 className="text-sm font-semibold text-foreground">{s.title}</h3>
            <p className="mt-1 text-xs leading-relaxed text-muted-foreground">{s.text}</p>
          </div>
        </li>
      ))}
    </ol>
  );
}
