import overview from "@/assets/screens/dashboard-overview.png";
import analytics from "@/assets/screens/dashboard-analytics.png";
import detail from "@/assets/screens/dashboard-flow-detail.png";

const SHOTS = [
  { src: overview, title: "Overview", caption: "Live decisions, KPIs, action mix and decisions over time." },
  { src: analytics, title: "Analytics", caption: "Block rate per class, confusion matrix, risk histogram, latency." },
  { src: detail, title: "Flow drawer", caption: "ML risk → context → decision vs. threshold, plus the reason." },
];

export function ScreenStrip() {
  return (
    <div className="grid gap-4 md:grid-cols-3">
      {SHOTS.map((s) => (
        <figure key={s.title} className="overflow-hidden rounded-[10px] border border-border bg-surface-1">
          <div className="border-b border-border bg-surface-2 p-1.5">
            <img src={s.src} alt={`Operations console: ${s.title.toLowerCase()} view`} loading="lazy" decoding="async" width={1440} height={900} className="aspect-[16/10] w-full rounded-md border border-border object-cover object-top" />
          </div>
          <figcaption className="p-3">
            <p className="text-sm font-medium text-foreground">{s.title}</p>
            <p className="mt-0.5 text-xs text-muted-foreground">{s.caption}</p>
          </figcaption>
        </figure>
      ))}
    </div>
  );
}
