import { Bar, BarChart, CartesianGrid, Cell, ReferenceLine, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import type { Firewall } from "@/demo/useFirewall";
import { ACTION_COLOR, CHART, TOOLTIP_STYLE, ZONES, zoneColor } from "@/lib/tokens";
import { int } from "@/lib/format";
import { Card, CardHeader } from "@/components/site/Card";
import { TimelineChart } from "./TimelineChart";
import { RiskBar, Stat } from "./primitives";

/** Block rate: high is good for attacks; for Benign it is the false-positive rate (low is good). */
function rateColor(label: string, rate: number) {
  if (label === "Benign") return rate <= 5 ? ACTION_COLOR.ALLOW : rate <= 10 ? ACTION_COLOR.MONITOR : ACTION_COLOR.BLOCK;
  return rate >= 95 ? ACTION_COLOR.ALLOW : rate >= 80 ? ACTION_COLOR.MONITOR : ACTION_COLOR.BLOCK;
}

export function AnalyticsTab({ fw }: { fw: Firewall }) {
  const a = fw.analytics;
  const c = a.confusion;
  const hist = a.risk_hist.map((n, i) => ({ bin: i * 5, n }));
  const cells = [
    { k: "TP", v: c.tp, d: "attack · dropped", good: true },
    { k: "FN", v: c.fn, d: "attack · allowed", good: false },
    { k: "FP", v: c.fp, d: "benign · dropped", good: false },
    { k: "TN", v: c.tn, d: "benign · allowed", good: true },
  ];

  return (
    <div className="space-y-4">
      <div className="grid gap-4 xl:grid-cols-2">
        <Card>
          <CardHeader title="Block rate by class" meta="% of flows dropped" />
          <ul className="space-y-2.5 p-4">
            {a.by_class.map((r) => (
              <li key={r.label} className="grid grid-cols-[minmax(0,10rem)_minmax(0,1fr)_3.5rem] items-center gap-3 text-xs">
                <span className="truncate text-foreground" title={r.label}>
                  {r.label}
                  {r.label === "Benign" && <span className="ml-1 text-faint">(false positives)</span>}
                </span>
                <RiskBar value={r.rate} color={rateColor(r.label, r.rate)} />
                <span className="num text-right text-foreground" title={`${int(r.dropped)} of ${int(r.flows)} flows`}>
                  {r.rate.toFixed(1)}%
                </span>
              </li>
            ))}
          </ul>
        </Card>

        <Card>
          <CardHeader title="Confusion matrix" meta="firewall decision vs. true label" />
          <div className="p-4">
            <div className="grid grid-cols-[auto_1fr_1fr] gap-2 text-xs">
              <span />
              <span className="text-center text-[11px] text-faint">Dropped</span>
              <span className="text-center text-[11px] text-faint">Allowed</span>
              <span className="self-center pr-2 text-right text-[11px] text-faint">Attack</span>
              {cells.slice(0, 2).map((x) => (
                <Cell2 key={x.k} {...x} />
              ))}
              <span className="self-center pr-2 text-right text-[11px] text-faint">Benign</span>
              {cells.slice(2).map((x) => (
                <Cell2 key={x.k} {...x} />
              ))}
            </div>
            <div className="mt-4 grid grid-cols-2 gap-2 sm:grid-cols-4">
              <Stat label="Recall (attacks blocked)" value={`${c.recall.toFixed(1)}%`} />
              <Stat label="Precision" value={`${c.precision.toFixed(1)}%`} />
              <Stat label="FPR (benign blocked)" value={`${c.fpr.toFixed(1)}%`} />
              <Stat label="Accuracy" value={`${c.accuracy.toFixed(1)}%`} />
            </div>
          </div>
        </Card>
      </div>

      <div className="grid gap-4 xl:grid-cols-[minmax(0,1.6fr)_minmax(0,1fr)]">
        <Card>
          <CardHeader title="Decision-risk histogram" meta="20 bins of 5 points · zone thresholds at 60 and 79" />
          <div className="h-56 p-3" role="img" aria-label="Histogram of decision risk, coloured by risk zone">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={hist} margin={{ top: 8, right: 8, left: -10, bottom: 0 }} barCategoryGap={1}>
                <CartesianGrid stroke={CHART.grid} vertical={false} />
                <XAxis dataKey="bin" type="number" domain={[0, 100]} ticks={[0, 20, 40, 60, 79, 100]} tick={{ fill: CHART.axis, fontSize: 10, fontFamily: "JetBrains Mono" }} tickLine={false} axisLine={{ stroke: CHART.grid }} />
                <YAxis scale="sqrt" tick={{ fill: CHART.axis, fontSize: 10, fontFamily: "JetBrains Mono" }} tickLine={false} axisLine={false} width={48} />
                <Tooltip cursor={{ fill: "var(--surface-3)", opacity: 0.5 }} labelFormatter={(b) => `risk ${String(b)}–${Number(b) + 5}`} formatter={(v: number) => [int(v), "flows"]} {...TOOLTIP_STYLE} />
                <ReferenceLine x={ZONES.rateLimit} stroke="var(--muted-foreground)" strokeDasharray="4 3" />
                <ReferenceLine x={ZONES.block} stroke="var(--muted-foreground)" strokeDasharray="4 3" />
                <Bar dataKey="n" isAnimationActive={false}>
                  {hist.map((h) => (
                    <Cell key={h.bin} fill={zoneColor(h.bin + 2.5)} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
          <p className="px-4 pb-3 text-[11px] text-faint">Square-root y-axis so the benign tail stays visible next to the attack peak.</p>
        </Card>
        <Card>
          <CardHeader title="Decision latency" meta="runtime per flow incl. context; model scores precomputed in replay" />
          <div className="grid grid-cols-3 gap-2 p-4">
            <Stat label="Mean" value={`${a.latency.mean.toFixed(1)} µs`} />
            <Stat label="p50" value={`${a.latency.p50.toFixed(1)} µs`} />
            <Stat label="p99" value={`${a.latency.p99.toFixed(1)} µs`} />
          </div>
          <p className="px-4 pb-4 text-xs text-muted-foreground">
            Over the last <span className="num text-foreground">{int(Math.min(a.latency.n, 2500))}</span> samples. The batch policy engine alone averages about 1.2 µs per flow.
          </p>
        </Card>
      </div>

      <Card>
        <CardHeader title="Decisions over time" meta="stacked by action, last 180 s of engine time" />
        <div className="p-3">
          <TimelineChart data={a.timeline} height={280} />
        </div>
      </Card>
    </div>
  );
}

function Cell2({ k, v, d, good }: { k: string; v: number; d: string; good: boolean }) {
  return (
    <div className="rounded-md border p-3 text-center" style={{ borderColor: good ? "color-mix(in srgb, var(--action-allow) 35%, transparent)" : "color-mix(in srgb, var(--action-block) 35%, transparent)", background: good ? "color-mix(in srgb, var(--action-allow) 8%, transparent)" : "color-mix(in srgb, var(--action-block) 8%, transparent)" }}>
      <p className="num text-[11px] text-faint">{k}</p>
      <p className="num text-lg font-semibold text-foreground">{int(v)}</p>
      <p className="text-[10px] text-muted-foreground">{d}</p>
    </div>
  );
}
