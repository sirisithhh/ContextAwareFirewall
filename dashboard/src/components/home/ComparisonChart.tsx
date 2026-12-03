import { Bar, BarChart, CartesianGrid, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { cicRow, type ConfigKey } from "@/data";
import { CHART, CONFIG_COLOR, TOOLTIP_STYLE } from "@/lib/tokens";

const KEYS: ConfigKey[] = ["A", "B", "C"];
export const CONFIG_NAMES: Record<ConfigKey, string> = {
  A: "A · Per-flow policy",
  B: "B · Adaptive",
  C: "C · Adaptive + FP controls",
};

const r1 = (x: number) => Math.round(x * 1000) / 10;

export function ComparisonChart({ split = "test" }: { split?: "validation" | "test" }) {
  const rows = KEYS.map((k) => cicRow(split, k));
  const metric = (name: string, pick: (i: number) => number) => ({ metric: name, A: r1(pick(0)), B: r1(pick(1)), C: r1(pick(2)) });
  const data = [
    metric("Recall", (i) => rows[i]!["Recall (attacks blocked)"]),
    metric("FPR", (i) => rows[i]!["FPR (benign blocked)"]),
    metric("Benign disrupted", (i) => rows[i]!["Benign disrupted (blocked or rate-limited)"]),
  ];
  return (
    <div className="h-80 w-full" role="img" aria-label={`Grouped bar chart of recall, false-positive rate and benign disruption for configurations A, B and C on the ${split} split`}>
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={data} margin={{ top: 8, right: 8, left: -12, bottom: 0 }} barGap={3} barCategoryGap="22%">
          <CartesianGrid stroke={CHART.grid} vertical={false} />
          <XAxis dataKey="metric" tick={{ fill: CHART.axis, fontSize: 12 }} axisLine={{ stroke: CHART.grid }} tickLine={false} />
          <YAxis domain={[0, 100]} tickFormatter={(v: number) => `${v}%`} tick={{ fill: CHART.axis, fontSize: 11, fontFamily: "JetBrains Mono" }} axisLine={false} tickLine={false} />
          <Tooltip
            cursor={{ fill: "var(--surface-3)", opacity: 0.5 }}
            formatter={(v: number, k: string) => [`${v.toFixed(1)}%`, CONFIG_NAMES[k as ConfigKey] ?? k]}
            {...TOOLTIP_STYLE}
          />
          <Legend formatter={(k: string) => <span style={{ color: "var(--muted-foreground)", fontSize: 12 }}>{CONFIG_NAMES[k as ConfigKey] ?? k}</span>} iconType="square" iconSize={9} />
          {KEYS.map((k) => (
            <Bar key={k} dataKey={k} fill={CONFIG_COLOR[k]} radius={[3, 3, 0, 0]} isAnimationActive={false} />
          ))}
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}
