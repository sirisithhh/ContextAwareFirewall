import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import type { TimelineBucket } from "@/types/firewall";
import { ACTION_COLOR, ACTION_LABEL, CHART, FLOW_ACTIONS, TOOLTIP_STYLE } from "@/lib/tokens";

export function TimelineChart({ data, height = 200 }: { data: TimelineBucket[]; height?: number }) {
  return (
    <div style={{ height }} className="w-full" role="img" aria-label="Stacked bar chart of firewall decisions per second of engine time, by action">
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={data} margin={{ top: 4, right: 4, left: -18, bottom: 0 }} barCategoryGap={1}>
          <CartesianGrid stroke={CHART.grid} vertical={false} />
          <XAxis dataKey="t" tick={{ fill: CHART.axis, fontSize: 10, fontFamily: "JetBrains Mono" }} tickLine={false} axisLine={{ stroke: CHART.grid }} minTickGap={40} tickFormatter={(t: number) => `${t}s`} />
          <YAxis tick={{ fill: CHART.axis, fontSize: 10, fontFamily: "JetBrains Mono" }} tickLine={false} axisLine={false} allowDecimals={false} width={44} />
          <Tooltip cursor={{ fill: "var(--surface-3)", opacity: 0.5 }} labelFormatter={(t) => `t = ${String(t)} s`} formatter={(v: number, k: string) => [v, ACTION_LABEL[k as keyof typeof ACTION_LABEL] ?? k]} {...TOOLTIP_STYLE} />
          {FLOW_ACTIONS.map((a) => (
            <Bar key={a} dataKey={a} stackId="a" fill={ACTION_COLOR[a]} isAnimationActive={false} />
          ))}
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}
