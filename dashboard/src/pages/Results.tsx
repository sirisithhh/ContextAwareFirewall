import { useState } from "react";
import { Cell, Pie, PieChart, ResponsiveContainer, Tooltip } from "recharts";
import { DemoData } from "@/data";
import { usePageMeta } from "@/lib/usePageMeta";
import { int, pct } from "@/lib/format";
import { ACTION_COLOR, TOOLTIP_STYLE } from "@/lib/tokens";
import { Container } from "@/components/site/PageShell";
import { SectionHeader } from "@/components/site/SectionHeader";
import { Card, CardHeader } from "@/components/site/Card";
import { ComparisonChart } from "@/components/home/ComparisonChart";
import { Chip, RiskBar, Stat, Td, Th } from "@/components/demo/primitives";

const R = DemoData.results;
const dash = "—";
const pctOrDash = (v: number | null | undefined) => (v === null || v === undefined ? dash : pct(v));

function FirewallTable({ split }: { split: "validation" | "test" }) {
  const rows = R.firewall_comparison_cic.filter((r) => r.Split === split);
  const best = (key: "Recall (attacks blocked)" | "Precision" | "F1") => Math.max(...rows.map((r) => r[key]));
  return (
    <div className="overflow-x-auto">
      <table className="w-full">
        <thead className="border-b border-border">
          <tr>
            <Th>Configuration</Th>
            <Th className="text-right">Recall</Th>
            <Th className="text-right">FPR</Th>
            <Th className="text-right">Precision</Th>
            <Th className="text-right">F1</Th>
            <Th className="text-right">Benign disrupted</Th>
            <Th className="text-right">Missed (FN)</Th>
            <Th className="text-right">Rules</Th>
            <Th className="text-right">Quarantined</Th>
            <Th className="text-right">Latency</Th>
          </tr>
        </thead>
        <tbody className="divide-y divide-border">
          {rows.map((r) => {
            const isC = r.Configuration.startsWith("C.");
            const b = (v: number, k: "Recall (attacks blocked)" | "Precision" | "F1") => (v === best(k) ? "font-semibold text-foreground" : "");
            return (
              <tr key={r.Configuration} className={isC ? "bg-brand/5" : ""}>
                <Td className="font-medium">{r.Configuration}</Td>
                <Td className={`num text-right ${b(r["Recall (attacks blocked)"], "Recall (attacks blocked)")}`}>{pct(r["Recall (attacks blocked)"])}</Td>
                <Td className="num text-right">{pct(r["FPR (benign blocked)"], 2)}</Td>
                <Td className={`num text-right ${b(r.Precision, "Precision")}`}>{pct(r.Precision, 2)}</Td>
                <Td className={`num text-right ${b(r.F1, "F1")}`}>{r.F1.toFixed(3)}</Td>
                <Td className="num text-right">{pct(r["Benign disrupted (blocked or rate-limited)"])}</Td>
                <Td className="num text-right">{int(r.FN)}</Td>
                <Td className="num text-right">{r["Rules installed"] === null ? dash : int(r["Rules installed"])}</Td>
                <Td className="num text-right">{r["Hosts quarantined"] === null ? dash : int(r["Hosts quarantined"])}</Td>
                <Td className="num text-right">{r["Mean decision latency (us)"] === null ? dash : `${r["Mean decision latency (us)"].toFixed(2)} µs`}</Td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

function ModelComparison() {
  const m = R.model_comparison_cic;
  const rows = [
    { k: "accuracy", label: "Accuracy" },
    { k: "macro_precision", label: "Macro precision" },
    { k: "macro_recall", label: "Macro recall" },
    { k: "macro_f1", label: "Macro F1" },
  ] as const;
  return (
    <Card className="overflow-hidden">
      <CardHeader title="Detection model" meta={`CSE-CIC-IDS2018 · ${m.classes.length} classes · seed ${m.seed}`} />
      <div className="overflow-x-auto">
        <table className="w-full">
          <thead className="border-b border-border">
            <tr>
              <Th>Metric</Th>
              <Th className="text-right">Baseline DNN ({m.baseline_features} f)</Th>
              <Th className="text-right">Context DNN ({m.context_features} f)</Th>
              <Th className="text-right">Δ pp</Th>
            </tr>
          </thead>
          <tbody className="divide-y divide-border">
            {rows.map(({ k, label }) => {
              const d = m.change_percentage_points[k];
              return (
                <tr key={k}>
                  <Td>{label}</Td>
                  <Td className="num text-right">{pct(m.baseline[k], 2)}</Td>
                  <Td className="num text-right font-semibold">{pct(m.context_enhanced[k], 2)}</Td>
                  <Td className="num text-right" >
                    <span style={{ color: d > 0 ? ACTION_COLOR.ALLOW : d < 0 ? ACTION_COLOR.BLOCK : undefined }}>
                      {d > 0 ? "+" : ""}
                      {d.toFixed(2)}
                    </span>
                  </Td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      <p className="border-t border-border px-4 py-3 text-xs text-muted-foreground">
        Identical train / validation / test rows ({int(m.train_records)} / {int(m.validation_records)} / {int(m.test_records)}). The 14 extra context features raise macro precision by{" "}
        <span className="num text-foreground">+{m.change_percentage_points.macro_precision.toFixed(2)} pp</span> and macro F1 by{" "}
        <span className="num text-foreground">+{m.change_percentage_points.macro_f1.toFixed(2)} pp</span>.
      </p>
    </Card>
  );
}

function ClassBlockRates() {
  const rows = [...R.block_rate_by_class_test].sort((a, b) => b.Flows - a.Flows);
  const color = (cls: string, v: number) => (cls === "Benign" ? (v <= 0.05 ? ACTION_COLOR.ALLOW : ACTION_COLOR.BLOCK) : v >= 0.95 ? ACTION_COLOR.ALLOW : v >= 0.8 ? ACTION_COLOR.MONITOR : ACTION_COLOR.BLOCK);
  return (
    <Card className="overflow-hidden">
      <CardHeader title="Block rate per class" meta="test split · for Benign this is the false-positive rate" />
      <div className="overflow-x-auto">
        <table className="w-full">
          <thead className="border-b border-border">
            <tr>
              <Th>Class</Th>
              <Th className="text-right">Flows</Th>
              <Th className="text-right">A. Per-flow</Th>
              <Th className="text-right">B. Adaptive</Th>
              <Th>C. Adaptive + FP controls</Th>
            </tr>
          </thead>
          <tbody className="divide-y divide-border">
            {rows.map((r) => {
              const c = r["C. Adaptive + FP controls"];
              return (
                <tr key={r.Class}>
                  <Td className="font-medium">
                    {r.Class}
                    {r.Class === "Benign" && <span className="ml-1 text-faint">(false positives)</span>}
                  </Td>
                  <Td className="num text-right text-muted-foreground">{int(r.Flows)}</Td>
                  <Td className="num text-right text-muted-foreground">{pct(r["A. Per-flow"])}</Td>
                  <Td className="num text-right text-muted-foreground">{pct(r["B. Adaptive"])}</Td>
                  <Td>
                    <span className="flex min-w-40 items-center gap-2">
                      <RiskBar value={c * 100} color={color(r.Class, c)} />
                      <span className="num w-14 text-right">{pct(c)}</span>
                    </span>
                  </Td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </Card>
  );
}

function FpBreakdown() {
  const t = R.false_positive_breakdown.find((x) => x.split === "test")!;
  const parts = [
    { name: "Shared attacker IP", value: t.benign_from_shared_attacker_ip, color: ACTION_COLOR.MONITOR },
    { name: "Model false alarm", value: t.direct_model_false_alarm, color: ACTION_COLOR.BLOCK },
    { name: "Collateral during host ban", value: t.collateral_during_host_ban, color: ACTION_COLOR.QUARANTINE },
  ];
  return (
    <Card>
      <CardHeader title="Where the false drops come from" meta={`test · config C · ${t.total_false_drops} false drops`} />
      <div className="grid items-center gap-4 p-4 sm:grid-cols-[180px_minmax(0,1fr)]">
        <div className="mx-auto h-44 w-44" role="img" aria-label="Donut chart of false-positive sources">
          <ResponsiveContainer width="100%" height="100%">
            <PieChart>
              <Pie data={parts} dataKey="value" nameKey="name" innerRadius={52} outerRadius={80} paddingAngle={2} stroke="none" isAnimationActive={false}>
                {parts.map((p) => (
                  <Cell key={p.name} fill={p.color} />
                ))}
              </Pie>
              <Tooltip formatter={(v: number, n: string) => [`${v} (${((100 * v) / t.total_false_drops).toFixed(0)}%)`, n]} {...TOOLTIP_STYLE} />
            </PieChart>
          </ResponsiveContainer>
        </div>
        <div className="min-w-0 space-y-3">
          <ul className="space-y-2">
            {parts.map((p) => (
              <li key={p.name} className="flex items-center gap-2 text-xs">
                <span className="size-2.5 rounded-sm" style={{ backgroundColor: p.color }} aria-hidden />
                <span className="text-foreground">{p.name}</span>
                <span className="num ml-auto text-foreground">{p.value}</span>
                <span className="num w-10 text-right text-faint">{((100 * p.value) / t.total_false_drops).toFixed(0)}%</span>
              </li>
            ))}
          </ul>
          <p className="text-xs leading-relaxed text-muted-foreground">
            Honest caveat: most false drops are benign flows that share a <em>simulated</em> source IP with an attacker, an artefact of IP assignment in the replay rather than a model error.
          </p>
        </div>
      </div>
    </Card>
  );
}

function NslKdd() {
  return (
    <div className="grid gap-4 xl:grid-cols-2">
      <Card className="overflow-hidden">
        <CardHeader title="NSL-KDD models" meta="binary, KDDTest+" />
        <div className="overflow-x-auto">
          <table className="w-full">
            <thead className="border-b border-border">
              <tr>
                <Th>Model</Th>
                <Th className="text-right">Accuracy</Th>
                <Th className="text-right">Precision</Th>
                <Th className="text-right">Recall</Th>
                <Th className="text-right">F1</Th>
                <Th className="text-right">FPR</Th>
                <Th className="text-right">ROC-AUC</Th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border">
              {R.nslkdd_models.map((r) => (
                <tr key={r.Model}>
                  <Td className="font-medium">{r.Model}</Td>
                  <Td className="num text-right">{pct(r.Accuracy)}</Td>
                  <Td className="num text-right">{pct(r.Precision)}</Td>
                  <Td className="num text-right">{pct(r.Recall)}</Td>
                  <Td className="num text-right">{r.F1.toFixed(3)}</Td>
                  <Td className="num text-right">{pct(r.FPR)}</Td>
                  <Td className="num text-right">{r.ROC_AUC.toFixed(3)}</Td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>
      <Card className="overflow-hidden">
        <CardHeader title="NSL-KDD firewall comparison" meta="DNN scores through each policy" />
        <div className="overflow-x-auto">
          <table className="w-full">
            <thead className="border-b border-border">
              <tr>
                <Th>Configuration</Th>
                <Th className="text-right">Accuracy</Th>
                <Th className="text-right">Recall</Th>
                <Th className="text-right">FPR</Th>
                <Th className="text-right">F1</Th>
                <Th className="text-right">Rules</Th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border">
              {R.firewall_comparison_nslkdd.map((r) => (
                <tr key={r.Configuration}>
                  <Td className="font-medium">{r.Configuration}</Td>
                  <Td className="num text-right">{pct(r.Accuracy)}</Td>
                  <Td className="num text-right">{pct(r["Recall (attacks blocked)"])}</Td>
                  <Td className="num text-right">{pctOrDash(r["FPR (benign blocked)"])}</Td>
                  <Td className="num text-right">{r.F1.toFixed(3)}</Td>
                  <Td className="num text-right">{r["Rules installed"] === null ? dash : int(r["Rules installed"])}</Td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>
    </div>
  );
}

function Selection() {
  const s = R.selected_adaptive_config;
  const p = R.final_policy_test;
  return (
    <div className="grid gap-4 lg:grid-cols-2">
      <Card>
        <CardHeader title="FP controls (config C)" meta={`selected on ${s.selected_on} only`} />
        <div className="grid grid-cols-2 gap-2 p-4">
          <Stat label="Never ban below reputation" value={s.config.ban_min_reputation.toFixed(2)} />
          <Stat label="Pass during ban if risk <" value={s.config.ban_exempt_below.toFixed(2)} />
          <Stat label="Rate-limit first alert if risk <" value={s.config.first_alert_rate_limit_below.toFixed(2)} />
          <Stat label="Base block TTL" value={`${s.config.base_block_ttl.toFixed(0)} s`} />
        </div>
        <p className="px-4 pb-4 text-xs text-muted-foreground">
          Chosen to stay within the per-flow FPR budget of <span className="num text-foreground">{pct(s.fpr_budget, 2)}</span> on validation (validation recall{" "}
          <span className="num text-foreground">{pct(s.validation.recall, 2)}</span>, FPR <span className="num text-foreground">{pct(s.validation.fpr, 2)}</span>).
        </p>
      </Card>
      <Card>
        <CardHeader title="Per-flow policy (config A)" meta={p.policy_source} />
        <div className="grid grid-cols-3 gap-2 p-4">
          <Stat label="Monitor ≥" value={p.thresholds.monitor} />
          <Stat label="Rate-limit ≥" value={p.thresholds.rate_limit} />
          <Stat label="Block ≥" value={p.thresholds.block} />
          <Stat label="Attacks blocked" value={`${p.attack_blocking_percent.toFixed(1)}%`} />
          <Stat label="Attacks contained" value={`${p.attack_containment_percent.toFixed(1)}%`} sub="blocked or rate-limited" />
          <Stat label="Benign blocked" value={`${p.benign_false_block_percent.toFixed(2)}%`} />
        </div>
        <p className="px-4 pb-4 text-xs text-muted-foreground">{p.note}</p>
      </Card>
    </div>
  );
}

export default function Results() {
  usePageMeta(
    "Results · Context-Aware Adaptive Firewall",
    "Held-out evaluation: per-flow ML vs. adaptive firewall on CSE-CIC-IDS2018, context-enhanced vs. baseline DNN, NSL-KDD baselines and false-positive analysis.",
  );
  const [split, setSplit] = useState<"test" | "validation">("test");
  return (
    <Container className="space-y-16 py-12">
      <header className="max-w-3xl">
        <p className="num mb-2 text-[11px] uppercase tracking-[0.14em] text-brand">Results</p>
        <h1 className="text-3xl font-semibold tracking-tight text-foreground sm:text-4xl">Evaluated once, on held-out data</h1>
        <p className="mt-4 text-sm leading-relaxed text-muted-foreground sm:text-base">
          All headline numbers are on the held-out CSE-CIC-IDS2018 test split (<span className="num">34,526</span> flows: <span className="num">30,526</span> attack, <span className="num">4,000</span> benign).
          Policy thresholds and false-positive controls were selected on the validation split only and never tuned on test.
        </p>
      </header>

      <section>
        <SectionHeader eyebrow="Firewall" title="Per-flow ML vs. adaptive firewall">
          Same model scores, three policies. Config C blocks 9.6 pp more attacks than the per-flow policy at almost the same FPR, and cuts missed attacks from 3,168 to 244.
        </SectionHeader>
        <div className="mb-3 flex gap-1.5" role="group" aria-label="Split">
          <Chip active={split === "test"} onClick={() => setSplit("test")}>
            Test
          </Chip>
          <Chip active={split === "validation"} onClick={() => setSplit("validation")}>
            Validation
          </Chip>
        </div>
        <div className="space-y-4">
          <Card className="overflow-hidden">
            <FirewallTable split={split} />
          </Card>
          <Card className="p-4">
            <ComparisonChart split={split} />
          </Card>
        </div>
      </section>

      <section>
        <SectionHeader eyebrow="Detection" title="Context-enhanced vs. baseline DNN" />
        <ModelComparison />
      </section>

      <section>
        <SectionHeader eyebrow="Per class" title="What gets blocked" >
          Infiltration is the hardest class: its flows look benign at the flow level, so host-level reputation is what catches it (21% → 94%).
        </SectionHeader>
        <ClassBlockRates />
      </section>

      <section>
        <SectionHeader eyebrow="False positives" title="An honest look at the 4.9%" />
        <FpBreakdown />
      </section>

      <section>
        <SectionHeader eyebrow="Policy selection" title="Thresholds chosen on validation only" />
        <Selection />
      </section>

      <section>
        <SectionHeader eyebrow="Baselines" title="NSL-KDD" />
        <NslKdd />
      </section>
    </Container>
  );
}
