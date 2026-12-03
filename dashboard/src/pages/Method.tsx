import { ArrowDown, ArrowRight } from "lucide-react";
import { usePageMeta } from "@/lib/usePageMeta";
import { Container } from "@/components/site/PageShell";
import { SectionHeader } from "@/components/site/SectionHeader";
import { Card } from "@/components/site/Card";
import { ActionBadge } from "@/components/site/ActionBadge";
import { CONTEXT_DIMS } from "@/components/home/ContextGrid";

function Box({ title, sub, tone }: { title: string; sub: string; tone?: string }) {
  return (
    <div className="min-w-0 rounded-[10px] border border-border bg-surface-1 p-3" style={tone ? { borderColor: `color-mix(in srgb, ${tone} 45%, var(--border))` } : undefined}>
      <p className="text-sm font-semibold text-foreground">{title}</p>
      <p className="mt-1 text-xs leading-relaxed text-muted-foreground">{sub}</p>
    </div>
  );
}

function Arrow() {
  return (
    <div className="flex items-center justify-center text-faint" aria-hidden>
      <ArrowRight className="hidden size-4 lg:block" />
      <ArrowDown className="size-4 lg:hidden" />
    </div>
  );
}

function Architecture() {
  return (
    <figure aria-label="Architecture: flow features through context enrichment, DNN and risk engine into the stateful firewall engine, which emits graduated actions and nftables rules">
      <div className="grid items-stretch gap-2 lg:grid-cols-[1fr_auto_1fr_auto_1fr_auto_1.2fr_auto_1fr]">
        <Box title="Network flow" sub="77 CICFlowMeter features" />
        <Arrow />
        <Box title="Context enrichment" sub="+14 context features" />
        <Arrow />
        <Box title="Context-enhanced DNN" sub="attack probability → model risk 0–100" />
        <Arrow />
        <div className="grid gap-2">
          <Box title="Stateful firewall engine" sub="host reputation (EWMA) · adaptive threshold · rule lifecycle" tone="var(--accent-brand)" />
          <Box title="Context analyzer" sub="geo · device · time · behaviour · failed conns · ports · protocols (per source host)" />
        </div>
        <Arrow />
        <div className="rounded-[10px] border border-border bg-surface-1 p-3">
          <p className="text-sm font-semibold text-foreground">Enforcement</p>
          <div className="mt-2 flex flex-wrap gap-1.5">
            <ActionBadge action="ALLOW" />
            <ActionBadge action="MONITOR" />
            <ActionBadge action="RATE_LIMIT" />
            <ActionBadge action="BLOCK" />
            <ActionBadge action="QUARANTINE" />
          </div>
          <p className="mt-2 text-xs text-muted-foreground">nftables rules with TTL + escalation</p>
        </div>
      </div>
    </figure>
  );
}

const STEPS: { title: string; body: string; params?: string[] }[] = [
  { title: "Fast path", body: "If the source host already has an active block or quarantine rule, the flow is dropped by that rule with no inference needed." },
  { title: "Risk fusion", body: "Combines the flow's model risk with the host's reputation. Reputation is an EWMA of past risk plus a connection-rate penalty.", params: ["model risk weight 0.75", "reputation weight 0.25", "EWMA α = 0.3"] },
  { title: "Adaptive threshold", body: "The block threshold tightens per prior strike and relaxes for trusted hosts (≥ 20 clean flows, reputation ≤ 0.15).", params: ["base 0.79", "−0.05 per strike", "floor 0.55", "trusted +0.10"] },
  { title: "Graduated action", body: "The result is ALLOW, MONITOR, RATE_LIMIT or BLOCK. Repeated MONITOR events escalate to a block.", params: ["4 monitors within 120 s → block"] },
  { title: "Rule lifecycle", body: "Blocks install a host rule with a TTL that doubles on each strike. Repeat offenders with high reputation are quarantined permanently.", params: ["TTL ×2 per strike, ≤ 3,600 s", "quarantine after 3 strikes", "reputation ≥ 0.5"] },
  { title: "False-positive controls", body: "Selected on validation: never ban hosts with reputation below 0.5, let very-low-risk flows (< 0.25) through during a ban, and rate-limit rather than drop a reputable host's first alert." },
  { title: "Enforcement", body: "Rule changes are written as nftables commands, which are only applied with --apply / --apply-rules (dry-run by default)." },
];

const LIMITATIONS = [
  { t: "Simulated source IPs.", b: "Neither dataset carries usable per-flow IPs for this setup, so the replay assigns simulated hosts. Per-host results depend on that assignment, and part of the remaining FPR comes from benign flows that share an IP with an attacker." },
  { t: "Train/serve skew in live mode.", b: "The live flow meter re-implements CICFlowMeter features from captured packets but can't match its exact timing and header conventions. Per-flow live scores are therefore noisier than in replay; the per-host reputation layer is what compensates." },
  { t: "Model format.", b: "results/context_dnn.keras was saved with Keras 3.15, which needs Python ≥ 3.11 and TensorFlow ≥ 2.16. The pinned TensorFlow 2.10 environment runs replay mode, the firewall simulations and the NSL-KDD models. Live capture needs a Keras 3 environment to load the CIC model." },
  { t: "Infiltration", b: "is the hardest class: its flows look benign at the flow level, which is reflected in a much lower block rate." },
];

export default function Method() {
  usePageMeta(
    "Method · Context-Aware Adaptive Firewall",
    "Architecture, the seven-step stateful firewall engine, the eight context dimensions, datasets and known limitations.",
  );
  return (
    <Container className="space-y-16 py-12">
      <header className="max-w-3xl">
        <p className="num mb-2 text-[11px] uppercase tracking-[0.14em] text-brand">Method</p>
        <h1 className="text-3xl font-semibold tracking-tight text-foreground sm:text-4xl">Deciding on who is talking, not just what one flow looks like</h1>
        <p className="mt-4 text-sm leading-relaxed text-muted-foreground sm:text-base">
          A context-enhanced DNN scores every flow, a context analyzer adds where / when / how signals, and a stateful policy engine turns those scores into graduated, self-expiring nftables rules,
          escalating repeat offenders all the way to quarantine.
        </p>
      </header>

      <section>
        <SectionHeader eyebrow="Architecture" title="From packet features to enforced rules" />
        <Architecture />
      </section>

      <section>
        <SectionHeader eyebrow="Engine" title="Seven steps per flow">
          Implemented in <span className="num">src/firewall/engine.py</span>; the live runtime wraps it in <span className="num">src/live/runtime.py</span>.
        </SectionHeader>
        <ol className="grid gap-3 md:grid-cols-2">
          {STEPS.map((s, i) => (
            <li key={s.title} className="flex gap-4 rounded-[10px] border border-border bg-surface-1 p-4">
              <span className="num flex size-7 shrink-0 items-center justify-center rounded-md border border-border bg-surface-2 text-xs text-brand">{i + 1}</span>
              <div className="min-w-0">
                <h3 className="text-sm font-semibold text-foreground">{s.title}</h3>
                <p className="mt-1 text-xs leading-relaxed text-muted-foreground">{s.body}</p>
                {s.params && (
                  <div className="mt-2 flex flex-wrap gap-1.5">
                    {s.params.map((p) => (
                      <span key={p} className="num rounded border border-border bg-surface-2 px-1.5 py-0.5 text-[11px] text-foreground">
                        {p}
                      </span>
                    ))}
                  </div>
                )}
              </div>
            </li>
          ))}
        </ol>
      </section>

      <section>
        <SectionHeader eyebrow="Context analyzer" title="Eight dimensions per source">
          Scored in <span className="num">src/live/context.py</span>, each on 0–1.
        </SectionHeader>
        <Card className="overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full">
              <thead className="border-b border-border">
                <tr>
                  <th className="px-4 py-2 text-left text-[11px] font-medium uppercase tracking-wide text-faint">Dimension</th>
                  <th className="px-4 py-2 text-left text-[11px] font-medium uppercase tracking-wide text-faint">Signal</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border">
                {CONTEXT_DIMS.map((d) => (
                  <tr key={d.key}>
                    <td className="whitespace-nowrap px-4 py-2.5 text-sm text-foreground">
                      <span className="inline-flex items-center gap-2">
                        <d.icon className="size-4 text-brand" aria-hidden /> {d.name}
                      </span>
                    </td>
                    <td className="min-w-64 px-4 py-2.5 text-xs text-muted-foreground">{d.signal}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      </section>

      <section>
        <SectionHeader eyebrow="Data" title="Datasets and splits" />
        <div className="grid gap-4 md:grid-cols-2">
          <Card className="p-4">
            <h3 className="text-sm font-semibold text-foreground">CSE-CIC-IDS2018</h3>
            <p className="mt-1 text-xs text-muted-foreground">10 day files, CICFlowMeter features, 15 classes (Benign + 14 attacks). Main pipeline.</p>
            <div className="num mt-4 grid grid-cols-3 gap-2 text-center">
              {[
                ["Train", "117,386"],
                ["Validation", "20,716"],
                ["Test", "34,526"],
              ].map(([k, v]) => (
                <div key={k} className="rounded-md border border-border bg-surface-2 p-2">
                  <p className="text-[11px] text-faint">{k}</p>
                  <p className="text-sm font-semibold text-foreground">{v}</p>
                </div>
              ))}
            </div>
            <p className="mt-3 text-xs text-muted-foreground">Same row indices for baseline and context models (seed 42). Policies are tuned on validation; test is evaluated once.</p>
          </Card>
          <Card className="p-4">
            <h3 className="text-sm font-semibold text-foreground">NSL-KDD</h3>
            <p className="mt-1 text-xs text-muted-foreground">
              Binary baselines on <span className="num">KDDTest+</span>: DNN, RNN and LSTM, plus the DNN scored through the adaptive firewall.
            </p>
            <p className="mt-3 text-xs text-muted-foreground">Datasets are not in the repository because of their size and licensing; pretrained models and all result files are committed.</p>
          </Card>
        </div>
      </section>

      <section>
        <SectionHeader eyebrow="Caveats" title="Known limitations" />
        <ul className="space-y-3">
          {LIMITATIONS.map((l) => (
            <li key={l.t} className="rounded-[10px] border border-border bg-surface-1 p-4 text-sm leading-relaxed text-muted-foreground">
              <span className="font-semibold text-foreground">{l.t}</span> {l.b}
            </li>
          ))}
        </ul>
      </section>

      <section>
        <SectionHeader eyebrow="References" title="Citations" />
        <ol className="space-y-3 text-sm leading-relaxed text-muted-foreground">
          <li>
            <span className="font-medium text-foreground">CSE-CIC-IDS2018:</span> I. Sharafaldin, A. H. Lashkari, A. A. Ghorbani, “Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic
            Characterization”, ICISSP 2018. Communications Security Establishment &amp; Canadian Institute for Cybersecurity.
          </li>
          <li>
            <span className="font-medium text-foreground">NSL-KDD:</span> M. Tavallaee, E. Bagheri, W. Lu, A. A. Ghorbani, “A Detailed Analysis of the KDD CUP 99 Data Set”, IEEE CISDA 2009.
          </li>
          <li>GeoIP lookups use MaxMind GeoLite2 data when it is available.</li>
        </ol>
      </section>
    </Container>
  );
}
