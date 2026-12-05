import { Link } from "react-router-dom";
import { ArrowRight } from "lucide-react";
import { cicRow } from "@/data";
import { pct, int } from "@/lib/format";
import { usePageMeta } from "@/lib/usePageMeta";
import { SITE } from "@/config/site";
import { Container } from "@/components/site/PageShell";
import { SectionHeader } from "@/components/site/SectionHeader";
import { StatCard } from "@/components/site/StatCard";
import { Card } from "@/components/site/Card";
import { GithubIcon } from "@/components/site/GithubIcon";
import { MiniFeed } from "@/components/home/MiniFeed";
import { ComparisonChart } from "@/components/home/ComparisonChart";
import { Pipeline } from "@/components/home/Pipeline";
import { ResponseLadder } from "@/components/home/ResponseLadder";
import { ContextGrid } from "@/components/home/ContextGrid";
import { ScreenStrip } from "@/components/home/ScreenStrip";

const A = cicRow("test", "A");
const C = cicRow("test", "C");
export const btn = "inline-flex h-9 items-center gap-2 rounded-md px-4 text-sm font-medium transition-colors";

export default function Home() {
  usePageMeta("Context-Aware Adaptive Firewall", "Blocks 99.2% of attacks at a 4.9% false-positive rate on the held-out CSE-CIC-IDS2018 test set.");
  const missedDrop = Math.round((1 - C.FN / A.FN) * 100);
  const lat = C["Mean decision latency (us)"] ?? 0;
  return (
    <>
      <Container className="grid gap-10 py-14 lg:grid-cols-[minmax(0,1.1fr)_minmax(0,1fr)] lg:py-20">
        <div className="min-w-0">
          <p className="num mb-4 text-[11px] uppercase tracking-[0.14em] text-brand">Final-year research project</p>
          <h1 className="text-4xl font-semibold leading-[1.1] tracking-tight text-foreground sm:text-5xl">
            Blocks 99.2% of attacks at a 4.9% false-positive rate
          </h1>
          <p className="mt-5 max-w-xl text-base leading-relaxed text-muted-foreground">
            A context-enhanced DNN scores each flow, and a stateful policy engine with per-host reputation turns those scores into graduated nftables rules. Evaluated on the held-out CSE-CIC-IDS2018 test set (
            <span className="num">34,526</span> flows).
          </p>
          <div className="mt-8 flex flex-wrap gap-3">
            <Link to="/demo" className={`${btn} bg-primary text-primary-foreground hover:bg-primary/90`}>
              Open live demo <ArrowRight className="size-4" />
            </Link>
            <Link to="/method" className={`${btn} border border-border text-foreground hover:bg-surface-3`}>
              Read the method
            </Link>
            <a href={SITE.githubUrl} target="_blank" rel="noreferrer" className={`${btn} border border-border text-foreground hover:bg-surface-3`}>
              <GithubIcon /> GitHub
            </a>
          </div>
        </div>
        <div className="min-w-0">
          <MiniFeed />
        </div>
      </Container>

      <Container className="pb-20">
        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          <StatCard label="Attacks blocked (recall)" before={pct(A["Recall (attacks blocked)"])} value={pct(C["Recall (attacks blocked)"])} caption="Config A per-flow vs. C adaptive + FP controls, test split." />
          <StatCard label="Missed attacks" before={int(A.FN)} value={int(C.FN)} delta={`−${missedDrop}%`} caption="False negatives on 30,526 attack flows." />
          <StatCard label="Benign disrupted" before={pct(A["Benign disrupted (blocked or rate-limited)"])} value={pct(C["Benign disrupted (blocked or rate-limited)"])} caption="Benign flows blocked or rate-limited." />
          <StatCard label="Mean decision latency" value={`≈${lat.toFixed(1)}`} unit="µs" tone="neutral" delta={`C ${lat.toFixed(2)} µs`} caption="Policy engine, batch evaluation." />
        </div>
      </Container>

      <Container className="pb-20">
        <SectionHeader eyebrow="Results · test split" title="Per-flow ML vs. adaptive firewall">
          Configuration C keeps the per-flow FPR budget while blocking 9.6 pp more attacks.
        </SectionHeader>
        <Card className="p-4">
          <ComparisonChart />
        </Card>
      </Container>

      <Container className="pb-20">
        <SectionHeader eyebrow="Pipeline" title="How it works">
          Every flow passes six stages, from raw features to an enforced rule.
        </SectionHeader>
        <Pipeline />
      </Container>

      <Container className="pb-20">
        <SectionHeader eyebrow="Policy" title="Graduated response, not just block/allow" />
        <ResponseLadder />
      </Container>

      <Container className="pb-20">
        <SectionHeader eyebrow="Context analyzer" title="Eight context dimensions per source">
          Computed and shown for every flow. In the replay evaluation they explain decisions but do not change them; they feed the decision only in live &ldquo;combine&rdquo; mode, which has not been evaluated yet.
        </SectionHeader>
        <ContextGrid />
      </Container>

      <Container className="pb-24">
        <SectionHeader eyebrow="Operations console" title="The console behind the demo" />
        <ScreenStrip />
      </Container>
    </>
  );
}
