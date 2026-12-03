import type { FlowEvent } from "@/types/firewall";
import { ACTION_COLOR, ZONES } from "@/lib/tokens";

/** 0-100 track: allow (<60), rate-limit (60-79), block (>=79); ML risk, decision risk and adaptive threshold. */
export function DecisionPath({ flow }: { flow: FlowEvent }) {
  const byRule = flow.threshold === 0;
  const color = ACTION_COLOR[flow.action];
  const clamp = (v: number) => Math.max(0, Math.min(100, v));
  return (
    <figure className="w-full" aria-label={`Decision path: decision risk ${flow.risk}, ${byRule ? "dropped by an active rule" : `threshold ${flow.threshold}`}`}>
      <div className="relative h-12 pt-5">
        {/* zones */}
        <div className="relative flex h-3 overflow-hidden rounded-full">
          <div style={{ width: `${ZONES.rateLimit}%`, backgroundColor: ACTION_COLOR.ALLOW, opacity: 0.22 }} />
          <div style={{ width: `${ZONES.block - ZONES.rateLimit}%`, backgroundColor: ACTION_COLOR.RATE_LIMIT, opacity: 0.25 }} />
          <div style={{ flex: 1, backgroundColor: ACTION_COLOR.BLOCK, opacity: 0.25 }} />
        </div>
        {/* threshold */}
        {!byRule && (
          <div className="absolute top-2 h-8 w-px bg-foreground" style={{ left: `${clamp(flow.threshold)}%` }}>
            <span className="num absolute -top-1 left-1 whitespace-nowrap text-[10px] text-foreground">thr {flow.threshold.toFixed(0)}</span>
          </div>
        )}
        {/* model risk: hollow */}
        {flow.model_risk !== null && (
          <span
            className="absolute top-[18px] size-3.5 -translate-x-1/2 rounded-full border-2 bg-background"
            style={{ left: `${clamp(flow.model_risk)}%`, borderColor: "var(--muted-foreground)" }}
            title={`ML risk ${flow.model_risk}`}
          />
        )}
        {/* decision risk: filled */}
        <span
          className="absolute top-[17px] size-4 -translate-x-1/2 rounded-full border-2 border-background"
          style={{ left: `${clamp(flow.risk)}%`, backgroundColor: color }}
          title={`Decision risk ${flow.risk}`}
        />
      </div>
      <div className="num relative mt-1 h-3 text-[10px] text-faint" aria-hidden>
        <span className="absolute left-0">0</span>
        <span className="absolute -translate-x-1/2" style={{ left: `${ZONES.rateLimit}%` }}>{ZONES.rateLimit}</span>
        <span className="absolute -translate-x-1/2" style={{ left: `${ZONES.block}%` }}>{ZONES.block}</span>
        <span className="absolute right-0">100</span>
      </div>
      <figcaption className="mt-3 flex flex-wrap gap-x-4 gap-y-1 text-[11px] text-muted-foreground">
        <span className="inline-flex items-center gap-1.5">
          <span className="size-2.5 rounded-full border-2 border-muted-foreground" /> ML risk{" "}
          <span className="num text-foreground">{flow.model_risk === null ? "n/a" : flow.model_risk.toFixed(1)}</span>
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="size-2.5 rounded-full" style={{ backgroundColor: color }} /> Decision risk <span className="num text-foreground">{flow.risk.toFixed(1)}</span>
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="h-3 w-px bg-foreground" />
          {byRule ? <span className="text-action-drop">Dropped by active rule (no model decision)</span> : <>Adaptive threshold <span className="num text-foreground">{flow.threshold.toFixed(1)}</span></>}
        </span>
      </figcaption>
    </figure>
  );
}
