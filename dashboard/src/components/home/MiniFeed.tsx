import { Pause, Play } from "lucide-react";
import { useEffect, useState } from "react";
import { DemoData } from "@/data";
import { ACTION_COLOR } from "@/lib/tokens";
import { int } from "@/lib/format";
import { ActionBadge } from "@/components/site/ActionBadge";
import { Card } from "@/components/site/Card";

const FLOWS = DemoData.flows; // newest first
const ROWS = 6;
const START = FLOWS.length - ROWS;

export function MiniFeed() {
  const [offset, setOffset] = useState(START);
  const [playing, setPlaying] = useState(false);

  useEffect(() => {
    if (!window.matchMedia("(prefers-reduced-motion: reduce)").matches) setPlaying(true);
  }, []);

  useEffect(() => {
    if (!playing) return;
    const id = window.setInterval(() => setOffset((o) => (o <= 0 ? START : o - 1)), 1800);
    return () => window.clearInterval(id);
  }, [playing]);

  const rows = FLOWS.slice(offset, offset + ROWS);

  return (
    <Card className="overflow-hidden">
      <div className="flex items-center gap-2 border-b border-border px-4 py-3">
        <span className="inline-flex size-2 rounded-full bg-action-allow" aria-hidden />
        <span className="num text-[11px] uppercase tracking-[0.12em] text-action-allow">Replay</span>
        <span className="truncate text-xs text-muted-foreground">Live decisions · newest first</span>
        <button
          type="button"
          onClick={() => setPlaying((p) => !p)}
          aria-label={playing ? "Pause decision feed" : "Play decision feed"}
          className="ml-auto inline-flex size-7 shrink-0 items-center justify-center rounded-md border border-border text-muted-foreground hover:bg-surface-3 hover:text-foreground"
        >
          {playing ? <Pause className="size-3.5" /> : <Play className="size-3.5" />}
        </button>
      </div>
      <ul aria-live="off" className="divide-y divide-border">
        {rows.map((f, i) => (
          <li
            key={f.seq}
            className={`grid grid-cols-[minmax(0,1fr)_auto] items-center gap-x-3 gap-y-1 px-4 py-2.5 xl:grid-cols-[3.25rem_minmax(0,8.5rem)_minmax(0,1fr)_5.5rem_auto] ${i === 0 && playing ? "animate-feed-in" : ""}`}
          >
            <span className="num hidden text-[11px] text-faint xl:block">{f.seq}</span>
            <span className="num truncate text-[13px] font-medium text-foreground">{f.ip}</span>
            <span className="order-last col-span-2 min-w-0 truncate text-xs text-muted-foreground xl:order-none xl:col-span-1">
              <span className="text-foreground/90">{f.true_label ?? "—"}</span>
              {f.category && <span className="text-faint"> · {f.category}</span>}
            </span>
            <span className="hidden items-center gap-2 xl:flex">
              <span className="num w-7 text-right text-xs text-foreground">{int(f.risk)}</span>
              <span className="h-1 flex-1 rounded-full bg-surface-3" aria-hidden>
                <span className="block h-1 rounded-full" style={{ width: `${f.risk}%`, backgroundColor: ACTION_COLOR[f.action] }} />
              </span>
            </span>
            <ActionBadge action={f.action} />
          </li>
        ))}
      </ul>
      <div className="flex items-center justify-between gap-2 border-t border-border px-4 py-2.5 text-[11px] text-faint">
        <span className="num truncate">
          {int(DemoData.meta.flows_processed)} / {int(DemoData.meta.test_set_size)} flows replayed
        </span>
        <span className="num shrink-0">exported {DemoData.meta.exported}</span>
      </div>
    </Card>
  );
}
