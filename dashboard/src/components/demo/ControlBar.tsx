import { Pause, Play, RotateCcw } from "lucide-react";
import type { Firewall } from "@/demo/useFirewall";
import { duration, int } from "@/lib/format";
import { cn } from "@/lib/utils";

export function ControlBar({ fw }: { fw: Firewall }) {
  const { status, snapshot, source, connection } = fw;
  const paused = status.paused;
  const isLive = status.active_mode === "live";
  const dot = paused ? "bg-action-monitor" : "bg-action-allow";

  return (
    <div className="flex flex-col gap-3 rounded-[10px] border border-border bg-surface-1 p-3 xl:flex-row xl:items-center">
      <div className="flex min-w-0 flex-wrap items-center gap-2">
        <span className="inline-flex items-center gap-2 rounded-md border border-border bg-surface-2 px-2.5 py-1 text-xs">
          <span className={cn("size-2 rounded-full", dot)} aria-hidden />
          <span className="font-medium text-foreground">{isLive ? "Live capture" : "Replay"}</span>
          <span className="text-muted-foreground">{paused ? "paused" : "running"}</span>
        </span>
        <span className="num rounded-md border border-border px-2 py-1 text-[11px] text-muted-foreground">geo {snapshot.geoip}</span>
        <span className="num rounded-md border border-border px-2 py-1 text-[11px] text-muted-foreground">context {snapshot.context_mode}</span>
        <span className="num rounded-md border border-border px-2 py-1 text-[11px] text-muted-foreground">up {duration(snapshot.uptime)}</span>
      </div>

      <div className="flex min-w-0 items-center gap-3 xl:min-w-56 xl:flex-1">
        <div className="min-w-0 flex-1">
          <div className="num mb-1 flex justify-between gap-2 text-[11px] text-faint">
            <span className="truncate">
              {int(status.position)} / {int(status.total)} test flows
            </span>
            <span>{status.percent.toFixed(1)}%</span>
          </div>
          <div className="h-1.5 rounded-full bg-surface-3" role="progressbar" aria-label="Replay progress" aria-valuemin={0} aria-valuemax={100} aria-valuenow={status.percent}>
            <div className="h-1.5 rounded-full bg-brand transition-[width] duration-300" style={{ width: `${status.percent}%` }} />
          </div>
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-2">
        <button
          type="button"
          onClick={() => fw.control({ action: paused ? "resume" : "pause" })}
          className="inline-flex h-8 items-center gap-1.5 rounded-md border border-border px-3 text-xs text-foreground hover:bg-surface-3"
          aria-label={paused ? "Resume (Space)" : "Pause (Space)"}
        >
          {paused ? <Play className="size-3.5" /> : <Pause className="size-3.5" />}
          {paused ? "Resume" : "Pause"}
        </button>
        <button type="button" onClick={() => fw.control({ action: "restart" })} className="inline-flex h-8 items-center gap-1.5 rounded-md border border-border px-3 text-xs text-foreground hover:bg-surface-3">
          <RotateCcw className="size-3.5" /> Restart
        </button>
        <label className="flex items-center gap-2 text-xs text-muted-foreground">
          <span className="sr-only sm:not-sr-only">Speed</span>
          <input
            type="range"
            min={2}
            max={400}
            step={2}
            value={Math.round(status.fps)}
            onChange={(e) => fw.control({ action: "speed", fps: Number(e.target.value) })}
            className="w-24 accent-[var(--accent-brand)]"
            aria-label="Replay speed in flows per second"
          />
          <span className="num w-14 text-foreground">{Math.round(status.fps)}/s</span>
        </label>
        <div className="flex overflow-hidden rounded-md border border-border text-xs" role="group" aria-label="Data source">
          <button
            type="button"
            onClick={() => fw.setSource("live")}
            disabled={!fw.liveAvailable}
            aria-pressed={source === "live"}
            title={fw.liveAvailable ? "Poll the Flask runtime" : "Flask API not reachable from this page"}
            className={cn("inline-flex h-8 items-center gap-1.5 px-2.5 disabled:cursor-not-allowed disabled:opacity-50", source === "live" ? "bg-surface-3 text-foreground" : "text-muted-foreground hover:bg-surface-2")}
          >
            <span className={cn("size-1.5 rounded-full", connection === "live" && source === "live" ? "bg-action-allow" : "bg-faint")} aria-hidden />
            API
          </button>
          <button
            type="button"
            onClick={() => fw.setSource("replay")}
            aria-pressed={source === "replay"}
            className={cn("h-8 border-l border-border px-2.5", source === "replay" ? "bg-surface-3 text-foreground" : "text-muted-foreground hover:bg-surface-2")}
          >
            Offline
          </button>
        </div>
      </div>
    </div>
  );
}
