export const pct = (fraction: number, digits = 1) => `${(fraction * 100).toFixed(digits)}%`;
export const int = (n: number) => Math.round(n).toLocaleString("en-US");
export const fixed = (n: number, digits = 1) => n.toFixed(digits);

export function duration(seconds: number) {
  const s = Math.max(0, Math.round(seconds));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const r = s % 60;
  if (h) return `${h}h ${String(m).padStart(2, "0")}m`;
  if (m) return `${m}m ${String(r).padStart(2, "0")}s`;
  return `${r}s`;
}
