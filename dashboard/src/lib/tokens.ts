import type { Action } from "@/types/firewall";

// Single source for chart and action colours. Values are CSS variables defined in
// src/styles.css so they switch with the theme (SVG fill/stroke accept var()).
export const ACTION_COLOR: Record<Action, string> = {
  ALLOW: "var(--action-allow)",
  MONITOR: "var(--action-monitor)",
  RATE_LIMIT: "var(--action-rate-limit)",
  BLOCK: "var(--action-block)",
  DROP_BY_RULE: "var(--action-drop)",
  QUARANTINE: "var(--action-quarantine)",
};

export const ACTION_LABEL: Record<Action, string> = {
  ALLOW: "Allow",
  MONITOR: "Monitor",
  RATE_LIMIT: "Rate limit",
  BLOCK: "Block",
  DROP_BY_RULE: "Drop by rule",
  QUARANTINE: "Quarantine",
};

export const FLOW_ACTIONS = ["ALLOW", "MONITOR", "RATE_LIMIT", "BLOCK", "DROP_BY_RULE"] as const;

export const CONFIG_COLOR = {
  A: "var(--chart-config-a)",
  B: "var(--chart-config-b)",
  C: "var(--accent-brand)",
} as const;

export const CHART = {
  grid: "var(--border)",
  axis: "var(--text-faint)",
  tooltipBg: "var(--surface-2)",
} as const;

export const TOOLTIP_STYLE = {
  contentStyle: {
    background: "var(--surface-2)",
    border: "1px solid var(--border-strong)",
    borderRadius: 8,
    fontSize: 12,
    color: "var(--foreground)",
  },
  labelStyle: { color: "var(--foreground)", fontWeight: 600 },
  itemStyle: { color: "var(--foreground)" },
} as const;

/** Risk zones on the 0-100 decision-risk scale. */
export const ZONES = { rateLimit: 60, block: 79 } as const;

export function zoneColor(risk: number) {
  if (risk >= ZONES.block) return ACTION_COLOR.BLOCK;
  if (risk >= ZONES.rateLimit) return ACTION_COLOR.RATE_LIMIT;
  return ACTION_COLOR.ALLOW;
}

/** Reputation 0-100, higher = more hostile. */
export function reputationColor(rep: number) {
  if (rep > 50) return ACTION_COLOR.BLOCK;
  if (rep >= 25) return ACTION_COLOR.MONITOR;
  return ACTION_COLOR.ALLOW;
}

/** 0..1 context dimension -> traffic-light colour. */
export function meterColor(v: number) {
  if (v >= 0.66) return ACTION_COLOR.BLOCK;
  if (v >= 0.33) return ACTION_COLOR.MONITOR;
  return ACTION_COLOR.ALLOW;
}
