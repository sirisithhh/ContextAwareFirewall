import raw from "./demo-data.json";
import type { FirewallComparisonCicRow, FirewallDemoData } from "@/types/firewall";

// Real exported engine output (see DATA_GUIDE.md); never edited, only typed here.
export const DemoData = raw as unknown as FirewallDemoData;

export type ConfigKey = "A" | "B" | "C";

/** Row of the CSE-CIC-IDS2018 firewall comparison for a split and configuration letter. */
export function cicRow(split: "validation" | "test", key: ConfigKey): FirewallComparisonCicRow {
  const row = DemoData.results.firewall_comparison_cic.find(
    (r) => r.Split === split && r.Configuration.startsWith(`${key}.`),
  );
  if (!row) throw new Error(`Missing firewall_comparison_cic row ${split}/${key}`);
  return row;
}
