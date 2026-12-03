// Types for src/data/demo-data.json and the Flask API (src/web/app.py), mirroring DATA_GUIDE.md.

export type FlowAction = "ALLOW" | "MONITOR" | "RATE_LIMIT" | "BLOCK" | "DROP_BY_RULE";
export type RuleAction = "BLOCK" | "RATE_LIMIT" | "QUARANTINE";
export type Action = FlowAction | "QUARANTINE";

export interface FlowContext {
  country: string;
  region: string;
  device_os: string;
  fingerprint_changed: boolean;
  context_score: number;
  geographic_anomaly: number;
  device_trust: number;
  temporal_anomaly: number;
  failed_connection_rate: number;
  connection_frequency: number;
  behavioral_score: number;
  service_deviation: number;
  protocol_deviation: number;
}

export interface FlowEvent {
  seq: number;
  t: number;
  ip: string;
  action: FlowAction;
  risk: number;
  model_risk: number | null;
  threshold: number;
  reason: string;
  rule_id: string | null;
  dropped: boolean;
  latency_us: number;
  true_label: string | null;
  predicted: string | null;
  category?: string | null;
  context: FlowContext | null;
}

export interface Meta {
  source: string;
  flows_processed: number;
  test_set_size: number;
  exported: string;
  context_mode: string;
}

export interface Status {
  mode: string;
  active_mode: string;
  paused: boolean;
  fps: number;
  live_available: boolean;
  position: number;
  total: number;
  percent: number;
}

export interface ActionCounts {
  total: number;
  ALLOW: number;
  MONITOR: number;
  RATE_LIMIT: number;
  BLOCK: number;
  DROP_BY_RULE: number;
}

export interface Metrics {
  tp: number;
  fp: number;
  tn: number;
  fn: number;
  recall: number;
  precision: number;
  fpr: number;
}

export interface ActiveRule {
  rule_id: string;
  ip: string;
  action: RuleAction;
  reason: string;
  risk: number;
  hits: number;
  remaining: number | null;
}

export interface TopHost {
  ip: string;
  reputation: number;
  flows: number;
  strikes: number;
  quarantined: boolean;
  country?: string;
  region?: string;
  geo_anomaly?: number;
  trusted?: boolean;
  failed_rate?: number;
  ports?: number;
  device_os?: string;
}

export interface TimelineBucket {
  t: number;
  ALLOW: number;
  MONITOR: number;
  RATE_LIMIT: number;
  BLOCK: number;
  DROP_BY_RULE: number;
}

export interface Snapshot {
  counts: ActionCounts;
  metrics: Metrics;
  active_rule_count: number;
  quarantined: number;
  hosts_seen: number;
  uptime: number;
  geoip: string;
  context_mode: string;
  active_rules: ActiveRule[];
  top_hosts: TopHost[];
  timeline: TimelineBucket[];
}

export interface ClassRate {
  label: string;
  flows: number;
  dropped: number;
  rate: number;
}

export interface Confusion extends Metrics {
  accuracy: number;
}

export interface Latency {
  mean: number;
  p50: number;
  p99: number;
  n: number;
}

export interface Analytics {
  by_class: ClassRate[];
  confusion: Confusion;
  risk_hist: number[];
  latency: Latency;
  counts: ActionCounts;
  timeline: TimelineBucket[];
}

export interface RuleRef {
  rule_id: string;
  action: RuleAction;
  reason: string;
}

export interface RuleHistoryEntry extends RuleRef {
  risk: number;
  hits: number;
}

export interface HostDetail {
  ip: string;
  reputation: number;
  strikes: number;
  flows_seen: number;
  quarantined: boolean;
  device_os: string;
  country: string | null;
  region: string | null;
  trusted: boolean | null;
  failed_rate: number;
  ports: number;
  fingerprints: number;
  flows_shown: number;
  flows_dropped: number;
  rep_hist: number[];
  active_rule: RuleRef | null;
  rule_history: RuleHistoryEntry[];
  flows: FlowEvent[];
}

export interface HostSummary {
  ip: string;
  reputation: number;
  strikes: number;
  flows: number;
  quarantined: boolean;
  blocked: boolean;
  country: string | null;
  region: string | null;
  device_os: string;
  failed_rate: number;
}

export interface HostList {
  total: number;
  hosts: HostSummary[];
}

export type Control =
  | { action: "pause" | "resume" | "restart" }
  | { action: "speed"; fps: number }
  | { action: "mode"; mode: "replay" | "live" };

export interface FirewallComparisonRow {
  Configuration: string;
  Accuracy: number;
  Precision: number;
  "Recall (attacks blocked)": number;
  F1: number;
  "FPR (benign blocked)": number;
  TP: number;
  FP: number;
  FN: number;
  TN: number;
  "Rules installed": number | null;
  "Hosts quarantined": number | null;
  "Mean decision latency (us)": number | null;
}

export interface FirewallComparisonCicRow extends FirewallComparisonRow {
  Split: "validation" | "test";
  "Benign disrupted (blocked or rate-limited)": number;
}

export interface FirewallComparisonNslkddRow extends FirewallComparisonRow {
  "P99 decision latency (us)": number | null;
}

export interface ModelScores {
  model: string;
  test_records: number;
  feature_count: number;
  accuracy: number;
  macro_precision: number;
  macro_recall: number;
  macro_f1: number;
}

export interface ModelComparisonCic {
  seed: number;
  train_records: number;
  validation_records: number;
  test_records: number;
  baseline_features: number;
  context_features: number;
  classes: string[];
  baseline: ModelScores;
  context_enhanced: ModelScores;
  change_percentage_points: {
    accuracy: number;
    macro_precision: number;
    macro_recall: number;
    macro_f1: number;
  };
  notes: string[];
}

export interface NslkddModelRow {
  Model: string;
  Accuracy: number;
  Precision: number;
  Recall: number;
  F1: number;
  FPR: number;
  ROC_AUC: number;
  Average_Precision: number;
  TN: number;
  FP: number;
  FN: number;
  TP: number;
}

export interface FinalPolicyTest {
  evaluation_split: string;
  policy_source: string;
  thresholds: { monitor: number; rate_limit: number; block: number };
  total_flows: number;
  attack_flows: number;
  benign_flows: number;
  attack_blocking_percent: number;
  attack_containment_percent: number;
  benign_false_block_percent: number;
  benign_disruption_percent: number;
  action_counts: { ALLOW: number; MONITOR: number; RATE_LIMIT: number; BLOCK: number };
  note: string;
}

export interface FalsePositiveBreakdown {
  split: "validation" | "test";
  total_false_drops: number;
  benign_from_shared_attacker_ip: number;
  direct_model_false_alarm: number;
  collateral_during_host_ban: number;
}

export interface SelectedAdaptiveConfig {
  selected_on: string;
  fpr_budget: number;
  config: {
    ban_min_reputation: number;
    ban_exempt_below: number;
    first_alert_rate_limit_below: number;
    base_block_ttl: number;
  };
  validation: { recall: number; fpr: number; precision: number; benign_disruption: number };
}

export interface BlockRateByClassRow {
  Split: string;
  Class: string;
  Flows: number;
  "A. Per-flow": number;
  "B. Adaptive": number;
  "C. Adaptive + FP controls": number;
}

export interface Results {
  firewall_comparison_cic: FirewallComparisonCicRow[];
  firewall_comparison_nslkdd: FirewallComparisonNslkddRow[];
  model_comparison_cic: ModelComparisonCic;
  nslkdd_models: NslkddModelRow[];
  final_policy_test: FinalPolicyTest;
  false_positive_breakdown: FalsePositiveBreakdown[];
  selected_adaptive_config: SelectedAdaptiveConfig;
  block_rate_by_class_test: BlockRateByClassRow[];
}

export interface FirewallDemoData {
  meta: Meta;
  status: Status;
  snapshot: Snapshot;
  analytics: Analytics;
  flows: FlowEvent[];
  host_details: Record<string, HostDetail>;
  results: Results;
}
