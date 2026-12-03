# demo-data.json: data guide

Everything in `demo-data.json` is real project output. `snapshot`, `analytics`, `flows` and `host_details` come from the firewall runtime (`src/live/runtime.py`), exported after it replayed the first 22,000 flows of the held-out CSE-CIC-IDS2018 test set (34,526 flows). Their shapes match the Flask API responses exactly. `results` comes from the offline evaluation files in `results/`. Never invent numbers that aren't in this file.

## Top-level keys

| Key | Contents | API equivalent |
|---|---|---|
| `meta` | `source`, `flows_processed`, `test_set_size`, `exported`, `context_mode` | n/a |
| `status` | `mode`, `active_mode`, `paused`, `fps`, `live_available`, `position`, `total`, `percent` | `GET /api/status` |
| `snapshot` | see below | `GET /api/snapshot` |
| `analytics` | see below | `GET /api/analytics` |
| `flows` | 80 most recent `FlowEvent`, newest first | `GET /api/flows` |
| `host_details` | 3 hosts keyed by IP: a quarantined attacker, a blocked host and a LAN host | `GET /api/host/<ip>` |
| `results` | offline evaluation, see below | n/a |

## FlowEvent

```ts
type Action = "ALLOW" | "MONITOR" | "RATE_LIMIT" | "BLOCK" | "DROP_BY_RULE";
interface FlowEvent {
  seq: number; t: number; ip: string; action: Action;
  risk: number;            // decision risk 0-100 (what the firewall acted on)
  model_risk: number|null; // DNN risk 0-100
  threshold: number;       // adaptive block threshold 0-100; 0 = dropped by an existing host rule
  reason: string; rule_id: string|null; dropped: boolean; latency_us: number;
  true_label: string|null; predicted: string|null;
  category: string|null;   // "DoS/DDoS" | "Brute force" | "Botnet" | "Infiltration" | "Web attack" | "Benign" | "Other"
  context: {               // context analyzer, each dimension 0..1
    country: string; region: string; device_os: string; fingerprint_changed: boolean;
    context_score: number; geographic_anomaly: number;
    device_trust: number;  // higher = LESS trusted
    temporal_anomaly: number; failed_connection_rate: number; connection_frequency: number;
    behavioral_score: number; service_deviation: number; protocol_deviation: number;
  } | null;
}
```

IPs: `203.0.113.x` are external hosts and `10.0.0.x` are tenant LAN hosts, all simulated.

## `snapshot`

- `counts`: `{ total, ALLOW, MONITOR, RATE_LIMIT, BLOCK, DROP_BY_RULE }`
- `metrics`: `{ tp, fp, tn, fn, recall, precision, fpr }`. The rates are percentages, for the firewall decision vs. the true label.
- `active_rule_count`, `quarantined`, `hosts_seen`, `uptime` (seconds), `geoip` (`"structural"`), `context_mode` (`"display"`)
- `active_rules[]`: `{ rule_id, ip, action ("BLOCK"|"RATE_LIMIT"|"QUARANTINE"), reason, risk, hits, remaining }`. `remaining` is seconds to expiry, or `null` for a permanent rule. Quarantines are listed first.
- `top_hosts[]` (12): `{ ip, reputation (0-100, higher = more hostile), flows, strikes, quarantined, country, region, geo_anomaly, trusted, failed_rate, ports, device_os }`
- `timeline[]`: `{ t, ALLOW, MONITOR, RATE_LIMIT, BLOCK, DROP_BY_RULE }` per 1-second bucket of engine time

## `analytics`

- `by_class[]`: `{ label, flows, dropped, rate }`. For `Benign`, `rate` is the false-positive rate, so low is good and the colour scale must be inverted.
- `confusion`: `{ tp, fp, tn, fn, recall, precision, fpr, accuracy }`
- `risk_hist[20]`: flow counts per 5-point decision-risk bin
- `latency`: `{ mean, p50, p99, n }` in microseconds
- `counts`, `timeline`: same as in `snapshot`

## `host_details[ip]`

`{ ip, reputation, strikes, flows_seen, quarantined, device_os, country, region, trusted, failed_rate, ports, fingerprints, flows_shown, flows_dropped, rep_hist: number[], active_rule: {rule_id, action, reason}|null, rule_history: {rule_id, action, reason, risk, hits}[], flows: FlowEvent[] }`

## `results` (offline evaluation)

| Key | Contents |
|---|---|
| `firewall_comparison_cic` | 6 rows (validation and test, each × A per-flow / B adaptive / C adaptive + FP controls). Columns: `Split, Configuration, Accuracy, Precision, Recall (attacks blocked), F1, FPR (benign blocked), TP, FP, FN, TN, Benign disrupted (blocked or rate-limited), Rules installed, Hosts quarantined, Mean decision latency (us)`. Rates are fractions 0..1, and the A rows have null rules, quarantine and latency. |
| `firewall_comparison_nslkdd` | NSL-KDD: A. ML only, B. Context-aware per-flow, C. Adaptive stateful firewall (same style of columns, plus P99 latency) |
| `model_comparison_cic` | `baseline` vs `context_enhanced` DNN (`accuracy, macro_precision, macro_recall, macro_f1` as fractions), `change_percentage_points`, split sizes (117,386 / 20,716 / 34,526), feature counts 77 → 91, and the 15 `classes` |
| `nslkdd_models` | DNN / RNN / LSTM: `Accuracy, Precision, Recall, F1, FPR, ROC_AUC, Average_Precision, TN, FP, FN, TP` |
| `final_policy_test` | per-flow policy thresholds (monitor 25 / rate-limit 60 / block 79) and their held-out test results |
| `false_positive_breakdown` | per split: `total_false_drops, benign_from_shared_attacker_ip, direct_model_false_alarm, collateral_during_host_ban` |
| `selected_adaptive_config` | FP-control parameters chosen on validation only, plus their validation metrics |
| `block_rate_by_class_test` | per class on test: `Class, Flows, A. Per-flow, B. Adaptive, C. Adaptive + FP controls` (fractions) |

Headline (test, config C vs. A): recall 99.2 % vs 89.6 %, FPR 4.88 %, missed attacks 244 vs 3,168 (92 % fewer), benign disrupted 7.7 % vs 24.3 %, mean decision latency about 1.2 µs.

## Action colours (use everywhere)

| Action | Dark | Light |
|---|---|---|
| ALLOW | `#3fb68b` | `#13916a` |
| MONITOR | `#d4ae48` | `#a68012` |
| RATE_LIMIT | `#e2893a` | `#c56914` |
| BLOCK | `#ef5a50` | `#d63a31` |
| DROP_BY_RULE | `#c43d39` | `#a22925` |
| QUARANTINE | `#a77be8` | `#7c4ed0` |

Risk zones (0-100): allow below 60, rate-limit 60-79, block at 79 and above. The block threshold adapts per host: it tightens 5 points per strike down to a floor of 55 and relaxes for trusted hosts.
