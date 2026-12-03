"""Rebuild demo-data.json by replaying the real test flows through FirewallRuntime offline.
Run from the repo root:  python dashboard/export_demo_data.py dashboard/src/data [n_flows]"""
import csv, json, os, sys, time

sys.path.insert(0, os.getcwd())
from src.live.runtime import FirewallRuntime
from src.live.replay import TEST_CSV, _cat
from src.firewall.simulate_cic import load_stream

out_dir = sys.argv[1]
N = int(sys.argv[2]) if len(sys.argv) > 2 else 22000

df = load_stream(TEST_CSV)
rt = FirewallRuntime(context_mode="display")
ip, t, risk, lab = df.src_ip.tolist(), df.t.tolist(), df.flow_risk.tolist(), df.attack_type.tolist()
n = min(N, len(df))
for i in range(n):
    rt.step(ip[i], t[i], risk[i], true_label=lab[i], predicted=lab[i],
            meta={"category": _cat(lab[i])})

snap = rt.snapshot(now=rt.started + 1843.6)   # plausible uptime
ana = rt.analytics()
flows = rt.flows_query(limit=80)

# pick 3 representative hosts: quarantined attacker, blocked (non-quarantine) attacker, benign LAN host
hosts = list(rt.fw.hosts.values())
def pick(pred):
    c = [h for h in hosts if pred(h)]
    c.sort(key=lambda h: h.flows_seen, reverse=True)
    return c[0].ip if c else None
picks = [
    pick(lambda h: h.quarantined),
    pick(lambda h: not h.quarantined and h.ip in rt.fw.rules),
    pick(lambda h: h.ip.startswith("10.") and not h.quarantined and h.ip not in rt.fw.rules),
]
host_details = {p: rt.host_detail(p) for p in picks if p}
for d in host_details.values():
    d["flows"] = d["flows"][:25]

def rcsv(p):
    with open(p, newline="") as f:
        return list(csv.DictReader(f))

def num(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return None

def numrows(rows):
    return [{k: (num(v) if num(v) is not None else (v if v != "" else None)) for k, v in r.items()} for r in rows]

results = {
    "firewall_comparison_cic": numrows(rcsv("results/firewall_cic/firewall_comparison.csv")),
    "firewall_comparison_nslkdd": numrows(rcsv("results/firewall/firewall_comparison.csv")),
    "model_comparison_cic": json.load(open("results/comparison_metrics.json")),
    "nslkdd_models": numrows(rcsv("results/evaluation/complete_model_evaluation.csv")),
    "final_policy_test": json.load(open("results/final_test_policy_evaluation.json")),
    "false_positive_breakdown": json.load(open("results/firewall_cic/false_positive_breakdown.json")),
    "selected_adaptive_config": json.load(open("results/firewall_cic/selected_adaptive_config.json")),
    "block_rate_by_class_test": [r for r in numrows(rcsv("results/firewall_cic/block_rate_by_class.csv")) if r["Split"] == "test"],
}

status = {"mode": "replay", "active_mode": "replay", "paused": False, "fps": 400.0,
          "live_available": False, "position": n, "total": len(df),
          "percent": round(100 * n / len(df), 1)}

data = {
    "meta": {"source": "FirewallRuntime replay of results/risk_assessment_test_v2.csv (held-out CSE-CIC-IDS2018 test split)",
             "flows_processed": n, "test_set_size": len(df),
             "exported": time.strftime("%Y-%m-%d"), "context_mode": "display"},
    "status": status, "snapshot": snap, "analytics": ana, "flows": flows,
    "host_details": host_details, "results": results,
}
os.makedirs(out_dir, exist_ok=True)
with open(os.path.join(out_dir, "demo-data.json"), "w") as f:
    json.dump(data, f, separators=(",", ":"))
for k, v in data.items():
    print(k, len(json.dumps(v, separators=(",", ":"))))
print("hosts:", list(host_details))
print("metrics:", snap["metrics"], "rules:", snap["active_rule_count"], "quarantined:", snap["quarantined"])
