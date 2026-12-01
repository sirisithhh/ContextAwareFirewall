"""
Adaptive firewall on CSE-CIC-IDS2018 (teammate's context-enhanced DNN).

Input: results/risk_assessment_test_v2.csv  (per-flow risk 0-100 from
risk_engine.py, held-out test split). Thresholds come from
results/selected_firewall_policy.json, which was selected on VALIDATION
data only; nothing here is tuned on the test split.

The prepared dataset has no IP addresses or timestamps, so source hosts
and arrival times are simulated exactly as in simulate.py (seeded):
  * attacks: ~1 attacker host per 150 flows of each attack class
  * benign: 250 tenant hosts, 5% of benign flows sent from attacker
    hosts (shared NAT / compromised host -> collateral blocking counts as FP)
  * replayed in file order at 20 flows/s

Compared:
  A. Per-flow policy (teammate): BLOCK if risk >= block threshold
  B. Adaptive stateful firewall (engine.py) with the same thresholds

Run:  python -m src.firewall.simulate_cic
"""

import json
import os

import numpy as np
import pandas as pd

from src.firewall.engine import FirewallConfig, NftablesBackend
from src.firewall.simulate import metrics, run_firewall

SEED = 42
FLOWS_PER_SECOND = 20.0
OUT_DIR = "results/firewall_cic"
PLOT_DIR = "plots/firewall_cic"


def load_stream(path):
    d = pd.read_csv(path)
    y = (d.true_label != "Benign").astype(int).values
    rng = np.random.default_rng(SEED)

    benign_hosts = [f"10.0.{i // 250}.{i % 250 + 1}" for i in range(250)]
    pool = iter([f"203.0.{a}.{b}" for a in range(113, 125) for b in range(1, 255)])
    hosts_by_class = {}
    for cls, cnt in d.true_label[y == 1].value_counts().items():
        hosts_by_class[cls] = [next(pool) for _ in range(max(1, int(np.ceil(cnt / 150))))]
    all_attackers = [h for hs in hosts_by_class.values() for h in hs]

    ips = []
    for lab, is_att in zip(d.true_label.values, y):
        if is_att:
            ips.append(rng.choice(hosts_by_class[lab]))
        elif rng.random() < 0.05:
            ips.append(rng.choice(all_attackers))
        else:
            ips.append(rng.choice(benign_hosts))

    return pd.DataFrame({
        "t": np.arange(len(d)) / FLOWS_PER_SECOND,
        "src_ip": ips,
        "attack_type": d.true_label.values,
        "label": y,
        "flow_risk": d.risk_score.values / 100.0,
        "teammate_action": d.firewall_action.values,
    })


def evaluate(split_name, path, policy):
    s = load_stream(path)
    y = s.label.values
    block_th = policy["block_threshold"] / 100.0
    rate_th = policy["rate_limit_threshold"] / 100.0

    per_flow_drop = (s.flow_risk.values >= block_th).astype(int)
    rows = [metrics("A. Per-flow policy (block >= %.2f)" % block_th, y, per_flow_drop)]

    benign = y == 0

    def extra(fw, c, rules):
        return {
            "Benign disrupted (blocked or rate-limited)":
                float(((c.dropped.values == 1) | (c.action.values == "RATE_LIMIT"))[benign].mean()),
            "Rules installed": len(rules),
            "Hosts quarantined": int(sum(h.quarantined for h in fw.hosts.values())),
            "Mean decision latency (us)": float(c.latency_us.mean()),
        }

    rows[0]["Benign disrupted (blocked or rate-limited)"] = float(
        (s.flow_risk.values >= rate_th)[benign].mean())

    cfg = FirewallConfig(block_threshold=block_th,
                         monitor_threshold=rate_th,
                         min_block_threshold=rate_th)
    fw_b, b = run_firewall(s, cfg, NftablesBackend())
    rules_b = pd.DataFrame([r.__dict__ for r in fw_b.rule_history])
    rows.append(metrics("B. Adaptive firewall (no FP controls)", y,
                        b.dropped.values, extra(fw_b, b, rules_b)))

    # C. with false-positive controls selected on validation (tune_cic.py)
    sel = json.load(open(f"{OUT_DIR}/selected_adaptive_config.json"))["config"]
    cfg = FirewallConfig(block_threshold=block_th,
                         monitor_threshold=rate_th,
                         min_block_threshold=rate_th, **sel)
    fw, c = run_firewall(s, cfg, NftablesBackend())
    rules = pd.DataFrame([r.__dict__ for r in fw.rule_history])
    rows.append(metrics("C. Adaptive firewall + FP controls", y,
                        c.dropped.values, extra(fw, c, rules)))
    comp = pd.DataFrame(rows)
    comp.insert(0, "Split", split_name)

    per_class = pd.DataFrame({
        "Class": s.attack_type,
        "A. Per-flow": per_flow_drop,
        "B. Adaptive": b.dropped.values,
        "C. Adaptive + FP controls": c.dropped.values,
    }).groupby("Class").agg(Flows=("A. Per-flow", "size"),
                            **{k: (k, "mean") for k in
                               ["A. Per-flow", "B. Adaptive",
                                "C. Adaptive + FP controls"]}).reset_index()
    per_class.insert(0, "Split", split_name)

    fp = c[(c.label == 0) & (c.dropped == 1)]
    nat = ~fp.src_ip.str.startswith("10.")
    fp_breakdown = {
        "split": split_name,
        "total_false_drops": int(len(fp)),
        "benign_from_shared_attacker_ip": int(nat.sum()),
        "direct_model_false_alarm": int(((~nat) & (fp.action == "BLOCK")).sum()),
        "collateral_during_host_ban": int(((~nat) & (fp.action == "DROP_BY_RULE")).sum()),
    }
    return comp, per_class, fp_breakdown, c, rules, fw


def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    os.makedirs(PLOT_DIR, exist_ok=True)
    with open("results/selected_firewall_policy.json") as f:
        policy = json.load(f)
    print("Thresholds (selected on validation):", policy["policy"])

    comps, classes, fps = [], [], []
    for split, path in [("validation", "results/risk_assessment_validation.csv"),
                        ("test", "results/risk_assessment_test_v2.csv")]:
        comp, per_class, fpb, c, rules, fw = evaluate(split, path, policy)
        comps.append(comp); classes.append(per_class); fps.append(fpb)
        if split == "test":
            c.to_csv(f"{OUT_DIR}/firewall_decisions_test.csv", index=False)
            rules.to_csv(f"{OUT_DIR}/installed_rules_test.csv", index=False)
            test_comp, test_cls, test_c = comp, per_class, c

    comp = pd.concat(comps); cls = pd.concat(classes)
    comp.to_csv(f"{OUT_DIR}/firewall_comparison.csv", index=False)
    cls.to_csv(f"{OUT_DIR}/block_rate_by_class.csv", index=False)
    with open(f"{OUT_DIR}/false_positive_breakdown.json", "w") as f:
        json.dump(fps, f, indent=2)

    plot(test_comp, test_cls)

    pd.set_option("display.width", 220); pd.set_option("display.max_columns", 20)
    print("\n=== Comparison ===")
    print(comp.round(4).to_string(index=False))
    print("\n=== Test block rate by class ===")
    print(test_cls.round(4).to_string(index=False))
    print("\n=== False-drop breakdown ===")
    print(json.dumps(fps, indent=1))
    print("\n=== Test actions (adaptive) ===")
    print(test_c.action.value_counts().to_string())


def plot(comp, cls):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    colors = ["#4c72b0", "#c9c9c9", "#dd8452"]
    labels = ["Per-flow policy", "Adaptive (no FP controls)", "Adaptive + FP controls"]
    mets = ["Precision", "Recall (attacks blocked)", "F1", "FPR (benign blocked)"]
    x = np.arange(len(mets))
    fig, ax = plt.subplots(figsize=(9, 4.5))
    for i in range(3):
        vals = comp.iloc[i][mets].values.astype(float)
        b = ax.bar(x + (i - 1) * 0.27, vals, 0.27, label=labels[i], color=colors[i])
        ax.bar_label(b, fmt="%.3f", fontsize=7)
    ax.set_xticks(x); ax.set_xticklabels(["Precision", "Recall", "F1", "FPR"])
    ax.set_ylim(0, 1.1); ax.legend(frameon=False)
    ax.set_title("CSE-CIC-IDS2018 held-out test: per-flow vs adaptive firewall")
    ax.spines[["top", "right"]].set_visible(False)
    fig.tight_layout(); fig.savefig(f"{PLOT_DIR}/firewall_comparison.png", dpi=150); plt.close(fig)

    c = cls.sort_values("Flows", ascending=True)
    fig, ax = plt.subplots(figsize=(8, 6))
    yy = np.arange(len(c))
    ax.barh(yy - 0.2, c["A. Per-flow"], 0.4, label=labels[0], color=colors[0])
    ax.barh(yy + 0.2, c["C. Adaptive + FP controls"], 0.4, label=labels[2], color=colors[2])
    ax.set_yticks(yy); ax.set_yticklabels([f"{a} (n={n})" for a, n in zip(c.Class, c.Flows)], fontsize=8)
    ax.set_xlabel("Fraction of flows dropped"); ax.legend(frameon=False, loc="lower right")
    ax.set_title("Block rate by class (test)")
    ax.spines[["top", "right"]].set_visible(False)
    fig.tight_layout(); fig.savefig(f"{PLOT_DIR}/block_rate_by_class.png", dpi=150); plt.close(fig)


if __name__ == "__main__":
    main()
