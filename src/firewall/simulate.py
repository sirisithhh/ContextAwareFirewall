"""
Replay the NSL-KDD test set through the firewall and evaluate it.

NSL-KDD has no IP addresses, so each flow is assigned a simulated
source host (seeded, reproducible):

  * benign flows    -> 250 cloud tenant/client hosts in 10.0.0.0/16
  * attack flows    -> attacker pool per attack type in 203.0.113.0/24
                       and 198.51.100.0/24 (~1 host per 150 flows,
                       at least 1 host per attack type)
  * NAT/compromised -> 5% of benign flows are sent from attacker hosts,
                       so blocking an attacker can also drop legitimate
                       traffic (counted as false positives)

Flows are replayed in dataset order at 20 flows/second.

Three configurations are compared on the same stream:
  A. ML only           : block if DNN probability >= 0.5 (per flow)
  B. Context per-flow  : existing risk engine, block if risk >= 0.70
  C. Adaptive firewall : B + host reputation, adaptive thresholds,
                         TTL rules, escalation/quarantine (stateful)

Run from the project root:
    python -m src.firewall.simulate            # dry run (generates nft script)
    sudo python -m src.firewall.simulate --apply   # also pushes rules to nftables
"""

import argparse
import json
import os

import numpy as np
import pandas as pd

from src.context.risk_engine import calculate_context_risk
from src.firewall.engine import (ContextAwareFirewall, FirewallConfig,
                                 NftablesBackend)

SEED = 42
FLOWS_PER_SECOND = 20.0

OUT_DIR = "results/firewall"
LOG_DIR = "logs/firewall"
PLOT_DIR = "plots/firewall"

CATEGORY = {
    # DoS
    "neptune": "DoS", "smurf": "DoS", "back": "DoS", "teardrop": "DoS",
    "pod": "DoS", "land": "DoS", "apache2": "DoS", "processtable": "DoS",
    "mailbomb": "DoS", "udpstorm": "DoS",
    # Probe
    "satan": "Probe", "ipsweep": "Probe", "nmap": "Probe", "portsweep": "Probe",
    "mscan": "Probe", "saint": "Probe",
    # R2L
    "guess_passwd": "R2L", "ftp_write": "R2L", "imap": "R2L", "phf": "R2L",
    "multihop": "R2L", "warezmaster": "R2L", "warezclient": "R2L", "spy": "R2L",
    "xlock": "R2L", "xsnoop": "R2L", "snmpguess": "R2L", "snmpgetattack": "R2L",
    "httptunnel": "R2L", "sendmail": "R2L", "named": "R2L", "worm": "R2L",
    # U2R
    "buffer_overflow": "U2R", "loadmodule": "U2R", "rootkit": "U2R",
    "perl": "U2R", "sqlattack": "U2R", "xterm": "U2R", "ps": "U2R",
}


def load_stream():
    raw = pd.read_csv("data/raw/KDDTest+.txt", header=None)
    attack_type = raw[41].values
    y = np.load("data/processed/y_test.npy").astype(int)
    ml_prob = np.load("results/evaluation/dnn_probabilities.npy").ravel()
    context = pd.read_csv("results/context/test_context_features.csv")
    flow_risk = calculate_context_risk(context, ml_prob).values

    rng = np.random.default_rng(SEED)
    n = len(y)
    ips = np.empty(n, dtype=object)

    benign_hosts = [f"10.0.{i // 250}.{i % 250 + 1}" for i in range(250)]
    attacker_pool = [f"203.0.113.{i}" for i in range(1, 255)] + \
                    [f"198.51.100.{i}" for i in range(1, 255)]
    pool_iter = iter(attacker_pool)
    hosts_by_type = {}
    for atype, cnt in pd.Series(attack_type[y == 1]).value_counts().items():
        k = max(1, int(np.ceil(cnt / 150)))
        hosts_by_type[atype] = [next(pool_iter) for _ in range(k)]
    all_attackers = [h for hs in hosts_by_type.values() for h in hs]

    for i in range(n):
        if y[i] == 1:
            ips[i] = rng.choice(hosts_by_type[attack_type[i]])
        elif rng.random() < 0.05:
            ips[i] = rng.choice(all_attackers)
        else:
            ips[i] = rng.choice(benign_hosts)

    category = np.array([CATEGORY.get(a, "Normal" if a == "normal" else "Other")
                         for a in attack_type])

    return pd.DataFrame({
        "t": np.arange(n) / FLOWS_PER_SECOND,
        "src_ip": ips,
        "attack_type": attack_type,
        "category": category,
        "label": y,
        "ml_probability": ml_prob,
        "flow_risk": flow_risk,
    })


def metrics(name, y, dropped, extra=None):
    tp = int(((dropped == 1) & (y == 1)).sum())
    fp = int(((dropped == 1) & (y == 0)).sum())
    fn = int(((dropped == 0) & (y == 1)).sum())
    tn = int(((dropped == 0) & (y == 0)).sum())
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
    row = {
        "Configuration": name,
        "Accuracy": (tp + tn) / len(y),
        "Precision": prec,
        "Recall (attacks blocked)": rec,
        "F1": f1,
        "FPR (benign blocked)": fp / (fp + tn) if fp + tn else 0.0,
        "TP": tp, "FP": fp, "FN": fn, "TN": tn,
    }
    if extra:
        row.update(extra)
    return row


def run_firewall(stream, config, backend):
    fw = ContextAwareFirewall(config, backend)
    actions, risks, thresholds, rule_ids, latency = [], [], [], [], []
    for t, ip, r in zip(stream.t.values, stream.src_ip.values,
                        stream.flow_risk.values):
        d = fw.inspect(ip, t, float(r))
        actions.append(d.action)
        risks.append(d.risk)
        thresholds.append(d.threshold)
        rule_ids.append(d.rule_id)
        latency.append(d.latency_us)
    out = stream.copy()
    out["action"] = actions
    out["fw_risk"] = risks
    out["threshold"] = thresholds
    out["rule_id"] = rule_ids
    out["latency_us"] = latency
    out["dropped"] = out.action.isin(["BLOCK", "DROP_BY_RULE"]).astype(int)
    return fw, out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--apply", action="store_true",
                    help="push rules to the kernel with nft (requires root)")
    args = ap.parse_args()

    for d in (OUT_DIR, LOG_DIR, PLOT_DIR):
        os.makedirs(d, exist_ok=True)

    print("[*] Loading test stream ...")
    s = load_stream()
    y = s.label.values
    print(f"    {len(s)} flows, {s.src_ip.nunique()} source hosts, "
          f"{y.sum()} attacks")

    rows = []

    # A. ML only
    ml_drop = (s.ml_probability.values >= 0.5).astype(int)
    rows.append(metrics("A. ML only (DNN >= 0.5)", y, ml_drop))

    # B. Context-aware per-flow (stateless)
    _, b = run_firewall(s, FirewallConfig(stateful=False), NftablesBackend())
    rows.append(metrics("B. Context-aware, per-flow", y, b.dropped.values))

    # C. Full adaptive stateful firewall
    backend = NftablesBackend(apply=args.apply)
    fw, c = run_firewall(s, FirewallConfig(), backend)
    rules = pd.DataFrame([r.__dict__ for r in fw.rule_history])
    extra = {
        "Rules installed": len(rules),
        "Hosts quarantined": int(sum(h.quarantined for h in fw.hosts.values())),
        "Mean decision latency (us)": float(c.latency_us.mean()),
        "P99 decision latency (us)": float(np.percentile(c.latency_us, 99)),
    }
    rows.append(metrics("C. Adaptive stateful firewall", y,
                        c.dropped.values, extra))

    comp = pd.DataFrame(rows)
    comp.to_csv(f"{OUT_DIR}/firewall_comparison.csv", index=False)

    # Per-category block rates
    cat_rows = []
    for cat in ["Normal", "DoS", "Probe", "R2L", "U2R"]:
        m = s.category.values == cat
        cat_rows.append({
            "Category": cat,
            "Flows": int(m.sum()),
            "A. ML only": ml_drop[m].mean(),
            "B. Context per-flow": b.dropped.values[m].mean(),
            "C. Adaptive firewall": c.dropped.values[m].mean(),
        })
    cats = pd.DataFrame(cat_rows)
    cats.to_csv(f"{OUT_DIR}/block_rate_by_category.csv", index=False)

    # Action distribution
    acts = c.action.value_counts().rename_axis("action").reset_index(name="flows")
    acts.to_csv(f"{OUT_DIR}/action_distribution.csv", index=False)

    # Rules, nft script, decision log
    rules.to_csv(f"{OUT_DIR}/installed_rules.csv", index=False)
    with open(f"{OUT_DIR}/ruleset.nft", "w") as f:
        f.write("#!/usr/sbin/nft -f\n# Generated by Context-Aware Adaptive Firewall\n")
        f.write(backend.ruleset_script())
    c.to_csv(f"{OUT_DIR}/firewall_decisions.csv", index=False)
    with open(f"{LOG_DIR}/adaptive_firewall_events.jsonl", "w") as f:
        for rec in c[c.action != "ALLOW"].head(5000).to_dict("records"):
            f.write(json.dumps(rec, default=str) + "\n")

    make_plots(comp, cats, c)

    pd.set_option("display.width", 200)
    pd.set_option("display.max_columns", 20)
    print("\n=== Firewall comparison ===")
    print(comp.round(4).to_string(index=False))
    print("\n=== Block rate by category ===")
    print(cats.round(4).to_string(index=False))
    print("\n=== Adaptive firewall actions ===")
    print(acts.to_string(index=False))
    print(f"\n[*] Outputs written to {OUT_DIR}/, {PLOT_DIR}/, {LOG_DIR}/")


def make_plots(comp, cats, c):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    colors = ["#8c8c8c", "#4c72b0", "#dd8452"]
    labels = ["ML only", "Context per-flow", "Adaptive firewall"]

    # 1. Headline metrics
    mets = ["Precision", "Recall (attacks blocked)", "F1", "FPR (benign blocked)"]
    x = np.arange(len(mets))
    fig, ax = plt.subplots(figsize=(9, 4.5))
    for i in range(3):
        vals = comp.loc[i, mets].values.astype(float)
        bars = ax.bar(x + (i - 1) * 0.27, vals, 0.27, label=labels[i], color=colors[i])
        ax.bar_label(bars, fmt="%.3f", fontsize=7)
    ax.set_xticks(x)
    ax.set_xticklabels(["Precision", "Recall", "F1", "FPR"])
    ax.set_ylim(0, 1.08)
    ax.set_title("Firewall effectiveness on NSL-KDD test stream")
    ax.legend(frameon=False)
    ax.spines[["top", "right"]].set_visible(False)
    fig.tight_layout()
    fig.savefig(f"{PLOT_DIR}/firewall_comparison.png", dpi=150)
    plt.close(fig)

    # 2. Per-category block rate
    fig, ax = plt.subplots(figsize=(9, 4.5))
    x = np.arange(len(cats))
    for i, col in enumerate(["A. ML only", "B. Context per-flow", "C. Adaptive firewall"]):
        ax.bar(x + (i - 1) * 0.27, cats[col], 0.27, label=labels[i], color=colors[i])
    ax.set_xticks(x)
    ax.set_xticklabels(cats.Category)
    ax.set_ylabel("Fraction of flows dropped")
    ax.set_title("Block rate by traffic category")
    ax.legend(frameon=False)
    ax.spines[["top", "right"]].set_visible(False)
    fig.tight_layout()
    fig.savefig(f"{PLOT_DIR}/block_rate_by_category.png", dpi=150)
    plt.close(fig)

    # 3. Active rules over time
    order = ["ALLOW", "MONITOR", "RATE_LIMIT", "BLOCK", "DROP_BY_RULE"]
    bins = (c.t // 60).astype(int)
    tl = pd.crosstab(bins, c.action).reindex(columns=order, fill_value=0)
    fig, ax = plt.subplots(figsize=(9, 4.5))
    tl.plot.area(ax=ax, color=["#55a868", "#ccb974", "#8172b2", "#c44e52", "#7f1d1d"],
                 linewidth=0)
    ax.set_xlabel("Simulated time (minutes)")
    ax.set_ylabel("Flows per minute")
    ax.set_title("Adaptive firewall decisions over time")
    ax.legend(frameon=False, loc="upper right", fontsize=8)
    ax.spines[["top", "right"]].set_visible(False)
    fig.tight_layout()
    fig.savefig(f"{PLOT_DIR}/decisions_over_time.png", dpi=150)
    plt.close(fig)


if __name__ == "__main__":
    main()
