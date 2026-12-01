"""
Select false-positive controls for the adaptive firewall on VALIDATION data.

Rule decided before looking at results:
    keep FPR <= the teammate's per-flow policy FPR on validation,
    then maximise attack recall (tie-break: lower FPR).

The chosen config is written to results/firewall_cic/selected_adaptive_config.json
and evaluated once on the test split by simulate_cic.py.

Run:  python -m src.firewall.tune_cic
"""

import itertools
import json
import os

import numpy as np
import pandas as pd

from src.firewall.engine import FirewallConfig, NftablesBackend
from src.firewall.simulate import run_firewall
from src.firewall.simulate_cic import load_stream

OUT = "results/firewall_cic"

GRID = {
    "ban_min_reputation": [0.0, 0.5, 0.7, 0.85],
    "ban_exempt_below": [None, 0.02, 0.05, 0.10, 0.25],
    "first_alert_rate_limit_below": [None, 0.90, 0.95],
    "base_block_ttl": [60.0, 30.0],
}


def score(y, dropped, limited):
    tp = ((dropped == 1) & (y == 1)).sum(); fn = ((dropped == 0) & (y == 1)).sum()
    fp = ((dropped == 1) & (y == 0)).sum(); tn = ((dropped == 0) & (y == 0)).sum()
    return {
        "recall": tp / (tp + fn), "fpr": fp / (fp + tn),
        "precision": tp / (tp + fp) if tp + fp else 0.0,
        "benign_disruption": ((dropped | limited) & (y == 0)).sum() / (y == 0).sum(),
    }


def main():
    os.makedirs(OUT, exist_ok=True)
    policy = json.load(open("results/selected_firewall_policy.json"))
    block_th = policy["block_threshold"] / 100.0
    rate_th = policy["rate_limit_threshold"] / 100.0
    s = load_stream("results/risk_assessment_validation.csv")
    y = s.label.values

    base = (s.flow_risk.values >= block_th).astype(int)
    fpr_budget = ((base == 1) & (y == 0)).sum() / (y == 0).sum()
    print(f"Validation per-flow baseline FPR = {fpr_budget:.4f} (budget)")

    rows = []
    keys = list(GRID)
    for vals in itertools.product(*GRID.values()):
        params = dict(zip(keys, vals))
        cfg = FirewallConfig(block_threshold=block_th, monitor_threshold=rate_th,
                             min_block_threshold=rate_th, **params)
        _, c = run_firewall(s, cfg, NftablesBackend())
        limited = (c.action == "RATE_LIMIT").astype(int).values
        rows.append({**params, **score(y, c.dropped.values, limited)})

    r = pd.DataFrame(rows)
    r.to_csv(f"{OUT}/tuning_validation_grid.csv", index=False)
    ok = r[r.fpr <= fpr_budget]
    best = ok.sort_values(["recall", "fpr"], ascending=[False, True]).iloc[0]
    print("\nTop configs within FPR budget:")
    print(ok.sort_values(["recall", "fpr"], ascending=[False, True]).head(8).round(4).to_string(index=False))

    cfg = {k: (None if pd.isna(best[k]) else float(best[k])) for k in keys}
    with open(f"{OUT}/selected_adaptive_config.json", "w") as f:
        json.dump({"selected_on": "validation", "fpr_budget": float(fpr_budget),
                   "config": cfg,
                   "validation": {m: float(best[m]) for m in
                                  ["recall", "fpr", "precision", "benign_disruption"]}},
                  f, indent=2)
    print("\nSelected:", cfg)


if __name__ == "__main__":
    main()
