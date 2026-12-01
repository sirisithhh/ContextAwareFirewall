
"""Final evaluation of the validation-selected firewall policy.

Uses the selected thresholds without retuning them on test data.
This script simulates firewall actions; it does not modify a real firewall.
"""

from pathlib import Path
import csv
import json

import numpy as np

ROOT = Path(__file__).resolve().parent
RESULTS = ROOT / "results"

POLICY_FILE = RESULTS / "selected_firewall_policy.json"
TEST_FILE = RESULTS / "risk_assessment_test_v2.csv"

OUTPUT_CSV = RESULTS / "final_test_policy_evaluation.csv"
OUTPUT_JSON = RESULTS / "final_test_policy_evaluation.json"


def main():
    if not POLICY_FILE.exists():
        raise FileNotFoundError(
            f"Selected policy not found: {POLICY_FILE}"
        )

    if not TEST_FILE.exists():
        raise FileNotFoundError(
            f"Test risk report not found: {TEST_FILE}\n"
            "Run python risk_engine.py first."
        )

    with POLICY_FILE.open("r", encoding="utf-8") as file:
        policy = json.load(file)

    monitor = float(policy["monitor_threshold"])
    rate_limit = float(policy["rate_limit_threshold"])
    block = float(policy["block_threshold"])

    if not (0 <= monitor < rate_limit < block <= 100):
        raise ValueError("The selected policy has invalid thresholds.")

    with TEST_FILE.open(
        "r", newline="", encoding="utf-8-sig"
    ) as file:
        reader = csv.DictReader(file)
        required = {"true_label", "risk_score"}
        missing = required - set(reader.fieldnames or [])

        if missing:
            raise ValueError(
                f"Test report is missing columns: {sorted(missing)}"
            )

        rows = list(reader)

    if not rows:
        raise ValueError("The test report contains no records.")

    labels = []
    scores = []

    for row in rows:
        labels.append(row["true_label"].strip())
        scores.append(float(row["risk_score"]))

    labels = np.asarray(labels, dtype=str)
    scores = np.asarray(scores, dtype=float)

    if not np.all(np.isfinite(scores)):
        raise ValueError("Test data contains invalid risk scores.")

    # Apply the selected thresholds without modifying them.
    actions = np.full(len(scores), "BLOCK", dtype="<U10")
    actions[scores < block] = "RATE_LIMIT"
    actions[scores < rate_limit] = "MONITOR"
    actions[scores < monitor] = "ALLOW"

    is_attack = np.array([
        label.strip().lower() != "benign"
        for label in labels
    ])
    is_benign = ~is_attack

    blocked = actions == "BLOCK"
    rate_limited = actions == "RATE_LIMIT"
    disrupted = blocked | rate_limited

    attack_count = int(is_attack.sum())
    benign_count = int(is_benign.sum())

    def pct(count, total):
        return round(100.0 * count / total, 3) if total else 0.0

    attack_blocked = int(np.sum(is_attack & blocked))
    attack_contained = int(
        np.sum(is_attack & (blocked | rate_limited))
    )
    benign_blocked = int(np.sum(is_benign & blocked))
    benign_disrupted = int(np.sum(is_benign & disrupted))

    action_counts = {
        name: int(np.sum(actions == name))
        for name in ("ALLOW", "MONITOR", "RATE_LIMIT", "BLOCK")
    }

    metrics = {
        "evaluation_split": "held-out test",
        "policy_source": "selected using validation data only",
        "thresholds": {
            "monitor": monitor,
            "rate_limit": rate_limit,
            "block": block,
        },
        "total_flows": int(len(scores)),
        "attack_flows": attack_count,
        "benign_flows": benign_count,
        "attack_blocking_percent": pct(
            attack_blocked, attack_count
        ),
        "attack_containment_percent": pct(
            attack_contained, attack_count
        ),
        "benign_false_block_percent": pct(
            benign_blocked, benign_count
        ),
        "benign_disruption_percent": pct(
            benign_disrupted, benign_count
        ),
        "action_counts": action_counts,
        "note": (
            "Thresholds were selected using validation data and were "
            "not tuned on the test split. Actions are simulated; no "
            "real firewall was changed."
        ),
    }

    # Save individual test-flow decisions.
    with OUTPUT_CSV.open(
        "w", newline="", encoding="utf-8"
    ) as file:
        writer = csv.writer(file)
        writer.writerow([
            "true_label", "risk_score", "selected_firewall_action"
        ])

        for label, score, action in zip(labels, scores, actions):
            writer.writerow([
                label, round(float(score), 3), action
            ])

    OUTPUT_JSON.write_text(
        json.dumps(metrics, indent=2), encoding="utf-8"
    )

    print("\n" + "=" * 60)
    print("FINAL HELD-OUT TEST EVALUATION")
    print("=" * 60)
    print(f"Test flows: {len(scores):,}")
    print(
        f"Selected thresholds: monitor={monitor:g}, "
        f"rate-limit={rate_limit:g}, block={block:g}"
    )
    print(f"Attack blocking: {metrics['attack_blocking_percent']:.2f}%")
    print(
        f"Attack containment: "
        f"{metrics['attack_containment_percent']:.2f}%"
    )
    print(
        f"Benign false-block rate: "
        f"{metrics['benign_false_block_percent']:.2f}%"
    )
    print(
        f"Benign disruption rate: "
        f"{metrics['benign_disruption_percent']:.2f}%"
    )
    print(f"Action counts: {action_counts}")
    print(f"\nCSV report: {OUTPUT_CSV}")
    print(f"JSON report: {OUTPUT_JSON}")
    print("\nEvaluation complete. No real firewall was changed.")


if __name__ == "__main__":
    main()
