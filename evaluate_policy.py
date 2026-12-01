
"""Evaluate simulated firewall policies using validation data only.

Selects risk thresholds on validation data. The held-out test set must
remain untouched until a policy has been selected.
"""

from pathlib import Path
import csv
import json
import math

import numpy as np

ROOT = Path(__file__).resolve().parent
RESULTS = ROOT / "results"

INPUT_CSV = RESULTS / "risk_assessment_validation.csv"
OUTPUT_CSV = RESULTS / "policy_comparison_validation.csv"
OUTPUT_JSON = RESULTS / "policy_comparison_validation.json"
SELECTED_JSON = RESULTS / "selected_firewall_policy.json"

TARGET_ATTACK_CONTAINMENT = 95.0
MAX_BENIGN_FALSE_BLOCK = 5.0


def load_validation_data(path):
    if not path.exists():
        raise FileNotFoundError(
            f"File not found: {path}\n"
            "Run python risk_engine.py first."
        )

    rows = []

    with path.open("r", newline="", encoding="utf-8-sig") as file:
        reader = csv.DictReader(file)

        required = {"true_label", "risk_score"}
        missing = required - set(reader.fieldnames or [])

        if missing:
            raise ValueError(
                f"Missing required columns: {sorted(missing)}"
            )

        for row in reader:
            try:
                score = float(row["risk_score"])
            except (ValueError, TypeError):
                continue

            if math.isfinite(score):
                rows.append((row["true_label"].strip(), score))

    if not rows:
        raise ValueError("No usable validation rows found.")

    return rows


def evaluate_policy(
    rows, monitor_threshold, rate_limit_threshold,
    block_threshold, name, policy_type="grid_search"
):
    if not (
        0 <= monitor_threshold
        < rate_limit_threshold
        < block_threshold <= 100
    ):
        raise ValueError("Invalid policy thresholds.")

    labels = np.array([row[0] for row in rows], dtype=str)
    scores = np.array([row[1] for row in rows], dtype=float)

    actions = np.full(len(scores), "BLOCK", dtype="<U10")
    actions[scores < block_threshold] = "RATE_LIMIT"
    actions[scores < rate_limit_threshold] = "MONITOR"
    actions[scores < monitor_threshold] = "ALLOW"

    attack = np.array([
        label.strip().lower() != "benign" for label in labels
    ])
    benign = ~attack

    blocked = actions == "BLOCK"
    rate_limited = actions == "RATE_LIMIT"
    disrupted = blocked | rate_limited

    attack_count = int(attack.sum())
    benign_count = int(benign.sum())

    def percentage(count, total):
        return round(100.0 * count / total, 3) if total else 0.0

    attack_blocking = percentage(
        int(np.sum(attack & blocked)), attack_count
    )
    attack_containment = percentage(
        int(np.sum(attack & (blocked | rate_limited))),
        attack_count
    )
    benign_false_block = percentage(
        int(np.sum(benign & blocked)), benign_count
    )
    benign_disruption = percentage(
        int(np.sum(benign & disrupted)), benign_count
    )

    return {
        "policy": name,
        "policy_type": policy_type,
        "monitor_threshold": monitor_threshold,
        "rate_limit_threshold": rate_limit_threshold,
        "block_threshold": block_threshold,
        "total_flows": len(rows),
        "attack_blocking_percent": attack_blocking,
        "attack_containment_percent": attack_containment,
        "benign_false_block_percent": benign_false_block,
        "benign_disruption_percent": benign_disruption,
        "action_counts": {
            "ALLOW": int(np.sum(actions == "ALLOW")),
            "MONITOR": int(np.sum(actions == "MONITOR")),
            "RATE_LIMIT": int(np.sum(rate_limited)),
            "BLOCK": int(np.sum(blocked)),
        },
    }


def main():
    print("=" * 60)
    print("CONTEXT-AWARE ADAPTIVE FIREWALL")
    print("VALIDATION-ONLY POLICY EVALUATION")
    print("=" * 60)

    rows = load_validation_data(INPUT_CSV)
    print(f"\nValidation flows: {len(rows):,}")
    print(f"Input file: {INPUT_CSV}")

    # Evaluate three reference policies on validation data.
    named_policies = [
        ("Conservative Blocking", 25, 50, 90),
        ("Balanced", 30, 60, 80),
        ("Current Policy", 25, 50, 75),
    ]

    results = []

    for name, monitor, rate_limit, block in named_policies:
        result = evaluate_policy(
            rows, monitor, rate_limit, block, name, "named"
        )
        results.append(result)

        print(f"\nPOLICY: {name}")
        print(
            f"Thresholds: monitor={monitor}, "
            f"rate-limit={rate_limit}, block={block}"
        )
        print(
            f"Attack blocking: "
            f"{result['attack_blocking_percent']:.2f}%"
        )
        print(
            f"Attack containment: "
            f"{result['attack_containment_percent']:.2f}%"
        )
        print(
            f"Benign false-block: "
            f"{result['benign_false_block_percent']:.2f}%"
        )
        print(
            f"Benign disruption: "
            f"{result['benign_disruption_percent']:.2f}%"
        )
        print(f"Actions: {result['action_counts']}")

    # Search thresholds using validation data only.
    candidates = []

    for rate_limit in range(2, 100):
        monitor = min(25, rate_limit - 1)

        for block in range(rate_limit + 1, 101):
            candidate = evaluate_policy(
                rows,
                monitor,
                rate_limit,
                block,
                f"monitor={monitor},rate={rate_limit},block={block}",
            )
            candidates.append(candidate)

    eligible = [
        item for item in candidates
        if item["attack_containment_percent"]
        >= TARGET_ATTACK_CONTAINMENT
        and item["benign_false_block_percent"]
        <= MAX_BENIGN_FALSE_BLOCK
    ]

    if eligible:
        # First reduce benign disruption, then prefer stronger blocking.
        selected = min(
            eligible,
            key=lambda item: (
                item["benign_disruption_percent"],
                -item["attack_blocking_percent"],
                item["benign_false_block_percent"],
                -item["attack_containment_percent"],
            ),
        )
        selection_status = "meets_both_targets"

    else:
        # If both targets cannot be met, make the trade-off explicit.
        low_false_block = [
            item for item in candidates
            if item["benign_false_block_percent"]
            <= MAX_BENIGN_FALSE_BLOCK
        ]

        if low_false_block:
            selected = max(
                low_false_block,
                key=lambda item: (
                    item["attack_containment_percent"],
                    item["attack_blocking_percent"],
                    -item["benign_disruption_percent"],
                ),
            )
            selection_status = (
                "no_candidate_met_both_targets;"
                "best_containment_under_false_block_target"
            )
        else:
            selected = min(
                candidates,
                key=lambda item: (
                    item["benign_false_block_percent"],
                    -item["attack_containment_percent"],
                    -item["attack_blocking_percent"],
                ),
            )
            selection_status = "no_candidate_met_both_targets;best_effort"

    selected = dict(selected)
    selected["selection_status"] = selection_status
    selected["target_attack_containment_percent"] = (
        TARGET_ATTACK_CONTAINMENT
    )
    selected["maximum_benign_false_block_percent"] = (
        MAX_BENIGN_FALSE_BLOCK
    )
    selected["selection_basis"] = (
        "Validation data only. Do not tune thresholds on test results."
    )

    # Flatten rows for CSV output.
    output_rows = []

    for item in results + [selected]:
        counts = item["action_counts"]

        output_rows.append({
            "policy": item["policy"],
            "policy_type": item["policy_type"],
            "monitor_threshold": item["monitor_threshold"],
            "rate_limit_threshold": item["rate_limit_threshold"],
            "block_threshold": item["block_threshold"],
            "total_flows": item["total_flows"],
            "attack_blocking_percent": item[
                "attack_blocking_percent"
            ],
            "attack_containment_percent": item[
                "attack_containment_percent"
            ],
            "benign_false_block_percent": item[
                "benign_false_block_percent"
            ],
            "benign_disruption_percent": item[
                "benign_disruption_percent"
            ],
            "allow_count": counts["ALLOW"],
            "monitor_count": counts["MONITOR"],
            "rate_limit_count": counts["RATE_LIMIT"],
            "block_count": counts["BLOCK"],
            "selection_status": item.get("selection_status", ""),
        })

    # New filenames avoid overwriting the old, possibly locked CSV.
    with OUTPUT_CSV.open(
        "w", newline="", encoding="utf-8"
    ) as file:
        writer = csv.DictWriter(
            file, fieldnames=list(output_rows[0].keys())
        )
        writer.writeheader()
        writer.writerows(output_rows)

    output = {
        "data_split": "validation",
        "target_attack_containment_percent": (
            TARGET_ATTACK_CONTAINMENT
        ),
        "maximum_benign_false_block_percent": (
            MAX_BENIGN_FALSE_BLOCK
        ),
        "selection_status": selection_status,
        "named_policy_results": results,
        "selected_policy": selected,
        "note": (
            "Threshold selection used validation data only. "
            "Test data was not used to select thresholds. "
            "All firewall actions are simulated."
        ),
    }

    OUTPUT_JSON.write_text(
        json.dumps(output, indent=2), encoding="utf-8"
    )
    SELECTED_JSON.write_text(
        json.dumps(selected, indent=2), encoding="utf-8"
    )

    print("\n" + "=" * 60)
    print("VALIDATION POLICY SELECTION")
    print("=" * 60)
    print(f"Selection status: {selection_status}")
    print(
        f"Selected thresholds: monitor="
        f"{selected['monitor_threshold']}, rate-limit="
        f"{selected['rate_limit_threshold']}, block="
        f"{selected['block_threshold']}"
    )
    print(
        f"Attack blocking: "
        f"{selected['attack_blocking_percent']:.2f}%"
    )
    print(
        f"Attack containment: "
        f"{selected['attack_containment_percent']:.2f}%"
    )
    print(
        f"Benign false-block: "
        f"{selected['benign_false_block_percent']:.2f}%"
    )
    print(
        f"Benign disruption: "
        f"{selected['benign_disruption_percent']:.2f}%"
    )
    print(f"Action counts: {selected['action_counts']}")

    print(f"\nCSV: {OUTPUT_CSV}")
    print(f"JSON: {OUTPUT_JSON}")
    print(f"Selected policy: {SELECTED_JSON}")
    print("\nNo real firewall was changed.")


if __name__ == "__main__":
    main()
