"""
Visualization script for the Context-Aware Adaptive Firewall project.

Creates:
1. Baseline vs context-aware DNN comparison
2. Validation firewall policy comparison
3. Final held-out test metrics
4. Simulated firewall action counts
5. Actual test risk-score distribution

Graphs are displayed on screen and saved in the results folder.
"""

from pathlib import Path
import csv
import matplotlib.pyplot as plt
import numpy as np

# --------------------------------------------------
# PATHS
# --------------------------------------------------

ROOT = Path(__file__).resolve().parent
RESULTS = ROOT / "results"
RESULTS.mkdir(parents=True, exist_ok=True)

# --------------------------------------------------
# PROJECT RESULTS
# --------------------------------------------------

# Model comparison results
models = ["Baseline DNN", "Context-aware DNN"]

accuracy = [93.21, 93.12]
macro_precision = [73.76, 78.53]
macro_recall = [86.02, 83.58]
macro_f1 = [77.02, 78.63]

# Validation policy results
policies = [
    "Conservative",
    "Balanced",
    "Current",
    "Selected"
]

attack_containment = [98.86, 95.02, 98.86, 95.02]
benign_false_block = [1.17, 4.33, 7.46, 4.75]
benign_disruption = [45.79, 23.33, 45.79, 23.33]

# Final held-out test results
test_metrics = [
    "Attack blocking",
    "Attack containment",
    "Benign false-block",
    "Benign disruption"
]

test_values = [89.64, 95.16, 4.72, 22.88]

# Final test action counts
actions = ["ALLOW", "MONITOR", "RATE_LIMIT", "BLOCK"]
action_counts = [1829, 2733, 2413, 27551]


# --------------------------------------------------
# GRAPH 1: MODEL PERFORMANCE COMPARISON
# --------------------------------------------------

def plot_model_comparison():
    metric_names = [
        "Accuracy",
        "Macro Precision",
        "Macro Recall",
        "Macro F1"
    ]

    baseline = [
        accuracy[0],
        macro_precision[0],
        macro_recall[0],
        macro_f1[0]
    ]

    context = [
        accuracy[1],
        macro_precision[1],
        macro_recall[1],
        macro_f1[1]
    ]

    x = np.arange(len(metric_names))
    width = 0.35

    fig, ax = plt.subplots(figsize=(10, 6))

    bars1 = ax.bar(
        x - width / 2,
        baseline,
        width,
        label="Baseline DNN"
    )

    bars2 = ax.bar(
        x + width / 2,
        context,
        width,
        label="Context-aware DNN"
    )

    ax.set_title(
        "Baseline DNN vs Context-aware DNN",
        fontsize=15
    )
    ax.set_ylabel("Score (%)")
    ax.set_xlabel("Evaluation Metrics")
    ax.set_xticks(x)
    ax.set_xticklabels(metric_names)
    ax.set_ylim(0, 105)
    ax.legend()
    ax.grid(axis="y", alpha=0.3)

    ax.bar_label(bars1, fmt="%.2f", padding=3, fontsize=8)
    ax.bar_label(bars2, fmt="%.2f", padding=3, fontsize=8)

    fig.tight_layout()
    fig.savefig(
        RESULTS / "graph1_model_comparison.png",
        dpi=300,
        bbox_inches="tight"
    )


# --------------------------------------------------
# GRAPH 2: FIREWALL POLICY COMPARISON
# --------------------------------------------------

def plot_policy_comparison():
    x = np.arange(len(policies))
    width = 0.24

    fig, ax = plt.subplots(figsize=(11, 6))

    bars1 = ax.bar(
        x - width,
        attack_containment,
        width,
        label="Attack Containment (%)"
    )

    bars2 = ax.bar(
        x,
        benign_false_block,
        width,
        label="Benign False-block (%)"
    )

    bars3 = ax.bar(
        x + width,
        benign_disruption,
        width,
        label="Benign Disruption (%)"
    )

    ax.set_title(
        "Firewall Policy Comparison on Validation Data",
        fontsize=15
    )
    ax.set_ylabel("Percentage (%)")
    ax.set_xlabel("Firewall Policy")
    ax.set_xticks(x)
    ax.set_xticklabels(policies)
    ax.set_ylim(0, 110)
    ax.legend()
    ax.grid(axis="y", alpha=0.3)

    ax.bar_label(bars1, fmt="%.1f", padding=2, fontsize=7)
    ax.bar_label(bars2, fmt="%.1f", padding=2, fontsize=7)
    ax.bar_label(bars3, fmt="%.1f", padding=2, fontsize=7)

    fig.tight_layout()
    fig.savefig(
        RESULTS / "graph2_policy_comparison.png",
        dpi=300,
        bbox_inches="tight"
    )


# --------------------------------------------------
# GRAPH 3: FINAL TEST METRICS
# --------------------------------------------------

def plot_final_test_metrics():
    fig, ax = plt.subplots(figsize=(10, 6))

    bars = ax.bar(test_metrics, test_values)

    ax.set_title(
        "Final Held-out Test Evaluation",
        fontsize=15
    )
    ax.set_ylabel("Percentage (%)")
    ax.set_ylim(0, 105)
    ax.grid(axis="y", alpha=0.3)

    ax.bar_label(
        bars,
        labels=[f"{value:.2f}%" for value in test_values],
        padding=4
    )

    plt.xticks(rotation=15, ha="right")
    fig.tight_layout()
    fig.savefig(
        RESULTS / "graph3_final_test_metrics.png",
        dpi=300,
        bbox_inches="tight"
    )


# --------------------------------------------------
# GRAPH 4: FIREWALL ACTION COUNTS
# --------------------------------------------------

def plot_action_counts():
    fig, ax = plt.subplots(figsize=(9, 6))

    bars = ax.bar(actions, action_counts)

    ax.set_title(
        "Simulated Firewall Action Counts on Test Data",
        fontsize=15
    )
    ax.set_xlabel("Firewall Action")
    ax.set_ylabel("Number of Flows")
    ax.grid(axis="y", alpha=0.3)

    ax.bar_label(
        bars,
        labels=[f"{count:,}" for count in action_counts],
        padding=4
    )

    fig.tight_layout()
    fig.savefig(
        RESULTS / "graph4_action_counts.png",
        dpi=300,
        bbox_inches="tight"
    )


# --------------------------------------------------
# GRAPH 5: ACTUAL TEST RISK-SCORE DISTRIBUTION
# --------------------------------------------------

def plot_risk_distribution():
    risk_file = RESULTS / "risk_assessment_test_v2.csv"

    if not risk_file.exists():
        print(
            "\nSkipping risk distribution: "
            "risk_assessment_test_v2.csv was not found."
        )
        return

    risk_scores = []

    with risk_file.open(
        "r",
        newline="",
        encoding="utf-8-sig"
    ) as file:
        reader = csv.DictReader(file)

        if "risk_score" not in (reader.fieldnames or []):
            print("Skipping risk graph: risk_score column missing.")
            return

        for row in reader:
            try:
                risk_scores.append(float(row["risk_score"]))
            except (ValueError, TypeError):
                continue

    if not risk_scores:
        print("Skipping risk graph: no valid risk scores found.")
        return

    fig, ax = plt.subplots(figsize=(10, 6))

    ax.hist(
        risk_scores,
        bins=30,
        edgecolor="black",
        alpha=0.8
    )

    ax.set_title(
        "Risk Score Distribution on Held-out Test Data",
        fontsize=15
    )
    ax.set_xlabel("Risk Score (0-100)")
    ax.set_ylabel("Number of Flows")
    ax.grid(axis="y", alpha=0.3)

    fig.tight_layout()
    fig.savefig(
        RESULTS / "graph5_risk_distribution.png",
        dpi=300,
        bbox_inches="tight"
    )


# --------------------------------------------------
# MAIN
# --------------------------------------------------

def main():
    print("=" * 55)
    print("FIREWALL PROJECT RESULT VISUALIZATION")
    print("=" * 55)

    plot_model_comparison()
    print("Graph 1 created: Model comparison")

    plot_policy_comparison()
    print("Graph 2 created: Policy comparison")

    plot_final_test_metrics()
    print("Graph 3 created: Final test metrics")

    plot_action_counts()
    print("Graph 4 created: Action counts")

    plot_risk_distribution()
    print("Graph 5 created if the risk CSV was available.")

    print(f"\nGraphs saved in: {RESULTS}")
    print("Opening graph windows...")

    plt.show()


if __name__ == "__main__":
    main()