import os
import pandas as pd
import matplotlib.pyplot as plt


INPUT_FILE = "results/context/context_aware_results.csv"

OUTPUT_DIR = "plots/context"


def main():

    os.makedirs(OUTPUT_DIR, exist_ok=True)

    df = pd.read_csv(INPUT_FILE)

    # ---------------------------------------------------------
    # Plot 1: Firewall actions
    # ---------------------------------------------------------

    action_counts = df["action"].value_counts()

    plt.figure(figsize=(8, 5))

    action_counts.plot(kind="bar")

    plt.title("Adaptive Firewall Decisions")

    plt.xlabel("Firewall Action")

    plt.ylabel("Number of Events")

    plt.tight_layout()

    plt.savefig(
        f"{OUTPUT_DIR}/firewall_actions.png",
        dpi=300
    )

    plt.close()

    # ---------------------------------------------------------
    # Plot 2: Severity distribution
    # ---------------------------------------------------------

    severity_counts = df["severity"].value_counts()

    plt.figure(figsize=(8, 5))

    severity_counts.plot(kind="bar")

    plt.title("Risk Severity Distribution")

    plt.xlabel("Severity")

    plt.ylabel("Number of Events")

    plt.tight_layout()

    plt.savefig(
        f"{OUTPUT_DIR}/severity_distribution.png",
        dpi=300
    )

    plt.close()

    # ---------------------------------------------------------
    # Plot 3: Risk score distribution
    # ---------------------------------------------------------

    plt.figure(figsize=(8, 5))

    plt.hist(
        df["risk_score"],
        bins=30
    )

    plt.title("Context-Aware Risk Score Distribution")

    plt.xlabel("Risk Score")

    plt.ylabel("Number of Events")

    plt.tight_layout()

    plt.savefig(
        f"{OUTPUT_DIR}/risk_distribution.png",
        dpi=300
    )

    plt.close()

    # ---------------------------------------------------------
    # Plot 4: ML probability vs final risk
    # ---------------------------------------------------------

    plt.figure(figsize=(8, 5))

    plt.scatter(
        df["ml_probability"],
        df["risk_score"],
        alpha=0.3
    )

    plt.title(
        "ML Probability vs Context-Aware Risk"
    )

    plt.xlabel("ML Attack Probability")

    plt.ylabel("Final Risk Score")

    plt.tight_layout()

    plt.savefig(
        f"{OUTPUT_DIR}/ml_vs_context_risk.png",
        dpi=300
    )

    plt.close()

    print("Firewall plots generated successfully.")


if __name__ == "__main__":
    main()
