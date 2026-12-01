import pandas as pd


INPUT_FILE = "results/context/context_aware_results.csv"

OUTPUT_FILE = "results/firewall/firewall_summary.csv"


def generate_report():

    df = pd.read_csv(INPUT_FILE)

    summary = (
        df.groupby(
            ["severity", "action"]
        )
        .size()
        .reset_index(
            name="event_count"
        )
    )

    summary.to_csv(
        OUTPUT_FILE,
        index=False
    )

    print()
    print("Firewall Summary")
    print("=" * 60)

    print(summary.to_string(index=False))

    print()
    print("Total events:", len(df))

    print(
        "Blocked events:",
        (df["action"] == "BLOCK").sum()
    )

    print(
        "Monitored events:",
        (df["action"] == "MONITOR").sum()
    )

    print(
        "Allowed events:",
        (df["action"] == "ALLOW").sum()
    )

    print()
    print("Average risk:",
          round(df["risk_score"].mean(), 4))

    print(
        "Maximum risk:",
        round(df["risk_score"].max(), 4)
    )

    print()
    print("Saved:", OUTPUT_FILE)


if __name__ == "__main__":
    generate_report()
