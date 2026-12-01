import pandas as pd


INPUT_FILE = "results/context/context_aware_results.csv"


def show_event(index):

    df = pd.read_csv(INPUT_FILE)

    row = df.iloc[index]

    print()
    print("=" * 65)
    print("CONTEXT-AWARE ADAPTIVE FIREWALL")
    print("=" * 65)

    print()

    print("Event:", index + 1)

    print(
        "ML attack probability:",
        round(row["ml_probability"], 4)
    )

    print(
        "Behavioral score:",
        round(row["behavioral_score"], 4)
    )

    print(
        "Device trust:",
        round(row["device_trust"], 4)
    )

    print(
        "Temporal anomaly:",
        round(row["temporal_anomaly"], 4)
    )

    print(
        "Geographic anomaly:",
        round(row["geographic_anomaly"], 4)
    )

    print()

    print(
        "FINAL RISK:",
        round(row["risk_score"], 4)
    )

    print(
        "SEVERITY:",
        row["severity"]
    )

    print(
        "FIREWALL ACTION:",
        row["action"]
    )

    print()

    print("=" * 65)


if __name__ == "__main__":

    df = pd.read_csv(INPUT_FILE)

    # Demonstrate the highest-risk event
    index = df["risk_score"].idxmax()

    show_event(index)
