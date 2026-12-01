import os
import json
import time
import pandas as pd
from datetime import datetime, timedelta


INPUT_FILE = "results/context/context_aware_results.csv"

RULE_FILE = "results/firewall/firewall_rules.json"

LOG_FILE = "logs/firewall/firewall_events.jsonl"

BLOCK_DURATION_MINUTES = 30


def ensure_directories():
    os.makedirs("results/firewall", exist_ok=True)
    os.makedirs("logs/firewall", exist_ok=True)


def generate_rule_id(index):
    return f"RULE-{index:06d}"


def create_firewall_rule(row, index):

    action = row["action"]
    severity = row["severity"]
    risk_score = float(row["risk_score"])

    timestamp = datetime.now()

    if action == "BLOCK":
        expiry = timestamp + timedelta(
            minutes=BLOCK_DURATION_MINUTES
        )
    else:
        expiry = None

    rule = {
        "rule_id": generate_rule_id(index),
        "timestamp": timestamp.isoformat(),
        "action": action,
        "severity": severity,
        "risk_score": round(risk_score, 6),
        "ml_probability": round(
            float(row["ml_probability"]),
            6
        ),
        "expiry": (
            expiry.isoformat()
            if expiry is not None
            else None
        ),
        "status": "ACTIVE",
    }

    return rule


def write_event_log(rule):

    with open(LOG_FILE, "a") as file:

        file.write(
            json.dumps(rule) + "\n"
        )


def run_firewall_engine():

    ensure_directories()

    print("Loading context-aware results...")

    df = pd.read_csv(INPUT_FILE)

    print("Number of network events:", len(df))

    rules = []

    print()
    print("Generating adaptive firewall decisions...")
    print()

    for index, row in df.iterrows():

        rule = create_firewall_rule(
            row,
            index + 1
        )

        rules.append(rule)

        write_event_log(rule)

    with open(RULE_FILE, "w") as file:

        json.dump(
            rules,
            file,
            indent=4
        )

    print("Firewall simulation completed.")
    print()

    print("Decision distribution:")
    print(
        df["action"].value_counts()
    )

    print()
    print("Severity distribution:")
    print(
        df["severity"].value_counts()
    )

    print()
    print("Generated rules:", len(rules))

    print()
    print("Saved:")
    print(RULE_FILE)
    print(LOG_FILE)


if __name__ == "__main__":

    run_firewall_engine()
