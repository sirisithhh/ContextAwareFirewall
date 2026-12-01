"""Risk scoring and simulated adaptive firewall response engine.

Uses the trained context-aware DNN and reproduces the exact train/validation/test
split used by train_context_model.py. Policy thresholds and severity weights
are illustrative; this script does NOT change the operating-system firewall.
"""

from pathlib import Path
import csv
import json

import numpy as np
import polars as pl
import tensorflow as tf
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder
from sklearn.metrics import classification_report

ROOT = Path(__file__).resolve().parent
PROCESSED = ROOT / "processed"
RESULTS = ROOT / "results"

DATA_PATH = PROCESSED / "context_enriched_dataset.parquet"
MODEL_PATH = RESULTS / "context_dnn.keras"
PREPROCESS_PATH = RESULTS / "context_dnn_preprocessing.npz"

SEED = 42
TEST_SIZE = 0.20
VALIDATION_SIZE = 0.15
BATCH_SIZE = 256

# Illustrative demonstration thresholds; these are not production-calibrated.
LOW_RISK_LIMIT = 25.0
MODERATE_RISK_LIMIT = 50.0
HIGH_RISK_LIMIT = 75.0

SEVERITY_WEIGHTS = {
    "benign": 0.0,
    "bot": 0.90,
    "ddos attack-hoic": 1.00,
    "ddos attack-loic-udp": 0.95,
    "ddos attack-loic-http": 0.95,
    "dos attacks-hulk": 0.95,
    "dos attacks-goldeneye": 0.85,
    "dos attacks-slowloris": 0.80,
    "ftp-bruteforce": 0.75,
    "ssh-bruteforce": 0.75,
    "brute force -web": 0.70,
    "brute force -xss": 0.70,
    "sql injection": 0.90,
    "infilteration": 0.90,
}


def calculate_risk_scores(probabilities, class_names):
    """Combine attack probability (80%) and weighted severity (20%)."""
    benign_indices = [
        i for i, name in enumerate(class_names)
        if str(name).strip().lower() == "benign"
    ]
    if len(benign_indices) != 1:
        raise ValueError("Could not uniquely identify the Benign class.")

    benign_index = benign_indices[0]
    attack_probabilities = probabilities.copy()
    attack_probabilities[:, benign_index] = 0.0

    attack_probability = np.clip(
        1.0 - probabilities[:, benign_index], 0.0, 1.0
    )
    class_severities = np.array([
        SEVERITY_WEIGHTS.get(str(name).strip().lower(), 0.70)
        for name in class_names
    ], dtype=np.float64)

    weighted_severity = np.sum(
        attack_probabilities * class_severities.reshape(1, -1), axis=1
    )
    risk_scores = 100.0 * (
        0.80 * attack_probability + 0.20 * weighted_severity
    )
    risk_scores = np.clip(risk_scores, 0.0, 100.0)
    predicted_indices = np.argmax(probabilities, axis=1)
    predicted_labels = [str(class_names[i]) for i in predicted_indices]
    return risk_scores, attack_probability, predicted_labels


def select_firewall_action(score):
    if score < LOW_RISK_LIMIT:
        return "ALLOW"
    if score < MODERATE_RISK_LIMIT:
        return "MONITOR"
    if score < HIGH_RISK_LIMIT:
        return "RATE_LIMIT"
    return "BLOCK"


def load_data_and_splits():
    for path in (DATA_PATH, MODEL_PATH, PREPROCESS_PATH):
        if not path.exists():
            raise FileNotFoundError(
                f"Required file not found: {path}\n"
                "Run context_engine.py and train_context_model.py first."
            )

    print(f"Loading dataset: {DATA_PATH}")
    df = pl.read_parquet(DATA_PATH)
    if "Label" not in df.columns:
        raise ValueError("Dataset has no Label column.")

    feature_columns = [c for c in df.columns if c != "Label"]
    X = np.asarray(df.select(feature_columns).to_numpy(), dtype=np.float64)
    labels = df["Label"].cast(pl.String).to_list()
    encoder = LabelEncoder()
    y = encoder.fit_transform(labels)

    indices = np.arange(len(y))
    train_val_idx, test_idx = train_test_split(
        indices, test_size=TEST_SIZE, random_state=SEED, stratify=y
    )
    train_idx, val_idx = train_test_split(
        train_val_idx,
        test_size=VALIDATION_SIZE,
        random_state=SEED,
        stratify=y[train_val_idx],
    )

    saved = np.load(PREPROCESS_PATH)
    medians = saved["medians"]
    # IMPORTANT: Keep this as a Boolean mask. Casting it to int changes
    # the meaning and can corrupt preprocessing.
    log_columns = np.asarray(saved["log_columns"])
    scaler_mean = saved["scaler_mean"]
    scaler_scale = saved["scaler_scale"]

    if X.shape[1] != len(medians):
        raise ValueError(
            f"Feature mismatch: dataset has {X.shape[1]} features, "
            f"but preprocessing expects {len(medians)}."
        )
    if len(feature_columns) != len(medians):
        raise ValueError("Feature count does not match saved preprocessing.")

    X[~np.isfinite(X)] = np.nan
    for column in range(X.shape[1]):
        bad = ~np.isfinite(X[:, column])
        X[bad, column] = medians[column]

    if log_columns.dtype == np.bool_:
        if len(log_columns) != X.shape[1]:
            raise ValueError("Boolean log_columns mask has the wrong length.")
        X[:, log_columns] = np.log1p(np.maximum(X[:, log_columns], 0.0))
    elif len(log_columns):
        # Compatibility with an older artifact storing integer indices.
        X[:, log_columns.astype(int)] = np.log1p(
            np.maximum(X[:, log_columns.astype(int)], 0.0)
        )

    X = (X - scaler_mean) / scaler_scale
    X = np.clip(X, -10, 10).astype(np.float32)

    return df, X, y, encoder.classes_, train_idx, val_idx, test_idx


def assess_split(model, X, y, class_names, indices, split_name,
                 csv_path, summary_path, report_path, true_labels_all):
    X_split = X[indices]
    y_split = y[indices]
    true_labels = np.asarray(true_labels_all, dtype=str)[indices]

    print(f"\nEvaluating {len(indices):,} {split_name} flows...")
    probabilities = model.predict(X_split, batch_size=BATCH_SIZE, verbose=1)
    risk_scores, attack_probabilities, predicted_labels = calculate_risk_scores(
        probabilities, class_names
    )
    actions = [select_firewall_action(float(s)) for s in risk_scores]

    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow([
            "row_index", "true_label", "predicted_label",
            "attack_probability", "risk_score", "firewall_action"
        ])
        for row_idx, true_label, pred_label, attack_prob, score, action in zip(
            indices, true_labels, predicted_labels, attack_probabilities,
            risk_scores, actions
        ):
            writer.writerow([
                int(row_idx), true_label, pred_label, round(float(attack_prob), 6),
                round(float(score), 3), action
            ])

    is_attack = np.array([str(v).strip().lower() != "benign" for v in true_labels])
    is_benign = ~is_attack
    action_array = np.asarray(actions)
    is_blocked = action_array == "BLOCK"
    is_rate_limited = action_array == "RATE_LIMIT"
    is_disrupted = is_blocked | is_rate_limited
    action_counts = {
        a: int(np.sum(action_array == a))
        for a in ("ALLOW", "MONITOR", "RATE_LIMIT", "BLOCK")
    }

    attack_count = int(is_attack.sum())
    benign_count = int(is_benign.sum())
    attacks_blocked = int(np.sum(is_attack & is_blocked))
    attacks_contained = int(np.sum(is_attack & (is_blocked | is_rate_limited)))
    benign_blocked = int(np.sum(is_benign & is_blocked))
    benign_disrupted = int(np.sum(is_benign & is_disrupted))

    summary = {
        "model": str(MODEL_PATH),
        "assessment": f"{split_name} split; simulated policy only",
        "split": split_name,
        "records": int(len(indices)),
        "thresholds": {
            "allow_below": LOW_RISK_LIMIT,
            "monitor_below": MODERATE_RISK_LIMIT,
            "rate_limit_below": HIGH_RISK_LIMIT,
            "block_at_or_above": HIGH_RISK_LIMIT,
        },
        "mean_risk_score": round(float(np.mean(risk_scores)), 3),
        "median_risk_score": round(float(np.median(risk_scores)), 3),
        "action_counts": action_counts,
        "actual_attack_records": attack_count,
        "actual_benign_records": benign_count,
        "attacks_blocked": attacks_blocked,
        "attacks_rate_limited": int(np.sum(is_attack & is_rate_limited)),
        "attacks_allowed": int(np.sum(is_attack & (action_array == "ALLOW"))),
        "attack_blocking_percent": round(
            100.0 * attacks_blocked / attack_count, 3
        ) if attack_count else 0.0,
        "attack_containment_percent": round(
            100.0 * attacks_contained / attack_count, 3
        ) if attack_count else 0.0,
        "benign_records_blocked": benign_blocked,
        "benign_records_rate_limited": int(np.sum(is_benign & is_rate_limited)),
        "benign_records_allowed": int(np.sum(is_benign & (action_array == "ALLOW"))),
        "benign_false_block_percent": round(
            100.0 * benign_blocked / benign_count, 3
        ) if benign_count else 0.0,
        "benign_disruption_percent": round(
            100.0 * benign_disrupted / benign_count, 3
        ) if benign_count else 0.0,
        "policy_note": (
            "Thresholds and severity weights are illustrative, not calibrated. "
            "This script does not modify a real firewall. Use validation data "
            "for policy selection; keep the test split for final evaluation."
        ),
    }
    summary_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    report = classification_report(
        true_labels, predicted_labels, labels=list(class_names),
        target_names=[str(c) for c in class_names],
        output_dict=False, zero_division=0
    )
    report_path.write_text(report, encoding="utf-8")

    print(f"\n{split_name.upper()} RISK SUMMARY")
    print(f"Mean risk score: {summary['mean_risk_score']:.3f}/100")
    print(f"Action counts: {action_counts}")
    print(f"Attack blocking: {summary['attack_blocking_percent']:.2f}%")
    print(f"Attack containment (block + rate-limit): {summary['attack_containment_percent']:.2f}%")
    print(f"Benign false-block rate: {summary['benign_false_block_percent']:.2f}%")
    print(f"Benign disruption rate: {summary['benign_disruption_percent']:.2f}%")
    print(f"Per-flow report: {csv_path}")
    print(f"Summary report: {summary_path}")
    print(f"Classification report: {report_path}")
    return summary


def main():
    RESULTS.mkdir(parents=True, exist_ok=True)
    print("=" * 68)
    print("CONTEXT-AWARE ADAPTIVE FIREWALL - UPDATED RISK ENGINE")
    print("=" * 68)

    df, X, y, class_names, train_idx, val_idx, test_idx = load_data_and_splits()
    print(f"Records: {len(df):,}; features: {X.shape[1]}; classes: {len(class_names)}")
    print(f"Validation records: {len(val_idx):,}; test records: {len(test_idx):,}")

    model = tf.keras.models.load_model(MODEL_PATH)
    if model.input_shape[-1] != X.shape[1]:
        raise ValueError(
            f"Model expects {model.input_shape[-1]} features, got {X.shape[1]}."
        )

    true_labels_all = df["Label"].cast(pl.String).to_list()

    # Validation outputs are used by evaluate_policy.py to choose thresholds.
    val_summary = assess_split(
        model, X, y, class_names, val_idx, "validation",
        RESULTS / "risk_assessment_validation.csv",
        RESULTS / "risk_summary_validation.json",
        RESULTS / "risk_classification_report_validation.txt",
        true_labels_all,
    )

    # Test outputs are reserved for final, unbiased evaluation after policy selection.
    test_summary = assess_split(
        model, X, y, class_names, test_idx, "test",
        RESULTS / "risk_assessment_test_v2.csv",
        RESULTS / "risk_summary_test_v2.json",
        RESULTS / "risk_classification_report_test_v2.txt",
        true_labels_all,
    )

    combined = {
        "validation": val_summary,
        "test": test_summary,
        "note": (
            "Choose policy thresholds using validation results only. "
            "Do not tune thresholds on the test results."
        ),
    }
    (RESULTS / "risk_engine_corrected_summary.json").write_text(
        json.dumps(combined, indent=2), encoding="utf-8"
    )
    print("\nRISK ENGINE COMPLETED SUCCESSFULLY.")
    print("These are simulated decisions; no real firewall was changed.")


if __name__ == "__main__":
    main()
