
from pathlib import Path
import json

import numpy as np
import polars as pl
import tensorflow as tf
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder


# ============================================================
# CONTEXT-AWARE ADAPTIVE FIREWALL
# Validation and Test Risk Assessment
# ============================================================

BASE_DIR = Path(__file__).resolve().parent
PROCESSED_DIR = BASE_DIR / "processed"
RESULTS_DIR = BASE_DIR / "results"

DATA_FILE = PROCESSED_DIR / "context_enriched_dataset.parquet"
MODEL_FILE = RESULTS_DIR / "context_dnn.keras"
PREPROCESS_FILE = RESULTS_DIR / "context_dnn_preprocessing.npz"

VALIDATION_CSV = RESULTS_DIR / "risk_assessment_validation.csv"
TEST_CSV = RESULTS_DIR / "risk_assessment_test_v2.csv"

VALIDATION_JSON = RESULTS_DIR / "risk_summary_validation.json"
TEST_JSON = RESULTS_DIR / "risk_summary_test_v2.json"

SEED = 42
TEST_SIZE = 0.20
VALIDATION_SIZE = 0.15

# Current demonstration policy thresholds.
MONITOR_THRESHOLD = 25
RATE_LIMIT_THRESHOLD = 50
BLOCK_THRESHOLD = 75


# Illustrative severity weights. These are policy assumptions,
# not calibrated real-world estimates of attack severity.
SEVERITY_WEIGHTS = {
    "benign": 0.00,
    "bot": 0.90,
    "brute force -web": 0.85,
    "brute force -xss": 0.90,
    "ddos attack-hoic": 1.00,
    "ddos attack-loic-udp": 0.95,
    "ddos loic-http": 0.95,
    "dos attacks-goldeneye": 0.90,
    "dos attacks-hulk": 0.95,
    "dos attacks-slowhttptest": 0.85,
    "dos attacks-slowloris": 0.85,
    "ftp-bruteforce": 0.80,
    "infilteration": 0.90,
    "sql injection": 0.90,
    "ssh-bruteforce": 0.80,
}


def normalize_label(value):
    return str(value).strip().lower()


def find_label_column(data):
    """Find the target column without assuming its capitalization."""
    candidates = {"label", "attack", "target", "class"}

    matches = [
        column for column in data.columns
        if column.strip().lower() in candidates
    ]

    if len(matches) != 1:
        raise ValueError(
            "Could not uniquely identify the label column. "
            f"Candidate columns found: {matches}"
        )

    return matches[0]


def load_artifacts():
    """Check and load the existing model and preprocessing artifacts."""

    for path in (DATA_FILE, MODEL_FILE, PREPROCESS_FILE):
        if not path.exists():
            raise FileNotFoundError(
                f"Required file not found: {path}"
            )

    data = pl.read_parquet(DATA_FILE)

    label_column = find_label_column(data)

    raw_labels = data[label_column].cast(pl.String).to_list()

    if any(label is None for label in raw_labels):
        raise ValueError("The dataset contains missing labels.")

    labels = np.asarray(raw_labels, dtype=str)

    if not np.isfinite(
        np.asarray(
            data.select(
                pl.exclude(label_column)
            ).to_numpy(),
            dtype=np.float64,
        )
    ).all():
        # Non-finite feature values are handled during preprocessing.
        pass

    # Recreate the same sorted class encoding used by LabelEncoder.
    encoder = LabelEncoder()
    y_encoded = encoder.fit_transform(labels)

    feature_names = [
        column for column in data.columns
        if column != label_column
    ]

    X = np.asarray(
        data.select(feature_names).to_numpy(),
        dtype=np.float64,
    )

    artifact = np.load(PREPROCESS_FILE, allow_pickle=True)

    required_keys = {
        "medians",
        "log_columns",
        "scaler_mean",
        "scaler_scale",
    }

    missing_keys = required_keys - set(artifact.files)

    if missing_keys:
        raise ValueError(
            "Preprocessing artifact is missing expected fields: "
            f"{sorted(missing_keys)}. "
            f"Available fields: {artifact.files}"
        )

    medians = np.asarray(
        artifact["medians"], dtype=np.float64
    ).reshape(-1)

    scaler_mean = np.asarray(
        artifact["scaler_mean"], dtype=np.float64
    ).reshape(-1)

    scaler_scale = np.asarray(
        artifact["scaler_scale"], dtype=np.float64
    ).reshape(-1)

    saved_log_columns = artifact["log_columns"].tolist()

    # Accept saved feature names or integer feature indices.
    log_indices = set()

    for item in saved_log_columns:
        if isinstance(item, bytes):
            item = item.decode("utf-8")

        if isinstance(item, (int, np.integer)):
            index = int(item)

            if not 0 <= index < len(feature_names):
                raise ValueError(
                    f"Invalid log-transform feature index: {index}"
                )

            log_indices.add(index)

        else:
            name = str(item)

            if name not in feature_names:
                raise ValueError(
                    "A saved log-transform feature is absent from "
                    f"the dataset: {name}"
                )

            log_indices.add(feature_names.index(name))

    feature_count = X.shape[1]

    if not (
        len(medians) == len(scaler_mean)
        == len(scaler_scale) == feature_count
    ):
        raise ValueError(
            "The feature count does not match the preprocessing "
            "artifact. Do not continue with mismatched feature order."
        )

    if np.any(scaler_scale <= 0):
        raise ValueError(
            "Invalid scaler scale values found in preprocessing artifact."
        )

    # The saved preprocessing arrays must match the training feature order.
    # If the artifact includes feature_names, verify that order explicitly.
    if "feature_names" in artifact.files:
        saved_features = [
            str(item.decode("utf-8") if isinstance(item, bytes) else item)
            for item in artifact["feature_names"].tolist()
        ]

        if saved_features != feature_names:
            raise ValueError(
                "Feature names/order in the dataset differ from the "
                "saved training artifact. Stop to prevent incorrect "
                "predictions."
            )

    model = tf.keras.models.load_model(MODEL_FILE)

    if model.input_shape[-1] != feature_count:
        raise ValueError(
            f"Model expects {model.input_shape[-1]} features, "
            f"but the dataset provides {feature_count}."
        )

    return (
        data,
        labels,
        encoder,
        X,
        feature_names,
        medians,
        log_indices,
        scaler_mean,
        scaler_scale,
        model,
    )


def preprocess_features(
    X,
    medians,
    log_indices,
    scaler_mean,
    scaler_scale,
):
    """Apply the saved training preprocessing without refitting."""

    X = X.copy()

    # Replace NaN and infinite values with training-set medians.
    for column_index in range(X.shape[1]):
        bad_values = ~np.isfinite(X[:, column_index])
        X[bad_values, column_index] = medians[column_index]

    # Apply the same saved log-transform columns.
    for column_index in log_indices:
        if np.any(X[:, column_index] < 0):
            raise ValueError(
                "Negative value found in a feature configured for "
                "log1p. Check the saved training preprocessing."
            )

        X[:, column_index] = np.log1p(X[:, column_index])

    # Apply the saved StandardScaler parameters.
    X = (X - scaler_mean) / scaler_scale

    # Match the clipping used in training.
    X = np.clip(X, -10, 10)

    return X.astype(np.float32)


def assign_action(score):
    """Return the current simulated firewall action."""

    if score < MONITOR_THRESHOLD:
        return "ALLOW"

    if score < RATE_LIMIT_THRESHOLD:
        return "MONITOR"

    if score < BLOCK_THRESHOLD:
        return "RATE_LIMIT"

    return "BLOCK"


def assess_split(
    split_name,
    row_indices,
    labels,
    encoder,
    probabilities,
    benign_index,
):
    """Calculate risk scores and simulated actions for one split."""

    split_probabilities = probabilities[row_indices]
    true_labels = labels[row_indices]

    predicted_indices = np.argmax(
        split_probabilities, axis=1
    )

    predicted_labels = encoder.inverse_transform(
        predicted_indices
    )

    # Probability that a flow is not benign.
    attack_probability = (
        1.0 - split_probabilities[:, benign_index]
    )

    class_weights = np.asarray(
        [
            SEVERITY_WEIGHTS.get(
                normalize_label(class_name), 0.80
            )
            for class_name in encoder.classes_
        ],
        dtype=np.float64,
    )

    # Expected severity across the model's class probabilities.
    weighted_severity = split_probabilities @ class_weights

    # Same risk formula used by the original risk engine.
    risk_scores = 100.0 * (
        0.80 * attack_probability
        + 0.20 * weighted_severity
    )

    risk_scores = np.clip(risk_scores, 0, 100)

    actions = [
        assign_action(float(score))
        for score in risk_scores
    ]

    result = pl.DataFrame({
        "row_index": row_indices.astype(np.int64),
        "true_label": true_labels,
        "predicted_label": predicted_labels,
        "attack_probability": attack_probability,
        "risk_score": risk_scores,
        "firewall_action": actions,
    })

    # Calculate summary counts.
    is_benign = np.asarray(
        [normalize_label(label) == "benign"
         for label in true_labels]
    )

    action_counts = {
        action: actions.count(action)
        for action in ("ALLOW", "MONITOR", "RATE_LIMIT", "BLOCK")
    }

    summary = {
        "split": split_name,
        "total_flows": int(len(row_indices)),
        "benign_flows": int(is_benign.sum()),
        "attack_flows": int((~is_benign).sum()),
        "mean_risk_score": round(float(np.mean(risk_scores)), 4),
        "median_risk_score": round(float(np.median(risk_scores)), 4),
        "action_counts": action_counts,
        "thresholds": {
            "monitor": MONITOR_THRESHOLD,
            "rate_limit": RATE_LIMIT_THRESHOLD,
            "block": BLOCK_THRESHOLD,
        },
        "note": (
            "Simulated firewall decisions only; no real firewall "
            "rules were changed."
        ),
    }

    return result, summary


def main():
    print("=" * 65)
    print("CONTEXT-AWARE ADAPTIVE FIREWALL")
    print("VALIDATION AND TEST RISK ASSESSMENT")
    print("=" * 65)

    (
        data,
        labels,
        encoder,
        X,
        feature_names,
        medians,
        log_indices,
        scaler_mean,
        scaler_scale,
        model,
    ) = load_artifacts()

    print(f"\nDataset rows: {len(labels):,}")
    print(f"Feature count: {len(feature_names)}")
    print(f"Classes: {len(encoder.classes_)}")

    # Reconstruct the same stratified split used for model training.
    all_indices = np.arange(len(labels))
    y_encoded = encoder.transform(labels)

    train_validation_indices, test_indices = train_test_split(
        all_indices,
        test_size=TEST_SIZE,
        random_state=SEED,
        stratify=y_encoded,
    )

    _, validation_indices = train_test_split(
        train_validation_indices,
        test_size=VALIDATION_SIZE,
        random_state=SEED,
        stratify=y_encoded[train_validation_indices],
    )

    # Verify that both splits are disjoint.
    if np.intersect1d(
        validation_indices, test_indices
    ).size != 0:
        raise RuntimeError(
            "Validation and test indices overlap."
        )

    benign_classes = [
        index
        for index, class_name in enumerate(encoder.classes_)
        if normalize_label(class_name) == "benign"
    ]

    if len(benign_classes) != 1:
        raise ValueError(
            "Could not uniquely identify the Benign class."
        )

    benign_index = benign_classes[0]

    print("\nPreprocessing all flows using saved training parameters...")
    X_processed = preprocess_features(
        X,
        medians,
        log_indices,
        scaler_mean,
        scaler_scale,
    )

    print("Generating model probabilities...")
    probabilities = model.predict(
        X_processed,
        batch_size=1024,
        verbose=1,
    )

    if probabilities.shape[1] != len(encoder.classes_):
        raise ValueError(
            "Model output count does not match the encoded classes."
        )

    # Produce independent files without overwriting old results.
    validation_result, validation_summary = assess_split(
        "validation",
        validation_indices,
        labels,
        encoder,
        probabilities,
        benign_index,
    )

    test_result, test_summary = assess_split(
        "test",
        test_indices,
        labels,
        encoder,
        probabilities,
        benign_index,
    )

    validation_result.write_csv(VALIDATION_CSV)
    test_result.write_csv(TEST_CSV)

    with open(VALIDATION_JSON, "w", encoding="utf-8") as file:
        json.dump(validation_summary, file, indent=4)

    with open(TEST_JSON, "w", encoding="utf-8") as file:
        json.dump(test_summary, file, indent=4)

    print("\n" + "=" * 65)
    print("VALIDATION SUMMARY")
    print("=" * 65)
    print(json.dumps(validation_summary, indent=2))

    print("\n" + "=" * 65)
    print("TEST SUMMARY")
    print("=" * 65)
    print(json.dumps(test_summary, indent=2))

    print("\nSaved files:")
    print(f"Validation CSV: {VALIDATION_CSV}")
    print(f"Validation JSON: {VALIDATION_JSON}")
    print(f"Test CSV: {TEST_CSV}")
    print(f"Test JSON: {TEST_JSON}")

    print("\nCompleted successfully.")


if __name__ == "__main__":
    main()
