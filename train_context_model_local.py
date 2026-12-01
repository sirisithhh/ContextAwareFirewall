
from pathlib import Path
import json
import warnings

import numpy as np
import polars as pl
import tensorflow as tf

from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder, StandardScaler
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    precision_score,
    recall_score,
    f1_score,
)


# ============================================================
# CONTEXT-AWARE ADAPTIVE FIREWALL
# BASELINE DNN VS CONTEXT-ENHANCED DNN
# ============================================================

SEED = 42
TEST_SIZE = 0.20
VALIDATION_SIZE = 0.15

EPOCHS = 100
BATCH_SIZE = 256

BASE_DIR = Path(__file__).resolve().parent
PROCESSED_DIR = BASE_DIR / "processed"
RESULTS_DIR = BASE_DIR / "results" / "retrained_cic"

BASELINE_DATA = PROCESSED_DIR / "prepared_dataset.parquet"
CONTEXT_DATA = PROCESSED_DIR / "context_enriched_dataset.parquet"

RESULTS_DIR.mkdir(parents=True, exist_ok=True)

np.random.seed(SEED)
tf.keras.utils.set_random_seed(SEED)


# ============================================================
# 1. DATASET HELPERS
# ============================================================

def find_label_column(df):
    matches = [
        c for c in df.columns
        if c.strip().lower() == "label"
    ]

    if len(matches) != 1:
        raise ValueError(
            f"Expected exactly one Label column; found {matches}"
        )

    return matches[0]


def load_datasets():
    print("=" * 65)
    print("LOADING DATASETS")
    print("=" * 65)

    if not BASELINE_DATA.exists():
        raise FileNotFoundError(
            f"Baseline dataset not found: {BASELINE_DATA}"
        )

    if not CONTEXT_DATA.exists():
        raise FileNotFoundError(
            f"Context dataset not found: {CONTEXT_DATA}\n"
            "Run context_engine.py first."
        )

    baseline_df = pl.read_parquet(BASELINE_DATA)
    context_df = pl.read_parquet(CONTEXT_DATA)

    baseline_label_col = find_label_column(baseline_df)
    context_label_col = find_label_column(context_df)

    baseline_labels = (
        baseline_df[baseline_label_col]
        .cast(pl.String)
        .to_numpy()
    )

    context_labels = (
        context_df[context_label_col]
        .cast(pl.String)
        .to_numpy()
    )

    if len(baseline_labels) != len(context_labels):
        raise ValueError(
            "Baseline and context datasets have different row counts."
        )

    if not np.array_equal(baseline_labels, context_labels):
        raise ValueError(
            "Dataset labels or row order do not match. "
            "Do not train until the datasets are aligned."
        )

    baseline_features = [
        c for c in baseline_df.columns
        if c != baseline_label_col
    ]

    context_features = [
        c for c in context_df.columns
        if c != context_label_col
    ]

    # The context dataset should preserve every original feature
    # in the same order before adding engineered context features.
    if context_features[:len(baseline_features)] != baseline_features:
        raise ValueError(
            "Original feature order differs between the two datasets."
        )

    X_baseline = (
        baseline_df
        .select(baseline_features)
        .to_numpy()
        .astype(np.float64)
    )

    X_context = (
        context_df
        .select(context_features)
        .to_numpy()
        .astype(np.float64)
    )

    encoder = LabelEncoder()
    y = encoder.fit_transform(baseline_labels)

    if X_baseline.shape[0] != len(y):
        raise ValueError("Baseline features and labels are misaligned.")

    if X_context.shape[0] != len(y):
        raise ValueError("Context features and labels are misaligned.")

    print(f"Records: {len(y):,}")
    print(f"Baseline features: {X_baseline.shape[1]}")
    print(f"Context features: {X_context.shape[1]}")
    print(f"Classes: {len(encoder.classes_)}")

    print("\nClass distribution:")
    print(
        pl.DataFrame({
            "label": baseline_labels,
        })
        .group_by("label")
        .len()
        .sort("label")
    )

    return (
        X_baseline,
        X_context,
        y,
        encoder.classes_,
        baseline_features,
        context_features,
    )


# ============================================================
# 2. CREATE IDENTICAL TRAIN / VALIDATION / TEST SPLITS
# ============================================================

def create_splits(y):
    indices = np.arange(len(y))

    train_val_idx, test_idx = train_test_split(
        indices,
        test_size=TEST_SIZE,
        random_state=SEED,
        stratify=y,
    )

    train_idx, validation_idx = train_test_split(
        train_val_idx,
        test_size=VALIDATION_SIZE,
        random_state=SEED,
        stratify=y[train_val_idx],
    )

    print("\n" + "=" * 65)
    print("SHARED DATA SPLIT")
    print("=" * 65)
    print(f"Training:   {len(train_idx):,}")
    print(f"Validation: {len(validation_idx):,}")
    print(f"Testing:    {len(test_idx):,}")

    return train_idx, validation_idx, test_idx


# ============================================================
# 3. FIT PREPROCESSING USING TRAINING DATA ONLY
# ============================================================

def fit_preprocessor(X, train_idx, feature_name):
    print(f"\nPreparing {feature_name} features...")

    X_train = X[train_idx].copy()
    X_train[~np.isfinite(X_train)] = np.nan

    number_of_features = X.shape[1]
    medians = np.zeros(number_of_features, dtype=np.float64)

    # Calculate imputation medians from training data only.
    for j in range(number_of_features):
        valid = X_train[:, j]
        valid = valid[np.isfinite(valid)]

        if len(valid):
            medians[j] = np.median(valid)
        else:
            medians[j] = 0.0

    missing_rows, missing_columns = np.where(np.isnan(X_train))

    if len(missing_rows):
        X_train[missing_rows, missing_columns] = (
            medians[missing_columns]
        )

    # Boolean mask: True means log1p is applied to that feature.
    # Preserve this as bool in the saved NPZ file.
    log_columns = np.all(X_train >= 0, axis=0).astype(bool)

    if np.any(log_columns):
        X_train[:, log_columns] = np.log1p(
            np.maximum(X_train[:, log_columns], 0)
        )

    scaler = StandardScaler()
    scaler.fit(X_train)

    print(
        f"Features using log1p: "
        f"{int(np.sum(log_columns))}/{number_of_features}"
    )

    return {
        "medians": medians,
        "log_columns": log_columns,
        "scaler_mean": scaler.mean_.astype(np.float64),
        "scaler_scale": scaler.scale_.astype(np.float64),
    }


def transform_features(X, params):
    X = X.copy().astype(np.float64)
    X[~np.isfinite(X)] = np.nan

    medians = params["medians"]
    log_columns = params["log_columns"]

    missing_rows, missing_columns = np.where(np.isnan(X))

    if len(missing_rows):
        X[missing_rows, missing_columns] = (
            medians[missing_columns]
        )

    # IMPORTANT: log_columns is a Boolean mask, not integer indices.
    if np.any(log_columns):
        X[:, log_columns] = np.log1p(
            np.maximum(X[:, log_columns], 0)
        )

    safe_scale = np.where(
        params["scaler_scale"] == 0,
        1.0,
        params["scaler_scale"],
    )

    X = (
        X - params["scaler_mean"]
    ) / safe_scale

    X = np.clip(X, -10, 10)

    return X.astype(np.float32)


def save_preprocessor(params, path):
    np.savez(
        path,
        medians=params["medians"],
        log_columns=params["log_columns"].astype(bool),
        scaler_mean=params["scaler_mean"],
        scaler_scale=params["scaler_scale"],
    )


# ============================================================
# 4. CLASS WEIGHTS FOR IMBALANCED DATA
# ============================================================

def calculate_class_weights(y_train, number_of_classes):
    counts = np.bincount(
        y_train,
        minlength=number_of_classes,
    ).astype(np.float64)

    if np.any(counts == 0):
        raise ValueError(
            "A class is missing from the training split."
        )

    # Square-root inverse-frequency weighting.
    weights = np.sqrt(
        len(y_train) / (number_of_classes * counts)
    )

    # Normalize weights so their average over training examples
    # is approximately one.
    weights = weights / np.average(
        weights,
        weights=counts,
    )

    return {
        int(i): float(weights[i])
        for i in range(number_of_classes)
    }


# ============================================================
# 5. BUILD THE DNN
# ============================================================

def build_dnn(input_features, number_of_classes):
    model = tf.keras.Sequential([
        tf.keras.layers.Input(shape=(input_features,)),

        tf.keras.layers.Dense(128, activation="relu"),
        tf.keras.layers.BatchNormalization(),
        tf.keras.layers.Dropout(0.30),

        tf.keras.layers.Dense(64, activation="relu"),
        tf.keras.layers.BatchNormalization(),
        tf.keras.layers.Dropout(0.25),

        tf.keras.layers.Dense(32, activation="relu"),

        tf.keras.layers.Dense(
            number_of_classes,
            activation="softmax",
        ),
    ])

    model.compile(
        optimizer=tf.keras.optimizers.Adam(),
        loss="sparse_categorical_crossentropy",
        metrics=["accuracy"],
    )

    return model


# ============================================================
# 6. TRAIN ONE MODEL
# ============================================================

def train_model(
    model_name,
    X_train,
    y_train,
    X_validation,
    y_validation,
    class_weights,
):
    print("\n" + "=" * 65)
    print(f"TRAINING: {model_name}")
    print("=" * 65)

    model = build_dnn(
        input_features=X_train.shape[1],
        number_of_classes=len(np.unique(y_train)),
    )

    model.summary()

    callbacks = [
        tf.keras.callbacks.EarlyStopping(
            monitor="val_loss",
            patience=10,
            restore_best_weights=True,
            verbose=1,
        ),
        tf.keras.callbacks.ReduceLROnPlateau(
            monitor="val_loss",
            factor=0.5,
            patience=4,
            min_lr=1e-6,
            verbose=1,
        ),
    ]

    history = model.fit(
        X_train,
        y_train,
        validation_data=(X_validation, y_validation),
        epochs=EPOCHS,
        batch_size=BATCH_SIZE,
        class_weight=class_weights,
        callbacks=callbacks,
        verbose=1,
    )

    history_dict = {
        key: [float(value) for value in values]
        for key, values in history.history.items()
    }

    return model, history_dict


# ============================================================
# 7. SAVE TEST REPORTS AND METRICS
# ============================================================

def evaluate_and_save(
    model_name,
    model,
    X_test,
    y_test,
    class_names,
    output_prefix,
):
    print(f"\nEvaluating {model_name} on test data...")

    probabilities = model.predict(
        X_test,
        batch_size=BATCH_SIZE,
        verbose=0,
    )

    predictions = np.argmax(probabilities, axis=1)

    accuracy = accuracy_score(y_test, predictions)

    macro_precision = precision_score(
        y_test,
        predictions,
        average="macro",
        zero_division=0,
    )

    macro_recall = recall_score(
        y_test,
        predictions,
        average="macro",
        zero_division=0,
    )

    macro_f1 = f1_score(
        y_test,
        predictions,
        average="macro",
        zero_division=0,
    )

    report = classification_report(
        y_test,
        predictions,
        labels=np.arange(len(class_names)),
        target_names=[str(c) for c in class_names],
        zero_division=0,
    )

    report_path = RESULTS_DIR / (
        f"{output_prefix}_classification_report.txt"
    )

    report_path.write_text(report, encoding="utf-8")

    cm = confusion_matrix(
        y_test,
        predictions,
        labels=np.arange(len(class_names)),
    )

    cm_df = pl.DataFrame(
        cm.tolist(),
        schema=[str(c) for c in class_names],
        orient="row",
    )

    cm_df.insert_column(
        0,
        pl.Series("true_label", [str(c) for c in class_names]),
    )

    cm_path = RESULTS_DIR / (
        f"{output_prefix}_confusion_matrix.csv"
    )

    cm_df.write_csv(cm_path)

    metrics = {
        "model": model_name,
        "test_records": int(len(y_test)),
        "feature_count": int(X_test.shape[1]),
        "accuracy": float(accuracy),
        "macro_precision": float(macro_precision),
        "macro_recall": float(macro_recall),
        "macro_f1": float(macro_f1),
    }

    print(f"\nAccuracy:        {accuracy * 100:.2f}%")
    print(f"Macro precision: {macro_precision * 100:.2f}%")
    print(f"Macro recall:    {macro_recall * 100:.2f}%")
    print(f"Macro F1:        {macro_f1 * 100:.2f}%")
    print(f"Report: {report_path}")
    print(f"Confusion matrix: {cm_path}")

    return metrics


# ============================================================
# 8. MAIN PIPELINE
# ============================================================

def main():
    warnings.filterwarnings(
        "ignore",
        message=".*does not have many workers.*",
    )

    (
        X_baseline,
        X_context,
        y,
        class_names,
        baseline_features,
        context_features,
    ) = load_datasets()

    train_idx, validation_idx, test_idx = create_splits(y)

    class_weights = calculate_class_weights(
        y[train_idx],
        len(class_names),
    )

    # --------------------------------------------------------
    # BASELINE DNN: original features only
    # --------------------------------------------------------

    baseline_preprocess_path = (
        RESULTS_DIR / "baseline_comparable_preprocessing.npz"
    )

    baseline_params = fit_preprocessor(
        X_baseline,
        train_idx,
        "baseline",
    )

    X_baseline_processed = transform_features(
        X_baseline,
        baseline_params,
    )

    save_preprocessor(
        baseline_params,
        baseline_preprocess_path,
    )

    baseline_model, baseline_history = train_model(
        "Baseline DNN",
        X_baseline_processed[train_idx],
        y[train_idx],
        X_baseline_processed[validation_idx],
        y[validation_idx],
        class_weights,
    )

    baseline_model_path = (
        RESULTS_DIR / "baseline_comparable.keras"
    )

    baseline_model.save(baseline_model_path)

    (
        RESULTS_DIR / "baseline_comparable_history.json"
    ).write_text(
        json.dumps(baseline_history, indent=4),
        encoding="utf-8",
    )

    baseline_metrics = evaluate_and_save(
        "Baseline DNN",
        baseline_model,
        X_baseline_processed[test_idx],
        y[test_idx],
        class_names,
        "baseline_comparable",
    )

    # --------------------------------------------------------
    # CONTEXT DNN: original + engineered context features
    # --------------------------------------------------------

    context_preprocess_path = (
        RESULTS_DIR / "context_dnn_preprocessing.npz"
    )

    context_params = fit_preprocessor(
        X_context,
        train_idx,
        "context-enhanced",
    )

    X_context_processed = transform_features(
        X_context,
        context_params,
    )

    save_preprocessor(
        context_params,
        context_preprocess_path,
    )

    context_model, context_history = train_model(
        "Context-Enhanced DNN",
        X_context_processed[train_idx],
        y[train_idx],
        X_context_processed[validation_idx],
        y[validation_idx],
        class_weights,
    )

    # This is the model loaded by risk_engine.py.
    context_model_path = RESULTS_DIR / "context_dnn.keras"
    context_model.save(context_model_path)

    (
        RESULTS_DIR / "context_dnn_history.json"
    ).write_text(
        json.dumps(context_history, indent=4),
        encoding="utf-8",
    )

    context_metrics = evaluate_and_save(
        "Context-Enhanced DNN",
        context_model,
        X_context_processed[test_idx],
        y[test_idx],
        class_names,
        "context_dnn",
    )

    # --------------------------------------------------------
    # SAVE FAIR COMPARISON
    # --------------------------------------------------------

    comparison = {
        "seed": SEED,
        "train_records": int(len(train_idx)),
        "validation_records": int(len(validation_idx)),
        "test_records": int(len(test_idx)),
        "baseline_features": int(len(baseline_features)),
        "context_features": int(len(context_features)),
        "classes": [str(c) for c in class_names],
        "baseline": baseline_metrics,
        "context_enhanced": context_metrics,
        "change_percentage_points": {
            metric: round(
                (
                    context_metrics[metric]
                    - baseline_metrics[metric]
                ) * 100,
                2,
            )
            for metric in [
                "accuracy",
                "macro_precision",
                "macro_recall",
                "macro_f1",
            ]
        },
        "notes": [
            "Both models use the same row indices for training, "
            "validation, and testing.",
            "Preprocessing is fitted on training data only.",
            "The test set is used for final comparison, not "
            "threshold selection.",
            "The random row split may allow correlated flows from "
            "similar traffic scenarios in both training and testing.",
            "Engineered context features are derived from flow "
            "features; they are not external temporal or host context.",
        ],
    }

    comparison_path = RESULTS_DIR / "comparison_metrics.json"

    comparison_path.write_text(
        json.dumps(comparison, indent=4),
        encoding="utf-8",
    )

    print("\n" + "=" * 65)
    print("FINAL MODEL COMPARISON")
    print("=" * 65)

    print(
        f"{'Metric':<22}"
        f"{'Baseline':>14}"
        f"{'Context DNN':>16}"
        f"{'Change (pp)':>15}"
    )

    for metric in [
        "accuracy",
        "macro_precision",
        "macro_recall",
        "macro_f1",
    ]:
        baseline_value = baseline_metrics[metric] * 100
        context_value = context_metrics[metric] * 100
        change = context_value - baseline_value

        print(
            f"{metric:<22}"
            f"{baseline_value:>13.2f}%"
            f"{context_value:>15.2f}%"
            f"{change:>14.2f}"
        )

    print("\nTraining pipeline completed successfully.")
    print(f"Baseline model: {baseline_model_path}")
    print(f"Context model:  {context_model_path}")
    print(f"Context preprocessing: {context_preprocess_path}")
    print(f"Comparison metrics: {comparison_path}")
    print("\nNext: run risk_engine.py to refresh risk assessments.")


if __name__ == "__main__":
    main()
