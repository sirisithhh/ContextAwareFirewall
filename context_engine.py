
"""Context engine for the CSE-CIC-IDS2018 adaptive firewall project.

Creates flow-derived context features from network traffic measurements.
Rate caps are calculated from training rows only and applied consistently
to training, validation, and test rows.
"""

from pathlib import Path
import json

import numpy as np
import polars as pl
from sklearn.model_selection import train_test_split


# ============================================================
# PROJECT PATHS
# ============================================================

PROJECT_ROOT = Path(__file__).resolve().parent
INPUT_PATH = PROJECT_ROOT / "processed" / "prepared_dataset.parquet"
OUTPUT_DIR = PROJECT_ROOT / "processed"
OUTPUT_PATH = OUTPUT_DIR / "context_enriched_dataset.parquet"
REPORT_PATH = OUTPUT_DIR / "context_features.json"


# ============================================================
# CONFIGURATION
# Keep these settings consistent with train_context_model.py
# ============================================================

REQUIRED_COLUMNS = [
    "Total Fwd Packets",
    "Total Backward Packets",
    "Fwd Packets Length Total",
    "Bwd Packets Length Total",
    "Flow Duration",
    "Flow Packets/s",
    "Flow Bytes/s",
    "Active Mean",
    "Idle Mean",
    "SYN Flag Count",
    "RST Flag Count",
    "Packet Length Mean",
    "Packet Length Std",
    "Protocol",
]

RATE_COLUMNS = ["Flow Packets/s", "Flow Bytes/s"]
RATE_CAP_QUANTILE = 0.999

SEED = 42
TEST_SIZE = 0.20
VALIDATION_SIZE = 0.15


# ============================================================
# VALIDATE INPUT DATA
# ============================================================

def check_required_columns(columns):
    """Check that all required columns exist."""
    missing = [column for column in REQUIRED_COLUMNS if column not in columns]

    if "Label" not in columns:
        raise ValueError(
            "The prepared dataset does not contain a 'Label' column."
        )

    if missing:
        raise KeyError(
            "Required columns are missing from the prepared dataset:\n  - "
            + "\n  - ".join(missing)
            + "\nCheck the column names in prepare_dataset.py."
        )


# ============================================================
# HELPER FUNCTIONS
# ============================================================

def clip_min(expr, lower=0.0):
    """Clamp values below the specified minimum."""
    return pl.when(expr < lower).then(lower).otherwise(expr)


def numeric_column(name):
    """Convert a column to Float64 and replace non-finite values with zero."""
    column = pl.col(name).cast(pl.Float64, strict=False)

    return (
        pl.when(column.is_finite())
        .then(column)
        .otherwise(0.0)
    )


def rate_column(name, cap):
    """Clean a rate column and replace positive infinity with its training cap."""
    column = (
        pl.col(name)
        .cast(pl.Float64, strict=False)
        .fill_nan(None)
        .fill_null(0.0)
    )

    return (
        pl.when(column == float("inf"))
        .then(cap)
        .when(column < 0.0)
        .then(0.0)
        .otherwise(column)
    )


def safe_div(numerator, denominator):
    """Return zero when the denominator is not positive."""
    return (
        pl.when(denominator > 0)
        .then(numerator / denominator)
        .otherwise(0.0)
    )


# ============================================================
# CREATE THE SAME DATA SPLIT AS THE TRAINING SCRIPT
# ============================================================

def create_training_indices(labels):
    """Reproduce the model's stratified split and return training indices."""
    indices = np.arange(len(labels))

    train_val_indices, _test_indices = train_test_split(
        indices,
        test_size=TEST_SIZE,
        random_state=SEED,
        stratify=labels,
    )

    train_indices, _validation_indices = train_test_split(
        train_val_indices,
        test_size=VALIDATION_SIZE,
        random_state=SEED,
        stratify=labels[train_val_indices],
    )

    return train_indices


# ============================================================
# CALCULATE RATE CAPS USING TRAINING ROWS ONLY
# ============================================================

def compute_rate_caps(lf, train_indices):
    """Calculate the 99.9th percentile using training rows only."""
    train_rows = (
        lf.with_row_index("__row_idx")
        .filter(
            pl.col("__row_idx").is_in(train_indices.tolist())
        )
        .drop("__row_idx")
    )

    expressions = []

    for name in RATE_COLUMNS:
        column = pl.col(name).cast(pl.Float64, strict=False)

        valid_values = column.filter(
            column.is_finite() & (column >= 0.0)
        )

        expressions.append(
            valid_values.quantile(RATE_CAP_QUANTILE).alias(name)
        )

    result = train_rows.select(expressions).collect().row(
        0,
        named=True,
    )

    return {
        name: (
            float(result[name])
            if result[name] is not None
            else 0.0
        )
        for name in RATE_COLUMNS
    }


# ============================================================
# BUILD CONTEXT FEATURES
# ============================================================

def build_context_expressions(rate_caps):
    """Create the engineered context features in a stable order."""

    # Forward and backward packet/byte counts
    forward_packets = clip_min(
        numeric_column("Total Fwd Packets")
    )
    backward_packets = clip_min(
        numeric_column("Total Backward Packets")
    )
    forward_bytes = clip_min(
        numeric_column("Fwd Packets Length Total")
    )
    backward_bytes = clip_min(
        numeric_column("Bwd Packets Length Total")
    )

    total_packets = forward_packets + backward_packets
    total_bytes = forward_bytes + backward_bytes

    # Packet and byte balance
    packet_imbalance = safe_div(
        (forward_packets - backward_packets).abs(),
        total_packets,
    )
    byte_imbalance = safe_div(
        (forward_bytes - backward_bytes).abs(),
        total_bytes,
    )

    forward_packet_ratio = safe_div(
        forward_packets,
        total_packets,
    )
    backward_packet_ratio = safe_div(
        backward_packets,
        total_packets,
    )
    average_bytes_per_packet = safe_div(
        total_bytes,
        total_packets,
    )

    # Flow duration and traffic rates
    # Flow Duration is measured in microseconds.
    flow_duration = clip_min(
        numeric_column("Flow Duration")
    )

    packet_rate = rate_column(
        "Flow Packets/s",
        rate_caps["Flow Packets/s"],
    )
    byte_rate = rate_column(
        "Flow Bytes/s",
        rate_caps["Flow Bytes/s"],
    )

    duration_seconds = flow_duration / 1_000_000.0

    log_duration = duration_seconds.log1p()
    log_packet_rate = packet_rate.log1p()
    log_byte_rate = byte_rate.log1p()

    # Active and idle time ratio
    active_mean = clip_min(
        numeric_column("Active Mean")
    )
    idle_mean = clip_min(
        numeric_column("Idle Mean")
    )

    active_time_ratio = safe_div(
        active_mean,
        active_mean + idle_mean,
    )

    # TCP flag ratios
    syn_flags = clip_min(
        numeric_column("SYN Flag Count")
    )
    rst_flags = clip_min(
        numeric_column("RST Flag Count")
    )

    syn_flag_ratio = safe_div(
        syn_flags,
        total_packets,
    )
    rst_flag_ratio = safe_div(
        rst_flags,
        total_packets,
    )

    # Packet-size variability
    packet_mean = clip_min(
        numeric_column("Packet Length Mean")
    )
    packet_std = clip_min(
        numeric_column("Packet Length Std")
    )

    packet_size_variability = safe_div(
        packet_std,
        packet_mean,
    )

    # Protocol indicators
    # The prepared dataset contains TCP (6), UDP (17), and protocol 0.
    # There are no protocol-1 records, so an ICMP indicator is omitted.
    protocol = numeric_column("Protocol")

    protocol_tcp = (protocol == 6).cast(pl.Float64)
    protocol_udp = (protocol == 17).cast(pl.Float64)

    # Keep the feature names and ordering stable.
    features = {
        "ctx_packet_imbalance": packet_imbalance,
        "ctx_byte_imbalance": byte_imbalance,
        "ctx_forward_packet_ratio": forward_packet_ratio,
        "ctx_backward_packet_ratio": backward_packet_ratio,
        "ctx_average_bytes_per_packet": average_bytes_per_packet,
        "ctx_log_flow_duration_seconds": log_duration,
        "ctx_log_packet_rate": log_packet_rate,
        "ctx_log_byte_rate": log_byte_rate,
        "ctx_active_time_ratio": active_time_ratio,
        "ctx_syn_flag_ratio": syn_flag_ratio,
        "ctx_rst_flag_ratio": rst_flag_ratio,
        "ctx_packet_size_variability": packet_size_variability,
        "ctx_protocol_tcp": protocol_tcp,
        "ctx_protocol_udp": protocol_udp,
    }

    return {
        name: expression.cast(pl.Float32)
        for name, expression in features.items()
    }


# ============================================================
# MAIN PIPELINE
# ============================================================

def main():
    print("=" * 65)
    print("CONTEXT-AWARE ADAPTIVE FIREWALL - CONTEXT ENGINE")
    print("=" * 65)

    if not INPUT_PATH.exists():
        raise FileNotFoundError(
            f"Prepared dataset not found: {INPUT_PATH}\n"
            "Run prepare_dataset.py first."
        )

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    print(f"\nScanning dataset: {INPUT_PATH}")

    lf = pl.scan_parquet(INPUT_PATH)

    columns = lf.collect_schema().names()
    check_required_columns(columns)

    original_features = [
        column for column in columns
        if column != "Label"
    ]

    record_count = lf.select(pl.len()).collect().item()

    print(f"Input records: {record_count:,}")
    print(f"Original columns including label: {len(columns)}")

    # Read labels in the existing dataset order.
    labels = (
        lf.select(
            pl.col("Label")
            .cast(pl.String)
            .str.strip_chars()
            .alias("Label")
        )
        .collect()
        .get_column("Label")
        .to_numpy()
    )

    # Reproduce the model split so rate caps use training rows only.
    print("\nCreating stratified training indices...")

    train_indices = create_training_indices(labels)

    print(
        f"Training rows used to calculate caps: "
        f"{len(train_indices):,}"
    )

    # Calculate caps using training data only.
    print(
        "\nCalculating rate caps from training rows only "
        f"({RATE_CAP_QUANTILE * 100:.1f}th percentile)..."
    )

    rate_caps = compute_rate_caps(lf, train_indices)

    for name, cap in rate_caps.items():
        print(f"  {name}: {cap:,.4f}")

    # Apply the same training-derived caps to every row.
    expressions = build_context_expressions(rate_caps)
    context_features = list(expressions.keys())

    print("\nContext features created:")

    for name in context_features:
        print(f"  - {name}")

    print(f"\nWriting enriched dataset to: {OUTPUT_PATH}")

    (
        lf.with_columns([
            expression.alias(name)
            for name, expression in expressions.items()
        ])
        .sink_parquet(OUTPUT_PATH)
    )

    # Label counts for the report
    label_counts = (
        lf.group_by("Label")
        .agg(pl.len().alias("count"))
        .sort("Label")
        .collect()
    )

    report = {
        "input_file": str(INPUT_PATH),
        "output_file": str(OUTPUT_PATH),
        "records": record_count,
        "original_feature_count": len(original_features),
        "context_feature_count": len(context_features),
        "total_feature_count": (
            len(original_features) + len(context_features)
        ),
        "label_column": "Label",
        "context_features": context_features,
        "context_method": (
            "Flow-derived features computed independently for each record"
        ),
        "split_settings": {
            "seed": SEED,
            "test_size": TEST_SIZE,
            "validation_size_of_train_validation": VALIDATION_SIZE,
            "training_rows_for_rate_caps": int(len(train_indices)),
        },
        "data_handling": {
            "non_finite_values": (
                "NaN, null and infinite inputs become zero, "
                "except positive infinite rate values"
            ),
            "infinite_rates": (
                f"Positive infinity in {RATE_COLUMNS} is replaced using "
                f"the {RATE_CAP_QUANTILE} quantile calculated from "
                "training rows only"
            ),
            "rate_caps": rate_caps,
            "division": (
                "Zero-guarded; returns zero when the denominator "
                "is not positive"
            ),
            "output_dtype": "Float32",
        },
        "limitations": [
            "The prepared data has no timestamp column for temporal windows.",
            "The prepared data has no source or destination IP columns "
            "for host-level history.",
            "These features do not implement sliding-window historical context.",
            "Rate caps are calculated from training rows only and applied "
            "consistently to every row.",
            "Labels are used to reproduce the stratified split, but are not "
            "used as inputs to calculate context features.",
        ],
        "label_distribution": {
            str(row["Label"]): row["count"]
            for row in label_counts.to_dicts()
        },
    }

    REPORT_PATH.write_text(
        json.dumps(report, indent=2),
        encoding="utf-8",
    )

    print("\n" + "=" * 65)
    print("CONTEXT ENGINE COMPLETED")
    print("=" * 65)
    print(f"Records: {record_count:,}")
    print(f"Original features: {len(original_features)}")
    print(f"New context features: {len(context_features)}")
    print(
        "Total features including context: "
        f"{len(original_features) + len(context_features)}"
    )
    print(f"\nEnriched dataset: {OUTPUT_PATH}")
    print(f"Feature report: {REPORT_PATH}")

    print("\nLabel distribution:")
    print(label_counts)

    print("\nNext step: verify dataset alignment, then retrain the models.")


if __name__ == "__main__":
    main()
