
from pathlib import Path
import polars as pl

# --------------------------------------------------
# CONFIGURATION
# --------------------------------------------------

DATASET_DIR = Path(__file__).resolve().parent / "dataset"
OUTPUT_DIR = Path(__file__).resolve().parent / "processed"
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

MAX_ROWS_PER_LABEL = 20_000
SAMPLE_SEED = 42

OUTPUT_DATASET = OUTPUT_DIR / "prepared_dataset.parquet"
OUTPUT_SUMMARY = OUTPUT_DIR / "label_distribution.csv"


def main():
    files = sorted(DATASET_DIR.glob("*.parquet"))

    if not files:
        print(f"ERROR: No Parquet files found in {DATASET_DIR.resolve()}")
        return

    print(f"Found {len(files)} Parquet files.")
    print("Preparing data...\n")

    sampled_parts = []

    # Read and sample one file at a time
    for file_index, file_path in enumerate(files):
        print(f"[{file_index + 1}/{len(files)}] Reading: {file_path.name}")

        try:
            df = pl.read_parquet(file_path)

            if "Label" not in df.columns:
                print("Skipping file: Label column not found.")
                continue

            # Normalize label type while preserving attack names
            df = df.with_columns(
                pl.col("Label").cast(pl.String).str.strip_chars()
            )

            # Remove rows with missing labels
            df = df.filter(
                pl.col("Label").is_not_null()
                & (pl.col("Label") != "")
            )

            # Convert numeric features to Float32 so schemas
            # remain consistent across files.
            feature_columns = [
                column for column in df.columns
                if column != "Label"
            ]

            numeric_columns = [
                column
                for column, dtype in zip(df.columns, df.dtypes)
                if column != "Label" and dtype.is_numeric()
            ]

            if len(numeric_columns) != len(feature_columns):
                non_numeric = [
                    column for column in feature_columns
                    if column not in numeric_columns
                ]
                print(
                    "WARNING: Non-numeric feature columns found:",
                    non_numeric
                )

            df = df.with_columns([
                pl.col(column).cast(pl.Float32, strict=False)
                for column in numeric_columns
            ])

            # Replace NaN and infinite feature values with null.
            # Then remove rows containing invalid feature values.
            if numeric_columns:
                df = df.with_columns([
                    pl.when(pl.col(column).is_finite())
                    .then(pl.col(column))
                    .otherwise(None)
                    .alias(column)
                    for column in numeric_columns
                ])

                df = df.drop_nulls(subset=numeric_columns)

            # Keep a manageable number of examples per label
            labels = df.get_column("Label").unique().to_list()

            for label in labels:
                label_df = df.filter(pl.col("Label") == label)

                if label_df.height > MAX_ROWS_PER_LABEL:
                    label_df = label_df.sample(
                        n=MAX_ROWS_PER_LABEL,
                        seed=SAMPLE_SEED
                    )

                if label_df.height > 0:
                    sampled_parts.append(label_df)

            print(f"  Rows retained from this file: {df.height:,}")

        except Exception as error:
            print(f"ERROR processing {file_path.name}: {error}")
            return

    if not sampled_parts:
        print("ERROR: No usable data was collected.")
        return

    print("\nCombining sampled data...")

    # Combine data from all files, allowing compatible type differences
    combined_df = pl.concat(
        sampled_parts,
        how="diagonal_relaxed"
    )

    # Apply a final limit per label across the combined dataset
    final_parts = []
    labels = combined_df.get_column("Label").unique().to_list()

    for label in labels:
        label_df = combined_df.filter(pl.col("Label") == label)

        if label_df.height > MAX_ROWS_PER_LABEL:
            label_df = label_df.sample(
                n=MAX_ROWS_PER_LABEL,
                seed=SAMPLE_SEED
            )

        final_parts.append(label_df)

    prepared_df = pl.concat(final_parts, how="vertical_relaxed")

    # Shuffle rows so labels are not grouped together
    prepared_df = prepared_df.sample(
        fraction=1.0,
        shuffle=True,
        seed=SAMPLE_SEED
    )

    # Save prepared dataset
    prepared_df.write_parquet(OUTPUT_DATASET)

    # Generate final label report
    summary = (
        prepared_df.group_by("Label")
        .len()
        .with_columns(
            (
                pl.col("len") / prepared_df.height * 100
            ).round(4).alias("Percentage")
        )
        .sort("len", descending=True)
    )

    summary.write_csv(OUTPUT_SUMMARY)

    print("\n" + "=" * 65)
    print("DATA PREPARATION COMPLETE!")
    print("=" * 65)
    print(f"Total rows: {prepared_df.height:,}")
    print(f"Total feature columns: {len(prepared_df.columns) - 1}")
    print(f"Total labels: {prepared_df['Label'].n_unique()}")

    print("\nFinal label distribution:")
    print(summary)

    print(f"\nPrepared dataset saved to: {OUTPUT_DATASET}")
    print(f"Label report saved to: {OUTPUT_SUMMARY}")


if __name__ == "__main__":
    main()
