
from pathlib import Path
import polars as pl

# Folder containing the 10 Parquet dataset files
DATASET_DIR = Path(__file__).resolve().parent / "dataset"


def inspect_file(file_path):
    print("\n" + "=" * 80)
    print(f"FILE: {file_path.name}")
    print("=" * 80)

    try:
        # Load the complete dataset file
        df = pl.read_parquet(file_path)

        print(f"\nTotal rows: {df.height:,}")
        print(f"Total columns: {len(df.columns)}")

        # Display label distribution
        print("\n1. LABEL DISTRIBUTION")

        if "Label" in df.columns:
            label_counts = (
                df.group_by("Label")
                .len()
                .sort("len", descending=True)
            )

            print(label_counts)

            print("\nLabel percentages:")
            label_percentages = (
                df.group_by("Label")
                .len()
                .with_columns(
                    (
                        pl.col("len") / df.height * 100
                    ).alias("Percentage")
                )
                .sort("len", descending=True)
            )

            print(label_percentages)
        else:
            print("WARNING: No 'Label' column found.")

        # Check missing values
        print("\n2. MISSING VALUES")

        missing_counts = df.null_count()
        missing_found = False

        for column in df.columns:
            count = missing_counts[column][0]

            if count > 0:
                print(f"{column}: {count:,} missing values")
                missing_found = True

        if not missing_found:
            print("No null values detected.")

        # Check NaN and infinite numeric values
        print("\n3. NON-FINITE NUMERIC VALUES")

        numeric_columns = [
            column
            for column, dtype in zip(df.columns, df.dtypes)
            if dtype.is_numeric()
        ]

        non_finite_found = False

        for column in numeric_columns:
            try:
                count = df.select(
                    (~pl.col(column).is_finite())
                    .fill_null(False)
                    .sum()
                ).item()

                if count > 0:
                    print(f"{column}: {count:,} non-finite values")
                    non_finite_found = True

            except Exception as error:
                print(f"Could not check {column}: {error}")

        if not non_finite_found:
            print("No NaN or infinite numeric values detected.")

        # Check duplicate rows
        print("\n4. DUPLICATE ROWS")

        duplicate_count = df.height - df.unique().height
        print(f"Duplicate rows: {duplicate_count:,}")

        # Show column names and data types
        print("\n5. COLUMN NAMES AND DATA TYPES")

        for column, dtype in zip(df.columns, df.dtypes):
            print(f"{column}: {dtype}")

        # Show a small sample
        print("\n6. FIRST FIVE ROWS")
        print(df.head(5))

    except Exception as error:
        print(f"\nERROR while inspecting {file_path.name}:")
        print(error)


def main():
    if not DATASET_DIR.exists():
        print(f"ERROR: Dataset folder not found: {DATASET_DIR.resolve()}")
        print("Make sure this script is in your project root and")
        print("your Parquet files are inside the 'dataset' folder.")
        return

    files = sorted(DATASET_DIR.glob("*.parquet"))

    if not files:
        print("No Parquet files found in the dataset folder.")
        return

    print(f"Found {len(files)} Parquet files.")
    print("Starting dataset audit...\n")

    for file_path in files:
        inspect_file(file_path)

    print("\n" + "=" * 80)
    print("DATASET AUDIT COMPLETE!")
    print("=" * 80)


if __name__ == "__main__":
    main()
