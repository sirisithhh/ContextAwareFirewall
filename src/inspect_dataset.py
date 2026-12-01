import pandas as pd

TRAIN_PATH = "data/raw/KDDTrain+.txt"
TEST_PATH = "data/raw/KDDTest+.txt"

FEATURE_NAMES = [
    "duration",
    "protocol_type",
    "service",
    "flag",
    "src_bytes",
    "dst_bytes",
    "land",
    "wrong_fragment",
    "urgent",
    "hot",
    "num_failed_logins",
    "logged_in",
    "num_compromised",
    "root_shell",
    "su_attempted",
    "num_root",
    "num_file_creations",
    "num_shells",
    "num_access_files",
    "num_outbound_cmds",
    "is_host_login",
    "is_guest_login",
    "count",
    "srv_count",
    "serror_rate",
    "srv_serror_rate",
    "rerror_rate",
    "srv_rerror_rate",
    "same_srv_rate",
    "diff_srv_rate",
    "srv_diff_host_rate",
    "dst_host_count",
    "dst_host_srv_count",
    "dst_host_same_srv_rate",
    "dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate",
    "dst_host_srv_diff_host_rate",
    "dst_host_serror_rate",
    "dst_host_srv_serror_rate",
    "dst_host_rerror_rate",
    "dst_host_srv_rerror_rate",
]

COLUMNS = FEATURE_NAMES + ["attack_type", "difficulty"]


def inspect_dataset(path, name):
    print("=" * 70)
    print(name)
    print("=" * 70)

    df = pd.read_csv(
        path,
        header=None,
        names=COLUMNS
    )

    print(f"Shape: {df.shape}")
    print(f"Number of columns: {len(df.columns)}")
    print()

    print("Column names:")
    print(df.columns.tolist())
    print()

    print("Data types:")
    print(df.dtypes)
    print()

    print("Missing values:")
    print(df.isnull().sum().sum())
    print()

    print("Attack type distribution:")
    print(df["attack_type"].value_counts())
    print()

    print("Difficulty distribution:")
    print(df["difficulty"].value_counts().sort_index())
    print()

    print("Categorical columns:")
    categorical = df.select_dtypes(include=["object"]).columns.tolist()
    print(categorical)
    print()

    print("Numerical columns:")
    numerical = df.select_dtypes(exclude=["object"]).columns.tolist()
    print(numerical)
    print()

    print("First 5 rows:")
    print(df.head())
    print()


inspect_dataset(TRAIN_PATH, "KDDTrain+")

inspect_dataset(TEST_PATH, "KDDTest+")
