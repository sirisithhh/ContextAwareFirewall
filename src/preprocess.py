import os
import joblib
import numpy as np
import pandas as pd

from sklearn.compose import ColumnTransformer
from sklearn.preprocessing import OneHotEncoder, StandardScaler
from imblearn.over_sampling import SMOTE


TRAIN_PATH = "data/raw/KDDTrain+.txt"
TEST_PATH = "data/raw/KDDTest+.txt"

OUTPUT_DIR = "data/processed"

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

CATEGORICAL = [
    "protocol_type",
    "service",
    "flag",
]

NUMERICAL = [
    column for column in FEATURE_NAMES
    if column not in CATEGORICAL
]


def load_dataset(path):
    return pd.read_csv(
        path,
        header=None,
        names=COLUMNS
    )


def create_binary_target(df):
    return (df["attack_type"] != "normal").astype(np.int32)


def main():

    os.makedirs(OUTPUT_DIR, exist_ok=True)

    print("Loading datasets...")

    train_df = load_dataset(TRAIN_PATH)
    test_df = load_dataset(TEST_PATH)

    print("Training shape:", train_df.shape)
    print("Test shape:", test_df.shape)

    X_train_raw = train_df[FEATURE_NAMES].copy()
    X_test_raw = test_df[FEATURE_NAMES].copy()

    y_train = create_binary_target(train_df)
    y_test = create_binary_target(test_df)

    print()
    print("Original target distribution:")
    print("Train:")
    print(y_train.value_counts().sort_index())
    print()
    print("Test:")
    print(y_test.value_counts().sort_index())

    preprocessor = ColumnTransformer(
        transformers=[
            (
                "categorical",
                OneHotEncoder(
                    handle_unknown="ignore",
                    sparse=False
                ),
                CATEGORICAL
            ),
            (
                "numerical",
                StandardScaler(),
                NUMERICAL
            )
        ]
    )

    print()
    print("Fitting preprocessing pipeline...")

    X_train = preprocessor.fit_transform(X_train_raw)
    X_test = preprocessor.transform(X_test_raw)

    X_train = X_train.astype(np.float32)
    X_test = X_test.astype(np.float32)

    print("Encoded training shape:", X_train.shape)
    print("Encoded test shape:", X_test.shape)

    print()
    print("Applying SMOTE to training data only...")

    smote = SMOTE(
        random_state=42
    )

    X_train_smote, y_train_smote = smote.fit_resample(
        X_train,
        y_train
    )

    print("After SMOTE:")
    print("Training shape:", X_train_smote.shape)
    print("Target distribution:")
    print(pd.Series(y_train_smote).value_counts().sort_index())

    print()
    print("Saving processed data...")

    np.save(
        f"{OUTPUT_DIR}/X_train.npy",
        X_train_smote
    )

    np.save(
        f"{OUTPUT_DIR}/y_train.npy",
        y_train_smote
    )

    np.save(
        f"{OUTPUT_DIR}/X_test.npy",
        X_test
    )

    np.save(
        f"{OUTPUT_DIR}/y_test.npy",
        y_test
    )

    joblib.dump(
        preprocessor,
        f"{OUTPUT_DIR}/preprocessor.joblib"
    )

    print()
    print("Saved:")
    print("X_train.npy")
    print("y_train.npy")
    print("X_test.npy")
    print("y_test.npy")
    print("preprocessor.joblib")


if __name__ == "__main__":
    main()
