import numpy as np
import pandas as pd


CONTEXT_FEATURES = [
    "behavioral_score",
    "device_trust",
    "temporal_anomaly",
    "geographic_anomaly",
    "connection_frequency",
    "recent_attack_count",
    "failed_connection_rate",
    "session_risk",
    "protocol_deviation",
    "service_deviation",
]


def generate_context_features(df):
    """
    Generate reconstructed context-aware features.

    These features represent the contextual layer of the
    Context-Aware Adaptive Firewall.
    """

    context = pd.DataFrame(index=df.index)

    # ---------------------------------------------------------
    # 1. Behavioral score
    # ---------------------------------------------------------
    context["behavioral_score"] = (
        df["count"] / (df["count"].max() + 1e-8)
    ).clip(0, 1)

    # ---------------------------------------------------------
    # 2. Device trust
    # ---------------------------------------------------------
    context["device_trust"] = np.where(
        df["is_guest_login"] == 1,
        0.3,
        0.8
    )

    # ---------------------------------------------------------
    # 3. Temporal anomaly
    # ---------------------------------------------------------
    context["temporal_anomaly"] = (
        df["duration"] / (df["duration"].max() + 1e-8)
    ).clip(0, 1)

    # ---------------------------------------------------------
    # 4. Geographic anomaly
    # ---------------------------------------------------------
    # NSL-KDD does not contain geographic information.
    # Therefore this is a reconstructed contextual indicator.
    context["geographic_anomaly"] = np.where(
        df["is_guest_login"] == 1,
        0.7,
        0.1
    )

    # ---------------------------------------------------------
    # 5. Connection frequency
    # ---------------------------------------------------------
    context["connection_frequency"] = (
        df["srv_count"] / (df["srv_count"].max() + 1e-8)
    ).clip(0, 1)

    # ---------------------------------------------------------
    # 6. Recent attack count
    # ---------------------------------------------------------
    context["recent_attack_count"] = (
        df["serror_rate"] +
        df["rerror_rate"]
    ) / 2.0

    context["recent_attack_count"] = context[
        "recent_attack_count"
    ].clip(0, 1)

    # ---------------------------------------------------------
    # 7. Failed connection rate
    # ---------------------------------------------------------
    context["failed_connection_rate"] = (
        df["serror_rate"] +
        df["srv_serror_rate"] +
        df["rerror_rate"] +
        df["srv_rerror_rate"]
    ) / 4.0

    context["failed_connection_rate"] = context[
        "failed_connection_rate"
    ].clip(0, 1)

    # ---------------------------------------------------------
    # 8. Session risk
    # ---------------------------------------------------------
    context["session_risk"] = (
        context["behavioral_score"] * 0.5
        + context["failed_connection_rate"] * 0.5
    ).clip(0, 1)

    # ---------------------------------------------------------
    # 9. Protocol deviation
    # ---------------------------------------------------------
    context["protocol_deviation"] = np.where(
        df["logged_in"] == 1,
        0.1,
        0.5
    )

    # ---------------------------------------------------------
    # 10. Service deviation
    # ---------------------------------------------------------
    context["service_deviation"] = np.where(
        df["diff_srv_rate"] > 0.5,
        0.8,
        0.1
    )

    return context[CONTEXT_FEATURES]


if __name__ == "__main__":

    print("Loading NSL-KDD test data...")

    feature_names = [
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

    columns = feature_names + ["attack_type", "difficulty"]

    train_path = "data/raw/KDDTrain+.txt"
    test_path = "data/raw/KDDTest+.txt"

    train_df = pd.read_csv(
        train_path,
        header=None,
        names=columns
    )

    test_df = pd.read_csv(
        test_path,
        header=None,
        names=columns
    )

    print("Generating context features...")

    train_context = generate_context_features(train_df)
    test_context = generate_context_features(test_df)

    print()
    print("Context feature list:")
    print(CONTEXT_FEATURES)

    print()
    print("Training context shape:", train_context.shape)
    print("Testing context shape:", test_context.shape)

    print()
    print("Training context statistics:")
    print(train_context.describe())

    train_context.to_csv(
        "results/context/train_context_features.csv",
        index=False
    )

    test_context.to_csv(
        "results/context/test_context_features.csv",
        index=False
    )

    print()
    print("Context features saved successfully.")
