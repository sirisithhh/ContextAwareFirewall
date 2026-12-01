import pandas as pd
import numpy as np


def calculate_context_risk(context_df, ml_probability):
    """
    Combine ML attack probability with contextual risk.

    Returns a risk score between 0 and 1.
    """

    context_score = (
        context_df["behavioral_score"] * 0.15
        + context_df["device_trust"].rsub(1) * 0.10
        + context_df["temporal_anomaly"] * 0.10
        + context_df["geographic_anomaly"] * 0.10
        + context_df["connection_frequency"] * 0.10
        + context_df["recent_attack_count"] * 0.10
        + context_df["failed_connection_rate"] * 0.10
        + context_df["session_risk"] * 0.10
        + context_df["protocol_deviation"] * 0.075
        + context_df["service_deviation"] * 0.075
    )

    risk_score = (
        0.70 * ml_probability
        + 0.30 * context_score
    )

    return np.clip(risk_score, 0, 1)


def classify_severity(risk_score):

    if risk_score < 0.60:
        return "INFO"

    elif risk_score < 0.70:
        return "WARNING"

    elif risk_score <= 0.85:
        return "HIGH"

    else:
        return "CRITICAL"


def firewall_action(risk_score):

    if risk_score < 0.60:
        return "ALLOW"

    elif risk_score < 0.70:
        return "MONITOR"

    else:
        return "BLOCK"


def evaluate_context(context_path, probability_path):

    context_df = pd.read_csv(context_path)
    probabilities = np.load(probability_path)

    if len(context_df) != len(probabilities):
        raise ValueError(
            "Context data and ML probabilities have different lengths."
        )

    result = context_df.copy()

    result["ml_probability"] = probabilities

    result["risk_score"] = calculate_context_risk(
        context_df,
        probabilities
    )

    result["severity"] = result["risk_score"].apply(
        classify_severity
    )

    result["action"] = result["risk_score"].apply(
        firewall_action
    )

    return result


if __name__ == "__main__":

    print("Context-aware risk engine loaded successfully.")
