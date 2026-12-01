"""
Scores live flows with the context-enhanced DNN (CSE-CIC-IDS2018), using the
same preprocessing (train_context_model.transform_features) and risk formula
(risk_engine.calculate_risk_scores) as the offline evaluation.
"""

import json
import os

os.environ.setdefault("TF_CPP_MIN_LOG_LEVEL", "3")

import numpy as np

MODEL_DIR = "results/retrained_cic"

SEVERITY = {
    "benign": 0.0, "bot": 0.85, "ddos attack-hoic": 1.00, "ddos attack-loic-udp": 0.95,
    "ddos attacks-loic-http": 0.95, "dos attacks-hulk": 0.95, "dos attacks-goldeneye": 0.85,
    "dos attacks-slowloris": 0.80, "dos attacks-slowhttptest": 0.80,
    "ftp-bruteforce": 0.75, "ssh-bruteforce": 0.75, "brute force -web": 0.70,
    "brute force -xss": 0.70, "sql injection": 0.90, "infilteration": 0.90,
}


class Detector:
    def __init__(self, model_dir=MODEL_DIR):
        import tensorflow as tf
        self.model = tf.keras.models.load_model(f"{model_dir}/context_dnn.keras")
        p = np.load(f"{model_dir}/context_dnn_preprocessing.npz")
        self.p = {k: p[k] for k in p.files}
        self.classes = json.load(open(f"{model_dir}/comparison_metrics.json"))["classes"]
        self.benign = self.classes.index("Benign")
        self.sev = np.array([SEVERITY.get(c.lower(), 0.70) for c in self.classes])

    def _transform(self, X):
        p = self.p
        X = X.astype(np.float64).copy()
        X[~np.isfinite(X)] = np.nan
        r, c = np.where(np.isnan(X))
        X[r, c] = p["medians"][c]
        lc = p["log_columns"].astype(bool)
        X[:, lc] = np.log1p(np.maximum(X[:, lc], 0))
        scale = np.where(p["scaler_scale"] == 0, 1.0, p["scaler_scale"])
        return np.clip((X - p["scaler_mean"]) / scale, -10, 10).astype(np.float32)

    def score(self, feature_rows):
        """-> list of (risk 0-100, attack_probability, predicted_class)."""
        if not feature_rows:
            return []
        probs = self.model.predict(self._transform(np.array(feature_rows)), verbose=0)
        att = probs.copy(); att[:, self.benign] = 0.0
        attack_p = np.clip(1.0 - probs[:, self.benign], 0, 1)
        risk = np.clip(100 * (0.8 * attack_p + 0.2 * (att * self.sev).sum(1)), 0, 100)
        pred = [self.classes[i] for i in probs.argmax(1)]
        return list(zip(risk.tolist(), attack_p.tolist(), pred))
