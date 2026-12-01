from pathlib import Path
import json

import numpy as np
import polars as pl
import tensorflow as tf
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler, LabelEncoder
from sklearn.metrics import (accuracy_score, precision_recall_fscore_support,
                             classification_report, confusion_matrix)

DATASET_PATH = Path(__file__).resolve().parent / "processed" / "prepared_dataset.parquet"
OUT = Path(__file__).resolve().parent / "results"
OUT.mkdir(parents=True, exist_ok=True)
SEED, EPOCHS, BATCH = 42, 30, 1024

tf.keras.utils.set_random_seed(SEED)


def split(X, y, size):
    ok = np.bincount(y).min() >= 2
    return train_test_split(X, y, test_size=size, random_state=SEED,
                            stratify=y if ok else None)


def main():
    print("BASELINE DNN - CONTEXT-AWARE ADAPTIVE FIREWALL")

    # 1. Load (cast fails loudly if a non-numeric column slipped in)
    df = pl.read_parquet(DATASET_PATH)
    assert "Label" in df.columns, "Label column is missing"
    feats = [c for c in df.columns if c != "Label"]
    X = df.select(pl.col(feats).cast(pl.Float32)).to_numpy()
    X[~np.isfinite(X)] = np.nan

    le = LabelEncoder()
    y = le.fit_transform(df["Label"].cast(pl.Utf8).to_numpy())
    k = len(le.classes_)
    del df
    print(f"Samples: {len(X):,} | Features: {X.shape[1]} | Classes: {k}")

    # 2. Stratified train / val / test split
    X_tr, X_te, y_tr, y_te = split(X, y, 0.20)
    del X
    X_tr, X_val, y_tr, y_val = split(X_tr, y_tr, 0.15)

    # 3. Median imputation (train medians only)
    med = np.nan_to_num(np.nanmedian(X_tr, axis=0), nan=0.0).astype(np.float32)
    for A in (X_tr, X_val, X_te):
        np.copyto(A, med, where=np.isnan(A))

    # 4. log1p on non-negative columns, then scale and clip
    log_mask = X_tr.min(axis=0) >= 0
    for A in (X_tr, X_val, X_te):
        A[:, log_mask] = np.log1p(A[:, log_mask])
    sc = StandardScaler().fit(X_tr)
    X_tr, X_val, X_te = (np.clip(sc.transform(A), -10, 10).astype(np.float32)
                         for A in (X_tr, X_val, X_te))

    # 5. Class weights (square-root inverse frequency)
    cnt = np.bincount(y_tr, minlength=k)
    w = (cnt.sum() / (k * np.maximum(cnt, 1))) ** 0.5
    class_weight = {i: float(w[i]) for i in range(k)}

    # 6. Model
    model = tf.keras.Sequential([
        tf.keras.layers.Input(shape=(X_tr.shape[1],)),
        tf.keras.layers.Dense(128, activation="relu"),
        tf.keras.layers.BatchNormalization(),
        tf.keras.layers.Dropout(0.30),
        tf.keras.layers.Dense(64, activation="relu"),
        tf.keras.layers.BatchNormalization(),
        tf.keras.layers.Dropout(0.25),
        tf.keras.layers.Dense(32, activation="relu"),
        tf.keras.layers.Dense(k, activation="softmax"),
    ])
    model.compile(optimizer=tf.keras.optimizers.Adam(1e-3),
                  loss="sparse_categorical_crossentropy", metrics=["accuracy"])
    model.summary()

    # 7. Train
    history = model.fit(
        X_tr, y_tr, validation_data=(X_val, y_val),
        epochs=EPOCHS, batch_size=BATCH, class_weight=class_weight,
        callbacks=[
            tf.keras.callbacks.EarlyStopping(monitor="val_loss", patience=5,
                                             restore_best_weights=True),
            tf.keras.callbacks.ReduceLROnPlateau(factor=0.5, patience=2),
        ],
    )

    # 8. Evaluate
    y_pred = model.predict(X_te, batch_size=BATCH).argmax(axis=1)
    acc = accuracy_score(y_te, y_pred)
    p, r, f1, _ = precision_recall_fscore_support(
        y_te, y_pred, average="macro", zero_division=0)
    print(f"\nAccuracy: {acc:.4f} | Macro P: {p:.4f} | R: {r:.4f} | F1: {f1:.4f}")

    labels = np.arange(k)
    names = [str(c) for c in le.classes_]
    report = classification_report(y_te, y_pred, labels=labels,
                                   target_names=names, zero_division=0)
    print(report)

    # 9. Save everything the dashboard needs
    model.save(OUT / "baseline_dnn.keras")
    np.savez(OUT / "preprocess.npz", features=np.array(feats), classes=le.classes_,
             median=med, log_mask=log_mask, mean=sc.mean_, scale=sc.scale_)
    (OUT / "classification_report.txt").write_text(report)
    json.dump({k_: [float(v) for v in vals] for k_, vals in history.history.items()},
              open(OUT / "history.json", "w"))

    cm = confusion_matrix(y_te, y_pred, labels=labels)
    pl.DataFrame({"true_label": names,
                  **{n: cm[:, i] for i, n in enumerate(names)}}
                 ).write_csv(OUT / "confusion_matrix.csv")

    json.dump({"model": "Baseline DNN", "train": len(X_tr), "val": len(X_val),
               "test": len(X_te), "features": X_tr.shape[1], "classes": k,
               "accuracy": acc, "macro_precision": p, "macro_recall": r,
               "macro_f1": f1},
              open(OUT / "baseline_metrics.json", "w"), indent=4)
    print("BASELINE TRAINING COMPLETE")


if __name__ == "__main__":
    main()