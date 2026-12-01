import numpy as np
import pandas as pd

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix
)


models = {
    "DNN": (
        "results/dnn_predictions.npy",
        "data/processed/y_test.npy"
    ),

    "RNN": (
        "results/rnn_predictions.npy",
        "data/processed/sequences/y_test_rnn.npy"
    ),

    "LSTM": (
        "results/lstm_predictions.npy",
        "data/processed/sequences/y_test_lstm.npy"
    )
}


results = []

for name, (prediction_path, target_path) in models.items():

    y_pred = np.load(prediction_path)
    y_test = np.load(target_path)

    accuracy = accuracy_score(y_test, y_pred)

    precision = precision_score(
        y_test,
        y_pred,
        zero_division=0
    )

    recall = recall_score(
        y_test,
        y_pred,
        zero_division=0
    )

    f1 = f1_score(
        y_test,
        y_pred,
        zero_division=0
    )

    tn, fp, fn, tp = confusion_matrix(
        y_test,
        y_pred
    ).ravel()

    fpr = fp / (fp + tn)

    results.append({
        "Model": name,
        "Accuracy": accuracy,
        "Precision": precision,
        "Recall": recall,
        "F1": f1,
        "FPR": fpr
    })


df = pd.DataFrame(results)

print()
print(df.to_string(index=False))

df.to_csv(
    "results/model_comparison.csv",
    index=False
)

print()
print("Saved results/model_comparison.csv")
