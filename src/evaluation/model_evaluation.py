import os
import numpy as np
import pandas as pd
import tensorflow as tf

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    roc_curve,
    auc,
    precision_recall_curve,
    average_precision_score
)


# ---------------------------------------------------------
# Paths
# ---------------------------------------------------------

X_TEST = "data/processed/X_test.npy"
Y_TEST = "data/processed/y_test.npy"

MODELS = {
    "DNN": "models/dnn/dnn_model.keras",
    "RNN": "models/rnn/rnn_model.keras",
    "LSTM": "models/lstm/lstm_model.keras",
}

RESULT_DIR = "results/evaluation"
PLOT_DIR = "plots/evaluation"

os.makedirs(RESULT_DIR, exist_ok=True)
os.makedirs(PLOT_DIR, exist_ok=True)


# ---------------------------------------------------------
# Sequence creation
# ---------------------------------------------------------

def create_sequences(X, y, sequence_length):

    X_seq = []
    y_seq = []

    for i in range(
        sequence_length - 1,
        len(X)
    ):

        X_seq.append(
            X[
                i - sequence_length + 1:
                i + 1
            ]
        )

        y_seq.append(
            y[i]
        )

    return (
        np.array(X_seq),
        np.array(y_seq)
    )


# ---------------------------------------------------------
# Load test data
# ---------------------------------------------------------

print("Loading test data...")

X_test = np.load(X_TEST)
y_test = np.load(Y_TEST)

print(
    "Original X_test shape:",
    X_test.shape
)

print(
    "Original y_test shape:",
    y_test.shape
)


# ---------------------------------------------------------
# Evaluate models
# ---------------------------------------------------------

summary = []


for model_name, model_path in MODELS.items():

    print()
    print("=" * 60)
    print("Evaluating:", model_name)
    print("=" * 60)

    if not os.path.exists(model_path):

        print(
            "Model not found:",
            model_path
        )

        continue


    # -----------------------------------------------------
    # Prepare input according to model architecture
    # -----------------------------------------------------

    if model_name == "DNN":

        X_eval = X_test
        y_eval = y_test

    elif model_name == "RNN":

        X_eval, y_eval = create_sequences(
            X_test,
            y_test,
            sequence_length=10
        )

    elif model_name == "LSTM":

        X_eval, y_eval = create_sequences(
            X_test,
            y_test,
            sequence_length=20
        )

    else:

        raise ValueError(
            f"Unknown model: {model_name}"
        )


    print(
        "Evaluation input shape:",
        X_eval.shape
    )

    print(
        "Evaluation target shape:",
        y_eval.shape
    )


    # -----------------------------------------------------
    # Load model
    # -----------------------------------------------------

    model = tf.keras.models.load_model(
        model_path
    )


    # -----------------------------------------------------
    # Generate probabilities
    # -----------------------------------------------------

    probabilities = model.predict(
        X_eval,
        batch_size=512,
        verbose=0
    ).reshape(-1)


    predictions = (
        probabilities >= 0.5
    ).astype(int)


    # -----------------------------------------------------
    # Metrics
    # -----------------------------------------------------

    accuracy = accuracy_score(
        y_eval,
        predictions
    )

    precision = precision_score(
        y_eval,
        predictions,
        zero_division=0
    )

    recall = recall_score(
        y_eval,
        predictions,
        zero_division=0
    )

    f1 = f1_score(
        y_eval,
        predictions,
        zero_division=0
    )


    # -----------------------------------------------------
    # Confusion matrix
    # -----------------------------------------------------

    cm = confusion_matrix(
        y_eval,
        predictions
    )

    tn, fp, fn, tp = cm.ravel()


    fpr_value = fp / (
        fp + tn
    )


    # -----------------------------------------------------
    # ROC
    # -----------------------------------------------------

    roc_fpr, roc_tpr, _ = roc_curve(
        y_eval,
        probabilities
    )

    roc_auc = auc(
        roc_fpr,
        roc_tpr
    )


    # -----------------------------------------------------
    # Precision-Recall
    # -----------------------------------------------------

    pr_precision, pr_recall, _ = (
        precision_recall_curve(
            y_eval,
            probabilities
        )
    )

    average_precision = (
        average_precision_score(
            y_eval,
            probabilities
        )
    )


    # -----------------------------------------------------
    # Store metrics
    # -----------------------------------------------------

    summary.append({

        "Model": model_name,

        "Accuracy": accuracy,

        "Precision": precision,

        "Recall": recall,

        "F1": f1,

        "FPR": fpr_value,

        "ROC_AUC": roc_auc,

        "Average_Precision":
            average_precision,

        "TN": tn,

        "FP": fp,

        "FN": fn,

        "TP": tp
    })


    # -----------------------------------------------------
    # Save probabilities
    # -----------------------------------------------------

    np.save(
        f"{RESULT_DIR}/"
        f"{model_name.lower()}_probabilities.npy",
        probabilities
    )


    # -----------------------------------------------------
    # Save predictions
    # -----------------------------------------------------

    np.save(
        f"{RESULT_DIR}/"
        f"{model_name.lower()}_predictions.npy",
        predictions
    )


    # -----------------------------------------------------
    # Save confusion matrix
    # -----------------------------------------------------

    np.savetxt(
        f"{RESULT_DIR}/"
        f"{model_name.lower()}_confusion_matrix.csv",

        cm,

        delimiter=",",

        fmt="%d"
    )


    # -----------------------------------------------------
    # Print results
    # -----------------------------------------------------

    print()

    print(
        "Accuracy :",
        round(accuracy, 4)
    )

    print(
        "Precision:",
        round(precision, 4)
    )

    print(
        "Recall   :",
        round(recall, 4)
    )

    print(
        "F1       :",
        round(f1, 4)
    )

    print(
        "FPR      :",
        round(fpr_value, 4)
    )

    print(
        "ROC-AUC  :",
        round(roc_auc, 4)
    )


# ---------------------------------------------------------
# Save summary
# ---------------------------------------------------------

summary_df = pd.DataFrame(
    summary
)


summary_df.to_csv(
    f"{RESULT_DIR}/"
    "complete_model_evaluation.csv",

    index=False
)


print()
print("=" * 60)
print("FINAL MODEL EVALUATION")
print("=" * 60)

print(
    summary_df.to_string(
        index=False
    )
)

print()

print(
    "Saved:",
    f"{RESULT_DIR}/"
    "complete_model_evaluation.csv"
)
