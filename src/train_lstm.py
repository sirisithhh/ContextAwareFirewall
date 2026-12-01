import os
import time
import random

import numpy as np
import tensorflow as tf

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix
)


SEED = 42

random.seed(SEED)
np.random.seed(SEED)
tf.random.set_seed(SEED)

os.makedirs("models/lstm", exist_ok=True)

X_train = np.load(
    "data/processed/sequences/X_train_lstm.npy"
)

y_train = np.load(
    "data/processed/sequences/y_train_lstm.npy"
)

X_test = np.load(
    "data/processed/sequences/X_test_lstm.npy"
)

y_test = np.load(
    "data/processed/sequences/y_test_lstm.npy"
)

print("Training:", X_train.shape)
print("Test    :", X_test.shape)

model = tf.keras.Sequential([
    tf.keras.layers.Input(
        shape=(X_train.shape[1], X_train.shape[2])
    ),

    tf.keras.layers.LSTM(
        128,
        return_sequences=True
    ),

    tf.keras.layers.Dropout(0.2),

    tf.keras.layers.LSTM(
        64
    ),

    tf.keras.layers.Dropout(0.2),

    tf.keras.layers.Dense(
        64,
        activation="relu"
    ),

    tf.keras.layers.Dense(
        1,
        activation="sigmoid"
    )
])

optimizer = tf.keras.optimizers.Adam(
    learning_rate=5e-4,
    clipnorm=1.0
)

model.compile(
    optimizer=optimizer,
    loss="binary_crossentropy",
    metrics=["accuracy"]
)

early_stopping = tf.keras.callbacks.EarlyStopping(
    monitor="val_loss",
    patience=7,
    restore_best_weights=True
)

start_time = time.time()

history = model.fit(
    X_train,
    y_train,
    validation_split=0.2,
    epochs=50,
    batch_size=256,
    callbacks=[early_stopping],
    verbose=1
)

training_time = time.time() - start_time

probabilities = model.predict(
    X_test,
    batch_size=512,
    verbose=0
).ravel()

predictions = (
    probabilities >= 0.5
).astype(int)

accuracy = accuracy_score(y_test, predictions)
precision = precision_score(y_test, predictions, zero_division=0)
recall = recall_score(y_test, predictions, zero_division=0)
f1 = f1_score(y_test, predictions, zero_division=0)

tn, fp, fn, tp = confusion_matrix(
    y_test,
    predictions
).ravel()

fpr = fp / (fp + tn)

print()
print("=" * 60)
print("LSTM RESULTS")
print("=" * 60)
print("Accuracy :", accuracy)
print("Precision:", precision)
print("Recall   :", recall)
print("F1       :", f1)
print("FPR      :", fpr)
print("Training time:", training_time)
print("Epochs:", len(history.history["loss"]))

model.save("models/lstm/lstm_model.keras")

np.save(
    "results/lstm_history.npy",
    history.history,
    allow_pickle=True
)

np.save(
    "results/lstm_predictions.npy",
    predictions
)

np.save(
    "results/lstm_probabilities.npy",
    probabilities
)
