import os
import numpy as np


INPUT_DIR = "data/processed"

X_train = np.load(f"{INPUT_DIR}/X_train.npy")
y_train = np.load(f"{INPUT_DIR}/y_train.npy")

X_test = np.load(f"{INPUT_DIR}/X_test.npy")
y_test = np.load(f"{INPUT_DIR}/y_test.npy")


def make_sequences(X, y, sequence_length):

    X_seq = []
    y_seq = []

    for i in range(len(X) - sequence_length + 1):

        X_seq.append(
            X[i:i + sequence_length]
        )

        y_seq.append(
            y[i + sequence_length - 1]
        )

    return (
        np.asarray(X_seq, dtype=np.float32),
        np.asarray(y_seq, dtype=np.int32)
    )


os.makedirs(
    "data/processed/sequences",
    exist_ok=True
)


print("Creating RNN sequences...")

X_train_rnn, y_train_rnn = make_sequences(
    X_train,
    y_train,
    10
)

X_test_rnn, y_test_rnn = make_sequences(
    X_test,
    y_test,
    10
)


print("RNN training:", X_train_rnn.shape)
print("RNN test    :", X_test_rnn.shape)


np.save(
    "data/processed/sequences/X_train_rnn.npy",
    X_train_rnn
)

np.save(
    "data/processed/sequences/y_train_rnn.npy",
    y_train_rnn
)

np.save(
    "data/processed/sequences/X_test_rnn.npy",
    X_test_rnn
)

np.save(
    "data/processed/sequences/y_test_rnn.npy",
    y_test_rnn
)


print("Creating LSTM sequences...")

X_train_lstm, y_train_lstm = make_sequences(
    X_train,
    y_train,
    20
)

X_test_lstm, y_test_lstm = make_sequences(
    X_test,
    y_test,
    20
)


print("LSTM training:", X_train_lstm.shape)
print("LSTM test    :", X_test_lstm.shape)


np.save(
    "data/processed/sequences/X_train_lstm.npy",
    X_train_lstm
)

np.save(
    "data/processed/sequences/y_train_lstm.npy",
    y_train_lstm
)

np.save(
    "data/processed/sequences/X_test_lstm.npy",
    X_test_lstm
)

np.save(
    "data/processed/sequences/y_test_lstm.npy",
    y_test_lstm
)

print("All sequences saved.")

