import numpy as np
import tensorflow as tf


MODEL_PATH = "models/dnn/dnn_model.keras"
X_TEST_PATH = "data/processed/X_test.npy"
OUTPUT_PATH = "results/context/dnn_probabilities.npy"


print("Loading test data...")

X_test = np.load(X_TEST_PATH)

print("Test shape:", X_test.shape)

print("Loading trained DNN...")

model = tf.keras.models.load_model(MODEL_PATH)

print("Generating predictions...")

probabilities = model.predict(
    X_test,
    batch_size=512,
    verbose=1
).reshape(-1)

np.save(
    OUTPUT_PATH,
    probabilities
)

print()
print("Prediction generation completed.")
print("Number of predictions:", len(probabilities))
print("Minimum probability:", probabilities.min())
print("Maximum probability:", probabilities.max())
print("Mean probability:", probabilities.mean())
print()
print("Saved:", OUTPUT_PATH)
