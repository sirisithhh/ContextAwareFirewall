import os
import pandas as pd
import matplotlib.pyplot as plt


os.makedirs("plots", exist_ok=True)

df = pd.read_csv(
    "results/model_comparison.csv"
)

metrics = [
    "Accuracy",
    "Precision",
    "Recall",
    "F1",
    "FPR"
]

for metric in metrics:

    plt.figure(figsize=(8, 5))

    plt.bar(
        df["Model"],
        df[metric]
    )

    plt.title(
        f"{metric} Comparison"
    )

    plt.ylabel(metric)

    plt.xlabel("Model")

    plt.ylim(0, 1)

    plt.tight_layout()

    plt.savefig(
        f"plots/{metric.lower()}_comparison.png",
        dpi=300
    )

    plt.close()

print("All comparison plots saved.")
