"""Trains the model used by the live API: python -m ml.train

It learns from the whole main period. Its quality is measured in ml/evaluate.py, never here:
scoring a model on its own training data always looks great and proves nothing.
"""
from pathlib import Path

from detection.features import BEHAVIOURAL
from detection.ml import MODEL_PATH, Detector, save
from .evaluate import load_sessions


def main():
    data = load_sessions(Path("data"))
    data = data[data["period"] == "main"]
    save(Detector(BEHAVIOURAL).fit(data, data["label"].to_numpy()))
    print(f"Trained on {len(data)} sessions ({int(data['label'].sum())} attacks). Saved {MODEL_PATH}")


if __name__ == "__main__":
    main()
