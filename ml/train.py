"""Trains the model used by the live API: python -m ml.train

It learns from the simulated bank (logins AND payments) and from login behaviour modelled on a real
service with confirmed takeovers. ml/both_worlds.py measures what that brings and what it costs: it
finds many more of those takeovers, but does slightly worse on our own simulated attacks. To go back
to the simulator alone: python -m ml.train --simulator-only

Its quality is measured in the other files of this folder, never here: scoring a model on its own
training data always looks great and proves nothing.
"""
import argparse
from pathlib import Path

from detection.ml import MODEL_PATH, save
from .both_worlds import load_real, train
from .evaluate import load_sessions


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--simulator-only", action="store_true")
    a = p.parse_args()
    data = load_sessions(Path("data"))
    simulated, real = data[data["period"] == "main"], load_real()
    detector = train("our simulator" if a.simulator_only else "both", simulated, real, n_jobs=-1)
    detector.rf.set_params(n_jobs=1)  # one visit at a time is faster without extra threads
    detector.iforest.set_params(n_jobs=1)
    save(detector)
    print(f"Trained on {len(simulated):,} simulated sessions ({int(simulated['label'].sum())} attacks)"
          + ("" if a.simulator_only else f" and {len(real):,} logins modelled on a real service "
                                         f"({int(real['label'].sum())} real takeovers)") + f". Saved {MODEL_PATH}")
    print("Rule confidence:", ", ".join(f"{name} {c:.2f}" for name, c in detector.trust.items()))


if __name__ == "__main__":
    main()
