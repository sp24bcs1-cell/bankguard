"""The two models behind one small interface."""
from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest, RandomForestClassifier

from .features import BEHAVIOURAL
from .risk import ml_strength

MODEL_PATH = Path("models/detector.joblib")


class Detector:
    def __init__(self, columns=BEHAVIOURAL, seed: int = 0, n_jobs: int = 1):
        self.columns = list(columns)
        # class_weight: attacks are rare, so each one counts for more during training.
        # min_samples_leaf: a leaf must hold 3 sessions, so single odd sessions are not memorised.
        self.rf = RandomForestClassifier(n_estimators=200, min_samples_leaf=3, n_jobs=n_jobs,
                                         class_weight="balanced", random_state=seed)
        self.iforest = IsolationForest(n_estimators=200, random_state=seed, n_jobs=n_jobs)

    def fit(self, X, y):
        X = X[self.columns].to_numpy(float)
        self.rf.fit(X, y)
        self.iforest.fit(X)  # no labels: it only learns what most sessions look like
        self.train_scores = np.sort(self.iforest.score_samples(X))  # low = unusual
        return self

    def anomaly(self, X: np.ndarray) -> np.ndarray:
        """0 for the 95% most ordinary sessions, rising to 1 for the most unusual one."""
        rank = np.searchsorted(self.train_scores, self.iforest.score_samples(X)) / len(self.train_scores)
        return np.clip((0.05 - rank) / 0.05, 0, 1)

    def parts(self, X):
        X = X[self.columns].to_numpy(float)
        return self.rf.predict_proba(X)[:, 1], self.anomaly(X)

    def score(self, X) -> np.ndarray:
        return ml_strength(*self.parts(X))

    def score_one(self, features: dict) -> float:
        x = np.array([[features[c] for c in self.columns]], dtype=float)
        return float(ml_strength(self.rf.predict_proba(x)[0, 1], self.anomaly(x)[0]))


def save(detector: Detector, path: Path = MODEL_PATH):
    path.parent.mkdir(exist_ok=True)
    joblib.dump(detector, path)


def load(path: Path = MODEL_PATH) -> Detector | None:
    # joblib files can run code when opened, so only ever load a file you trained yourself.
    return joblib.load(path) if path.exists() else None
