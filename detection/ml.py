"""The two models behind one small interface."""
from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest, RandomForestClassifier

from .features import BEHAVIOURAL
from .risk import confidence, ml_strength, risk_score
from .rules import RULES

MODEL_PATH = Path("models/detector.joblib")
VERSION = 2  # 2: also learned from real login behaviour. An older saved model is trained again.


class Detector:
    def __init__(self, columns=BEHAVIOURAL, seed: int = 0, n_jobs: int = 1):
        self.columns, self.version = list(columns), VERSION
        # class_weight: attacks are rare, so each one counts for more during training.
        # min_samples_leaf: a leaf must hold 3 sessions, so single odd sessions are not memorised.
        self.rf = RandomForestClassifier(n_estimators=200, min_samples_leaf=3, n_jobs=n_jobs,
                                         class_weight="balanced", random_state=seed)
        self.iforest = IsolationForest(n_estimators=200, random_state=seed, n_jobs=n_jobs)
        self.trust: dict = {}  # rule name -> confidence, filled by learn_trust

    def fit(self, X, y, weight=None, usual=None):
        """weight: how much each session counts. usual: the sessions that show the Isolation Forest what is ordinary."""
        X, y = X[self.columns].to_numpy(float), np.asarray(y)
        self.rf.fit(X, y, weight)
        usual = np.ones(len(X), bool) if usual is None else np.asarray(usual)
        X, y = X[usual], y[usual]
        self.iforest.fit(X)  # no labels: it only learns what most sessions look like
        self.train_scores = np.sort(self.iforest.score_samples(X))  # low = unusual
        flagged = self.anomaly(X) > 0
        self.anomaly_confidence = confidence(int(y[flagged].sum()), int(flagged.sum()))
        return self

    def learn_trust(self, fired, y):
        """How often was each rule right? fired = "rule|rule" or "" for each training session."""
        fired = [f.split("|") for f in fired]
        self.trust = {}
        for name in RULES:
            hits = [label for rules, label in zip(fired, y) if name in rules]
            self.trust[name] = confidence(int(sum(hits)), len(hits))
        return self

    def risk(self, rules, features: dict) -> tuple[float, float]:
        """(risk 0-100, machine learning part 0-1) for one live session."""
        ml = self.score_one(features)
        return risk_score(rules, ml, self.trust), ml

    def anomaly(self, X: np.ndarray) -> np.ndarray:
        """0 for the 95% most ordinary sessions, rising to 1 for the most unusual one."""
        rank = np.searchsorted(self.train_scores, self.iforest.score_samples(X)) / len(self.train_scores)
        return np.clip((0.05 - rank) / 0.05, 0, 1)

    def parts(self, X):
        X = X[self.columns].to_numpy(float)
        return self.rf.predict_proba(X)[:, 1], self.anomaly(X)

    def score(self, X) -> np.ndarray:
        return ml_strength(*self.parts(X), self.anomaly_confidence)

    def score_one(self, features: dict) -> float:
        x = np.array([[features[c] for c in self.columns]], dtype=float)
        return float(ml_strength(self.rf.predict_proba(x)[0, 1], self.anomaly(x)[0], self.anomaly_confidence))


def save(detector: Detector, path: Path = MODEL_PATH):
    path.parent.mkdir(exist_ok=True)
    joblib.dump(detector, path)


def load(path: Path = MODEL_PATH) -> Detector | None:
    # joblib files can run code when opened, so only ever load a file you trained yourself.
    detector = joblib.load(path) if path.exists() else None
    if detector and (detector.columns != BEHAVIOURAL or getattr(detector, "version", 1) != VERSION):
        print("The saved model comes from an older version. Train it again: python -m ml.train")
        return None
    return detector
