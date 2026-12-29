"""What does each model bring to the live detector? python -m ml.model_ablation

Exploratory: added after the results of ml/both_worlds.py, to find out why the detector with three models
finds fewer stolen accounts in the login data than the older one with two. It trains like the live system
(simulated bank and login data together) and then leaves one model out of the score at a time.
Five folds instead of 25, because it only looks for the reason and proves nothing new.
"""
from pathlib import Path

import numpy as np
import pandas as pd
from joblib import Parallel, delayed
from sklearn.model_selection import StratifiedGroupKFold

from detection.risk import ml_strength, risk_score
from simulator.attacks import HELD_OUT
from .both_worlds import FOLDS, load_real, measure, train
from .evaluate import load_sessions


def one_fold(simulated, real, held_out, split_s, split_r, seed):
    model = train("both", simulated.iloc[split_s[0]], real.iloc[split_r[0]], seed)
    out = []
    worlds = {"simulated bank": simulated.iloc[split_s[1]], "real logins": real.iloc[split_r[1]]}
    worlds |= {k: held_out[held_out["attack_type"].isin(["normal", k])] for k in HELD_OUT}
    for world, test in worlds.items():
        forest, boost, anomaly = model.parts(test).values()
        nothing = np.zeros(len(test))
        for left_out, (p, a) in {"nothing": ((forest + boost) / 2, anomaly), "Gradient Boosting": (forest, anomaly),
                                 "Random Forest": (boost, anomaly), "Isolation Forest": ((forest + boost) / 2, nothing)}.items():
            ml = ml_strength(p, a, model.anomaly_confidence)
            risk = np.array([risk_score([r for r in text.split("|") if r], m, model.trust)
                             for text, m in zip(test["rules"], ml)])
            out.append({"tested_on": world, "left_out": left_out, **measure(test["label"], risk)})
    return out


def main():
    data, real = load_sessions(Path("data")), load_real()
    simulated, held_out = data[data["period"] == "main"], data[data["period"] == "unseen"]
    cv = StratifiedGroupKFold(FOLDS, shuffle=True, random_state=0)
    jobs = [delayed(one_fold)(simulated, real, held_out, s, r, i) for i, (s, r) in enumerate(zip(
        cv.split(simulated, simulated["label"], simulated["group"]), cv.split(real, real["label"], real["group"])))]
    folds = pd.DataFrame([row for fold in Parallel(n_jobs=-1)(jobs) for row in fold])
    table = folds.groupby(["tested_on", "left_out"], sort=False)[["recall", "false_positive_rate", "f1", "recall_critical",
                                                                  "false_critical_rate"]].mean().reset_index()
    table.to_csv("results/model_ablation.csv", index=False)
    print(table.round(4).to_string(index=False))


if __name__ == "__main__":
    main()
