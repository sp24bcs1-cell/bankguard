"""What does each group of measurements bring? python -m ml.ablation

Takes away one group of features at a time (GROUPS in detection/features.py), trains the three models
again and compares them with the full version, on the same 25 folds as ml/evaluate.py and on the held-out
attacks. Only the ML part: the rules read their own signals and would hide the difference.

A group that costs nothing when it is gone is either useless, or the other groups say the same thing.
"""
from pathlib import Path

import pandas as pd
from joblib import Parallel, delayed
from sklearn.model_selection import StratifiedGroupKFold

from detection.features import BEHAVIOURAL, GROUPS
from detection.ml import Detector
from detection.risk import MEDIUM
from .evaluate import FOLDS, REPEATS, by_variant, load_sessions, metrics

FULL = "nothing (all features)"
VERSIONS = {FULL: BEHAVIOURAL} | {f"{g}": [c for c in BEHAVIOURAL if c not in gone] for g, gone in GROUPS.items()}


def one(name: str, columns: list, train, test, seed: int, held_out: bool) -> dict:
    model = Detector(columns, seed).fit(train, train["label"])
    score = {"ML": (model.score(test), MEDIUM / 100)}
    if held_out:
        table = by_variant(test, score).set_index("variant")["recall"]
        return {"without": name, **{f"recall_{v}": r for v, r in table.items()}}
    m = metrics(test["label"].to_numpy(), *score["ML"])
    kinds = pd.Series(score["ML"][0] >= MEDIUM / 100).groupby(test["attack_type"].to_numpy()).mean()
    return {"without": name, "f1_attack": m["f1_attack"], "recall": m["recall"],
            "false_positive_rate": m["false_positive_rate"], **{f"caught_{k}": v for k, v in kinds.items() if k != "normal"}}


def main():
    data = load_sessions(Path("data"))
    main_df = data[data["period"] == "main"].reset_index(drop=True)
    unseen = data[data["period"] == "unseen"].reset_index(drop=True)
    jobs = []
    for repeat in range(REPEATS):
        cv = StratifiedGroupKFold(FOLDS, shuffle=True, random_state=repeat)
        for fold, (tr, te) in enumerate(cv.split(main_df, main_df["label"], main_df["group"])):
            jobs += [delayed(one)(n, c, main_df.iloc[tr], main_df.iloc[te], 100 * repeat + fold, False)
                     for n, c in VERSIONS.items()]
    known = pd.DataFrame(Parallel(n_jobs=-1)(jobs)).groupby("without", sort=False).mean()
    new = pd.DataFrame(Parallel(n_jobs=-1)(delayed(one)(n, c, main_df, unseen, s, True)
                                           for n, c in VERSIONS.items() for s in range(5))).groupby("without", sort=False).mean()
    table = known.join(new)
    table.insert(0, "f1_change", table["f1_attack"] - table.loc[FULL, "f1_attack"])
    table.to_csv("results/ablation.csv")
    print(table.T.round(3).to_string())


if __name__ == "__main__":
    main()
