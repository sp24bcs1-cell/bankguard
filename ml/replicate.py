"""Repeats the main comparison on 10 separately simulated banks: python -m ml.replicate

The 25 cross-validation scores share training data, so they are not independent and their p-value
is only indicative. Here every world has new customers, new attackers and new data, so the ten
scores ARE independent. In each world: train on the first 70% of the main period, test on the
rest (known attacks) and on the unseen period (average of the three held-out attacks).
"""
from pathlib import Path

import pandas as pd
from joblib import Parallel, delayed
from scipy.stats import wilcoxon

from simulator.generate import build_sessions, simulate
from .evaluate import MAIN_DETECTORS, all_scores, by_variant, metrics

SEEDS = range(201, 211)


def one_world(seed: int) -> list[dict]:
    df = build_sessions(simulate(seed))
    main, unseen = df[df["period"] == "main"], df[df["period"] == "unseen"]
    cut = main["start"].min() + 0.7 * (main["start"].max() - main["start"].min())
    early, late = main[main["start"] < cut], main[main["start"] >= cut]
    late = late[~late["group"].isin(early["group"])]
    rows = [{"seed": seed, "test": "known attacks", "detector": name, **metrics(late["label"].to_numpy(), score, thr)}
            for name, (score, thr) in all_scores(early, late, seed).items()]
    new = by_variant(unseen, all_scores(early, unseen, seed)).rename(columns={"variant": "test"}).drop(columns="attacks")
    return rows + new.replace({"test": {"average": "held-out attacks"}}).assign(seed=seed).to_dict("records")


def main():
    rows = [r for world in Parallel(n_jobs=-1)(delayed(one_world)(s) for s in SEEDS) for r in world]
    df = pd.DataFrame(rows)
    out = Path("results")
    out.mkdir(exist_ok=True)
    df.to_csv(out / "replications.csv", index=False)
    cols = ["precision", "recall", "f1_attack", "weighted_f1", "false_positive_rate"]
    print(df.groupby(["test", "detector"], sort=False)[cols].agg(["mean", "std"]).round(3).to_string())
    tests = []
    for test_name, part in df[df["test"].isin(["known attacks", "held-out attacks"])].groupby("test", sort=False):
        wide = part.pivot(index="seed", columns="detector", values="f1_attack")
        for other in MAIN_DETECTORS[:2]:
            diff = wide["Hybrid"] - wide[other]
            tests.append({"test": test_name, "comparison": f"Hybrid vs {other}",
                          "mean_difference": diff.mean(), "wins": int((diff > 0).sum()),
                          "losses": int((diff < 0).sum()),
                          "p_value": wilcoxon(wide["Hybrid"], wide[other]).pvalue})
    tests = pd.DataFrame(tests)
    tests.to_csv(out / "replication_tests.csv", index=False)
    print(tests.round(4).to_string(index=False))


if __name__ == "__main__":
    main()
