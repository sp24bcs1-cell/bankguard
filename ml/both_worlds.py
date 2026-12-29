"""Should the live model also learn from real login behaviour? python -m ml.both_worlds

The first live model only ever saw our own simulator. Here the same detector is trained three
ways and each version is tested on sessions it has never seen, from both worlds:

    our simulator     the simulated bank sessions of the main period
    real logins       128,785 login sessions modelled on a real service, 86 confirmed takeovers
    both              both together, and both count equally

Written down BEFORE the first run: "both" goes into the live system if, at the risk limit of 40,
  1. its F1 on the simulated bank is at most 0.02 below the simulator-only model, and
  2. it disturbs at most half as many honest customers on the real logins, and
  3. it finds at least as many real takeovers, give or take 5 points.

What happened: only the third one came true. "Both" finds 68% of the real takeovers instead of 43%, but
its F1 on our own bank is 0.03 lower, and it disturbs more honest customers, not fewer. So by this rule
the simulator-only model would have stayed. The live system uses "both" all the same. That was a choice
after seeing the numbers, for a reason the rule had not considered: the project should learn from real
attacks, and there it finds many more. The cost is shown on the Test results page and in the paper.
(The rule also expected the old model to disturb many honest real customers. It disturbed 2.7%.)

Second run, with three models and five attacks: the same picture and the same choice. "Both" finds 58% of
the real takeovers instead of 41%, for 0.03 less F1 on our own bank. ml/model_ablation.py looks into why
58% is less than the 68% of the first run.
"""
import json
from pathlib import Path

import numpy as np
import pandas as pd
from joblib import Parallel, delayed
from sklearn.model_selection import StratifiedGroupKFold

from detection.engine import NO_VALUE_SECONDS
from detection.features import BEHAVIOURAL, TRANSFER
from detection.ml import Detector
from detection.risk import CRITICAL, HIGH, MEDIUM, risk_score
from simulator.attacks import HELD_OUT
from .evaluate import load_sessions

REAL = Path("data/real_logins.csv.gz")
FOLDS, REPEATS = 5, 5


def load_real() -> pd.DataFrame:
    df = pd.read_csv(REAL, parse_dates=["start"], keep_default_na=False, na_values=[])
    # These people only logged in. That is what a session without a payment looks like in our own data.
    return df.assign(**{c: 0.0 for c in TRANSFER} | {"login_to_transfer_s": NO_VALUE_SECONDS})


def join(simulated: pd.DataFrame, real: pd.DataFrame, seed: int = 0):
    """Both worlds in one table. Returns (sessions, weight, usual).

    There are 19 times more real logins than simulated sessions, so without weights the simulated
    bank, and with it everything about payments, would hardly count.
    """
    both = pd.concat([simulated.assign(world="simulated"), real.assign(world="real")], ignore_index=True)
    size = both.groupby("world")["label"].transform("size")
    attacks = both.groupby("world")["label"].transform("sum")
    # Inside each world, attacks and normal sessions count the same. Then each world counts the same.
    weight = np.where(both["label"] == 1, size / attacks, size / (size - attacks)) / size * len(both)
    # The Isolation Forest has no weights, so it gets equally many sessions from both worlds.
    usual = (both["world"] == "simulated").to_numpy(copy=True)
    rows = np.flatnonzero(~usual)
    usual[np.random.default_rng(seed).choice(rows, min(len(simulated), len(rows)), replace=False)] = True
    return both, weight, usual


def train(kind: str, simulated: pd.DataFrame, real: pd.DataFrame, seed: int = 0, n_jobs: int = 1) -> Detector:
    model = Detector(BEHAVIOURAL, seed, n_jobs)
    if kind == "our simulator":
        model.fit(simulated, simulated["label"])
    elif kind == "real logins":
        model.fit(real, real["label"])
    else:
        # The weights already balance attacks against normal sessions, in both worlds.
        model.rf.set_params(class_weight=None)
        model.boost.set_params(class_weight=None)
        both, weight, usual = join(simulated, real, seed)
        model.fit(both, both["label"], weight, usual)
    # How far to trust each rule comes from the simulated bank, the only world where all five can fire.
    return model.learn_trust(simulated["rules"], simulated["label"])


def risks(model: Detector, test: pd.DataFrame) -> np.ndarray:
    ml = model.score(test)
    return np.array([risk_score([r for r in text.split("|") if r], m, model.trust) for text, m in zip(test["rules"], ml)])


def measure(y, risk) -> dict:
    y, flagged = np.asarray(y), np.asarray(risk) >= MEDIUM
    hits, alarms = flagged[y == 1].sum(), flagged.sum()
    precision, recall = hits / max(alarms, 1), flagged[y == 1].mean()
    return {"recall": recall, "false_positive_rate": flagged[y == 0].mean(),
            "f1": 2 * precision * recall / max(precision + recall, 1e-9),
            "recall_high": (risk[y == 1] >= HIGH).mean(), "false_high_rate": (risk[y == 0] >= HIGH).mean(),
            "recall_critical": (risk[y == 1] >= CRITICAL).mean(), "false_critical_rate": (risk[y == 0] >= CRITICAL).mean()}


def one_fold(simulated, real, held_out, split_s, split_r, seed):
    (s_train, s_test), (r_train, r_test) = split_s, split_r
    out = []
    for kind in ("our simulator", "real logins", "both"):
        model = train(kind, simulated.iloc[s_train], real.iloc[r_train], seed)
        for world, test in (("simulated bank", simulated.iloc[s_test]), ("real logins", real.iloc[r_test]),
                            ("held-out attacks", held_out)):
            risk = risks(model, test)
            row = {"trained_on": kind, "tested_on": world, **measure(test["label"], risk)}
            if world != "real logins":
                caught = pd.Series(risk >= MEDIUM).groupby(test["attack_type"].to_numpy()).mean().drop("normal")
                row |= {f"caught_{k}": v for k, v in caught.items()}
            if world == "held-out attacks":  # the three new attacks count the same, however many sessions they have
                row["recall"] = caught[list(HELD_OUT)].mean()
            out.append(row)
    return out


def main():
    data, real = load_sessions(Path("data")), load_real()
    simulated, held_out = data[data["period"] == "main"], data[data["period"] == "unseen"]
    jobs = []
    for repeat in range(REPEATS):
        cv = StratifiedGroupKFold(FOLDS, shuffle=True, random_state=repeat)
        jobs += [delayed(one_fold)(simulated, real, held_out, s, r, 10 * repeat + i) for i, (s, r) in enumerate(zip(
            cv.split(simulated, simulated["label"], simulated["group"]), cv.split(real, real["label"], real["group"])))]
    folds = pd.DataFrame([row for fold in Parallel(n_jobs=-1)(jobs) for row in fold])
    table = folds.groupby(["tested_on", "trained_on"], sort=False).mean().reset_index()
    table.to_csv("results/both_worlds.csv", index=False)
    pd.set_option("display.width", 200)
    print(table.round(4).to_string(index=False))

    def value(world, kind, column):
        return float(table.loc[(table["tested_on"] == world) & (table["trained_on"] == kind), column].iloc[0])

    checks = {
        "f1_lost_on_simulated_bank": value("simulated bank", "our simulator", "f1") - value("simulated bank", "both", "f1"),
        "disturbed_compared_with_before": value("real logins", "both", "false_positive_rate")
        / value("real logins", "our simulator", "false_positive_rate"),
        "real_takeovers_gained": value("real logins", "both", "recall") - value("real logins", "our simulator", "recall")}
    checks["use_both"] = bool(checks["f1_lost_on_simulated_bank"] <= 0.02
                              and checks["disturbed_compared_with_before"] <= 0.5
                              and checks["real_takeovers_gained"] >= -0.05)
    Path("results/both_worlds.json").write_text(json.dumps(checks, indent=2))
    print(checks)


if __name__ == "__main__":
    main()
