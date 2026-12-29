"""Runs every experiment in the paper: python -m ml.evaluate

Reads data/sessions.csv and writes the tables to results/. To try out your own rules or formula
without peeking at the final data, build a second world and use it for development only:
    python -m simulator.generate --seed 7 --out data/dev
    python -m ml.evaluate --data data/dev --out results/dev

All detectors are compared at the
decision point the live system uses ("do something" = medium risk or higher), which was fixed
in detection/risk.py before this script was first run. Nothing is tuned on test data.
"""
import argparse
import json
from pathlib import Path

import numpy as np
import pandas as pd
from joblib import Parallel, delayed
from scipy.stats import wilcoxon
from sklearn.metrics import average_precision_score, f1_score, precision_recall_fscore_support
from sklearn.model_selection import StratifiedGroupKFold

from detection.features import BEHAVIOURAL, IDENTIFIERS
from detection.ml import Detector
from detection.risk import MEDIUM, band, risk_score, rules_strength
from detection.rules import RULES
from simulator.attacks import HELD_OUT

FOLDS, REPEATS = 5, 5
MAIN_DETECTORS = ["Rules only", "ML only", "Hybrid"]


def forest_only(columns, train, test, seed):
    forest = Detector(columns, seed).rf.fit(train[columns].to_numpy(float), train["label"])
    return forest.predict_proba(test[columns].to_numpy(float))[:, 1]


def load_sessions(folder: Path) -> pd.DataFrame:
    # keep_default_na=False: an empty "rules" cell means "no rule fired", not "missing".
    return pd.read_csv(folder / "sessions.csv", parse_dates=["start"], keep_default_na=False,
                       na_values=[]).sort_values("start")


def rule_precision(df: pd.DataFrame) -> pd.DataFrame:
    """How often is each rule right when it fires?"""
    rows = []
    for name in RULES:
        fired = df["rules"].str.split("|").apply(lambda r, n=name: n in r)
        hits = int(df.loc[fired, "label"].sum())
        rows.append({"rule": name, "fired": int(fired.sum()), "on_attacks": hits,
                     "on_normal": int(fired.sum()) - hits, "precision": hits / max(1, fired.sum())})
    return pd.DataFrame(rows)


def all_scores(train: pd.DataFrame, test: pd.DataFrame, seed: int) -> dict:
    """Fit on train only, then return {detector: (score 0..1 for each test row, threshold)}."""
    y = train["label"].to_numpy()
    model = Detector(BEHAVIOURAL, seed).fit(train, y).learn_trust(train["rules"], y)
    alone = model.parts(test)
    ml = model.score(test)
    fired = [[r for r in text.split("|") if r] for text in test["rules"]]
    hybrid = np.array([risk_score(r, m, model.trust) for r, m in zip(fired, ml)]) / 100
    leaky = forest_only(BEHAVIOURAL + IDENTIFIERS, train, test, seed)
    ids = forest_only(IDENTIFIERS, train, test, seed)
    act = MEDIUM / 100
    return {
        "Rules only": (np.array([rules_strength(r, model.trust) for r in fired]), act),
        "ML only": (ml, act),
        "Hybrid": (hybrid, act),
        "Random Forest alone": (alone["Random Forest"], 0.5),
        "Gradient Boosting alone": (alone["Gradient Boosting"], 0.5),
        "Isolation Forest alone": (alone["Isolation Forest"], 1e-9),
        "Leaky RF (behaviour + identifiers)": (leaky, 0.5),
        "Identifiers-only RF": (ids, 0.5),
    }


def metrics(y, score, threshold) -> dict:
    pred = (np.asarray(score) >= threshold).astype(int)
    p, r, f, _ = precision_recall_fscore_support(y, pred, labels=[0, 1], average=None, zero_division=0)
    return {
        "precision": p[1], "recall": r[1], "f1_attack": f[1], "recall_normal": r[0],
        "weighted_f1": f1_score(y, pred, average="weighted", zero_division=0),
        "macro_f1": f1_score(y, pred, average="macro", zero_division=0),
        "false_positive_rate": float(pred[y == 0].mean()) if (y == 0).any() else np.nan,
        "pr_auc": average_precision_score(y, score) if 0 < y.sum() < len(y) else np.nan,
    }


def by_variant(unseen: pd.DataFrame, scores: dict) -> pd.DataFrame:
    """One row per held-out attack and detector, plus the plain average of the three attacks.

    Averaged like this because the two stuffing attacks have hundreds of sessions and the split transfers
    only 40. In one big pot, nobody would notice if all 40 were missed.
    """
    rows = []
    for variant in HELD_OUT:
        mask = unseen["attack_type"].isin(["normal", variant]).to_numpy()
        y = unseen.loc[mask, "label"].to_numpy()
        rows += [{"variant": variant, "detector": n, "attacks": int(y.sum()), **metrics(y, s[mask], t)}
                 for n, (s, t) in scores.items()]
    table = pd.DataFrame(rows)
    mean = table.drop(columns="variant").groupby("detector", sort=False).mean().reset_index()
    return pd.concat([table, mean.assign(variant="average")], ignore_index=True)


def one_fold(df, train_idx, test_idx, repeat, fold):
    train, test = df.iloc[train_idx], df.iloc[test_idx]
    if set(train["group"]) & set(test["group"]):
        raise ValueError("Leak: one attack campaign is in both train and test")
    out = []
    for name, (score, thr) in all_scores(train, test, seed=100 * repeat + fold).items():
        m = metrics(test["label"].to_numpy(), score, thr)
        out.append(({"detector": name, "repeat": repeat, "fold": fold, **m},
                    pd.DataFrame({"row": test_idx, "detector": name, "repeat": repeat,
                                  "score": score, "pred": (score >= thr).astype(int)})))
    return out


def cross_validate(df):
    jobs = []
    for repeat in range(REPEATS):
        cv = StratifiedGroupKFold(FOLDS, shuffle=True, random_state=repeat)
        for fold, (tr, te) in enumerate(cv.split(df, df["label"], df["group"])):
            jobs.append(delayed(one_fold)(df, tr, te, repeat, fold))
    done = [x for fold in Parallel(n_jobs=-1)(jobs) for x in fold]
    return pd.DataFrame([a for a, _ in done]), pd.concat([b for _, b in done], ignore_index=True)


def bootstrap_ci(y, pred, n=2000, seed=0):
    """95% interval for weighted F1, resampling whole sessions."""
    rng = np.random.default_rng(seed)
    vals = [f1_score(y[i], pred[i], average="weighted", zero_division=0)
            for i in (rng.integers(0, len(y), len(y)) for _ in range(n))]
    return [float(v) for v in np.percentile(vals, [2.5, 97.5])]


def compare(folds: pd.DataFrame, a: str, b: str) -> dict:
    """Paired Wilcoxon signed-rank test on the 25 fold scores of two detectors."""
    wide = folds.pivot(index=["repeat", "fold"], columns="detector", values="f1_attack")
    diff = wide[a] - wide[b]
    p = wilcoxon(wide[a], wide[b]).pvalue if (diff != 0).any() else 1.0
    return {"comparison": f"{a} vs {b}", "mean_difference": diff.mean(), "wins": int((diff > 0).sum()),
            "ties": int((diff == 0).sum()), "losses": int((diff < 0).sum()), "p_value": float(p)}


def main():
    args = argparse.ArgumentParser()
    args.add_argument("--data", type=Path, default=Path("data"))
    args.add_argument("--out", type=Path, default=Path("results"))
    args = args.parse_args()
    out = args.out
    out.mkdir(parents=True, exist_ok=True)
    data = load_sessions(args.data)
    main_df = data[data["period"] == "main"].reset_index(drop=True)
    unseen = data[data["period"] == "unseen"].reset_index(drop=True)
    y = main_df["label"].to_numpy()
    summary = {"sessions_main": len(main_df), "attacks_main": int(y.sum()),
               "attack_share_main": float(y.mean()), "sessions_unseen": len(unseen),
               "attacks_unseen": unseen.loc[unseen["label"] == 1, "attack_type"].value_counts().to_dict()}

    rule_precision(main_df).to_csv(out / "rule_precision.csv", index=False)

    # --- repeated cross-validation (H1, H2, leaky baseline) --------------------------------
    folds, preds = cross_validate(main_df)
    folds.to_csv(out / "cv_folds.csv", index=False)
    table = folds.drop(columns=["repeat", "fold"]).groupby("detector", sort=False).agg(["mean", "std"])
    table.columns = [f"{m}_{s}" for m, s in table.columns]
    table.to_csv(out / "cv_summary.csv")

    preds["attack_type"] = main_df["attack_type"].to_numpy()[preds["row"]]
    by_type = preds.groupby(["detector", "attack_type"], sort=False)["pred"].mean().unstack()
    by_type.rename(columns={"normal": "normal (false positives)"}).to_csv(out / "recall_by_attack.csv")

    # What would the live system have done? Share of sessions in each response band.
    hybrid = preds[preds["detector"] == "Hybrid"].copy()
    hybrid["response"] = (hybrid["score"] * 100).round(1).map(band)
    bands = pd.crosstab(hybrid["attack_type"], hybrid["response"], normalize="index")
    bands = bands.reindex(columns=["low", "medium", "high"], fill_value=0.0)
    bands.to_csv(out / "response_bands.csv")

    first = preds[preds["repeat"] == 0]
    summary["h1"] = {"majority_accuracy": float(max(y.mean(), 1 - y.mean())),
                     "majority_weighted_f1": f1_score(y, np.zeros_like(y), average="weighted")}
    for name in MAIN_DETECTORS:
        pred = first[first["detector"] == name].sort_values("row")["pred"].to_numpy()
        summary["h1"][name] = {"weighted_f1": f1_score(y, pred, average="weighted"),
                               "ci95": bootstrap_ci(y, pred)}

    tests = [compare(folds, "Hybrid", "Rules only"), compare(folds, "Hybrid", "ML only")]
    small, large = sorted(tests, key=lambda t: t["p_value"])  # Holm correction for two tests
    small["p_holm"] = min(1.0, 2 * small["p_value"])
    large["p_holm"] = max(small["p_holm"], large["p_value"])
    summary["h2"] = tests

    # --- time split (H3): first 70% of the main period trains, the rest tests ---------------
    cut = main_df["start"].min() + 0.7 * (main_df["start"].max() - main_df["start"].min())
    early, late = main_df[main_df["start"] < cut], main_df[main_df["start"] >= cut]
    late = late[~late["group"].isin(early["group"])]
    rows = [{"detector": n, **metrics(late["label"].to_numpy(), s, t)}
            for n, (s, t) in all_scores(early, late, seed=0).items()]
    pd.DataFrame(rows).to_csv(out / "time_split.csv", index=False)
    summary["h3"] = {"train": len(early), "test": len(late), "test_attacks": int(late["label"].sum())}

    # --- unseen variants (H4): train on the whole main period -------------------------------
    scores = all_scores(main_df, unseen, seed=0)
    variants = by_variant(unseen, scores)
    variants.to_csv(out / "unseen_variant.csv", index=False)

    # Exploratory, added after seeing the first H4 result: which held-out logins are missed?
    held = unseen["attack_type"].str.endswith("stuffing").to_numpy()
    groups = {"existing customers": held & (unseen["real_account"] == 1).to_numpy(),
              "made-up usernames": held & (unseen["real_account"] == 0).to_numpy()}
    rows = [{"detector": n, "target": g, "sessions": int(mask.sum()),
             "recall": float((s[mask] >= t).mean())}
            for n, (s, t) in scores.items() for g, mask in groups.items()]
    breakdown = pd.DataFrame(rows)
    breakdown.to_csv(out / "unseen_breakdown.csv", index=False)

    (out / "summary.json").write_text(json.dumps(summary, indent=2))
    pd.set_option("display.width", 200, "display.max_columns", 30, "display.float_format", "{:.3f}".format)
    show = ["precision", "recall", "f1_attack", "weighted_f1", "macro_f1", "false_positive_rate", "pr_auc"]
    print("REPEATED CV (mean of 25 folds)\n", table[[f"{m}_mean" for m in show]].to_string())
    print("\nSHARE FLAGGED BY ATTACK TYPE\n", by_type.to_string())
    print("\nTIME SPLIT\n", pd.read_csv(out / "time_split.csv").set_index("detector")[show].to_string())
    print("\nHELD-OUT ATTACKS, RECALL\n", variants.pivot(index="detector", columns="variant", values="recall").to_string())
    print("\nHELD-OUT ATTACKS, AVERAGE\n", variants[variants["variant"] == "average"].set_index("detector")[show].to_string())
    print("\nHELD-OUT LOGINS BY TARGET\n", breakdown.pivot(index="detector", columns="target", values="recall"))
    print("\nHYBRID RESPONSE BANDS\n", bands)
    print("\nRULE PRECISION\n", rule_precision(main_df).to_string(index=False))
    print("\n", json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
