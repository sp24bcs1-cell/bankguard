"""Tests the three models and the ML part of the score on REAL card payments: python -m ml.real_cards

Source: 284,807 payments by European cardholders over two days in September 2013, 492 of them
fraud, published by the Machine Learning Group of ULB with Worldline (Dal Pozzolo et al.). The
file (150 MB) is downloaded once from Google's public copy.

The bank hid what the columns mean, so our rules and features cannot be used here. What this does
test: do the same three models, with the same settings and the same limit of 40, work on real fraud?
"""
import hashlib
from pathlib import Path

import numpy as np
import pandas as pd
import requests
from sklearn.model_selection import StratifiedKFold

from detection.ml import Detector
from detection.risk import MEDIUM
from .evaluate import metrics

URL = "https://storage.googleapis.com/download.tensorflow.org/data/creditcard.csv"
SHA256 = "76274b691b16a6c49d3f159c883398e03ccd6d1ee12d9d8ee38f4b4b98551a89"
FILE = Path("data/creditcard.csv")
COLUMNS = [f"V{i}" for i in range(1, 29)] + ["Amount"]


def download():
    if not FILE.exists():
        print("Downloading 150 MB...")
        with requests.get(URL, stream=True, timeout=60) as r, FILE.open("wb") as f:
            r.raise_for_status()
            for block in r.iter_content(1 << 20):
                f.write(block)
    if hashlib.sha256(FILE.read_bytes()).hexdigest() != SHA256:
        raise SystemExit(f"{FILE} is damaged or was changed. Delete it and run this again.")


def score(train, test, seed) -> list[dict]:
    model = Detector(COLUMNS, seed, n_jobs=-1).fit(train, train["Class"])
    alone = model.parts(test)
    y = test["Class"].to_numpy()
    return [{"detector": name, **metrics(y, s, limit)} for name, s, limit in (
        ("Random Forest alone", alone["Random Forest"], 0.5),
        ("Gradient Boosting alone", alone["Gradient Boosting"], 0.5),
        ("Isolation Forest alone", alone["Isolation Forest"], 1e-9),
        ("ML part of BankGuard", model.score(test), MEDIUM / 100))]


def main():
    download()
    df = pd.read_csv(FILE)
    # Exact copies of a row could land in training AND test data, which would be a leak.
    df = df.drop_duplicates().reset_index(drop=True)
    print(f"{len(df):,} payments, {int(df['Class'].sum())} frauds ({df['Class'].mean():.2%})")
    rows = []
    for i, (tr, te) in enumerate(StratifiedKFold(5, shuffle=True, random_state=0).split(df, df["Class"])):
        rows += [{"test": "5-fold cross-validation", **r} for r in score(df.iloc[tr], df.iloc[te], i)]
        print(f"fold {i + 1} of 5 done", flush=True)
    day_one = df["Time"] < 24 * 3600
    rows += [{"test": "train on day 1, test on day 2", **r} for r in score(df[day_one], df[~day_one], 0)]
    table = pd.DataFrame(rows).groupby(["test", "detector"], sort=False).mean().reset_index()
    table.insert(2, "frauds_tested", np.where(table["test"].str.startswith("5"), int(df["Class"].sum()),
                                              int(df.loc[~day_one, "Class"].sum())))
    table.to_csv("results/real_cards.csv", index=False)
    pd.set_option("display.width", 200)
    print(table.drop(columns=["recall_normal", "weighted_f1", "macro_f1"]).round(4).to_string(index=False))


if __name__ == "__main__":
    main()
