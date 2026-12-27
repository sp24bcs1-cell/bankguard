"""Tests the login half of BankGuard on data modelled on a REAL service: python -m ml.real_logins

Source: "Login Data Set for Risk-Based Authentication", Wiefling et al. 2022, CC BY 4.0,
doi:10.1145/3546069. 31 million logins at a Norwegian single sign-on service. The values (IP
addresses, times, browsers) were replaced by artificial ones, but how often things happen follows
the real service, and "account takeover" was marked by the service's own incident response team.

data/real_logins.csv.gz holds the measurements for a random sample of users plus every user who
was taken over. To build it again, download rba-dataset.zip (1.1 GB, needs about 8 GB of memory) from
github.com/das-group/rba-dataset/releases and run: python -m ml.real_logins --prepare rba-dataset.zip

There are no transfers in this data, so only the login rules and the login features are tested.
"""
import argparse
import json
import re
import zipfile
from datetime import timedelta
from pathlib import Path

import numpy as np
import pandas as pd
from joblib import Parallel, delayed
from sklearn.metrics import roc_auc_score
from sklearn.model_selection import StratifiedGroupKFold

from detection.engine import Engine, Ev
from detection.features import LOGIN
from detection.ml import Detector
from detection.risk import MEDIUM, risk_score, rules_strength
from .evaluate import load_sessions

SESSIONS = Path("data/real_logins.csv.gz")
SAMPLE = 30_000  # users without a takeover, drawn at random
LOGIN_RULES = ["brute_force", "credential_stuffing", "impossible_travel"]


# --- step 1: from the raw file to one row per session -------------------------------------
def read_raw(path: Path):
    import pyarrow as pa
    import pyarrow.csv as pc
    names = ["Login Timestamp", "User ID", "IP Address", "Country", "Browser Name and Version",
             "OS Name and Version", "Device Type", "Login Successful", "Is Account Takeover"]
    with zipfile.ZipFile(path).open("rba-dataset.csv") as f:
        reader = pc.open_csv(f, read_options=pc.ReadOptions(block_size=64 << 20),
                             convert_options=pc.ConvertOptions(include_columns=names,
                                                               column_types={n: pa.string() for n in names}))
        return pa.Table.from_batches([b for b in reader])


def prepare(path: Path):
    import pyarrow.compute as pc
    table = read_raw(path)
    user = table["User ID"].dictionary_encode().combine_chunks().indices.to_numpy()
    address = table["IP Address"].dictionary_encode().combine_chunks().indices.to_numpy()
    good = pc.equal(table["Login Successful"], "True").to_numpy()
    stolen = pc.equal(table["Is Account Takeover"], "True").to_numpy()

    # Only users with at least two successful logins: without a past there is nothing to compare.
    eligible = np.flatnonzero(np.bincount(user, weights=good) >= 2)
    victims = np.intersect1d(np.unique(user[stolen]), eligible)
    others = np.setdiff1d(eligible, victims)
    chosen = np.random.default_rng(0).choice(others, SAMPLE, replace=False)
    wanted = np.zeros(user.max() + 1, bool)
    wanted[victims] = wanted[chosen] = True
    ours = wanted[user]
    # Also replay everybody's failed logins from the same addresses, or the per-IP rule sees too little.
    shared = np.zeros(address.max() + 1, bool)
    shared[address[ours]] = True
    keep = ours | (shared[address] & ~good)
    df = table.filter(keep).to_pandas()
    df["ours"] = ours[keep]
    df["time"] = pd.to_datetime(df["Login Timestamp"], format="ISO8601")
    df = df.sort_values("time", kind="stable")
    # The per-IP measurements look back one hour, so older failures by others cannot matter.
    soon = pd.merge_asof(df[["time", "IP Address"]], df.loc[df["ours"], ["time", "IP Address"]].assign(near=True),
                         on="time", by="IP Address", direction="forward", tolerance=pd.Timedelta(hours=1))
    df = df[df["ours"].to_numpy() | soon["near"].notna().to_numpy()]
    print(f"{len(table):,} logins in the file, {len(df):,} replayed, {len(victims)} users taken over")

    def family(text):  # "Chrome Mobile 46.0.2490" -> "Chrome Mobile": an update is not a new device
        return re.sub(r"[\d.]+", "", text or "").strip()

    engine, rows, last_clean = Engine(), {}, None
    for r in df.itertuples(index=False, name=None):
        _, name, ip, country, browser, system, kind, success, takeover, mine, t = r
        t = t.to_pydatetime()
        if last_clean and t - last_clean < timedelta(days=1):
            engine._last_cleanup = t  # once a day is enough here, the live engine does it hourly
        else:
            last_clean = t
        ok = success == "True"
        device = f"{family(system)}|{family(browser)}|{kind}"
        verdict = engine.observe(Ev(t, "login_success" if ok else "login_failed", name, ip, device, country))
        # The question at this moment: a login with the right password. Is it really the customer?
        if ok and mine and engine.accounts[name].last_login:
            rows[(verdict.session_id, name)] = {
                "start": t, "label": int(takeover == "True" or rows.get((verdict.session_id, name), {}).get("label", 0)),
                "group": ip, **{c: round(verdict.features[c], 4) for c in LOGIN}, "rules": "|".join(verdict.rules)}
        if ok:
            engine.observe(Ev(t, "login_confirmed", name, ip, device, country))
    out = pd.DataFrame(rows.values())
    # Each sampled user stands for this many real ones. Needed to say anything about precision.
    out["weight"] = np.where(out["label"] == 1, 1.0, len(others) / SAMPLE).round(3)
    # The address is only used to keep one attacker's logins together, so a number is enough.
    out["group"] = pd.factorize(out["group"])[0]
    out.to_csv(SESSIONS, index=False)
    print(f"Saved {SESSIONS}: {len(out):,} sessions, {int(out['label'].sum())} takeovers")


# --- step 2: the experiment ---------------------------------------------------------------
def measure(y, weight, score, act=MEDIUM / 100) -> dict:
    flagged = np.asarray(score) >= act
    caught, false = flagged[y == 1].sum(), weight[(y == 0) & flagged].sum()
    return {"recall": flagged[y == 1].mean(), "false_positive_rate": flagged[y == 0].mean(),
            "precision_at_real_rate": caught / max(caught + false, 1), "roc_auc": roc_auc_score(y, score)}


def scores(model: Detector, test: pd.DataFrame) -> dict:
    ml = model.score(test)
    fired = [[r for r in text.split("|") if r] for text in test["rules"]]
    return {"Rules only": np.array([rules_strength(r, model.trust) for r in fired]), "ML only": ml,
            "Hybrid": np.array([risk_score(r, m, model.trust) for r, m in zip(fired, ml)]) / 100}


def one_fold(df, train_idx, test_idx, seed):
    train, test = df.iloc[train_idx], df.iloc[test_idx]
    y = train["label"].to_numpy()
    model = Detector(LOGIN, seed).fit(train, y).learn_trust(train["rules"], y)
    return test_idx, scores(model, test)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--prepare", type=Path, help="path to rba-dataset.zip")
    a = p.parse_args()
    if a.prepare:
        prepare(a.prepare)
    df = pd.read_csv(SESSIONS, parse_dates=["start"], keep_default_na=False, na_values=[])
    y, weight = df["label"].to_numpy(), df["weight"].to_numpy()
    rows = []

    # A. Learn from the real labels. One address is never in both training and test data.
    repeats = []
    for repeat in range(5):
        cv = StratifiedGroupKFold(5, shuffle=True, random_state=repeat)
        done = Parallel(n_jobs=-1)(delayed(one_fold)(df, tr, te, 10 * repeat + i)
                                   for i, (tr, te) in enumerate(cv.split(df, y, df["group"])))
        for name in ("Rules only", "ML only", "Hybrid"):
            whole = np.zeros(len(df))
            for idx, s in done:
                whole[idx] = s[name]
            repeats.append({"trained_on": "real logins", "detector": name, **measure(y, weight, whole)})
    rows += pd.DataFrame(repeats).groupby(["trained_on", "detector"], sort=False).mean().reset_index().to_dict("records")

    # B. The hard question: does a model that only ever saw our simulator work on real behaviour?
    simulated = load_sessions(Path("data"))
    logged_in = (simulated["login_attempts"] > 0) & (simulated["failed_share"] < 1)  # same question as above
    simulated = simulated[(simulated["period"] == "main") & logged_in]
    labels = simulated["label"].to_numpy()
    model = Detector(LOGIN).fit(simulated, labels).learn_trust(simulated["rules"], labels)
    rows += [{"trained_on": "our simulator", "detector": n, **measure(y, weight, s)}
             for n, s in scores(model, df).items()]

    table = pd.DataFrame(rows)
    table.to_csv("results/real_logins.csv", index=False)
    fired = df["rules"].str.split("|")
    per_rule = pd.DataFrame([{"rule": n, "takeovers_caught": int(fired[y == 1].apply(lambda r, n=n: n in r).sum()),
                              "takeovers": int(y.sum()),
                              "false_positive_rate": float(fired[y == 0].apply(lambda r, n=n: n in r).mean())}
                             for n in LOGIN_RULES])
    per_rule.to_csv("results/real_logins_rules.csv", index=False)
    info = {"sessions": len(df), "takeovers": int(y.sum()), "takeover_share_in_full_data": float(y.sum() / weight.sum())}
    Path("results/real_logins.json").write_text(json.dumps(info, indent=2))
    pd.set_option("display.width", 200)
    print(info, "\n", table.round(5).to_string(index=False), "\n", per_rule.round(5).to_string(index=False))


if __name__ == "__main__":
    main()
