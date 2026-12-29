"""Is it safe to let BankGuard act alone? python -m ml.night_watch

When nobody answers, BankGuard shuts a visitor out by itself from risk 90 on (app/guard.py). This counts
how often that would hit attackers, and how often honest customers. It uses the live model on three new
simulated banks that no model has ever seen. Like the live system, it looks at the risk after EVERY step
of a visit and keeps the highest, which is stricter than the other experiments: they score a visit once,
at its end.
"""
from pathlib import Path

import pandas as pd
from joblib import Parallel, delayed

from detection import ml
from detection.engine import Engine
from detection.risk import CRITICAL, HIGH, MEDIUM, risk_score
from simulator.attacks import HELD_OUT
from simulator.generate import MAIN, START, WARM_UP, simulate

SEEDS = (301, 302, 303)


def one_bank(seed: int) -> pd.DataFrame:
    engine, rows = Engine(), []
    for e, campaign, kind in simulate(seed):
        v = engine.observe(e)
        if v is not None and (e.timestamp - START).days >= WARM_UP:
            unseen = (e.timestamp - START).days >= WARM_UP + MAIN
            rows.append({"visit": f"{seed}-{v.session_id}", "customer": f"{seed}-{e.username}", "kind": kind or "normal",
                         "period": "unseen" if unseen else "main", "rules": v.rules, **v.features})
    df = pd.DataFrame(rows)
    model = ml.load()
    df["risk"] = [risk_score(r, m, model.trust) for r, m in zip(df["rules"], model.score(df))]
    return df[["visit", "customer", "kind", "period", "risk"]]


def main():
    df = pd.concat(Parallel(n_jobs=-1)(delayed(one_bank)(s) for s in SEEDS))
    # A visit counts as an attack if any of its steps was part of one.
    df["group"] = df["kind"].map({"normal": "honest visits"} | dict.fromkeys(HELD_OUT, "new kinds of attack")).fillna("known attacks")
    visits = df.sort_values("kind", key=lambda k: k == "normal").groupby("visit").agg(
        group=("group", "first"), kind=("kind", "first"), customer=("customer", "first"), risk=("risk", "max"))
    rows = [{"who": name, "visits": len(v), "ask_for_a_code": (v["risk"] >= MEDIUM).mean(),
             "hold_the_money": (v["risk"] >= HIGH).mean(), "shut_out": (v["risk"] >= CRITICAL).mean()}
            for name, v in [*visits.groupby("group"), *visits[visits["group"] != "honest visits"].groupby("kind")]]
    table = pd.DataFrame(rows)
    table.to_csv("results/night_watch.csv", index=False)
    print(table.round(4).to_string(index=False))
    honest = visits[visits["group"] == "honest visits"]
    print(f"{honest.loc[honest['risk'] >= CRITICAL, 'customer'].nunique()} of {honest['customer'].nunique()} honest customers "
          "would have been shut out once in 38 days with nobody on duty")


if __name__ == "__main__":
    main()
