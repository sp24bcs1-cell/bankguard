"""Real attackers against the login detector: python -m ml.real_attacks

Two public login logs of real servers on the internet, attacked by real strangers:
    loghub    an SSH server in a university lab (Zhu et al., github.com/logpai/loghub), 2,000-line excerpt
    elastic   an SSH server in the cloud (github.com/elastic/examples, Apache 2.0). The logins with the
              names elastic_user_0 to 9 are test accounts of its owners, the rest is uninvited.

Nothing here was used for training. The logs do not say who is an attacker, so this file uses a rule
that has nothing to do with our detector: an address that failed and NEVER got in is an attacker, an
address that got in at least once is a user. SSH does not report a device, so "new device" cannot help.

To build data/real_attacks.csv.gz again:
    python -m ml.real_attacks --prepare OpenSSH_2k.log auth.log
"""
import argparse
import json
import re
from datetime import datetime
from pathlib import Path

import pandas as pd

from detection.engine import Engine, Ev
from detection.networks import look_up
from detection.risk import MEDIUM, risk_score
from .both_worlds import load_real, train
from .evaluate import load_sessions

TRIES = Path("data/real_attacks.csv.gz")
LINE = re.compile(r"^(\w{3}\s+\d+ [\d:]{8}) \S+ sshd\[(\d+)\]: (?:message repeated (\d+) times: \[ )?(.*)$")
FAILED = re.compile(r"Failed password for (?:invalid user )?(.*?) from ([\d.]+) port (\d+)")
UNKNOWN = re.compile(r"Invalid user (.*?) from ([\d.]+)")
GOT_IN = re.compile(r"Accepted \w+ for (\S+) from ([\d.]+) port (\d+)")


def read_log(path: Path, name: str) -> pd.DataFrame:
    rows, answered = [], set()
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        m = LINE.match(line)
        if not m:
            continue
        when, process, repeated, text = m.groups()
        t = datetime.strptime(f"2001 {when}", "%Y %b %d %H:%M:%S")  # the logs do not say which year it was
        if hit := FAILED.search(text):
            answered.add(process)
            rows += [(name, t, hit[2], int(hit[3]), hit[1], 0, process)] * int(repeated or 1)
        elif hit := GOT_IN.search(text):
            rows.append((name, t, hit[2], int(hit[3]), hit[1], 1, process))
        elif hit := UNKNOWN.search(text):
            rows.append((name, t, hit[2], None, hit[1], -1, process))
    df = pd.DataFrame(rows, columns=["log", "time", "ip", "port", "username", "success", "process"])
    # "Invalid user" is normally followed by "Failed password" for the same try. Keep it only if it is not.
    df = df[(df["success"] >= 0) | ~df["process"].isin(answered)]
    return df.assign(success=df["success"].clip(lower=0)).drop(columns="process")


def replay(tries: pd.DataFrame) -> pd.DataFrame:
    """Every try through the live detection engine. Returns the state of each visit after each try."""
    out = []
    for log, part in tries.groupby("log", sort=False):
        engine = Engine()
        for r in part.sort_values("time", kind="stable").itertuples():
            e = Ev(r.time.to_pydatetime(), "login_success" if r.success else "login_failed", str(r.username)[:50] or "(empty)",
                   r.ip, "", look_up(r.ip).country)
            v = engine.observe(e)
            out.append({"log": log, "ip": r.ip, "success": r.success, "rules": v.rules, "features": v.features})
            if r.success:
                engine.observe(Ev(e.timestamp, "login_confirmed", e.username, e.ip, "", e.country))
    return pd.DataFrame(out)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--prepare", type=Path, nargs=2, metavar=("LOGHUB", "ELASTIC"))
    a = p.parse_args()
    if a.prepare:
        pd.concat([read_log(f, n) for f, n in zip(a.prepare, ("loghub", "elastic"))]).to_csv(TRIES, index=False)
    tries = pd.read_csv(TRIES, parse_dates=["time"], keep_default_na=False)
    states = replay(tries)
    data = load_sessions(Path("data"))
    simulated, real = data[data["period"] == "main"], load_real()
    rows = []
    for kind in ("our simulator", "both"):
        model = train(kind, simulated, real)
        ml = model.score(pd.DataFrame(states["features"].tolist()))
        for part in ("Rules only", "BankGuard"):
            states["risk"] = [risk_score(r, m if part == "BankGuard" else None, model.trust) for r, m in zip(states["rules"], ml)]
            who = states.groupby(["log", "ip"]).agg(tries=("ip", "size"), users=("success", "max"), risk=("risk", "max")).reset_index()
            for log, w in [*who.groupby("log", sort=False), ("together", who)]:
                bad, good = w[w["users"] == 0], w[w["users"] == 1]
                busy = bad[bad["tries"] >= 5]
                rows.append({
                    "trained_on": kind, "detector": part, "log": log, "attackers": len(bad), "attacker_tries": int(bad["tries"].sum()),
                    "noticed": int((bad["risk"] >= MEDIUM).sum()), "attackers_5_tries": len(busy),
                    "noticed_5_tries": int((busy["risk"] >= MEDIUM).sum()),
                    "share_of_tries_noticed": float(bad.loc[bad["risk"] >= MEDIUM, "tries"].sum() / bad["tries"].sum()),
                    "users": len(good), "users_disturbed": int((good["risk"] >= MEDIUM).sum())})
    table = pd.DataFrame(rows)
    table.to_csv("results/real_attacks.csv", index=False)
    failed = tries[~tries["ip"].isin(tries.loc[tries["success"] == 1, "ip"])]
    places = failed.assign(country=failed["ip"].map(lambda ip: look_up(ip).country)).groupby("country").agg(
        addresses=("ip", "nunique"), tries=("ip", "size")).sort_values("addresses", ascending=False).reset_index()
    places.to_csv("results/real_attack_origins.csv", index=False)
    Path("results/real_attacks.json").write_text(json.dumps({
        "attackers": int(failed["ip"].nunique()), "tries": len(failed), "countries": int((places["country"] != "").sum()),
        "favourite_names": failed["username"].value_counts().head(8).to_dict()}, indent=2))
    pd.set_option("display.width", 250, "display.max_columns", 20)
    print(table.round(3).to_string(index=False), "\n", places.head(12).to_string(index=False))


if __name__ == "__main__":
    main()
