"""Draws the paper's three charts from the CSV files in results/: python -m ml.figures"""
from pathlib import Path

import matplotlib
import pandas as pd

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

RESULTS = Path("results")
INK, MUTED, GRID = "#191919", "#666666", "#e4e4e4"
COLORS = {"Rules only": "#257de0", "ML only": "#f47230", "Hybrid": "#00b894"}
LEAK = {"Behaviour only (our ML)": "#f47230", "Identifiers only": "#6a4ce2"}

plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 9, "text.color": INK,
                     "axes.edgecolor": GRID, "axes.labelcolor": MUTED, "xtick.color": INK,
                     "ytick.color": MUTED, "figure.dpi": 200, "savefig.bbox": "tight"})


def clean(ax, grid="y"):
    ax.spines[["top", "right", "left"]].set_visible(False)
    ax.grid(axis=grid, color=GRID, linewidth=0.7)
    ax.set_axisbelow(True)
    ax.tick_params(length=0)


def grouped_bars(ax, table: pd.DataFrame, colors: dict):
    """table: one row per group on the x axis, one column per series."""
    width = 0.8 / len(table.columns)
    for i, name in enumerate(table.columns):
        x = [g + (i - (len(table.columns) - 1) / 2) * width for g in range(len(table))]
        ax.bar(x, table[name], width * 0.92, color=colors[name], label=name)
        for xi, v in zip(x, table[name]):
            ax.text(xi, v + 0.015, f"{int(100 * v + 0.5)}", ha="center", va="bottom", fontsize=7, color=INK)
    ax.set_xticks(range(len(table)), table.index)
    ax.set_ylim(0, 1.12)
    ax.set_yticks([0, 0.25, 0.5, 0.75, 1], ["0%", "25%", "50%", "75%", "100%"])
    clean(ax)
    ax.legend(frameon=False, ncols=len(table.columns), loc="lower left", bbox_to_anchor=(0, 1.0))


def f1_per_fold():
    folds = pd.read_csv(RESULTS / "cv_folds.csv")
    fig, ax = plt.subplots(figsize=(6.2, 2.3))
    for y, name in enumerate(reversed(COLORS)):
        v = folds.loc[folds["detector"] == name, "f1_attack"]
        ax.scatter(v, [y] * len(v), s=34, color=COLORS[name], alpha=0.55, edgecolor="white", linewidth=0.8)
        ax.plot([v.mean()] * 2, [y - 0.28, y + 0.28], color=INK, linewidth=2)
        ax.text(v.mean(), y + 0.34, f"mean {v.mean():.2f}", ha="center", fontsize=8, color=INK)
    ax.set_yticks(range(3), list(reversed(COLORS)), color=INK)
    ax.set_ylim(-0.5, 2.7)
    ax.set_xlabel("F1 for the attack class, one dot per cross-validation fold")
    clean(ax, "x")
    fig.savefig(RESULTS / "fig1_f1_per_fold.png")


def recall_by_attack():
    seen = pd.read_csv(RESULTS / "recall_by_attack.csv", index_col=0)
    unseen = pd.read_csv(RESULTS / "unseen_variant.csv").pivot(index="variant", columns="detector", values="recall")
    kinds = {"brute_force": "Brute\nforce", "credential_stuffing": "Credential\nstuffing",
             "impossible_travel": "Impossible\ntravel", "fraudulent_transfer": "Fraudulent\ntransfer",
             "session_hijacking": "Stolen\nlogin"}
    new = {"low_and_slow_stuffing": "Slow\nstuffing", "rotating_address_stuffing": "Rotating\naddresses",
           "split_transfers": "Split\ntransfers"}
    table = seen.loc[list(COLORS), list(kinds)].rename(columns=kinds).T
    table = pd.concat([table, unseen.loc[list(new), list(COLORS)].rename(index=new)])
    fig, ax = plt.subplots(figsize=(8.6, 3.1))
    grouped_bars(ax, table, COLORS)
    ax.axvline(len(kinds) - 0.5, color=MUTED, linewidth=0.8, linestyle=(0, (3, 3)))
    ax.text(len(kinds) - 0.45, 1.06, "never seen in training", fontsize=8, color=MUTED)
    ax.set_ylabel("Attack sessions detected")
    fig.savefig(RESULTS / "fig2_recall_by_attack.png")


def held_out_breakdown():
    b = pd.read_csv(RESULTS / "unseen_breakdown.csv").pivot(index="target", columns="detector", values="recall")
    table = b[["ML only", "Identifiers-only RF"]].set_axis(list(LEAK), axis=1)
    table.index = ["Tries on\nexisting customers", "Tries on\nmade-up usernames"]
    fig, ax = plt.subplots(figsize=(4.6, 2.9))
    grouped_bars(ax, table, LEAK)
    ax.set_ylabel("Held-out sessions detected")
    fig.savefig(RESULTS / "fig3_held_out_breakdown.png")


if __name__ == "__main__":
    f1_per_fold()
    recall_by_attack()
    held_out_breakdown()
    print("Saved 3 charts in results/")
