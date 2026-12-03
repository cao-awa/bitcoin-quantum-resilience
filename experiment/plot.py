"""Produce minimal publication-style figures from measured experiment tables."""

import csv
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np


BASE = Path(__file__).resolve().parent
OUT = BASE / "figures"
COLORS = ["#0072B2", "#D55E00", "#009E73", "#CC79A7", "#333333"]


def load(name):
    with (BASE / "results" / name).open() as handle:
        return list(csv.DictReader(handle))


def save(fig, name):
    fig.tight_layout(pad=0.7)
    for extension in ("png", "pdf", "svg"):
        fig.savefig(OUT / (name + "." + extension), dpi=600, facecolor="white")
    plt.close(fig)


def style():
    plt.rcParams.update({"font.family": "sans-serif", "font.sans-serif": ["Arial", "DejaVu Sans"], "font.size": 8, "axes.labelsize": 9, "axes.linewidth": 0.65, "axes.spines.top": False, "axes.spines.right": False, "xtick.direction": "out", "ytick.direction": "out", "xtick.major.width": 0.65, "ytick.major.width": 0.65, "legend.frameon": False, "legend.fontsize": 7, "lines.linewidth": 1.1, "pdf.fonttype": 42, "ps.fonttype": 42, "svg.fonttype": "none"})


def protocol():
    rows = load("protocol.csv")
    categories = [lambda r: r["case"] in ("primary", "recovery", "commit"), lambda r: r["case"].startswith("signature_mutation"), lambda r: r["case"].startswith("random_signature"), lambda r: r["case"].startswith("public_key_substitution")]
    fig, ax = plt.subplots(figsize=(3.55, 2.65))
    for i, predicate in enumerate(categories):
        values = np.array([float(r["elapsed_ms"]) for r in rows if predicate(r)])
        jitter = np.linspace(-0.12, 0.12, len(values))
        ax.scatter(i + jitter, values, s=9, alpha=0.65, color=COLORS[i], linewidth=0)
        ax.plot([i - .18, i + .18], [np.median(values)] * 2, color="black", lw=1)
    ax.set(xticks=range(4), xticklabels=["$\\sigma$", "$\\sigma\\oplus 2^j$", "$\\widetilde{\\sigma}$", "$\\widetilde{pk}$"], ylabel="$t_{\\mathrm{verify}}$ (ms)", yscale="log")
    save(fig, "authorization")


def attacks():
    with (BASE / "results_pqc" / "sqa.csv").open() as f:
        rows = list(csv.DictReader(f))
    fig, ax = plt.subplots(figsize=(3.55, 2.65))
    for i,n in enumerate((8,16,32)):
        selected = [r for r in rows if int(r["candidates"])==n and int(r["valid_one_hot"])]
        values = np.array([int(r["distance"]) for r in selected])
        rng = np.random.default_rng(20261203+i)
        ax.scatter(i+rng.uniform(-.15,.15,len(values)),values,s=7,alpha=.4,color=COLORS[i],linewidth=0)
        ax.plot([i-.2,i+.2],[np.median(values)]*2,color="black",lw=1)
    ax.axhline(0,color="black",ls=":",lw=.7)
    ax.set(xticks=range(3),xticklabels=["8","16","32"],xlabel="$N$",ylabel="$d_H(h(pk),h_*)$",ylim=(-5,160))
    save(fig,"pqc_sqa")


def gate():
    with (BASE / "results_pqc" / "gate.csv").open() as f:
        rows = list(csv.DictReader(f))
    fig, ax = plt.subplots(figsize=(3.55,2.65))
    for i,machine in enumerate(("Microsoft Majorana 1","IBM Heron r2")):
        selected = [r for r in rows if r["machine"]==machine]
        ax.plot([int(r["iterations"]) for r in selected],[int(r["matches"])/int(r["shots"]) for r in selected],marker=("o","x")[i],markersize=5,color=COLORS[i],label=machine)
    ax.set(xlabel="$k$",ylabel="$P_{\\mathrm{hit}}$",ylim=(-.02,.12))
    ax.legend()
    save(fig,"pqc_gate")


def main():
    OUT.mkdir(exist_ok=True)
    style()
    for fn in (protocol,attacks,gate):
        fn()


if __name__ == "__main__":
    main()
