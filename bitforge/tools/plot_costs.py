"""Render Bitforge measured validation costs."""

import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt


root = Path(__file__).resolve().parents[1]
rows = json.loads((root/"results/costs.json").read_text())["rows"]
out = root/"results/figures"
out.mkdir(exist_ok=True)
plt.rcParams.update({"font.family":"sans-serif","font.sans-serif":["Arial","DejaVu Sans"],"font.size":8,"axes.spines.top":False,"axes.spines.right":False,"axes.linewidth":.65,"legend.frameon":False,"pdf.fonttype":42,"svg.fonttype":"none"})
fig,ax = plt.subplots(figsize=(3.55,2.65))
for threads,color in zip((1,2,4),("#0072B2","#D55E00","#009E73")):
    selected = [r for r in rows if r["threads"]==threads]
    ax.plot([r["inputs"] for r in selected],[r["verify_median_ns"]/1e6 for r in selected],"o-",color=color,markersize=3,lw=1,label="$p=%d$" % threads)
ax.set(xlabel="$n_{\\sigma}$",ylabel="$t$ (ms)",xscale="log",yscale="log")
ax.legend()
fig.tight_layout(pad=.7)
for extension in ("png","pdf","svg"):
    fig.savefig(out/("validation."+extension),dpi=600)
