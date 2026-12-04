#!/usr/bin/env python3
"""fig:throughput-summary -- verification latency under concurrency.

Shows what Table~\\ref{tab:load-results} cannot convey at a glance: median
verification cost stays effectively flat as concurrency rises two orders of
magnitude, while the 99th percentile grows by roughly the same factor. The
throughput column is left to the table, which carries it precisely; re-plotting
a near-constant series would spend half a figure saying "flat".

Reads the same P-256 matrix that populates the table, so figure and table
cannot drift apart.
"""
from __future__ import annotations
import argparse, json, math, statistics
from pathlib import Path
import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.ticker as mticker

# The load harness signs and verifies locally; the modes differ only in the proof
# message encoding, so they are labelled as encodings, not as authenticators.
# Colours, weights and type follow the paper's other figures: green and blue series,
# thin P99 and heavy median lines, Akrobat Bold in dark grey, light grey gridlines.
INK, GRID = "#58595B", "#AFAEAF"
ENC = {"poia_webauthn": ("WebAuthn-format", "#39B180"),
       "poia_zt_authenticator": ("ZT-format", "#1AB3E8")}


def load_fonts(font_dir):
    from matplotlib import font_manager
    if font_dir and (font_dir / "Akrobat-Bold.ttf").exists():
        font_manager.fontManager.addfont(str(font_dir / "Akrobat-Bold.ttf"))
        return "Akrobat"
    return "DejaVu Sans"   # the figure still builds without the paper's typeface


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--matrix-dir", type=Path,
                    default=Path("experiments/performance_scalability/p256_matrix_v2_20260910"))
    ap.add_argument("--loads", default="1,10,80,120,200")
    ap.add_argument("--font-dir", type=Path, default=None, help="directory holding Akrobat-Bold.ttf")
    ap.add_argument("--out", type=Path, default=Path("PoIA_Extended/verification_throughput.pdf"))
    a = ap.parse_args()
    loads = [int(v) for v in a.loads.split(",")]

    data = {}
    for load in loads:
        for rep in (1, 2, 3):
            f = a.matrix_dir / f"load{load}_rep{rep}" / "performance_scalability_summary.json"
            if not f.exists(): continue
            for agg in json.loads(f.read_text())["aggregates"]:
                if agg["mode"] in ENC:
                    data.setdefault((agg["mode"], load), []).append(agg)
    med = lambda mode, load, k: statistics.median(
        [r["metrics"]["verification_ms"][k] for r in data[(mode, load)]])

    plt.rcParams.update({"font.family": load_fonts(a.font_dir), "pdf.fonttype": 42,
                         "text.color": INK, "axes.labelcolor": INK,
                         "xtick.color": INK, "ytick.color": INK})
    fig = plt.figure(figsize=(595.276 / 72, 430 / 72))
    ax = fig.add_axes([0.125, 0.20, 0.575, 0.70])
    ax.set_axisbelow(True)

    ends = []
    for mode, (label, color) in ENC.items():
        for stat, width in (("p99", 0.9), ("median", 3.0)):
            y = [med(mode, l, stat) for l in loads]
            # The spread of the three repetitions, so that the two encodings can be
            # seen to overlap: the series are offset slightly so their bars stay apart.
            shift = 0.955 if mode == "poia_webauthn" else 1.047
            xs = [l * shift for l in loads]
            lo = [min(r["metrics"]["verification_ms"][stat] for r in data[(mode, l)]) for l in loads]
            hi = [max(r["metrics"]["verification_ms"][stat] for r in data[(mode, l)]) for l in loads]
            ax.vlines(xs, lo, hi, color=color, lw=1.6, alpha=0.55, zorder=2)
            ax.plot(xs, y, color=color, lw=width, solid_capstyle="round", zorder=3)
            ax.plot(xs, y, ls="none", marker="o", ms=7.3, mfc=color, mec="none", zorder=4)
            ends.append([y[-1], f"{label} {'P99' if stat == 'p99' else 'median'}", color])

    ax.set_xscale("log"); ax.set_yscale("log")   # true worker counts on a log axis
    ax.set_xlim(0.85, 235)
    lo = min(med(m, l, "median") for m in ENC for l in loads)
    hi = max(med(m, l, "p99") for m in ENC for l in loads)
    ax.set_ylim(10 ** math.floor(math.log10(lo)) * 0.78, hi * 1.6)
    ax.set_xticks(loads); ax.set_xticklabels([str(l) for l in loads])
    # Log-axis cues: a tick at every 1-9 x 10^k, decades marked by light gridlines,
    # so the uneven spacing of 1, 10, 80, 120 and 200 reads as a log scale.
    ax.xaxis.set_minor_locator(mticker.LogLocator(base=10, subs=range(1, 10), numticks=20))
    ax.xaxis.set_minor_formatter(mticker.NullFormatter())
    for g in (1, 10, 100):
        ax.axvline(g, color="#d9d9d9", lw=0.8, zorder=0)
    ax.yaxis.set_major_locator(mticker.LogLocator(base=10, numticks=10))
    ax.yaxis.set_minor_locator(mticker.NullLocator())
    ax.yaxis.set_major_formatter(mticker.FuncFormatter(lambda v, _: f"{v:g}"))
    ax.tick_params(axis="both", labelsize=17.9, length=0, pad=9)
    ax.tick_params(axis="x", which="minor", length=5, width=0.9, color="#9a9a9a", direction="out")
    ax.tick_params(axis="x", which="major", length=8, width=1.1, direction="out", pad=4)
    ax.set_ylabel("Verification latency (ms)", fontsize=18.9, labelpad=12)
    ax.set_xlabel("Concurrent workers", fontsize=18.9, labelpad=12)
    ax.grid(axis="y", color=GRID, lw=0.5, zorder=0)
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_color(INK); ax.spines[side].set_linewidth(2.0)
    # axis-end dots, as in the paper's other plots
    ax.plot([0], [1], "o", ms=5, color=INK, transform=ax.transAxes, clip_on=False, zorder=5)
    ax.plot([1], [0], "o", ms=5, color=INK, transform=ax.transAxes, clip_on=False, zorder=5)

    # Direct labels to the right of the last point, nudged apart so none overlap.
    y0, y1 = (math.log10(v) for v in ax.get_ylim())
    gap = 21.0 / (fig.get_figheight() * 72 * 0.70) * (y1 - y0)   # one label height, in log10 units
    for group in (sorted(ends, key=lambda e: e[0])[:2], sorted(ends, key=lambda e: e[0])[2:]):
        logs = [math.log10(e[0]) for e in group]
        if abs(logs[1] - logs[0]) < gap:
            mid = (logs[0] + logs[1]) / 2
            logs = [mid - gap / 2, mid + gap / 2] if logs[0] <= logs[1] else [mid + gap / 2, mid - gap / 2]
        for e, lv in zip(group, logs):
            ax.annotate(e[1], xy=(loads[-1], e[0]), xytext=(loads[-1] * 1.22, 10 ** lv),
                        textcoords="data", va="center", ha="left", fontsize=15.9, color=INK,
                        annotation_clip=False)

    a.out.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(a.out)
    print(f"written: {a.out}")
    for l in loads:
        print(f"  conc {l:>3}: "
              f"WA med={med('poia_webauthn',l,'median'):6.3f} p99={med('poia_webauthn',l,'p99'):7.3f}   "
              f"ZT med={med('poia_zt_authenticator',l,'median'):6.3f} p99={med('poia_zt_authenticator',l,'p99'):7.3f}")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
