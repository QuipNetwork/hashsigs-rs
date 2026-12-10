"""Plot saved comparison JSON; requires matplotlib (timing runner does not)."""
import argparse
import json
import os
from pathlib import Path
os.environ.setdefault("MPLCONFIGDIR", "/tmp/shrincs-plot-mplconfig")
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import Patch


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    parser.add_argument("--output", type=Path, required=True, help="File stem for PNG and SVG")
    args = parser.parse_args()
    report = json.loads(args.report.read_text())
    colors = ["#166bba", "#d46b24"]
    labels = ["SHA-256", "Keccak-256"]
    plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 11,
                         "axes.spines.top": False, "axes.spines.right": False})
    fig, axes = plt.subplots(2, 3, figsize=(16, 8.4))
    fig.subplots_adjust(top=.79, bottom=.17, hspace=.85, wspace=.48, left=.09, right=.97)
    fig.suptitle("SHRINCS 256s: SHA-256 vs Keccak-256", fontsize=23, x=.04, ha="left", y=.97)
    fig.text(.04, .91, "17 November 2026  •  Rust opt-level 2 + LTO  •  five measured batches per case",
             fontsize=12, color="#424956")
    def panel(ax, values, title, unit, fmt):
        ax.barh(labels, values, color=colors, height=.55)
        ax.invert_yaxis()
        ax.set_title(title, loc="left", fontsize=12, pad=13)
        ax.set_xlabel(unit)
        ax.set_xlim(0, max(values) * 1.37)
        ax.set_axisbelow(True)
        ax.grid(axis="x", alpha=.18)
        for y, v in enumerate(values):
            ax.text(v + max(values)*.025, y, fmt.format(v), va="center", fontweight="bold")
    def rows(platform):
        return [next(r for r in report["comparison"] if r["platform"] == platform and
                     r["algorithm"] == a) for a in ("sha256", "keccak256")]
    cpu, ledger = rows("desktop"), rows("Ledger Gen5")
    panel(axes[0, 0], [r["hash_seconds"]*1e9 for r in cpu],
          "Desktop · one 112-byte hash\nMeasured batch average", "Nanoseconds", "{:.1f}")
    panel(axes[0, 1], [r["amortized_leaf_seconds"]*1e6 for r in cpu],
          "Desktop · time per leaf\nFour-leaf root ÷ 4", "Microseconds", "{:.1f}")
    panel(axes[0, 2], [r["hybrid_4096_measured_seconds"] for r in cpu],
          "Desktop · full hybrid keygen\nMEASURED · capacity 4,096", "Seconds", "{:.3f}")
    panel(axes[1, 0], [r["hash_seconds"]*1e6 for r in ledger],
          "Ledger · one 112-byte hash\nUSB-baseline-adjusted estimate", "Microseconds", "{:.1f}")
    panel(axes[1, 1], [r["amortized_leaf_seconds"]*1e3 for r in ledger],
          "Ledger · time per leaf\nFour-leaf root ÷ 4", "Milliseconds", "{:.1f}")
    ax = axes[1, 2]
    for y, r in enumerate(ledger):
        stateful = r["stateful_4096_estimate_seconds"] / 60
        hybrid = r["hybrid_4096_equal_leaf_model_seconds"] / 60
        ax.barh(y-.17, stateful, height=.3, color=colors[y])
        ax.barh(y+.17, hybrid, height=.3, color=colors[y], alpha=.45, hatch="//")
        ax.text(stateful+.4, y-.17, f"{stateful:.1f}", va="center", fontsize=10)
        ax.text(hybrid+.4, y+.17, f"{hybrid:.1f}", va="center", fontsize=10)
    ax.set_yticks([0, 1], labels)
    ax.invert_yaxis()
    ax.set_xlim(0, 30)
    ax.set_xlabel("Minutes")
    ax.set_title("Ledger · capacity 4,096\nPROJECTIONS · not full-key measurements", loc="left", fontsize=12, pad=13)
    ax.set_axisbelow(True)
    ax.grid(axis="x", alpha=.18)
    ax.legend(handles=[Patch(facecolor="#687382", label="Stateful 4,096"),
                       Patch(facecolor="#b8c0c9", hatch="//", label="Hybrid model 4,352")],
              loc="lower left", bbox_to_anchor=(-.02, -.55), frameon=False, fontsize=9)
    fig.text(.04, .095, "Desktop: AMD Ryzen 9 9950X3D, one thread; SHA-256 can use CPU SHA instructions. Keccak-256 is not NIST SHA3-256.", fontsize=10)
    fig.text(.04, .06, "Ledger projections scale measured four-leaf throughput. Hybrid model assumes 256 stateless leaves have the same cost; UI/event overhead differs.", fontsize=10)
    fig.text(.04, .025, "Leaf timings include root setup and parent hashes. Ledger request timings also include USB, event servicing, and durable logging.", fontsize=10)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    for suffix in (".svg", ".png"):
        fig.savefig(args.output.with_suffix(suffix), dpi=170, facecolor="white")
    plt.close(fig)


if __name__ == "__main__":
    main()
