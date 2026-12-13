"""Plot concurrency, throughput, and network effects from the archived performance summary."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts.report_performance_throughput import derive

CONFIGURATIONS = ("direct", "envoy-opa", "postgres", "qbft")
PROFILES = ("native", "rtt20", "rtt50-loss")
CONCURRENCY = (1, 8, 32)
LABELS = {
    "direct": "Direct", "envoy-opa": "Envoy + OPA",
    "postgres": "PostgreSQL + FEP", "qbft": "QBFT + FEP",
    "native": "Native", "rtt20": "+20 ms RTT",
    "rtt50-loss": "+50 ms RTT, 0.05% loss",
}
COLORS = ("#3c7897", "#4b906f", "#c68639", "#8a5998")


def draw_series(ax, rows, configuration, profile, metric, lower, upper, label, color, scale=1.0):
    selected = sorted(
        (r for r in rows if r["configuration"] == configuration and r["network_profile"] == profile),
        key=lambda r: int(r["concurrency"]),
    )
    values = np.array([float(r[metric]) / scale for r in selected])
    low = np.array([float(r[lower]) / scale for r in selected])
    high = np.array([float(r[upper]) / scale for r in selected])
    if np.any(low > values) or np.any(high < values):
        raise ValueError("Bootstrap interval does not contain the plotted estimate")
    ax.errorbar(
        np.asarray(CONCURRENCY), values, yerr=np.vstack((values - low, high - values)),
        color=color, label=label, marker="o", markersize=4.0,
        linewidth=1.5, capsize=3, elinewidth=0.9,
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, default=ROOT / "artifacts/cloud_experiment/jnsm-20260806-a/analysis/performance-aggregate.csv")
    parser.add_argument("--output", type=Path, default=ROOT / "paper/figures/cloud_evaluation.pdf")
    args = parser.parse_args()
    rows, _report = derive(args.input.parent.parent, args.input)
    plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 11, "pdf.fonttype": 42})
    figure = plt.figure(figsize=(6.8, 6.5), constrained_layout=True)
    grid = figure.add_gridspec(2, 2)
    axes = [figure.add_subplot(grid[0, 0]), figure.add_subplot(grid[0, 1]), figure.add_subplot(grid[1, :])]
    for configuration, color in zip(CONFIGURATIONS, COLORS):
        draw_series(axes[0], rows, configuration, "native", "p95_ms", "p95_ci_low_ms", "p95_ci_high_ms", LABELS[configuration], color)
        draw_series(axes[1], rows, configuration, "native", "throughput_per_s", "throughput_ci_low", "throughput_ci_high", LABELS[configuration], color)
    for profile, color in zip(PROFILES, (COLORS[3], COLORS[0], COLORS[2])):
        draw_series(axes[2], rows, "qbft", profile, "p95_ms", "p95_ci_low_ms", "p95_ci_high_ms", LABELS[profile], color, scale=1000.0)
    axes[0].set(title="(a) Native response time", ylabel="p95 response time (ms)", yscale="log")
    axes[1].set(title="(b) Native throughput", ylabel="Successful operations/s", yscale="log")
    axes[2].set(title="(c) QBFT network sensitivity", ylabel="p95 response time (s)")
    axes[2].set_ylim(0, 85)
    for axis in axes:
        axis.set_xticks(CONCURRENCY, CONCURRENCY)
        axis.set_xlabel("Concurrent requests")
        axis.grid(axis="y", alpha=0.25)
        axis.spines[["top", "right"]].set_visible(False)
    handles, labels = axes[0].get_legend_handles_labels()
    figure.legend(handles, labels, loc="outside upper center", ncol=2, fontsize=10, frameon=False)
    axes[2].legend(loc="upper left", fontsize=10, frameon=False)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    figure.savefig(args.output, bbox_inches="tight", pad_inches=0.03,
                   metadata={"Creator": "intent-gateway frozen performance figure", "CreationDate": None, "ModDate": None})
    plt.close(figure)
    print(f"Wrote {args.output} from 36 saved cells")


if __name__ == "__main__":
    main()
