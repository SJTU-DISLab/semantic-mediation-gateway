from __future__ import annotations

import argparse
import json
import shutil
import sys
from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np


GREEN = "#3f7f5f"
RED = "#9e3d3d"
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def _save(fig: plt.Figure, directory: Path, stem: str, *, tight: bool = True) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    if tight:
        fig.tight_layout()
    fig.savefig(directory / f"{stem}.pdf", bbox_inches="tight", pad_inches=0.02,
                metadata={"CreationDate": None, "ModDate": None})
    fig.savefig(directory / f"{stem}.png", dpi=260, bbox_inches="tight", pad_inches=0.02)
    plt.close(fig)


def results_figure(summary: dict, directory: Path) -> None:
    """Plot correct, incorrect, and abstaining decisions for the recognition experiment."""
    with plt.rc_context({
        "font.family": "DejaVu Sans", "font.size": 11,
        "axes.titlesize": 11, "axes.labelsize": 10, "pdf.fonttype": 42,
    }):
        _draw_results_figure(summary, directory)


def _draw_results_figure(summary: dict, directory: Path) -> None:
    recognition = summary["recognition"]
    baselines = recognition["baselines"]
    ambiguity = recognition["ambiguity"]
    methods = ("rules", "logistic_top1", "probability_threshold_0.8", "mondrian_set_top")
    labels = ("Rules", "Top-1", "Threshold 0.8", "Conformal")
    known_count = int(recognition["known_test_examples"])
    correct = np.array([float(baselines[name]["accuracy"]) for name in methods])
    wrong = np.array([
        sum(int(value["false_positive"]) for value in baselines[name]["per_class"].values())
        / known_count for name in methods
    ])
    abstain = 1.0 - correct - wrong
    if np.any(abstain < -1e-9) or not np.isclose(abstain[-1], recognition["known_empty_set_rate"]):
        raise ValueError("Known-set outcomes do not match the saved recognition summary")
    abstain = np.maximum(abstain, 0.0)
    unsafe = np.array([
        ambiguity["top1_unsafe_singleton_commitment_rate"],
        1.0 - ambiguity["threshold_abstention_rate"],
        ambiguity["conformal_unsafe_singleton_commitment_rate"],
    ], dtype=float)
    ambiguous_abstain = np.array([
        1.0 - unsafe[0], ambiguity["threshold_abstention_rate"],
        ambiguity["conformal_abstention_rate"],
    ], dtype=float)
    if not np.allclose(unsafe + ambiguous_abstain, 1.0):
        raise ValueError("Ambiguous-set outcomes do not cover every template")

    fig, axes = plt.subplots(2, 1, figsize=(5.0, 4.9), constrained_layout=True)
    for values, left, color, name in (
        (correct, np.zeros(4), GREEN, "Correct"),
        (wrong, correct, RED, "Incorrect"),
        (abstain, correct + wrong, "#d9e1e8", "Abstain"),
    ):
        axes[0].barh(np.arange(4), 100 * values, left=100 * left, color=color, height=0.58, label=name)
    axes[0].set_yticks(np.arange(4), labels)
    axes[0].set_title(f"(a) Known requests (n = {known_count:,})")
    axes[0].text(49, 0, f"{100 * correct[0]:.0f}% correct", ha="center", va="center", color="white", fontsize=9)
    axes[0].text(49, 1, f"{100 * correct[1]:.1f}% correct / {100 * wrong[1]:.1f}% incorrect", ha="center", va="center", color="white", fontsize=9)
    axes[0].text(50, 2, f"{100 * abstain[2]:.0f}% abstain", ha="center", va="center", fontsize=9)
    axes[0].text(48, 3, f"{100 * correct[-1]:.1f}% correct / {100 * abstain[-1]:.1f}% abstain", ha="center", va="center", color="white", fontsize=9)

    axes[1].barh(np.arange(3), 100 * unsafe, color=RED, height=0.58, label="Unsafe singleton")
    axes[1].barh(np.arange(3), 100 * ambiguous_abstain, left=100 * unsafe, color="#d9e1e8", height=0.58, label="Abstain")
    axes[1].set_yticks(np.arange(3), labels[1:])
    axes[1].set_title(f"(b) Ambiguous templates (n = {ambiguity['examples']})")
    axes[1].text(50, 0, f"{100 * unsafe[0]:.0f}% unsafe singleton", ha="center", va="center", color="white", fontsize=9)
    axes[1].text(50, 1, f"{100 * ambiguous_abstain[1]:.0f}% abstain", ha="center", va="center", fontsize=9)
    axes[1].text(54, 2, f"{100 * unsafe[-1]:.0f}% unsafe / {100 * ambiguous_abstain[-1]:.0f}% abstain", ha="center", va="center", fontsize=9)
    for axis in axes:
        axis.invert_yaxis()
        axis.set_xlim(0, 100)
        axis.set_xlabel("Fraction of requests (%)")
        axis.set_axisbelow(True)
        axis.grid(axis="x", alpha=0.2)
        axis.spines[["top", "right"]].set_visible(False)
    _save(fig, directory, "evaluation_results", tight=False)


def main() -> None:
    parser = argparse.ArgumentParser(description="Render the recognition results in Figure 4.")
    parser.add_argument("--summary", default="artifacts/local_prototype/results/benchmark_summary.json")
    parser.add_argument("--figures-dir", help="Directory for figures. With --publish the default is the manuscript figure directory.")
    parser.add_argument("--results-only", action="store_true", help="Regenerate Figure 4 from the archived summary without rerunning the experiment.")
    parser.add_argument("--publish", action="store_true", help="Write Figure 4 to the manuscript directory and preserve archived results and checksums.")
    args = parser.parse_args()
    directory = Path(args.figures_dir) if args.figures_dir else ROOT / (
        "paper/figures" if args.publish else "artifacts/local_prototype/figures"
    )
    summary_path = Path(args.summary)
    if summary_path.exists():
        results_figure(json.loads(summary_path.read_text(encoding="utf-8")), directory)
    else:
        raise FileNotFoundError(f"results summary is required for the evidence figure: {summary_path}")
    if args.publish:
        paper_figures = ROOT / "paper/figures"
        paper_figures.mkdir(parents=True, exist_ok=True)
        figure = directory / "evaluation_results.pdf"
        destination = paper_figures / figure.name
        if figure.resolve() != destination.resolve():
            shutil.copy2(figure, destination)
        print(f"published {destination}; frozen experiment evidence unchanged")
    print(f"Figure 4: {directory}")


if __name__ == "__main__":
    main()
