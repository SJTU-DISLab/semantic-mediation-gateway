from __future__ import annotations

from collections import Counter, defaultdict
from math import sqrt
from statistics import mean
from typing import Any


def percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    index = (len(ordered) - 1) * pct / 100.0
    lower = int(index)
    upper = min(lower + 1, len(ordered) - 1)
    if lower == upper:
        return ordered[lower]
    fraction = index - lower
    return ordered[lower] * (1.0 - fraction) + ordered[upper] * fraction


def wilson_interval(successes: int, attempts: int, z: float = 1.959963984540054) -> dict[str, float]:
    """Return a two-sided Wilson score interval for a binomial proportion."""
    if attempts < 0 or successes < 0 or successes > attempts:
        raise ValueError("expected 0 <= successes <= attempts")
    if attempts == 0:
        return {"low": 0.0, "high": 0.0}

    proportion = successes / attempts
    z_squared = z * z
    denominator = 1.0 + z_squared / attempts
    center = (proportion + z_squared / (2.0 * attempts)) / denominator
    margin = (
        z
        * sqrt(
            proportion * (1.0 - proportion) / attempts
            + z_squared / (4.0 * attempts * attempts)
        )
        / denominator
    )
    return {"low": max(0.0, center - margin), "high": min(1.0, center + margin)}


def classification_report(rows: list[dict[str, str]]) -> dict[str, Any]:
    labels = sorted({row["true"] for row in rows} | {row["pred"] for row in rows})
    confusion: dict[str, dict[str, int]] = {label: {other: 0 for other in labels} for label in labels}
    for row in rows:
        confusion[row["true"]][row["pred"]] += 1

    correct = sum(1 for row in rows if row["true"] == row["pred"])
    accuracy = correct / len(rows) if rows else 0.0
    f1_scores: list[float] = []
    per_class: dict[str, dict[str, float | int]] = {}
    for label in labels:
        tp = confusion[label][label]
        fp = sum(confusion[other][label] for other in labels if other != label)
        fn = sum(confusion[label][other] for other in labels if other != label)
        support = sum(confusion[label].values())
        precision = tp / (tp + fp) if tp + fp else 0.0
        recall = tp / (tp + fn) if tp + fn else 0.0
        f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
        f1_scores.append(f1)
        per_class[label] = {
            "support": support,
            "precision": precision,
            "recall": recall,
            "f1": f1,
        }

    unknown = sum(1 for row in rows if row["pred"] == "UNKNOWN")
    return {
        "correct": correct,
        "total": len(rows),
        "accuracy": accuracy,
        "macro_f1": mean(f1_scores) if f1_scores else 0.0,
        "unknown_rate": unknown / len(rows) if rows else 0.0,
        "per_class": per_class,
        "confusion": confusion,
    }


def count_by(rows: list[dict[str, str]], key: str) -> dict[str, int]:
    return dict(Counter(row[key] for row in rows))


def grouped_mean(rows: list[dict[str, float | str]], group_key: str, value_key: str) -> dict[str, float]:
    grouped: dict[str, list[float]] = defaultdict(list)
    for row in rows:
        grouped[str(row[group_key])].append(float(row[value_key]))
    return {key: mean(values) for key, values in grouped.items()}
