from __future__ import annotations

import csv
import hashlib
import json
from pathlib import Path

import pytest

import scripts.report_performance_throughput as report


@pytest.mark.parametrize("ended", [0, 1_000_000_000])
def test_elapsed_throughput_rejects_nonpositive_duration(ended: int):
    with pytest.raises(ValueError, match="elapsed duration"):
        report.elapsed_throughput({"started_utc_ns": 1_000_000_000, "ended_utc_ns": ended, "success": 1})


def test_report_accounts_for_drain_without_overwriting_evidence(monkeypatch, tmp_path: Path):
    monkeypatch.setattr(report, "CONFIGURATIONS", ("qbft",))
    monkeypatch.setattr(report, "PROFILES", ("native",))
    monkeypatch.setattr(report, "CONCURRENCY", (32,))
    artifact = tmp_path / "artifact"
    cell = artifact / "performance/qbft/native/c32"
    cell.mkdir(parents=True)
    for block in range(10):
        value = {"run_id": "test-run", "configuration": "qbft", "network_profile": "native",
                 "concurrency": 32, "block": block, "success": 180, "failure": 0,
                 "started_utc_ns": 1_000_000_000, "ended_utc_ns": 361_000_000_000,
                 "throughput_per_s": 0.6}
        (cell / f"block-{block:02d}-summary.json").write_text(json.dumps(value), encoding="utf-8")
    aggregate = artifact / "analysis/performance-aggregate.csv"
    aggregate.parent.mkdir()
    original = {"configuration": "qbft", "network_profile": "native", "concurrency": 32,
                "blocks": 10, "valid_requests": 1800, "median_ms": 62000.25, "p95_ms": 76000.75,
                "throughput_per_s": 0.6, "throughput_ci_low": 0.6, "throughput_ci_high": 0.6}
    with aggregate.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(original))
        writer.writeheader()
        writer.writerow(original)
    originals = {p.relative_to(artifact).as_posix(): p.read_bytes() for p in artifact.rglob("*") if p.is_file()}
    manifest = {"run_id": "test-run", "passed": True, "analysis_byte_identical": True,
                "files": [{"path": p, "sha256": hashlib.sha256(data).hexdigest()} for p, data in originals.items()]}
    (artifact / "artifact-manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    macros = tmp_path / "throughput.tex"
    audit = tmp_path / "audit.json"

    rows = report.write_report(artifact, macros, audit)

    assert rows[0]["throughput_per_s"] == 0.5
    assert rows[0]["throughput_ci_low"] == rows[0]["throughput_ci_high"] == 0.5
    assert rows[0]["median_ms"] == "62000.25"
    assert rows[0]["p95_ms"] == "76000.75"
    assert r"\renewcommand{\CloudQbftNativeThirtyTwoThroughput}{0.50}" in macros.read_text(encoding="utf-8")
    assert len(json.loads(audit.read_text(encoding="utf-8"))["source_sha256"]) == 11
    assert all((artifact / p).read_bytes() == data for p, data in originals.items())

    (cell / "block-00-summary.json").write_text("{}", encoding="utf-8")
    with pytest.raises(ValueError, match="Unverified report input"):
        report.derive(artifact)
