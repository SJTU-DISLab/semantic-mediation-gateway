from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts.report_performance_throughput import write_report


class FinalizationError(RuntimeError):
    pass


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read_json(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise FinalizationError(f"cannot read validated JSON: {path}") from exc
    if not isinstance(value, dict):
        raise FinalizationError(f"expected a JSON object: {path}")
    return value


def validated_checksum_paths(artifact: Path) -> dict[str, str]:
    manifest = read_json(artifact / "artifact-manifest.json")
    if not manifest.get("passed") or not manifest.get("analysis_byte_identical"):
        raise FinalizationError("cloud artifact manifest did not pass deterministic analysis")
    declared = list(manifest.get("files", []))
    declared_paths = {
        str(item.get("path")): str(item.get("sha256"))
        for item in declared
        if isinstance(item, dict)
    }
    declared_sizes = {
        str(item.get("path")): int(item.get("bytes", -1))
        for item in declared
        if isinstance(item, dict)
    }
    if len(declared_paths) != len(declared) or any(
        len(digest) != 64 for digest in declared_paths.values()
    ) or set(declared_sizes) != set(declared_paths) or any(
        size < 0 for size in declared_sizes.values()
    ):
        raise FinalizationError("cloud artifact manifest contains duplicate or invalid entries")

    checksum_path = artifact / "checksums.sha256"
    checksums: dict[str, str] = {}
    for line_number, line in enumerate(checksum_path.read_text(encoding="utf-8").splitlines(), 1):
        try:
            digest, relative = line.split("  ", 1)
        except ValueError as exc:
            raise FinalizationError(f"malformed checksum line {line_number}") from exc
        if relative in checksums or len(digest) != 64:
            raise FinalizationError(f"duplicate or invalid checksum line {line_number}")
        checksums[relative] = digest
    expected = set(declared_paths) | {"artifact-manifest.json"}
    if set(checksums) != expected:
        raise FinalizationError("checksum index does not exactly cover the artifact manifest")

    artifact_root = artifact.resolve()
    for relative, expected_digest in sorted(checksums.items()):
        path = (artifact / relative).resolve()
        if not path.is_relative_to(artifact_root) or not path.is_file():
            raise FinalizationError(f"checksum path escapes or is absent: {relative}")
        actual_digest = sha256_file(path)
        if actual_digest != expected_digest:
            raise FinalizationError(f"checksum mismatch: {relative}")
        if relative in declared_paths and declared_paths[relative] != actual_digest:
            raise FinalizationError(f"manifest digest mismatch: {relative}")
        if relative in declared_sizes and declared_sizes[relative] != path.stat().st_size:
            raise FinalizationError(f"manifest byte size mismatch: {relative}")
    return checksums


def finalize(artifact: Path, run_id: str) -> dict[str, Any]:
    artifact = artifact.resolve()
    analysis = artifact / "analysis"
    summary = read_json(analysis / "summary.json")
    validator = read_json(analysis / "validator-report.json")
    manifest = read_json(artifact / "artifact-manifest.json")
    if (
        summary.get("run_id") != run_id
        or not summary.get("passed")
        or validator.get("run_id") != run_id
        or not validator.get("passed")
        or validator.get("expected_cells") != 36
        or validator.get("expected_blocks") != 360
        or validator.get("expected_fault_trials") != 240
        or manifest.get("run_id") != run_id
    ):
        raise FinalizationError("cloud analysis or validator report is incomplete")
    gates = summary.get("bundle_gates", {})
    if not {"performance", "faults"}.issubset(gates) or not all(
        isinstance(value, dict) and value.get("passed") for value in gates.values()
    ):
        raise FinalizationError("performance and fault bundle gates must both pass")

    checksums = validated_checksum_paths(artifact)
    macros = analysis / "macros.tex"
    aggregate = analysis / "performance-aggregate.csv"
    if not macros.is_file() or not aggregate.is_file():
        raise FinalizationError("validated cloud macros or aggregate CSV is absent")
    paper_macros = ROOT / "paper" / "cloud-results.tex"
    shutil.copy2(macros, paper_macros)
    throughput_macros = ROOT / "paper" / "performance-throughput.tex"
    throughput_report = ROOT / "output" / "review" / "throughput-recalculation.json"
    write_report(artifact, throughput_macros, throughput_report, aggregate)

    figure = ROOT / "paper" / "figures" / "cloud_evaluation.pdf"
    completed = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts" / "generate_cloud_evaluation_figure.py"),
            "--input",
            str(aggregate),
            "--output",
            str(figure),
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if completed.returncode != 0 or not figure.is_file() or figure.stat().st_size == 0:
        raise FinalizationError(
            "cloud publication figure generation failed: "
            + (completed.stderr or completed.stdout)[-2000:]
        )
    return {
        "schema_version": "intent-gateway.cloud-paper-finalization.v1",
        "run_id": run_id,
        "checksums_verified": len(checksums),
        "paper_macros_sha256": sha256_file(paper_macros),
        "throughput_macros_sha256": sha256_file(throughput_macros),
        "throughput_report_sha256": sha256_file(throughput_report),
        "figure_sha256": sha256_file(figure),
        "passed": True,
    }


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Gate and synchronize validated cloud evidence into the manuscript."
    )
    parser.add_argument("--run-id", required=True)
    parser.add_argument(
        "--artifact",
        type=Path,
        help="Artifact directory; defaults to artifacts/cloud_experiment/<run-id>.",
    )
    args = parser.parse_args()
    artifact = args.artifact or ROOT / "artifacts" / "cloud_experiment" / args.run_id
    result = finalize(artifact, args.run_id)
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
