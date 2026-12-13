from __future__ import annotations

import json
from pathlib import Path

import pytest

import scripts.finalize_cloud_paper as finalization


def write_checksum_fixture(artifact: Path) -> None:
    evidence = artifact / "evidence.txt"
    evidence.write_text("validated evidence\n", encoding="utf-8")
    manifest = {
        "schema_version": "intent-gateway.cloud-artifact-manifest.v1",
        "run_id": "test-run",
        "files": [
            {
                "path": "evidence.txt",
                "bytes": evidence.stat().st_size,
                "sha256": finalization.sha256_file(evidence),
            }
        ],
        "analysis_byte_identical": True,
        "passed": True,
    }
    manifest_path = artifact / "artifact-manifest.json"
    manifest_path.write_text(json.dumps(manifest, sort_keys=True) + "\n", encoding="utf-8")
    (artifact / "checksums.sha256").write_text(
        f"{finalization.sha256_file(manifest_path)}  artifact-manifest.json\n"
        f"{finalization.sha256_file(evidence)}  evidence.txt\n",
        encoding="utf-8",
    )


def test_validated_checksum_paths_accepts_exact_manifest_coverage(tmp_path: Path):
    write_checksum_fixture(tmp_path)

    checksums = finalization.validated_checksum_paths(tmp_path)

    assert set(checksums) == {"artifact-manifest.json", "evidence.txt"}


def test_validated_checksum_paths_rejects_tampering(tmp_path: Path):
    write_checksum_fixture(tmp_path)
    (tmp_path / "evidence.txt").write_text("tampered\n", encoding="utf-8")

    with pytest.raises(finalization.FinalizationError, match="checksum mismatch"):
        finalization.validated_checksum_paths(tmp_path)


def test_validated_checksum_paths_rejects_declared_size_mismatch(tmp_path: Path):
    write_checksum_fixture(tmp_path)
    manifest_path = tmp_path / "artifact-manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["files"][0]["bytes"] += 1
    manifest_path.write_text(json.dumps(manifest, sort_keys=True) + "\n", encoding="utf-8")
    evidence = tmp_path / "evidence.txt"
    (tmp_path / "checksums.sha256").write_text(
        f"{finalization.sha256_file(manifest_path)}  artifact-manifest.json\n"
        f"{finalization.sha256_file(evidence)}  evidence.txt\n",
        encoding="utf-8",
    )

    with pytest.raises(finalization.FinalizationError, match="byte size mismatch"):
        finalization.validated_checksum_paths(tmp_path)
