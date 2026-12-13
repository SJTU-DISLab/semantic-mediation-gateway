import hashlib
import json
from pathlib import Path
import shutil

import pytest

from scripts.report_backend_reuse import validate

ROOT = Path(__file__).resolve().parents[1]
ARTIFACTS = ROOT / "artifacts/backend_reuse"


def test_report_retains_abstention_and_distinguishes_both_read_shapes():
    first = validate(ARTIFACTS / "local-20261109")
    second = validate(ARTIFACTS / "two-register-20261109")
    assert not first["all_business_completed"] and second["all_business_completed"]
    assert [row["abstained"] for row in first["rows"]] == [0, 12, 0, 12]
    assert sum(row["matched"] for row in first["paired"]) == 48
    assert sum(row["completed"] for row in second["rows"]) == 96


def test_rejects_changed_result_even_when_checksum_is_updated(tmp_path):
    target = tmp_path / "evidence"
    shutil.copytree(ARTIFACTS / "local-20261109", target)
    relative = "centralized-learned/summary.json"
    path = target / relative
    data = json.loads(path.read_text(encoding="utf-8"))
    data["business_passed"] = 24
    path.write_text(json.dumps(data), encoding="utf-8")
    manifest_path = target / "checksums.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    for row in manifest["files"]:
        if row["path"] == relative:
            row["sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(ValueError, match="Application outcome summary mismatch"):
        validate(target)
