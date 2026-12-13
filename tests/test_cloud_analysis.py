from __future__ import annotations

import csv
import gzip
import hashlib
import json
from pathlib import Path

import pytest

import scripts.analyze_cloud_experiment as analysis


def write_json(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def write_bundle_gate(artifact: Path, bundle: str) -> None:
    write_json(
        artifact / "stage-reports" / f"{bundle}.json",
        {
            "run_id": "test-run",
            "bundle_sha256": bundle,
            "passed": True,
            "nodes": {role: {"passed": True} for role in analysis.ROLES},
            "private_key_placement": {
                role: {"passed": True} for role in analysis.ROLES
            },
            "private_material_published": False,
        },
    )
    checks = [
        {
            "protocol": protocol,
            "agreeing_validator_count": 4,
            "finalized_success": True,
            "receipt_domain_valid": True,
            "receipt_signature_valid": True,
        }
        for protocol in ("modbus/tcp", "mqtt")
    ]
    write_json(
        artifact / "smoke-reports" / f"{bundle}.json",
        {
            "run_id": "test-run",
            "bundle_sha256": bundle,
            "workload_attempt": f"smoke-workload-v2-{bundle[:12]}",
            "passed": True,
            "topology": {"validators": 4, "gateways": 2, "fep": 1, "load": 1},
            "mtls": {"load_to_gateway": True, "gateway_to_fep": True},
            "private_material_published": False,
            "workload": {"run_id": "test-run", "passed": True, "checks": checks},
        },
    )


def test_raw_validation_rejects_a_missing_required_phase(tmp_path: Path):
    raw = tmp_path / "block.jsonl.gz"
    metadata = {
        "run_id": "test-run",
        "configuration": "qbft",
        "network_profile": "native",
        "concurrency": 1,
        "block": 0,
    }
    row = {
        **metadata,
        "counter": 1,
        "protocol": "modbus/tcp",
        "success": True,
        "reason": "success",
        "wall_started_ns": 1,
        "end_to_end_ms": 10.0,
        "timings_ms": {
            phase: 1.0
            for phase in analysis.EXPECTED_PHASES["qbft"]
            if phase != "fep_receipt_persistence"
        },
    }
    with gzip.open(raw, "wt", encoding="utf-8") as stream:
        stream.write(json.dumps(row) + "\n")

    with pytest.raises(analysis.ValidationError, match="phase timing schema mismatch"):
        analysis.validate_raw(raw, metadata, 1)


def test_tex_token_emits_latex_control_word_safe_role_names():
    assert analysis.tex_token("validator-1") == "ValidatorOne"
    assert analysis.tex_token("validator-4") == "ValidatorFour"
    assert analysis.tex_token("rtt20-loss") == "RttTwoZeroLoss"


def test_raw_validation_accepts_finite_70_30_schedule_boundary(tmp_path: Path):
    raw = tmp_path / "block.jsonl.gz"
    metadata = {
        "run_id": "test-run",
        "configuration": "direct",
        "network_profile": "native",
        "concurrency": 1,
        "block": 0,
    }
    # A 75-request contiguous window can contain 54 Modbus requests (72%)
    # because it ends halfway through the deterministic ten-request cycle.
    with gzip.open(raw, "wt", encoding="utf-8") as stream:
        for counter in range(2, 77):
            protocol = "modbus/tcp" if counter % 10 < 7 else "mqtt"
            stream.write(
                json.dumps(
                    {
                        **metadata,
                        "counter": counter,
                        "protocol": protocol,
                        "success": True,
                        "reason": "SUCCESS",
                        "wall_started_ns": counter + 1,
                        "end_to_end_ms": 1.0,
                        "timings_ms": {"backend": 0.5},
                    }
                )
                + "\n"
            )

    rows, successes, _latencies, _phases, protocols = analysis.validate_raw(
        raw, metadata, 75
    )

    assert rows == successes == 75
    assert protocols == {"modbus/tcp": 54, "mqtt": 21}


def test_raw_validation_rejects_protocol_counter_mismatch(tmp_path: Path):
    raw = tmp_path / "block.jsonl.gz"
    metadata = {
        "run_id": "test-run",
        "configuration": "direct",
        "network_profile": "native",
        "concurrency": 1,
        "block": 0,
    }
    with gzip.open(raw, "wt", encoding="utf-8") as stream:
        stream.write(
            json.dumps(
                {
                    **metadata,
                    "counter": 1,
                    "protocol": "mqtt",
                    "success": True,
                    "reason": "SUCCESS",
                    "wall_started_ns": 1,
                    "end_to_end_ms": 1.0,
                    "timings_ms": {"backend": 0.5},
                }
            )
            + "\n"
        )

    with pytest.raises(analysis.ValidationError, match="deterministic 70/30 schedule"):
        analysis.validate_raw(raw, metadata, 1)


def test_cloud_analysis_is_byte_deterministic(monkeypatch, tmp_path: Path):
    monkeypatch.setattr(analysis, "CONFIGURATIONS", ("qbft",))
    monkeypatch.setattr(analysis, "PROFILES", ("native",))
    monkeypatch.setattr(analysis, "CONCURRENCY", (8,))
    monkeypatch.setattr(analysis, "BOOTSTRAP_SAMPLES", 200)
    monkeypatch.setattr(analysis, "MIN_RESOURCE_SAMPLES", 2)
    artifact = tmp_path / "artifact"
    bundle = "a" * 64
    write_json(
        artifact / "performance-environment.json",
        {"run_id": "test-run", "bundle_sha256": bundle},
    )
    write_json(
        artifact / "faults-environment.json",
        {"run_id": "test-run", "bundle_sha256": bundle},
    )
    write_bundle_gate(artifact, bundle)
    cell = artifact / "performance" / "qbft" / "native" / "c8"
    raw_cell = artifact / "raw" / "performance" / "qbft" / "native" / "c8"
    blocks = []
    manifest_lines = []
    for block in range(10):
        metadata = {
            "run_id": "test-run",
            "configuration": "qbft",
            "network_profile": "native",
            "concurrency": 8,
            "block": block,
        }
        raw = raw_cell / f"block-{block:02d}.jsonl.gz"
        raw.parent.mkdir(parents=True, exist_ok=True)
        with gzip.open(raw, "wt", encoding="utf-8") as stream:
            for row_index, protocol in enumerate(
                ["modbus/tcp"] * 7 + ["mqtt"] * 3
            ):
                row = {
                    **metadata,
                    "counter": block * 10 + row_index,
                    "protocol": protocol,
                    "success": True,
                    "reason": "success",
                    "wall_started_ns": 1 + row_index,
                    "end_to_end_ms": 10.0 + block,
                    "timings_ms": {
                        phase: 4.0 + block
                        for phase in sorted(analysis.EXPECTED_PHASES["qbft"])
                    },
                }
                stream.write(json.dumps(row, sort_keys=True) + "\n")
        summary = {
            **metadata,
            "success": 10,
            "failure": 0,
            "started_utc_ns": 1_000_000_000,
            "ended_utc_ns": 361_000_000_000,
            "median_ms": 10.0 + block,
            "p95_ms": 10.0 + block,
            "p99_ms": None,
            "throughput_per_s": 10 / 300,
        }
        blocks.append(summary)
        write_json(cell / f"block-{block:02d}-summary.json", summary)
        relative = f"qbft/native/c8/{raw.name}"
        digest = hashlib.sha256(raw.read_bytes()).hexdigest()
        manifest_lines.append(f"{digest}\t{raw.stat().st_size}\t./{relative}\n")
    write_json(
        cell / "cell-manifest.json",
        {"run_id": "test-run", "passed": True, "blocks": blocks},
    )
    artifact.mkdir(parents=True, exist_ok=True)
    (artifact / "performance-raw-manifest.tsv").write_text("".join(manifest_lines), encoding="utf-8")

    trials = []
    for case, (admissions, backend_effects) in analysis.FAULT_EXPECTED_DELTAS.items():
        for repetition in range(30):
            observed_delta = {
                "admissions": admissions,
                "backend_effects": backend_effects,
                "uncertain": 1 if case == "fep-after-admission" else 0,
            }
            detail = {}
            if case == "gateway-reserve-takeover":
                detail = {"takeover": {"executed": True}}
            elif case == "stale-fence":
                detail = {"stale_rejected": True}
            elif case == "backend-success-ack-loss":
                detail = {"retry": {"executed": True}, "chain_state": "FINALIZED_SUCCESS"}
            elif case == "gateway-receipt-before-finalize":
                detail = {"chain_state": "FINALIZED_SUCCESS"}
            elif case == "gateway-chain-partition":
                detail = {"request": {"executed": False}}
            elif case == "validator-quorum":
                detail = {
                    "one_validator_stopped": {"executed": True},
                    "two_validators_stopped": {"executed": False},
                    "two_stop_delta": {"admissions": 0, "backend_effects": 0},
                    "recovery": {
                        "baseline_height": 100,
                        "common_height": 101,
                        "agreement": "4/4",
                    },
                }
            trials.append(
                {
                    "case": case,
                    "repetition": repetition,
                    "expected": {"admissions": admissions, "backend_effects": backend_effects},
                    "observed_delta": observed_delta,
                    "detail": detail,
                    "passed": True,
                }
            )
    write_json(
        artifact / "faults" / "fault-report.json",
        {"run_id": "test-run", "trials": trials, "passed": True},
    )
    write_json(
        artifact / "faults" / "race.json",
        {
            "run_id": "test-run",
            "operation_count": 1000,
            "client_response_violations": 0,
            "observed_delta": {"admissions": 1000, "backend_effects": 1000},
            "results": [
                {
                    "operation_key": f"0x{index:064x}",
                    "executed_responses": 1,
                }
                for index in range(1000)
            ],
            "passed": True,
        },
    )
    write_json(
        artifact / "performance-resource-summary.json",
        {
            "run_id": "test-run",
            "interval_seconds": 60,
            "samples": 2,
            "passed": True,
        },
    )
    metric = {
        "available": True,
        "load1": 0.5,
        "memory_total_bytes": 1024,
        "memory_available_bytes": 512,
        "disk_total_bytes": 4096,
        "disk_available_bytes": 2048,
        "running_containers": 1,
    }
    with (artifact / "performance-resource-samples.jsonl").open("w", encoding="utf-8") as stream:
        for sample in range(2):
            stream.write(
                json.dumps(
                    {
                        "run_id": "test-run",
                        "sample": sample,
                        "generated_at_utc": f"2026-08-06T00:0{sample}:00+00:00",
                        "roles": {role: metric for role in analysis.ROLES},
                    },
                    sort_keys=True,
                )
                + "\n"
            )

    first = tmp_path / "first"
    second = tmp_path / "second"
    analysis.analyze(artifact, first, "test-run")
    analysis.analyze(artifact, second, "test-run")

    first_files = sorted(path.relative_to(first) for path in first.rglob("*") if path.is_file())
    second_files = sorted(path.relative_to(second) for path in second.rglob("*") if path.is_file())
    assert first_files == second_files
    assert all((first / path).read_bytes() == (second / path).read_bytes() for path in first_files)
    report = json.loads((first / "validator-report.json").read_text(encoding="utf-8"))
    assert report["passed"]
    with (first / "performance-aggregate.csv").open(encoding="utf-8", newline="") as stream:
        rows = list(csv.DictReader(stream))
    assert len(rows) == 1 and rows[0]["p99_ms"] == ""
    # Completions include the drain period, so normalize over all 360 seconds.
    assert float(rows[0]["throughput_per_s"]) == pytest.approx(10 / 360)
    with (first / "performance-phase-aggregate.csv").open(encoding="utf-8", newline="") as stream:
        phase_rows = list(csv.DictReader(stream))
    assert {row["phase"] for row in phase_rows} == analysis.EXPECTED_PHASES["qbft"]
    assert all(row["blocks"] == "10" for row in phase_rows)
