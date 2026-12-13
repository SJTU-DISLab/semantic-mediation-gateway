from __future__ import annotations

import argparse
import csv
import gzip
import hashlib
import json
import math
import re
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path
from typing import Any, Iterable

import numpy as np


CONFIGURATIONS = ("direct", "envoy-opa", "postgres", "qbft")
PROFILES = ("native", "rtt20", "rtt50-loss")
CONCURRENCY = (1, 8, 32)
BLOCKS = tuple(range(10))
SEED = 20260806
BOOTSTRAP_SAMPLES = 20_000
MIN_RESOURCE_SAMPLES = 1_000
ROLES = (
    "validator-1",
    "validator-2",
    "validator-3",
    "validator-4",
    "gateway-a",
    "gateway-b",
    "service",
    "load",
)
EXPECTED_PHASES = {
    "direct": frozenset({"backend"}),
    "envoy-opa": frozenset({"recognition_policy", "backend"}),
    "postgres": frozenset(
        {"recognition_policy", "postgres_ordering", "backend", "receipt_persistence"}
    ),
    "qbft": frozenset(
        {
            "recognition",
            "policy",
            "reservation_finality",
            "gateway_to_fep",
            "finalize",
            "end_to_end_gateway",
            "fep_finality_validation",
            "fep_durable_admission",
            "fep_backend",
            "fep_receipt_persistence",
        }
    ),
}
MIN_RESOURCE_AVAILABILITY = 0.95
RAW_FIELDS = frozenset(
    {
        "run_id",
        "configuration",
        "network_profile",
        "concurrency",
        "block",
        "counter",
        "protocol",
        "success",
        "reason",
        "wall_started_ns",
        "end_to_end_ms",
        "timings_ms",
    }
)
FAULT_EXPECTED_DELTAS = {
    "gateway-reserve-takeover": (1, 1),
    "stale-fence": (0, 0),
    "fep-before-admission": (0, 0),
    "fep-after-admission": (1, 0),
    "backend-success-ack-loss": (1, 1),
    "gateway-receipt-before-finalize": (1, 1),
    "gateway-chain-partition": (0, 0),
    "validator-quorum": (1, 1),
}


class ValidationError(RuntimeError):
    pass


def canonical(value: Any) -> str:
    return json.dumps(value, indent=2, sort_keys=True, ensure_ascii=True) + "\n"


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def percentile_ci(values: list[float], statistic: str, seed_offset: int) -> tuple[float, float]:
    array = np.asarray(values, dtype=np.float64)
    rng = np.random.default_rng(SEED + seed_offset)
    indices = rng.integers(0, len(array), size=(BOOTSTRAP_SAMPLES, len(array)))
    samples = array[indices]
    estimates = np.median(samples, axis=1) if statistic == "median" else np.mean(samples, axis=1)
    low, high = np.percentile(estimates, [2.5, 97.5])
    return float(low), float(high)


def paired_ci(values: list[float], seed_offset: int) -> tuple[float, float, float]:
    point = float(np.median(np.asarray(values, dtype=np.float64)))
    low, high = percentile_ci(values, "median", seed_offset)
    return point, low, high


def read_manifest(path: Path) -> dict[str, tuple[int, str]]:
    values: dict[str, tuple[int, str]] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        digest, size, relative = line.split("\t", 2)
        normalized = relative.removeprefix("./").replace("\\", "/")
        if normalized in values:
            raise ValidationError(f"duplicate raw manifest entry: {normalized}")
        values[normalized] = (int(size), digest)
    return values


def validate_raw(
    path: Path,
    expected: dict[str, Any],
    expected_rows: int,
) -> tuple[int, int, list[float], dict[str, list[float]], Counter[str]]:
    rows = 0
    successful_rows = 0
    latencies: list[float] = []
    phases: dict[str, list[float]] = defaultdict(list)
    protocols: Counter[str] = Counter()
    counters: set[int] = set()
    with gzip.open(path, "rt", encoding="utf-8") as stream:
        for line_number, line in enumerate(stream, 1):
            try:
                value = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValidationError(f"invalid JSON in {path} line {line_number}") from exc
            for key, expected_value in expected.items():
                if value.get(key) != expected_value:
                    raise ValidationError(f"metadata mismatch in {path} line {line_number}: {key}")
            if set(value) != RAW_FIELDS:
                raise ValidationError(f"raw field schema mismatch in {path} line {line_number}")
            if not isinstance(value.get("success"), bool):
                raise ValidationError(f"missing success flag in {path} line {line_number}")
            if value["success"]:
                successful_rows += 1
            counter = value.get("counter")
            if (
                not isinstance(counter, int)
                or not isinstance(value.get("wall_started_ns"), int)
                or int(value["wall_started_ns"]) <= 0
                or not isinstance(value.get("reason"), str)
                or value.get("protocol") not in {"modbus/tcp", "mqtt"}
            ):
                raise ValidationError(f"invalid request metadata in {path} line {line_number}")
            if counter in counters:
                raise ValidationError(f"duplicate request counter in {path} line {line_number}")
            counters.add(counter)
            expected_protocol = "modbus/tcp" if counter % 10 < 7 else "mqtt"
            if value["protocol"] != expected_protocol:
                raise ValidationError(
                    f"protocol does not match the deterministic 70/30 schedule in {path} "
                    f"line {line_number}"
                )
            protocols[str(value["protocol"])] += 1
            latency = float(value.get("end_to_end_ms", -1))
            if not math.isfinite(latency) or latency < 0:
                raise ValidationError(f"invalid latency in {path} line {line_number}")
            timings = value.get("timings_ms")
            if not isinstance(timings, dict):
                raise ValidationError(f"invalid phase timings in {path} line {line_number}")
            required_phases = EXPECTED_PHASES.get(str(expected.get("configuration")), frozenset())
            if set(timings) != required_phases:
                raise ValidationError(
                    f"phase timing schema mismatch in {path} line {line_number}: "
                    f"{sorted(timings)} != {sorted(required_phases)}"
                )
            for phase, raw_value in timings.items():
                try:
                    phase_value = float(raw_value)
                except (TypeError, ValueError) as exc:
                    raise ValidationError(
                        f"invalid {phase} timing in {path} line {line_number}"
                    ) from exc
                if not math.isfinite(phase_value) or phase_value < 0:
                    raise ValidationError(f"invalid {phase} timing in {path} line {line_number}")
                phases[str(phase)].append(phase_value)
            latencies.append(latency)
            rows += 1
    if rows != expected_rows:
        raise ValidationError(f"raw row count mismatch for {path}: {rows} != {expected_rows}")
    if counters and max(counters) - min(counters) + 1 != rows:
        raise ValidationError(f"request counters are not contiguous in {path}")
    return rows, successful_rows, latencies, dict(phases), protocols


def performance(
    artifact: Path, run_id: str
) -> tuple[
    list[dict[str, Any]],
    list[dict[str, Any]],
    list[dict[str, Any]],
    list[dict[str, Any]],
    dict[str, Any],
]:
    summary_root = artifact / "performance"
    raw_root = artifact / "raw" / "performance"
    manifest_path = artifact / "performance-raw-manifest.tsv"
    if not manifest_path.exists():
        raise ValidationError("performance raw manifest is absent")
    raw_manifest = read_manifest(manifest_path)
    expected_raw = {
        f"{configuration}/{profile}/c{concurrency}/block-{block:02d}.jsonl.gz"
        for configuration in CONFIGURATIONS
        for profile in PROFILES
        for concurrency in CONCURRENCY
        for block in BLOCKS
    }
    if set(raw_manifest) != expected_raw:
        raise ValidationError("performance raw manifest does not contain exactly 360 expected files")
    block_rows: list[dict[str, Any]] = []
    cell_rows: list[dict[str, Any]] = []
    phase_block_rows: list[dict[str, Any]] = []
    cell_index = 0
    for configuration in CONFIGURATIONS:
        for profile in PROFILES:
            for concurrency in CONCURRENCY:
                cell = summary_root / configuration / profile / f"c{concurrency}"
                current_blocks: list[dict[str, Any]] = []
                current_latencies: list[float] = []
                manifest = json.loads((cell / "cell-manifest.json").read_text(encoding="utf-8"))
                if manifest.get("run_id") != run_id or not manifest.get("passed"):
                    raise ValidationError(f"cell manifest failed: {configuration}/{profile}/c{concurrency}")
                if len(manifest.get("blocks", [])) != 10:
                    raise ValidationError("cell manifest does not contain ten blocks")
                for block in BLOCKS:
                    summary_path = cell / f"block-{block:02d}-summary.json"
                    value = json.loads(summary_path.read_text(encoding="utf-8"))
                    expected = {
                        "run_id": run_id,
                        "configuration": configuration,
                        "network_profile": profile,
                        "concurrency": concurrency,
                        "block": block,
                    }
                    if any(value.get(key) != item for key, item in expected.items()):
                        raise ValidationError(f"summary metadata mismatch: {summary_path}")
                    success = int(value["success"])
                    failure = int(value["failure"])
                    if success <= 0 or failure != 0:
                        raise ValidationError(f"nonzero failures or empty block: {summary_path}")
                    elapsed_s = (int(value["ended_utc_ns"]) - int(value["started_utc_ns"])) / 1e9
                    if not 270 <= elapsed_s <= 390:
                        raise ValidationError(f"measurement clock outside bounds: {summary_path}")
                    relative = f"{configuration}/{profile}/c{concurrency}/block-{block:02d}.jsonl.gz"
                    raw = raw_root / relative
                    size, digest = raw_manifest[relative]
                    if not raw.exists() or raw.stat().st_size != size or sha256_file(raw) != digest:
                        raise ValidationError(f"raw checksum failed: {relative}")
                    count, raw_success, latencies, phase_values, protocol_counts = validate_raw(
                        raw, expected, success + failure
                    )
                    if raw_success != success:
                        raise ValidationError(f"raw success count mismatch: {relative}")
                    current_latencies.extend(latencies)
                    for phase, values in sorted(phase_values.items()):
                        if not values:
                            continue
                        phase_array = np.asarray(values, dtype=np.float64)
                        phase_block_rows.append(
                            {
                                **expected,
                                "phase": phase,
                                "samples": len(values),
                                "median_ms": float(np.median(phase_array)),
                                "p95_ms": float(np.percentile(phase_array, 95)),
                            }
                        )
                    block_row = {
                        **expected,
                        "success": success,
                        "failure": failure,
                        "raw_rows": count,
                        "modbus_rows": protocol_counts["modbus/tcp"],
                        "mqtt_rows": protocol_counts["mqtt"],
                        "median_ms": float(value["median_ms"]),
                        "p95_ms": float(value["p95_ms"]),
                        "p99_ms": value.get("p99_ms"),
                        # Older summaries used the submission window. Normalize by the full recorded duration.
                        "throughput_per_s": success / elapsed_s,
                    }
                    block_rows.append(block_row)
                    current_blocks.append(block_row)
                medians = [float(row["median_ms"]) for row in current_blocks]
                p95s = [float(row["p95_ms"]) for row in current_blocks]
                throughputs = [float(row["throughput_per_s"]) for row in current_blocks]
                median_low, median_high = percentile_ci(medians, "median", cell_index * 3)
                p95_low, p95_high = percentile_ci(p95s, "median", cell_index * 3 + 1)
                throughput_low, throughput_high = percentile_ci(
                    throughputs, "median", cell_index * 3 + 2
                )
                all_latencies = np.asarray(current_latencies, dtype=np.float64)
                total = len(all_latencies)
                cell_rows.append(
                    {
                        "configuration": configuration,
                        "network_profile": profile,
                        "concurrency": concurrency,
                        "blocks": len(current_blocks),
                        "valid_requests": total,
                        "median_ms": float(np.median(medians)),
                        "median_ci_low_ms": median_low,
                        "median_ci_high_ms": median_high,
                        "p95_ms": float(np.median(p95s)),
                        "p95_ci_low_ms": p95_low,
                        "p95_ci_high_ms": p95_high,
                        "p99_ms": float(np.percentile(all_latencies, 99)) if total >= 10_000 else None,
                        "throughput_per_s": float(np.median(throughputs)),
                        "throughput_ci_low": throughput_low,
                        "throughput_ci_high": throughput_high,
                    }
                )
                cell_index += 1
                del current_latencies, all_latencies
    phase_groups: dict[tuple[str, str, int, str], list[dict[str, Any]]] = defaultdict(list)
    for row in phase_block_rows:
        phase_groups[
            (
                str(row["configuration"]),
                str(row["network_profile"]),
                int(row["concurrency"]),
                str(row["phase"]),
            )
        ].append(row)
    phase_rows: list[dict[str, Any]] = []
    for phase_index, (key, rows) in enumerate(sorted(phase_groups.items())):
        configuration, profile, concurrency, phase = key
        if len(rows) != 10 or {int(row["block"]) for row in rows} != set(BLOCKS):
            raise ValidationError(
                f"phase timing does not cover ten blocks: {configuration}/{profile}/c{concurrency}/{phase}"
            )
        medians = [float(row["median_ms"]) for row in rows]
        p95s = [float(row["p95_ms"]) for row in rows]
        median_low, median_high = percentile_ci(medians, "median", 3000 + phase_index * 2)
        p95_low, p95_high = percentile_ci(p95s, "median", 3001 + phase_index * 2)
        phase_rows.append(
            {
                "configuration": configuration,
                "network_profile": profile,
                "concurrency": concurrency,
                "phase": phase,
                "blocks": len(rows),
                "samples": sum(int(row["samples"]) for row in rows),
                "median_ms": float(np.median(medians)),
                "median_ci_low_ms": median_low,
                "median_ci_high_ms": median_high,
                "p95_ms": float(np.median(p95s)),
                "p95_ci_low_ms": p95_low,
                "p95_ci_high_ms": p95_high,
            }
        )
    by_cell: dict[tuple[str, str, int], list[dict[str, Any]]] = defaultdict(list)
    for row in block_rows:
        by_cell[(row["configuration"], row["network_profile"], row["concurrency"])].append(row)
    paired: list[dict[str, Any]] = []
    paired_index = 0
    for baseline in CONFIGURATIONS[:-1]:
        for profile in PROFILES:
            for concurrency in CONCURRENCY:
                qbft = sorted(by_cell[("qbft", profile, concurrency)], key=lambda item: item["block"])
                other = sorted(by_cell[(baseline, profile, concurrency)], key=lambda item: item["block"])
                differences = [float(a["median_ms"]) - float(b["median_ms"]) for a, b in zip(qbft, other)]
                point, low, high = paired_ci(differences, 1000 + paired_index)
                paired.append(
                    {
                        "baseline": baseline,
                        "network_profile": profile,
                        "concurrency": concurrency,
                        "qbft_minus_baseline_median_ms": point,
                        "ci_low_ms": low,
                        "ci_high_ms": high,
                    }
                )
                paired_index += 1
    validation = {
        "cells": len(cell_rows),
        "blocks": len(block_rows),
        "raw_files": len(raw_manifest),
        "raw_rows": sum(int(row["raw_rows"]) for row in block_rows),
        "phase_block_rows": len(phase_block_rows),
        "clock_bounds_seconds": [270, 390],
        "failures": sum(int(row["failure"]) for row in block_rows),
    }
    return block_rows, cell_rows, phase_block_rows, phase_rows, {
        "paired": paired,
        "validation": validation,
    }


def faults(artifact: Path, run_id: str) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    report = json.loads((artifact / "faults" / "fault-report.json").read_text(encoding="utf-8"))
    race = json.loads((artifact / "faults" / "race.json").read_text(encoding="utf-8"))
    if report.get("run_id") != run_id or race.get("run_id") != run_id:
        raise ValidationError("fault evidence RunId mismatch")
    trials = list(report.get("trials", []))
    counts = Counter(str(trial.get("case")) for trial in trials)
    if set(counts) != set(FAULT_EXPECTED_DELTAS) or set(counts.values()) != {30}:
        raise ValidationError("fault report does not contain eight cases repeated 30 times")
    repetitions: dict[str, set[int]] = defaultdict(set)
    for trial in trials:
        repetitions[str(trial.get("case"))].add(int(trial.get("repetition", -1)))
    if any(values != set(range(30)) for values in repetitions.values()):
        raise ValidationError("fault report contains missing or duplicate repetition indices")
    if len(trials) != 240 or not report.get("passed") or not all(trial.get("passed") for trial in trials):
        raise ValidationError("one or more formal fault trials failed")
    for trial in trials:
        case = str(trial["case"])
        expected_admissions, expected_effects = FAULT_EXPECTED_DELTAS[case]
        observed_delta = trial.get("observed_delta", {})
        declared_expected = trial.get("expected", {})
        if (
            int(observed_delta.get("admissions", -1)) != expected_admissions
            or int(observed_delta.get("backend_effects", -1)) != expected_effects
            or int(declared_expected.get("admissions", -1)) != expected_admissions
            or int(declared_expected.get("backend_effects", -1)) != expected_effects
        ):
            raise ValidationError(f"fault evidence delta mismatch for {case}")
        detail = trial.get("detail", {})
        if case == "gateway-reserve-takeover" and not detail.get("takeover", {}).get("executed"):
            raise ValidationError("takeover trial did not execute through the new owner")
        if case == "stale-fence" and not detail.get("stale_rejected"):
            raise ValidationError("stale-fence trial did not record FEP rejection")
        if case == "fep-after-admission" and int(observed_delta.get("uncertain", -1)) != 1:
            raise ValidationError("post-admission crash did not become durably uncertain")
        if case == "backend-success-ack-loss" and (
            not detail.get("retry", {}).get("executed")
            or detail.get("chain_state") != "FINALIZED_SUCCESS"
        ):
            raise ValidationError("acknowledgement-loss retry did not recover finalization")
        if case == "gateway-receipt-before-finalize" and detail.get("chain_state") != "FINALIZED_SUCCESS":
            raise ValidationError("durable outbox did not recover finalization")
        if case == "gateway-chain-partition" and detail.get("request", {}).get("executed"):
            raise ValidationError("gateway-chain partition did not fail closed")
        if case == "validator-quorum":
            two_stop = detail.get("two_stop_delta", {})
            recovery = detail.get("recovery", {})
            if (
                not detail.get("one_validator_stopped", {}).get("executed")
                or detail.get("two_validators_stopped", {}).get("executed")
                or int(two_stop.get("admissions", -1)) != 0
                or int(two_stop.get("backend_effects", -1)) != 0
                or recovery.get("agreement") != "4/4"
                or int(recovery.get("common_height", -1))
                <= int(recovery.get("baseline_height", -1))
            ):
                raise ValidationError("validator quorum trial evidence is incomplete")
    observed = race.get("observed_delta", {})
    race_results = list(race.get("results", []))
    if (
        not race.get("passed")
        or int(race.get("operation_count", 0)) != 1000
        or int(race.get("client_response_violations", -1)) != 0
        or int(observed.get("admissions", -1)) != 1000
        or int(observed.get("backend_effects", -1)) != 1000
        or len(race_results) != 1000
        or len({str(item.get("operation_key")) for item in race_results}) != 1000
        or any(int(item.get("executed_responses", 0)) not in {1, 2} for item in race_results)
    ):
        raise ValidationError("same-key race evidence failed")
    if race.get("source") == "recovered-completed-client" and (
        not re.fullmatch(r"formal-faults-v1-[0-9a-f]{12}", str(race.get("source_attempt", "")))
        or not re.fullmatch(r"[0-9a-f]{64}", str(race.get("source_bundle_sha256", "")))
        or not re.fullmatch(r"[0-9a-f]{64}", str(race.get("recovery_validation_sha256", "")))
        or not re.fullmatch(r"[0-9a-f]{64}", str(race.get("client_evidence_sha256", "")))
        or int(race.get("counter_epoch", -1)) < 0
    ):
        raise ValidationError("recovered race evidence binding is incomplete")
    rows = [
        {
            "case": str(trial["case"]),
            "repetition": int(trial["repetition"]),
            "admissions_delta": int(trial["observed_delta"]["admissions"]),
            "backend_effects_delta": int(trial["observed_delta"]["backend_effects"]),
            "passed": bool(trial["passed"]),
        }
        for trial in sorted(trials, key=lambda item: (item["case"], item["repetition"]))
    ]
    return rows, {
        "cases": dict(sorted(counts.items())),
        "trials": len(trials),
        "passed_trials": sum(bool(item["passed"]) for item in trials),
        "race_operations": 1000,
        "race_admissions": int(observed["admissions"]),
        "race_backend_effects": int(observed["backend_effects"]),
    }


def resources(artifact: Path, run_id: str) -> dict[str, Any]:
    summary = json.loads(
        (artifact / "performance-resource-summary.json").read_text(encoding="utf-8")
    )
    if summary.get("run_id") != run_id or not summary.get("passed"):
        raise ValidationError("resource sampling summary failed")
    expected = int(summary.get("samples", 0))
    if expected < MIN_RESOURCE_SAMPLES:
        raise ValidationError("resource sampling does not cover the formal performance run")
    rows = 0
    previous_time: datetime | None = None
    available = Counter()
    peak_memory_used: dict[str, int] = defaultdict(int)
    peak_load: dict[str, float] = defaultdict(float)
    minimum_disk_available: dict[str, int] = {}
    with (artifact / "performance-resource-samples.jsonl").open(encoding="utf-8") as stream:
        for line_number, line in enumerate(stream, 1):
            value = json.loads(line)
            current_time = datetime.fromisoformat(str(value.get("generated_at_utc", "")))
            roles = value.get("roles", {})
            if (
                value.get("run_id") != run_id
                or int(value.get("sample", -1)) != line_number - 1
                or set(roles) != set(ROLES)
                or (previous_time is not None and current_time <= previous_time)
            ):
                raise ValidationError("resource sample metadata mismatch")
            for role, metrics in roles.items():
                if not isinstance(metrics, dict) or not isinstance(metrics.get("available"), bool):
                    raise ValidationError("resource sample role payload is invalid")
                if metrics["available"]:
                    required = (
                        "load1",
                        "memory_total_bytes",
                        "memory_available_bytes",
                        "disk_total_bytes",
                        "disk_available_bytes",
                        "running_containers",
                    )
                    if any(not isinstance(metrics.get(name), (int, float)) for name in required):
                        raise ValidationError("resource sample metrics are incomplete")
                    available[role] += 1
                    peak_memory_used[role] = max(
                        peak_memory_used[role],
                        int(metrics["memory_total_bytes"]) - int(metrics["memory_available_bytes"]),
                    )
                    peak_load[role] = max(peak_load[role], float(metrics["load1"]))
                    disk_available = int(metrics["disk_available_bytes"])
                    minimum_disk_available[role] = min(
                        minimum_disk_available.get(role, disk_available), disk_available
                    )
            previous_time = current_time
            rows += 1
    if rows != expected:
        raise ValidationError("resource sampling row count mismatch")
    minimum_available = math.ceil(rows * MIN_RESOURCE_AVAILABILITY)
    if any(available[role] < minimum_available for role in ROLES):
        raise ValidationError(
            "resource sampling availability is below the 95% per-role threshold"
        )
    return {
        "samples": rows,
        "interval_seconds": float(summary["interval_seconds"]),
        "minimum_available_samples_per_role": minimum_available,
        "available_samples_by_role": dict(sorted(available.items())),
        "peak_memory_used_bytes_by_role": dict(sorted(peak_memory_used.items())),
        "peak_load1_by_role": dict(sorted(peak_load.items())),
        "minimum_disk_available_bytes_by_role": dict(sorted(minimum_disk_available.items())),
    }


def bundle_gate(artifact: Path, run_id: str, bundle_sha256: str) -> dict[str, Any]:
    if not re.fullmatch(r"[0-9a-f]{64}", bundle_sha256):
        raise ValidationError("bundle digest is not a canonical SHA-256 value")
    stage_path = artifact / "stage-reports" / f"{bundle_sha256}.json"
    smoke_path = artifact / "smoke-reports" / f"{bundle_sha256}.json"
    if not stage_path.exists() or not smoke_path.exists():
        raise ValidationError("digest-bound stage or smoke report is absent")
    stage = json.loads(stage_path.read_text(encoding="utf-8"))
    smoke = json.loads(smoke_path.read_text(encoding="utf-8"))
    stage_nodes = stage.get("nodes", {})
    placements = stage.get("private_key_placement", {})
    if (
        stage.get("run_id") != run_id
        or stage.get("bundle_sha256") != bundle_sha256
        or not stage.get("passed")
        or set(stage_nodes) != set(ROLES)
        or not all(item.get("passed") for item in stage_nodes.values())
        or set(placements) != set(ROLES)
        or not all(item.get("passed") for item in placements.values())
        or stage.get("private_material_published") is not False
    ):
        raise ValidationError("digest-bound stage report failed")
    workload = smoke.get("workload", {})
    checks = list(workload.get("checks", []))
    if (
        smoke.get("run_id") != run_id
        or smoke.get("bundle_sha256") != bundle_sha256
        or not str(smoke.get("workload_attempt", "")).endswith(bundle_sha256[:12])
        or not smoke.get("passed")
        or smoke.get("topology")
        != {"validators": 4, "gateways": 2, "fep": 1, "load": 1}
        or smoke.get("mtls") != {"load_to_gateway": True, "gateway_to_fep": True}
        or smoke.get("private_material_published") is not False
        or not workload.get("passed")
        or workload.get("run_id") != run_id
        or len(checks) != 2
        or {item.get("protocol") for item in checks} != {"modbus/tcp", "mqtt"}
        or any(
            int(item.get("agreeing_validator_count", 0)) < 3
            or not item.get("finalized_success")
            or not item.get("receipt_domain_valid")
            or not item.get("receipt_signature_valid")
            for item in checks
        )
    ):
        raise ValidationError("digest-bound smoke report failed")
    return {
        "bundle_sha256": bundle_sha256,
        "stage_report_sha256": sha256_file(stage_path),
        "smoke_report_sha256": sha256_file(smoke_path),
        "protocols": ["modbus/tcp", "mqtt"],
        "minimum_finality_agreement": min(
            int(item["agreeing_validator_count"]) for item in checks
        ),
        "passed": True,
    }


def write_csv(path: Path, rows: list[dict[str, Any]], columns: Iterable[str]) -> None:
    with path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(columns), lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def figure_svg(cell_rows: list[dict[str, Any]]) -> str:
    selected = [row for row in cell_rows if row["network_profile"] == "native" and row["concurrency"] == 8]
    maximum = max(float(row["p95_ms"]) for row in selected)
    width, height = 720, 360
    bars: list[str] = []
    for index, row in enumerate(selected):
        x = 90 + index * 145
        bar_height = 230 * float(row["p95_ms"]) / maximum
        y = 290 - bar_height
        label = str(row["configuration"])
        bars.append(f'<rect x="{x}" y="{y:.3f}" width="90" height="{bar_height:.3f}" fill="#315f8c"/>')
        bars.append(f'<text x="{x + 45}" y="315" text-anchor="middle" font-size="13">{label}</text>')
        bars.append(f'<text x="{x + 45}" y="{y - 8:.3f}" text-anchor="middle" font-size="12">{float(row["p95_ms"]):.2f}</text>')
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">\n'
        '<rect width="100%" height="100%" fill="white"/>\n'
        '<text x="360" y="28" text-anchor="middle" font-size="17">Native-network p95 latency at concurrency 8</text>\n'
        '<line x1="65" y1="290" x2="680" y2="290" stroke="black"/>\n'
        '<line x1="65" y1="50" x2="65" y2="290" stroke="black"/>\n'
        '<text x="18" y="170" text-anchor="middle" font-size="13" transform="rotate(-90 18 170)">Latency (ms)</text>\n'
        + "\n".join(bars)
        + "\n</svg>\n"
    )


def tex_token(value: str) -> str:
    number_words = {
        "0": "Zero",
        "1": "One",
        "2": "Two",
        "3": "Three",
        "4": "Four",
        "5": "Five",
        "6": "Six",
        "7": "Seven",
        "8": "Eight",
        "9": "Nine",
    }
    tokens: list[str] = []
    for part in re.split(r"[^A-Za-z0-9]+", value):
        if not part:
            continue
        for fragment in re.findall(r"[A-Za-z]+|[0-9]+", part):
            if fragment.isdigit():
                tokens.extend(number_words[digit] for digit in fragment)
            else:
                tokens.append(fragment.capitalize())
    return "".join(tokens)


def concurrency_token(value: int) -> str:
    return {1: "One", 8: "Eight", 32: "ThirtyTwo"}[value]


def profile_token(value: str) -> str:
    return {
        "native": "Native",
        "rtt20": "RttTwenty",
        "rtt50-loss": "RttFiftyLoss",
    }[value]


def analyze(artifact: Path, output: Path, run_id: str) -> dict[str, Any]:
    output.mkdir(parents=True, exist_ok=True)
    performance_environment = json.loads(
        (artifact / "performance-environment.json").read_text(encoding="utf-8")
    )
    faults_environment = json.loads(
        (artifact / "faults-environment.json").read_text(encoding="utf-8")
    )
    bundle_gates = {
        "performance": bundle_gate(
            artifact, run_id, str(performance_environment.get("bundle_sha256", ""))
        ),
        "faults": bundle_gate(
            artifact, run_id, str(faults_environment.get("bundle_sha256", ""))
        ),
    }
    race_bundle = str(
        faults_environment.get("race_bundle_sha256", faults_environment.get("bundle_sha256", ""))
    )
    if race_bundle != str(faults_environment.get("bundle_sha256", "")):
        recovery_relative = str(faults_environment.get("race_recovery_report", ""))
        recovery_path = (artifact / recovery_relative).resolve()
        artifact_root = artifact.resolve()
        expected_recovery_sha = str(faults_environment.get("race_recovery_sha256", ""))
        if (
            not recovery_relative
            or not recovery_path.is_relative_to(artifact_root)
            or not recovery_path.is_file()
            or not re.fullmatch(r"[0-9a-f]{64}", expected_recovery_sha)
            or sha256_file(recovery_path) != expected_recovery_sha
        ):
            raise ValidationError("recovered race validation report is absent or invalid")
        recovery = json.loads(recovery_path.read_text(encoding="utf-8"))
        if (
            recovery.get("run_id") != run_id
            or recovery.get("bundle_sha256") != race_bundle
            or recovery.get("attempt") != faults_environment.get("race_attempt")
            or not recovery.get("passed")
            or int(recovery.get("client_operations", 0)) != 1000
            or int(recovery.get("unique_operation_keys", 0)) != 1000
            or int(recovery.get("admissions", 0)) != 1000
            or int(recovery.get("receipted", 0)) != 1000
            or int(recovery.get("non_receipted", -1)) != 0
            or int(recovery.get("backend_effects", 0)) != 1000
        ):
            raise ValidationError("recovered race validation report failed")
        bundle_gates["race"] = bundle_gate(artifact, run_id, race_bundle)
    block_rows, cell_rows, phase_block_rows, phase_rows, performance_extra = performance(artifact, run_id)
    fault_rows, fault_summary = faults(artifact, run_id)
    race_json = json.loads((artifact / "faults" / "race.json").read_text(encoding="utf-8"))
    if race_bundle != str(faults_environment.get("bundle_sha256", "")) and (
        race_json.get("source") != "recovered-completed-client"
        or race_json.get("source_bundle_sha256") != race_bundle
        or race_json.get("source_attempt") != faults_environment.get("race_attempt")
        or race_json.get("recovery_validation_sha256")
        != faults_environment.get("race_recovery_sha256")
    ):
        raise ValidationError("recovered race output is not bound to its validation report")
    resource_summary = resources(artifact, run_id)
    write_csv(output / "performance-blocks.csv", block_rows, block_rows[0].keys())
    write_csv(output / "performance-aggregate.csv", cell_rows, cell_rows[0].keys())
    write_csv(
        output / "performance-phase-blocks.csv",
        phase_block_rows,
        phase_block_rows[0].keys(),
    )
    write_csv(
        output / "performance-phase-aggregate.csv",
        phase_rows,
        phase_rows[0].keys(),
    )
    write_csv(output / "faults.csv", fault_rows, fault_rows[0].keys())
    summary = {
        "schema_version": "intent-gateway.cloud-analysis.v1",
        "run_id": run_id,
        "bootstrap": {"seed": SEED, "samples": BOOTSTRAP_SAMPLES, "unit": "block"},
        "performance": performance_extra,
        "faults": fault_summary,
        "resources": resource_summary,
        "bundle_gates": bundle_gates,
        "passed": True,
    }
    (output / "summary.json").write_text(canonical(summary), encoding="utf-8")
    macros = [
        "% Deterministically generated by analyze_cloud_experiment.py",
        f"\\newcommand{{\\CloudRawRows}}{{{performance_extra['validation']['raw_rows']}}}",
        f"\\newcommand{{\\CloudFaultTrials}}{{{fault_summary['trials']}}}",
        f"\\newcommand{{\\CloudFaultPassedTrials}}{{{fault_summary['passed_trials']}}}",
        f"\\newcommand{{\\CloudRaceOperations}}{{{fault_summary['race_operations']}}}",
        f"\\newcommand{{\\CloudRaceAdmissions}}{{{fault_summary['race_admissions']}}}",
        f"\\newcommand{{\\CloudRaceBackendEffects}}{{{fault_summary['race_backend_effects']}}}",
        f"\\newcommand{{\\CloudResourceSamples}}{{{resource_summary['samples']}}}",
    ]
    for case, count in fault_summary["cases"].items():
        macros.append(f"\\newcommand{{\\CloudFault{tex_token(case)}}}{{{count}}}")
    for role in ROLES:
        role_token = tex_token(role)
        macros.extend(
            [
                f"\\newcommand{{\\CloudResource{role_token}Available}}{{{resource_summary['available_samples_by_role'].get(role, 0)}}}",
                f"\\newcommand{{\\CloudResource{role_token}PeakMemoryGiB}}{{{resource_summary['peak_memory_used_bytes_by_role'].get(role, 0) / (1024 ** 3):.2f}}}",
                f"\\newcommand{{\\CloudResource{role_token}PeakLoad}}{{{resource_summary['peak_load1_by_role'].get(role, 0.0):.2f}}}",
            ]
        )
    for row in cell_rows:
        prefix = (
            "Cloud"
            + tex_token(str(row["configuration"]))
            + profile_token(str(row["network_profile"]))
            + concurrency_token(int(row["concurrency"]))
        )
        p99 = "--" if row["p99_ms"] is None else f"{float(row['p99_ms']):.2f}"
        macros.extend(
            [
                f"\\newcommand{{\\{prefix}Median}}{{{float(row['median_ms']):.2f}}}",
                f"\\newcommand{{\\{prefix}MedianCiLow}}{{{float(row['median_ci_low_ms']):.2f}}}",
                f"\\newcommand{{\\{prefix}MedianCiHigh}}{{{float(row['median_ci_high_ms']):.2f}}}",
                f"\\newcommand{{\\{prefix}Pninetyfive}}{{{float(row['p95_ms']):.2f}}}",
                f"\\newcommand{{\\{prefix}PninetyfiveCiLow}}{{{float(row['p95_ci_low_ms']):.2f}}}",
                f"\\newcommand{{\\{prefix}PninetyfiveCiHigh}}{{{float(row['p95_ci_high_ms']):.2f}}}",
                f"\\newcommand{{\\{prefix}Pninetynine}}{{{p99}}}",
                f"\\newcommand{{\\{prefix}Throughput}}{{{float(row['throughput_per_s']):.2f}}}",
                f"\\newcommand{{\\{prefix}ThroughputCiLow}}{{{float(row['throughput_ci_low']):.2f}}}",
                f"\\newcommand{{\\{prefix}ThroughputCiHigh}}{{{float(row['throughput_ci_high']):.2f}}}",
                f"\\newcommand{{\\{prefix}Requests}}{{{int(row['valid_requests'])}}}",
            ]
        )
    for row in phase_rows:
        prefix = (
            "Cloud"
            + tex_token(str(row["configuration"]))
            + profile_token(str(row["network_profile"]))
            + concurrency_token(int(row["concurrency"]))
            + tex_token(str(row["phase"]))
        )
        macros.extend(
            [
                f"\\newcommand{{\\{prefix}Median}}{{{float(row['median_ms']):.2f}}}",
                f"\\newcommand{{\\{prefix}MedianCiLow}}{{{float(row['median_ci_low_ms']):.2f}}}",
                f"\\newcommand{{\\{prefix}MedianCiHigh}}{{{float(row['median_ci_high_ms']):.2f}}}",
                f"\\newcommand{{\\{prefix}Pninetyfive}}{{{float(row['p95_ms']):.2f}}}",
                f"\\newcommand{{\\{prefix}PninetyfiveCiLow}}{{{float(row['p95_ci_low_ms']):.2f}}}",
                f"\\newcommand{{\\{prefix}PninetyfiveCiHigh}}{{{float(row['p95_ci_high_ms']):.2f}}}",
                f"\\newcommand{{\\{prefix}Samples}}{{{int(row['samples'])}}}",
            ]
        )
    for row in performance_extra["paired"]:
        prefix = (
            "CloudQbftMinus"
            + tex_token(str(row["baseline"]))
            + profile_token(str(row["network_profile"]))
            + concurrency_token(int(row["concurrency"]))
        )
        macros.extend(
            [
                f"\\newcommand{{\\{prefix}}}{{{float(row['qbft_minus_baseline_median_ms']):.2f}}}",
                f"\\newcommand{{\\{prefix}CiLow}}{{{float(row['ci_low_ms']):.2f}}}",
                f"\\newcommand{{\\{prefix}CiHigh}}{{{float(row['ci_high_ms']):.2f}}}",
            ]
        )
    (output / "macros.tex").write_text("\n".join(macros) + "\n", encoding="utf-8")
    (output / "evaluation.svg").write_text(figure_svg(cell_rows), encoding="utf-8")
    validator = {
        "schema_version": "intent-gateway.artifact-validation.v1",
        "run_id": run_id,
        "expected_cells": 36,
        "expected_blocks": 360,
        "expected_fault_trials": 240,
        "minimum_resource_samples": MIN_RESOURCE_SAMPLES,
        "checks": performance_extra["validation"],
        "passed": True,
    }
    (output / "validator-report.json").write_text(canonical(validator), encoding="utf-8")
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description="Validate and deterministically analyze one cloud experiment.")
    parser.add_argument("--artifact", type=Path, required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = analyze(args.artifact, args.output, args.run_id)
    print(json.dumps({"passed": result["passed"], "run_id": result["run_id"]}, sort_keys=True))


if __name__ == "__main__":
    main()
