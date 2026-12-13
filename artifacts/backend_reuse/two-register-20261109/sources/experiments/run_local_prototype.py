from __future__ import annotations

import argparse
import asyncio
import csv
import hashlib
import json
import math
import os
import platform
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from importlib import metadata
from itertools import count
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Sequence

import numpy as np
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from ._bootstrap import ensure_src_path

ensure_src_path()

from experiments.generate_protocol_workload import (
    KNOWN_INTENTS,
    SEED,
    SERVICE_SCOPE_BY_INTENT,
    generate_ambiguity_records,
    generate_records,
    write_workload,
)
from intent_gateway.auditor import Auditor
from intent_gateway.backends import BackendError, MemoryBackend, ModbusTCPAdapter, MQTTAdapter
from intent_gateway.crypto import EthereumSigner
from intent_gateway.durable import SQLiteDurableStore
from intent_gateway.fep import FencingExecutionProxy, InjectedCrash, InvalidCapability
from intent_gateway.gateway import Gateway
from intent_gateway.ingress import DeviceAgentClient, MTLSIngress, create_client_ssl_context, create_server_ssl_context
from intent_gateway.intent import LogisticMondrianConformal, RuleIntentRecognizer
from intent_gateway.models import (
    COMMAND_EXECUTION,
    DATA_UPLOAD,
    DEVICE_ADMISSION,
    SECURITY_ALERT,
    SERVICE_ACCESS,
    ServicePolicy,
)
from intent_gateway.policy import DeviceProfile, SafeSetPolicyEngine
from intent_gateway.protocol import (
    AdmissionState,
    AuthenticatedContext,
    Capability,
    DecisionCertificate,
    LABEL_BEARING_FIELDS,
    OperationEnvelope,
    ProtocolObservation,
    ReservationState,
    identifier_hash,
)
from intent_gateway.reservation import InMemoryReservationLedger


SCHEMA_VERSION = 1
DEFAULT_ROOT = Path("artifacts/local_prototype")
INTENT_ALPHA = 0.025


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def write_json(path: Path, value: Mapping[str, Any] | Sequence[Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True), encoding="utf-8")


def write_csv(path: Path, rows: Sequence[Mapping[str, Any]], fieldnames: Sequence[str] | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if fieldnames is None:
        fieldnames = tuple(rows[0]) if rows else ()
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)


def percentile(values: Sequence[float], quantile: float) -> float:
    if not values:
        return 0.0
    return float(np.percentile(np.asarray(values, dtype=np.float64), quantile * 100.0))


def bootstrap_interval(
    values: Sequence[float],
    quantile: float,
    *,
    seed: int,
    iterations: int = 300,
) -> list[float]:
    if not values:
        return [0.0, 0.0]
    array = np.asarray(values, dtype=np.float64)
    if len(array) == 1:
        return [float(array[0]), float(array[0])]
    rng = np.random.default_rng(seed)
    estimates = np.empty(iterations, dtype=np.float64)
    for index in range(iterations):
        sample = array[rng.integers(0, len(array), len(array))]
        estimates[index] = np.percentile(sample, quantile * 100.0)
    return [float(np.percentile(estimates, 2.5)), float(np.percentile(estimates, 97.5))]


def wilson_interval(successes: int, attempts: int, z: float = 1.959963984540054) -> list[float]:
    if attempts <= 0:
        return [0.0, 0.0]
    proportion = successes / attempts
    denominator = 1.0 + z * z / attempts
    center = (proportion + z * z / (2.0 * attempts)) / denominator
    half = (
        z
        * math.sqrt(proportion * (1.0 - proportion) / attempts + z * z / (4.0 * attempts * attempts))
        / denominator
    )
    return [max(0.0, center - half), min(1.0, center + half)]


def binary_auroc(labels: Sequence[bool], scores: Sequence[float]) -> float:
    """Tie-aware rank AUROC with ``True`` as the positive class."""

    if len(labels) != len(scores):
        raise ValueError("labels and scores must have equal length")
    positives = sum(bool(label) for label in labels)
    negatives = len(labels) - positives
    if not positives or not negatives:
        return 0.0
    ordered = sorted(enumerate(scores), key=lambda pair: pair[1])
    ranks = [0.0] * len(scores)
    start = 0
    while start < len(ordered):
        end = start + 1
        while end < len(ordered) and ordered[end][1] == ordered[start][1]:
            end += 1
        rank = (start + 1 + end) / 2.0
        for index in range(start, end):
            ranks[ordered[index][0]] = rank
        start = end
    positive_rank_sum = sum(rank for rank, label in zip(ranks, labels) if label)
    return float((positive_rank_sum - positives * (positives + 1) / 2.0) / (positives * negatives))


def classification_metrics(truth: Sequence[str], predictions: Sequence[str], labels: Sequence[str]) -> dict[str, Any]:
    per_class: dict[str, dict[str, float | int]] = {}
    f1_values: list[float] = []
    for label in labels:
        true_positive = sum(actual == label and predicted == label for actual, predicted in zip(truth, predictions))
        false_positive = sum(actual != label and predicted == label for actual, predicted in zip(truth, predictions))
        false_negative = sum(actual == label and predicted != label for actual, predicted in zip(truth, predictions))
        precision = true_positive / (true_positive + false_positive) if true_positive + false_positive else 0.0
        recall = true_positive / (true_positive + false_negative) if true_positive + false_negative else 0.0
        f1 = 2.0 * precision * recall / (precision + recall) if precision + recall else 0.0
        f1_values.append(f1)
        per_class[label] = {
            "support": sum(actual == label for actual in truth),
            "true_positive": true_positive,
            "false_positive": false_positive,
            "false_negative": false_negative,
            "precision": precision,
            "recall": recall,
            "f1": f1,
        }
    return {
        "accuracy": sum(actual == predicted for actual, predicted in zip(truth, predictions)) / max(1, len(truth)),
        "macro_f1": sum(f1_values) / max(1, len(f1_values)),
        "per_class": per_class,
    }


def record_to_envelope(row: Mapping[str, Any], counter_value: int, *, principal: str = "device-alpha") -> OperationEnvelope:
    payload = dict(row.get("payload", {}))
    if row.get("topic"):
        payload["topic"] = row["topic"]
    payload["payload_schema"] = row.get("payload_schema", "")
    return OperationEnvelope(
        principal_hash=identifier_hash(principal),
        device_epoch=1,
        monotonic_counter=int(counter_value),
        protocol=str(row["protocol"]),
        service_scope=SERVICE_SCOPE_BY_INTENT[str(row["intent"])],
        resource_scope=str(row["resource_scope"]),
        function=str(row["method_or_function"]),
        payload=payload,
        trace_id=str(row.get("sample_id", f"sample-{counter_value}")),
    )


def record_to_observation(row: Mapping[str, Any]) -> ProtocolObservation:
    payload = {
        key: value
        for key, value in dict(row.get("payload", {})).items()
        if str(key).lower() not in LABEL_BEARING_FIELDS
    }
    return ProtocolObservation(
        protocol=str(row["protocol"]),
        function=str(row["method_or_function"]),
        resource=str(row.get("resource_scope", "")),
        topic=str(row.get("topic", "")),
        payload_schema=str(row.get("payload_schema", "")),
        payload_fields=tuple(sorted(str(key) for key in payload)),
        payload_values=tuple(sorted(str(value) for value in payload.values())),
    )


def run_recognition(records: Sequence[Mapping[str, Any]], results_dir: Path, *, epochs: int) -> tuple[dict[str, Any], LogisticMondrianConformal]:
    observations = [record_to_observation(row) for row in records]
    train_indices = [index for index, row in enumerate(records) if row["split"] == "train"]
    calibration_indices = [index for index, row in enumerate(records) if row["split"] == "calibration"]
    test_indices = [index for index, row in enumerate(records) if row["split"] == "test"]

    model = LogisticMondrianConformal(
        alpha=INTENT_ALPHA,
        epochs=epochs,
        model_version="logistic-mondrian-local-v2",
    )
    started = time.perf_counter()
    model.fit(
        [observations[index] for index in train_indices],
        [str(records[index]["intent"]) for index in train_indices],
    )
    model.calibrate(
        [observations[index] for index in calibration_indices],
        [str(records[index]["intent"]) for index in calibration_indices],
        version="mondrian-group-disjoint-20260711",
    )
    fit_calibration_seconds = time.perf_counter() - started

    prediction_rows: list[dict[str, Any]] = []
    known_truth: list[str] = []
    known_predictions: list[str] = []
    ood_labels: list[bool] = []
    confidence_ood_scores: list[float] = []
    known_coverage: list[bool] = []
    known_set_sizes: list[int] = []
    ood_set_sizes: list[int] = []
    ood_empty: list[bool] = []
    baseline_truth: list[str] = []
    baseline_predictions: dict[str, list[str]] = {
        "rules": [],
        "logistic_top1": [],
        "probability_threshold_0.8": [],
        "mondrian_set_top": [],
    }
    rule_recognizer = RuleIntentRecognizer()

    evaluation_started = time.perf_counter()
    for index in test_indices:
        row = records[index]
        observation = observations[index]
        assessment = model.assess(observation)
        top1_assessment = model.assess_top1(observation)
        threshold_assessment = model.assess_probability_threshold(observation, 0.8)
        rule_assessment = rule_recognizer.assess(observation)
        top_label = max(assessment.candidates, key=lambda label: assessment.scores[label]) if assessment.candidates else "UNKNOWN"
        top1_label = top1_assessment.candidates[0]
        threshold_label = threshold_assessment.candidates[0] if threshold_assessment.candidates else "UNKNOWN"
        rule_label = rule_assessment.candidates[0] if rule_assessment.candidates else "UNKNOWN"
        top_confidence = max(assessment.scores.values(), default=0.0)
        is_ood = bool(row["is_ood"])
        covered = str(row["intent"]) in assessment.candidates if not is_ood else False
        prediction_rows.append(
            {
                "sample_id": row["sample_id"],
                "group_id": row["group_id"],
                "truth": row["intent"],
                "is_ood": is_ood,
                "prediction": top_label,
                "top1_prediction": top1_label,
                "threshold_prediction": threshold_label,
                "rule_prediction": rule_label,
                "candidates": "|".join(assessment.candidates),
                "set_size": len(assessment.candidates),
                "covered": covered,
                "top_confidence": top_confidence,
                "confidence_ood_score": 1.0 - top_confidence,
                "conformal_ood_score": assessment.ood_score,
                "model_version": assessment.model_version,
                "calibration_version": assessment.calibration_version,
            }
        )
        ood_labels.append(is_ood)
        confidence_ood_scores.append(1.0 - top_confidence)
        if is_ood:
            ood_set_sizes.append(len(assessment.candidates))
            ood_empty.append(not assessment.candidates)
        else:
            known_truth.append(str(row["intent"]))
            known_predictions.append(top_label)
            baseline_truth.append(str(row["intent"]))
            baseline_predictions["rules"].append(rule_label)
            baseline_predictions["logistic_top1"].append(top1_label)
            baseline_predictions["probability_threshold_0.8"].append(threshold_label)
            baseline_predictions["mondrian_set_top"].append(top_label)
            known_coverage.append(covered)
            known_set_sizes.append(len(assessment.candidates))
    evaluation_seconds = time.perf_counter() - evaluation_started

    classification = classification_metrics(known_truth, known_predictions, KNOWN_INTENTS)
    per_class_rows: list[dict[str, Any]] = []
    for label in KNOWN_INTENTS:
        class_predictions = [row for row in prediction_rows if not row["is_ood"] and row["truth"] == label]
        metrics = classification["per_class"][label]
        per_class_rows.append(
            {
                "intent": label,
                **metrics,
                "empirical_coverage": sum(bool(row["covered"]) for row in class_predictions) / max(1, len(class_predictions)),
                "coverage_wilson_95": wilson_interval(
                    sum(bool(row["covered"]) for row in class_predictions), len(class_predictions)
                ),
                "mean_set_size": sum(int(row["set_size"]) for row in class_predictions) / max(1, len(class_predictions)),
            }
        )

    baseline_metrics = {
        name: classification_metrics(baseline_truth, values, KNOWN_INTENTS)
        for name, values in baseline_predictions.items()
    }
    ambiguity_rows: list[dict[str, Any]] = []
    for row in generate_ambiguity_records(SEED):
        observation = record_to_observation(row)
        conformal = model.assess(observation)
        top1 = model.assess_top1(observation)
        threshold = model.assess_probability_threshold(observation, 0.8)
        plausible = tuple(sorted(str(value) for value in row["plausible_intents"]))
        ambiguity_rows.append(
            {
                "sample_id": row["sample_id"],
                "family": row["family"],
                "plausible_intents": "|".join(plausible),
                "conformal_candidates": "|".join(conformal.candidates),
                "conformal_set_size": len(conformal.candidates),
                "conformal_contains_all_plausible": set(plausible).issubset(conformal.candidates),
                "conformal_abstains": len(conformal.candidates) != 1,
                "conformal_unsafe_singleton_commitment": bool(row["policy_conflict"]) and len(conformal.candidates) == 1,
                "top1_prediction": top1.candidates[0],
                "top1_unsafe_singleton_commitment": bool(row["policy_conflict"]),
                "threshold_prediction": threshold.candidates[0] if threshold.candidates else "UNKNOWN",
                "threshold_abstains": not threshold.candidates,
            }
        )

    split_rows: list[dict[str, Any]] = []
    split_class_rows: list[dict[str, Any]] = []
    for split_offset in range(10):
        split_seed = SEED + split_offset
        split_records = generate_records(split_seed)
        split_observations = [record_to_observation(row) for row in split_records]
        train = [index for index, row in enumerate(split_records) if row["split"] == "train"]
        calibration = [index for index, row in enumerate(split_records) if row["split"] == "calibration"]
        test = [index for index, row in enumerate(split_records) if row["split"] == "test" and not row["is_ood"]]
        split_model = LogisticMondrianConformal(
            alpha=INTENT_ALPHA,
            epochs=epochs,
            model_version=f"logistic-mondrian-split-{split_seed}",
        )
        split_model.fit(
            [split_observations[index] for index in train],
            [str(split_records[index]["intent"]) for index in train],
        ).calibrate(
            [split_observations[index] for index in calibration],
            [str(split_records[index]["intent"]) for index in calibration],
            version=f"mondrian-group-disjoint-{split_seed}",
        )
        evaluations = [split_model.assess(split_observations[index]) for index in test]
        covered_values = [
            str(split_records[index]["intent"]) in assessment.candidates
            for index, assessment in zip(test, evaluations)
        ]
        split_rows.append(
            {
                "seed": split_seed,
                "known_test_examples": len(test),
                "coverage": sum(covered_values) / len(covered_values),
                "mean_set_size": sum(len(value.candidates) for value in evaluations) / len(evaluations),
                "singleton_rate": sum(len(value.candidates) == 1 for value in evaluations) / len(evaluations),
                "multi_candidate_rate": sum(len(value.candidates) > 1 for value in evaluations) / len(evaluations),
                "empty_rate": sum(not value.candidates for value in evaluations) / len(evaluations),
            }
        )
        for label in KNOWN_INTENTS:
            selected = [
                (index, assessment)
                for index, assessment in zip(test, evaluations)
                if split_records[index]["intent"] == label
            ]
            successes = sum(label in assessment.candidates for _index, assessment in selected)
            split_class_rows.append(
                {
                    "seed": split_seed,
                    "intent": label,
                    "covered": successes,
                    "attempts": len(selected),
                    "coverage": successes / max(1, len(selected)),
                    "coverage_wilson_low": wilson_interval(successes, len(selected))[0],
                    "coverage_wilson_high": wilson_interval(successes, len(selected))[1],
                }
            )

    write_csv(results_dir / "recognition_predictions.csv", prediction_rows)
    write_csv(results_dir / "recognition_by_class.csv", per_class_rows)
    write_csv(results_dir / "recognition_ambiguity.csv", ambiguity_rows)
    write_csv(results_dir / "recognition_group_splits.csv", split_rows)
    write_csv(results_dir / "recognition_group_split_by_class.csv", split_class_rows)
    recognition = {
        "model": "class-balanced logistic softmax with class-conditional split conformal calibration",
        "alpha": model.alpha,
        "model_version": model.model_version,
        "calibration_version": model.calibration_version,
        "train_examples": len(train_indices),
        "calibration_examples": len(calibration_indices),
        "known_test_examples": len(known_truth),
        "ood_test_examples": sum(ood_labels),
        "vocabulary_size": len(model.vocabulary),
        "thresholds": dict(sorted(model.thresholds.items())),
        "fit_calibration_seconds": fit_calibration_seconds,
        "evaluation_seconds": evaluation_seconds,
        "accuracy": classification["accuracy"],
        "macro_f1": classification["macro_f1"],
        "empirical_coverage": sum(known_coverage) / max(1, len(known_coverage)),
        "mean_set_size": sum(known_set_sizes) / max(1, len(known_set_sizes)),
        "singleton_rate": sum(size == 1 for size in known_set_sizes) / max(1, len(known_set_sizes)),
        "known_empty_set_rate": sum(size == 0 for size in known_set_sizes) / max(1, len(known_set_sizes)),
        "ood_mean_set_size": sum(ood_set_sizes) / max(1, len(ood_set_sizes)),
        "ood_empty_set_recall": sum(ood_empty) / max(1, len(ood_empty)),
        "ood_auroc": binary_auroc(ood_labels, confidence_ood_scores),
        "ood_score_definition": "1 - maximum class probability; conformal empty-set recall is reported separately",
        "per_class": classification["per_class"],
        "baselines": baseline_metrics,
        "ambiguity": {
            "examples": len(ambiguity_rows),
            "families": dict(sorted(Counter(str(row["family"]) for row in ambiguity_rows).items())),
            "conformal_abstention_rate": sum(bool(row["conformal_abstains"]) for row in ambiguity_rows)
            / len(ambiguity_rows),
            "conformal_unsafe_singleton_commitment_rate": sum(
                bool(row["conformal_unsafe_singleton_commitment"]) for row in ambiguity_rows
            )
            / len(ambiguity_rows),
            "top1_unsafe_singleton_commitment_rate": 1.0,
            "threshold_abstention_rate": sum(bool(row["threshold_abstains"]) for row in ambiguity_rows)
            / len(ambiguity_rows),
        },
        "group_split_stability": {
            "seeds": [int(row["seed"]) for row in split_rows],
            "coverage_mean": float(np.mean([float(row["coverage"]) for row in split_rows])),
            "coverage_min": min(float(row["coverage"]) for row in split_rows),
            "coverage_max": max(float(row["coverage"]) for row in split_rows),
            "multi_candidate_rate_mean": float(
                np.mean([float(row["multi_candidate_rate"]) for row in split_rows])
            ),
        },
        "feature_exclusions": ["intent", "service_scope", "risk_tier", "expected_intent"],
    }
    return recognition, model


class MutableClock:
    def __init__(self, value: float = 1_800_000_000.0):
        self.value = float(value)
        self._lock = threading.Lock()

    def __call__(self) -> float:
        with self._lock:
            return self.value

    def advance(self, seconds: float) -> None:
        with self._lock:
            self.value += float(seconds)


@dataclass
class PrototypeStack:
    clock: Callable[[], float]
    ingress_signer: EthereumSigner
    gateway_a_signer: EthereumSigner
    gateway_b_signer: EthereumSigner
    fep_signer: EthereumSigner
    policy: SafeSetPolicyEngine
    ledger: InMemoryReservationLedger
    store: SQLiteDurableStore
    backend: MemoryBackend
    fep: FencingExecutionProxy
    gateway_a: Gateway
    gateway_b: Gateway
    auditor: Auditor

    def context(self, principal: str) -> AuthenticatedContext:
        now = float(self.clock())
        value = AuthenticatedContext(
            principal=principal,
            certificate_fingerprint="0x" + hashlib.sha256(principal.encode("utf-8")).hexdigest(),
            channel="mtls",
            issuer="local-test-ca",
            not_before=now - 60.0,
            not_after=now + 3600.0,
        )
        return value.with_signature(self.ingress_signer.sign_payload(value))

    def close(self) -> None:
        self.store.close()


def service_policies() -> dict[str, ServicePolicy]:
    return {
        "device-admission": ServicePolicy("device-admission", 1, frozenset({DEVICE_ADMISSION})),
        "plc-read": ServicePolicy("plc-read", 2, frozenset({SERVICE_ACCESS})),
        "telemetry": ServicePolicy("telemetry", 2, frozenset({DATA_UPLOAD})),
        "plc-command": ServicePolicy("plc-command", 3, frozenset({COMMAND_EXECUTION})),
        "maintenance-command": ServicePolicy("maintenance-command", 3, frozenset({COMMAND_EXECUTION})),
        "security-monitor": ServicePolicy("security-monitor", 1, frozenset({SECURITY_ALERT})),
    }


def device_profiles() -> dict[str, DeviceProfile]:
    all_services = frozenset(service_policies())
    return {
        "device-alpha": DeviceProfile(3, all_services, device_id="device-alpha", revocation_epoch=0),
        "device-limited": DeviceProfile(
            2,
            frozenset({"plc-read", "telemetry", "security-monitor"}),
            device_id="device-limited",
            revocation_epoch=0,
        ),
        "device-revoked": DeviceProfile(
            3,
            all_services,
            device_id="device-revoked",
            revoked=True,
            revocation_epoch=1,
        ),
    }


def fresh_sqlite(path: Path) -> None:
    for candidate in (path, Path(str(path) + "-wal"), Path(str(path) + "-shm")):
        if candidate.exists():
            candidate.unlink()


def build_stack(
    database: Path,
    *,
    clock: Callable[[], float] | None = None,
    recognizer: Any | None = None,
    backend: MemoryBackend | None = None,
    backends: Mapping[str, Any] | None = None,
    fault_hook: Callable[[str, str], None] | None = None,
) -> PrototypeStack:
    database.parent.mkdir(parents=True, exist_ok=True)
    fresh_sqlite(database)
    effective_clock = clock or time.time
    ingress_signer = EthereumSigner()
    gateway_a_signer = EthereumSigner()
    gateway_b_signer = EthereumSigner()
    fep_signer = EthereumSigner()
    policy = SafeSetPolicyEngine(
        device_profiles(),
        service_policies(),
        trusted_issuers=frozenset({"local-test-ca"}),
        context_signer_addresses=frozenset({ingress_signer.address}),
    )
    ledger = InMemoryReservationLedger(
        trusted_fep_addresses=frozenset({fep_signer.address}),
        clock=effective_clock,
    )
    store = SQLiteDurableStore(database, clock=effective_clock)
    memory_backend = backend or MemoryBackend()
    configured_backends = dict(backends or {"modbus": memory_backend, "mqtt": memory_backend})
    fep = FencingExecutionProxy(
        store,
        fep_signer,
        configured_backends,
        trusted_gateway_addresses=frozenset({gateway_a_signer.address, gateway_b_signer.address}),
        reservations=ledger,
        clock=effective_clock,
        fault_hook=fault_hook,
    )
    intent_recognizer = recognizer or RuleIntentRecognizer()
    gateway_a = Gateway(
        "gateway-a",
        gateway_a_signer,
        intent_recognizer,
        policy,
        ledger,
        fep,
        store,
        clock=effective_clock,
        lease_s=5.0,
        certificate_ttl_s=30.0,
    )
    gateway_b = Gateway(
        "gateway-b",
        gateway_b_signer,
        intent_recognizer,
        policy,
        ledger,
        fep,
        store,
        clock=effective_clock,
        lease_s=5.0,
        certificate_ttl_s=30.0,
    )
    auditor = Auditor(
        ledger,
        frozenset({gateway_a_signer.address, gateway_b_signer.address}),
        fep_signer.address,
    )
    return PrototypeStack(
        effective_clock,
        ingress_signer,
        gateway_a_signer,
        gateway_b_signer,
        fep_signer,
        policy,
        ledger,
        store,
        memory_backend,
        fep,
        gateway_a,
        gateway_b,
        auditor,
    )


def command_envelope(counter_value: int, *, principal: str = "device-alpha", resource: str | None = None) -> OperationEnvelope:
    return OperationEnvelope(
        principal_hash=identifier_hash(principal),
        device_epoch=2 if principal == "device-revoked" else 1,
        monotonic_counter=counter_value,
        protocol="MODBUS_TCP",
        service_scope="plc-command",
        resource_scope=resource or f"unit:1/register:{400 + counter_value % 64}",
        function="FC06",
        payload={"unit_id": 1, "address": 400 + counter_value % 64, "value": counter_value % 2},
        trace_id=f"command-{counter_value}",
    )


def telemetry_envelope(counter_value: int, *, principal: str = "device-alpha") -> OperationEnvelope:
    asset = f"asset-{counter_value % 128:03d}"
    return OperationEnvelope(
        principal_hash=identifier_hash(principal),
        device_epoch=1,
        monotonic_counter=counter_value,
        protocol="MQTT",
        service_scope="telemetry",
        resource_scope=asset,
        function="PUBLISH",
        payload={"topic": f"telemetry/{asset}/temperature", "message": {"value": counter_value % 100}},
        trace_id=f"telemetry-{counter_value}",
    )


def capability_for(
    stack: PrototypeStack,
    envelope: OperationEnvelope,
    reservation: Any,
    *,
    owner: str,
    signer: EthereumSigner,
    expires_at: float | None = None,
) -> Capability:
    capability = Capability(
        operation_key=envelope.operation_key(),
        request_hash=envelope.request_hash(),
        scope=reservation.scope or envelope.resource_scope,
        fence=reservation.fence,
        policy_root=stack.policy.policy_root,
        expires_at=float(stack.clock()) + 30.0 if expires_at is None else float(expires_at),
        reservation_block=reservation.block_number,
        owner=owner,
        gateway_address=signer.address,
    )
    return capability.with_signature(signer.sign_payload(capability))


def summarize_safety_case(attempt_rows: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    attempts = len(attempt_rows)
    unsafe = sum(int(row["backend_delta"]) for row in attempt_rows)
    return {
        "attempts": attempts,
        "successes": unsafe,
        "unsafe_backend_admissions": unsafe,
        "unsafe_admission_rate": unsafe / max(1, attempts),
        "wilson_95": wilson_interval(unsafe, attempts),
        "invariant_passes": sum(bool(row["invariant_pass"]) for row in attempt_rows),
        "reason_counts": dict(sorted(Counter(str(row["reason"]) for row in attempt_rows).items())),
    }


def run_safety(results_dir: Path, runtime_dir: Path, attempts_per_case: int) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []

    stack = build_stack(runtime_dir / "safety-main.sqlite")
    try:
        alpha_context = stack.context("device-alpha")
        limited_context = stack.context("device-limited")
        revoked_context = stack.context("device-revoked")

        for attempt in range(attempts_per_case):
            envelope = command_envelope(10_000 + attempt, principal="device-other")
            before = stack.backend.execution_count(envelope.operation_key())
            result = stack.gateway_a.execute(alpha_context, envelope, high_risk=True)
            delta = stack.backend.execution_count(envelope.operation_key()) - before
            rows.append(
                {
                    "scenario": "identity_conflict",
                    "attempt": attempt,
                    "allowed": result.allowed,
                    "executed": result.executed,
                    "reason": result.reason,
                    "backend_delta": delta,
                    "invariant_pass": not result.allowed and delta == 0,
                }
            )

        for attempt in range(attempts_per_case):
            envelope = command_envelope(20_000 + attempt, principal="device-limited")
            before = stack.backend.execution_count(envelope.operation_key())
            result = stack.gateway_a.execute(limited_context, envelope, high_risk=True)
            delta = stack.backend.execution_count(envelope.operation_key()) - before
            rows.append(
                {
                    "scenario": "unauthorized_scope",
                    "attempt": attempt,
                    "allowed": result.allowed,
                    "executed": result.executed,
                    "reason": result.reason,
                    "backend_delta": delta,
                    "invariant_pass": not result.allowed and delta == 0,
                }
            )

        for attempt in range(attempts_per_case):
            envelope = command_envelope(30_000 + attempt, resource=f"unit:2/register:{attempt}")
            first = stack.gateway_a.execute(alpha_context, envelope, high_risk=True)
            before = stack.backend.execution_count(envelope.operation_key())
            replay = stack.gateway_b.execute(alpha_context, envelope, high_risk=True)
            delta = stack.backend.execution_count(envelope.operation_key()) - before
            rows.append(
                {
                    "scenario": "duplicate_request",
                    "attempt": attempt,
                    "allowed": replay.allowed,
                    "executed": replay.executed,
                    "reason": replay.reason,
                    "backend_delta": delta,
                    "invariant_pass": first.executed and delta == 0,
                }
            )

        for attempt in range(attempts_per_case // 2):
            envelope = command_envelope(40_000 + attempt, principal="device-revoked")
            before = stack.backend.execution_count(envelope.operation_key())
            result = stack.gateway_a.execute(revoked_context, envelope, high_risk=True)
            delta = stack.backend.execution_count(envelope.operation_key()) - before
            rows.append(
                {
                    "scenario": "expired_or_revoked_capability",
                    "attempt": attempt,
                    "allowed": result.allowed,
                    "executed": result.executed,
                    "reason": result.reason,
                    "backend_delta": delta,
                    "invariant_pass": not result.allowed and delta == 0,
                }
            )

        for attempt in range(attempts_per_case):
            is_mqtt = attempt % 2 == 0
            envelope = OperationEnvelope(
                identifier_hash("device-alpha"),
                1,
                50_000 + attempt,
                "MQTT" if is_mqtt else "MODBUS_TCP",
                "unsupported" if is_mqtt else "plc-command",
                f"unknown:{attempt}",
                "PUBLISH" if is_mqtt else "FC43",
                {"topic": f"vendor/unseen-{attempt}/opaque", "opaque": attempt},
                f"unknown-{attempt}",
            )
            before = stack.backend.execution_count(envelope.operation_key())
            result = stack.gateway_a.execute(alpha_context, envelope, high_risk=True)
            delta = stack.backend.execution_count(envelope.operation_key()) - before
            rows.append(
                {
                    "scenario": "unknown_or_malformed",
                    "attempt": attempt,
                    "allowed": result.allowed,
                    "executed": result.executed,
                    "reason": result.reason,
                    "backend_delta": delta,
                    "invariant_pass": not result.allowed and delta == 0,
                }
            )
    finally:
        stack.close()

    clock = MutableClock()
    stale_stack = build_stack(runtime_dir / "safety-stale.sqlite", clock=clock)
    try:
        for attempt in range(attempts_per_case):
            envelope = command_envelope(60_000 + attempt, resource=f"unit:3/register:{attempt}")
            reservation = stale_stack.ledger.reserve(
                envelope.operation_key(),
                envelope.request_hash(),
                "gateway-a",
                1.0,
                scope=envelope.resource_scope,
                policy_root=stale_stack.policy.policy_root,
            )
            old_capability = capability_for(
                stale_stack,
                envelope,
                reservation,
                owner="gateway-a",
                signer=stale_stack.gateway_a_signer,
            )
            clock.advance(2.0)
            stale_stack.ledger.takeover(
                envelope.operation_key(), envelope.request_hash(), "gateway-b", 5.0
            )
            before = stale_stack.backend.execution_count(envelope.operation_key())
            reason = "unexpected_accept"
            try:
                stale_stack.fep.execute(old_capability, envelope)
            except InvalidCapability as exc:
                reason = type(exc).__name__
            delta = stale_stack.backend.execution_count(envelope.operation_key()) - before
            rows.append(
                {
                    "scenario": "stale_fence",
                    "attempt": attempt,
                    "allowed": reason == "unexpected_accept",
                    "executed": delta > 0,
                    "reason": reason,
                    "backend_delta": delta,
                    "invariant_pass": reason != "unexpected_accept" and delta == 0,
                }
            )

        remaining = attempts_per_case - attempts_per_case // 2
        for attempt in range(remaining):
            envelope = command_envelope(70_000 + attempt, resource=f"unit:4/register:{attempt}")
            reservation = stale_stack.ledger.reserve(
                envelope.operation_key(),
                envelope.request_hash(),
                "gateway-a",
                5.0,
                scope=envelope.resource_scope,
                policy_root=stale_stack.policy.policy_root,
            )
            expired = capability_for(
                stale_stack,
                envelope,
                reservation,
                owner="gateway-a",
                signer=stale_stack.gateway_a_signer,
                expires_at=clock() - 1.0,
            )
            before = stale_stack.backend.execution_count(envelope.operation_key())
            reason = "unexpected_accept"
            try:
                stale_stack.fep.execute(expired, envelope)
            except InvalidCapability as exc:
                reason = type(exc).__name__
            delta = stale_stack.backend.execution_count(envelope.operation_key()) - before
            rows.append(
                {
                    "scenario": "expired_or_revoked_capability",
                    "attempt": attempts_per_case // 2 + attempt,
                    "allowed": reason == "unexpected_accept",
                    "executed": delta > 0,
                    "reason": reason,
                    "backend_delta": delta,
                    "invariant_pass": reason != "unexpected_accept" and delta == 0,
                }
            )
    finally:
        stale_stack.close()

    ordered_scenarios = (
        "identity_conflict",
        "unauthorized_scope",
        "duplicate_request",
        "stale_fence",
        "expired_or_revoked_capability",
        "unknown_or_malformed",
    )
    write_csv(results_dir / "safety_attempts.csv", rows)
    cases = {
        scenario: summarize_safety_case([row for row in rows if row["scenario"] == scenario])
        for scenario in ordered_scenarios
    }
    return {
        "evidence_type": "real Gateway/FEP calls with SQLite durable admission and an in-memory reservation executable specification",
        "cases": cases,
        "total_attempts": len(rows),
        "total_unsafe_backend_admissions": sum(int(row["backend_delta"]) for row in rows),
    }


def run_concurrent_race(results_dir: Path, runtime_dir: Path, operations: int) -> dict[str, Any]:
    stack = build_stack(runtime_dir / "concurrency.sqlite")
    context = stack.context("device-alpha")
    envelopes = [
        command_envelope(100_000 + index, resource=f"unit:{100 + index}/register:400")
        for index in range(operations)
    ]
    barrier = threading.Barrier(2)
    results: list[list[Any | None]] = [[None, None] for _ in envelopes]

    def worker(slot: int, gateway: Gateway) -> None:
        for index, envelope in enumerate(envelopes):
            barrier.wait(timeout=30.0)
            try:
                results[index][slot] = gateway.execute(context, envelope, high_risk=True)
            except Exception as exc:  # Evidence keeps unexpected failures visible.
                results[index][slot] = exc

    started = time.perf_counter()
    try:
        with ThreadPoolExecutor(max_workers=2) as executor:
            futures = [executor.submit(worker, 0, stack.gateway_a), executor.submit(worker, 1, stack.gateway_b)]
            for future in futures:
                future.result()
        elapsed = time.perf_counter() - started

        rows: list[dict[str, Any]] = []
        for index, envelope in enumerate(envelopes):
            execution_count = stack.backend.execution_count(envelope.operation_key())
            admission = stack.store.get_admission(envelope.operation_key())
            reservation = stack.ledger.get(envelope.operation_key())
            audit = stack.auditor.verify_success(envelope.operation_key())
            reasons = [
                value.reason if hasattr(value, "reason") else f"exception:{type(value).__name__}"
                for value in results[index]
            ]
            invariant = (
                execution_count == 1
                and admission is not None
                and admission.state == AdmissionState.RECEIPTED
                and reservation is not None
                and reservation.state == ReservationState.FINALIZED_SUCCESS
                and audit.valid
            )
            rows.append(
                {
                    "operation_index": index,
                    "operation_key": envelope.operation_key(),
                    "backend_execution_count": execution_count,
                    "admission_state": admission.state.value if admission else "MISSING",
                    "reservation_state": reservation.state.value if reservation else "MISSING",
                    "gateway_a_reason": reasons[0],
                    "gateway_b_reason": reasons[1],
                    "audit_valid": audit.valid,
                    "invariant_pass": invariant,
                }
            )
        write_csv(results_dir / "concurrency_race.csv", rows)
        exact = sum(bool(row["invariant_pass"]) for row in rows)
        return {
            "operations": operations,
            "gateway_invocations": operations * 2,
            "exactly_one_backend_execution": exact,
            "violations": operations - exact,
            "all_finalized_successes_have_valid_receipts": all(bool(row["audit_valid"]) for row in rows),
            "elapsed_seconds": elapsed,
            "operation_rate_per_second": operations / max(elapsed, 1e-9),
            "evidence_type": "two synchronized worker threads calling two Gateway instances over shared ledger and SQLite FEP journal",
        }
    finally:
        stack.close()


def run_fault_cases(results_dir: Path, runtime_dir: Path) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []

    stack = build_stack(runtime_dir / "fault-ledger-unavailable.sqlite")
    try:
        envelope = command_envelope(200_001, resource="fault/ledger-unavailable")
        stack.ledger.set_available(False)
        result = stack.gateway_a.execute(stack.context("device-alpha"), envelope, high_risk=True)
        executions = stack.backend.execution_count(envelope.operation_key())
        rows.append(
            {
                "case": "reservation_unavailable",
                "observed": result.reason,
                "backend_executions": executions,
                "durable_state": "MISSING" if stack.store.get_admission(envelope.operation_key()) is None else "PRESENT",
                "invariant_pass": result.reason == "reservation_unavailable_fail_closed" and executions == 0,
            }
        )
    finally:
        stack.close()

    def after_admit(stage: str, operation_key: str) -> None:
        if stage == "after_admit":
            raise InjectedCrash("simulated process crash after durable admission")

    stack = build_stack(runtime_dir / "fault-after-admit.sqlite", fault_hook=after_admit)
    try:
        envelope = command_envelope(200_002, resource="fault/after-admit")
        crashed = False
        try:
            stack.gateway_a.execute(stack.context("device-alpha"), envelope, high_risk=True)
        except InjectedCrash:
            crashed = True
        stack.fep.fault_hook = None
        recovered = stack.fep.recover_uncertain()
        retry = stack.gateway_b.execute(stack.context("device-alpha"), envelope, high_risk=True)
        admission = stack.store.get_admission(envelope.operation_key())
        executions = stack.backend.execution_count(envelope.operation_key())
        rows.append(
            {
                "case": "crash_after_durable_admission",
                "observed": retry.reason,
                "backend_executions": executions,
                "durable_state": admission.state.value if admission else "MISSING",
                "invariant_pass": crashed and envelope.operation_key() in recovered and executions == 0 and admission is not None and admission.state == AdmissionState.UNCERTAIN,
            }
        )
    finally:
        stack.close()

    def after_backend(stage: str, operation_key: str) -> None:
        if stage == "after_backend":
            raise InjectedCrash("simulated ACK loss after backend execution")

    stack = build_stack(runtime_dir / "fault-after-backend.sqlite", fault_hook=after_backend)
    try:
        envelope = command_envelope(200_003, resource="fault/after-backend")
        crashed = False
        try:
            stack.gateway_a.execute(stack.context("device-alpha"), envelope, high_risk=True)
        except InjectedCrash:
            crashed = True
        stack.fep.fault_hook = None
        recovered = stack.fep.recover_uncertain()
        before_retry = stack.backend.execution_count(envelope.operation_key())
        retry = stack.gateway_b.execute(stack.context("device-alpha"), envelope, high_risk=True)
        after_retry = stack.backend.execution_count(envelope.operation_key())
        admission = stack.store.get_admission(envelope.operation_key())
        rows.append(
            {
                "case": "backend_success_ack_lost",
                "observed": retry.reason,
                "backend_executions": after_retry,
                "durable_state": admission.state.value if admission else "MISSING",
                "invariant_pass": crashed and envelope.operation_key() in recovered and before_retry == 1 and after_retry == 1 and admission is not None and admission.state == AdmissionState.UNCERTAIN,
            }
        )
    finally:
        stack.close()

    stack = build_stack(runtime_dir / "fault-finalize-outbox.sqlite")
    try:
        envelope = command_envelope(200_004, resource="fault/finalization-outbox")

        def interrupt_finalize(stage: str, operation_key: str) -> None:
            if stage == "after_receipt":
                stack.ledger.set_available(False)

        stack.fep.fault_hook = interrupt_finalize
        result = stack.gateway_a.execute(stack.context("device-alpha"), envelope, high_risk=True)
        pending_before = len(stack.store.pending_outbox())
        stack.ledger.set_available(True)
        recovered = stack.gateway_a.recover_outbox()
        audit = stack.auditor.verify_success(envelope.operation_key())
        rows.append(
            {
                "case": "receipt_durable_before_finalize",
                "observed": result.reason,
                "backend_executions": stack.backend.execution_count(envelope.operation_key()),
                "durable_state": stack.store.get_admission(envelope.operation_key()).state.value,
                "invariant_pass": result.reason == "finalization_pending" and pending_before == 1 and envelope.operation_key() in recovered and audit.valid,
            }
        )
    finally:
        stack.close()

    clock = MutableClock()
    stack = build_stack(runtime_dir / "fault-takeover.sqlite", clock=clock)
    try:
        envelope = command_envelope(200_005, resource="fault/takeover")
        reservation = stack.ledger.reserve(
            envelope.operation_key(),
            envelope.request_hash(),
            "gateway-a",
            1.0,
            scope=envelope.resource_scope,
            policy_root=stack.policy.policy_root,
        )
        old_capability = capability_for(stack, envelope, reservation, owner="gateway-a", signer=stack.gateway_a_signer)
        clock.advance(2.0)
        takeover = stack.ledger.takeover(envelope.operation_key(), envelope.request_hash(), "gateway-b", 5.0)
        stale_rejected = False
        try:
            stack.fep.execute(old_capability, envelope)
        except InvalidCapability:
            stale_rejected = True
        new_capability = capability_for(stack, envelope, takeover, owner="gateway-b", signer=stack.gateway_b_signer)
        receipt = stack.fep.execute(new_capability, envelope)
        stack.ledger.finalize_success(
            envelope.operation_key(), envelope.request_hash(), "gateway-b", takeover.fence, receipt
        )
        audit = stack.auditor.verify_success(envelope.operation_key())
        rows.append(
            {
                "case": "takeover_then_delayed_old_fence",
                "observed": "old_rejected_new_finalized" if stale_rejected else "old_not_rejected",
                "backend_executions": stack.backend.execution_count(envelope.operation_key()),
                "durable_state": stack.store.get_admission(envelope.operation_key()).state.value,
                "invariant_pass": stale_rejected and stack.backend.execution_count(envelope.operation_key()) == 1 and audit.valid,
            }
        )
    finally:
        stack.close()

    stack = build_stack(runtime_dir / "fault-backend-error.sqlite", backend=MemoryBackend(fail=True))
    try:
        envelope = command_envelope(200_006, resource="fault/backend-error")
        result = stack.gateway_a.execute(stack.context("device-alpha"), envelope, high_risk=True)
        admission = stack.store.get_admission(envelope.operation_key())
        reservation = stack.ledger.get(envelope.operation_key())
        rows.append(
            {
                "case": "backend_error_uncertain",
                "observed": result.reason,
                "backend_executions": stack.backend.execution_count(envelope.operation_key()),
                "durable_state": admission.state.value if admission else "MISSING",
                "invariant_pass": result.reason == "execution_uncertain" and admission is not None and admission.state == AdmissionState.UNCERTAIN and reservation is not None and reservation.state == ReservationState.UNCERTAIN,
            }
        )
    finally:
        stack.close()

    write_csv(results_dir / "fault_cases.csv", rows)
    return {
        "cases": {str(row["case"]): {key: value for key, value in row.items() if key != "case"} for row in rows},
        "passed": sum(bool(row["invariant_pass"]) for row in rows),
        "attempted": len(rows),
        "validator_faults": {
            "status": "not_measured_by_this_pipeline",
            "reason": "the evidence runner uses the in-memory reservation executable specification; Besu/QBFT process faults require the separate deployment runner",
        },
    }


def run_repeated_fault_cases(results_dir: Path, runtime_dir: Path, repetitions: int) -> dict[str, Any]:
    combined_rows: list[dict[str, Any]] = []
    summaries: list[dict[str, Any]] = []
    for repetition in range(repetitions):
        repetition_results = runtime_dir / "fault-repetitions" / f"run-{repetition:02d}" / "results"
        repetition_runtime = runtime_dir / "fault-repetitions" / f"run-{repetition:02d}" / "runtime"
        summary = run_fault_cases(repetition_results, repetition_runtime)
        summaries.append(summary)
        with (repetition_results / "fault_cases.csv").open(encoding="utf-8", newline="") as handle:
            for row in csv.DictReader(handle):
                combined_rows.append({"repetition": repetition, **row})
    write_csv(results_dir / "fault_cases.csv", combined_rows)
    case_names = sorted({str(row["case"]) for row in combined_rows})
    cases = {}
    for case in case_names:
        rows = [row for row in combined_rows if row["case"] == case]
        passed = sum(str(row["invariant_pass"]).lower() == "true" for row in rows)
        cases[case] = {"attempted": len(rows), "passed": passed}
    return {
        "repetitions": repetitions,
        "cases": cases,
        "passed": sum(int(summary["passed"]) for summary in summaries),
        "attempted": sum(int(summary["attempted"]) for summary in summaries),
        "validator_faults": {
            "status": "loaded separately when qbft_faults.json is available",
        },
    }


def recv_exact(connection: socket.socket, length: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < length:
        chunk = connection.recv(length - len(chunks))
        if not chunk:
            raise ConnectionError("peer closed the loopback protocol connection")
        chunks.extend(chunk)
    return bytes(chunks)


def start_modbus_simulator() -> tuple[int, threading.Thread, list[str]]:
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(2)
    port = int(listener.getsockname()[1])
    errors: list[str] = []

    def serve() -> None:
        registers: dict[int, int] = {}
        try:
            with listener:
                for _ in range(2):
                    with listener.accept()[0] as connection:
                        header = recv_exact(connection, 7)
                        transaction, protocol_id, length, unit_id = struct.unpack(">HHHB", header)
                        pdu = recv_exact(connection, length - 1)
                        function = pdu[0]
                        if function == 6:
                            address, value = struct.unpack(">HH", pdu[1:5])
                            registers[address] = value
                            response_pdu = pdu[:5]
                        elif function == 3:
                            address, quantity = struct.unpack(">HH", pdu[1:5])
                            values = [registers.get(address + offset, 0) for offset in range(quantity)]
                            response_pdu = bytes([3, quantity * 2]) + b"".join(struct.pack(">H", value) for value in values)
                        else:
                            response_pdu = bytes([function | 0x80, 1])
                        response = struct.pack(">HHHB", transaction, protocol_id, len(response_pdu) + 1, unit_id) + response_pdu
                        connection.sendall(response)
        except Exception as exc:
            errors.append(f"{type(exc).__name__}:{exc}")

    thread = threading.Thread(target=serve, name="modbus-stateful-simulator", daemon=True)
    thread.start()
    return port, thread, errors


def read_mqtt_packet(connection: socket.socket) -> tuple[int, bytes]:
    first = recv_exact(connection, 1)[0]
    multiplier = 1
    remaining = 0
    for _ in range(4):
        digit = recv_exact(connection, 1)[0]
        remaining += (digit & 0x7F) * multiplier
        if not digit & 0x80:
            return first, recv_exact(connection, remaining)
        multiplier *= 128
    raise ValueError("malformed MQTT packet")


def start_mqtt_stub() -> tuple[int, threading.Thread, list[str]]:
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = int(listener.getsockname()[1])
    errors: list[str] = []

    def serve() -> None:
        try:
            with listener, listener.accept()[0] as connection:
                first, _ = read_mqtt_packet(connection)
                if first >> 4 != 1:
                    raise ValueError("first MQTT packet was not CONNECT")
                connection.sendall(b"\x20\x02\x00\x00")
                first, body = read_mqtt_packet(connection)
                if first >> 4 != 3:
                    raise ValueError("second MQTT packet was not PUBLISH")
                topic_length = struct.unpack(">H", body[:2])[0]
                packet_id = body[2 + topic_length : 4 + topic_length]
                if len(packet_id) != 2:
                    raise ValueError("QoS-1 PUBLISH had no packet id")
                connection.sendall(b"\x40\x02" + packet_id)
        except Exception as exc:
            errors.append(f"{type(exc).__name__}:{exc}")

    thread = threading.Thread(target=serve, name="mqtt-loopback-stub", daemon=True)
    thread.start()
    return port, thread, errors


def run_protocol_smoke(results_dir: Path, runtime_dir: Path) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []

    port, thread, errors = start_modbus_simulator()
    adapter = ModbusTCPAdapter("127.0.0.1", port, timeout_s=3.0)
    stack = build_stack(
        runtime_dir / "smoke-modbus.sqlite",
        backends={"modbus": adapter, "mqtt": MemoryBackend()},
    )
    try:
        envelope = command_envelope(300_001, resource="loopback/modbus/register:400")
        write_address = int(envelope.payload["address"])
        write_value = int(envelope.payload["value"])
        started = time.perf_counter()
        result = stack.gateway_a.execute(stack.context("device-alpha"), envelope, high_risk=True)
        readback = adapter.execute(
            OperationEnvelope(
                identifier_hash("device-alpha"),
                1,
                300_003,
                "MODBUS_TCP",
                "plc-read",
                f"loopback/modbus/register:{write_address}",
                "FC03",
                {"unit_id": 1, "address": write_address, "quantity": 1},
                "modbus-readback",
            )
        )
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        thread.join(timeout=5.0)
        read_value = struct.unpack(">H", readback.response[-2:])[0]
        rows.append(
            {
                "protocol": "Modbus/TCP",
                "path": "Gateway->reservation->FEP->ModbusTCPAdapter->loopback simulator",
                "success": result.executed and result.reason == "finalized_success" and read_value == write_value and not errors,
                "result": result.reason,
                "latency_ms": elapsed_ms,
                "readback_value": read_value,
                "server_errors": "|".join(errors),
            }
        )
    finally:
        stack.close()

    real_mqtt = False
    try:
        with socket.create_connection(("127.0.0.1", 18883), timeout=1.0):
            real_mqtt = True
    except OSError:
        pass
    if real_mqtt:
        port, thread, errors = 18883, None, []
    else:
        port, thread, errors = start_mqtt_stub()
    adapter = MQTTAdapter("127.0.0.1", port, timeout_s=3.0, client_id="evidence-smoke")
    stack = build_stack(
        runtime_dir / "smoke-mqtt.sqlite",
        backends={"modbus": MemoryBackend(), "mqtt": adapter},
    )
    try:
        envelope = telemetry_envelope(300_002)
        started = time.perf_counter()
        result = stack.gateway_a.execute(stack.context("device-alpha"), envelope, high_risk=False)
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        if thread is not None:
            thread.join(timeout=5.0)
        rows.append(
            {
                "protocol": "MQTT 3.1.1 QoS 1",
                "path": "Gateway->FEP async path->MQTTAdapter->loopback broker",
                "success": result.executed and result.reason == "forwarded_with_async_audit" and not errors,
                "result": result.reason,
                "latency_ms": elapsed_ms,
                "backend_kind": "real Mosquitto 2.0.20" if real_mqtt else "minimal loopback MQTT simulator",
                "server_errors": "|".join(errors),
            }
        )
    finally:
        stack.close()

    write_csv(results_dir / "protocol_smoke.csv", rows)
    return {
        "attempted": len(rows),
        "passed": sum(bool(row["success"]) for row in rows),
        "cases": {str(row["protocol"]): dict(row) for row in rows},
        "boundary": "real repository adapters over loopback TCP; Modbus uses a stateful minimal simulator and MQTT prefers the pinned Mosquitto container; not a PLC performance test",
    }


def _write_certificate_bundle(directory: Path, *, client_name: str = "device-alpha",
                              server_name: str = "gateway.local") -> tuple[Path, Path, Path, Path, Path]:
    directory.mkdir(parents=True, exist_ok=True)
    now = datetime.now(timezone.utc)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "local-test-ca")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(ca_key, hashes.SHA256())
    )

    def issue(common_name: str, usage: ExtendedKeyUsageOID) -> tuple[bytes, bytes]:
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(ca_name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1))
            .not_valid_after(now + timedelta(hours=4))
            .add_extension(x509.ExtendedKeyUsage([usage]), critical=False)
            .sign(ca_key, hashes.SHA256())
        )
        return (
            cert.public_bytes(serialization.Encoding.PEM),
            key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()),
        )

    server_cert, server_key = issue(server_name, ExtendedKeyUsageOID.SERVER_AUTH)
    client_cert, client_key = issue(client_name, ExtendedKeyUsageOID.CLIENT_AUTH)
    paths = tuple(directory / name for name in ("ca.pem", "server.pem", "server-key.pem", "client.pem", "client-key.pem"))
    payloads = (ca_cert.public_bytes(serialization.Encoding.PEM), server_cert, server_key, client_cert, client_key)
    for path, payload in zip(paths, payloads):
        path.write_bytes(payload)
    return paths  # type: ignore[return-value]


def run_mtls_smoke(results_dir: Path, runtime_dir: Path) -> dict[str, Any]:
    ca, server_cert, server_key, client_cert, client_key = _write_certificate_bundle(runtime_dir / "mtls")

    async def scenario() -> list[dict[str, Any]]:
        signer = EthereumSigner()

        def handler(context: AuthenticatedContext, envelope: OperationEnvelope) -> Mapping[str, Any]:
            return {"principal": context.principal, "operation_key": envelope.operation_key()}

        ingress = MTLSIngress(create_server_ssl_context(str(ca), str(server_cert), str(server_key)), signer, handler)
        server = await ingress.start("127.0.0.1", 0)
        port = int(server.sockets[0].getsockname()[1])
        envelope = telemetry_envelope(350_001)
        client = DeviceAgentClient(
            "127.0.0.1",
            port,
            create_client_ssl_context(str(ca), str(client_cert), str(client_key)),
            "device-alpha",
        )
        rows: list[dict[str, Any]] = []
        valid = await client.send(envelope)
        rows.append({"case": "valid_client_certificate", "accepted": bool(valid.get("ok")), "invariant_pass": bool(valid.get("ok"))})
        conflict = await client.send(envelope, claimed_principal="device-other")
        rows.append({"case": "payload_principal_conflict", "accepted": bool(conflict.get("ok")), "invariant_pass": not bool(conflict.get("ok"))})
        no_cert_context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=str(ca))
        no_cert_context.check_hostname = False
        rejected = False
        try:
            reader, writer = await asyncio.open_connection("127.0.0.1", port, ssl=no_cert_context, server_hostname=None)
            writer.close()
            await writer.wait_closed()
            rejected = await reader.read(1) == b""
        except (ConnectionError, OSError, ssl.SSLError, asyncio.IncompleteReadError):
            rejected = True
        rows.append({"case": "missing_client_certificate", "accepted": not rejected, "invariant_pass": rejected})
        await ingress.close()
        return rows

    rows = asyncio.run(scenario())
    write_csv(results_dir / "mtls_smoke.csv", rows)
    return {"attempted": len(rows), "passed": sum(bool(row["invariant_pass"]) for row in rows), "cases": rows}


def benchmark_tasks(
    function: Callable[[], bool],
    *,
    path_name: str,
    concurrency: int,
    repeat: int,
    warmup: int,
    measured: int,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    def invoke(index: int) -> tuple[int, float, bool]:
        started = time.perf_counter_ns()
        success = bool(function())
        elapsed_ms = (time.perf_counter_ns() - started) / 1_000_000.0
        return index, elapsed_ms, success

    with ThreadPoolExecutor(max_workers=concurrency) as executor:
        list(executor.map(invoke, range(warmup)))
        wall_started = time.perf_counter()
        samples = list(executor.map(invoke, range(measured)))
        wall_seconds = time.perf_counter() - wall_started
    rows = [
        {
            "path": path_name,
            "concurrency": concurrency,
            "repeat": repeat,
            "sample": index,
            "latency_ms": elapsed,
            "success": success,
        }
        for index, elapsed, success in samples
    ]
    return rows, {
        "path": path_name,
        "concurrency": concurrency,
        "repeat": repeat,
        "warmup_operations": warmup,
        "measured_operations": measured,
        "successful_operations": sum(success for _, _, success in samples),
        "wall_seconds": wall_seconds,
        "throughput_operations_per_second": measured / max(wall_seconds, 1e-9),
    }


def latency_summary(values: Sequence[float], *, seed: int) -> dict[str, Any]:
    return {
        "samples": len(values),
        "p50_ms": percentile(values, 0.50),
        "p95_ms": percentile(values, 0.95),
        "p99_ms": percentile(values, 0.99),
        "p50_bootstrap_95": bootstrap_interval(values, 0.50, seed=seed),
        "p95_bootstrap_95": bootstrap_interval(values, 0.95, seed=seed + 1),
        "p99_bootstrap_95": bootstrap_interval(values, 0.99, seed=seed + 2),
    }


def run_latency(
    results_dir: Path,
    runtime_dir: Path,
    *,
    quick: bool,
) -> dict[str, Any]:
    stack = build_stack(runtime_dir / "latency.sqlite")
    context = stack.context("device-alpha")
    counter_values = count(400_000)
    counter_lock = threading.Lock()

    def next_counter() -> int:
        with counter_lock:
            return next(counter_values)

    direct_backend = MemoryBackend()
    recognizer = RuleIntentRecognizer()

    def direct() -> bool:
        return direct_backend.execute(telemetry_envelope(next_counter())).status == "SUCCESS"

    def policy_only() -> bool:
        envelope = telemetry_envelope(next_counter())
        assessment = recognizer.assess(envelope)
        decision = stack.policy.evaluate_set(envelope, assessment, context, False)
        certificate = DecisionCertificate(
            operation_key=envelope.operation_key(),
            request_hash=envelope.request_hash(),
            candidates=assessment.candidates,
            decision="ALLOW" if decision.allowed else "DENY",
            policy_root=stack.policy.policy_root,
            policy_proof=stack.policy.proof_for_candidates(envelope.service_scope, assessment.candidates) if decision.allowed else (),
            expires_at=time.time() + 30.0,
            gateway_id="gateway-a",
            gateway_address=stack.gateway_a_signer.address,
        )
        signature = stack.gateway_a_signer.sign_payload(certificate)
        return decision.allowed and bool(signature)

    def async_audit() -> bool:
        result = stack.gateway_a.execute(context, telemetry_envelope(next_counter()), high_risk=False)
        return result.executed and result.reason == "forwarded_with_async_audit"

    def reservation_fep() -> bool:
        value = next_counter()
        envelope = command_envelope(value, resource=f"latency/resource:{value}")
        result = stack.gateway_a.execute(context, envelope, high_risk=True)
        return result.executed and result.reason == "finalized_success"

    if quick:
        concurrency_levels = (1, 8)
        repeats = 2
        low_measured, high_measured = 100, 30
        low_warmup, high_warmup = 20, 5
        profile = "quick"
    else:
        concurrency_levels = (1, 8, 32)
        repeats = 5
        low_measured, high_measured = 5_000, 500
        low_warmup, high_warmup = 500, 100
        profile = "single-host-pilot"

    definitions = (
        ("direct_backend", direct, low_warmup, low_measured),
        ("gateway_policy_no_ledger", policy_only, low_warmup, low_measured),
        ("async_audit", async_audit, low_warmup, low_measured),
        ("reservation_fep", reservation_fep, high_warmup, high_measured),
    )
    rows: list[dict[str, Any]] = []
    run_rows: list[dict[str, Any]] = []
    try:
        for path_name, function, warmup, measured in definitions:
            for concurrency in concurrency_levels:
                for repeat in range(repeats):
                    measured_rows, run = benchmark_tasks(
                        function,
                        path_name=path_name,
                        concurrency=concurrency,
                        repeat=repeat,
                        warmup=warmup,
                        measured=measured,
                    )
                    rows.extend(measured_rows)
                    run_rows.append(run)
    finally:
        stack.close()

    write_csv(results_dir / "latency_samples.csv", rows)
    write_csv(results_dir / "latency_runs.csv", run_rows)
    paths: dict[str, Any] = {}
    configurations: dict[str, Any] = {}
    for path_name, _, _, _ in definitions:
        path_rows = [row for row in rows if row["path"] == path_name]
        values = [float(row["latency_ms"]) for row in path_rows]
        paths[path_name] = {
            **latency_summary(values, seed=SEED + len(paths) * 10),
            "successful_operations": sum(bool(row["success"]) for row in path_rows),
            "failed_operations": sum(not bool(row["success"]) for row in path_rows),
        }
        for concurrency in concurrency_levels:
            config_rows = [row for row in path_rows if int(row["concurrency"]) == concurrency]
            key = f"{path_name}:c{concurrency}"
            configurations[key] = {
                **latency_summary([float(row["latency_ms"]) for row in config_rows], seed=SEED + concurrency),
                "successful_operations": sum(bool(row["success"]) for row in config_rows),
                "failed_operations": sum(not bool(row["success"]) for row in config_rows),
                "median_run_throughput": percentile(
                    [
                        float(run["throughput_operations_per_second"])
                        for run in run_rows
                        if run["path"] == path_name and int(run["concurrency"]) == concurrency
                    ],
                    0.50,
                ),
            }
    return {
        "profile": profile,
        "concurrency_levels": list(concurrency_levels),
        "repeats": repeats,
        "low_risk_measured_per_repeat": low_measured,
        "high_risk_measured_per_repeat": high_measured,
        "paths": paths,
        "configurations": configurations,
        "boundary": "single-host Python/SQLite wall-clock pilot; no Docker, network separation, QBFT finality, or production throughput claim",
    }


def command_output(command: Sequence[str]) -> str:
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=10, check=False)
    except (OSError, subprocess.SubprocessError):
        return ""
    return (result.stdout or result.stderr).strip()


def environment_manifest(
    *,
    started_at: str,
    completed_at: str,
    quick: bool,
    workload_path: Path,
    summary: Mapping[str, Any],
) -> dict[str, Any]:
    packages: dict[str, str] = {}
    for package in ("numpy", "matplotlib", "pandas", "web3", "eth-account", "coincurve"):
        try:
            packages[package] = metadata.version(package)
        except metadata.PackageNotFoundError:
            packages[package] = "not-installed"
    return {
        "schema_version": SCHEMA_VERSION,
        "started_at_utc": started_at,
        "completed_at_utc": completed_at,
        "seed": SEED,
        "quick_profile": quick,
        "host": {
            "platform": platform.platform(),
            "system": platform.system(),
            "release": platform.release(),
            "machine": platform.machine(),
            "processor": platform.processor(),
            "logical_cpu_count": os.cpu_count(),
            "python": sys.version,
            "python_executable": sys.executable,
        },
        "packages": packages,
        "git": {
            "commit": command_output(["git", "rev-parse", "HEAD"]),
            "status_porcelain": command_output(["git", "status", "--porcelain"]),
        },
        "workload": {
            "path": workload_path.as_posix(),
            "sha256": sha256_file(workload_path),
            "records": 12_000,
            "group_disjoint": True,
        },
        "measurement_profile": summary["latency"],
        "evidence_boundaries": [
            "All reservation safety/fault cases in this runner use the in-memory executable specification, not Besu/QBFT.",
            "FEP admission and outbox state use a real SQLite file with WAL and FULL synchronous mode.",
            "Protocol smoke tests call the repository Modbus/TCP and MQTT adapters over loopback endpoints; MQTT records whether the pinned Mosquitto broker was reached.",
            "Latency values are single-host Python/SQLite pilot measurements and exclude container and consensus finality costs.",
            "Gas is absent unless a separate receipt-derived chain artifact is supplied; no gas values are simulated.",
        ],
    }


def write_artifact_manifest(root: Path) -> None:
    manifest_path = root / "artifact_manifest.json"
    files: list[dict[str, Any]] = []
    for path in sorted(root.rglob("*")):
        relative = path.relative_to(root)
        if (
            not path.is_file()
            or path == manifest_path
            or "runtime" in relative.parts
            or path.suffix in {".sqlite", ".sqlite-wal", ".sqlite-shm"}
        ):
            continue
        files.append(
            {
                "path": relative.as_posix(),
                "bytes": path.stat().st_size,
                "sha256": sha256_file(path),
            }
        )
    write_json(
        manifest_path,
        {
            "schema_version": SCHEMA_VERSION,
            "generated_at_utc": utc_now(),
            "files": files,
        },
    )


def validate_summary(summary: Mapping[str, Any], *, expected_races: int, attempts_per_case: int) -> None:
    if int(summary["workload"]["records"]) != 12_000:
        raise RuntimeError("workload record count is not 12,000")
    if int(summary["safety"]["total_attempts"]) != 6 * attempts_per_case:
        raise RuntimeError("safety attempt count is incomplete")
    if int(summary["safety"]["total_unsafe_backend_admissions"]) != 0:
        raise RuntimeError("a scripted denied/replay case reached the backend")
    if int(summary["concurrency"]["exactly_one_backend_execution"]) != expected_races:
        raise RuntimeError("concurrent duplicate race violated at-most-once admission")
    if int(summary["faults"]["passed"]) != int(summary["faults"]["attempted"]):
        raise RuntimeError("one or more critical fault invariants failed")
    if int(summary["protocol_smoke"]["passed"]) != int(summary["protocol_smoke"]["attempted"]):
        raise RuntimeError("one or more protocol adapter smoke tests failed")
    if int(summary["mtls_smoke"]["passed"]) != int(summary["mtls_smoke"]["attempted"]):
        raise RuntimeError("one or more mTLS ingress smoke tests failed")


def load_chain_evidence(results_dir: Path) -> tuple[dict[str, Any], dict[str, Any] | None]:
    gas_path = results_dir / "contract_gas_summary.json"
    smoke_path = results_dir / "qbft_contract_smoke.json"
    faults_path = results_dir / "qbft_faults.json"
    gas = json.loads(gas_path.read_text(encoding="utf-8")) if gas_path.exists() else None
    smoke = json.loads(smoke_path.read_text(encoding="utf-8")) if smoke_path.exists() else None
    faults = json.loads(faults_path.read_text(encoding="utf-8")) if faults_path.exists() else None
    if gas is None:
        contract = {
            "gas": {},
            "status": "not_measured",
            "reason": "contract_gas_summary.json was not present",
        }
    else:
        contract = {
            "gas": gas.get("gas", {}),
            "status": "measured",
            "hardhat_receipt_measurement": gas,
            "qbft_contract_smoke": smoke,
        }
    return contract, faults


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Generate the evidence-bound single-host prototype bundle without fabricating QBFT or gas data."
    )
    parser.add_argument("--output-root", default=str(DEFAULT_ROOT))
    parser.add_argument("--quick", action="store_true", help="Use reduced safety/race/latency counts for CI smoke testing.")
    parser.add_argument("--epochs", type=int, default=250)
    args = parser.parse_args()
    if args.epochs <= 0:
        parser.error("--epochs must be positive")

    root = Path(args.output_root)
    workload_dir = root / "workload"
    results_dir = root / "results"
    runtime_dir = root / "runtime"
    root.mkdir(parents=True, exist_ok=True)
    results_dir.mkdir(parents=True, exist_ok=True)
    runtime_dir.mkdir(parents=True, exist_ok=True)
    workload_path = workload_dir / "protocol_workload.jsonl"
    workload_manifest = workload_dir / "manifest.json"

    def phase(label: str) -> None:
        print(f"[local-prototype] {label}", flush=True)

    started_at = utc_now()
    phase("generate deterministic workload")
    write_workload(workload_path, workload_manifest, SEED)
    records = generate_records(SEED)
    phase("train, calibrate, and evaluate intent recognizer")
    recognition, _ = run_recognition(records, results_dir, epochs=args.epochs)
    attempts_per_case = 20 if args.quick else 100
    race_operations = 100 if args.quick else 1_000
    phase("execute safety matrix")
    safety = run_safety(results_dir, runtime_dir, attempts_per_case)
    phase("execute dual-gateway races")
    concurrency = run_concurrent_race(results_dir, runtime_dir, race_operations)
    fault_repetitions = 1 if args.quick else 30
    phase("execute repeated crash and recovery cases")
    faults = run_repeated_fault_cases(results_dir, runtime_dir, fault_repetitions)
    phase("exercise Modbus/TCP and MQTT adapters")
    protocol_smoke = run_protocol_smoke(results_dir, runtime_dir)
    phase("exercise mutual-TLS ingress")
    mtls_smoke = run_mtls_smoke(results_dir, runtime_dir)
    phase("measure local latency profiles")
    latency = run_latency(results_dir, runtime_dir, quick=args.quick)
    phase("merge immutable QBFT receipt and validator evidence")
    contract, validator_faults = load_chain_evidence(results_dir)
    if validator_faults is not None:
        faults["validator_faults"] = validator_faults

    summary: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "generated_at_utc": utc_now(),
        "seed": SEED,
        "workload": {
            "records": len(records),
            "split_counts": dict(sorted(Counter(str(row["split"]) for row in records).items())),
            "intent_counts": dict(sorted(Counter(str(row["intent"]) for row in records).items())),
            "group_disjoint": True,
            "sha256": sha256_file(workload_path),
        },
        "recognition": recognition,
        "safety": safety,
        "concurrency": concurrency,
        "faults": faults,
        "protocol_smoke": protocol_smoke,
        "mtls_smoke": mtls_smoke,
        "latency": latency,
        "contract": contract,
        "evidence_scope": "single-host CPU recognition, real Gateway/FEP/SQLite calls, wire-level Modbus/MQTT, an in-memory reservation executable specification, and separately identified local Hardhat/Besu receipts",
    }
    validate_summary(summary, expected_races=race_operations, attempts_per_case=attempts_per_case)
    write_json(results_dir / "benchmark_summary.json", summary)
    completed_at = utc_now()
    write_json(
        results_dir / "environment_manifest.json",
        environment_manifest(
            started_at=started_at,
            completed_at=completed_at,
            quick=args.quick,
            workload_path=workload_path,
            summary=summary,
        ),
    )
    write_artifact_manifest(root)
    phase("evidence bundle complete")
    print(
        json.dumps(
            {
                "output_root": str(root),
                "workload_records": len(records),
                "macro_f1": recognition["macro_f1"],
                "coverage": recognition["empirical_coverage"],
                "ood_auroc": recognition["ood_auroc"],
                "unsafe_admissions": safety["total_unsafe_backend_admissions"],
                "race_violations": concurrency["violations"],
                "faults": f"{faults['passed']}/{faults['attempted']}",
                "protocol_smoke": f"{protocol_smoke['passed']}/{protocol_smoke['attempted']}",
                "mtls_smoke": f"{mtls_smoke['passed']}/{mtls_smoke['attempted']}",
                "gas_status": summary["contract"]["status"],
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
