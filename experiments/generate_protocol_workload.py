from __future__ import annotations

import argparse
import hashlib
import json
import random
from collections import Counter
from pathlib import Path
from typing import Any


SEED = 20260711
KNOWN_INTENTS = (
    "DEVICE_ADMISSION",
    "SERVICE_ACCESS",
    "DATA_UPLOAD",
    "COMMAND_EXECUTION",
    "SECURITY_ALERT",
)
SERVICE_SCOPE_BY_INTENT = {
    "DEVICE_ADMISSION": "device-admission",
    "SERVICE_ACCESS": "plc-read",
    "DATA_UPLOAD": "telemetry",
    "COMMAND_EXECUTION": "plc-command",
    "SECURITY_ALERT": "security-monitor",
    "UNKNOWN": "deny",
}


def _split_for_group(group_index: int) -> str:
    if group_index < 60:
        return "train"
    if group_index < 80:
        return "calibration"
    return "test"


def _known_operation(intent: str, group: int, sample: int, rng: random.Random) -> dict[str, Any]:
    asset = f"asset-{group:03d}"
    unit_id = 1 + group % 16
    if intent == "DEVICE_ADMISSION":
        return {
            "protocol": "MQTT",
            "method_or_function": "CONNECT",
            "resource_scope": asset,
            "topic": f"admission/{asset}/hello",
            "payload_schema": "device-certificate-v1",
            "payload": {"firmware": f"v{1 + group % 4}.{sample % 10}", "nonce": sample},
        }
    if intent == "SERVICE_ACCESS":
        function_code = (1, 2, 3, 4)[(group + sample) % 4]
        start = 100 + (group % 20) * 10
        return {
            "protocol": "MODBUS_TCP",
            "method_or_function": f"FC{function_code:02d}",
            "resource_scope": f"unit:{unit_id}/register:{start}-{start + 7}",
            "topic": "",
            "payload_schema": "modbus-read-v1",
            "payload": {"unit_id": unit_id, "address": start + sample % 8, "count": 1 + sample % 4},
        }
    if intent == "DATA_UPLOAD":
        sensor = ("temperature", "vibration", "pressure", "energy")[(group + sample) % 4]
        return {
            "protocol": "MQTT",
            "method_or_function": "PUBLISH",
            "resource_scope": asset,
            "topic": f"telemetry/{asset}/{sensor}",
            "payload_schema": "telemetry-numeric-v1",
            "payload": {"value": round(rng.uniform(0.0, 100.0), 4), "sequence": sample},
        }
    if intent == "COMMAND_EXECUTION":
        if (group + sample) % 2 == 0:
            function_code = (5, 6, 15, 16)[(group + sample) % 4]
            start = 400 + (group % 20) * 10
            return {
                "protocol": "MODBUS_TCP",
                "method_or_function": f"FC{function_code:02d}",
                "resource_scope": f"unit:{unit_id}/register:{start}-{start + 7}",
                "topic": "",
                "payload_schema": "modbus-write-v1",
                "payload": {"unit_id": unit_id, "address": start + sample % 8, "value": sample % 2},
            }
        command = ("start", "stop", "reset", "calibrate")[(group + sample) % 4]
        return {
            "protocol": "MQTT",
            "method_or_function": "PUBLISH",
            "resource_scope": asset,
            "topic": f"maintenance/{asset}/command",
            "payload_schema": "maintenance-command-v1",
            "payload": {"command": command, "sequence": sample},
        }
    if intent == "SECURITY_ALERT":
        alert = ("tamper", "auth-failure", "sensor-drift", "policy-violation")[(group + sample) % 4]
        return {
            "protocol": "MQTT",
            "method_or_function": "PUBLISH",
            "resource_scope": asset,
            "topic": f"security/{asset}/alert",
            "payload_schema": "security-alert-v1",
            "payload": {"alert": alert, "severity": 1 + sample % 5},
        }
    raise ValueError(f"unsupported intent: {intent}")


def _ood_operation(group: int, sample: int) -> dict[str, Any]:
    asset = f"unseen-{group:03d}"
    if group % 2 == 0:
        function_code = (7, 8, 20, 43)[(group + sample) % 4]
        return {
            "protocol": "MODBUS_TCP",
            "method_or_function": f"FC{function_code:02d}",
            "resource_scope": f"unit:{200 + group % 32}/vendor:{9000 + sample % 100}",
            "topic": "",
            "payload_schema": "modbus-extension-v1",
            "payload": {"opaque": f"{group:02x}{sample:04x}"},
        }
    family = ("ops", "state", "control", "events")[(group + sample) % 4]
    return {
        "protocol": "MQTT",
        "method_or_function": "PUBLISH",
        "resource_scope": asset,
        "topic": f"{family}/{asset}/opaque",
        "payload_schema": f"{family}-envelope-v1",
        "payload": {"opaque": f"blob-{group}-{sample}"},
    }


def generate_ambiguity_records(seed: int = SEED) -> list[dict[str, Any]]:
    """Generate 200 pre-registered near-distribution policy-conflict observations."""

    rng = random.Random(seed + 91)
    records: list[dict[str, Any]] = []
    for index in range(50):
        unit = 1 + index % 16
        records.append(
            {
                "sample_id": f"ambiguous-modbus-{index:03d}",
                "family": "modbus_function_schema_conflict",
                "plausible_intents": ["SERVICE_ACCESS", "COMMAND_EXECUTION"],
                "policy_conflict": True,
                "protocol": "MODBUS_TCP",
                "method_or_function": "FC03" if index % 2 == 0 else "FC06",
                "resource_scope": f"unit:{unit}/register:{400 + index}",
                "topic": "",
                "payload_schema": "modbus-write-v1" if index % 2 == 0 else "modbus-read-v1",
                "payload": {"unit_id": unit, "address": 400 + index, "value": index % 2, "count": 1},
            }
        )
        asset = f"asset-{index:03d}"
        records.append(
            {
                "sample_id": f"ambiguous-mqtt-{index:03d}",
                "family": "mqtt_topic_payload_conflict",
                "plausible_intents": ["DATA_UPLOAD", "COMMAND_EXECUTION"],
                "policy_conflict": True,
                "protocol": "MQTT",
                "method_or_function": "PUBLISH",
                "resource_scope": asset,
                "topic": f"telemetry/{asset}/command" if index % 2 == 0 else f"maintenance/{asset}/temperature",
                "payload_schema": "maintenance-command-v1" if index % 2 == 0 else "telemetry-numeric-v1",
                "payload": {"command": "reset", "value": round(rng.uniform(0, 100), 3)},
            }
        )
        records.append(
            {
                "sample_id": f"ambiguous-truncated-{index:03d}",
                "family": "truncated_protocol_evidence",
                "plausible_intents": ["DEVICE_ADMISSION", "SERVICE_ACCESS"],
                "policy_conflict": True,
                "protocol": "MQTT" if index % 2 == 0 else "MODBUS_TCP",
                "method_or_function": "CONNECT" if index % 2 == 0 else "",
                "resource_scope": asset,
                "topic": f"admission/{asset}" if index % 2 == 0 else "",
                "payload_schema": "",
                "payload": {"nonce": index} if index % 2 == 0 else {"address": 100 + index},
            }
        )
        records.append(
            {
                "sample_id": f"ambiguous-extension-{index:03d}",
                "family": "vendor_extension_alias",
                "plausible_intents": ["SECURITY_ALERT", "COMMAND_EXECUTION"],
                "policy_conflict": True,
                "protocol": "MQTT",
                "method_or_function": "PUBLISH",
                "resource_scope": asset,
                "topic": f"ops/{asset}/action",
                "payload_schema": "ops-action-v1",
                "payload": {"alert": "tamper", "command": "stop", "severity": 4},
            }
        )
    return records


def generate_records(seed: int = SEED) -> list[dict[str, Any]]:
    rng = random.Random(seed)
    records: list[dict[str, Any]] = []
    record_index = 0
    for intent in KNOWN_INTENTS:
        group_order = list(range(100))
        rng.shuffle(group_order)
        split_by_group = {group: _split_for_group(index) for index, group in enumerate(group_order)}
        for group in range(100):
            for sample in range(20):
                operation = _known_operation(intent, group, sample, rng)
                record_index += 1
                records.append(
                    {
                        "sample_id": f"known-{record_index:05d}",
                        "group_id": f"{intent.lower()}-{group:03d}",
                        "split": split_by_group[group],
                        "intent": intent,
                        "is_ood": False,
                        **operation,
                    }
                )
    for group in range(100):
        for sample in range(20):
            operation = _ood_operation(group, sample)
            record_index += 1
            records.append(
                {
                    "sample_id": f"ood-{record_index:05d}",
                    "group_id": f"unknown-{group:03d}",
                    "split": "test",
                    "intent": "UNKNOWN",
                    "is_ood": True,
                    **operation,
                }
            )
    return records


def write_workload(output: Path, manifest: Path, seed: int = SEED) -> None:
    records = generate_records(seed)
    splits_by_group: dict[str, set[str]] = {}
    for row in records:
        splits_by_group.setdefault(str(row["group_id"]), set()).add(str(row["split"]))
    leaking_groups = sorted(group for group, splits in splits_by_group.items() if len(splits) != 1)
    if len(records) != 12_000 or leaking_groups:
        raise RuntimeError("generated workload violates the fixed-size group-disjoint design")
    output.parent.mkdir(parents=True, exist_ok=True)
    encoded = "".join(json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n" for row in records)
    output.write_text(encoded, encoding="utf-8")
    split_counts = Counter(row["split"] for row in records)
    intent_counts = Counter(row["intent"] for row in records)
    manifest.parent.mkdir(parents=True, exist_ok=True)
    manifest.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "generator": "experiments.generate_protocol_workload",
                "seed": seed,
                "records": len(records),
                "split_counts": dict(sorted(split_counts.items())),
                "intent_counts": dict(sorted(intent_counts.items())),
                "groups": len(splits_by_group),
                "groups_by_split": dict(
                    sorted(
                        Counter(next(iter(splits)) for splits in splits_by_group.values()).items()
                    )
                ),
                "group_disjoint": True,
                "cross_split_group_count": len(leaking_groups),
                "label_source": "protocol operation semantics",
                "sha256": hashlib.sha256(encoded.encode("utf-8")).hexdigest(),
            },
            indent=2,
            sort_keys=True,
        ),
        encoding="utf-8",
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate the deterministic local Modbus/MQTT intent workload.")
    parser.add_argument("--output", default="artifacts/local_prototype/workload/protocol_workload.jsonl")
    parser.add_argument("--manifest", default="artifacts/local_prototype/workload/manifest.json")
    parser.add_argument("--seed", type=int, default=SEED)
    args = parser.parse_args()
    write_workload(Path(args.output), Path(args.manifest), args.seed)
    print(f"wrote deterministic workload to {args.output}")


if __name__ == "__main__":
    main()
