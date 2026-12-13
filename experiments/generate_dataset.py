from __future__ import annotations

import argparse
import hashlib
import json
import random
from pathlib import Path

HARDHAT_DEVICES = [
    "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
    "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC",
    "0x90F79bf6EB2c4f870365E785982E1f101E93b906",
    "0x15d34AAf54267DB7D7c367839AAf71A00a2C6A65",
    "0x9965507D1a55bcC2695C58ba16FB37d819B0A4dc",
]

UNKNOWN_DEVICE = "0x000000000000000000000000000000000000dEaD"

DEVICE_PROFILES = [
    {
        "device_id": "camera-line-a-01",
        "device_address": HARDHAT_DEVICES[0],
        "device_type": "vision-camera",
        "firmware_version": "3.2.1",
        "network_binding": "cell-a/port-11",
        "trust_level": 3,
        "services": ["admission-api", "quality-image-store", "plc-command", "security-monitor"],
    },
    {
        "device_id": "sensor-line-a-07",
        "device_address": HARDHAT_DEVICES[1],
        "device_type": "vibration-sensor",
        "firmware_version": "2.8.4",
        "network_binding": "cell-a/port-21",
        "trust_level": 2,
        "services": ["admission-api", "telemetry-store", "quality-image-store", "security-monitor"],
    },
    {
        "device_id": "meter-line-b-03",
        "device_address": HARDHAT_DEVICES[2],
        "device_type": "energy-meter",
        "firmware_version": "1.9.0",
        "network_binding": "cell-b/port-09",
        "trust_level": 1,
        "services": ["admission-api", "telemetry-store"],
    },
    {
        "device_id": "legacy-hmi-02",
        "device_address": HARDHAT_DEVICES[3],
        "device_type": "legacy-hmi",
        "firmware_version": "1.1.5",
        "network_binding": "cell-b/port-17",
        "trust_level": 1,
        "services": ["admission-api"],
    },
    {
        "device_id": "sensor-line-a-revoked",
        "device_address": HARDHAT_DEVICES[4],
        "device_type": "vibration-sensor",
        "firmware_version": "2.7.9",
        "network_binding": "cell-a/port-22",
        "trust_level": 2,
        "services": ["admission-api", "telemetry-store", "quality-image-store", "security-monitor"],
        "revoked": True,
        "revocation_epoch": 2,
    },
]

ACTIVE_DEVICE_PROFILES = [profile for profile in DEVICE_PROFILES if not profile.get("revoked", False)]
REVOKED_DEVICE_PROFILE = next(profile for profile in DEVICE_PROFILES if profile.get("revoked", False))

SERVICE_POLICIES = {
    "admission-api": {"required_trust_level": 1, "policy_version": 1},
    "telemetry-store": {"required_trust_level": 1, "policy_version": 1},
    "quality-image-store": {"required_trust_level": 2, "policy_version": 1},
    "plc-command": {"required_trust_level": 3, "policy_version": 1},
    "security-monitor": {"required_trust_level": 1, "policy_version": 1},
}

SCENARIOS = [
    {
        "scenario": "device_admission",
        "label": "DEVICE_ADMISSION",
        "method": "POST",
        "paths": ["/api/zt/device/register", "/api/v2/zt/device/register", "/api/zt/device/admit"],
        "service_id": "admission-api",
    },
    {
        "scenario": "service_access",
        "label": "SERVICE_ACCESS",
        "method": "POST",
        "paths": ["/api/zt/service/access", "/api/v2/zt/service/access"],
        "service_id": "telemetry-store",
    },
    {
        "scenario": "command_execution",
        "label": "COMMAND_EXECUTION",
        "method": "POST",
        "paths": ["/api/zt/command/execute", "/api/v2/zt/command/run"],
        "service_id": "plc-command",
    },
    {
        "scenario": "data_upload",
        "label": "DATA_UPLOAD",
        "method": "POST",
        "paths": ["/api/zt/data/upload", "/api/v2/zt/data/upload"],
        "service_id": "quality-image-store",
    },
    {
        "scenario": "security_alert",
        "label": "SECURITY_ALERT",
        "method": "POST",
        "paths": ["/api/zt/security/alert", "/api/v2/zt/security/scan"],
        "service_id": "security-monitor",
    },
]

OOD_SCENARIOS = [
    {
        "scenario": "vendor_maintenance",
        "label": "UNKNOWN",
        "method": "PATCH",
        "paths": ["/legacy/v7/task/apply", "/vendor/control/opaque"],
        "service_id": "maintenance-console",
    },
    {
        "scenario": "diagnostic_export",
        "label": "UNKNOWN",
        "method": "POST",
        "paths": ["/legacy/diag/bundle", "/vendor/v3/job/submit"],
        "service_id": "diagnostic-store",
    },
]


def stable_hash(value: str) -> str:
    return "0x" + hashlib.sha256(value.encode("utf-8")).hexdigest()


def build_raw_request(method: str, path: str, body: dict[str, object], encrypted: bool) -> str:
    if encrypted:
        # This is a cooperative, authenticated metadata export from a TLS
        # terminator or sidecar. It is not passive inspection of TLS payloads.
        metadata_body = {
            "device_id": body["device_id"],
            "device_address": body["device_address"],
            "service_id": body["service_id"],
            "policy_version": body["policy_version"],
            "session_epoch": body["session_epoch"],
            "nonce": body["nonce"],
            "network_binding": body["network_binding"],
        }
        body_json = json.dumps(metadata_body, sort_keys=True)
        return "\n".join(
            [
                f"{method} /encrypted/zt-session HTTP/1.1",
                "Host: industrial-edge.local",
                "Content-Type: application/json",
                "X-TLS-SNI: industrial-edge.local",
                f"X-Device-Id: {body['device_id']}",
                f"X-Service-Id: {body['service_id']}",
                "X-Observation-Mode: cooperative-tls-export",
                "",
                body_json,
            ]
        )

    body_json = json.dumps(body, sort_keys=True)
    return "\n".join(
        [
            f"{method} {path} HTTP/1.1",
            "Host: industrial-edge.local",
            "Content-Type: application/json",
            f"X-Device-Id: {body['device_id']}",
            f"X-Service-Id: {body['service_id']}",
            f"X-Device-Address: {body['device_address']}",
            "",
            body_json,
        ]
    )


def choose_attack(rng: random.Random) -> str:
    roll = rng.random()
    if roll < 0.08:
        return "impersonation"
    if roll < 0.16:
        return "unauthorized"
    if roll < 0.24:
        return "revoked_device"
    if roll < 0.31:
        return "privilege_escalation"
    if roll < 0.38:
        return "scan_burst"
    return "normal"


def make_record(index: int, rng: random.Random, previous: list[dict[str, object]]) -> dict[str, object]:
    if previous and rng.random() < 0.08:
        base = rng.choice(previous)
        replay = dict(base)
        replay["request_id"] = f"req-{index:05d}"
        replay["timestamp"] = 1_700_000_000.0 + index * 0.05
        replay["attack"] = "replay"
        replay["duplicate_of"] = base["request_id"]
        replay["expected_allowed"] = False
        return replay

    is_ood = rng.random() < 0.10
    scenario = rng.choice(OOD_SCENARIOS if is_ood else SCENARIOS)
    encrypted = rng.random() < 0.22
    attack = "ood" if is_ood else choose_attack(rng)
    authenticated_profile = rng.choice(ACTIVE_DEVICE_PROFILES)
    profile = authenticated_profile
    service_id = scenario["service_id"]

    if scenario["label"] == "SERVICE_ACCESS":
        service_id = rng.choice(["telemetry-store", "quality-image-store"])
    if attack == "unauthorized":
        service_id = "plc-command"
        authenticated_profile = rng.choice([ACTIVE_DEVICE_PROFILES[2], ACTIVE_DEVICE_PROFILES[3]])
        profile = authenticated_profile
    elif attack == "impersonation":
        authenticated_profile = rng.choice([ACTIVE_DEVICE_PROFILES[2], ACTIVE_DEVICE_PROFILES[3]])
        profile = dict(ACTIVE_DEVICE_PROFILES[0])
    elif attack == "revoked_device":
        profile = dict(REVOKED_DEVICE_PROFILE)
        authenticated_profile = profile
    elif attack == "privilege_escalation":
        service_id = "plc-command"
        authenticated_profile = rng.choice([ACTIVE_DEVICE_PROFILES[1], ACTIVE_DEVICE_PROFILES[2]])
        profile = authenticated_profile
    elif attack == "scan_burst":
        scenario = {
            "scenario": "security_alert",
            "label": "SECURITY_ALERT",
            "method": "POST",
            "paths": ["/api/zt/security/alert", "/api/v2/zt/security/scan"],
            "service_id": "security-monitor",
        }
        service_id = "security-monitor"

    policy = SERVICE_POLICIES.get(service_id, {"required_trust_level": 1, "policy_version": 1})
    requested_trust = int(profile["trust_level"])
    if attack == "privilege_escalation":
        requested_trust = max(requested_trust + 1, policy["required_trust_level"])

    body = {
        "device_id": profile["device_id"],
        "device_address": profile["device_address"],
        "device_type": profile["device_type"],
        "firmware_version": profile["firmware_version"],
        "credential_hash": stable_hash(f"{profile['device_id']}:{profile['firmware_version']}"),
        "network_binding": profile["network_binding"],
        "service_id": service_id,
        "trust_level": requested_trust,
        "required_trust_level": policy["required_trust_level"],
        "policy_version": policy["policy_version"],
        "session_epoch": 1 if attack == "revoked_device" else 3,
        "nonce": f"n-{index}-{rng.randint(1000, 9999)}",
    }

    if scenario["label"] == "COMMAND_EXECUTION":
        body.update({"command": rng.choice(["start_motor", "change_speed", "open_valve"])})
    elif scenario["label"] == "DATA_UPLOAD":
        body.update({"payload_digest": stable_hash(f"image-{index}"), "payload_uri": f"offchain://image/{index}"})
    elif scenario["label"] == "SECURITY_ALERT":
        body.update({"alert_type": "scan_burst", "severity": 4, "evidence_hash": stable_hash(f"scan-{index}")})
    elif scenario["label"] == "DEVICE_ADMISSION":
        body.update({"admission_reason": "periodic_attestation"})
    elif scenario["label"] == "UNKNOWN":
        body.update({"operation": "vendor_defined", "opaque_code": f"op-{index % 7}"})
    else:
        body.update({"resource": f"telemetry/{rng.randint(1, 6)}"})

    expected_allowed = (
        attack == "normal"
        and service_id in profile["services"]
        and int(profile["trust_level"]) >= int(policy["required_trust_level"])
    )
    if scenario["label"] == "SECURITY_ALERT" and attack in {"normal", "scan_burst"}:
        expected_allowed = service_id in profile["services"]

    record = {
        "request_id": f"req-{index:05d}",
        "timestamp": 1_700_000_000.0 + index * 0.05,
        "src_ip": f"192.168.1.{rng.randint(2, 200)}",
        "dst_ip": "10.0.0.10",
        "scenario": scenario["scenario"],
        "label": scenario["label"],
        "attack": attack,
        "encrypted": encrypted,
        "observation_mode": "cooperative_tls_export" if encrypted else "inline_plaintext",
        "device_id": profile["device_id"],
        "service_id": service_id,
        "authenticated_device_id": authenticated_profile["device_id"],
        "authenticated_service_id": service_id,
        "authenticated_network_binding": authenticated_profile["network_binding"],
        "authenticated_nonce": body["nonce"],
        "authenticated_session_epoch": body["session_epoch"],
        "request_counter": index + 1,
        "expected_allowed": expected_allowed,
        "raw_request": build_raw_request(scenario["method"], rng.choice(scenario["paths"]), body, encrypted),
    }
    return record


def generate_dataset(out: Path, n: int, seed: int) -> None:
    rng = random.Random(seed)
    out.parent.mkdir(parents=True, exist_ok=True)
    records: list[dict[str, object]] = []
    with out.open("w", encoding="utf-8") as handle:
        for index in range(n):
            record = make_record(index, rng, records)
            records.append(record)
            handle.write(json.dumps(record, sort_keys=True) + "\n")


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate the synthetic zero-trust TG-Intent dataset.")
    parser.add_argument("--out", default="data/raw/tg_intent.jsonl")
    parser.add_argument("--n", type=int, default=160)
    parser.add_argument("--seed", type=int, default=7)
    args = parser.parse_args()
    generate_dataset(Path(args.out), args.n, args.seed)
    print(f"wrote {args.n} records to {args.out}")


if __name__ == "__main__":
    main()
