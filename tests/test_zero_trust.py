from pathlib import Path

from experiments.generate_dataset import generate_dataset
from intent_gateway.idempotency import canonical_request_hash
from intent_gateway.intent import RuleIntentClassifier
from intent_gateway.models import IntentPrediction, ObservedRequest, ServicePolicy
from intent_gateway.parser import load_jsonl, parse_trace_record
from intent_gateway.policy import DeviceProfile, PolicyEngine


def make_zt_request(intent="COMMAND_EXECUTION", service_id="plc-command", trust_level=3, policy_version=1):
    return ObservedRequest(
        request_id="zt-1",
        timestamp=1.0,
        src_ip="192.168.1.20",
        dst_ip="10.0.0.10",
        method="POST",
        path="/api/zt/command/execute",
        protocol="HTTP/1.1",
        headers={"X-Device-Id": "camera-line-a-01", "X-Service-Id": service_id},
        body={
            "device_id": "camera-line-a-01",
            "device_address": "0x0000000000000000000000000000000000000001",
            "service_id": service_id,
            "trust_level": trust_level,
            "required_trust_level": 3,
            "policy_version": policy_version,
            "command": "start_motor",
        },
        raw="",
        expected_intent=intent,
        authenticated_device_id="camera-line-a-01",
        authenticated_service_id=service_id,
        authenticated_network_binding="cell-a/port-11",
        request_counter=1,
    )


def test_zero_trust_dataset_contains_security_attacks(tmp_path: Path):
    out = tmp_path / "tg_intent.jsonl"
    generate_dataset(out, 80, 7)
    records = load_jsonl(str(out))
    attacks = {record["attack"] for record in records}

    assert "replay" in attacks
    assert {"unauthorized", "revoked_device", "privilege_escalation"} & attacks
    assert all("service_id" in record for record in records)


def test_zero_trust_rule_classifier_matches_command_execution():
    prediction = RuleIntentClassifier(strict=True).predict(make_zt_request())
    assert prediction.label == "COMMAND_EXECUTION"


def test_zero_trust_policy_rejects_revoked_device():
    request = make_zt_request()
    request.attack = "revoked_device"
    policy = PolicyEngine(
        {
            "camera-line-a-01": DeviceProfile(
                level=3,
                services=frozenset(["plc-command"]),
                device_id="camera-line-a-01",
                revoked=True,
            )
        },
        {
            "plc-command": ServicePolicy(
                service_id="plc-command",
                required_trust_level=3,
                allowed_intents=frozenset(["COMMAND_EXECUTION"]),
                policy_version=1,
            )
        },
    )

    decision = policy.evaluate(request, IntentPrediction("COMMAND_EXECUTION", 1.0, "test"))

    assert not decision.allowed
    assert decision.reason == "device_revoked"


def test_attack_label_is_not_an_authorization_oracle():
    request = make_zt_request()
    request.attack = "revoked_device"
    policy = PolicyEngine(
        {
            "camera-line-a-01": DeviceProfile(
                level=3,
                services=frozenset(["plc-command"]),
                device_id="camera-line-a-01",
                network_binding="cell-a/port-11",
            )
        },
        {
            "plc-command": ServicePolicy(
                service_id="plc-command",
                required_trust_level=3,
                allowed_intents=frozenset(["COMMAND_EXECUTION"]),
                policy_version=1,
            )
        },
    )

    decision = policy.evaluate(request, IntentPrediction("COMMAND_EXECUTION", 1.0, "test"))

    assert decision.allowed


def test_authenticated_identity_must_match_claimed_identity():
    request = make_zt_request()
    request.authenticated_device_id = "meter-line-b-03"
    policy = PolicyEngine(
        {
            "meter-line-b-03": DeviceProfile(
                level=1,
                services=frozenset(["telemetry-store"]),
                device_id="meter-line-b-03",
                network_binding="cell-b/port-09",
            )
        }
    )

    decision = policy.evaluate(request, IntentPrediction("COMMAND_EXECUTION", 1.0, "test"))

    assert not decision.allowed
    assert decision.reason == "device_identity_claim_mismatch"


def test_policy_version_change_does_not_make_an_operation_fresh():
    request_v1 = make_zt_request(policy_version=1)
    request_v2 = make_zt_request(policy_version=2)
    prediction = IntentPrediction("COMMAND_EXECUTION", 1.0, "test")

    assert canonical_request_hash(request_v1, prediction) == canonical_request_hash(request_v2, prediction)


def test_distinct_exported_requests_do_not_collide(tmp_path: Path):
    out = tmp_path / "tg_intent.jsonl"
    generate_dataset(out, 200, 17)
    requests = [parse_trace_record(record) for record in load_jsonl(str(out))]
    exported = [request for request in requests if request.observation_mode == "cooperative_tls_export" and request.attack != "replay"]
    keys = [canonical_request_hash(request) for request in exported]

    assert len(keys) == len(set(keys))
