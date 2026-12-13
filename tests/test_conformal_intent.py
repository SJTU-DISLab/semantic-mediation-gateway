from __future__ import annotations

from intent_gateway.intent import LogisticMondrianConformal, RuleIntentRecognizer, tokenize_subject
from intent_gateway.models import (
    COMMAND_EXECUTION,
    DATA_UPLOAD,
    DEVICE_ADMISSION,
    SECURITY_ALERT,
    SERVICE_ACCESS,
    ObservedRequest,
)
from intent_gateway.protocol import OperationEnvelope, ProtocolObservation, identifier_hash


LABEL_PATHS = {
    DEVICE_ADMISSION: "/admission/register",
    SERVICE_ACCESS: "/service/read",
    DATA_UPLOAD: "/telemetry/upload",
    COMMAND_EXECUTION: "/plc/write",
    SECURITY_ALERT: "/security/alert",
}


def request(label: str, path: str, index: int) -> ObservedRequest:
    return ObservedRequest(
        request_id=f"{label}-{index}",
        timestamp=float(index),
        src_ip="192.0.2.1",
        dst_ip="192.0.2.2",
        method="POST",
        path=path,
        protocol="HTTP/1.1",
        headers={},
        body={"semantic_kind": label.lower(), "resource_family": path.split("/")[1]},
        raw="",
        expected_intent=label,
    )


def protocol_envelope(protocol: str, function: str, resource: str, payload=None) -> OperationEnvelope:
    return OperationEnvelope(
        principal_hash=identifier_hash("device-a"),
        device_epoch=1,
        monotonic_counter=1,
        protocol=protocol,
        service_scope="service",
        resource_scope=resource,
        function=function,
        payload=payload or {},
    )


def test_class_balanced_logistic_mondrian_returns_singletons_and_rejects_novel_tokens():
    training = []
    calibration = []
    for label, path in LABEL_PATHS.items():
        training.extend(request(label, path, index) for index in range(20))
        calibration.extend(request(label, path, 100 + index) for index in range(10))
    model = LogisticMondrianConformal(alpha=0.05, epochs=300).fit(training).calibrate(calibration)

    for label, path in LABEL_PATHS.items():
        assessment = model.assess(request(label, path, 999))
        assert assessment.candidates == (label,)
        assert assessment.calibration_version == "mondrian-split-v1"

    ood = model.assess(request("UNKNOWN", "/never/seen/protocol", 1000))
    assert ood.candidates == ()
    assert ood.label == "UNKNOWN"
    assert ood.ood_score > 0


def test_protocol_rules_cover_planned_modbus_and_mqtt_semantics():
    recognizer = RuleIntentRecognizer()
    cases = [
        (protocol_envelope("modbus/tcp", "FC01", "plc/a/coils"), SERVICE_ACCESS),
        (protocol_envelope("modbus/tcp", "FC16", "plc/a/registers"), COMMAND_EXECUTION),
        (protocol_envelope("mqtt", "CONNECT", "admission/device-a"), DEVICE_ADMISSION),
        (protocol_envelope("mqtt", "PUBLISH", "telemetry/device-a/temp"), DATA_UPLOAD),
        (protocol_envelope("mqtt", "PUBLISH", "maintenance/device-a/command"), COMMAND_EXECUTION),
        (protocol_envelope("mqtt", "PUBLISH", "security/device-a/alert"), SECURITY_ALERT),
    ]

    for item, expected in cases:
        assert recognizer.assess(item).candidates == (expected,)

    assert recognizer.assess(protocol_envelope("mqtt", "PUBLISH", "unregistered/topic")).candidates == ()


def test_protocol_observation_excludes_service_risk_and_expected_label_fields():
    item = protocol_envelope(
        "mqtt",
        "PUBLISH",
        "maintenance/device-a/command",
        {
            "topic": "maintenance/device-a/command",
            "payload_schema": "maintenance-command-v1",
            "command": "stop",
            "risk_tier": "high",
            "expected_intent": COMMAND_EXECUTION,
        },
    )
    changed = OperationEnvelope(
        principal_hash=item.principal_hash,
        device_epoch=item.device_epoch,
        monotonic_counter=item.monotonic_counter,
        protocol=item.protocol,
        service_scope="label-leak-changed",
        resource_scope=item.resource_scope,
        function=item.function,
        payload={**dict(item.payload), "risk_tier": "low", "expected_intent": DATA_UPLOAD},
    )

    assert ProtocolObservation.from_envelope(item) == ProtocolObservation.from_envelope(changed)
    tokens = tokenize_subject(item)
    assert "service_scope" not in tokens
    assert "risk_tier" not in tokens
    assert "expected_intent" not in tokens
