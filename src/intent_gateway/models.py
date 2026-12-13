from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


UNKNOWN_INTENT = "UNKNOWN"
DEVICE_ADMISSION = "DEVICE_ADMISSION"
SERVICE_ACCESS = "SERVICE_ACCESS"
COMMAND_EXECUTION = "COMMAND_EXECUTION"
DATA_UPLOAD = "DATA_UPLOAD"
SECURITY_ALERT = "SECURITY_ALERT"
AUTH_CHECK = "AUTH_CHECK"
WRITE_DIGEST = "WRITE_DIGEST"
INTEGRITY_QUERY = "INTEGRITY_QUERY"
ASSET_TRANSFER = "ASSET_TRANSFER"

INTENT_LABELS = [
    DEVICE_ADMISSION,
    SERVICE_ACCESS,
    COMMAND_EXECUTION,
    DATA_UPLOAD,
    SECURITY_ALERT,
    AUTH_CHECK,
    WRITE_DIGEST,
    INTEGRITY_QUERY,
    ASSET_TRANSFER,
    UNKNOWN_INTENT,
]

INTENT_TO_SERVICE = {
    DEVICE_ADMISSION: "device-admission",
    SERVICE_ACCESS: "service-access",
    COMMAND_EXECUTION: "command-execution",
    DATA_UPLOAD: "data-upload",
    SECURITY_ALERT: "security-alert",
    AUTH_CHECK: "device-access",
    WRITE_DIGEST: "data-anchor",
    INTEGRITY_QUERY: "integrity-query",
    ASSET_TRANSFER: "asset-transfer",
    UNKNOWN_INTENT: "audit",
}


@dataclass(slots=True)
class ObservedRequest:
    request_id: str
    timestamp: float
    src_ip: str
    dst_ip: str
    method: str
    path: str
    protocol: str
    headers: dict[str, str]
    body: dict[str, Any]
    raw: str
    encrypted: bool = False
    scenario: str = ""
    expected_intent: str = UNKNOWN_INTENT
    expected_allowed: bool = True
    attack: str = "normal"
    duplicate_of: str | None = None
    observation_mode: str = "inline_plaintext"
    authenticated_device_id: str = ""
    authenticated_service_id: str = ""
    authenticated_network_binding: str = ""
    authenticated_nonce: str = ""
    authenticated_session_epoch: int = 0
    request_counter: int = 0

    @property
    def device_address(self) -> str:
        value = self.body.get("device_address") or self.headers.get("X-Device-Address")
        return str(value or "0x0000000000000000000000000000000000000000")

    @property
    def device_id(self) -> str:
        return str(self.body.get("device_id") or self.headers.get("X-Device-Id") or self.device_address)

    @property
    def authenticated_identity(self) -> str:
        """Identity supplied by the trusted transport or edge attachment context."""

        return self.authenticated_device_id.strip()

    @property
    def service_id(self) -> str:
        return str(
            self.authenticated_service_id
            or self.body.get("service_id")
            or self.headers.get("X-Service-Id")
            or INTENT_TO_SERVICE.get(self.expected_intent, "unknown")
        )

    @property
    def claimed_service_id(self) -> str:
        return str(
            self.body.get("service_id")
            or self.headers.get("X-Service-Id")
            or INTENT_TO_SERVICE.get(self.expected_intent, "unknown")
        )

    @property
    def trust_level(self) -> int:
        return int(self.body.get("trust_level") or self.body.get("auth_level") or 0)

    @property
    def policy_version(self) -> int:
        return int(self.body.get("policy_version") or 1)

    @property
    def session_epoch(self) -> int:
        return int(self.authenticated_session_epoch or self.body.get("session_epoch") or 1)

    @property
    def network_binding(self) -> str:
        return str(
            self.authenticated_network_binding
            or self.body.get("network_binding")
            or self.headers.get("X-Network-Binding")
            or ""
        )

    @property
    def nonce(self) -> str:
        return str(self.authenticated_nonce or self.body.get("nonce") or "")

    @property
    def body_text(self) -> str:
        return " ".join(f"{key}:{value}" for key, value in sorted(self.body.items()))


@dataclass(slots=True)
class IntentPrediction:
    label: str
    confidence: float
    source: str
    candidates: dict[str, float] = field(default_factory=dict)


@dataclass(slots=True)
class PolicyDecision:
    allowed: bool
    reason: str
    service: str
    required_level: int
    device_level: int
    policy_version: int = 1


@dataclass(slots=True)
class ChainAction:
    action_type: str
    intent: str
    service: str
    device_address: str
    digest: str
    uri: str
    required_level: int
    idempotency_key: str
    request_id: str
    privacy_mode: str = "hash_anchor"
    exposed_fields: int = 0
    device_id: str = ""
    service_id: str = ""
    policy_version: int = 1
    request_hash: str = ""


@dataclass(slots=True)
class GatewayReceipt:
    request_id: str
    approach: str
    intent: str
    predicted_intent: str
    allowed: bool
    submitted: bool
    duplicate: bool
    gas_used: int
    parser_ms: float
    classifier_ms: float
    policy_ms: float
    tx_ms: float
    e2e_ms: float
    attack: str
    privacy_mode: str
    exposed_fields: int
    revoked: bool = False
    legitimate: bool = True


@dataclass(frozen=True, slots=True)
class DeviceIdentity:
    device_id: str
    credential_hash: str
    network_binding: str
    trust_level: int
    device_type: str
    firmware_version: str
    revoked: bool = False
    revocation_epoch: int = 0


@dataclass(frozen=True, slots=True)
class ServicePolicy:
    service_id: str
    required_trust_level: int
    allowed_intents: frozenset[str]
    policy_version: int = 1
    active: bool = True


@dataclass(frozen=True, slots=True)
class AccessDecision:
    allowed: bool
    reason: str
    device_id: str
    service_id: str
    intent: str
    trust_level: int
    required_trust_level: int
    policy_version: int


@dataclass(frozen=True, slots=True)
class SecurityEvent:
    event_id: str
    device_id: str
    service_id: str
    alert_type: str
    evidence_hash: str
    severity: int
