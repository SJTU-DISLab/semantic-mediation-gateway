from __future__ import annotations

import hashlib
import base64
import json
import time
from dataclasses import asdict, dataclass, field, is_dataclass, replace
from enum import Enum
from types import MappingProxyType
from typing import Any, Mapping, Sequence

from eth_abi import encode
from eth_utils import keccak


OPERATION_KEY_DOMAIN = "tii-intent-gateway/operation/v1"
REQUEST_HASH_DOMAIN = "tii-intent-gateway/request/v1"
ZERO_ADDRESS = "0x" + "00" * 20
EXECUTION_RECEIPT_TYPE = (
    "ExecutionReceipt(uint256 chainId,address verifyingContract,bytes32 operationKey,bytes32 requestHash,"
    "bytes32 scope,uint64 fence,bytes32 policyRoot,uint64 reservationBlock,bytes32 receiptHash)"
)
EXECUTION_RECEIPT_TYPEHASH = keccak(text=EXECUTION_RECEIPT_TYPE)
LABEL_BEARING_FIELDS = frozenset({"intent", "expected_intent", "label", "service_scope", "risk_tier"})


class RiskLevel(str, Enum):
    LOW = "LOW"
    HIGH = "HIGH"


class ReservationState(str, Enum):
    RESERVED = "RESERVED"
    UNCERTAIN = "UNCERTAIN"
    FINALIZED_SUCCESS = "FINALIZED_SUCCESS"
    FINALIZED_FAILURE = "FINALIZED_FAILURE"


class AdmissionState(str, Enum):
    ADMITTED_PENDING_FORWARD = "ADMITTED_PENDING_FORWARD"
    FORWARDED = "FORWARDED"
    RECEIPTED = "RECEIPTED"
    UNCERTAIN = "UNCERTAIN"


def _json_value(value: Any) -> Any:
    if isinstance(value, Enum):
        return value.value
    if is_dataclass(value):
        return _json_value(asdict(value))
    if isinstance(value, Mapping):
        return {str(key): _json_value(item) for key, item in sorted(value.items(), key=lambda pair: str(pair[0]))}
    if isinstance(value, (set, frozenset)):
        return sorted(_json_value(item) for item in value)
    if isinstance(value, (tuple, list)):
        return [_json_value(item) for item in value]
    if isinstance(value, bytes):
        return "0x" + value.hex()
    return value


def canonical_json(value: Any) -> str:
    """Serialize a signed object without relying on Python object ordering."""

    return json.dumps(_json_value(value), sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def sha256_hex(value: bytes | str) -> str:
    if isinstance(value, str):
        value = value.encode("utf-8")
    return "0x" + hashlib.sha256(value).hexdigest()


def identifier_hash(identifier: str) -> str:
    return sha256_hex(identifier.strip().lower())


def _bytes32(value: str) -> bytes:
    if value.startswith("0x") and len(value) == 66:
        return bytes.fromhex(value[2:])
    return hashlib.sha256(value.encode("utf-8")).digest()


@dataclass(frozen=True, slots=True)
class AuthenticatedContext:
    principal: str
    certificate_fingerprint: str
    channel: str
    issuer: str
    not_before: float
    not_after: float
    signature: str = ""

    @property
    def principal_hash(self) -> str:
        return identifier_hash(self.principal)

    def valid_at(self, now: float | None = None) -> bool:
        current = time.time() if now is None else float(now)
        return bool(self.principal and self.certificate_fingerprint and self.not_before <= current < self.not_after)

    def signing_payload(self) -> dict[str, Any]:
        return {
            "type": "AuthenticatedContext",
            "principal": self.principal,
            "certificate_fingerprint": self.certificate_fingerprint,
            "channel": self.channel,
            "issuer": self.issuer,
            "not_before": self.not_before,
            "not_after": self.not_after,
        }

    def with_signature(self, signature: str) -> "AuthenticatedContext":
        return replace(self, signature=signature)


@dataclass(frozen=True, slots=True)
class ProtocolObservation:
    """Pre-policy protocol evidence with no intent, service, or risk label."""

    protocol: str
    function: str
    resource: str = ""
    topic: str = ""
    payload_schema: str = ""
    payload_fields: tuple[str, ...] = ()
    payload_values: tuple[str, ...] = ()

    @classmethod
    def from_envelope(cls, envelope: "OperationEnvelope") -> "ProtocolObservation":
        payload = dict(envelope.payload)
        observed_resource = envelope.resource_scope
        if envelope.protocol.lower() in {"http", "https"}:
            # Credentials and raw body encodings are transport material, never
            # recognition features. Route rules use the actual method/path.
            observed_resource = str(payload.get("path", envelope.resource_scope))
            try:
                body = json.loads(base64.b64decode(payload.get("body_base64", "")))
                payload = body if isinstance(body, dict) else {}
            except (ValueError, TypeError):
                payload = {}
        for field_name in LABEL_BEARING_FIELDS:
            payload.pop(field_name, None)
        topic = str(payload.pop("topic", ""))
        schema = str(payload.pop("payload_schema", ""))
        return cls(
            protocol=envelope.protocol,
            function=envelope.function,
            resource=observed_resource,
            topic=topic,
            payload_schema=schema,
            payload_fields=tuple(sorted(str(key) for key in payload)),
            payload_values=tuple(sorted(str(value) for value in payload.values())),
        )


@dataclass(frozen=True, slots=True)
class OperationEnvelope:
    principal_hash: str
    device_epoch: int
    monotonic_counter: int
    protocol: str
    service_scope: str
    resource_scope: str
    function: str
    payload: Mapping[str, Any] = field(default_factory=dict)
    trace_id: str = ""
    domain: str = OPERATION_KEY_DOMAIN

    def __post_init__(self) -> None:
        if self.device_epoch < 0 or self.monotonic_counter < 0:
            raise ValueError("device epoch and monotonic counter must be non-negative")
        if not self.principal_hash or not self.protocol or not self.service_scope or not self.function:
            raise ValueError("principal hash, protocol, service scope, and function are required")
        # A shallow immutable copy prevents accidental mutation after hashing/signing.
        object.__setattr__(self, "payload", MappingProxyType(dict(self.payload)))

    @property
    def payload_hash(self) -> str:
        return sha256_hex(canonical_json(self.payload))

    @property
    def execution_scope(self) -> str:
        """Resource-level fencing scope; policy remains service-scoped."""

        return self.resource_scope or self.service_scope

    def operation_key(self) -> str:
        """Match keccak256(abi.encode(domain, principalHash, epoch, counter))."""

        encoded = encode(
            ["bytes32", "bytes32", "uint256", "uint256"],
            [_bytes32(self.domain), _bytes32(self.principal_hash), int(self.device_epoch), int(self.monotonic_counter)],
        )
        return "0x" + keccak(encoded).hex()

    def request_payload(self) -> dict[str, Any]:
        return {
            "domain": REQUEST_HASH_DOMAIN,
            "operation_key": self.operation_key(),
            "protocol": self.protocol.lower(),
            "service_scope": self.service_scope,
            "resource_scope": self.resource_scope,
            "function": self.function,
            "payload_hash": self.payload_hash,
        }

    def request_hash(self) -> str:
        return sha256_hex(canonical_json(self.request_payload()))

    def to_dict(self) -> dict[str, Any]:
        return {
            "principal_hash": self.principal_hash,
            "device_epoch": self.device_epoch,
            "monotonic_counter": self.monotonic_counter,
            "protocol": self.protocol,
            "service_scope": self.service_scope,
            "resource_scope": self.resource_scope,
            "function": self.function,
            "payload": dict(self.payload),
            "trace_id": self.trace_id,
            "domain": self.domain,
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "OperationEnvelope":
        return cls(
            principal_hash=str(value["principal_hash"]),
            device_epoch=int(value["device_epoch"]),
            monotonic_counter=int(value["monotonic_counter"]),
            protocol=str(value["protocol"]),
            service_scope=str(value["service_scope"]),
            resource_scope=str(value.get("resource_scope", value["service_scope"])),
            function=str(value["function"]),
            payload=dict(value.get("payload", {})),
            trace_id=str(value.get("trace_id", "")),
            domain=str(value.get("domain", OPERATION_KEY_DOMAIN)),
        )


@dataclass(frozen=True, slots=True)
class IntentAssessment:
    candidates: tuple[str, ...]
    scores: Mapping[str, float]
    ood_score: float
    model_version: str
    calibration_version: str
    source: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "candidates", tuple(sorted(set(self.candidates))))
        object.__setattr__(self, "scores", MappingProxyType({str(k): float(v) for k, v in self.scores.items()}))

    @property
    def label(self) -> str:
        if len(self.candidates) != 1:
            return "UNKNOWN"
        return self.candidates[0]

    @property
    def confidence(self) -> float:
        if not self.candidates:
            return 0.0
        return max(float(self.scores.get(label, 0.0)) for label in self.candidates)


@dataclass(frozen=True, slots=True)
class DecisionCertificate:
    operation_key: str
    request_hash: str
    candidates: tuple[str, ...]
    decision: str
    policy_root: str
    policy_proof: tuple[str, ...]
    expires_at: float
    gateway_id: str
    gateway_address: str
    signature: str = ""

    def signing_payload(self) -> dict[str, Any]:
        return {
            "type": "DecisionCertificate",
            "operation_key": self.operation_key,
            "request_hash": self.request_hash,
            "candidates": self.candidates,
            "decision": self.decision,
            "policy_root": self.policy_root,
            "policy_proof": self.policy_proof,
            "expires_at": self.expires_at,
            "gateway_id": self.gateway_id,
            "gateway_address": self.gateway_address.lower(),
        }

    def with_signature(self, signature: str) -> "DecisionCertificate":
        return replace(self, signature=signature)


@dataclass(frozen=True, slots=True)
class Capability:
    operation_key: str
    request_hash: str
    scope: str
    fence: int
    policy_root: str
    expires_at: float
    reservation_block: int
    owner: str
    gateway_address: str
    signature: str = ""

    def signing_payload(self) -> dict[str, Any]:
        return {
            "type": "Capability",
            "operation_key": self.operation_key,
            "request_hash": self.request_hash,
            "scope": self.scope,
            "fence": self.fence,
            "policy_root": self.policy_root,
            "expires_at": self.expires_at,
            "reservation_block": self.reservation_block,
            "owner": self.owner,
            "gateway_address": self.gateway_address.lower(),
        }

    def with_signature(self, signature: str) -> "Capability":
        return replace(self, signature=signature)

    def to_dict(self) -> dict[str, Any]:
        return {**self.signing_payload(), "signature": self.signature}

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "Capability":
        return cls(
            operation_key=str(value["operation_key"]),
            request_hash=str(value["request_hash"]),
            scope=str(value["scope"]),
            fence=int(value["fence"]),
            policy_root=str(value["policy_root"]),
            expires_at=float(value["expires_at"]),
            reservation_block=int(value["reservation_block"]),
            owner=str(value["owner"]),
            gateway_address=str(value["gateway_address"]),
            signature=str(value.get("signature", "")),
        )


@dataclass(frozen=True, slots=True)
class ExecutionReceipt:
    operation_key: str
    fence: int
    request_hash: str
    scope: str
    admission_status: str
    backend_status: str
    response_hash: str
    timestamp: float
    fep_address: str
    chain_id: int = 0
    verifying_contract: str = ZERO_ADDRESS
    policy_root: str = ""
    reservation_block: int = 0
    receipt_hash: str = ""
    signature: str = ""

    def content_payload(self) -> dict[str, Any]:
        return {
            "type": "ExecutionReceiptContent",
            "operation_key": self.operation_key,
            "fence": self.fence,
            "request_hash": self.request_hash,
            "scope": self.scope,
            "admission_status": self.admission_status,
            "backend_status": self.backend_status,
            "response_hash": self.response_hash,
            "timestamp": self.timestamp,
            "fep_address": self.fep_address.lower(),
        }

    def computed_receipt_hash(self) -> str:
        return "0x" + keccak(text=canonical_json(self.content_payload())).hex()

    def contract_payload_hash(self) -> bytes:
        receipt_hash = self.receipt_hash or self.computed_receipt_hash()
        return keccak(
            encode(
                [
                    "bytes32",
                    "uint256",
                    "address",
                    "bytes32",
                    "bytes32",
                    "bytes32",
                    "uint64",
                    "bytes32",
                    "uint64",
                    "bytes32",
                ],
                [
                    EXECUTION_RECEIPT_TYPEHASH,
                    int(self.chain_id),
                    self.verifying_contract,
                    _bytes32(self.operation_key),
                    _bytes32(self.request_hash),
                    _bytes32(self.scope),
                    int(self.fence),
                    _bytes32(self.policy_root),
                    int(self.reservation_block),
                    _bytes32(receipt_hash),
                ],
            )
        )

    def signing_payload(self) -> dict[str, Any]:
        """Return the complete auditable payload; signatures use ``contract_payload_hash``."""

        return {
            **self.content_payload(),
            "chain_id": self.chain_id,
            "verifying_contract": self.verifying_contract.lower(),
            "policy_root": self.policy_root,
            "reservation_block": self.reservation_block,
            "receipt_hash": self.receipt_hash,
        }

    def with_receipt_hash(self) -> "ExecutionReceipt":
        return replace(self, receipt_hash=self.computed_receipt_hash())

    def with_signature(self, signature: str) -> "ExecutionReceipt":
        return replace(self, signature=signature)

    def to_dict(self) -> dict[str, Any]:
        return {**self.signing_payload(), "signature": self.signature}

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "ExecutionReceipt":
        return cls(
            operation_key=str(value["operation_key"]),
            fence=int(value["fence"]),
            request_hash=str(value["request_hash"]),
            scope=str(value["scope"]),
            admission_status=str(value["admission_status"]),
            backend_status=str(value["backend_status"]),
            response_hash=str(value["response_hash"]),
            timestamp=float(value["timestamp"]),
            fep_address=str(value["fep_address"]),
            chain_id=int(value.get("chain_id", 0)),
            verifying_contract=str(value.get("verifying_contract", ZERO_ADDRESS)),
            policy_root=str(value.get("policy_root", "")),
            reservation_block=int(value.get("reservation_block", 0)),
            receipt_hash=str(value.get("receipt_hash", "")),
            signature=str(value.get("signature", "")),
        )


@dataclass(frozen=True, slots=True)
class Reservation:
    operation_key: str
    request_hash: str
    owner: str
    fence: int
    lease_expires_at: float
    state: ReservationState
    block_number: int
    receipt: ExecutionReceipt | None = None
    scope: str = ""
    policy_root: str = ""
    terminal_hash: str = ""


def candidates_tuple(values: Sequence[str]) -> tuple[str, ...]:
    return tuple(sorted(set(str(value) for value in values)))
