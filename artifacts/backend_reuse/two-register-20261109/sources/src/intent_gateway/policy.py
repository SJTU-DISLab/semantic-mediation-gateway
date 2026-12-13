from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Iterable

from .models import (
    COMMAND_EXECUTION,
    DATA_UPLOAD,
    DEVICE_ADMISSION,
    INTENT_TO_SERVICE,
    SECURITY_ALERT,
    SERVICE_ACCESS,
    UNKNOWN_INTENT,
    IntentPrediction,
    ObservedRequest,
    PolicyDecision,
    ServicePolicy,
)
from .crypto import EthereumSigner
from .protocol import AuthenticatedContext, IntentAssessment, OperationEnvelope, canonical_json


@dataclass(frozen=True)
class DeviceProfile:
    level: int
    services: frozenset[str]
    device_id: str = ""
    credential_hash: str = ""
    network_binding: str = ""
    revoked: bool = False
    revocation_epoch: int = 0


class PolicyEngine:
    def __init__(self, devices: dict[str, DeviceProfile], service_policies: dict[str, ServicePolicy] | None = None):
        self.devices = {key.lower(): value for key, value in devices.items()}
        self.service_policies = {key: value for key, value in (service_policies or {}).items()}

    def evaluate(self, request: ObservedRequest, prediction: IntentPrediction, enforce: bool = True) -> PolicyDecision:
        service = request.service_id if prediction.label in ZERO_TRUST_INTENTS else INTENT_TO_SERVICE.get(prediction.label, "audit")
        service_policy = self.service_policies.get(service)
        required_level = int(
            service_policy.required_trust_level if service_policy else self.default_required_level(prediction.label)
        )
        authenticated_id = request.authenticated_identity
        lookup_id = authenticated_id or request.device_id
        profile = self.devices.get(lookup_id.lower()) or self.devices.get(request.device_address.lower())
        policy_version = request.policy_version

        if prediction.label == UNKNOWN_INTENT:
            return PolicyDecision(False, "unknown_intent", service, required_level, profile.level if profile else 0, policy_version)

        if not enforce:
            return PolicyDecision(True, "not_enforced", service, required_level, profile.level if profile else 0, policy_version)

        if prediction.label in ZERO_TRUST_INTENTS and not authenticated_id:
            return PolicyDecision(False, "missing_authenticated_context", service, required_level, 0, policy_version)
        if authenticated_id and request.device_id.lower() != authenticated_id.lower():
            return PolicyDecision(False, "device_identity_claim_mismatch", service, required_level, profile.level if profile else 0, policy_version)
        if request.authenticated_service_id and request.claimed_service_id != request.authenticated_service_id:
            return PolicyDecision(False, "service_identity_claim_mismatch", service, required_level, profile.level if profile else 0, policy_version)
        if profile is None:
            return PolicyDecision(False, "unknown_device", service, required_level, 0, policy_version)
        if profile.revoked:
            return PolicyDecision(False, "device_revoked", service, required_level, profile.level, policy_version)
        if profile.network_binding and request.network_binding and profile.network_binding != request.network_binding:
            return PolicyDecision(False, "network_binding_mismatch", service, required_level, profile.level, policy_version)
        if request.session_epoch <= profile.revocation_epoch:
            return PolicyDecision(False, "stale_session_epoch", service, required_level, profile.level, policy_version)
        if service_policy and not service_policy.active:
            return PolicyDecision(False, "service_policy_inactive", service, required_level, profile.level, policy_version)
        if service_policy and service_policy.policy_version != policy_version:
            return PolicyDecision(False, "stale_policy_version", service, required_level, profile.level, policy_version)
        if service_policy and prediction.label not in service_policy.allowed_intents:
            return PolicyDecision(False, "intent_not_allowed_for_service", service, required_level, profile.level, policy_version)
        if service == "plc-command" and prediction.confidence < 0.90:
            return PolicyDecision(False, "low_confidence_high_risk_intent", service, required_level, profile.level, policy_version)
        if service not in profile.services:
            return PolicyDecision(False, "service_not_authorized", service, required_level, profile.level, policy_version)
        if profile.level < required_level:
            return PolicyDecision(False, "insufficient_trust_level", service, required_level, profile.level, policy_version)
        return PolicyDecision(True, "allowed", service, required_level, profile.level, policy_version)

    @staticmethod
    def default_required_level(intent: str) -> int:
        return {
            "DEVICE_ADMISSION": 1,
            "SERVICE_ACCESS": 2,
            "COMMAND_EXECUTION": 3,
            "DATA_UPLOAD": 2,
            "SECURITY_ALERT": 1,
            "AUTH_CHECK": 1,
            "WRITE_DIGEST": 2,
            "INTEGRITY_QUERY": 1,
            "ASSET_TRANSFER": 3,
        }.get(intent, 1)


ZERO_TRUST_INTENTS = {DEVICE_ADMISSION, SERVICE_ACCESS, COMMAND_EXECUTION, DATA_UPLOAD, SECURITY_ALERT}


def _policy_leaf(service: ServicePolicy, intent: str) -> str:
    return "0x" + hashlib.sha256(
        canonical_json(
            {
                "service_id": service.service_id,
                "required_trust_level": service.required_trust_level,
                "intent": intent,
                "policy_version": service.policy_version,
                "active": service.active,
            }
        ).encode("utf-8")
    ).hexdigest()


def _hash_pair(left: str, right: str) -> str:
    return "0x" + hashlib.sha256(bytes.fromhex(left[2:]) + bytes.fromhex(right[2:])).hexdigest()


def verify_policy_proof(leaf: str, proof: Iterable[str], root: str) -> bool:
    value = leaf
    for step in proof:
        side, sibling = step.split(":", 1)
        value = _hash_pair(sibling, value) if side == "L" else _hash_pair(value, sibling)
    return value == root


class SafeSetPolicyEngine:
    """Authorize an entire conformal candidate set, never only its top label."""

    def __init__(
        self,
        devices: dict[str, DeviceProfile],
        service_policies: dict[str, ServicePolicy],
        *,
        trusted_issuers: frozenset[str] | None = None,
        context_signer_addresses: frozenset[str] | None = None,
    ):
        self.devices = {key.lower(): value for key, value in devices.items()}
        self.service_policies = dict(service_policies)
        self.trusted_issuers = trusted_issuers
        self.context_signer_addresses = frozenset(address.lower() for address in (context_signer_addresses or ()))
        self._leaves: list[tuple[str, str, str]] = []
        for service_id, policy in sorted(self.service_policies.items()):
            for intent in sorted(policy.allowed_intents):
                self._leaves.append((service_id, intent, _policy_leaf(policy, intent)))
        self._leaf_index = {(service, intent): index for index, (service, intent, _) in enumerate(self._leaves)}
        self._levels = self._build_tree([leaf for _, _, leaf in self._leaves])
        self.policy_root = self._levels[-1][0] if self._levels else "0x" + "00" * 32

    @property
    def policy_version(self) -> int:
        versions = {policy.policy_version for policy in self.service_policies.values()}
        return max(versions, default=1)

    def evaluate_set(
        self,
        envelope: OperationEnvelope,
        assessment: IntentAssessment,
        context: AuthenticatedContext,
        high_risk: bool,
        *,
        now: float | None = None,
    ) -> PolicyDecision:
        service = envelope.service_scope
        policy = self.service_policies.get(service)
        profile = self.devices.get(context.principal.lower())
        required = policy.required_trust_level if policy else 0
        level = profile.level if profile else 0
        version = policy.policy_version if policy else self.policy_version

        if not context.valid_at(now):
            return PolicyDecision(False, "invalid_authenticated_context", service, required, level, version)
        if self.trusted_issuers is not None and context.issuer not in self.trusted_issuers:
            return PolicyDecision(False, "untrusted_context_issuer", service, required, level, version)
        if self.context_signer_addresses and not any(
            EthereumSigner.verify_payload(context, context.signature, address)
            for address in self.context_signer_addresses
        ):
            return PolicyDecision(False, "invalid_context_signature", service, required, level, version)
        if context.principal_hash.lower() != envelope.principal_hash.lower():
            return PolicyDecision(False, "principal_hash_mismatch", service, required, level, version)
        if not assessment.candidates:
            return PolicyDecision(False, "unknown_or_ood_intent", service, required, level, version)
        if high_risk and len(assessment.candidates) != 1:
            return PolicyDecision(False, "ambiguous_high_risk_intent", service, required, level, version)
        if profile is None:
            return PolicyDecision(False, "unknown_device", service, required, 0, version)
        if profile.revoked:
            return PolicyDecision(False, "device_revoked", service, required, level, version)
        if envelope.device_epoch <= profile.revocation_epoch:
            return PolicyDecision(False, "context_predates_revocation", service, required, level, version)
        if policy is None:
            return PolicyDecision(False, "unknown_service", service, required, level, version)
        if not policy.active:
            return PolicyDecision(False, "service_policy_inactive", service, required, level, version)
        if service not in profile.services:
            return PolicyDecision(False, "service_not_authorized", service, required, level, version)
        if profile.level < required:
            return PolicyDecision(False, "insufficient_trust_level", service, required, level, version)
        if any(candidate not in policy.allowed_intents for candidate in assessment.candidates):
            return PolicyDecision(False, "unsafe_candidate_set", service, required, level, version)
        return PolicyDecision(True, "allowed_safe_set", service, required, level, version)

    def policy_leaf(self, service: str, intent: str) -> str:
        index = self._leaf_index[(service, intent)]
        return self._leaves[index][2]

    def policy_proof(self, service: str, intent: str) -> tuple[str, ...]:
        index = self._leaf_index[(service, intent)]
        proof: list[str] = []
        for level in self._levels[:-1]:
            sibling_index = index - 1 if index % 2 else index + 1
            if sibling_index >= len(level):
                sibling_index = index
            proof.append(("L:" if sibling_index < index else "R:") + level[sibling_index])
            index //= 2
        return tuple(proof)

    def proof_for_candidates(self, service: str, candidates: Iterable[str]) -> tuple[str, ...]:
        # Prefix each independent proof so a certificate remains self-describing.
        flattened: list[str] = []
        for intent in sorted(set(candidates)):
            flattened.append(f"leaf:{intent}:{self.policy_leaf(service, intent)}")
            flattened.extend(f"proof:{intent}:{step}" for step in self.policy_proof(service, intent))
        return tuple(flattened)

    @staticmethod
    def _build_tree(leaves: list[str]) -> list[list[str]]:
        if not leaves:
            return []
        levels = [leaves]
        while len(levels[-1]) > 1:
            current = levels[-1]
            parent = [_hash_pair(current[index], current[index + 1] if index + 1 < len(current) else current[index]) for index in range(0, len(current), 2)]
            levels.append(parent)
        return levels
