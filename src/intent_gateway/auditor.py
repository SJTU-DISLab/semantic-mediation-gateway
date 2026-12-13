from __future__ import annotations

import time
from dataclasses import dataclass

from .crypto import EthereumSigner
from .policy import SafeSetPolicyEngine
from .protocol import DecisionCertificate, ExecutionReceipt, OperationEnvelope, Reservation, ReservationState
from .reservation import ReservationClient


@dataclass(frozen=True, slots=True)
class AuditResult:
    valid: bool
    reasons: tuple[str, ...]
    reservation: Reservation | None
    receipt: ExecutionReceipt | None


class Auditor:
    def __init__(
        self,
        reservations: ReservationClient,
        trusted_gateway_addresses: frozenset[str],
        fep_address: str,
        *,
        policy: SafeSetPolicyEngine | None = None,
        trusted_policy_roots: frozenset[str] | None = None,
        clock=time.time,
    ):
        self.reservations = reservations
        self.trusted_gateway_addresses = frozenset(address.lower() for address in trusted_gateway_addresses)
        self.fep_address = fep_address.lower()
        self.policy = policy
        roots = set(root.lower() for root in (trusted_policy_roots or ()))
        if policy is not None:
            roots.add(policy.policy_root.lower())
        self.trusted_policy_roots = frozenset(roots)
        self._clock = clock

    def verify_success(self, operation_key: str) -> AuditResult:
        reasons: list[str] = []
        reservation = self.reservations.get(operation_key)
        if reservation is None:
            return AuditResult(False, ("reservation_missing",), None, None)
        receipt = reservation.receipt
        if reservation.state != ReservationState.FINALIZED_SUCCESS:
            reasons.append("reservation_not_finalized_success")
        if receipt is None:
            reasons.append("execution_receipt_missing")
            return AuditResult(False, tuple(reasons), reservation, None)
        if receipt.operation_key != reservation.operation_key:
            reasons.append("receipt_operation_key_mismatch")
        if receipt.request_hash != reservation.request_hash:
            reasons.append("receipt_request_hash_mismatch")
        if receipt.fence != reservation.fence:
            reasons.append("receipt_fence_mismatch")
        if receipt.scope.lower() != reservation.scope.lower():
            reasons.append("receipt_scope_mismatch")
        if receipt.policy_root.lower() != reservation.policy_root.lower():
            reasons.append("receipt_policy_root_mismatch")
        if receipt.receipt_hash.lower() != receipt.computed_receipt_hash().lower():
            reasons.append("receipt_content_hash_mismatch")
        if receipt.fep_address.lower() != self.fep_address:
            reasons.append("untrusted_fep")
        if not EthereumSigner.verify_bytes(receipt.contract_payload_hash(), receipt.signature, self.fep_address):
            reasons.append("invalid_receipt_signature")
        if receipt.admission_status != "RECEIPTED" or receipt.backend_status != "SUCCESS":
            reasons.append("receipt_not_successful")
        return AuditResult(not reasons, tuple(reasons), reservation, receipt)

    def verify_decision(self, certificate: DecisionCertificate, envelope: OperationEnvelope) -> AuditResult:
        reasons: list[str] = []
        if certificate.gateway_address.lower() not in self.trusted_gateway_addresses:
            reasons.append("untrusted_gateway")
        if not EthereumSigner.verify_payload(certificate, certificate.signature, certificate.gateway_address):
            reasons.append("invalid_decision_signature")
        if certificate.operation_key != envelope.operation_key():
            reasons.append("decision_operation_key_mismatch")
        if certificate.request_hash != envelope.request_hash():
            reasons.append("decision_request_hash_mismatch")
        if certificate.expires_at <= float(self._clock()):
            reasons.append("decision_expired")
        if self.trusted_policy_roots and certificate.policy_root.lower() not in self.trusted_policy_roots:
            reasons.append("untrusted_policy_root")
        if certificate.decision == "ALLOW":
            if not certificate.candidates:
                reasons.append("allow_without_candidates")
            if self.policy is not None:
                try:
                    expected_proof = self.policy.proof_for_candidates(
                        envelope.service_scope,
                        certificate.candidates,
                    )
                except KeyError:
                    reasons.append("candidate_not_in_policy")
                else:
                    if certificate.policy_proof != expected_proof:
                        reasons.append("invalid_policy_proof")
        elif certificate.decision == "DENY":
            if certificate.policy_proof:
                reasons.append("deny_certificate_has_policy_proof")
        else:
            reasons.append("invalid_decision_value")
        return AuditResult(not reasons, tuple(reasons), self.reservations.get(envelope.operation_key()), None)
