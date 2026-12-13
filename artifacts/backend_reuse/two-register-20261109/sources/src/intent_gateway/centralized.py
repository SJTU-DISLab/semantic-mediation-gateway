"""Centralized policy-controlled execution using the shared recognition interface.

This backend has no reservation client, consensus calls, or ledger finality.
Its authority is the local policy service and durable admission database.
"""
from __future__ import annotations

import time
from dataclasses import asdict
from typing import Callable

from .crypto import EthereumSigner
from .durable import AdmissionConflict, DurableStore, DuplicateAdmission, StaleFence
from .gateway import Gateway, IntentRecognizer
from .policy import SafeSetPolicyEngine
from .protocol import (
    AdmissionState, AuthenticatedContext, ExecutionReceipt, OperationEnvelope,
    ProtocolObservation, ZERO_ADDRESS, sha256_hex,
)


class CentralizedManager:
    """Authorize candidates, journal admission, and return a signed local receipt.

    The protocol risk guard is shared with Gateway. A constant local fence of
    zero is a database field, not a distributed ownership token. Pending or
    uncertain admissions are never retransmitted automatically.
    """

    def __init__(self, recognizer: IntentRecognizer, policy: SafeSetPolicyEngine,
                 store: DurableStore, backend, signer: EthereumSigner, *,
                 clock=time.time, fault_hook: Callable | None = None):
        self.recognizer = recognizer
        self.policy = policy
        self.store = store
        self.backend = backend
        self.signer = signer
        self.clock = clock
        self.fault_hook = fault_hook

    def execute(self, context: AuthenticatedContext, envelope: OperationEnvelope) -> dict:
        assessment = self.recognizer.assess(ProtocolObservation.from_envelope(envelope))
        risk = Gateway._is_high_risk(envelope, assessment)
        policy = self.policy.evaluate_set(envelope, assessment, context, risk, now=self.clock())
        key, request_hash = envelope.operation_key(), envelope.request_hash()
        decision = {
            "operation_key": key, "request_hash": request_hash,
            "candidates": list(assessment.candidates), "policy": asdict(policy),
            "policy_root": self.policy.policy_root, "high_risk": risk,
            "recognition_version": assessment.model_version,
            "calibration_version": assessment.calibration_version,
        }
        result = {
            **decision, "decision_signature": self.signer.sign_payload(decision),
            "allowed": policy.allowed, "executed": False, "reason": policy.reason,
            "receipt": None, "backend_response_hex": None,
        }
        if not policy.allowed:
            return result
        try:
            admission = self.store.admit(key, request_hash, envelope.execution_scope, 0)
        except (AdmissionConflict, DuplicateAdmission, StaleFence):
            return {**result, "reason": "operation_key_conflict"}
        if not admission.inserted:
            receipt = admission.record.receipt
            if receipt is None:
                return {**result, "reason": "operation_uncertain"}
            response = self.store.get_response(key)
            if (receipt.operation_key != key or receipt.request_hash != request_hash
                    or receipt.scope != envelope.execution_scope
                    or receipt.chain_id != 0 or receipt.verifying_contract != ZERO_ADDRESS
                    or receipt.fence != 0 or receipt.reservation_block != 0
                    or receipt.receipt_hash != receipt.computed_receipt_hash()
                    or not EthereumSigner.verify_bytes(receipt.contract_payload_hash(),
                                                       receipt.signature, self.signer.address)
                    or response is None or sha256_hex(response) != receipt.response_hash):
                return {**result, "reason": "invalid_stored_receipt"}
            return {**result, "executed": True, "reason": "already_completed",
                    "receipt": receipt.to_dict(), "backend_response_hex": response.hex()}
        if self.fault_hook:
            self.fault_hook("after_admission", key)
        try:
            backend = self.backend.execute(envelope)
            response_hash = sha256_hex(backend.response)
            self.store.mark_forwarded(key, response_hash)
            receipt = ExecutionReceipt(
                operation_key=key, fence=0, request_hash=request_hash,
                scope=envelope.execution_scope, admission_status=AdmissionState.RECEIPTED.value,
                backend_status=backend.status, response_hash=response_hash,
                timestamp=self.clock(), fep_address=self.signer.address, chain_id=0,
                verifying_contract=ZERO_ADDRESS, policy_root=self.policy.policy_root,
                reservation_block=0,
            ).with_receipt_hash()
            receipt = receipt.with_signature(self.signer.sign_bytes(receipt.contract_payload_hash()))
            self.store.save_receipt(receipt, response=backend.response)
        except Exception:
            self.store.mark_uncertain(key)
            return {**result, "reason": "operation_uncertain"}
        return {**result, "executed": True, "reason": "completed",
                "receipt": receipt.to_dict(), "backend_response_hex": backend.response.hex()}
