from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping, Protocol

from .backends import BackendError
from .crypto import EthereumSigner
from .durable import DurableStore
from .fep import AdmissionInProgress, ExecutionUncertain, FEPError, InvalidCapability
from .models import COMMAND_EXECUTION, IntentPrediction, PolicyDecision
from .policy import SafeSetPolicyEngine
from .protocol import (
    AuthenticatedContext,
    Capability,
    DecisionCertificate,
    ExecutionReceipt,
    IntentAssessment,
    OperationEnvelope,
    ProtocolObservation,
    Reservation,
    ReservationState,
)
from .reservation import (
    InvalidReservationTransition,
    OperationConflict,
    ReservationBusy,
    ReservationClient,
    ReservationError,
    ReservationUnavailable,
)
from .transport import FEPClient, FEPTransportError


class IntentRecognizer(Protocol):
    def assess(self, observation: ProtocolObservation) -> IntentAssessment: ...


@dataclass(frozen=True, slots=True)
class GatewayResult:
    operation_key: str
    request_hash: str
    allowed: bool
    executed: bool
    high_risk: bool
    reason: str
    assessment: IntentAssessment
    policy_decision: PolicyDecision
    decision_certificate: DecisionCertificate
    capability: Capability | None = None
    receipt: ExecutionReceipt | None = None
    reservation: Reservation | None = None
    timings_ms: Mapping[str, float] = field(default_factory=dict)
    backend_response: bytes | None = None


class Gateway:
    def __init__(
        self,
        gateway_id: str,
        signer: EthereumSigner,
        recognizer: IntentRecognizer,
        policy: SafeSetPolicyEngine,
        reservations: ReservationClient,
        fep: FEPClient,
        store: DurableStore,
        *,
        clock=time.time,
        lease_s: float = 30.0,
        certificate_ttl_s: float = 30.0,
        fault_hook: Callable[[str, str], None] | None = None,
    ):
        self.gateway_id = gateway_id
        self.reservation_owner = str(getattr(reservations, "address", gateway_id))
        self.signer = signer
        self.recognizer = recognizer
        self.policy = policy
        self.reservations = reservations
        self.fep = fep
        self.store = store
        self._clock = clock
        self.lease_s = float(lease_s)
        self.certificate_ttl_s = float(certificate_ttl_s)
        self.fault_hook = fault_hook

    @property
    def address(self) -> str:
        return self.signer.address

    def execute(
        self,
        context: AuthenticatedContext,
        envelope: OperationEnvelope,
        *,
        high_risk: bool | None = None,
        takeover: bool = False,
    ) -> GatewayResult:
        pipeline_started = time.perf_counter()
        assessment = self.recognizer.assess(ProtocolObservation.from_envelope(envelope))
        recognition_done = time.perf_counter()
        risk = self._is_high_risk(envelope, assessment) if high_risk is None else bool(high_risk)
        policy_decision = self.policy.evaluate_set(envelope, assessment, context, risk, now=float(self._clock()))
        policy_done = time.perf_counter()
        certificate = self._decision_certificate(envelope, assessment, policy_decision)
        certificate_done = time.perf_counter()
        operation_key = envelope.operation_key()
        request_hash = envelope.request_hash()
        if not policy_decision.allowed:
            return GatewayResult(
                operation_key,
                request_hash,
                False,
                False,
                risk,
                policy_decision.reason,
                assessment,
                policy_decision,
                certificate,
            )

        if not risk:
            try:
                backend, receipt = self.fep.execute_low_risk(envelope)
            except (FEPError, BackendError) as exc:
                return GatewayResult(
                    operation_key,
                    request_hash,
                    False,
                    False,
                    False,
                    f"low_risk_forward_failed:{exc}",
                    assessment,
                    policy_decision,
                    certificate,
                )
            self.store.enqueue_outbox("ASYNC_AUDIT", operation_key, {"receipt": receipt.to_dict()})
            return GatewayResult(
                operation_key,
                request_hash,
                True,
                True,
                False,
                "forwarded_with_async_audit",
                assessment,
                policy_decision,
                certificate,
                receipt=receipt,
                backend_response=backend.response,
            )

        existing = self.reservations.get(operation_key)
        if existing is not None:
            if existing.request_hash != request_hash:
                return self._failure(
                    envelope, assessment, policy_decision, certificate, risk, "operation_key_conflict", existing
                )
            if existing.state == ReservationState.FINALIZED_SUCCESS and existing.receipt:
                return GatewayResult(
                    operation_key,
                    request_hash,
                    True,
                    True,
                    True,
                    "already_finalized",
                    assessment,
                    policy_decision,
                    certificate,
                    receipt=existing.receipt,
                    reservation=existing,
                    backend_response=self._backend_response(envelope, existing.receipt),
                )
            if existing.state == ReservationState.UNCERTAIN:
                return self._failure(envelope, assessment, policy_decision, certificate, risk, "operation_uncertain", existing)
            if existing.state == ReservationState.FINALIZED_FAILURE:
                return self._failure(envelope, assessment, policy_decision, certificate, risk, "already_finalized_failure", existing)
            if existing.state == ReservationState.RESERVED and existing.lease_expires_at <= float(self._clock()):
                takeover = True

        try:
            if (
                existing is not None
                and existing.state == ReservationState.RESERVED
                and existing.owner.lower() == self.reservation_owner.lower()
                and existing.lease_expires_at > float(self._clock())
            ):
                # Reuse the live reservation after an ambiguous FEP transport
                # outcome.  The contract intentionally rejects a second
                # reserve transaction, while the FEP operation-key row makes
                # this replay safe and may return the already durable receipt.
                reservation = existing
            elif takeover:
                reservation = self.reservations.takeover(
                    operation_key, request_hash, self.reservation_owner, self.lease_s
                )
            else:
                reservation = self.reservations.reserve(
                    operation_key,
                    request_hash,
                    self.reservation_owner,
                    self.lease_s,
                    scope=envelope.execution_scope,
                    policy_root=self.policy.policy_root,
                )
        except ReservationUnavailable:
            return self._failure(envelope, assessment, policy_decision, certificate, risk, "reservation_unavailable_fail_closed")
        except ReservationBusy:
            return self._failure(envelope, assessment, policy_decision, certificate, risk, "reservation_busy", existing)
        except OperationConflict:
            return self._failure(envelope, assessment, policy_decision, certificate, risk, "operation_key_conflict", existing)
        except InvalidReservationTransition as exc:
            current = self.reservations.get(operation_key)
            if (
                current is not None
                and current.request_hash == request_hash
                and current.state == ReservationState.FINALIZED_SUCCESS
                and current.receipt is not None
            ):
                return GatewayResult(
                    operation_key,
                    request_hash,
                    True,
                    True,
                    True,
                    "already_finalized",
                    assessment,
                    policy_decision,
                    certificate,
                    receipt=current.receipt,
                    reservation=current,
                    backend_response=self._backend_response(envelope, current.receipt),
                )
            return self._failure(
                envelope, assessment, policy_decision, certificate, risk, f"invalid_reservation_transition:{exc}", current
            )

        reservation_done = time.perf_counter()
        self._fault("after_reserve", operation_key)
        capability = self._capability(envelope, reservation)
        self._fault("before_fep", operation_key)
        try:
            receipt = self.fep.execute(capability, envelope)
            backend_response = self._backend_response(envelope, receipt)
        except AdmissionInProgress:
            return self._failure(
                envelope,
                assessment,
                policy_decision,
                certificate,
                risk,
                "reservation_busy",
                self.reservations.get(operation_key),
                capability,
            )
        except ExecutionUncertain:
            return self._failure(
                envelope,
                assessment,
                policy_decision,
                certificate,
                risk,
                "execution_uncertain",
                self.reservations.get(operation_key),
                capability,
            )
        except FEPTransportError as exc:
            # A closed connection does not reveal whether the FEP crossed its
            # durable admission or backend boundary.  Keep the reservation
            # live so a retry can retrieve a durable receipt or an UNCERTAIN
            # result; finalizing failure here would make an ACK-loss look like
            # a safe pre-execution rejection.
            return self._failure(
                envelope,
                assessment,
                policy_decision,
                certificate,
                risk,
                f"fep_transport_unknown:{exc}",
                self.reservations.get(operation_key),
                capability,
            )
        except InvalidCapability as exc:
            current = self.reservations.get(operation_key)
            if (
                current is not None
                and current.request_hash == request_hash
                and current.state == ReservationState.FINALIZED_SUCCESS
                and current.receipt is not None
            ):
                return GatewayResult(
                    operation_key,
                    request_hash,
                    True,
                    True,
                    True,
                    "already_finalized",
                    assessment,
                    policy_decision,
                    certificate,
                    capability,
                    current.receipt,
                    current,
                    backend_response=self._backend_response(envelope, current.receipt),
                )
            try:
                self.reservations.finalize_failure(
                    operation_key, request_hash, self.reservation_owner, reservation.fence
                )
            except ReservationError:
                pass
            return self._failure(
                envelope,
                assessment,
                policy_decision,
                certificate,
                risk,
                f"fep_rejected:{exc}",
                current,
                capability,
            )

        fep_done = time.perf_counter()
        self._fault("after_fep_receipt", operation_key)
        fep_timings: dict[str, float] = {}
        pop_timings = getattr(self.fep, "pop_timings_ms", None)
        if callable(pop_timings):
            fep_timings = dict(pop_timings())
        event_id = self.store.enqueue_outbox(
            "FINALIZE_SUCCESS",
            operation_key,
            {
                "request_hash": request_hash,
                "owner": self.reservation_owner,
                "fence": reservation.fence,
                "receipt": receipt.to_dict(),
            },
        )
        self._fault("after_outbox", operation_key)
        try:
            finalized = self.reservations.finalize_success(
                operation_key,
                request_hash,
                self.reservation_owner,
                reservation.fence,
                receipt,
            )
        except FEPError as exc:
            return self._failure(
                envelope,
                assessment,
                policy_decision,
                certificate,
                risk,
                f"fep_error_unknown:{exc}",
                self.reservations.get(operation_key),
                capability,
            )
        except ReservationError:
            current = self.reservations.get(operation_key)
            if (
                current is not None
                and current.request_hash == request_hash
                and current.state == ReservationState.FINALIZED_SUCCESS
                and current.receipt is not None
            ):
                self.store.ack_outbox(event_id)
                return GatewayResult(
                    operation_key,
                    request_hash,
                    True,
                    True,
                    True,
                    "already_finalized",
                    assessment,
                    policy_decision,
                    certificate,
                    capability,
                    current.receipt,
                    current,
                    backend_response=self._backend_response(envelope, current.receipt),
                )
            # The signed receipt remains durably queued for retry.  Reporting an
            # unfinalized operation as success would overstate the protocol.
            return self._failure(
                envelope,
                assessment,
                policy_decision,
                certificate,
                risk,
                "finalization_pending",
                current,
                capability,
                receipt,
            )
        self.store.ack_outbox(event_id)
        finalized_done = time.perf_counter()
        timings = {
            "recognition": (recognition_done - pipeline_started) * 1000,
            "policy": (policy_done - recognition_done) * 1000,
            "decision_certificate": (certificate_done - policy_done) * 1000,
            "reservation_submit_and_wait": (reservation_done - certificate_done) * 1000,
            "reservation_finality": (reservation_done - policy_done) * 1000,
            "gateway_to_fep": (fep_done - reservation_done) * 1000,
            "finalize": (finalized_done - fep_done) * 1000,
            "end_to_end_gateway": (finalized_done - pipeline_started) * 1000,
            "fep_receipt_ready_gateway": (fep_done - pipeline_started) * 1000,
            **fep_timings,
        }
        return GatewayResult(
            operation_key,
            request_hash,
            True,
            True,
            True,
            "finalized_success",
            assessment,
            policy_decision,
            certificate,
            capability,
            receipt,
            finalized,
            timings,
            backend_response=backend_response,
        )

    def _backend_response(self, envelope: OperationEnvelope, receipt: ExecutionReceipt) -> bytes | None:
        getter = getattr(self.fep, "get_response", None)
        try:
            return getter(envelope, receipt) if callable(getter) else None
        except FEPError as exc:
            # Receipt retrieval happens after admission/execution. A failed
            # payload lookup must never be classified as pre-execution denial.
            raise FEPTransportError("durable response unavailable after execution") from exc

    def recover_outbox(self, limit: int = 100) -> tuple[str, ...]:
        finalized: list[str] = []
        for event in self.store.pending_outbox(limit):
            if event.event_type != "FINALIZE_SUCCESS":
                continue
            payload = event.payload
            receipt = ExecutionReceipt.from_dict(payload["receipt"])
            try:
                self.reservations.finalize_success(
                    event.operation_key,
                    str(payload["request_hash"]),
                    str(payload["owner"]),
                    int(payload["fence"]),
                    receipt,
                )
            except ReservationError:
                continue
            self.store.ack_outbox(event.event_id)
            finalized.append(event.operation_key)
        return tuple(finalized)

    def _fault(self, stage: str, operation_key: str) -> None:
        if self.fault_hook:
            self.fault_hook(stage, operation_key)

    def _decision_certificate(
        self,
        envelope: OperationEnvelope,
        assessment: IntentAssessment,
        decision: PolicyDecision,
    ) -> DecisionCertificate:
        proof: tuple[str, ...] = ()
        if decision.allowed:
            proof = self.policy.proof_for_candidates(envelope.service_scope, assessment.candidates)
        certificate = DecisionCertificate(
            operation_key=envelope.operation_key(),
            request_hash=envelope.request_hash(),
            candidates=assessment.candidates,
            decision="ALLOW" if decision.allowed else "DENY",
            policy_root=self.policy.policy_root,
            policy_proof=proof,
            expires_at=float(self._clock()) + self.certificate_ttl_s,
            gateway_id=self.gateway_id,
            gateway_address=self.address,
        )
        return certificate.with_signature(self.signer.sign_payload(certificate))

    def _capability(self, envelope: OperationEnvelope, reservation: Reservation) -> Capability:
        capability = Capability(
            operation_key=envelope.operation_key(),
            request_hash=envelope.request_hash(),
            scope=envelope.execution_scope,
            fence=reservation.fence,
            policy_root=self.policy.policy_root,
            expires_at=min(float(self._clock()) + self.certificate_ttl_s, reservation.lease_expires_at),
            reservation_block=reservation.block_number,
            owner=self.reservation_owner,
            gateway_address=self.address,
        )
        return capability.with_signature(self.signer.sign_payload(capability))

    def _failure(
        self,
        envelope: OperationEnvelope,
        assessment: IntentAssessment,
        decision: PolicyDecision,
        certificate: DecisionCertificate,
        risk: bool,
        reason: str,
        reservation: Reservation | None = None,
        capability: Capability | None = None,
        receipt: ExecutionReceipt | None = None,
    ) -> GatewayResult:
        return GatewayResult(
            envelope.operation_key(),
            envelope.request_hash(),
            False,
            False,
            risk,
            reason,
            assessment,
            decision,
            certificate,
            capability,
            receipt,
            reservation,
        )

    @staticmethod
    def _is_high_risk(envelope: OperationEnvelope, assessment: IntentAssessment) -> bool:
        if COMMAND_EXECUTION in assessment.candidates:
            return True
        protocol = envelope.protocol.lower()
        function = envelope.function.lower()
        if protocol in {"http", "https"}:
            return function not in {"get", "head", "options"}
        if protocol.startswith("modbus"):
            normalized = function[2:] if function.startswith("fc") else function
            return normalized.lstrip("0") in {"5", "6", "15", "16"} or function.startswith("write")
        if protocol.startswith("mqtt"):
            topic = str(envelope.payload.get("topic") or envelope.resource_scope).strip("/")
            return topic.startswith("maintenance/") and topic.endswith("/command")
        return False
