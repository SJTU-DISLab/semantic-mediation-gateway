from __future__ import annotations

import time
import threading
from typing import Any, Callable, Mapping

from eth_utils import keccak

from .backends import BackendAdapter, BackendError, BackendResult
from .crypto import EthereumSigner
from .durable import DurableStore, SQLiteDurableStore
from .finality import FinalizedReservationReader, FinalizedReservationSnapshot, ReservationClientFinalityReader
from .protocol import AdmissionState, Capability, ExecutionReceipt, OperationEnvelope, ReservationState, sha256_hex
from .reservation import ReservationClient, ReservationError


class FEPError(RuntimeError):
    pass


class InvalidCapability(FEPError):
    pass


class AdmissionInProgress(FEPError):
    pass


class ExecutionUncertain(FEPError):
    pass


class InjectedCrash(BaseException):
    """A test-only process-crash signal that bypasses normal error recovery."""


FaultHook = Callable[[str, str], None]


class FencingExecutionProxy:
    """The sole high-risk path to legacy services.

    A durable ``ADMITTED_PENDING_FORWARD`` row is committed before the backend
    socket is opened.  Recovery never retries such an operation automatically.
    """

    def __init__(
        self,
        store: DurableStore,
        signer: EthereumSigner,
        backends: Mapping[str, BackendAdapter],
        *,
        trusted_gateway_addresses: frozenset[str],
        reservations: ReservationClient | None = None,
        finality_reader: FinalizedReservationReader | None = None,
        clock=time.time,
        fault_hook: FaultHook | None = None,
    ):
        self.store = store
        self.signer = signer
        self.backends = {key.lower(): value for key, value in backends.items()}
        self.trusted_gateway_addresses = frozenset(address.lower() for address in trusted_gateway_addresses)
        self.reservations = reservations
        if finality_reader is None and reservations is not None:
            if getattr(reservations, "requires_quorum_finality", False):
                raise ValueError("a Web3 FEP requires an explicit quorum finality reader")
            finality_reader = ReservationClientFinalityReader(reservations)
        self.finality_reader = finality_reader
        self._clock = clock
        self.fault_hook = fault_hook
        self._local = threading.local()

    @property
    def address(self) -> str:
        return self.signer.address

    def execute(self, capability: Capability, envelope: OperationEnvelope) -> ExecutionReceipt:
        receipt, metrics = self.execute_with_metrics(capability, envelope)
        self._local.metrics = metrics
        return receipt

    def pop_timings_ms(self) -> dict[str, float]:
        metrics = dict(getattr(self._local, "metrics", {}))
        self._local.metrics = {}
        return metrics

    def get_response(self, envelope: OperationEnvelope, receipt: ExecutionReceipt) -> bytes | None:
        record = self.store.get_admission(envelope.operation_key())
        if (record is None or record.request_hash != envelope.request_hash()
                or record.state != AdmissionState.RECEIPTED or record.receipt is None
                or record.receipt.to_dict() != receipt.to_dict()):
            raise InvalidCapability("response lookup does not match a durable receipt")
        response = self.store.get_response(envelope.operation_key())
        if response is not None and sha256_hex(response) != receipt.response_hash:
            raise FEPError("durable backend response failed its receipt digest check")
        return response

    def execute_with_metrics(
        self, capability: Capability, envelope: OperationEnvelope
    ) -> tuple[ExecutionReceipt, dict[str, float]]:
        started = time.perf_counter()
        snapshot = self._validate(capability, envelope)
        validated = time.perf_counter()
        self._fault("before_admit", capability.operation_key)
        admission = self.store.admit(
            capability.operation_key,
            capability.request_hash,
            capability.scope,
            capability.fence,
        )
        admitted = time.perf_counter()
        if not admission.inserted:
            if admission.record.state == AdmissionState.RECEIPTED and admission.record.receipt:
                return admission.record.receipt, {
                    "fep_finality_validation": (validated - started) * 1000,
                    "fep_durable_admission": (admitted - validated) * 1000,
                    "fep_backend": 0.0,
                    "fep_receipt_persistence": 0.0,
                }
            if admission.record.state == AdmissionState.UNCERTAIN:
                raise ExecutionUncertain("operation is durably uncertain and will not be replayed")
            raise AdmissionInProgress("operation has already crossed the durable admission boundary")

        self._fault("after_admit", capability.operation_key)
        try:
            result = self._backend(envelope).execute(envelope)
        except BackendError as exc:
            self.store.mark_uncertain(capability.operation_key, "BACKEND_ERROR_UNCERTAIN")
            self._mark_ledger_uncertain(capability)
            raise ExecutionUncertain(str(exc)) from exc

        self._fault("after_backend", capability.operation_key)
        backend_done = time.perf_counter()
        if result.status != "SUCCESS":
            self.store.mark_uncertain(capability.operation_key, result.status)
            self._mark_ledger_uncertain(capability)
            raise ExecutionUncertain(f"backend returned {result.status}")
        response_hash = sha256_hex(result.response)
        self.store.mark_forwarded(capability.operation_key, response_hash)
        self._fault("after_forwarded", capability.operation_key)
        receipt = ExecutionReceipt(
            operation_key=capability.operation_key,
            fence=capability.fence,
            request_hash=capability.request_hash,
            scope=snapshot.scope,
            admission_status=AdmissionState.RECEIPTED.value,
            backend_status="SUCCESS",
            response_hash=response_hash,
            timestamp=float(self._clock()),
            fep_address=self.address,
            chain_id=snapshot.chain_id,
            verifying_contract=snapshot.contract_address,
            policy_root=snapshot.policy_root,
            reservation_block=snapshot.reservation_block,
        )
        receipt = self._sign_receipt(receipt)
        self.store.save_receipt(receipt, response=result.response)
        persisted = time.perf_counter()
        self._fault("after_receipt", capability.operation_key)
        return receipt, {
            "fep_finality_validation": (validated - started) * 1000,
            "fep_durable_admission": (admitted - validated) * 1000,
            "fep_backend": (backend_done - admitted) * 1000,
            "fep_receipt_persistence": (persisted - backend_done) * 1000,
        }

    def execute_low_risk(self, envelope: OperationEnvelope) -> tuple[BackendResult, ExecutionReceipt]:
        """Forward a low-risk operation without claiming global at-most-once admission."""

        result = self._backend(envelope).execute(envelope)
        receipt = ExecutionReceipt(
            operation_key=envelope.operation_key(),
            fence=0,
            request_hash=envelope.request_hash(),
            scope=envelope.execution_scope,
            admission_status="LOW_RISK_ASYNC_AUDIT",
            backend_status=result.status,
            response_hash=sha256_hex(result.response),
            timestamp=float(self._clock()),
            fep_address=self.address,
        )
        receipt = self._sign_receipt(receipt)
        return result, receipt

    def recover_uncertain(self) -> tuple[str, ...]:
        recovered: list[str] = []
        for record in self.store.pending_admissions():
            self.store.mark_uncertain(record.operation_key, "RECOVERY_UNCERTAIN")
            recovered.append(record.operation_key)
            if self.reservations:
                reservation = self.reservations.get(record.operation_key)
                if reservation and reservation.state == ReservationState.RESERVED:
                    try:
                        self.reservations.mark_uncertain(
                            record.operation_key,
                            record.request_hash,
                            reservation.owner,
                            record.fence,
                        )
                    except ReservationError:
                        # Local durability remains authoritative for no-replay even
                        # if the ledger is temporarily unavailable or already moved.
                        pass
        return tuple(recovered)

    def _validate(self, capability: Capability, envelope: OperationEnvelope) -> FinalizedReservationSnapshot:
        now = float(self._clock())
        if capability.expires_at <= now:
            raise InvalidCapability("capability has expired")
        if capability.fence <= 0:
            raise InvalidCapability("high-risk capabilities require a positive fence")
        if capability.operation_key != envelope.operation_key():
            raise InvalidCapability("capability operation key does not match the envelope")
        if capability.request_hash != envelope.request_hash():
            raise InvalidCapability("capability request hash does not match the envelope")
        if capability.scope != envelope.execution_scope:
            raise InvalidCapability("capability scope does not match the envelope")
        if capability.gateway_address.lower() not in self.trusted_gateway_addresses:
            raise InvalidCapability("capability signer is not an authorized gateway")
        if not EthereumSigner.verify_payload(capability, capability.signature, capability.gateway_address):
            raise InvalidCapability("invalid capability signature")
        if self.finality_reader is None:
            raise InvalidCapability("finalized reservation evidence is unavailable")
        try:
            reservation = self.finality_reader.get_snapshot(capability.operation_key)
        except ReservationError as exc:
            raise InvalidCapability("finalized reservation evidence is unavailable") from exc
        if reservation.state != ReservationState.RESERVED:
            raise InvalidCapability("no live reservation exists")
        if (
            reservation.request_hash.lower() != capability.request_hash.lower()
            or reservation.owner.lower() != capability.owner.lower()
            or reservation.fence != capability.fence
            or reservation.reservation_block != capability.reservation_block
        ):
            raise InvalidCapability("capability does not represent the current reservation")
        expected_scope = capability.scope
        if reservation.scope.startswith("0x") and len(reservation.scope) == 66:
            expected_scope = (
                capability.scope
                if capability.scope.startswith("0x") and len(capability.scope) == 66
                else "0x" + keccak(text=capability.scope).hex()
            )
        if reservation.scope.lower() != expected_scope.lower():
            raise InvalidCapability("capability scope is not bound to the reservation")
        if reservation.policy_root and reservation.policy_root.lower() != capability.policy_root.lower():
            raise InvalidCapability("capability policy root is not bound to the reservation")
        return reservation

    def _backend(self, envelope: OperationEnvelope) -> BackendAdapter:
        protocol = envelope.protocol.lower()
        aliases = {
            "modbus/tcp": "modbus",
            "modbus_tcp": "modbus",
            "mqtt3": "mqtt",
            "mqtt3.1.1": "mqtt",
        }
        backend = self.backends.get(protocol) or self.backends.get(aliases.get(protocol, ""))
        if backend is None:
            raise FEPError(f"no backend adapter configured for protocol {envelope.protocol}")
        return backend

    def _mark_ledger_uncertain(self, capability: Capability) -> None:
        if not self.reservations:
            return
        try:
            self.reservations.mark_uncertain(
                capability.operation_key,
                capability.request_hash,
                capability.owner,
                capability.fence,
            )
        except ReservationError:
            pass

    def _fault(self, stage: str, operation_key: str) -> None:
        if self.fault_hook:
            self.fault_hook(stage, operation_key)

    def _sign_receipt(self, receipt: ExecutionReceipt) -> ExecutionReceipt:
        bound = receipt.with_receipt_hash()
        return bound.with_signature(self.signer.sign_bytes(bound.contract_payload_hash()))
