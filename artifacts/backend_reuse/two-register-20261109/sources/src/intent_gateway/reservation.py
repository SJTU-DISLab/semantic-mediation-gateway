from __future__ import annotations

import threading
import time
from dataclasses import replace
from pathlib import Path
from typing import Any, Protocol

from .crypto import EthereumSigner
from .protocol import ExecutionReceipt, Reservation, ReservationState, sha256_hex


class ReservationError(RuntimeError):
    pass


class ReservationUnavailable(ReservationError):
    pass


class OperationConflict(ReservationError):
    pass


class ReservationBusy(ReservationError):
    pass


class InvalidReservationTransition(ReservationError):
    pass


class ReservationClient(Protocol):
    def reserve(
        self,
        operation_key: str,
        request_hash: str,
        owner: str,
        lease_s: float,
        *,
        scope: str = "",
        policy_root: str = "",
    ) -> Reservation: ...

    def takeover(self, operation_key: str, request_hash: str, owner: str, lease_s: float) -> Reservation: ...

    def mark_uncertain(self, operation_key: str, request_hash: str, owner: str, fence: int) -> Reservation: ...

    def finalize_success(
        self, operation_key: str, request_hash: str, owner: str, fence: int, receipt: ExecutionReceipt
    ) -> Reservation: ...

    def finalize_failure(self, operation_key: str, request_hash: str, owner: str, fence: int) -> Reservation: ...

    def get(self, operation_key: str) -> Reservation | None: ...


class InMemoryReservationLedger:
    """Thread-safe executable specification of the QBFT reservation contract.

    It is intentionally a client-compatible local stand-in, not a claim that an
    in-memory lock has the fault properties of a four-validator QBFT deployment.
    """

    def __init__(
        self,
        *,
        trusted_fep_addresses: frozenset[str] | None = None,
        clock=time.time,
    ):
        self._reservations: dict[str, Reservation] = {}
        self._lock = threading.RLock()
        self._block = 0
        self._scope_fences: dict[str, int] = {}
        self._available = True
        self._clock = clock
        self.trusted_fep_addresses = frozenset(address.lower() for address in (trusted_fep_addresses or ()))

    def set_available(self, available: bool) -> None:
        with self._lock:
            self._available = bool(available)

    def reserve(
        self,
        operation_key: str,
        request_hash: str,
        owner: str,
        lease_s: float = 30.0,
        *,
        scope: str = "",
        policy_root: str = "",
    ) -> Reservation:
        self._check_inputs(operation_key, request_hash, owner, lease_s)
        with self._lock:
            self._require_available()
            existing = self._reservations.get(operation_key)
            if existing:
                self._require_same_hash(existing, request_hash)
                if existing.owner == owner and existing.state == ReservationState.RESERVED:
                    return existing
                if existing.state in {ReservationState.FINALIZED_SUCCESS, ReservationState.FINALIZED_FAILURE}:
                    raise InvalidReservationTransition(f"operation already {existing.state.value}")
                if existing.state == ReservationState.UNCERTAIN:
                    raise InvalidReservationTransition("uncertain operations cannot be replayed")
                raise ReservationBusy("operation is reserved by another gateway")
            effective_scope = scope or "default"
            fence = self._scope_fences.get(effective_scope, 0) + 1
            self._scope_fences[effective_scope] = fence
            reservation = Reservation(
                operation_key=operation_key,
                request_hash=request_hash,
                owner=owner,
                fence=fence,
                lease_expires_at=float(self._clock()) + float(lease_s),
                state=ReservationState.RESERVED,
                block_number=self._next_block(),
                scope=effective_scope,
                policy_root=policy_root,
            )
            self._reservations[operation_key] = reservation
            return reservation

    def takeover(self, operation_key: str, request_hash: str, owner: str, lease_s: float = 30.0) -> Reservation:
        self._check_inputs(operation_key, request_hash, owner, lease_s)
        with self._lock:
            self._require_available()
            existing = self._required(operation_key)
            self._require_same_hash(existing, request_hash)
            if existing.state != ReservationState.RESERVED:
                raise InvalidReservationTransition(f"cannot take over {existing.state.value}")
            if float(self._clock()) < existing.lease_expires_at:
                raise ReservationBusy("reservation lease has not expired")
            updated = replace(
                existing,
                owner=owner,
                fence=self._scope_fences.get(existing.scope or "default", existing.fence) + 1,
                lease_expires_at=float(self._clock()) + float(lease_s),
                block_number=self._next_block(),
            )
            self._scope_fences[existing.scope or "default"] = updated.fence
            self._reservations[operation_key] = updated
            return updated

    def mark_uncertain(self, operation_key: str, request_hash: str, owner: str, fence: int) -> Reservation:
        with self._lock:
            self._require_available()
            existing = self._validate_current(operation_key, request_hash, owner, fence)
            if existing.state == ReservationState.UNCERTAIN:
                return existing
            if existing.state != ReservationState.RESERVED:
                raise InvalidReservationTransition(f"cannot mark {existing.state.value} uncertain")
            updated = replace(existing, state=ReservationState.UNCERTAIN, block_number=self._next_block())
            self._reservations[operation_key] = updated
            return updated

    def finalize_success(
        self,
        operation_key: str,
        request_hash: str,
        owner: str,
        fence: int,
        receipt: ExecutionReceipt,
    ) -> Reservation:
        with self._lock:
            self._require_available()
            existing = self._validate_current(operation_key, request_hash, owner, fence)
            if existing.state == ReservationState.FINALIZED_SUCCESS:
                if existing.receipt == receipt:
                    return existing
                raise InvalidReservationTransition("success was finalized with a different receipt")
            if existing.state != ReservationState.RESERVED:
                raise InvalidReservationTransition(f"cannot finalize {existing.state.value} as success")
            self._verify_receipt(receipt, existing)
            updated = replace(
                existing,
                state=ReservationState.FINALIZED_SUCCESS,
                receipt=receipt,
                block_number=self._next_block(),
            )
            self._reservations[operation_key] = updated
            return updated

    def finalize_failure(self, operation_key: str, request_hash: str, owner: str, fence: int) -> Reservation:
        with self._lock:
            self._require_available()
            existing = self._validate_current(operation_key, request_hash, owner, fence)
            if existing.state == ReservationState.FINALIZED_FAILURE:
                return existing
            if existing.state != ReservationState.RESERVED:
                raise InvalidReservationTransition(f"cannot finalize {existing.state.value} as failure")
            updated = replace(existing, state=ReservationState.FINALIZED_FAILURE, block_number=self._next_block())
            self._reservations[operation_key] = updated
            return updated

    def get(self, operation_key: str) -> Reservation | None:
        with self._lock:
            return self._reservations.get(operation_key)

    def all(self) -> tuple[Reservation, ...]:
        with self._lock:
            return tuple(self._reservations.values())

    def _verify_receipt(self, receipt: ExecutionReceipt, reservation: Reservation) -> None:
        if receipt.operation_key != reservation.operation_key or receipt.request_hash != reservation.request_hash:
            raise OperationConflict("execution receipt does not match the reserved operation")
        if receipt.fence != reservation.fence:
            raise InvalidReservationTransition("execution receipt carries a stale fence")
        if receipt.admission_status != "RECEIPTED" or receipt.backend_status != "SUCCESS":
            raise InvalidReservationTransition("only successful durable admissions may be finalized")
        if receipt.scope.lower() != reservation.scope.lower():
            raise InvalidReservationTransition("execution receipt scope does not match the reservation")
        if receipt.policy_root.lower() != reservation.policy_root.lower():
            raise InvalidReservationTransition("execution receipt policy root does not match the reservation")
        if receipt.reservation_block != reservation.block_number:
            raise InvalidReservationTransition("execution receipt reservation block does not match")
        if receipt.receipt_hash.lower() != receipt.computed_receipt_hash().lower():
            raise InvalidReservationTransition("execution receipt content hash is invalid")
        if self.trusted_fep_addresses and receipt.fep_address.lower() not in self.trusted_fep_addresses:
            raise InvalidReservationTransition("execution receipt is not from an authorized FEP")
        if not EthereumSigner.verify_bytes(receipt.contract_payload_hash(), receipt.signature, receipt.fep_address):
            raise InvalidReservationTransition("invalid FEP receipt signature")

    def _validate_current(self, operation_key: str, request_hash: str, owner: str, fence: int) -> Reservation:
        existing = self._required(operation_key)
        self._require_same_hash(existing, request_hash)
        if existing.owner != owner:
            raise InvalidReservationTransition("caller is not the current reservation owner")
        if existing.fence != int(fence):
            raise InvalidReservationTransition("stale reservation fence")
        return existing

    def _required(self, operation_key: str) -> Reservation:
        try:
            return self._reservations[operation_key]
        except KeyError as exc:
            raise InvalidReservationTransition("operation has not been reserved") from exc

    @staticmethod
    def _require_same_hash(reservation: Reservation, request_hash: str) -> None:
        if reservation.request_hash != request_hash:
            raise OperationConflict("operation key was reused with a different request hash")

    @staticmethod
    def _check_inputs(operation_key: str, request_hash: str, owner: str, lease_s: float) -> None:
        if not operation_key or not request_hash or not owner:
            raise ValueError("operation key, request hash, and owner are required")
        if lease_s <= 0:
            raise ValueError("lease must be positive")

    def _require_available(self) -> None:
        if not self._available:
            raise ReservationUnavailable("reservation finality is unavailable; fail closed")

    def _next_block(self) -> int:
        self._block += 1
        return self._block


class Web3ReservationClient:
    """Web3 adapter for ``VerifiableReservationGateway``.

    The transaction signer must be an authorized gateway.  The FEP provides a
    complete contract-domain receipt signature; this client never receives the
    FEP private key.
    """

    _STATES = {
        1: ReservationState.RESERVED,
        2: ReservationState.UNCERTAIN,
        3: ReservationState.FINALIZED_SUCCESS,
        4: ReservationState.FINALIZED_FAILURE,
    }
    requires_quorum_finality = True

    def __init__(
        self,
        chain_url: str,
        artifact_path: str | Path,
        contract_address: str,
        transaction_signer: EthereumSigner,
        *,
        receipt_timeout_s: float = 60.0,
        confirmations: int = 0,
    ):
        import json

        from web3 import Web3
        from web3.middleware import geth_poa_middleware

        self.Web3 = Web3
        self.receipt_timeout_s = float(receipt_timeout_s)
        # Web3's default HTTP provider has no request deadline.  A half-open
        # keep-alive connection would therefore occupy the gateway's bounded
        # worker pool forever even though receipt polling has a deadline.  Use
        # the same explicit ceiling for every JSON-RPC exchange.
        self.w3 = Web3(
            Web3.HTTPProvider(
                chain_url,
                request_kwargs={"timeout": self.receipt_timeout_s},
            )
        )
        self.w3.middleware_onion.inject(geth_poa_middleware, layer=0)
        artifact = json.loads(Path(artifact_path).read_text(encoding="utf-8"))
        self.contract = self.w3.eth.contract(
            address=self.w3.to_checksum_address(contract_address),
            abi=artifact["abi"],
        )
        self.transaction_signer = transaction_signer
        self.account = self.w3.to_checksum_address(transaction_signer.address)
        self.contract_address = str(self.contract.address)
        self.chain_id = int(self.w3.eth.chain_id)
        self.confirmations = int(confirmations)
        self._transaction_lock = threading.Lock()
        self._receipts: dict[str, ExecutionReceipt] = {}
        self.transaction_receipts: list[dict[str, Any]] = []

    @property
    def address(self) -> str:
        return self.account

    def wait_ready(self) -> None:
        if not self.w3.is_connected():
            raise ReservationUnavailable("EVM JSON-RPC endpoint is unavailable")

    def publish_policy(self, policy_root: str, version: int, valid_from: int, valid_until: int) -> Any:
        return self._transact(
            self.contract.functions.publishPolicy(
                self._bytes32(policy_root), int(version), int(valid_from), int(valid_until)
            )
        )

    def reserve(
        self,
        operation_key: str,
        request_hash: str,
        owner: str,
        lease_s: float = 30.0,
        *,
        scope: str = "",
        policy_root: str = "",
    ) -> Reservation:
        self._require_owner(owner)
        if not scope or not policy_root:
            raise ValueError("the Web3 reservation requires scope and policy_root")
        self._transact(
            self.contract.functions.reserve(
                self._bytes32(operation_key),
                self._bytes32(request_hash),
                self._bytes32(scope),
                self._bytes32(policy_root),
                int(lease_s),
            )
        )
        reservation = self.get(operation_key)
        if reservation is None:
            raise ReservationError("reservation transaction completed without durable state")
        return reservation

    def takeover(self, operation_key: str, request_hash: str, owner: str, lease_s: float = 30.0) -> Reservation:
        self._require_owner(owner)
        existing = self.get(operation_key)
        if existing is None:
            raise InvalidReservationTransition("operation has not been reserved")
        if existing.request_hash.lower() != request_hash.lower():
            raise OperationConflict("operation key was reused with a different request hash")
        self._transact(self.contract.functions.takeover(self._bytes32(operation_key), int(lease_s)))
        reservation = self.get(operation_key)
        assert reservation is not None
        return reservation

    def mark_uncertain(self, operation_key: str, request_hash: str, owner: str, fence: int) -> Reservation:
        self._require_owner(owner)
        evidence_hash = sha256_hex(f"uncertain|{operation_key}|{request_hash}|{fence}")
        self._transact(
            self.contract.functions.markUncertain(
                self._bytes32(operation_key), int(fence), self._bytes32(evidence_hash)
            )
        )
        reservation = self.get(operation_key)
        assert reservation is not None
        return reservation

    def finalize_success(
        self,
        operation_key: str,
        request_hash: str,
        owner: str,
        fence: int,
        receipt: ExecutionReceipt,
    ) -> Reservation:
        self._require_owner(owner)
        current = self.get(operation_key)
        if current is None:
            raise InvalidReservationTransition("operation has not been reserved")
        if receipt.chain_id != self.chain_id or receipt.verifying_contract.lower() != self.contract_address.lower():
            raise InvalidReservationTransition("execution receipt is bound to another contract domain")
        if receipt.operation_key.lower() != operation_key.lower() or receipt.request_hash.lower() != request_hash.lower():
            raise InvalidReservationTransition("execution receipt does not match the operation")
        if receipt.fence != int(fence) or receipt.reservation_block != current.block_number:
            raise InvalidReservationTransition("execution receipt does not match the current fence")
        if receipt.policy_root.lower() != current.policy_root.lower() or receipt.scope.lower() != current.scope.lower():
            raise InvalidReservationTransition("execution receipt does not match finalized reservation fields")
        if receipt.receipt_hash.lower() != receipt.computed_receipt_hash().lower():
            raise InvalidReservationTransition("execution receipt content hash is invalid")
        if not EthereumSigner.verify_bytes(receipt.contract_payload_hash(), receipt.signature, receipt.fep_address):
            raise InvalidReservationTransition("execution receipt signature is invalid")
        self._transact(
            self.contract.functions.finalizeSuccess(
                self._bytes32(operation_key),
                int(fence),
                self._bytes32(receipt.receipt_hash),
                bytes.fromhex(receipt.signature[2:]),
            )
        )
        self._receipts[operation_key.lower()] = receipt
        reservation = self.get(operation_key)
        assert reservation is not None
        return reservation

    def finalize_failure(self, operation_key: str, request_hash: str, owner: str, fence: int) -> Reservation:
        self._require_owner(owner)
        reason_hash = sha256_hex(f"failed|{operation_key}|{request_hash}|{fence}")
        self._transact(
            self.contract.functions.finalizeFailure(
                self._bytes32(operation_key), int(fence), self._bytes32(reason_hash)
            )
        )
        reservation = self.get(operation_key)
        assert reservation is not None
        return reservation

    def get(self, operation_key: str) -> Reservation | None:
        try:
            raw = self.contract.functions.getReservation(self._bytes32(operation_key)).call()
        except Exception as exc:  # Web3 provider exceptions vary by transport.
            raise ReservationUnavailable(f"failed to read reservation: {exc}") from exc
        state_number = int(raw[7])
        if state_number == 0:
            return None
        state = self._STATES[state_number]
        return Reservation(
            operation_key=operation_key,
            request_hash=self._hex(raw[0]),
            owner=str(raw[3]),
            fence=int(raw[4]),
            lease_expires_at=float(raw[5]),
            state=state,
            block_number=int(raw[6]),
            receipt=self._receipts.get(operation_key.lower()),
            scope=self._hex(raw[1]),
            policy_root=self._hex(raw[2]),
            terminal_hash=self._hex(raw[8]),
        )

    def _transact(self, function: Any) -> Any:
        with self._transaction_lock:
            return self._transact_locked(function)

    def _transact_locked(self, function: Any) -> Any:
        self.wait_ready()
        try:
            nonce = self.w3.eth.get_transaction_count(self.account, "pending")
            transaction = function.build_transaction(
                {
                    "from": self.account,
                    "nonce": nonce,
                    "chainId": int(self.w3.eth.chain_id),
                    "gasPrice": int(self.w3.eth.gas_price),
                }
            )
            transaction["gas"] = max(100_000, int(self.w3.eth.estimate_gas(transaction) * 1.2))
            signed = self.w3.eth.account.sign_transaction(
                transaction,
                private_key=self.transaction_signer.private_key_hex,
            )
            raw_transaction = getattr(signed, "raw_transaction", getattr(signed, "rawTransaction", None))
            tx_hash = self.w3.eth.send_raw_transaction(raw_transaction)
            receipt = self.w3.eth.wait_for_transaction_receipt(tx_hash, timeout=self.receipt_timeout_s)
        except Exception as exc:
            raise ReservationError(f"EVM reservation transaction failed: {exc}") from exc
        if int(receipt.status) != 1:
            raise ReservationError("EVM reservation transaction reverted")
        self.transaction_receipts.append(
            {
                "transaction_hash": self._hex(receipt.transactionHash),
                "block_number": int(receipt.blockNumber),
                "gas_used": int(receipt.gasUsed),
                "status": int(receipt.status),
            }
        )
        if self.confirmations > 0:
            target = int(receipt.blockNumber) + self.confirmations
            deadline = time.time() + self.receipt_timeout_s
            while self.w3.eth.block_number < target:
                if time.time() >= deadline:
                    raise ReservationUnavailable("confirmation wait timed out")
                time.sleep(0.2)
        return receipt

    def _require_owner(self, owner: str) -> None:
        if owner.lower() not in {self.account.lower(), self.transaction_signer.address.lower()}:
            raise InvalidReservationTransition("owner must be the transaction-signing gateway address")

    def _bytes32(self, value: str) -> bytes:
        if value.startswith("0x") and len(value) == 66:
            return bytes.fromhex(value[2:])
        return bytes(self.Web3.keccak(text=value))

    @staticmethod
    def _hex(value: bytes) -> str:
        rendered = value.hex()
        return rendered if rendered.startswith("0x") else "0x" + rendered
