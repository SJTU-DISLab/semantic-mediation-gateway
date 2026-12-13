from __future__ import annotations

import json
import time
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol, Sequence

from .protocol import ReservationState, ZERO_ADDRESS, canonical_json, sha256_hex
from .reservation import ReservationClient, ReservationUnavailable


@dataclass(frozen=True, slots=True)
class FinalizedReservationSnapshot:
    chain_id: int
    contract_address: str
    finalized_block_number: int
    finalized_block_hash: str
    operation_key: str
    request_hash: str
    scope: str
    owner: str
    fence: int
    policy_root: str
    lease_expires_at: float
    reservation_block: int
    state: ReservationState
    agreeing_readers: tuple[str, ...]


class FinalizedReservationReader(Protocol):
    def get_snapshot(self, operation_key: str) -> FinalizedReservationSnapshot: ...


class ReservationClientFinalityReader:
    """Deterministic adapter for executable specifications and local unit tests."""

    def __init__(self, reservations: ReservationClient):
        self.reservations = reservations

    def get_snapshot(self, operation_key: str) -> FinalizedReservationSnapshot:
        reservation = self.reservations.get(operation_key)
        if reservation is None:
            raise ReservationUnavailable("operation has no finalized reservation snapshot")
        chain_id = int(getattr(self.reservations, "chain_id", 0))
        contract_address = str(getattr(self.reservations, "contract_address", ZERO_ADDRESS))
        fingerprint = sha256_hex(
            canonical_json(
                {
                    "operation_key": operation_key,
                    "request_hash": reservation.request_hash,
                    "owner": reservation.owner,
                    "fence": reservation.fence,
                    "state": reservation.state.value,
                    "block": reservation.block_number,
                }
            )
        )
        return FinalizedReservationSnapshot(
            chain_id=chain_id,
            contract_address=contract_address,
            finalized_block_number=reservation.block_number,
            finalized_block_hash=fingerprint,
            operation_key=operation_key,
            request_hash=reservation.request_hash,
            scope=reservation.scope,
            owner=reservation.owner,
            fence=reservation.fence,
            policy_root=reservation.policy_root,
            lease_expires_at=reservation.lease_expires_at,
            reservation_block=reservation.block_number,
            state=reservation.state,
            agreeing_readers=("executable-specification",),
        )


class Web3FinalizedReservationReader:
    """Read a reservation only after a quorum agrees at one common QBFT block."""

    _STATES = {
        1: ReservationState.RESERVED,
        2: ReservationState.UNCERTAIN,
        3: ReservationState.FINALIZED_SUCCESS,
        4: ReservationState.FINALIZED_FAILURE,
    }

    def __init__(
        self,
        rpc_urls: Sequence[str],
        artifact_path: str | Path,
        contract_address: str,
        *,
        quorum: int = 3,
        read_timeout_s: float = 5.0,
        retry_interval_s: float = 0.1,
    ):
        from web3 import Web3
        from web3.middleware import geth_poa_middleware

        if quorum < 1 or len(set(rpc_urls)) < quorum:
            raise ValueError("finality reader requires at least quorum RPC endpoints")
        artifact = json.loads(Path(artifact_path).read_text(encoding="utf-8"))
        self._readers: list[tuple[str, Any, Any]] = []
        for url in rpc_urls:
            w3 = Web3(Web3.HTTPProvider(url))
            w3.middleware_onion.inject(geth_poa_middleware, layer=0)
            contract = w3.eth.contract(address=w3.to_checksum_address(contract_address), abi=artifact["abi"])
            self._readers.append((url, w3, contract))
        self.contract_address = contract_address
        self.quorum = int(quorum)
        self.read_timeout_s = float(read_timeout_s)
        self.retry_interval_s = float(retry_interval_s)

    def get_snapshot(self, operation_key: str) -> FinalizedReservationSnapshot:
        deadline = time.monotonic() + self.read_timeout_s
        last_error: ReservationUnavailable | None = None
        while True:
            try:
                return self._get_snapshot_once(operation_key)
            except ReservationUnavailable as exc:
                last_error = exc
                if time.monotonic() >= deadline:
                    raise last_error
                time.sleep(self.retry_interval_s)

    def _get_snapshot_once(self, operation_key: str) -> FinalizedReservationSnapshot:
        available: list[tuple[str, Any, Any, int, int]] = []
        for reader_id, w3, contract in self._readers:
            try:
                if w3.is_connected():
                    available.append((reader_id, w3, contract, int(w3.eth.chain_id), int(w3.eth.block_number)))
            except Exception:
                continue
        if len(available) < self.quorum:
            raise ReservationUnavailable("fewer than three validator RPC endpoints are readable")
        chain_groups: dict[int, list[tuple[str, Any, Any, int, int]]] = defaultdict(list)
        for item in available:
            chain_groups[item[3]].append(item)
        chain_id, same_chain = max(chain_groups.items(), key=lambda pair: len(pair[1]))
        if len(same_chain) < self.quorum:
            raise ReservationUnavailable("validator RPC endpoints disagree on chain id")
        common_height = min(item[4] for item in same_chain)
        block_groups: dict[str, list[tuple[str, Any, Any, int, int]]] = defaultdict(list)
        for item in same_chain:
            try:
                block_hash = item[1].eth.get_block(common_height).hash.hex().lower()
            except Exception:
                continue
            block_groups[block_hash].append(item)
        block_hash, same_block = max(block_groups.items(), key=lambda pair: len(pair[1]), default=("", []))
        if len(same_block) < self.quorum:
            raise ReservationUnavailable("validator RPC endpoints do not agree on a common finalized block")
        raw_groups: dict[str, list[tuple[str, tuple[Any, ...]]]] = defaultdict(list)
        key = self._bytes32(operation_key)
        for reader_id, _w3, contract, _chain_id, _height in same_block:
            try:
                raw = tuple(contract.functions.getReservation(key).call(block_identifier=common_height))
            except Exception:
                continue
            raw_groups[canonical_json(self._normalize(raw))].append((reader_id, raw))
        _encoded, agreement = max(raw_groups.items(), key=lambda pair: len(pair[1]), default=("", []))
        if len(agreement) < self.quorum:
            raise ReservationUnavailable("validator RPC endpoints disagree on reservation state")
        raw = agreement[0][1]
        state_number = int(raw[7])
        if state_number not in self._STATES:
            raise ReservationUnavailable("operation is absent from the finalized reservation state")
        return FinalizedReservationSnapshot(
            chain_id=chain_id,
            contract_address=self.contract_address,
            finalized_block_number=common_height,
            finalized_block_hash=self._hex(block_hash),
            operation_key=operation_key,
            request_hash=self._hex(raw[0]),
            scope=self._hex(raw[1]),
            policy_root=self._hex(raw[2]),
            owner=str(raw[3]),
            fence=int(raw[4]),
            lease_expires_at=float(raw[5]),
            reservation_block=int(raw[6]),
            state=self._STATES[state_number],
            agreeing_readers=tuple(item[0] for item in agreement),
        )

    @staticmethod
    def _bytes32(value: str) -> bytes:
        rendered = value[2:] if value.startswith("0x") else value
        if len(rendered) != 64:
            raise ValueError("operation key must be bytes32")
        return bytes.fromhex(rendered)

    @staticmethod
    def _hex(value: Any) -> str:
        if isinstance(value, str):
            return value if value.startswith("0x") else "0x" + value
        rendered = value.hex()
        return rendered if rendered.startswith("0x") else "0x" + rendered

    @classmethod
    def _normalize(cls, value: Any) -> Any:
        if isinstance(value, (bytes, bytearray)) or hasattr(value, "hex") and not isinstance(value, str):
            try:
                return cls._hex(value)
            except Exception:
                pass
        if isinstance(value, (tuple, list)):
            return [cls._normalize(item) for item in value]
        return value
