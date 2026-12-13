from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from .idempotency import action_hash
from .models import ChainAction


class EVMAdapter:
    def __init__(
        self,
        chain_url: str = "http://127.0.0.1:8545",
        artifact_path: str | Path = "artifacts/hardhat/contracts/ZeroTrustIntentGateway.sol/ZeroTrustIntentGateway.json",
    ):
        from web3 import Web3

        self.Web3 = Web3
        self.w3 = Web3(Web3.HTTPProvider(chain_url))
        self.artifact_path = Path(artifact_path)
        self.account: str | None = None
        self.contract: Any = None

    def wait_ready(self, timeout_s: float = 30.0) -> None:
        deadline = time.time() + timeout_s
        while time.time() < deadline:
            if self.w3.is_connected():
                return
            time.sleep(0.25)
        raise RuntimeError("EVM JSON-RPC endpoint did not become ready")

    def deploy(self) -> str:
        self.wait_ready()
        accounts = self.w3.eth.accounts
        if not accounts:
            raise RuntimeError("no local EVM accounts available")
        self.account = accounts[0]
        artifact = json.loads(self.artifact_path.read_text(encoding="utf-8"))
        contract_factory = self.w3.eth.contract(abi=artifact["abi"], bytecode=artifact["bytecode"])
        started = time.perf_counter()
        tx_hash = contract_factory.constructor().transact({"from": self.account, "gas": 8_000_000})
        receipt = self.w3.eth.wait_for_transaction_receipt(tx_hash)
        self.contract = self.w3.eth.contract(address=receipt.contractAddress, abi=artifact["abi"])
        self.deploy_ms = (time.perf_counter() - started) * 1000.0
        return str(receipt.contractAddress)

    def setup_policy(self, devices: dict[str, tuple[int, list[str]]]) -> None:
        self._require_contract()
        service_required = {
            "admission-api": 1,
            "telemetry-store": 1,
            "quality-image-store": 2,
            "plc-command": 3,
            "security-monitor": 1,
        }
        configured_services: set[str] = set()
        for device, (level, services) in devices.items():
            self._transact(
                self.contract.functions.registerDevice(
                    self._bytes32(device),
                    self.Web3.keccak(text=f"credential:{device}"),
                    f"edge-cell/{device[-6:]}",
                    int(level),
                )
            )
            for service in services:
                if service in configured_services:
                    continue
                configured_services.add(service)
                self._transact(
                    self.contract.functions.setServicePolicy(
                        self._bytes32(service),
                        service_required.get(service, max(1, min(3, int(level)))),
                        True,
                        1,
                    )
                )

    def anchor(self, action: ChainAction) -> dict[str, float | int | str]:
        self._require_contract()
        function = self.contract.functions.anchorAccessDecision(
            self._bytes32(action.idempotency_key),
            self._bytes32(action.device_id or action.device_address),
            self._bytes32(action.service_id or action.service),
            action.intent,
            self._bytes32(action.request_hash or action.digest),
            int(action.required_level),
            int(action.policy_version),
        )
        return self._transact(function)

    def record_audit(self, action: ChainAction) -> dict[str, float | int | str]:
        self._require_contract()
        function = self.contract.functions.recordSecurityAlert(
            self._bytes32(action.idempotency_key),
            self._bytes32(action.device_id or action.device_address),
            action.intent if action.intent else "policy_denied",
            self._bytes32(action.request_hash or action.digest),
        )
        return self._transact(function)

    def batch_anchor(self, actions: list[ChainAction]) -> dict[str, float | int | str]:
        self._require_contract()
        batch_id = self._bytes32(action_hash(actions[0])) if actions else self._bytes32("0x" + "0" * 64)
        function = self.contract.functions.batchAuditEvents(
            batch_id,
            [self._bytes32(action.idempotency_key) for action in actions],
            [self._bytes32(action.device_id or action.device_address) for action in actions],
            [self._bytes32(action.service_id or action.service) for action in actions],
            [action.intent for action in actions],
            [self._bytes32(action.request_hash or action.digest) for action in actions],
            [int(action.required_level) for action in actions],
            [int(action.policy_version) for action in actions],
        )
        return self._transact(function)

    def _transact(self, function: Any) -> dict[str, float | int | str]:
        started = time.perf_counter()
        tx_hash = function.transact({"from": self.account, "gas": 8_000_000})
        receipt = self.w3.eth.wait_for_transaction_receipt(tx_hash)
        return {
            "tx_hash": tx_hash.hex(),
            "gas_used": int(receipt.gasUsed),
            "tx_ms": (time.perf_counter() - started) * 1000.0,
        }

    def _bytes32(self, value: str) -> bytes:
        if value.startswith("0x") and len(value) == 66:
            return bytes.fromhex(value[2:])
        return self.Web3.keccak(text=value)

    def _addr(self, value: str) -> str:
        return self.Web3.to_checksum_address(value)

    def _require_contract(self) -> None:
        if self.contract is None or self.account is None:
            raise RuntimeError("contract not deployed")
