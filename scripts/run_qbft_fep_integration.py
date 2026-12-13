from __future__ import annotations

import argparse
import json
import struct
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))

from web3 import Web3
from web3.middleware import geth_poa_middleware

from experiments.run_local_prototype import (
    command_envelope,
    device_profiles,
    service_policies,
    start_modbus_simulator,
)
from intent_gateway.auditor import Auditor
from intent_gateway.backends import MemoryBackend, ModbusTCPAdapter
from intent_gateway.crypto import EthereumSigner
from intent_gateway.durable import SQLiteDurableStore
from intent_gateway.fep import FencingExecutionProxy
from intent_gateway.finality import Web3FinalizedReservationReader
from intent_gateway.gateway import Gateway
from intent_gateway.intent import RuleIntentRecognizer
from intent_gateway.policy import SafeSetPolicyEngine
from intent_gateway.protocol import AuthenticatedContext, OperationEnvelope, identifier_hash
from intent_gateway.reservation import Web3ReservationClient


ACCOUNTS = json.loads((ROOT / "deploy/local/dev-accounts.json").read_text(encoding="utf-8"))["accounts"]
ARTIFACT = ROOT / "artifacts/hardhat/contracts/VerifiableReservationGateway.sol/VerifiableReservationGateway.json"


def normalize_receipt(receipt: Any) -> dict[str, Any]:
    return {
        "transaction_hash": receipt.transactionHash.hex(),
        "block_number": int(receipt.blockNumber),
        "gas_used": int(receipt.gasUsed),
        "status": int(receipt.status),
    }


def transact(w3: Web3, signer: EthereumSigner, function: Any) -> Any:
    account = w3.to_checksum_address(signer.address)
    transaction = function.build_transaction(
        {
            "from": account,
            "nonce": w3.eth.get_transaction_count(account, "pending"),
            "chainId": int(w3.eth.chain_id),
            "gasPrice": int(w3.eth.gas_price),
        }
    )
    transaction["gas"] = max(100_000, int(w3.eth.estimate_gas(transaction) * 1.2))
    signed = w3.eth.account.sign_transaction(transaction, signer.private_key_hex)
    raw = getattr(signed, "raw_transaction", getattr(signed, "rawTransaction", None))
    tx_hash = w3.eth.send_raw_transaction(raw)
    receipt = w3.eth.wait_for_transaction_receipt(tx_hash, timeout=120)
    if int(receipt.status) != 1:
        raise RuntimeError("QBFT setup transaction reverted")
    return receipt


def signed_context(signer: EthereumSigner, principal: str) -> AuthenticatedContext:
    now = time.time()
    value = AuthenticatedContext(
        principal=principal,
        certificate_fingerprint="0x" + "42" * 32,
        channel="mtls",
        issuer="local-test-ca",
        not_before=now - 60,
        not_after=now + 3600,
    )
    return value.with_signature(signer.sign_payload(value))


def main() -> None:
    parser = argparse.ArgumentParser(description="Run a live QBFT -> FEP -> Modbus high-risk integration smoke.")
    parser.add_argument("--rpc", default="http://127.0.0.1:18545", help="Gateway transaction RPC endpoint.")
    parser.add_argument(
        "--validator-rpc",
        action="append",
        dest="validator_rpcs",
        help="Validator RPC used by the FEP finality reader; repeat four times.",
    )
    parser.add_argument("--output", default="artifacts/local_prototype/results/qbft_fep_integration.json")
    parser.add_argument("--database", default="artifacts/local_prototype/runtime/qbft-fep-integration.sqlite")
    args = parser.parse_args()

    w3 = Web3(Web3.HTTPProvider(args.rpc))
    w3.middleware_onion.inject(geth_poa_middleware, layer=0)
    if not w3.is_connected() or int(w3.eth.chain_id) != 1337:
        raise SystemExit("a live chain-id 1337 QBFT endpoint is required")
    artifact = json.loads(ARTIFACT.read_text(encoding="utf-8"))
    admin = EthereumSigner(ACCOUNTS["admin"]["privateKey"])
    gateway_a_signer = EthereumSigner(ACCOUNTS["gatewayA"]["privateKey"])
    gateway_b_signer = EthereumSigner(ACCOUNTS["gatewayB"]["privateKey"])
    fep_signer = EthereumSigner(ACCOUNTS["fep"]["privateKey"])
    ingress_signer = EthereumSigner()

    factory = w3.eth.contract(abi=artifact["abi"], bytecode=artifact["bytecode"])
    deployment = transact(w3, admin, factory.constructor())
    contract_address = w3.to_checksum_address(deployment.contractAddress)
    contract = w3.eth.contract(address=contract_address, abi=artifact["abi"])

    policy = SafeSetPolicyEngine(
        device_profiles(),
        service_policies(),
        trusted_issuers=frozenset({"local-test-ca"}),
        context_signer_addresses=frozenset({ingress_signer.address}),
    )
    latest = w3.eth.get_block("latest")
    setup_receipts = [
        normalize_receipt(deployment),
        normalize_receipt(transact(w3, admin, contract.functions.setGateway(gateway_a_signer.address, True))),
        normalize_receipt(transact(w3, admin, contract.functions.setGateway(gateway_b_signer.address, True))),
        normalize_receipt(transact(w3, admin, contract.functions.setFepSigner(fep_signer.address, True))),
        normalize_receipt(
            transact(
                w3,
                admin,
                contract.functions.publishPolicy(
                    bytes.fromhex(policy.policy_root[2:]),
                    1,
                    int(latest.timestamp),
                    int(latest.timestamp) + 3600,
                ),
            )
        ),
    ]

    database = ROOT / args.database
    database.parent.mkdir(parents=True, exist_ok=True)
    for candidate in (database, Path(str(database) + "-wal"), Path(str(database) + "-shm")):
        if candidate.exists():
            candidate.unlink()
    store = SQLiteDurableStore(database)
    ledger = Web3ReservationClient(
        args.rpc,
        ARTIFACT,
        contract_address,
        gateway_a_signer,
        receipt_timeout_s=120,
    )
    validator_rpcs = args.validator_rpcs or [
        "http://127.0.0.1:18545",
        "http://127.0.0.1:18546",
        "http://127.0.0.1:18547",
        "http://127.0.0.1:18548",
    ]
    finality_reader = Web3FinalizedReservationReader(validator_rpcs, ARTIFACT, contract_address, quorum=3)
    port, simulator_thread, simulator_errors = start_modbus_simulator()
    adapter = ModbusTCPAdapter("127.0.0.1", port, timeout_s=5.0)
    fep = FencingExecutionProxy(
        store,
        fep_signer,
        {"modbus": adapter, "mqtt": MemoryBackend()},
        trusted_gateway_addresses=frozenset({gateway_a_signer.address, gateway_b_signer.address}),
        reservations=ledger,
        finality_reader=finality_reader,
    )
    gateway = Gateway(
        "gateway-a",
        gateway_a_signer,
        RuleIntentRecognizer(),
        policy,
        ledger,
        fep,
        store,
        lease_s=60,
        certificate_ttl_s=45,
    )

    envelope = command_envelope(900_001, resource="qbft/modbus/register:400")
    started = time.perf_counter()
    result = gateway.execute(signed_context(ingress_signer, "device-alpha"), envelope, high_risk=True)
    readback = adapter.execute(
        OperationEnvelope(
            identifier_hash("device-alpha"),
            1,
            900_002,
            "MODBUS_TCP",
            "plc-read",
            "qbft/modbus/register:400",
            "FC03",
            {"unit_id": 1, "address": int(envelope.payload["address"]), "quantity": 1},
            "qbft-live-readback",
        )
    )
    elapsed_ms = (time.perf_counter() - started) * 1000
    simulator_thread.join(timeout=5)
    readback_value = struct.unpack(">H", readback.response[-2:])[0]
    audit = Auditor(
        ledger,
        frozenset({gateway_a_signer.address, gateway_b_signer.address}),
        fep_signer.address,
        policy=policy,
    ).verify_success(envelope.operation_key())
    raw = contract.functions.getReservation(bytes.fromhex(envelope.operation_key()[2:])).call()
    passed = (
        result.reason == "finalized_success"
        and result.executed
        and int(raw[7]) == 3
        and str(raw[9]).lower() == fep_signer.address.lower()
        and readback_value == int(envelope.payload["value"])
        and audit.valid
        and not simulator_errors
    )
    output = {
        "schema_version": "intent-gateway.qbft-fep-integration.v2",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "measurement_kind": "host Gateway -> live four-validator QBFT -> SQLite FEP -> loopback Modbus/TCP",
        "physical_failure_domains": 1,
        "chain_id": int(w3.eth.chain_id),
        "contract": contract_address,
        "operation_key": envelope.operation_key(),
        "request_hash": envelope.request_hash(),
        "policy_root": policy.policy_root,
        "gateway_address": gateway_a_signer.address,
        "fep_address": fep_signer.address,
        "reservation_fence": int(raw[4]),
        "reservation_block": int(raw[6]),
        "terminal_state": "SUCCEEDED" if int(raw[7]) == 3 else str(int(raw[7])),
        "receipt_signer": str(raw[9]),
        "receipt_hash": result.receipt.receipt_hash if result.receipt else "",
        "receipt_contract_domain": result.receipt.verifying_contract if result.receipt else "",
        "fep_quorum_rpc_count": len(validator_rpcs),
        "gateway_result": result.reason,
        "durable_admission_state": store.get_admission(envelope.operation_key()).state.value,
        "modbus_readback_value": readback_value,
        "auditor_valid": audit.valid,
        "auditor_reasons": list(audit.reasons),
        "elapsed_ms_including_qbft_transactions": elapsed_ms,
        "setup_transaction_receipts": setup_receipts,
        "gateway_transaction_receipts": ledger.transaction_receipts,
        "simulator_errors": simulator_errors,
        "passed": passed,
        "boundary": "All validators share one host; elapsed time is a single smoke observation, not a performance estimate.",
    }
    store.close()
    destination = ROOT / args.output
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(output, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(output, indent=2, sort_keys=True))
    if not passed:
        raise SystemExit("live QBFT/FEP/Modbus integration smoke failed")


if __name__ == "__main__":
    main()
