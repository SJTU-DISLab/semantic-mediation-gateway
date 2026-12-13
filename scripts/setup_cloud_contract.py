from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from web3 import Web3
from web3.middleware import geth_poa_middleware

from intent_gateway.crypto import EthereumSigner
from intent_gateway.policy import DeviceProfile, SafeSetPolicyEngine
from intent_gateway.models import (
    COMMAND_EXECUTION,
    DATA_UPLOAD,
    DEVICE_ADMISSION,
    SECURITY_ALERT,
    SERVICE_ACCESS,
    ServicePolicy,
)


def policies() -> dict[str, ServicePolicy]:
    return {
        "device-admission": ServicePolicy("device-admission", 1, frozenset({DEVICE_ADMISSION})),
        "plc-read": ServicePolicy("plc-read", 2, frozenset({SERVICE_ACCESS})),
        "telemetry": ServicePolicy("telemetry", 2, frozenset({DATA_UPLOAD})),
        "plc-command": ServicePolicy("plc-command", 3, frozenset({COMMAND_EXECUTION})),
        "maintenance-command": ServicePolicy("maintenance-command", 3, frozenset({COMMAND_EXECUTION})),
        "security-monitor": ServicePolicy("security-monitor", 1, frozenset({SECURITY_ALERT})),
    }


def transact(w3: Web3, signer: EthereumSigner, function: Any) -> Any:
    account = w3.to_checksum_address(signer.address)
    transaction = function.build_transaction(
        {
            "from": account,
            "nonce": w3.eth.get_transaction_count(account, "pending"),
            "chainId": int(w3.eth.chain_id),
            "gasPrice": 0,
        }
    )
    transaction["gas"] = max(150_000, int(w3.eth.estimate_gas(transaction) * 1.25))
    signed = w3.eth.account.sign_transaction(transaction, signer.private_key_hex)
    raw = getattr(signed, "raw_transaction", getattr(signed, "rawTransaction", None))
    receipt = w3.eth.wait_for_transaction_receipt(w3.eth.send_raw_transaction(raw), timeout=180)
    if int(receipt.status) != 1:
        raise RuntimeError("contract setup transaction reverted")
    return receipt


def receipt_json(receipt: Any) -> dict[str, Any]:
    return {
        "transaction_hash": receipt.transactionHash.hex(),
        "block_number": int(receipt.blockNumber),
        "gas_used": int(receipt.gasUsed),
        "status": int(receipt.status),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Deploy and initialize the cloud reservation contract.")
    parser.add_argument("--rpc", required=True)
    parser.add_argument("--validator-rpc", action="append", required=True)
    parser.add_argument("--artifact", required=True)
    parser.add_argument("--admin-key", required=True)
    parser.add_argument("--gateway-address", action="append", required=True)
    parser.add_argument("--fep-address", required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    if len(args.validator_rpc) != 4 or len(set(args.validator_rpc)) != 4:
        parser.error("exactly four distinct validator RPC endpoints are required")
    if len(args.gateway_address) != 2:
        parser.error("exactly two gateway addresses are required")

    w3 = Web3(Web3.HTTPProvider(args.rpc))
    w3.middleware_onion.inject(geth_poa_middleware, layer=0)
    if not w3.is_connected() or int(w3.eth.chain_id) != 1337:
        raise SystemExit("cloud QBFT chain-id 1337 is not ready")
    admin = EthereumSigner(Path(args.admin_key).read_text(encoding="utf-8").strip())
    artifact = json.loads(Path(args.artifact).read_text(encoding="utf-8"))
    factory = w3.eth.contract(abi=artifact["abi"], bytecode=artifact["bytecode"])
    receipts: list[dict[str, Any]] = []
    deployed = transact(w3, admin, factory.constructor())
    receipts.append(receipt_json(deployed))
    address = w3.to_checksum_address(deployed.contractAddress)
    contract = w3.eth.contract(address=address, abi=artifact["abi"])
    for gateway in args.gateway_address:
        receipts.append(receipt_json(transact(w3, admin, contract.functions.setGateway(gateway, True))))
    receipts.append(receipt_json(transact(w3, admin, contract.functions.setFepSigner(args.fep_address, True))))
    policy = SafeSetPolicyEngine(
        {"device-alpha": DeviceProfile(3, frozenset(policies()), device_id="device-alpha")},
        policies(),
    )
    latest = w3.eth.get_block("latest")
    receipts.append(
        receipt_json(
            transact(
                w3,
                admin,
                contract.functions.publishPolicy(
                    bytes.fromhex(policy.policy_root[2:]),
                    1,
                    int(latest.timestamp),
                    int(latest.timestamp) + 60 * 60 * 72,
                ),
            )
        )
    )
    target = max(item["block_number"] for item in receipts)
    deadline = time.time() + 180
    observations: list[dict[str, Any]] = []
    while time.time() < deadline:
        observations = []
        for reader_index, url in enumerate(args.validator_rpc, 1):
            reader = Web3(Web3.HTTPProvider(url))
            reader.middleware_onion.inject(geth_poa_middleware, layer=0)
            try:
                height = int(reader.eth.block_number)
                block_hash = reader.eth.get_block(target).hash.hex() if height >= target else ""
                observations.append(
                    {"reader": f"validator-{reader_index}", "height": height, "target_hash": block_hash}
                )
            except Exception:
                observations.append(
                    {"reader": f"validator-{reader_index}", "height": -1, "target_hash": ""}
                )
        hashes = [item["target_hash"] for item in observations if item["target_hash"]]
        if len(hashes) == 4 and len(set(hashes)) == 1:
            break
        time.sleep(1)
    else:
        raise SystemExit("four validators did not converge on the contract setup block")
    result = {
        "schema_version": "intent-gateway.cloud-contract.v1",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "run_id": args.run_id,
        "chain_id": int(w3.eth.chain_id),
        "contract_address": address,
        "admin_address": admin.address,
        "gateway_addresses": args.gateway_address,
        "fep_address": args.fep_address,
        "policy_root": policy.policy_root,
        "transactions": receipts,
        "validator_agreement": observations,
        "passed": True,
    }
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
