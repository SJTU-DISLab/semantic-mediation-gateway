from __future__ import annotations

import argparse
import asyncio
import json
import sys
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from intent_gateway.crypto import EthereumSigner
from intent_gateway.finality import Web3FinalizedReservationReader
from intent_gateway.ingress import DeviceAgentClient, create_client_ssl_context
from intent_gateway.protocol import ExecutionReceipt, OperationEnvelope, ReservationState, identifier_hash


def operation(counter: int, protocol: str) -> OperationEnvelope:
    if protocol == "modbus":
        address = counter % 60_000
        return OperationEnvelope(
            principal_hash=identifier_hash("device-alpha"),
            device_epoch=1,
            monotonic_counter=counter,
            protocol="modbus/tcp",
            service_scope="plc-command",
            resource_scope=f"holding-register:{address}",
            function="write_single_register",
            payload={
                "address": address,
                "value": (1000 + counter) % 65_536,
                "payload_schema": "register-write-v1",
            },
            trace_id=f"cloud-modbus-{counter}",
        )
    return OperationEnvelope(
        principal_hash=identifier_hash("device-alpha"),
        device_epoch=1,
        monotonic_counter=counter,
        protocol="mqtt",
        service_scope="maintenance-command",
        resource_scope=f"maintenance/line-a/command/{counter}",
        function="publish",
        payload={
            "topic": "maintenance/line-a/command",
            "message": {"setpoint": counter},
            "payload_schema": "maintenance-command-v1",
        },
        trace_id=f"cloud-mqtt-{counter}",
    )


async def send(
    host: str,
    port: int,
    ca: str,
    cert: str,
    key: str,
    envelope: OperationEnvelope,
) -> dict[str, Any]:
    client = DeviceAgentClient(
        host,
        port,
        create_client_ssl_context(ca, cert, key),
        "device-alpha",
    )
    started = time.perf_counter_ns()
    response = await client.send(envelope)
    elapsed_ms = (time.perf_counter_ns() - started) / 1_000_000
    if not response.get("ok"):
        raise RuntimeError(f"gateway rejected the mTLS request: {response.get('error', 'unknown error')}")
    result = dict(response["result"])
    result["client_end_to_end_ms"] = elapsed_ms
    return result


async def smoke(args: argparse.Namespace) -> dict[str, Any]:
    if len(args.gateway) != 2 or len(args.validator_rpc) != 4:
        raise ValueError("smoke requires two gateways and four validator RPC endpoints")
    envelopes = (operation(args.counter_start, "modbus"), operation(args.counter_start + 1, "mqtt"))
    results = await asyncio.gather(
        *(
            send(host, args.gateway_port, args.ca, args.cert, args.key, envelope)
            for host, envelope in zip(args.gateway, envelopes)
        )
    )
    finality = Web3FinalizedReservationReader(
        args.validator_rpc,
        args.contract_artifact,
        args.contract,
        quorum=3,
        read_timeout_s=15.0,
    )
    checks: list[dict[str, Any]] = []
    for envelope, result in zip(envelopes, results):
        if not result.get("allowed") or not result.get("executed"):
            raise RuntimeError(f"cloud gateway did not execute the operation: {result.get('reason')}")
        receipt = ExecutionReceipt.from_dict(result["receipt"])
        signature_valid = (
            receipt.receipt_hash.lower() == receipt.computed_receipt_hash().lower()
            and EthereumSigner.verify_bytes(
                receipt.contract_payload_hash(), receipt.signature, receipt.fep_address
            )
        )
        snapshot = finality.get_snapshot(envelope.operation_key())
        finalized = snapshot.state == ReservationState.FINALIZED_SUCCESS
        domain_valid = (
            receipt.chain_id == snapshot.chain_id
            and receipt.verifying_contract.lower() == snapshot.contract_address.lower()
            and receipt.reservation_block == snapshot.reservation_block
            and receipt.policy_root.lower() == snapshot.policy_root.lower()
        )
        if not signature_valid or not finalized or not domain_valid or len(snapshot.agreeing_readers) < 3:
            raise RuntimeError("receipt or finalized reservation evidence failed validation")
        checks.append(
            {
                "operation_key": envelope.operation_key(),
                "protocol": envelope.protocol,
                "gateway_reason": result["reason"],
                "receipt_signature_valid": signature_valid,
                "receipt_domain_valid": domain_valid,
                "finalized_success": finalized,
                "agreeing_validator_count": len(snapshot.agreeing_readers),
                "client_end_to_end_ms": result["client_end_to_end_ms"],
                "timings_ms": result.get("timings_ms", {}),
            }
        )
    return {
        "schema_version": "intent-gateway.cloud-smoke-workload.v1",
        "run_id": args.run_id,
        "checks": checks,
        "passed": len(checks) == 2 and all(item["agreeing_validator_count"] >= 3 for item in checks),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Run deterministic cloud experiment workloads.")
    commands = parser.add_subparsers(dest="command", required=True)
    command = commands.add_parser("smoke")
    command.add_argument("--run-id", required=True)
    command.add_argument("--gateway", action="append", required=True)
    command.add_argument("--gateway-port", type=int, default=8443)
    command.add_argument("--validator-rpc", action="append", required=True)
    command.add_argument("--contract", required=True)
    command.add_argument("--contract-artifact", required=True)
    command.add_argument("--ca", required=True)
    command.add_argument("--cert", required=True)
    command.add_argument("--key", required=True)
    command.add_argument("--counter-start", type=int, default=100)
    command.add_argument("--output", required=True)
    args = parser.parse_args()
    result = asyncio.run(smoke(args))
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"passed": result["passed"], "checks": len(result["checks"])}))


if __name__ == "__main__":
    main()
