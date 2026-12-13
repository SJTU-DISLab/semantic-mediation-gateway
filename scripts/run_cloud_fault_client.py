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
from intent_gateway.ingress import DeviceAgentClient, create_client_ssl_context
from intent_gateway.models import COMMAND_EXECUTION, DATA_UPLOAD, DEVICE_ADMISSION, SECURITY_ALERT, SERVICE_ACCESS, ServicePolicy
from intent_gateway.policy import DeviceProfile, SafeSetPolicyEngine
from intent_gateway.protocol import Capability, OperationEnvelope, identifier_hash
from intent_gateway.reservation import Web3ReservationClient
from intent_gateway.transport import RemoteFEPClient


def operation(counter: int) -> OperationEnvelope:
    address = counter % 60_000
    return OperationEnvelope(
        principal_hash=identifier_hash("device-alpha"),
        device_epoch=3,
        monotonic_counter=counter,
        protocol="modbus/tcp",
        service_scope="plc-command",
        resource_scope=f"holding-register:{address}",
        function="write_single_register",
        payload={"address": address, "value": counter % 65_536, "payload_schema": "register-write-v1"},
        trace_id=f"fault-{counter}",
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


def policy_root() -> str:
    values = policies()
    return SafeSetPolicyEngine(
        {"device-alpha": DeviceProfile(3, frozenset(values), device_id="device-alpha")}, values
    ).policy_root


async def request(args: argparse.Namespace, counter: int, gateway: str) -> dict[str, Any]:
    item = operation(counter)
    client = DeviceAgentClient(
        gateway,
        8443,
        create_client_ssl_context(args.ca, args.cert, args.key),
        "device-alpha",
    )
    started = time.perf_counter_ns()
    try:
        response = await asyncio.wait_for(client.send(item), timeout=args.request_timeout)
    except Exception as exc:
        response = {"ok": False, "transport_error": type(exc).__name__}
    return {
        "counter": counter,
        "operation_key": item.operation_key(),
        "address": counter % 60_000,
        "elapsed_ms": (time.perf_counter_ns() - started) / 1_000_000,
        "response": response,
    }


async def race(args: argparse.Namespace) -> dict[str, Any]:
    semaphore = asyncio.Semaphore(args.concurrency)
    results: list[dict[str, Any]] = []
    progress_path = Path(args.output).parent.parent / "race-progress.json"

    async def one(index: int) -> None:
        async with semaphore:
            counter = args.counter + index
            attempts: list[list[dict[str, Any]]] = []
            pair: list[dict[str, Any]] = []
            executed = 0
            for attempt in range(args.race_retries + 1):
                pair = list(
                    await asyncio.gather(
                        request(args, counter, args.gateway[0]),
                        request(args, counter, args.gateway[1]),
                    )
                )
                attempts.append(pair)
                executed = sum(
                    bool(item["response"].get("ok"))
                    and bool(item["response"].get("result", {}).get("executed"))
                    for item in pair
                )
                if executed:
                    break
                if attempt < args.race_retries:
                    await asyncio.sleep(0.25)
            results.append(
                {
                    "counter": counter,
                    "operation_key": pair[0]["operation_key"],
                    "address": pair[0]["address"],
                    "executed_responses": executed,
                    "reasons": [item["response"].get("result", {}).get("reason", "transport_error") for item in pair],
                    "attempt_count": len(attempts),
                }
            )
            completed = len(results)
            if completed % args.concurrency == 0 or completed == args.operations:
                temporary = progress_path.with_suffix(".tmp")
                temporary.write_text(
                    json.dumps(
                        {
                            "schema_version": "intent-gateway.cloud-race-progress.v1",
                            "run_id": args.run_id,
                            "completed_operations": completed,
                            "expected_operations": args.operations,
                        },
                        indent=2,
                        sort_keys=True,
                    )
                    + "\n",
                    encoding="utf-8",
                )
                temporary.replace(progress_path)

    await asyncio.gather(*(one(index) for index in range(args.operations)))
    results.sort(key=lambda item: item["counter"])
    return {
        "schema_version": "intent-gateway.cloud-race.v1",
        "run_id": args.run_id,
        "operations": args.operations,
        "total_gateway_invocations": sum(2 * int(item["attempt_count"]) for item in results),
        "retried_operations": sum(int(item["attempt_count"]) > 1 for item in results),
        "response_violations": sum(item["executed_responses"] not in {1, 2} for item in results),
        "results": results,
        # Both gateways may safely return the same durable receipt.  The master
        # process separately gates the claim on one PostgreSQL admission and
        # one backend event per operation key.
        "passed": len(results) == args.operations
        and all(item["executed_responses"] in {1, 2} for item in results),
    }


def make_capability(args: argparse.Namespace) -> dict[str, Any]:
    signer = EthereumSigner(Path(args.gateway_key).read_text(encoding="utf-8").strip())
    reservation = Web3ReservationClient(
        args.rpc, args.contract_artifact, args.contract, signer, receipt_timeout_s=30
    ).get(operation(args.counter).operation_key())
    if reservation is None:
        raise RuntimeError("reservation is absent")
    item = operation(args.counter)
    capability = Capability(
        operation_key=item.operation_key(),
        request_hash=item.request_hash(),
        scope=item.execution_scope,
        fence=reservation.fence,
        policy_root=policy_root(),
        expires_at=time.time() + 300,
        reservation_block=reservation.block_number,
        owner=reservation.owner,
        gateway_address=signer.address,
    )
    capability = capability.with_signature(signer.sign_payload(capability))
    return {"capability": capability.to_dict(), "envelope": item.to_dict()}


def reservation(args: argparse.Namespace) -> dict[str, Any]:
    signer = EthereumSigner(Path(args.gateway_key).read_text(encoding="utf-8").strip())
    value = Web3ReservationClient(
        args.rpc, args.contract_artifact, args.contract, signer, receipt_timeout_s=30
    ).get(operation(args.counter).operation_key())
    return {
        "operation_key": operation(args.counter).operation_key(),
        "present": value is not None,
        "state": value.state.value if value else None,
        "fence": value.fence if value else None,
        "reservation_block": value.block_number if value else None,
    }


def send_capability(args: argparse.Namespace) -> dict[str, Any]:
    value = json.loads(Path(args.capability_file).read_text(encoding="utf-8"))
    client = RemoteFEPClient(
        args.fep_host,
        9443,
        create_client_ssl_context(args.ca, args.fep_client_cert, args.fep_client_key),
        timeout_s=30,
    )
    try:
        client.execute(Capability.from_dict(value["capability"]), OperationEnvelope.from_dict(value["envelope"]))
        return {"rejected": False, "error": ""}
    except Exception as exc:
        return {"rejected": True, "error": type(exc).__name__}


def main() -> None:
    parser = argparse.ArgumentParser(description="Fault and competition client for the cloud experiment.")
    parser.add_argument(
        "command", choices=("describe", "request", "race", "make-capability", "reservation", "send-capability")
    )
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--gateway", action="append", default=[])
    parser.add_argument("--counter", type=int, required=True)
    parser.add_argument("--operations", type=int, default=1000)
    parser.add_argument("--concurrency", type=int, default=16)
    parser.add_argument("--request-timeout", type=float, default=120.0)
    parser.add_argument("--race-retries", type=int, default=2)
    parser.add_argument("--ca", required=True)
    parser.add_argument("--cert")
    parser.add_argument("--key")
    parser.add_argument("--gateway-key")
    parser.add_argument("--rpc")
    parser.add_argument("--contract")
    parser.add_argument("--contract-artifact")
    parser.add_argument("--fep-host")
    parser.add_argument("--fep-client-cert")
    parser.add_argument("--fep-client-key")
    parser.add_argument("--capability-file")
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    if args.command == "describe":
        item = operation(args.counter)
        result = {"operation_key": item.operation_key(), "address": args.counter % 60_000}
    elif args.command == "request":
        result = asyncio.run(request(args, args.counter, args.gateway[0]))
    elif args.command == "race":
        result = asyncio.run(race(args))
    elif args.command == "make-capability":
        result = make_capability(args)
    elif args.command == "reservation":
        result = reservation(args)
    else:
        result = send_capability(args)
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({key: value for key, value in result.items() if key not in {"results", "capability", "envelope"}}))


if __name__ == "__main__":
    main()
