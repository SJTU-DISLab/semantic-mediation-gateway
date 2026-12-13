from __future__ import annotations

import argparse
import asyncio
import json
import os
import signal
import socketserver
import struct
import sys
import threading
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import psycopg

from intent_gateway.backends import ModbusTCPAdapter, MQTTAdapter
from intent_gateway.crypto import EthereumSigner
from intent_gateway.durable import PostgreSQLDurableStore, SQLiteDurableStore
from intent_gateway.fep import FencingExecutionProxy
from intent_gateway.finality import Web3FinalizedReservationReader
from intent_gateway.gateway import Gateway, GatewayResult
from intent_gateway.ingress import MTLSIngress, create_server_ssl_context
from intent_gateway.intent import DeclaredIntentRecognizer, RuleIntentRecognizer
from intent_gateway.models import (
    COMMAND_EXECUTION,
    DATA_UPLOAD,
    DEVICE_ADMISSION,
    SECURITY_ALERT,
    SERVICE_ACCESS,
    ServicePolicy,
)
from intent_gateway.policy import DeviceProfile, SafeSetPolicyEngine
from intent_gateway.protocol import OperationEnvelope
from intent_gateway.reservation import Web3ReservationClient
from intent_gateway.transport import MTLSFEPServer, RemoteFEPClient
from intent_gateway.ingress import create_client_ssl_context


class ModbusThreadingTCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def read_key(path: str) -> str:
    value = Path(path).read_text(encoding="utf-8").strip()
    if not value.startswith("0x") or len(value) != 66:
        raise ValueError("Ethereum key file is not a 32-byte hex private key")
    return value


def service_policies() -> dict[str, ServicePolicy]:
    return {
        "device-admission": ServicePolicy("device-admission", 1, frozenset({DEVICE_ADMISSION})),
        "plc-read": ServicePolicy("plc-read", 2, frozenset({SERVICE_ACCESS})),
        "telemetry": ServicePolicy("telemetry", 2, frozenset({DATA_UPLOAD})),
        "plc-command": ServicePolicy("plc-command", 3, frozenset({COMMAND_EXECUTION})),
        "maintenance-command": ServicePolicy("maintenance-command", 3, frozenset({COMMAND_EXECUTION})),
        "security-monitor": ServicePolicy("security-monitor", 1, frozenset({SECURITY_ALERT})),
    }


def policy_engine(context_signer: str) -> SafeSetPolicyEngine:
    policies = service_policies()
    return SafeSetPolicyEngine(
        {"device-alpha": DeviceProfile(3, frozenset(policies), device_id="device-alpha")},
        policies,
        trusted_issuers=frozenset({"intent-gateway-cloud-ca"}),
        context_signer_addresses=frozenset({context_signer}),
    )


def gateway_result(value: GatewayResult) -> dict[str, Any]:
    return {
        "operation_key": value.operation_key,
        "request_hash": value.request_hash,
        "allowed": value.allowed,
        "policy_allowed": value.policy_decision.allowed,
        "executed": value.executed,
        "high_risk": value.high_risk,
        "reason": value.reason,
        "candidates": list(value.assessment.candidates),
        "receipt": value.receipt.to_dict() if value.receipt else None,
        "reservation_state": value.reservation.state.value if value.reservation else None,
        "fence": value.reservation.fence if value.reservation else None,
        "timings_ms": dict(value.timings_ms),
        "backend_response_hex": value.backend_response.hex() if value.backend_response is not None else None,
    }


async def run_gateway(args: argparse.Namespace) -> None:
    signer = EthereumSigner(read_key(args.gateway_key))
    reservation = Web3ReservationClient(
        args.rpc,
        args.contract_artifact,
        args.contract,
        signer,
        receipt_timeout_s=args.timeout,
        confirmations=args.confirmations,
    )
    fep_client = RemoteFEPClient(
        args.fep_host,
        args.fep_port,
        create_client_ssl_context(args.ca, args.fep_client_cert, args.fep_client_key),
        timeout_s=args.timeout,
    )
    store = SQLiteDurableStore(args.database)
    policy = policy_engine(signer.address)
    gateway = Gateway(
        args.gateway_id,
        signer,
        RuleIntentRecognizer(),
        policy,
        reservation,
        fep_client,
        store,
        lease_s=args.lease,
        certificate_ttl_s=min(args.lease - 1, args.certificate_ttl),
        fault_hook=ControlFileFaultHook(args.fault_control) if args.fault_control else None,
    )

    async def recover_outbox() -> None:
        while True:
            try:
                recovered = await asyncio.get_running_loop().run_in_executor(None, gateway.recover_outbox)
                if recovered:
                    print(json.dumps({"event": "gateway_outbox_recovered", "count": len(recovered)}), flush=True)
            except Exception as exc:
                print(json.dumps({"event": "gateway_outbox_recovery_error", "error": type(exc).__name__}), flush=True)
            await asyncio.sleep(1.0)

    explicit_gateways = {}

    async def handler(context: Any, envelope: OperationEnvelope, declared: str | None = None) -> dict[str, Any]:
        selected = gateway
        if args.recognition_mode in {"explicit", "comparison"} and declared is not None:
            if declared not in explicit_gateways:
                explicit_gateways[declared] = Gateway(
                    args.gateway_id, signer, DeclaredIntentRecognizer(declared), policy,
                    reservation, fep_client, store, lease_s=args.lease,
                    certificate_ttl_s=min(args.lease - 1, args.certificate_ttl),
                )
            selected = explicit_gateways[declared]
        loop = asyncio.get_running_loop()
        result = await loop.run_in_executor(None, selected.execute, context, envelope)
        return gateway_result(result)

    ingress = MTLSIngress(
        create_server_ssl_context(args.ca, args.ingress_cert, args.ingress_key),
        signer,
        handler,
        accept_declared_intent=args.recognition_mode in {"explicit", "comparison"},
        require_declared_intent=args.recognition_mode != "comparison",
    )
    await ingress.start(args.host, args.port)
    recovery_task = asyncio.create_task(recover_outbox())
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for event in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(event, stop.set)
        except NotImplementedError:
            pass
    await stop.wait()
    recovery_task.cancel()
    try:
        await recovery_task
    except asyncio.CancelledError:
        pass
    await ingress.close()
    store.close()


def run_fep(args: argparse.Namespace) -> None:
    signer = EthereumSigner(read_key(args.fep_key))
    store = PostgreSQLDurableStore(lambda: psycopg.connect(args.postgres_dsn),
                                   serialization_retries=args.serialization_retries)
    store.initialize()
    finality = Web3FinalizedReservationReader(
        args.validator_rpc,
        args.contract_artifact,
        args.contract,
        quorum=3,
    )
    fep = FencingExecutionProxy(
        store,
        signer,
        {
            "modbus": ModbusTCPAdapter(args.modbus_host, args.modbus_port, timeout_s=args.timeout),
            "mqtt": MQTTAdapter(args.mqtt_host, args.mqtt_port, timeout_s=args.timeout),
        },
        trusted_gateway_addresses=frozenset(args.gateway_address),
        finality_reader=finality,
        fault_hook=ControlFileFaultHook(args.fault_control) if args.fault_control else None,
    )
    recovered = fep.recover_uncertain()
    if recovered:
        print(json.dumps({"event": "fep_recovered_uncertain", "count": len(recovered)}), flush=True)
    server = MTLSFEPServer(
        args.host,
        args.port,
        create_server_ssl_context(args.ca, args.server_cert, args.server_key),
        fep,
        allowed_client_common_names=frozenset({"gateway-a", "gateway-b"}),
    )
    server.serve_forever()


class ModbusState:
    def __init__(self, event_log: str | None = None):
        self.registers: dict[int, int] = {}
        self.lock = threading.Lock()
        self.executions: list[dict[str, int]] = []
        self.event_log = Path(event_log) if event_log else None
        if self.event_log:
            self.event_log.parent.mkdir(parents=True, exist_ok=True)

    def record_write(self, address: int, value: int) -> None:
        event = {"address": address, "value": value, "timestamp_ns": time.time_ns()}
        self.registers[address] = value
        self.executions.append(event)
        if self.event_log:
            with self.event_log.open("a", encoding="utf-8") as stream:
                stream.write(json.dumps(event, sort_keys=True, separators=(",", ":")) + "\n")
                stream.flush()
                os.fsync(stream.fileno())


class ControlFileFaultHook:
    """One-shot, durable crash injection controlled from the service host."""

    def __init__(self, path: str):
        self.path = Path(path)

    def __call__(self, stage: str, operation_key: str) -> None:
        if not self.path.exists():
            return
        try:
            control = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return
        expected_key = str(control.get("operation_key", ""))
        if str(control.get("stage", "")) != stage or expected_key not in {"", operation_key}:
            return
        fired = self.path.with_suffix(self.path.suffix + ".fired")
        os.replace(self.path, fired)
        os._exit(137)


def run_modbus(args: argparse.Namespace) -> None:
    state = ModbusState(args.event_log)

    class Handler(socketserver.BaseRequestHandler):
        def handle(self) -> None:
            header = self.request.recv(7)
            if len(header) != 7:
                return
            transaction, protocol, length, unit = struct.unpack(">HHHB", header)
            pdu = self.request.recv(length - 1)
            if not pdu:
                return
            function = pdu[0]
            if function == 6 and len(pdu) == 5:
                address, value = struct.unpack(">HH", pdu[1:])
                with state.lock:
                    state.record_write(address, value)
                response = pdu
            elif function == 3 and len(pdu) == 5:
                address, quantity = struct.unpack(">HH", pdu[1:])
                with state.lock:
                    values = [state.registers.get(address + offset, 0) for offset in range(quantity)]
                response = bytes([3, quantity * 2]) + b"".join(struct.pack(">H", value) for value in values)
            else:
                response = bytes([function | 0x80, 1])
            self.request.sendall(struct.pack(">HHHB", transaction, protocol, len(response) + 1, unit) + response)

    server = ModbusThreadingTCPServer((args.host, args.port), Handler)
    server.serve_forever()


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(description="Run one cloud experiment role.")
    commands = root.add_subparsers(dest="role", required=True)
    gateway = commands.add_parser("gateway")
    gateway.add_argument("--recognition-mode", choices=("rules", "explicit", "comparison"), default="rules")
    gateway.add_argument("--gateway-id", required=True)
    gateway.add_argument("--gateway-key", required=True)
    gateway.add_argument("--rpc", required=True)
    gateway.add_argument("--contract", required=True)
    gateway.add_argument("--contract-artifact", required=True)
    gateway.add_argument("--fep-host", required=True)
    gateway.add_argument("--fep-port", type=int, default=9443)
    gateway.add_argument("--ca", required=True)
    gateway.add_argument("--ingress-cert", required=True)
    gateway.add_argument("--ingress-key", required=True)
    gateway.add_argument("--fep-client-cert", required=True)
    gateway.add_argument("--fep-client-key", required=True)
    gateway.add_argument("--database", default="/state/gateway.sqlite")
    gateway.add_argument("--host", default="0.0.0.0")
    gateway.add_argument("--port", type=int, default=8443)
    gateway.add_argument("--timeout", type=float, default=30.0)
    gateway.add_argument("--lease", type=float, default=60.0)
    gateway.add_argument("--certificate-ttl", type=float, default=45.0)
    gateway.add_argument("--confirmations", type=int, default=1)
    gateway.add_argument("--fault-control")

    fep = commands.add_parser("fep")
    fep.add_argument("--fep-key", required=True)
    fep.add_argument("--validator-rpc", action="append", required=True)
    fep.add_argument("--contract", required=True)
    fep.add_argument("--contract-artifact", required=True)
    fep.add_argument("--postgres-dsn", required=True)
    fep.add_argument("--modbus-host", default="127.0.0.1")
    fep.add_argument("--modbus-port", type=int, default=1502)
    fep.add_argument("--mqtt-host", default="127.0.0.1")
    fep.add_argument("--mqtt-port", type=int, default=1883)
    fep.add_argument("--gateway-address", action="append", required=True)
    fep.add_argument("--ca", required=True)
    fep.add_argument("--server-cert", required=True)
    fep.add_argument("--server-key", required=True)
    fep.add_argument("--host", default="0.0.0.0")
    fep.add_argument("--port", type=int, default=9443)
    fep.add_argument("--timeout", type=float, default=30.0)
    fep.add_argument("--serialization-retries", type=int, default=12)
    fep.add_argument("--fault-control")

    modbus = commands.add_parser("modbus")
    modbus.add_argument("--host", default="0.0.0.0")
    modbus.add_argument("--port", type=int, default=1502)
    modbus.add_argument("--event-log")
    return root


def main() -> None:
    args = parser().parse_args()
    if args.role == "gateway":
        asyncio.run(run_gateway(args))
    elif args.role == "fep":
        run_fep(args)
    else:
        run_modbus(args)


if __name__ == "__main__":
    main()
