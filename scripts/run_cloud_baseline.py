from __future__ import annotations

import argparse
import json
import ssl
import struct
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from socketserver import BaseRequestHandler, ThreadingTCPServer
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import psycopg

from intent_gateway.backends import ModbusTCPAdapter, MQTTAdapter
from intent_gateway.crypto import EthereumSigner
from intent_gateway.durable import PostgreSQLDurableStore
from intent_gateway.ingress import create_server_ssl_context
from intent_gateway.intent import RuleIntentRecognizer
from intent_gateway.models import COMMAND_EXECUTION
from intent_gateway.protocol import AdmissionState, ExecutionReceipt, OperationEnvelope, ProtocolObservation, ZERO_ADDRESS, sha256_hex


def backends() -> dict[str, Any]:
    return {
        "modbus": ModbusTCPAdapter("127.0.0.1", 1502, timeout_s=10),
        "mqtt": MQTTAdapter("127.0.0.1", 1883, timeout_s=10),
    }


def backend_for(values: dict[str, Any], envelope: OperationEnvelope) -> Any:
    protocol = envelope.protocol.lower()
    return values["modbus"] if protocol in {"modbus", "modbus/tcp", "modbus_tcp"} else values["mqtt"]


def execute_backend(values: dict[str, Any], envelope: OperationEnvelope) -> dict[str, Any]:
    started = time.perf_counter()
    assessment = RuleIntentRecognizer().assess(ProtocolObservation.from_envelope(envelope))
    recognized = time.perf_counter()
    if assessment.candidates != (COMMAND_EXECUTION,):
        raise ValueError("baseline policy rejects non-command observations")
    result = backend_for(values, envelope).execute(envelope)
    finished = time.perf_counter()
    return {
        "status": result.status,
        "response_hash": sha256_hex(result.response),
        "timings_ms": {
            "recognition_policy": (recognized - started) * 1000,
            "backend": (finished - recognized) * 1000,
        },
    }


def run_adapter(args: argparse.Namespace) -> None:
    values = backends()

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
            try:
                length = int(self.headers.get("Content-Length", "0"))
                envelope = OperationEnvelope.from_dict(json.loads(self.rfile.read(length)))
                response = {"ok": True, "result": execute_backend(values, envelope)}
                status = 200
            except Exception as exc:
                response = {"ok": False, "error": type(exc).__name__}
                status = 400
            encoded = json.dumps(response, sort_keys=True, separators=(",", ":")).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

        def log_message(self, _format: str, *_args: object) -> None:
            return

    ThreadingHTTPServer((args.host, args.port), Handler).serve_forever()


def run_postgres(args: argparse.Namespace) -> None:
    signer = EthereumSigner(Path(args.fep_key).read_text(encoding="utf-8").strip())
    store = PostgreSQLDurableStore(lambda: psycopg.connect(args.postgres_dsn))
    store.initialize()
    values = backends()

    class Handler(BaseRequestHandler):
        def handle(self) -> None:
            started = time.perf_counter()
            try:
                header = self._recv(4)
                length = struct.unpack(">I", header)[0]
                request = json.loads(self._recv(length))
                envelope = OperationEnvelope.from_dict(request["envelope"])
                assessment = RuleIntentRecognizer().assess(ProtocolObservation.from_envelope(envelope))
                recognized = time.perf_counter()
                if assessment.candidates != (COMMAND_EXECUTION,):
                    raise ValueError("baseline policy rejects non-command observations")
                admission = store.admit(
                    envelope.operation_key(), envelope.request_hash(), envelope.execution_scope, 1
                )
                admitted = time.perf_counter()
                if not admission.inserted and admission.record.receipt:
                    receipt = admission.record.receipt
                    backend_done = admitted
                elif not admission.inserted:
                    raise RuntimeError("duplicate operation has no durable receipt")
                else:
                    backend = backend_for(values, envelope).execute(envelope)
                    backend_done = time.perf_counter()
                    response_hash = sha256_hex(backend.response)
                    store.mark_forwarded(envelope.operation_key(), response_hash)
                    receipt = ExecutionReceipt(
                        operation_key=envelope.operation_key(),
                        fence=1,
                        request_hash=envelope.request_hash(),
                        scope=envelope.execution_scope,
                        admission_status=AdmissionState.RECEIPTED.value,
                        backend_status=backend.status,
                        response_hash=response_hash,
                        timestamp=time.time(),
                        fep_address=signer.address,
                        chain_id=0,
                        verifying_contract=ZERO_ADDRESS,
                        policy_root=sha256_hex("postgres-baseline-policy-v1"),
                        reservation_block=0,
                    ).with_receipt_hash()
                    receipt = receipt.with_signature(signer.sign_bytes(receipt.contract_payload_hash()))
                    store.save_receipt(receipt)
                persisted = time.perf_counter()
                response = {
                    "ok": True,
                    "result": {
                        "receipt": receipt.to_dict(),
                        "timings_ms": {
                            "recognition_policy": (recognized - started) * 1000,
                            "postgres_ordering": (admitted - recognized) * 1000,
                            "backend": (backend_done - admitted) * 1000,
                            "receipt_persistence": (persisted - backend_done) * 1000,
                        },
                    },
                }
            except Exception as exc:
                response = {"ok": False, "error": type(exc).__name__}
            encoded = json.dumps(response, sort_keys=True, separators=(",", ":")).encode()
            self.request.sendall(struct.pack(">I", len(encoded)) + encoded)

        def _recv(self, length: int) -> bytes:
            result = bytearray()
            while len(result) < length:
                value = self.request.recv(length - len(result))
                if not value:
                    raise ConnectionError("connection closed")
                result.extend(value)
            return bytes(result)

    context = create_server_ssl_context(args.ca, args.server_cert, args.server_key)

    class Server(ThreadingTCPServer):
        allow_reuse_address = True

        def get_request(self) -> tuple[Any, Any]:
            sock, address = super().get_request()
            return context.wrap_socket(sock, server_side=True), address

    Server((args.host, args.port), Handler).serve_forever()


def main() -> None:
    parser = argparse.ArgumentParser(description="Run cloud comparison baselines.")
    commands = parser.add_subparsers(dest="command", required=True)
    adapter = commands.add_parser("adapter")
    adapter.add_argument("--host", default="127.0.0.1")
    adapter.add_argument("--port", type=int, default=9080)
    postgres = commands.add_parser("postgres")
    postgres.add_argument("--host", default="0.0.0.0")
    postgres.add_argument("--port", type=int, default=9444)
    postgres.add_argument("--postgres-dsn", required=True)
    postgres.add_argument("--fep-key", required=True)
    postgres.add_argument("--ca", required=True)
    postgres.add_argument("--server-cert", required=True)
    postgres.add_argument("--server-key", required=True)
    args = parser.parse_args()
    run_adapter(args) if args.command == "adapter" else run_postgres(args)


if __name__ == "__main__":
    main()
