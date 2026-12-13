from __future__ import annotations

import json
import socket
import socketserver
import ssl
import struct
import threading
from typing import Any, Mapping, Protocol

from cryptography import x509
from cryptography.x509.oid import NameOID

from .backends import BackendResult
from .fep import AdmissionInProgress, ExecutionUncertain, FEPError, FencingExecutionProxy, InvalidCapability
from .protocol import Capability, ExecutionReceipt, OperationEnvelope, canonical_json, sha256_hex


class FEPClient(Protocol):
    def execute(self, capability: Capability, envelope: OperationEnvelope) -> ExecutionReceipt: ...

    def execute_low_risk(self, envelope: OperationEnvelope) -> tuple[BackendResult, ExecutionReceipt]: ...

    def get_response(self, envelope: OperationEnvelope, receipt: ExecutionReceipt) -> bytes | None: ...


class FEPTransportError(FEPError):
    pass


def _send_json(stream: socket.socket, value: Mapping[str, Any]) -> None:
    encoded = canonical_json(value).encode("utf-8")
    stream.sendall(struct.pack(">I", len(encoded)) + encoded)


def _receive_json(stream: socket.socket, max_bytes: int = 1_048_576) -> dict[str, Any]:
    length = struct.unpack(">I", _receive_exact(stream, 4))[0]
    if length <= 0 or length > max_bytes:
        raise FEPTransportError("invalid FEP transport message length")
    value = json.loads(_receive_exact(stream, length).decode("utf-8"))
    if not isinstance(value, dict):
        raise FEPTransportError("FEP transport message must be an object")
    return value


def _receive_exact(stream: socket.socket, length: int) -> bytes:
    value = bytearray()
    while len(value) < length:
        block = stream.recv(length - len(value))
        if not block:
            raise FEPTransportError("FEP transport closed before the message completed")
        value.extend(block)
    return bytes(value)


class RemoteFEPClient:
    def __init__(self, host: str, port: int, ssl_context: ssl.SSLContext, *, timeout_s: float = 30.0):
        self.host = host
        self.port = int(port)
        self.ssl_context = ssl_context
        self.timeout_s = float(timeout_s)
        self._local = threading.local()

    def execute(self, capability: Capability, envelope: OperationEnvelope) -> ExecutionReceipt:
        response = self._request(
            {
                "method": "execute",
                "capability": capability.to_dict(),
                "envelope": envelope.to_dict(),
            }
        )
        self._local.metrics = dict(response.get("timings_ms", {}))
        self._local.response = (envelope.operation_key(), envelope.request_hash(), response.get("response_hex"))
        return ExecutionReceipt.from_dict(response["receipt"])

    def get_response(self, envelope: OperationEnvelope, receipt: ExecutionReceipt) -> bytes | None:
        cached = getattr(self._local, "response", None)
        self._local.response = None
        if cached is not None and cached[:2] == (envelope.operation_key(), envelope.request_hash()):
            encoded = cached[2]
        else:
            value = self._request({"method": "get_response", "envelope": envelope.to_dict(),
                                   "receipt": receipt.to_dict()})
            encoded = value.get("response_hex")
        response = bytes.fromhex(encoded) if encoded is not None else None
        if response is not None and sha256_hex(response) != receipt.response_hash:
            raise FEPTransportError("backend response does not match the receipt digest")
        return response

    def pop_timings_ms(self) -> dict[str, float]:
        value = dict(getattr(self._local, "metrics", {}))
        self._local.metrics = {}
        return {str(key): float(item) for key, item in value.items()}

    def execute_low_risk(self, envelope: OperationEnvelope) -> tuple[BackendResult, ExecutionReceipt]:
        response = self._request({"method": "execute_low_risk", "envelope": envelope.to_dict()})
        backend = response["backend"]
        return (
            BackendResult(str(backend["status"]), bytes.fromhex(str(backend["response_hex"])), dict(backend["metadata"])),
            ExecutionReceipt.from_dict(response["receipt"]),
        )

    def _request(self, value: Mapping[str, Any]) -> dict[str, Any]:
        try:
            with socket.create_connection((self.host, self.port), timeout=self.timeout_s) as raw:
                raw.settimeout(self.timeout_s)
                with self.ssl_context.wrap_socket(raw, server_hostname=None) as secured:
                    _send_json(secured, value)
                    response = _receive_json(secured)
        except (OSError, ssl.SSLError, ValueError, json.JSONDecodeError) as exc:
            raise FEPTransportError(f"FEP mTLS request failed: {exc}") from exc
        if response.get("ok"):
            return dict(response["result"])
        error_type = str(response.get("error_type", "FEPTransportError"))
        message = str(response.get("error", "remote FEP rejected the request"))
        exception_type = {
            "InvalidCapability": InvalidCapability,
            "AdmissionInProgress": AdmissionInProgress,
            "ExecutionUncertain": ExecutionUncertain,
        }.get(error_type, FEPTransportError)
        raise exception_type(message)


class _ThreadingTLSServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, address: tuple[str, int], handler: type[socketserver.BaseRequestHandler], context: ssl.SSLContext):
        self.ssl_context = context
        super().__init__(address, handler)

    def get_request(self) -> tuple[socket.socket, Any]:
        raw, address = super().get_request()
        try:
            return self.ssl_context.wrap_socket(raw, server_side=True), address
        except Exception:
            raw.close()
            raise


class MTLSFEPServer:
    def __init__(
        self,
        host: str,
        port: int,
        ssl_context: ssl.SSLContext,
        fep: FencingExecutionProxy,
        *,
        allowed_client_common_names: frozenset[str] | None = None,
    ):
        self.fep = fep
        self.allowed_client_common_names = allowed_client_common_names or frozenset()
        outer = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                response: dict[str, Any]
                try:
                    outer._validate_peer(self.request)
                    request = _receive_json(self.request)
                    response = {"ok": True, "result": outer._dispatch(request)}
                except Exception as exc:
                    response = {
                        "ok": False,
                        "error_type": type(exc).__name__,
                        "error": str(exc),
                    }
                try:
                    _send_json(self.request, response)
                except OSError:
                    pass

        self.server = _ThreadingTLSServer((host, int(port)), Handler, ssl_context)

    def serve_forever(self) -> None:
        self.server.serve_forever(poll_interval=0.2)

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    def _validate_peer(self, stream: socket.socket) -> None:
        if not isinstance(stream, ssl.SSLSocket):
            raise FEPTransportError("FEP service requires TLS")
        certificate = stream.getpeercert(binary_form=True)
        if not certificate:
            raise FEPTransportError("FEP service requires a client certificate")
        if not self.allowed_client_common_names:
            return
        parsed = x509.load_der_x509_certificate(certificate)
        names = parsed.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        common_name = names[0].value if names else ""
        if common_name not in self.allowed_client_common_names:
            raise FEPTransportError("FEP client certificate common name is not authorized")

    def _dispatch(self, request: Mapping[str, Any]) -> dict[str, Any]:
        method = str(request.get("method", ""))
        envelope = OperationEnvelope.from_dict(request["envelope"])
        if method == "execute":
            capability = Capability.from_dict(request["capability"])
            receipt, timings = self.fep.execute_with_metrics(capability, envelope)
            try:
                response = self.fep.get_response(envelope, receipt)
            except FEPError as exc:
                # Admission/execution already happened. Do not expose a lookup
                # rejection as a pre-execution InvalidCapability to the gateway.
                raise FEPTransportError("durable response unavailable after execution") from exc
            return {"receipt": receipt.to_dict(), "timings_ms": timings,
                    "response_hex": response.hex() if response is not None else None}
        if method == "get_response":
            receipt = ExecutionReceipt.from_dict(request["receipt"])
            response = self.fep.get_response(envelope, receipt)
            return {"response_hex": response.hex() if response is not None else None}
        if method == "execute_low_risk":
            backend, receipt = self.fep.execute_low_risk(envelope)
            return {
                "backend": {
                    "status": backend.status,
                    "response_hex": backend.response.hex(),
                    "metadata": dict(backend.metadata),
                },
                "receipt": receipt.to_dict(),
            }
        raise FEPTransportError("unknown FEP transport method")
