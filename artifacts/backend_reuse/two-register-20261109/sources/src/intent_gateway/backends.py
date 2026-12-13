from __future__ import annotations

import json
import socket
import struct
import threading
from dataclasses import dataclass, field
from typing import Any, Mapping, Protocol

from .protocol import OperationEnvelope, canonical_json


class BackendError(RuntimeError):
    pass


@dataclass(frozen=True, slots=True)
class BackendResult:
    status: str
    response: bytes
    metadata: Mapping[str, Any] = field(default_factory=dict)


class BackendAdapter(Protocol):
    def execute(self, envelope: OperationEnvelope) -> BackendResult: ...


class MemoryBackend:
    """Deterministic backend used to test admission, never authorization."""

    def __init__(self, *, fail: bool = False):
        self.fail = fail
        self.executions: list[tuple[str, str]] = []
        self._lock = threading.Lock()

    def execute(self, envelope: OperationEnvelope) -> BackendResult:
        if self.fail:
            raise BackendError("injected backend failure")
        key = envelope.operation_key()
        with self._lock:
            self.executions.append((key, envelope.request_hash()))
        response = canonical_json({"operation_key": key, "status": "applied"}).encode("utf-8")
        return BackendResult("SUCCESS", response, {"adapter": "memory"})

    def execution_count(self, operation_key: str | None = None) -> int:
        with self._lock:
            if operation_key is None:
                return len(self.executions)
            return sum(key == operation_key for key, _ in self.executions)


class ModbusTCPAdapter:
    """Minimal Modbus/TCP client for FC01/02/03/04/05/06/15/16."""

    _ALIASES = {
        "read_coils": 1,
        "read_discrete_inputs": 2,
        "read_holding_registers": 3,
        "read_input_registers": 4,
        "write_single_coil": 5,
        "write_single_register": 6,
        "write_multiple_coils": 15,
        "write_multiple_registers": 16,
    }

    def __init__(self, host: str, port: int = 502, *, timeout_s: float = 3.0, unit_id: int = 1):
        self.host = host
        self.port = int(port)
        self.timeout_s = float(timeout_s)
        self.unit_id = int(unit_id)
        self._transaction_id = 0
        self._lock = threading.Lock()

    def execute(self, envelope: OperationEnvelope) -> BackendResult:
        function = self.function_code(envelope.function)
        pdu = self._request_pdu(function, envelope.payload)
        with self._lock:
            self._transaction_id = (self._transaction_id + 1) & 0xFFFF
            transaction_id = self._transaction_id
        unit_id = int(envelope.payload.get("unit_id", self.unit_id))
        request = struct.pack(">HHHB", transaction_id, 0, len(pdu) + 1, unit_id) + pdu
        try:
            with socket.create_connection((self.host, self.port), timeout=self.timeout_s) as client:
                client.settimeout(self.timeout_s)
                client.sendall(request)
                header = self._recv_exact(client, 7)
                response_transaction, protocol_id, length, response_unit = struct.unpack(">HHHB", header)
                response_pdu = self._recv_exact(client, length - 1)
        except (OSError, TimeoutError) as exc:
            raise BackendError(f"Modbus/TCP transport failed: {exc}") from exc
        if response_transaction != transaction_id or protocol_id != 0 or response_unit != unit_id:
            raise BackendError("Modbus/TCP response does not match the request")
        if not response_pdu:
            raise BackendError("empty Modbus/TCP response")
        if response_pdu[0] == function | 0x80:
            code = response_pdu[1] if len(response_pdu) > 1 else -1
            raise BackendError(f"Modbus exception response {code}")
        if response_pdu[0] != function:
            raise BackendError("unexpected Modbus function in response")
        return BackendResult(
            "SUCCESS",
            header + response_pdu,
            {"adapter": "modbus_tcp", "function_code": function, "unit_id": unit_id},
        )

    @classmethod
    def function_code(cls, value: str | int) -> int:
        if isinstance(value, int):
            code = value
        else:
            normalized = str(value).strip().lower().replace("-", "_")
            try:
                code = int(normalized[2:], 10) if normalized.startswith("fc") else int(normalized, 0)
            except ValueError:
                code = cls._ALIASES.get(normalized, -1)
        if code not in {1, 2, 3, 4, 5, 6, 15, 16}:
            raise BackendError(f"unsupported Modbus function {value}")
        return code

    @staticmethod
    def _request_pdu(function: int, payload: Mapping[str, Any]) -> bytes:
        address = int(payload.get("address", payload.get("start_address", payload.get("register", 0))))
        if not 0 <= address <= 0xFFFF:
            raise BackendError("Modbus address is out of range")
        if function in {1, 2, 3, 4}:
            quantity = int(payload.get("quantity", 1))
            if not 1 <= quantity <= 2000:
                raise BackendError("Modbus read quantity is out of range")
            return struct.pack(">BHH", function, address, quantity)
        if function == 5:
            value = 0xFF00 if bool(payload.get("value", True)) else 0x0000
            return struct.pack(">BHH", function, address, value)
        if function == 6:
            value = int(payload.get("value", 0))
            if not 0 <= value <= 0xFFFF:
                raise BackendError("Modbus register value is out of range")
            return struct.pack(">BHH", function, address, value)
        values = list(payload.get("values", []))
        if not values:
            raise BackendError("multiple-write functions require values")
        if function == 15:
            if len(values) > 1968:
                raise BackendError("too many coil values")
            packed = bytearray((len(values) + 7) // 8)
            for index, value in enumerate(values):
                if bool(value):
                    packed[index // 8] |= 1 << (index % 8)
            return struct.pack(">BHHB", function, address, len(values), len(packed)) + bytes(packed)
        if len(values) > 123 or any(not 0 <= int(value) <= 0xFFFF for value in values):
            raise BackendError("invalid multiple-register values")
        encoded = b"".join(struct.pack(">H", int(value)) for value in values)
        return struct.pack(">BHHB", function, address, len(values), len(encoded)) + encoded

    @staticmethod
    def _recv_exact(client: socket.socket, length: int) -> bytes:
        chunks = bytearray()
        while len(chunks) < length:
            chunk = client.recv(length - len(chunks))
            if not chunk:
                raise BackendError("backend closed the Modbus/TCP connection")
            chunks.extend(chunk)
        return bytes(chunks)


class MQTTAdapter:
    """Dependency-free MQTT 3.1.1 CONNECT and QoS-1 PUBLISH adapter."""

    def __init__(
        self,
        host: str,
        port: int = 1883,
        *,
        client_id: str = "intent-gateway-fep",
        username: str | None = None,
        password: str | None = None,
        timeout_s: float = 3.0,
        keepalive_s: int = 30,
    ):
        self.host = host
        self.port = int(port)
        self.client_id = client_id
        self.username = username
        self.password = password
        self.timeout_s = float(timeout_s)
        self.keepalive_s = int(keepalive_s)
        self._packet_id = 0
        self._client_sequence = 0
        self._lock = threading.Lock()

    def execute(self, envelope: OperationEnvelope) -> BackendResult:
        try:
            with socket.create_connection((self.host, self.port), timeout=self.timeout_s) as client:
                client.settimeout(self.timeout_s)
                client.sendall(self._connect_packet(self._next_client_id()))
                packet_type, connack = self._read_packet(client)
                if packet_type != 2 or len(connack) != 2 or connack[1] != 0:
                    raise BackendError("MQTT broker rejected CONNECT")
                if envelope.function.strip().lower() == "connect":
                    return BackendResult("SUCCESS", bytes([0x20, 0x02]) + connack, {"adapter": "mqtt", "operation": "CONNECT"})
                topic = str(envelope.payload.get("topic") or envelope.resource_scope)
                if not topic:
                    raise BackendError("MQTT PUBLISH requires a topic")
                message = envelope.payload.get("message", envelope.payload.get("value", envelope.payload))
                payload = message if isinstance(message, bytes) else canonical_json(message).encode("utf-8")
                packet_id = self._next_packet_id()
                client.sendall(self._publish_packet(topic, payload, packet_id))
                packet_type, puback = self._read_packet(client)
                if packet_type != 4 or puback != struct.pack(">H", packet_id):
                    raise BackendError("MQTT broker did not acknowledge QoS-1 PUBLISH")
                try:
                    client.sendall(b"\xe0\x00")
                except OSError:
                    pass
        except BackendError:
            raise
        except (OSError, TimeoutError) as exc:
            raise BackendError(f"MQTT transport failed: {exc}") from exc
        return BackendResult(
            "SUCCESS",
            bytes([0x40, 0x02]) + puback,
            {"adapter": "mqtt", "operation": "PUBLISH", "topic": topic, "qos": 1},
        )

    def _connect_packet(self, client_id: str) -> bytes:
        flags = 0x02  # clean session
        payload = self._utf8(client_id)
        if self.username is not None:
            flags |= 0x80
            payload += self._utf8(self.username)
        if self.password is not None:
            flags |= 0x40
            payload += self._utf8(self.password)
        variable = self._utf8("MQTT") + bytes([4, flags]) + struct.pack(">H", self.keepalive_s)
        return bytes([0x10]) + self._remaining_length(len(variable) + len(payload)) + variable + payload

    def _next_client_id(self) -> str:
        with self._lock:
            self._client_sequence += 1
            sequence = self._client_sequence
        return f"{self.client_id}-{sequence:016x}"

    @classmethod
    def _publish_packet(cls, topic: str, payload: bytes, packet_id: int) -> bytes:
        variable = cls._utf8(topic) + struct.pack(">H", packet_id)
        return bytes([0x32]) + cls._remaining_length(len(variable) + len(payload)) + variable + payload

    def _next_packet_id(self) -> int:
        with self._lock:
            self._packet_id = self._packet_id % 0xFFFF + 1
            return self._packet_id

    @staticmethod
    def _utf8(value: str) -> bytes:
        encoded = value.encode("utf-8")
        if len(encoded) > 0xFFFF:
            raise BackendError("MQTT UTF-8 field is too long")
        return struct.pack(">H", len(encoded)) + encoded

    @staticmethod
    def _remaining_length(value: int) -> bytes:
        encoded = bytearray()
        while True:
            digit = value % 128
            value //= 128
            if value:
                digit |= 0x80
            encoded.append(digit)
            if not value:
                return bytes(encoded)

    @staticmethod
    def _read_packet(client: socket.socket) -> tuple[int, bytes]:
        first = ModbusTCPAdapter._recv_exact(client, 1)[0]
        multiplier = 1
        remaining = 0
        for _ in range(4):
            digit = ModbusTCPAdapter._recv_exact(client, 1)[0]
            remaining += (digit & 0x7F) * multiplier
            if not digit & 0x80:
                return first >> 4, ModbusTCPAdapter._recv_exact(client, remaining)
            multiplier *= 128
        raise BackendError("malformed MQTT remaining length")
