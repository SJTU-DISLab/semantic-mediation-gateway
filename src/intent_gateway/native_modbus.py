"""A trusted device-agent ingress for unchanged Modbus/TCP applications.

Each received ADU is a new application operation. A Modbus transaction number
is a transport correlation identifier, not a cross-connection idempotency key.
The agent never guesses that equal writes are duplicates and never resubmits an
uncertain write under a fresh key. Gateway retries must reuse its envelope.
"""
from __future__ import annotations

import asyncio
import sqlite3
import struct
import threading
import time
from pathlib import Path
from typing import Any, Awaitable, Callable, Mapping

from .protocol import OperationEnvelope, identifier_hash


class ModbusRequestError(ValueError):
    def __init__(self, message: str, code: int = 3):
        super().__init__(message)
        self.code = code


def decode_pdu(unit: int, pdu: bytes) -> tuple[int, dict[str, Any]]:
    if not pdu:
        raise ModbusRequestError("empty PDU")
    function = pdu[0]
    if function not in {1, 2, 3, 4, 5, 6, 15, 16}:
        raise ModbusRequestError("unsupported function", 1)
    if len(pdu) < 5:
        raise ModbusRequestError("truncated PDU")
    address, value = struct.unpack(">HH", pdu[1:5])
    payload: dict[str, Any] = {"unit_id": unit, "address": address}
    if function in {1, 2, 3, 4}:
        maximum = 2000 if function in {1, 2} else 125
        if len(pdu) != 5 or not 1 <= value <= maximum or address + value > 65536:
            raise ModbusRequestError("invalid read range")
        payload["quantity"] = value
    elif function in {5, 6}:
        if len(pdu) != 5 or (function == 5 and value not in {0, 0xFF00}):
            raise ModbusRequestError("invalid single write")
        payload["value"] = bool(value) if function == 5 else value
    else:
        maximum = 1968 if function == 15 else 123
        count = (value + 7) // 8 if function == 15 else 2 * value
        if (not 1 <= value <= maximum or address + value > 65536 or len(pdu) != 6 + count
                or pdu[5] != count):
            raise ModbusRequestError("invalid multiple write")
        payload["values"] = ([bool(pdu[6 + i // 8] & (1 << (i % 8))) for i in range(value)]
                             if function == 15 else list(struct.unpack(">" + "H" * value, pdu[6:])))
    return function, payload


class AgentSequence:
    """Persist the epoch/counter before dispatch; restart cannot reuse a key."""
    def __init__(self, path: str | Path):
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        self.connection = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self.connection.execute("PRAGMA journal_mode=WAL")
        self.connection.execute("PRAGMA synchronous=FULL")
        self.connection.execute("CREATE TABLE IF NOT EXISTS sequence(id INTEGER PRIMARY KEY,epoch INTEGER,counter INTEGER)")
        self.connection.execute("INSERT OR IGNORE INTO sequence VALUES(1,?,0)", (time.time_ns(),))
        self.lock = threading.Lock()

    def next(self) -> tuple[int, int]:
        with self.lock:
            self.connection.execute("BEGIN IMMEDIATE")
            try:
                self.connection.execute("UPDATE sequence SET counter=counter+1 WHERE id=1")
                epoch, counter = self.connection.execute("SELECT epoch,counter FROM sequence WHERE id=1").fetchone()
                self.connection.execute("COMMIT")
                return int(epoch), int(counter)
            except BaseException:
                self.connection.execute("ROLLBACK")
                raise

    def close(self) -> None:
        self.connection.close()


class NativeModbusAgent:
    def __init__(self, send: Callable[[OperationEnvelope], Awaitable[Mapping[str, Any]]],
                 sequence: AgentSequence, *, principal: str = "device-alpha",
                 read_service: str = "plc-read", write_service: str = "plc-command",
                 resource_prefix: str = "openplc", timeout_s: float = 120,
                 on_event: Callable[[dict[str, Any]], None] | None = None):
        self.send = send
        self.sequence = sequence
        self.principal = principal
        self.read_service = read_service
        self.write_service = write_service
        self.resource_prefix = resource_prefix
        self.timeout_s = timeout_s
        self.on_event = on_event
        self.server: asyncio.Server | None = None
        self.connections: dict[asyncio.Task, asyncio.StreamWriter] = {}

    async def start(self, host: str = "127.0.0.1", port: int = 15020) -> None:
        self.server = await asyncio.start_server(self._handle, host, port)

    async def close(self) -> None:
        if self.server:
            self.server.close()
            await self.server.wait_closed()
        pending = tuple(self.connections.items())
        for _, writer in pending:
            writer.close()
        if pending:
            await asyncio.gather(*(task for task, _ in pending), return_exceptions=True)

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        task = asyncio.current_task()
        self.connections[task] = writer
        try:
            while True:
                header = await asyncio.wait_for(reader.readexactly(7), self.timeout_s)
                transaction, protocol, length, unit = struct.unpack(">HHHB", header)
                if protocol != 0 or not 2 <= length <= 254:
                    break
                pdu = await asyncio.wait_for(reader.readexactly(length - 1), self.timeout_s)
                started = time.perf_counter()
                event: dict[str, Any] = {"transaction_id": transaction, "unit_id": unit, "function": pdu[0]}
                try:
                    function, payload = decode_pdu(unit, pdu)
                    epoch, counter = self.sequence.next()
                    bank = "coils" if function in {1, 5, 15} else "discrete" if function == 2 else "input" if function == 4 else "holding"
                    envelope = OperationEnvelope(
                        principal_hash=identifier_hash(self.principal), device_epoch=epoch, monotonic_counter=counter,
                        protocol="modbus/tcp", service_scope=self.read_service if function <= 4 else self.write_service,
                        resource_scope=f"{self.resource_prefix}/unit:{unit}/{bank}:{payload['address']}",
                        function=f"FC{function:02d}", payload=payload, trace_id=f"native-{epoch}-{counter}",
                    )
                    event.update(operation_key=envelope.operation_key(), counter=counter, request_hash=envelope.request_hash())
                    response = await asyncio.wait_for(self.send(envelope), self.timeout_s)
                    result = response.get("result", {})
                    event.update(reason=result.get("reason", response.get("error")), executed=bool(result.get("executed")))
                    if not response.get("ok") or not result.get("executed") or result.get("backend_response_hex") is None:
                        raise ModbusRequestError("gateway did not return a completed protocol response", 4)
                    native = bytes.fromhex(result["backend_response_hex"])
                    if len(native) < 8:
                        raise ModbusRequestError("invalid backend response", 4)
                    _, backend_protocol, backend_length, backend_unit = struct.unpack(">HHHB", native[:7])
                    if backend_protocol or backend_unit != unit or backend_length != len(native) - 6 or native[7] != function:
                        raise ModbusRequestError("mismatched backend response", 4)
                    answer = native[7:]
                except ModbusRequestError as exc:
                    event.update(error=str(exc), exception_code=exc.code)
                    answer = bytes([pdu[0] | 0x80, exc.code])
                except Exception as exc:
                    # A timeout does not authorize another native operation.
                    event.update(error=type(exc).__name__, exception_code=4)
                    answer = bytes([pdu[0] | 0x80, 4])
                event["client_response_ms"] = (time.perf_counter() - started) * 1000
                if self.on_event:
                    self.on_event(event)
                writer.write(struct.pack(">HHHB", transaction, 0, len(answer) + 1, unit) + answer)
                await writer.drain()
        except (asyncio.IncompleteReadError, TimeoutError, ConnectionError):
            pass
        finally:
            self.connections.pop(task, None)
            writer.close()
            try:
                await writer.wait_closed()
            except ConnectionError:
                pass
