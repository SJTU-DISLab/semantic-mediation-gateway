from __future__ import annotations

import socket
import struct
import threading

import pytest

from intent_gateway.backends import BackendError, MQTTAdapter, ModbusTCPAdapter
from intent_gateway.protocol import OperationEnvelope, identifier_hash
from scripts.run_cloud_role import ModbusThreadingTCPServer


def envelope(protocol: str, function: str, resource: str, payload: dict) -> OperationEnvelope:
    return OperationEnvelope(
        principal_hash=identifier_hash("device-a"),
        device_epoch=1,
        monotonic_counter=1,
        protocol=protocol,
        service_scope="plc-command" if protocol.startswith("modbus") else "mqtt-service",
        resource_scope=resource,
        function=function,
        payload=payload,
    )


def recv_exact(connection: socket.socket, length: int) -> bytes:
    value = bytearray()
    while len(value) < length:
        chunk = connection.recv(length - len(value))
        if not chunk:
            raise RuntimeError("test peer disconnected")
        value.extend(chunk)
    return bytes(value)


def start_modbus_peer():
    ready = threading.Event()
    state: dict = {"errors": []}

    def serve():
        try:
            with socket.socket() as listener:
                listener.bind(("127.0.0.1", 0))
                listener.listen(1)
                state["port"] = listener.getsockname()[1]
                ready.set()
                connection, _ = listener.accept()
                with connection:
                    header = recv_exact(connection, 7)
                    transaction, protocol, length, unit = struct.unpack(">HHHB", header)
                    pdu = recv_exact(connection, length - 1)
                    state["pdu"] = pdu
                    response = struct.pack(">HHHB", transaction, protocol, len(pdu) + 1, unit) + pdu
                    connection.sendall(response)
        except BaseException as exc:  # propagated through state after join
            state["errors"].append(exc)
            ready.set()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    assert ready.wait(3)
    return state, thread


def read_mqtt_packet(connection: socket.socket):
    first = recv_exact(connection, 1)[0]
    remaining = 0
    multiplier = 1
    while True:
        digit = recv_exact(connection, 1)[0]
        remaining += (digit & 0x7F) * multiplier
        if not digit & 0x80:
            break
        multiplier *= 128
    return first, recv_exact(connection, remaining)


def start_mqtt_peer():
    ready = threading.Event()
    state: dict = {"errors": []}

    def serve():
        try:
            with socket.socket() as listener:
                listener.bind(("127.0.0.1", 0))
                listener.listen(1)
                state["port"] = listener.getsockname()[1]
                ready.set()
                connection, _ = listener.accept()
                with connection:
                    first, connect = read_mqtt_packet(connection)
                    state["connect_type"] = first >> 4
                    connection.sendall(b"\x20\x02\x00\x00")
                    first, publish = read_mqtt_packet(connection)
                    topic_length = struct.unpack(">H", publish[:2])[0]
                    state["topic"] = publish[2 : 2 + topic_length].decode()
                    packet_id_offset = 2 + topic_length
                    packet_id = publish[packet_id_offset : packet_id_offset + 2]
                    state["payload"] = publish[packet_id_offset + 2 :]
                    state["publish_type"] = first >> 4
                    connection.sendall(b"\x40\x02" + packet_id)
                    try:
                        read_mqtt_packet(connection)  # DISCONNECT
                    except RuntimeError:
                        pass
        except BaseException as exc:
            state["errors"].append(exc)
            ready.set()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    assert ready.wait(3)
    return state, thread


def test_modbus_adapter_performs_real_fc06_tcp_exchange():
    state, thread = start_modbus_peer()
    adapter = ModbusTCPAdapter("127.0.0.1", state["port"], timeout_s=2)

    result = adapter.execute(envelope("modbus/tcp", "FC06", "plc/a/register/10", {"address": 10, "value": 42}))
    thread.join(3)

    assert result.status == "SUCCESS"
    assert state["pdu"] == struct.pack(">BHH", 6, 10, 42)
    assert not state["errors"]


def test_mqtt_adapter_performs_real_connect_and_qos1_publish():
    state, thread = start_mqtt_peer()
    adapter = MQTTAdapter("127.0.0.1", state["port"], timeout_s=2)
    item = envelope(
        "mqtt",
        "PUBLISH",
        "maintenance/device-a/command",
        {"topic": "maintenance/device-a/command", "message": {"command": "stop"}},
    )

    result = adapter.execute(item)
    thread.join(3)

    assert result.status == "SUCCESS"
    assert state["connect_type"] == 1 and state["publish_type"] == 3
    assert state["topic"] == "maintenance/device-a/command"
    assert b"stop" in state["payload"]
    assert not state["errors"]


def test_mqtt_adapter_assigns_a_unique_client_id_to_each_connection():
    adapter = MQTTAdapter("127.0.0.1", 1883, client_id="fep")
    first = adapter._next_client_id()
    second = adapter._next_client_id()

    assert first != second
    assert first.startswith("fep-") and second.startswith("fep-")


def test_modbus_adapter_rejects_unplanned_function_before_connecting():
    adapter = ModbusTCPAdapter("127.0.0.1", 1, timeout_s=0.01)
    with pytest.raises(BackendError, match="unsupported"):
        adapter.execute(envelope("modbus/tcp", "FC08", "plc/a/diagnostic", {}))


def test_cloud_modbus_server_is_restart_safe():
    assert ModbusThreadingTCPServer.allow_reuse_address
    assert ModbusThreadingTCPServer.daemon_threads
