from __future__ import annotations

import argparse
import asyncio
import gzip
import http.client
import json
import math
import socket
import ssl
import struct
import sys
import time
from itertools import count
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import numpy as np

from intent_gateway.backends import ModbusTCPAdapter, MQTTAdapter
from intent_gateway.ingress import DeviceAgentClient, create_client_ssl_context
from intent_gateway.protocol import OperationEnvelope, identifier_hash


def envelope(counter_value: int) -> OperationEnvelope:
    if counter_value % 10 < 7:
        address = counter_value % 60_000
        return OperationEnvelope(
            principal_hash=identifier_hash("device-alpha"),
            device_epoch=2,
            monotonic_counter=counter_value,
            protocol="modbus/tcp",
            service_scope="plc-command",
            resource_scope=f"holding-register:{address}",
            function="write_single_register",
            payload={"address": address, "value": counter_value % 65_536, "payload_schema": "register-write-v1"},
            trace_id=f"perf-{counter_value}",
        )
    return OperationEnvelope(
        principal_hash=identifier_hash("device-alpha"),
        device_epoch=2,
        monotonic_counter=counter_value,
        protocol="mqtt",
        service_scope="maintenance-command",
        resource_scope=f"maintenance/line-a/command/{counter_value}",
        function="publish",
        payload={
            "topic": "maintenance/line-a/command",
            "message": {"setpoint": counter_value % 10_000},
            "payload_schema": "maintenance-command-v1",
        },
        trace_id=f"perf-{counter_value}",
    )


class Requester:
    def __init__(self, args: argparse.Namespace):
        self.args = args
        self.ssl_context = create_client_ssl_context(args.ca, args.cert, args.key)
        self.modbus = ModbusTCPAdapter(args.service, 1502, timeout_s=30)
        self.mqtt = MQTTAdapter(args.service, 1883, timeout_s=30)

    async def request(self, item: OperationEnvelope, worker: int) -> tuple[bool, dict[str, float], str]:
        try:
            if self.args.configuration == "qbft":
                host = self.args.gateway[worker % len(self.args.gateway)]
                response = await DeviceAgentClient(
                    host, 8443, self.ssl_context, "device-alpha"
                ).send(item)
                if not response.get("ok"):
                    return False, {}, str(response.get("error", "gateway_error"))
                result = response["result"]
                return bool(result.get("executed")), dict(result.get("timings_ms", {})), str(result.get("reason", ""))
            return await asyncio.to_thread(self._sync_request, item)
        except Exception as exc:
            return False, {}, type(exc).__name__

    def _sync_request(self, item: OperationEnvelope) -> tuple[bool, dict[str, float], str]:
        if self.args.configuration == "direct":
            started = time.perf_counter()
            adapter = self.modbus if item.protocol.startswith("modbus") else self.mqtt
            result = adapter.execute(item)
            return result.status == "SUCCESS", {"backend": (time.perf_counter() - started) * 1000}, result.status
        if self.args.configuration == "envoy-opa":
            connection = http.client.HTTPSConnection(
                self.args.service,
                10000,
                context=self.ssl_context,
                timeout=30,
            )
            body = json.dumps(item.to_dict(), sort_keys=True, separators=(",", ":"))
            connection.request(
                "POST",
                "/execute",
                body=body,
                headers={"Content-Type": "application/json", "X-Intent": "COMMAND_EXECUTION"},
            )
            response = connection.getresponse()
            value = json.loads(response.read())
            connection.close()
            return response.status == 200 and value.get("ok", False), dict(value.get("result", {}).get("timings_ms", {})), str(response.status)
        encoded = json.dumps({"envelope": item.to_dict()}, sort_keys=True, separators=(",", ":")).encode()
        with socket.create_connection((self.args.service, 9444), timeout=30) as raw:
            with self.ssl_context.wrap_socket(raw, server_hostname=None) as client:
                client.sendall(struct.pack(">I", len(encoded)) + encoded)
                length = struct.unpack(">I", self._recv(client, 4))[0]
                value = json.loads(self._recv(client, length))
        return bool(value.get("ok")), dict(value.get("result", {}).get("timings_ms", {})), str(value.get("error", "success"))

    @staticmethod
    def _recv(client: ssl.SSLSocket, length: int) -> bytes:
        result = bytearray()
        while len(result) < length:
            block = client.recv(length - len(result))
            if not block:
                raise ConnectionError("connection closed")
            result.extend(block)
        return bytes(result)


async def phase(
    requester: Requester,
    duration_s: float,
    concurrency: int,
    counters: Any,
    output: Any | None,
    metadata: dict[str, Any],
) -> tuple[int, int, list[float]]:
    deadline = time.monotonic() + duration_s
    success = 0
    failure = 0
    latencies: list[float] = []
    write_lock = asyncio.Lock()

    async def worker(worker_id: int) -> None:
        nonlocal success, failure
        while time.monotonic() < deadline:
            counter_value = next(counters)
            item = envelope(counter_value)
            wall_started = time.time_ns()
            started = time.perf_counter_ns()
            ok, timings, reason = await requester.request(item, worker_id)
            elapsed_ms = (time.perf_counter_ns() - started) / 1_000_000
            if ok:
                success += 1
            else:
                failure += 1
            if output is not None:
                latencies.append(elapsed_ms)
                row = {
                    **metadata,
                    "counter": counter_value,
                    "protocol": item.protocol,
                    "success": ok,
                    "reason": reason,
                    "wall_started_ns": wall_started,
                    "end_to_end_ms": elapsed_ms,
                    "timings_ms": timings,
                }
                async with write_lock:
                    output.write(json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n")

    await asyncio.gather(*(worker(index) for index in range(concurrency)))
    return success, failure, latencies


async def run(args: argparse.Namespace) -> dict[str, Any]:
    cell = Path(args.output_dir)
    cell.mkdir(parents=True, exist_ok=True)
    final_manifest = cell / "cell-manifest.json"
    if final_manifest.exists():
        value = json.loads(final_manifest.read_text(encoding="utf-8"))
        if value.get("passed") and value.get("run_id") == args.run_id:
            return value
    requester = Requester(args)
    counters = count(args.counter_base)
    blocks: list[dict[str, Any]] = []
    for block in range(args.blocks):
        metadata = {
            "run_id": args.run_id,
            "configuration": args.configuration,
            "network_profile": args.network_profile,
            "concurrency": args.concurrency,
            "block": block,
        }
        warm_success, warm_failure, _ = await phase(
            requester, args.warmup_seconds, args.concurrency, counters, None, metadata
        )
        raw = cell / f"block-{block:02d}.jsonl.gz"
        with gzip.open(raw, "wt", encoding="utf-8", compresslevel=6) as output:
            started_utc_ns = time.time_ns()
            success, failure, latencies = await phase(
                requester, args.measure_seconds, args.concurrency, counters, output, metadata
            )
            ended_utc_ns = time.time_ns()
        values = np.asarray(latencies, dtype=np.float64)
        summary = {
            **metadata,
            "warmup_success": warm_success,
            "warmup_failure": warm_failure,
            "success": success,
            "failure": failure,
            "started_utc_ns": started_utc_ns,
            "ended_utc_ns": ended_utc_ns,
            "median_ms": float(np.median(values)) if len(values) else None,
            "p95_ms": float(np.percentile(values, 95)) if len(values) else None,
            "p99_ms": float(np.percentile(values, 99)) if len(values) >= 10_000 else None,
            # Include the time for outstanding requests to finish after submissions stop.
            "throughput_per_s": success / ((ended_utc_ns - started_utc_ns) / 1e9),
            "raw_file": raw.name,
        }
        (cell / f"block-{block:02d}-summary.json").write_text(
            json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        blocks.append(summary)
    result = {
        "schema_version": "intent-gateway.cloud-performance-cell.v1",
        "run_id": args.run_id,
        "configuration": args.configuration,
        "network_profile": args.network_profile,
        "concurrency": args.concurrency,
        "blocks": blocks,
        "passed": len(blocks) == args.blocks and all(block["failure"] == 0 for block in blocks),
    }
    final_manifest.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description="Run one resumable cloud performance cell.")
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--configuration", choices=("direct", "envoy-opa", "postgres", "qbft"), required=True)
    parser.add_argument("--network-profile", choices=("native", "rtt20", "rtt50-loss"), required=True)
    parser.add_argument("--concurrency", type=int, choices=(1, 8, 32), required=True)
    parser.add_argument("--blocks", type=int, default=10)
    parser.add_argument("--warmup-seconds", type=float, default=60)
    parser.add_argument("--measure-seconds", type=float, default=300)
    parser.add_argument("--counter-base", type=int, required=True)
    parser.add_argument("--service", required=True)
    parser.add_argument("--gateway", action="append", required=True)
    parser.add_argument("--ca", required=True)
    parser.add_argument("--cert", required=True)
    parser.add_argument("--key", required=True)
    parser.add_argument("--output-dir", required=True)
    args = parser.parse_args()
    result = asyncio.run(run(args))
    print(json.dumps({"passed": result["passed"], "blocks": len(result["blocks"])}))
    if not result["passed"]:
        raise SystemExit(2)


if __name__ == "__main__":
    main()
