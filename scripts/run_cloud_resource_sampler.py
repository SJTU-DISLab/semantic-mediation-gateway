from __future__ import annotations

import argparse
import json
import shlex
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


PROBE = r"""
import json
import os
import subprocess

load1 = float(open('/proc/loadavg', encoding='ascii').read().split()[0])
memory = {}
with open('/proc/meminfo', encoding='ascii') as stream:
    for line in stream:
        name, value = line.split(':', 1)
        if name in {'MemTotal', 'MemAvailable'}:
            memory[name] = int(value.split()[0]) * 1024
disk = os.statvfs('/')
containers = subprocess.run(
    ['docker', 'ps', '-q'], capture_output=True, text=True, check=False
).stdout.splitlines()
print(json.dumps({
    'load1': load1,
    'memory_total_bytes': memory['MemTotal'],
    'memory_available_bytes': memory['MemAvailable'],
    'disk_total_bytes': disk.f_blocks * disk.f_frsize,
    'disk_available_bytes': disk.f_bavail * disk.f_frsize,
    'running_containers': len(containers),
}, sort_keys=True, separators=(',', ':')))
""".strip()


def probe_local() -> dict[str, Any]:
    completed = subprocess.run(
        ["python3", "-c", PROBE],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
        timeout=20,
    )
    if completed.returncode != 0:
        return {"available": False, "error": f"probe_exit_{completed.returncode}"}
    return {"available": True, **json.loads(completed.stdout)}


def probe_remote(key: str, host: str) -> dict[str, Any]:
    invocation = [
        "ssh",
        "-i",
        key,
        "-o",
        "BatchMode=yes",
        "-o",
        "ConnectTimeout=10",
        "-o",
        "StrictHostKeyChecking=no",
        "-o",
        "UserKnownHostsFile=/opt/intent-gateway/stage/resource-known-hosts",
        "-o",
        "LogLevel=ERROR",
        f"root@{host}",
        "python3 -c " + shlex.quote(PROBE),
    ]
    completed: subprocess.CompletedProcess[str] | None = None
    for attempt in range(3):
        completed = subprocess.run(
            invocation,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=30,
        )
        if completed.returncode != 255:
            break
        if attempt < 2:
            time.sleep(1)
    assert completed is not None
    if completed.returncode != 0:
        return {"available": False, "error": f"probe_exit_{completed.returncode}"}
    return {"available": True, **json.loads(completed.stdout)}


def main() -> None:
    parser = argparse.ArgumentParser(description="Sample system resources on all cloud experiment roles.")
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--master-attempt", type=Path, required=True)
    parser.add_argument("--relay-key", required=True)
    parser.add_argument("--node", action="append", required=True, help="role=private-host")
    parser.add_argument("--interval-seconds", type=float, default=60.0)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--summary", type=Path, required=True)
    args = parser.parse_args()
    nodes: dict[str, str] = {}
    for value in args.node:
        role, separator, host = value.partition("=")
        if not separator or not role or not host or role in nodes:
            parser.error("every --node must be a unique role=host pair")
        nodes[role] = host
    if set(nodes) != {
        "validator-1",
        "validator-2",
        "validator-3",
        "validator-4",
        "gateway-a",
        "gateway-b",
        "service",
    }:
        parser.error("resource sampler requires all seven private roles")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    sample_count = 0
    unavailable = {role: 0 for role in (*sorted(nodes), "load")}
    next_sample = time.monotonic()
    with args.output.open("w", encoding="utf-8", newline="\n") as stream:
        while True:
            roles = {role: probe_remote(args.relay_key, host) for role, host in sorted(nodes.items())}
            roles["load"] = probe_local()
            for role, value in roles.items():
                if not value["available"]:
                    unavailable[role] += 1
            sample_count += 1
            stream.write(
                json.dumps(
                    {
                        "schema_version": "intent-gateway.cloud-resource-sample.v1",
                        "run_id": args.run_id,
                        "sample": sample_count - 1,
                        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
                        "roles": roles,
                    },
                    sort_keys=True,
                    separators=(",", ":"),
                )
                + "\n"
            )
            stream.flush()
            if (args.master_attempt / "done").exists():
                break
            next_sample += args.interval_seconds
            time.sleep(max(0.0, next_sample - time.monotonic()))
    summary = {
        "schema_version": "intent-gateway.cloud-resource-summary.v1",
        "run_id": args.run_id,
        "interval_seconds": args.interval_seconds,
        "samples": sample_count,
        "unavailable_samples_by_role": dict(sorted(unavailable.items())),
        "passed": sample_count > 0,
    }
    args.summary.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
