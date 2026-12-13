from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path


CONFIGURATIONS = ("direct", "envoy-opa", "postgres", "qbft")
PROFILES = ("native", "rtt20", "rtt50-loss")
CONCURRENCY = (1, 8, 32)


def remote(key: str, host: str, command: str) -> None:
    completed = subprocess.run(
        [
            "ssh",
            "-i",
            key,
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/opt/intent-gateway/stage/performance-known-hosts",
            "-o",
            "LogLevel=ERROR",
            f"root@{host}",
            command,
        ],
        check=False,
    )
    if completed.returncode != 0:
        raise RuntimeError("private-node traffic-control command failed")


def qdisc_command(profile: str) -> str:
    if profile == "native":
        return "tc qdisc del dev eth0 root >/dev/null 2>&1 || true"
    if profile == "rtt20":
        return "tc qdisc replace dev eth0 root netem delay 10ms"
    return "tc qdisc replace dev eth0 root netem delay 25ms loss 0.05%"


def apply_profile(profile: str, key: str, nodes: list[str]) -> None:
    command = qdisc_command(profile)
    subprocess.run(["sh", "-c", command], check=True)
    for host in nodes:
        remote(key, host, command)


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the complete, resumable performance matrix.")
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--service", required=True)
    parser.add_argument("--gateway", action="append", required=True)
    parser.add_argument("--node", action="append", required=True)
    parser.add_argument("--relay-key", required=True)
    parser.add_argument("--blocks", type=int, default=10)
    parser.add_argument("--warmup-seconds", type=float, default=60)
    parser.add_argument("--measure-seconds", type=float, default=300)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    if len(args.gateway) != 2 or len(args.node) != 7:
        parser.error("the master requires two gateways and all seven private nodes")
    output = Path(args.output)
    output.mkdir(parents=True, exist_ok=True)
    matrix: list[dict[str, object]] = []
    try:
        for config_index, configuration in enumerate(CONFIGURATIONS):
            for profile_index, profile in enumerate(PROFILES):
                apply_profile(profile, args.relay_key, args.node)
                for concurrency in CONCURRENCY:
                    cell = output / configuration / profile / f"c{concurrency}"
                    counter_base = (
                        10_000_000_000
                        + config_index * 1_000_000_000
                        + profile_index * 100_000_000
                        + concurrency * 1_000_000
                    )
                    command = [
                        "docker",
                        "run",
                        "--rm",
                        "--name",
                        "intent-performance-cell",
                        "--network",
                        "host",
                        "-v",
                        "/opt/intent-gateway/runtime:/runtime:ro",
                        "-v",
                        "/opt/intent-gateway/state:/state",
                        "--entrypoint",
                        "python",
                        "intent-gateway-cloud:local",
                        "/app/scripts/run_cloud_performance.py",
                        "--run-id",
                        args.run_id,
                        "--configuration",
                        configuration,
                        "--network-profile",
                        profile,
                        "--concurrency",
                        str(concurrency),
                        "--blocks",
                        str(args.blocks),
                        "--warmup-seconds",
                        str(args.warmup_seconds),
                        "--measure-seconds",
                        str(args.measure_seconds),
                        "--counter-base",
                        str(counter_base),
                        "--service",
                        args.service,
                        "--gateway",
                        args.gateway[0],
                        "--gateway",
                        args.gateway[1],
                        "--ca",
                        "/runtime/identities/ca.cert.pem",
                        "--cert",
                        "/runtime/identities/device-alpha.cert.pem",
                        "--key",
                        "/runtime/identities/device-alpha.key.pem",
                        "--output-dir",
                        "/state/performance/" + str(cell.relative_to(output)).replace("\\", "/"),
                    ]
                    subprocess.run(
                        ["docker", "rm", "-f", "intent-performance-cell"],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        check=False,
                    )
                    completed = subprocess.run(command, check=False)
                    entry = {
                        "configuration": configuration,
                        "network_profile": profile,
                        "concurrency": concurrency,
                        "exit_code": completed.returncode,
                    }
                    matrix.append(entry)
                    (output / "progress.json").write_text(
                        json.dumps({"run_id": args.run_id, "cells": matrix}, indent=2, sort_keys=True) + "\n",
                        encoding="utf-8",
                    )
                    if completed.returncode != 0:
                        raise RuntimeError("performance cell failed")
    finally:
        try:
            apply_profile("native", args.relay_key, args.node)
        except Exception:
            pass
    (output / "done.json").write_text(
        json.dumps({"run_id": args.run_id, "cells": matrix, "passed": len(matrix) == 36}, indent=2, sort_keys=True)
        + "\n",
        encoding="utf-8",
    )


if __name__ == "__main__":
    main()
