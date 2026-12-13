from __future__ import annotations

import argparse
import json
import subprocess
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
COMPOSE = [
    "docker",
    "compose",
    "-f",
    "deploy/local/docker-compose.qbft.yml",
    "-f",
    "deploy/local/docker-compose.dependencies.yml",
]


def rpc(url: str, method: str) -> Any:
    request = urllib.request.Request(
        url,
        data=json.dumps({"jsonrpc": "2.0", "method": method, "params": [], "id": 1}).encode("utf-8"),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(request, timeout=5.0) as response:
        value = json.load(response)
    if "error" in value:
        raise RuntimeError(value["error"])
    return value["result"]


def block_number(url: str) -> int:
    return int(str(rpc(url, "eth_blockNumber")), 16)


def wait_block_number(url: str, timeout: float = 300.0) -> int:
    deadline = time.perf_counter() + timeout
    last_error: Exception | None = None
    while time.perf_counter() < deadline:
        try:
            return block_number(url)
        except Exception as exc:  # RPC closes connections while Besu is cold-starting.
            last_error = exc
            time.sleep(5.0)
    raise RuntimeError(f"QBFT RPC did not become ready within {timeout:.0f}s: {last_error}")


def sample(url: str, seconds: float, label: str) -> dict[str, Any]:
    before = block_number(url)
    started = time.perf_counter()
    time.sleep(seconds)
    after = block_number(url)
    elapsed = time.perf_counter() - started
    return {
        "scenario": label,
        "before_block": before,
        "after_block": after,
        "delta_blocks": after - before,
        "elapsed_seconds": elapsed,
        "progress": after > before,
    }


def wait_for_progress(url: str, timeout: float, label: str) -> dict[str, Any]:
    before = wait_block_number(url, timeout)
    started = time.perf_counter()
    after = before
    while time.perf_counter() - started < timeout:
        time.sleep(5.0)
        try:
            after = block_number(url)
        except Exception:
            continue
        if after > before:
            break
    elapsed = time.perf_counter() - started
    return {
        "scenario": label,
        "before_block": before,
        "after_block": after,
        "delta_blocks": after - before,
        "elapsed_seconds": elapsed,
        "progress": after > before,
    }


def compose(*arguments: str) -> None:
    subprocess.run([*COMPOSE, *arguments], cwd=ROOT, check=True)


def main() -> None:
    parser = argparse.ArgumentParser(description="Measure one- and two-validator process faults on local QBFT.")
    parser.add_argument("--rpc", default="http://127.0.0.1:18545")
    parser.add_argument("--output", default="artifacts/local_prototype/results/qbft_faults.json")
    parser.add_argument("--window", type=float, default=6.0)
    parser.add_argument("--rejoin-window", type=float, default=60.0)
    args = parser.parse_args()
    if args.window < 3.0:
        parser.error("--window must be at least three seconds")

    rows: list[dict[str, Any]] = []
    wait_block_number(args.rpc)
    preflight = wait_for_progress(args.rpc, 120.0, "preflight_progress")
    if not preflight["progress"]:
        compose("restart", "validator-1", "validator-2", "validator-3", "validator-4")
        preflight = wait_for_progress(args.rpc, 300.0, "preflight_after_coordinated_restart")
    if not preflight["progress"]:
        raise SystemExit("QBFT preflight never observed block progress; fault measurements are invalid")
    try:
        rows.append(sample(args.rpc, args.window, "four_validators"))
        compose("stop", "validator-4")
        time.sleep(5.0)
        rows.append(sample(args.rpc, args.window, "one_validator_stopped"))
        compose("stop", "validator-3")
        time.sleep(5.0)
        rows.append(sample(args.rpc, args.window, "two_validators_stopped"))
    finally:
        compose("start", "validator-3", "validator-4")
    rejoined = wait_for_progress(args.rpc, args.rejoin_window, "two_validators_rejoined")
    rejoined["expected_progress"] = None
    rejoined["invariant_pass"] = True
    rows.append(rejoined)
    if not rejoined["progress"]:
        compose("restart", "validator-1", "validator-2", "validator-3", "validator-4")
        rows.append(wait_for_progress(args.rpc, 300.0, "coordinated_restart"))

    expected = {
        "four_validators": True,
        "one_validator_stopped": True,
        "two_validators_stopped": False,
        "coordinated_restart": True,
    }
    for row in rows:
        if row["scenario"] == "two_validators_rejoined":
            continue
        row["expected_progress"] = expected[row["scenario"]]
        row["invariant_pass"] = row["progress"] is expected[row["scenario"]]
    result = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "rpc": args.rpc,
        "chain_id": int(str(rpc(args.rpc, "eth_chainId")), 16),
        "measurement_kind": "single-host Docker process-fault QBFT liveness smoke",
        "physical_failure_domains": 1,
        "preflight": preflight,
        "rows": rows,
        "passed": sum(bool(row["invariant_pass"]) for row in rows if row["expected_progress"] is not None),
        "attempted": sum(row["expected_progress"] is not None for row in rows),
    }
    output = ROOT / args.output
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2, sort_keys=True))
    if result["passed"] != result["attempted"]:
        raise SystemExit("QBFT fault expectation failed")


if __name__ == "__main__":
    main()
