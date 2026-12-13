from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main() -> None:
    parser = argparse.ArgumentParser(description="Run TLC in its pinned container and freeze the model-check evidence.")
    parser.add_argument("--output", default="artifacts/local_prototype/results/tla_check.json")
    args = parser.parse_args()

    command = [
        "docker",
        "compose",
        "-f",
        "formal/docker-compose.yml",
        "run",
        "--rm",
        "tlc",
    ]
    completed = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=600, check=False)
    combined = (completed.stdout or "") + ("\n" + completed.stderr if completed.stderr else "")
    combined = "\n".join(line.rstrip() for line in combined.splitlines()) + "\n"
    output_path = ROOT / args.output
    output_path.parent.mkdir(parents=True, exist_ok=True)
    log_path = output_path.with_suffix(".log")
    log_path.write_text(combined, encoding="utf-8")

    state_match = re.search(r"([\d,]+) states generated, ([\d,]+) distinct states found", combined)
    depth_match = re.search(r"The depth of the complete state graph search is (\d+)", combined)
    no_error = "Model checking completed. No error has been found" in combined
    result = {
        "schema_version": "intent-gateway.tla-check.v2",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "command": command,
        "exit_code": completed.returncode,
        "status": "passed" if completed.returncode == 0 and no_error else "failed",
        "no_error_found": no_error,
        "states_generated": int(state_match.group(1).replace(",", "")) if state_match else None,
        "distinct_states": int(state_match.group(2).replace(",", "")) if state_match else None,
        "search_depth": int(depth_match.group(1)) if depth_match else None,
        "invariants": [
            "TypeOK",
            "ReservationUniqueness",
            "StaleOwnerExclusion",
            "AtMostOnceAdmission",
            "DenyNeverForward",
            "ValidatedFenceAtAdmission",
            "FinalizedSuccessImpliesReceipt",
            "TerminalStateHasEvidence",
        ],
        "model_sha256": sha256(ROOT / "formal/ReservationFencing.tla"),
        "config_sha256": sha256(ROOT / "formal/ReservationFencing.cfg"),
        "raw_log": log_path.relative_to(ROOT).as_posix(),
    }
    output_path.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2, sort_keys=True))
    if result["status"] != "passed":
        raise SystemExit(completed.returncode or 1)


if __name__ == "__main__":
    try:
        main()
    except subprocess.TimeoutExpired as exc:
        print(f"TLC timed out after {exc.timeout} seconds", file=sys.stderr)
        raise SystemExit(124) from exc
