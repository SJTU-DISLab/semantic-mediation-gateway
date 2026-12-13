from __future__ import annotations

import argparse
import csv
import json
import subprocess
import time
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
UNITS = {
    "B": 1,
    "KB": 1000,
    "MB": 1000**2,
    "GB": 1000**3,
    "KIB": 1024,
    "MIB": 1024**2,
    "GIB": 1024**3,
}


def parse_bytes(value: str) -> int:
    rendered = value.strip().upper().replace(" ", "")
    for unit in sorted(UNITS, key=len, reverse=True):
        if rendered.endswith(unit):
            return int(float(rendered[: -len(unit)]) * UNITS[unit])
    return int(float(rendered))


def running_containers(project: str) -> list[str]:
    result = subprocess.run(
        ["docker", "ps", "--filter", f"label=com.docker.compose.project={project}", "--format", "{{.ID}}"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    return [line.strip() for line in result.stdout.splitlines() if line.strip()]


def snapshot(container_ids: list[str]) -> list[dict[str, object]]:
    result = subprocess.run(
        ["docker", "stats", "--no-stream", "--format", "{{json .}}", *container_ids],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    rows: list[dict[str, object]] = []
    for line in result.stdout.splitlines():
        if not line.strip():
            continue
        value = json.loads(line)
        usage, limit = (part.strip() for part in str(value["MemUsage"]).split("/", 1))
        rows.append(
            {
                "container": str(value.get("Name") or value.get("Container")),
                "cpu_percent": float(str(value["CPUPerc"]).rstrip("%")),
                "memory_bytes": parse_bytes(usage),
                "memory_limit_bytes": parse_bytes(limit),
                "pids": int(value.get("PIDs", 0)),
            }
        )
    return rows


def main() -> None:
    parser = argparse.ArgumentParser(description="Sample Docker resource use for the local prototype project.")
    parser.add_argument("--project", default="tii-prototype")
    parser.add_argument("--duration", type=float, default=45.0)
    parser.add_argument("--interval", type=float, default=1.0)
    parser.add_argument("--output-dir", default="artifacts/local_prototype/results")
    args = parser.parse_args()
    if args.duration <= 0 or args.interval <= 0:
        parser.error("duration and interval must be positive")

    output_dir = ROOT / args.output_dir
    output_dir.mkdir(parents=True, exist_ok=True)
    started = time.perf_counter()
    generated_at = datetime.now(timezone.utc).isoformat()
    records: list[dict[str, object]] = []
    sample_number = 0
    while time.perf_counter() - started < args.duration:
        container_ids = running_containers(args.project)
        if not container_ids:
            raise SystemExit(f"no running containers found for Compose project {args.project}")
        captured = datetime.now(timezone.utc).isoformat()
        for row in snapshot(container_ids):
            records.append({"sample": sample_number, "captured_at_utc": captured, **row})
        sample_number += 1
        remaining = args.interval - ((time.perf_counter() - started) % args.interval)
        time.sleep(min(remaining, args.interval))

    csv_path = output_dir / "docker_resources.csv"
    with csv_path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(records[0]))
        writer.writeheader()
        writer.writerows(records)

    by_container: dict[str, list[dict[str, object]]] = defaultdict(list)
    by_sample: dict[int, int] = defaultdict(int)
    for row in records:
        by_container[str(row["container"])].append(row)
        by_sample[int(row["sample"])] += int(row["memory_bytes"])
    summary = {
        "schema_version": "tii.docker-resources.v1",
        "generated_at_utc": generated_at,
        "project": args.project,
        "duration_seconds": args.duration,
        "interval_seconds": args.interval,
        "samples": sample_number,
        "container_count_max": max(sum(int(row["sample"]) == sample for row in records) for sample in by_sample),
        "peak_total_memory_bytes": max(by_sample.values()),
        "peak_total_memory_gib": max(by_sample.values()) / 1024**3,
        "acceptance_limit_gib": 8.5,
        "below_acceptance_limit": max(by_sample.values()) < 8.5 * 1024**3,
        "containers": {
            name: {
                "samples": len(rows),
                "peak_memory_bytes": max(int(row["memory_bytes"]) for row in rows),
                "peak_memory_mib": max(int(row["memory_bytes"]) for row in rows) / 1024**2,
                "peak_cpu_percent": max(float(row["cpu_percent"]) for row in rows),
                "memory_limit_bytes": max(int(row["memory_limit_bytes"]) for row in rows),
            }
            for name, rows in sorted(by_container.items())
        },
        "boundary": "Docker stats samples for running Compose containers on one physical host; host Docker/WSL caches are outside the sum.",
        "raw_csv": csv_path.relative_to(ROOT).as_posix(),
    }
    summary_path = output_dir / "docker_resources_summary.json"
    summary_path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2, sort_keys=True))
    if not summary["below_acceptance_limit"]:
        raise SystemExit("Docker container memory exceeded 8.5 GiB acceptance limit")


if __name__ == "__main__":
    main()
