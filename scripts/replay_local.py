"""Replay RQ2, the local RQ3 rejections, and both Table 7 read sizes in a new directory."""
from __future__ import annotations

import asyncio
from pathlib import Path
import json
import os
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "src")]
os.environ.setdefault("OPENBLAS_NUM_THREADS", "1")

from experiments.generate_protocol_workload import SEED, generate_records, write_workload
from experiments.run_backend_reuse import run as run_reuse
from experiments.run_local_prototype import run_recognition, run_safety
from scripts.report_backend_reuse import validate


async def replay_reuse(work: Path) -> None:
    for label, plan, source in [
        ("one", "plan.json", "local-20261109"),
        ("two", "two-register-plan.json", "two-register-20261109"),
    ]:
        folder = work / label
        try:
            await run_reuse(folder, ROOT / "experiments/reuse" / plan)
        except RuntimeError as exc:
            # The original acceptance criterion requires every read to complete.
            # The frozen one-register model abstained on every read.
            if label != "one" or not str(exc).startswith("reuse checks failed;"):
                raise
        if validate(folder) != validate(ROOT / "artifacts/backend_reuse" / source):
            raise ValueError(f"Table 7: different business, refusal or receipt counts in {label}")
        summary = json.loads((folder / "summary.json").read_bytes())
        if any(arm["service_errors"] for arm in summary["arms"]) or summary["passed"] != (label == "two"):
            raise ValueError(f"Unexpected service errors or acceptance status in {label}")
        print(f"Table 7 ({label}): reproduced the recorded completions, abstentions and guard checks.")


def main():
    tmp = ROOT / "tmp"
    tmp.mkdir(exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="replay-", dir=tmp))
    print(f"New run: {work}", flush=True)
    frozen = ROOT / "artifacts/local_prototype"
    workload = work / "protocol_workload.jsonl"
    write_workload(workload, work / "manifest.json", SEED)
    if workload.read_text(encoding="utf8") != (frozen / "workload" / workload.name).read_text(encoding="utf8"):
        raise ValueError("Generated protocol workload disagrees with released data")
    print("RQ2: fitting and calibrating the model on the fixed group splits...", flush=True)
    recognition, _ = run_recognition(generate_records(SEED), work, epochs=250)
    expected = json.loads((frozen / "results/benchmark_summary.json").read_bytes())
    for key in ("known_test_examples", "ood_test_examples", "empirical_coverage",
                "ood_empty_set_recall", "ambiguity", "group_split_stability"):
        if recognition[key] != expected["recognition"][key]:
            raise ValueError(f"RQ2: different {key}, see {work}")
    (work / "recognition.json").write_text(json.dumps(recognition, indent=2), encoding="utf8")
    print("RQ2: reproduced coverage, abstentions and ambiguity counts.", flush=True)
    with tempfile.TemporaryDirectory(dir=work) as scratch:
        run_safety(work, Path(scratch), attempts_per_case=100)
    import csv
    with (work / "safety_attempts.csv").open(encoding="utf8", newline="") as stream:
        rows = list(csv.DictReader(stream))
    if len(rows) != 600 or any(r["backend_delta"] != "0" or r["invariant_pass"] != "True" for r in rows):
        raise ValueError("Unexpected RQ3 rejection outcome")
    print("RQ3: 600 local rejections, no backend effect.", flush=True)
    asyncio.run(replay_reuse(work))


if __name__ == "__main__":
    main()
