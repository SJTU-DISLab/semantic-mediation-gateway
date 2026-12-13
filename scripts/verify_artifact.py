"""Offline validation of the archived results. No containers or cloud credentials required."""
from __future__ import annotations

import argparse
from collections import Counter
import csv
import hashlib
import json
import math
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "artifacts"
LOCAL = DATA / "local_prototype"
CLOUD = DATA / "cloud_experiment/jnsm-20260806-a/faults"
sys.path[:0] = [str(ROOT), str(ROOT / "src")]


def require(ok, message):
    if not ok:
        raise ValueError(message)


def read(path):
    return json.loads(path.read_bytes())


def rows(name):
    with (LOCAL / "results" / name).open(encoding="utf8", newline="") as stream:
        return list(csv.DictReader(stream))


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_files(base, mapping):
    for name, digest in mapping.items():
        path = (base / name).resolve()
        require(path.is_relative_to(base) and path.is_file() and sha(path) == digest,
                f"Missing file or checksum mismatch: {name}")


def integrity():
    files = {}
    for line in (ROOT / "SHA256SUMS").read_text(encoding="utf8").splitlines():
        digest, name = line.split("  ", 1)
        require(name not in files, f"Duplicate path: {name}")
        files[name] = digest
    require("ARTIFACT_MANIFEST.json" in files, "Missing release metadata")
    check_files(ROOT, files)
    for directory in ("inventree", "inventree-performance"):
        check_files(ROOT, read(DATA / directory / "validated-20261031/manifest.json"))
    for directory in (DATA / "local_supplement").glob("fuxa-openplc-*"):
        manifest = read(directory / "manifest.json")
        check_files(directory, manifest["evidence_sha256"])
        for name, digest in manifest["code_sha256"].items():
            overrides = directory.parent / "source-overrides"
            base = overrides if (overrides / name).exists() else ROOT
            check_files(base, {name: digest})
    print(f"SHA-256: {len(files)} files, including experiment inputs and source snapshots.")


def formal():
    report = read(LOCAL / "results/tla_check.json")
    check_files(ROOT / "formal", {"ReservationFencing.tla": report["model_sha256"],
                                 "ReservationFencing.cfg": report["config_sha256"]})
    require(report["no_error_found"] and report["exit_code"] == 0 and
            (report["states_generated"], report["distinct_states"], report["search_depth"],
             len(report["invariants"])) == (51396, 7690, 17, 8), "TLC results")
    print("Section 5: archived TLC log, 7,690 distinct states, depth 17, eight invariants.")


def application():
    from scripts.report_backend_reuse import validate as reuse
    from scripts.report_inventree_integration import check_run
    from scripts.report_opensource_integration import validate as driver

    app = DATA / "inventree"
    report = read(app / "validated-20261031/summary.json")
    modes = ["sdk", "middleware", "transparent"]
    for key, tag, web in [("memory", "acceptance-memory-web-20261031", True),
                          ("qbft", "acceptance-qbft-python-20261031", False)]:
        result = check_run(app / tag, ["native"] + modes if web else modes, web)
        require(report[key] == result and result["recovery_checks"] == result["policy_denials"] == 3
                and result["new_request_effects"] == 6, f"InvenTree: {key}")
    require(report["effort"]["application_release_artifacts"] == dict(zip(modes, [2, 1, 0])),
            "InvenTree releases")
    for name, is_qbft in [("fuxa-openplc-verified-final-20261031", False),
                          ("fuxa-openplc-qbft-verified-20261031", True)]:
        driver(DATA / "local_supplement" / name, qbft_supplement=is_qbft)
    for run, shape in [("local-20261109", 1), ("two-register-20261109", 2)]:
        result = reuse(DATA / "backend_reuse" / run)
        require(result["read_quantity"] == shape and sum(p["matched"] for p in result["paired"]) == 48,
                "Backend agreement")
        for row in result["rows"]:
            expected = 12 if shape == 1 and row["recognizer"] == "learned" else 0
            require(row["abstained"] == expected and row["completed"] == 24 - expected
                    and row["guards"] == 5, "Backend coverage")
    print("RQ1: InvenTree releases 2/1/0, 70 receipts; FUXA 51 + 13 checks; both read shapes.")


def recognition():
    workload = LOCAL / "workload/protocol_workload.jsonl"
    manifest = read(LOCAL / "workload/manifest.json")
    summary = read(LOCAL / "results/benchmark_summary.json")
    # The generator hashes UTF-8 text before Windows translates LF to CRLF.
    canonical = workload.read_text(encoding="utf8").encode("utf8")
    require(sha(workload) == summary["workload"]["sha256"] and
            hashlib.sha256(canonical).hexdigest() == manifest["sha256"], "Workload hashes")
    groups, sizes = {}, Counter()
    for line in canonical.splitlines():
        r = json.loads(line)
        sizes[r["split"]] += 1
        require(groups.setdefault(r["group_id"], r["split"]) == r["split"], "Leaked group")
    require(sizes == manifest["split_counts"] and len(groups) == 600, "Group counts")
    preds = rows("recognition_predictions.csv")
    known = [r for r in preds if r["is_ood"] == "False"]
    unseen = [r for r in preds if r["is_ood"] == "True"]
    ambiguous = rows("recognition_ambiguity.csv")
    hits = sum(r["set_size"] == "1" and r["prediction"] == r["truth"] for r in known)
    require(len(preds) == 4000 and len(known) == len(unseen) == 2000 and hits == 1936
            and all(r["set_size"] == "0" for r in unseen), "RQ2 coverage")
    require(len(ambiguous) == 200 and sum(r["conformal_abstains"] == "True" for r in ambiguous) == 188
            and sum(r["conformal_unsafe_singleton_commitment"] == "True" for r in ambiguous) == 12,
            "Ambiguous templates")
    require(len(rows("recognition_group_splits.csv")) == 10, "Group splits")
    print("RQ2: 1,936/2,000 correct singletons; 2,000/2,000 OOD abstentions; 188/200 ambiguous abstentions.")


def admission():
    rejected = rows("safety_attempts.csv")
    require(sorted(Counter(r["scenario"] for r in rejected).values()) == [100] * 6 and
            all(r["backend_delta"] == "0" and r["invariant_pass"] == "True" for r in rejected),
            "Local rejection checks")
    race, faults = read(CLOUD / "race.json"), read(CLOUD / "fault-report.json")
    require(race["run_id"] == faults["run_id"] == CLOUD.parent.name, "Cloud run ID")
    require(race["passed"] and len(race["results"]) == race["operation_count"] == 1000
            and len({r["operation_key"] for r in race["results"]}) == 1000
            and all(r["executed_responses"] == 1 and r["reasons"].count("finalized_success") == 1
                    for r in race["results"])
            and race["observed_delta"] == {"admissions": 1000, "backend_effects": 1000}, "Races")
    trials = faults["trials"]
    require(len(trials) == len({(r["case"], r["repetition"]) for r in trials}) == 240
            and sorted(Counter(r["case"] for r in trials).values()) == [30] * 8, "Fault coverage")
    for trial in trials:
        require(trial["passed"] and all(trial["observed_delta"][k] == v
                                       for k, v in trial["expected"].items()), trial["case"])
    print("RQ3: 0/600 unsafe admissions; 1,000 racing keys, 1,000 admissions, 1,000 writes; 240 fault trials.")


def latency():
    from scripts.report_inventree_performance import validate
    perf = DATA / "inventree-performance"
    saved = read(perf / "validated-20261031/summary.json")
    require(len(saved) == 2, "Two reservation settings required")
    for chain, original in zip(("memory", "qbft"), saved):
        result = validate(perf / f"serial-{chain}-20261031")
        require(result["measured_requests"] == 288 and result["verified_receipts"] == 300
                and result["measurement_blocks"] == 36, "RQ4 sample size")
        cell, ref = result["cells"][0], original["cells"][0]
        for mode, sample in cell["modes"].items():
            require(math.isclose(sample["client_p50_ms"], ref["modes"][mode]["client_p50_ms"]),
                    f"{chain}: {mode} absolute latency")
        for baseline in ["sdk", "middleware"]:
            key = "transparent_minus_" + baseline
            observed, expected = cell["differences"][key], ref["differences"][key]
            def estimates(item):
                return [item["median_ms"], *item["ci95_ms"]]
            require(all(math.isclose(a, b, abs_tol=1e-7) for a, b in
                        zip(estimates(observed), estimates(expected), strict=True)), f"{chain}: {key}")
            median, low, high = estimates(observed)
            print(f"RQ4 {chain}, gateway - {baseline}: {median:.2f} ms [{low:.2f}, {high:.2f}]")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--checksums-only", action="store_true", help="Use only the Python standard library")
    args = parser.parse_args()
    if not __debug__:
        raise SystemExit("Please run without -O. The archived validators use assertions.")
    integrity()
    if not args.checksums_only:
        formal()
        application()
        recognition()
        admission()
        latency()
    print("All requested checks passed.")


if __name__ == "__main__":
    main()
