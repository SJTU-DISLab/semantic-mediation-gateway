"""Verify both read sizes and export the backend comparison macros separately."""
from __future__ import annotations

import argparse
from dataclasses import asdict
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from intent_gateway.crypto import EthereumSigner
from intent_gateway.protocol import ExecutionReceipt, OperationEnvelope, ProtocolObservation, sha256_hex


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def validate(root):
    manifest = read(root / "checksums.json")["files"]
    expected_files = {row["path"] for row in manifest}
    actual_files = {path.relative_to(root).as_posix() for path in root.rglob("*") if path.is_file() and path.name != "checksums.json"}
    require(expected_files == actual_files, "The evidence files differ from the manifest")
    for row in manifest:
        path = (root / row["path"]).resolve()
        require(path.is_relative_to(root.resolve()) and digest(path) == row["sha256"], "Evidence checksum failed for " + row["path"])
    provenance, plan, summary = read(root / "provenance.json"), read(root / "plan.json"), read(root / "summary.json")
    require(digest(root / "model.json") == provenance["model_sha256"], "Model checksum mismatch")
    require(digest(root / "plan.json") == provenance["plan_sha256"], "Experiment plan checksum mismatch")
    for source in provenance["source_inventory"]:
        require(digest(root / "sources" / source["path"]) == source["sha256"], "Source snapshot checksum mismatch")
    require(provenance["ledger_mode"] == "spec", "This reporter supports only the local reservation specification")
    traces, rows = {}, []
    for backend in plan["backends"]:
        for mode in plan["recognizers"]:
            name = backend + "-" + mode
            directory = root / name
            arm = read(directory / "summary.json")
            events, workload = read(directory / "events.json"), read(directory / "workload.json")
            effects, checks = read(directory / "backend-events.json"), read(directory / "checks.json")
            require(len(workload) == plan["cycles_per_arm"] * plan["requests_per_cycle"], "Request count differs from the plan")
            completed = sum(row["response_hex"] == row["expected_response_hex"] for row in workload)
            require(completed == arm["business_passed"], "Application outcome summary mismatch")
            require(all(row["passed"] == (row["response_hex"] == row["expected_response_hex"]) for row in workload), "Per-request outcomes disagree with the response bytes")
            require({row["name"] for row in checks} == set(plan["checks_per_arm"]), "Recorded checks differ from the plan")
            require(all(row["passed"] for row in checks) and arm["guard_passed"] == len(checks), "A management boundary check failed or its count is incorrect")
            initial = events[:len(workload)]
            require(len(initial) == len(workload), "Missing execution records for initial requests")
            traces[backend, mode] = [{"observation": event["observation"], "candidates": event["result"]["candidates"], "policy": event["policy"]} for event in initial]
            require(traces[backend, mode] == arm["semantic_trace"], "Semantic trace summary mismatch")
            forwarded = [row["pdu_hex"] for row, event in zip(workload, initial, strict=True) if event["result"]["executed"]]
            require(forwarded == [row["pdu_hex"] for row in effects], "Service records disagree with admission decisions")
            receipt_checks = 0
            for event in events:
                envelope = OperationEnvelope.from_dict(event["envelope"])
                observation = json.loads(json.dumps(asdict(ProtocolObservation.from_envelope(envelope))))
                require(observation == event["observation"], "Protocol observation mismatch")
                result = event["result"]
                if result.get("receipt"):
                    receipt = ExecutionReceipt.from_dict(result["receipt"])
                    require(receipt.receipt_hash == receipt.computed_receipt_hash()
                            and receipt.operation_key == envelope.operation_key()
                            and receipt.request_hash == envelope.request_hash()
                            and receipt.response_hash == sha256_hex(bytes.fromhex(result["backend_response_hex"]))
                            and EthereumSigner.verify_bytes(receipt.contract_payload_hash(), receipt.signature, arm["execution_signer"]),
                            "Invalid receipt signature or request binding")
                    if backend == "centralized":
                        require(receipt.chain_id == 0 and receipt.reservation_block == 0 and receipt.fence == 0,
                                "A centralized receipt contains nonzero ledger fields")
                    receipt_checks += 1
            require(receipt_checks == arm["receipts"] == arm["verified_receipts"], "Receipt verification count mismatch")
            abstained = sum(not event["result"]["candidates"] for event in initial)
            require(completed + abstained == len(workload), "Inspect the workload for errors or denials with a nonempty candidate set")
            rows.append({"backend": backend, "recognizer": mode, "completed": completed,
                         "abstained": abstained, "requests": len(workload), "guards": len(checks),
                         "receipt_checks": receipt_checks})
    paired = []
    for mode in plan["recognizers"]:
        left, right = traces["centralized", mode], traces["ledger", mode]
        require(left == right, "The two backends produced different candidate sets or policy decisions")
        paired.append({"recognizer": mode, "matched": len(left), "requests": len(left)})
    require(paired == summary["semantic_pairs"], "Summary of matched decisions differs from the traces")
    return {"read_quantity": plan.get("read_quantity", 1), "rows": rows, "paired": paired,
            "all_business_completed": all(row["completed"] == row["requests"] for row in rows)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("artifacts", nargs=2, type=Path)
    parser.add_argument("--write-paper", action="store_true")
    args = parser.parse_args()
    validated = [validate(path.resolve()) for path in args.artifacts]
    require([row["read_quantity"] for row in validated] == [1, 2], "Supply the single-register run first and the two-register run second")
    require(validated[1]["all_business_completed"], "Some requests with the calibrated read size did not complete")
    if args.write_paper:
        macros = {}
        for label, result in zip(("One", "Two"), validated, strict=True):
            for mode in ("rules", "learned"):
                pair = [row for row in result["rows"] if row["recognizer"] == mode]
                require(pair[0]["completed"] == pair[1]["completed"], "The backends completed different numbers of requests")
                macros[f"Reuse{label}{mode.title()}Completed"] = pair[0]["completed"]
            macros[f"Reuse{label}RequestsPerArm"] = result["rows"][0]["requests"]
            macros[f"Reuse{label}Matched"] = sum(row["matched"] for row in result["paired"])
            macros[f"Reuse{label}Guards"] = sum(row["guards"] for row in result["rows"])
        content = "% Generated from separately validated backend-reuse artifacts.\n"
        content += "".join(f"\\newcommand{{\\{name}}}{{{value}}}\n" for name, value in macros.items())
        (ROOT / "paper/reuse-results.tex").write_text(content, encoding="utf-8", newline="\n")
    print(json.dumps(validated, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
