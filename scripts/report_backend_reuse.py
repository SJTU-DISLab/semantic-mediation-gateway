"""核验两种读形状的独立证据，生成新增宏；不改动已有结果宏。"""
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
    require(expected_files == actual_files, "证据文件集合与清单不一致")
    for row in manifest:
        path = (root / row["path"]).resolve()
        require(path.is_relative_to(root.resolve()) and digest(path) == row["sha256"], "证据校验失败: " + row["path"])
    provenance, plan, summary = read(root / "provenance.json"), read(root / "plan.json"), read(root / "summary.json")
    require(digest(root / "model.json") == provenance["model_sha256"], "模型校验失败")
    require(digest(root / "plan.json") == provenance["plan_sha256"], "方案校验失败")
    for source in provenance["source_inventory"]:
        require(digest(root / "sources" / source["path"]) == source["sha256"], "源文件快照校验失败")
    require(provenance["ledger_mode"] == "spec", "当前报告器只核验本地预留规范实验")
    traces, rows = {}, []
    for backend in plan["backends"]:
        for mode in plan["recognizers"]:
            name = backend + "-" + mode
            directory = root / name
            arm = read(directory / "summary.json")
            events, workload = read(directory / "events.json"), read(directory / "workload.json")
            effects, checks = read(directory / "backend-events.json"), read(directory / "checks.json")
            require(len(workload) == plan["cycles_per_arm"] * plan["requests_per_cycle"], "请求数不符合方案")
            completed = sum(row["response_hex"] == row["expected_response_hex"] for row in workload)
            require(completed == arm["business_passed"], "业务结果汇总不一致")
            require(all(row["passed"] == (row["response_hex"] == row["expected_response_hex"]) for row in workload), "逐请求结果不一致")
            require({row["name"] for row in checks} == set(plan["checks_per_arm"]), "缺少预定检查")
            require(all(row["passed"] for row in checks) and arm["guard_passed"] == len(checks), "管理边界检查失败")
            initial = events[:len(workload)]
            require(len(initial) == len(workload), "缺少初始请求的执行记录")
            traces[backend, mode] = [{"observation": event["observation"], "candidates": event["result"]["candidates"], "policy": event["policy"]} for event in initial]
            require(traces[backend, mode] == arm["semantic_trace"], "语义轨迹汇总不一致")
            forwarded = [row["pdu_hex"] for row, event in zip(workload, initial, strict=True) if event["result"]["executed"]]
            require(forwarded == [row["pdu_hex"] for row in effects], "服务端接收记录与准入决定不一致")
            receipt_checks = 0
            for event in events:
                envelope = OperationEnvelope.from_dict(event["envelope"])
                observation = json.loads(json.dumps(asdict(ProtocolObservation.from_envelope(envelope))))
                require(observation == event["observation"], "协议观测不一致")
                result = event["result"]
                if result.get("receipt"):
                    receipt = ExecutionReceipt.from_dict(result["receipt"])
                    require(receipt.receipt_hash == receipt.computed_receipt_hash()
                            and receipt.operation_key == envelope.operation_key()
                            and receipt.request_hash == envelope.request_hash()
                            and receipt.response_hash == sha256_hex(bytes.fromhex(result["backend_response_hex"]))
                            and EthereumSigner.verify_bytes(receipt.contract_payload_hash(), receipt.signature, arm["execution_signer"]),
                            "回执签名或请求绑定失败")
                    if backend == "centralized":
                        require(receipt.chain_id == 0 and receipt.reservation_block == 0 and receipt.fence == 0,
                                "集中式回执出现账本字段")
                    receipt_checks += 1
            require(receipt_checks == arm["receipts"] == arm["verified_receipts"], "回执核验数量不一致")
            abstained = sum(not event["result"]["candidates"] for event in initial)
            require(completed + abstained == len(workload), "存在需要单独分析的错误或非空拒绝")
            rows.append({"backend": backend, "recognizer": mode, "completed": completed,
                         "abstained": abstained, "requests": len(workload), "guards": len(checks),
                         "receipt_checks": receipt_checks})
    paired = []
    for mode in plan["recognizers"]:
        left, right = traces["centralized", mode], traces["ledger", mode]
        require(left == right, "管理后端之间的语义或策略决定不同")
        paired.append({"recognizer": mode, "matched": len(left), "requests": len(left)})
    require(paired == summary["semantic_pairs"], "语义匹配汇总不一致")
    return {"read_quantity": plan.get("read_quantity", 1), "rows": rows, "paired": paired,
            "all_business_completed": all(row["completed"] == row["requests"] for row in rows)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("artifacts", nargs=2, type=Path)
    parser.add_argument("--write-paper", action="store_true")
    args = parser.parse_args()
    validated = [validate(path.resolve()) for path in args.artifacts]
    require([row["read_quantity"] for row in validated] == [1, 2], "须依次提供单寄存器和双寄存器证据")
    require(validated[1]["all_business_completed"], "校准读形状的业务验收未全部通过")
    if args.write_paper:
        macros = {}
        for label, result in zip(("One", "Two"), validated, strict=True):
            for mode in ("rules", "learned"):
                pair = [row for row in result["rows"] if row["recognizer"] == mode]
                require(pair[0]["completed"] == pair[1]["completed"], "后端完成数不同")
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
