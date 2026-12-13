"""Test the same native Modbus client, frozen recognizer, and policy with two local backends."""
from __future__ import annotations

import argparse
import asyncio
from dataclasses import asdict, replace
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import platform
import shutil
import struct
import sys
import tempfile

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))

from experiments.reuse.native_client import request
from experiments.run_local_prototype import _write_certificate_bundle
from intent_gateway.backends import ModbusTCPAdapter
from intent_gateway.centralized import CentralizedManager
from intent_gateway.crypto import EthereumSigner
from intent_gateway.durable import SQLiteDurableStore
from intent_gateway.fep import FencingExecutionProxy
from intent_gateway.gateway import Gateway
from intent_gateway.ingress import MTLSIngress, DeviceAgentClient, create_client_ssl_context, create_server_ssl_context
from intent_gateway.intent import LogisticMondrianConformal, RuleIntentRecognizer
from intent_gateway.models import COMMAND_EXECUTION, SERVICE_ACCESS, ServicePolicy
from intent_gateway.native_modbus import AgentSequence, NativeModbusAgent, decode_pdu
from intent_gateway.policy import DeviceProfile, SafeSetPolicyEngine
from intent_gateway.protocol import ExecutionReceipt, OperationEnvelope, ProtocolObservation, canonical_json, sha256_hex
from intent_gateway.reservation import InMemoryReservationLedger
from scripts.run_cloud_role import gateway_result


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def dump(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")


def load_frozen_model(path):
    data = json.loads(path.read_text(encoding="utf-8"))
    model = LogisticMondrianConformal(alpha=.025, model_version=data["version"])
    model.labels = tuple(data["labels"])
    model.vocabulary = data["vocabulary"]
    model.weights = np.asarray(data["weights"], dtype=np.float64)
    model.bias = np.asarray(data["bias"], dtype=np.float64)
    model.thresholds = data["thresholds"]
    model.calibration_version = data["version"]
    return model


class ModbusService:
    """Record the PDUs, registers, and values received by the independent TCP test service."""
    def __init__(self):
        self.registers = {}
        self.events = []
        self.errors = []

    async def start(self):
        self.server = await asyncio.start_server(self.handle, "127.0.0.1", 0)
        return self.server.sockets[0].getsockname()[1]

    async def close(self):
        self.server.close()
        await self.server.wait_closed()

    async def handle(self, reader, writer):
        try:
            header = await reader.readexactly(7)
            transaction, protocol, length, unit = struct.unpack(">HHHB", header)
            if protocol:
                raise ValueError("invalid protocol")
            pdu = await reader.readexactly(length - 1)
            fc, payload = decode_pdu(unit, pdu)
            address = payload["address"]
            if fc == 3:
                values = [self.registers.get(address + i, 0) for i in range(payload["quantity"])]
                response = bytes([3, len(values) * 2]) + struct.pack(">" + "H" * len(values), *values)
            elif fc in {6, 16}:
                values = [payload["value"]] if fc == 6 else payload["values"]
                for offset, value in enumerate(values):
                    self.registers[address + offset] = value
                response = pdu if fc == 6 else pdu[:5]
            else:
                raise ValueError("test service supports FC03, FC06, and FC16")
            self.events.append({"function": fc, "pdu_hex": pdu.hex(), "payload": payload})
            writer.write(struct.pack(">HHHB", transaction, 0, len(response) + 1, unit) + response)
            await writer.drain()
        except Exception as exc:
            self.errors.append(type(exc).__name__ + ": " + str(exc))
        finally:
            writer.close()
            await writer.wait_closed()


async def run_arm(root, output, plan, backend_kind, mode):
    name = backend_kind + "-" + mode
    directory = root / name
    directory.mkdir()
    ingress_signer, execution_signer = EthereumSigner(), EthereumSigner()
    policies = {
        "plc-read": ServicePolicy("plc-read", 2, frozenset({SERVICE_ACCESS}), 1),
        "plc-command": ServicePolicy("plc-command", 3, frozenset({COMMAND_EXECUTION}), 1),
    }
    policy = SafeSetPolicyEngine(
        {"device-alpha": DeviceProfile(3, frozenset(policies))}, policies,
        trusted_issuers=frozenset({"local-test-ca"}),
        context_signer_addresses=frozenset({ingress_signer.address}),
    )
    recognizer = RuleIntentRecognizer() if mode == "rules" else load_frozen_model(ROOT / plan["model"])
    service = ModbusService()
    backend = ModbusTCPAdapter("127.0.0.1", await service.start(), timeout_s=10)
    store = SQLiteDurableStore(directory / "admission.sqlite")
    outbox = SQLiteDurableStore(directory / "outbox.sqlite")
    ledger = None
    if backend_kind == "centralized":
        manager = CentralizedManager(recognizer, policy, store, backend, execution_signer)
    else:
        ledger = InMemoryReservationLedger(trusted_fep_addresses=frozenset({execution_signer.address}))
        fep = FencingExecutionProxy(store, execution_signer, {"modbus": backend},
                                   trusted_gateway_addresses=frozenset({ingress_signer.address}), reservations=ledger)
        manager = Gateway("local-reuse", ingress_signer, recognizer, policy, ledger, fep, outbox,
                          lease_s=180, certificate_ttl_s=120)
    events, native_events, workload = [], [], []
    ca, server_cert, server_key, client_cert, client_key = _write_certificate_bundle(directory / "tls")
    async def handle(context, envelope):
        value = await asyncio.to_thread(manager.execute, context, envelope)
        if backend_kind == "centralized":
            result = value
            policy_result = result["policy"]
        else:
            result = gateway_result(value)
            policy_result = asdict(value.policy_decision)
        events.append({"envelope": envelope.to_dict(), "observation": asdict(ProtocolObservation.from_envelope(envelope)),
                       "policy": policy_result, "result": result})
        return result
    ingress = MTLSIngress(create_server_ssl_context(str(ca), str(server_cert), str(server_key)), ingress_signer, handle)
    server = await ingress.start()
    client = DeviceAgentClient("127.0.0.1", server.sockets[0].getsockname()[1],
                               create_client_ssl_context(str(ca), str(client_cert), str(client_key)), "device-alpha")
    sequence = AgentSequence(directory / "sequence.sqlite")
    agent = NativeModbusAgent(client.send, sequence, resource_prefix="openplc", on_event=native_events.append)
    await agent.start(port=0)
    port = agent.server.sockets[0].getsockname()[1]
    checks = []
    try:
        expected_registers = {}
        for index in range(plan["cycles_per_arm"]):
            address = plan["registers"][index % len(plan["registers"])]
            value = plan["values"][index % len(plan["values"])]
            fc = plan["functions"][index % len(plan["functions"])]
            write = struct.pack(">BHH", 6, address, value) if fc == 6 else struct.pack(">BHHBH", 16, address, 1, 2, value)
            expected_registers[address] = value
            quantity = plan.get("read_quantity", 1)
            read = struct.pack(">BHH", 3, address, quantity)
            values = [expected_registers.get(address + offset, 0) for offset in range(quantity)]
            expected_read = bytes([3, 2 * quantity]) + struct.pack(">" + "H" * quantity, *values)
            for pdu, expected in ((write, write if fc == 6 else write[:5]), (read, expected_read)):
                answer = await request(port, pdu, len(workload) + 1)
                workload.append({"pdu_hex": pdu.hex(), "expected_response_hex": expected.hex(),
                                 "response_hex": answer.hex(), "passed": answer == expected})
        business_event_count = len(events)
        last_write = OperationEnvelope.from_dict(events[-2]["envelope"])
        effect_count = len(service.events)
        denied = await client.send(replace(last_write, monotonic_counter=last_write.monotonic_counter + 10000,
                                            service_scope="plc-read"))
        checks.append({"name": "policy_denial", "passed": not denied["result"]["executed"] and len(service.events) == effect_count,
                       "response": denied})
        unsupported = await request(port, struct.pack(">BHH", 127, 0, 1))
        checks.append({"name": "unsupported_function", "passed": unsupported == bytes([255, 1]) and len(service.events) == effect_count,
                       "response_hex": unsupported.hex()})
        replay = await client.send(last_write)
        checks.append({"name": "same_envelope_recovery", "passed": replay["result"]["executed"] and len(service.events) == effect_count,
                       "response": replay})
        changed = dict(last_write.payload)
        if "value" in changed:
            changed["value"] += 1
        else:
            changed["values"] = [changed["values"][0] + 1]
        conflict = await client.send(replace(last_write, payload=changed))
        checks.append({"name": "same_key_payload_conflict", "passed": not conflict["result"]["executed"] and len(service.events) == effect_count,
                       "response": conflict})
        identity = await client.send(last_write, claimed_principal="different-device")
        checks.append({"name": "identity_conflict", "passed": not identity["ok"] and len(service.events) == effect_count,
                       "response": identity})
        receipt_checks = []
        for index, event in enumerate(events):
            result = event["result"]
            if result.get("receipt"):
                receipt = ExecutionReceipt.from_dict(result["receipt"])
                envelope = OperationEnvelope.from_dict(event["envelope"])
                valid = (receipt.receipt_hash == receipt.computed_receipt_hash()
                         and receipt.operation_key == envelope.operation_key()
                         and receipt.request_hash == envelope.request_hash()
                         and receipt.response_hash == sha256_hex(bytes.fromhex(result["backend_response_hex"]))
                         and EthereumSigner.verify_bytes(receipt.contract_payload_hash(), receipt.signature, execution_signer.address))
                receipt_checks.append({"event": index, "passed": valid})
        rows = [dict(zip([column[0] for column in cursor.description], row)) for cursor in [store._connection.execute("SELECT * FROM admissions ORDER BY operation_key")] for row in cursor.fetchall()]
        summary = {
            "arm": name, "backend": backend_kind, "recognizer": mode,
            "business_requests": len(workload), "business_passed": sum(row["passed"] for row in workload),
            "guard_checks": len(checks), "guard_passed": sum(row["passed"] for row in checks),
            "backend_requests": len(service.events), "backend_writes": sum(row["function"] in {6, 16} for row in service.events),
            "verified_receipts": sum(row["passed"] for row in receipt_checks), "receipts": len(receipt_checks),
            "durable_admissions": len(rows), "service_errors": service.errors,
            "policy_root": policy.policy_root, "recognition_version": recognizer.model_version,
            "execution_signer": execution_signer.address, "ingress_signer": ingress_signer.address,
            "semantic_trace": [{"observation": event["observation"], "candidates": event["result"]["candidates"], "policy": event["policy"]}
                               for event in events[:business_event_count]],
        }
        dump(output / name / "workload.json", workload)
        dump(output / name / "events.json", events)
        dump(output / name / "native-events.json", native_events)
        dump(output / name / "backend-events.json", service.events)
        dump(output / name / "admissions.json", rows)
        dump(output / name / "checks.json", checks)
        dump(output / name / "receipt-checks.json", receipt_checks)
        dump(output / name / "summary.json", summary)
        print(f"{name}: business={summary['business_passed']}/{len(workload)}, checks={summary['guard_passed']}/{len(checks)}", flush=True)
        return summary
    finally:
        await agent.close()
        await ingress.close()
        await service.close()
        sequence.close()
        store.close()
        outbox.close()


async def run(output, plan_path):
    if output.exists():
        raise ValueError("output directory must not exist")
    output.mkdir(parents=True)
    plan = json.loads(plan_path.read_text(encoding="utf-8"))
    shutil.copy2(plan_path, output / "plan.json")
    shutil.copy2(ROOT / plan["model"], output / "model.json")
    sources = sorted({Path(__file__), ROOT / "experiments/reuse/native_client.py", ROOT / "experiments/run_local_prototype.py",
                      ROOT / "scripts/run_cloud_role.py", *(ROOT / "src/intent_gateway").glob("*.py")})
    inventory = []
    for source in sources:
        relative = source.relative_to(ROOT)
        target = output / "sources" / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, target)
        inventory.append({"path": relative.as_posix(), "sha256": digest(source),
                          "nonblank_lines": sum(bool(line.strip()) for line in source.read_text(encoding="utf-8").splitlines())})
    dump(output / "provenance.json", {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(), "plan_sha256": digest(plan_path),
        "model_source": plan["model"], "model_sha256": digest(ROOT / plan["model"]),
        "python": platform.python_version(), "numpy": np.__version__, "platform": platform.platform(),
        "ledger_mode": "spec", "ledger_description": plan["ledger_modes"]["spec"],
        "centralized_ledger_calls": "No reservation client or ledger endpoint is constructed in the centralized arm.",
        "source_inventory": inventory, "private_keys": "Ephemeral test keys are not included in evidence.",
    })
    rows = []
    with tempfile.TemporaryDirectory(prefix="semantic-reuse-") as scratch:
        for backend in plan["backends"]:
            for mode in plan["recognizers"]:
                rows.append(await run_arm(Path(scratch), output, plan, backend, mode))
    paired = []
    for mode in plan["recognizers"]:
        pair = [row for row in rows if row["recognizer"] == mode]
        matching = sum(a == b for a, b in zip(pair[0]["semantic_trace"], pair[1]["semantic_trace"], strict=True))
        paired.append({"recognizer": mode, "matched": matching, "requests": len(pair[0]["semantic_trace"])})
    passed = all(row["business_passed"] == row["business_requests"] and row["guard_passed"] == row["guard_checks"]
                 and row["verified_receipts"] == row["receipts"] and not row["service_errors"] for row in rows)
    passed = passed and all(row["matched"] == row["requests"] for row in paired)
    dump(output / "summary.json", {"passed": passed, "arms": rows, "semantic_pairs": paired,
                                    "measurement": "Native-protocol functional reuse, not a consensus or latency benchmark"})
    dump(output / "checksums.json", {"files": [{"path": path.relative_to(output).as_posix(), "sha256": digest(path)}
                                                for path in sorted(output.rglob("*")) if path.is_file()]})
    if not passed:
        raise RuntimeError("reuse checks failed; retain the evidence and inspect the failed rows")
    return output


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--plan", type=Path, default=ROOT / "experiments/reuse/plan.json")
    args = parser.parse_args()
    print(asyncio.run(run(args.output.resolve(), args.plan.resolve())))
