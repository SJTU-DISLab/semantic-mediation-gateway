# Reusing Modbus operation semantics across management backends

Table 7 compares a centralized manager with a local, executable specification of ledger reservations. Both paths use the same native client, protocol observations, recognizer, and policy over candidate categories. This experiment asks whether changing the management backend changes recognition or authorization.

**All 48 paired decisions matched for each read size.** The frozen model abstained on every single-register read on both backends. It completed every two-register read. The rules completed both workloads.

## Results by read size

Each cell gives completed application requests out of 24. Each configuration also passed five checks covering policy denial, an unsupported function code, recovery of the same envelope, a different payload under the same key, and an identity conflict.

| Registers per read | Centralized, rules | Centralized, model | Reservation specification, rules | Reservation specification, model |
| --- | ---: | ---: | ---: | ---: |
| 1 | 24/24 | 12/24 | 24/24 | 12/24 |
| 2 | 24/24 | 24/24 | 24/24 | 24/24 |

### Single-register reads

In the [first run](../artifacts/backend_reuse/local-20261109/), the model completed 12 writes on each backend. For each of the 12 reads it returned an empty candidate set, and the client received a native exception response. These reads never reached the register service and count as incomplete. All 48 pairs of decisions agreed, and all 20 additional checks passed. The archived `summary.json` retains `passed=false` because the original criterion required every application request to complete.

### Two-register reads

After observing the abstentions, we fixed a [follow-up plan](../experiments/reuse/two-register-plan.json) using a read size represented in the model's calibration data. The [second run](../artifacts/backend_reuse/two-register-20261109/) completed all 96 requests and passed all 20 additional checks. All 48 pairs of decisions agreed. This follow-up tests reuse within the calibrated request domain. Its design reflects the first run's results, so it cannot establish generalization to an unseen domain.

The two runs verified 76 and 100 receipts, respectively. Both totals include four recovery checks, one per configuration. Count application requests separately from receipt checks.

## Reproduce the comparison

Use the [Python environment](../README.md#verify-the-published-results) and run the commands from the repository root. Each output directory must be new. The **first command exits with a nonzero status** because of the expected abstentions. It still writes the complete record. Continue with the remaining commands after confirming that result.

```powershell
python -m experiments.run_backend_reuse --output tmp/reuse-one-register
python -m experiments.run_backend_reuse --plan experiments/reuse/two-register-plan.json --output tmp/reuse-two-register
python scripts/report_backend_reuse.py tmp/reuse-one-register tmp/reuse-two-register
python -m pytest -q tests/test_centralized.py tests/test_backend_reuse_report.py
```

The [reporter](../scripts/report_backend_reuse.py) checks the file list, hashes, source snapshots, request and response bytes, decision traces, service records, admissions, and receipt signatures. It recomputes completions, abstentions, and agreement between backends. Compare these outcomes and observed effects across runs. Certificates, signatures, counters, and timestamps can vary.

For an automated replay that checks the expected exit condition as well as the other local workloads, run `python scripts/replay_local.py`.

## Experimental setup

- **Host.** The original runs used one Windows machine, Python 3.11, NumPy, and the repository dependencies.
- **Request path.** A native Modbus/TCP client connects through `NativeModbusAgent` and a mutual TLS (mTLS) endpoint to either management backend. Each backend calls an independent TCP register service.
- **Storage.** Each configuration has its own file-backed SQLite database in WAL mode with `synchronous=FULL`. The archive excludes temporary test keys and certificates.
- **Service.** The register service implements FC03, FC06, and FC16. It records the protocol data units (PDUs) it receives and the register changes it makes. It runs independently of OpenPLC and physical devices.
- **Model.** Both backends load the [frozen FUXA model](../artifacts/local_supplement/fuxa-openplc-verified-final-20261031/model.json) directly. The runs keep the model, calibration, thresholds, and recognizer choice fixed.
- **Client.** All configurations use the same client file, which sends no intent labels. The records include SHA-256 digests for resource bindings, policies, protocol adapters, and recognition code.
- **Workload.** Each configuration runs 12 write/readback cycles. Writes alternate between FC06 and FC16, cover registers 1028–1031, and use the values 29, 71, and 113.

## Implementation and scope

[CentralizedManager](../src/intent_gateway/centralized.py) authenticates the request context, checks the full candidate set, persists admission, and signs a response receipt. It shares `ProtocolObservation`, `IntentRecognizer`, `SafeSetPolicyEngine`, protocol risk checks, `SQLiteDurableStore`, and `ModbusTCPAdapter` with the gateway path.

The centralized manager acts as the local authority. It makes no ledger calls and assigns no distributed ownership fence. Its receipts use zero for the chain ID, reservation block, and fence. The local reservation specification also runs on one host. The [eight-host trials](cloud.md) address consensus and takeover separately.

Recovery returns the stored response for a completed request. An uncertain admission prevents automatic retransmission. Regression tests cover competing submissions under one key, recovery after rebuilding process state, exceptions after admission, a missing backend acknowledgment, abstention, identity conflicts, and modified stored responses.

The source inventories count nonblank lines in the centralized manager and shared components separately. This comparison measures reuse and application outcomes. For application changes see [InvenTree](inventree-integration.md), and for an industrial protocol example see [FUXA and OpenPLC](local-supplement.md). The experiment does not measure developer hours, comparative backend performance, or migration across production sites.
