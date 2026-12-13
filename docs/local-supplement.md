# Local FUXA and OpenPLC integration

This RQ1 experiment checks whether FUXA can use its Modbus driver to send commands to OpenPLC and read back the expected result. It compares native operation, an SDK with explicit operation types, and transparent integration using either rules or a learned model. The three managed paths share the gateway, policy, fencing execution proxy (FEP), durable receipts, and reservation workflow.

The [InvenTree study](inventree-integration.md) measures application changes across clients. A separate [backend comparison](backend-reuse.md) reuses the frozen FUXA model and records abstentions for two read sizes.

## Environment

| Component | Configuration |
| --- | --- |
| Host | Windows, Python 3.11, Intel Core i5-10210U, four physical cores and eight logical CPUs |
| Docker Desktop | Eight logical CPUs and about 9.71 GiB of available memory |
| Infrastructure | Four Besu 24.12.2 validators and PostgreSQL 16.4 |
| Applications | FUXA 1.3.5 with `modbus-serial` 8.0.19, OpenPLC Runtime v4.3.1, and STruC++ v0.6.3 |

[versions.json](../experiments/opensource/versions.json) pins the upstream commits and image digests. The setup keeps external sources, the compiler, TLS private keys, and the local OpenPLC account under the ignored `tmp/` directory.

The [OpenPLC program](../experiments/opensource/setpoint.st) doubles the setpoint. It uses the same 500 ms scan period in all configurations. A 20 ms development setting had triggered the scan watchdog under Windows and Docker scheduling. The configured period provides no real-time guarantee. The test sends commands through the FUXA HTTP interface and checks the PLC result through native readback. It uses deployed open-source applications with a controlled workload.

## Run all four configurations

Start Docker Desktop and use a fresh output directory. Run these commands from the repository root in the [Python environment](../README.md#verify-the-published-results). You also need Git, Node.js, and npm.

```powershell
python -m pip install -r requirements.txt -c constraints-py311.txt
npm ci
npm run compile
python scripts/prepare_local_supplement.py
python scripts/run_opensource_integration.py --output artifacts/local_supplement/fuxa-openplc-new-run
python scripts/report_opensource_integration.py artifacts/local_supplement/fuxa-openplc-new-run
```

The preparation script manages the experiment containers `intent-local-fuxa` and `intent-local-openplc` and starts the [local Compose services](../deploy/local/README.md). It checks the experiment labels and image versions before reusing existing containers. All services run locally.

Use an isolated test environment. FUXA reaches the trusted agent through a host port. A deployment must restrict that entry point to trusted clients and maintain the network boundary around the FEP.

## Run the rules configuration with QBFT

Complete the setup above, wait for all four validators to synchronize, and use a separate output directory.

```powershell
python scripts/run_opensource_integration.py --chain qbft --modes rules --output artifacts/local_supplement/fuxa-openplc-new-qbft
python scripts/report_opensource_integration.py artifacts/local_supplement/fuxa-openplc-new-qbft --qbft-supplement
```

## Check the archived runs

The [four-configuration run](../artifacts/local_supplement/fuxa-openplc-verified-final-20261031/) contains 48 write/readback checks and three policy denials. The [QBFT run](../artifacts/local_supplement/fuxa-openplc-qbft-verified-20261031/) contains 12 application checks and one denial. The reporter verifies signed receipts, responses, register contents, and a fresh readback after each denial.

The [source snapshots](../artifacts/local_supplement/source-overrides/) retain the exact files recorded in the original manifests where they differ from the current source tree. The offline verifier reads these files automatically. To recover the recorded sources manually, overlay the snapshot directory on a separate copy of the repository, preserving the relative paths.
