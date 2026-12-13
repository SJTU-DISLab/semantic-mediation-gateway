# Semantic Mediation for Trustworthy Management of Legacy Industrial Services

**Shaowei Liu · Xiangyu Zhou · Wei Ni · Jing Wu · Chengnian Long**

Two deliveries of the same part can produce identical inventory requests. Both should update stock. If a gateway fails while handling one delivery, recovering that submission should never add the part twice.

This repository contains the transparent gateway and experiments for the paper. The gateway uses an **operation category** to check permissions and a **stable operation key** to track a submission across failures. It supports HTTP, Modbus/TCP, and MQTT. The experiments cover a centralized manager and a blockchain implementation with four QBFT validators.

[Paper version v1.0.0](https://github.com/SJTU-DISLab/semantic-mediation-gateway/tree/v1.0.0) · [Experiment manifest](ARTIFACT_MANIFEST.json) · [Citation](CITATION.cff) · [MIT license](LICENSE)

## Verify the published results

Run the commands from the repository root with Python 3.11. You can check the integrity of the downloaded files using the Python standard library alone.

```bash
python scripts/verify_artifact.py --checksums-only
```

To verify the results for all four research questions, create a virtual environment with `python -m venv .venv`. Activate it with `.\.venv\Scripts\Activate.ps1` in PowerShell or `source .venv/bin/activate` on Linux and macOS. Then run the following commands.

```bash
python -m pip install -r requirements.txt -c constraints-py311.txt
python scripts/verify_artifact.py
python -m pytest -q
```

The verifier checks signatures, application outcomes, workload splits, admission counts, and fault trials. It also recomputes the estimates in Table 9 using 10,000 paired block bootstrap samples. Keep Python assertions enabled. A successful run ends with `All requested checks passed.`

Verification reads the archived files locally. After installing the dependencies, you can run it offline without Docker or a cloud account.

## Find the evidence for each result

| Paper | What to check | Code and records |
| --- | --- | --- |
| Section 5.5 | TLC checked eight invariants for two gateways and explored 7,690 distinct states to depth 17. | [TLA+ model](formal/README.md) · [TLC log](artifacts/local_prototype/results/tla_check.log) |
| RQ1 · Tables 5–6 | The SDK, middleware, and gateway required 2, 1, and 0 custom application builds. The tests covered 36 local requests and 15 requests with QBFT. | [InvenTree integration](docs/inventree-integration.md) · [Summary and patches](artifacts/inventree/validated-20261031/) |
| RQ1 · Section 7.1 | The FUXA Modbus driver submitted writes to OpenPLC. The tests checked readbacks and policy denials. | [FUXA and OpenPLC](docs/local-supplement.md) · [Both runs](artifacts/local_supplement/) |
| RQ1 · Table 7 | The same native Modbus client used a centralized manager and a local reservation specification. The results include model abstentions. | [Backend comparison](docs/backend-reuse.md) · [Per-request records](artifacts/backend_reuse/) |
| RQ2 · Figure 4 | The evaluation covered 2,000 known requests, 2,000 out-of-distribution requests, 200 ambiguous templates, and ten group splits. | [Workload generator](experiments/generate_protocol_workload.py) · [Predictions and metrics](artifacts/local_prototype/results/) |
| RQ3 · Table 8 | The tests covered 600 local rejections, 1,000 races between gateways on eight hosts, and 30 trials for each of eight faults. | [Local rejections](artifacts/local_prototype/results/safety_attempts.csv) · [Races and faults](artifacts/cloud_experiment/jnsm-20260806-a/faults/) |
| RQ4 · Table 9 and Figure 5 | Three integration paths and two reservation settings yielded 576 serial writes in 72 measurement blocks. | [Latency study](docs/inventree-performance.md) · [Measurements and paired estimates](artifacts/inventree-performance/) |

## Reproduce the experiments

### Replay the local workloads

```bash
python scripts/replay_local.py
```

The script creates a new directory under `tmp/`, regenerates 12,000 protocol requests with a fixed seed, trains and calibrates the classifier, checks ten group splits, and runs 600 rejection checks. It also replays both Modbus read sizes in Table 7 using loopback connections and SQLite. Training time depends on the CPU and numerical libraries.

For single-register reads, the frozen model completes 12 writes and abstains on all 12 reads on each backend. The standalone experiment runner returns a nonzero exit code for this case. The replay script checks the expected completions, abstentions, receipts, and policy checks for each configuration. With two-register reads, all four configurations complete 24 requests each.

### Regenerate Figures 4 and 5

These commands write the figures to `paper/figures/` and the latency summary to `tmp/rq4/`. They leave the archived measurements intact.

```bash
python -c "from pathlib import Path; Path('paper/figures').mkdir(parents=True, exist_ok=True)"
python experiments/plot_local_prototype.py --results-only --figures-dir paper/figures
python scripts/report_inventree_performance.py artifacts/inventree-performance/serial-memory-20261031 artifacts/inventree-performance/serial-qbft-20261031 --output tmp/rq4 --write-paper
```

### Run the contract tests

Install Node.js and npm. Hardhat may download Solidity 0.8.24 on the first build. The final reservation test exercises 10,000 state transitions and can take several minutes.

```bash
npm ci
npm test
```

### Run the application and multi-host experiments

Start with the [local four-validator setup](deploy/local/README.md), then follow the application guide in the table above. Use isolated test instances and a new output directory for each run. The [optional eight-host deployment](docs/cloud.md) provisions billable cloud resources.

## Interpret the results

- **Operation identity.** A takeover or recovery reuses the original operation key. A fresh native submission receives a new key, even if its contents match a previous submission. At-most-once admission depends on a trusted service-side proxy, a path that enforces its use, and durable transactions. Physical device state requires separate verification.
- **Recognition.** The workload comes from protocol templates. On 12 of 200 ambiguous templates, the classifier returned a single category and missed another plausible interpretation. The rejection tests record actual admission decisions separately.
- **Faults.** The eight-host records contain processed race and fault results. A client may record `transport_error` when it lacks a reason for the other gateway's response. Server counters establish admission and write totals. The lost-reply fault occurs after the proxy stores the receipt.
- **Latency.** The comparison uses paired block differences for serial inventory writes within each reservation setting. All four confidence intervals include zero and allow both increases and decreases in latency.

## Files and provenance

[ARTIFACT_MANIFEST.json](ARTIFACT_MANIFEST.json) lists experiment identifiers, evidence directories, and processing steps. [SHA256SUMS](SHA256SUMS) covers every tracked file except itself. Preserve line endings when downloading the repository. The [paper tag](https://github.com/SJTU-DISLab/semantic-mediation-gateway/tree/v1.0.0) preserves the original release. The English guides on `main` describe the same measurements.

The repository excludes deployment credentials, cloud inventories, bulk network logs, and manuscript sources. The Hardhat accounts and database settings are public test fixtures for isolated local use. Never fund these accounts or reuse their credentials in production.

## License and citation

The original code uses the [MIT license](LICENSE). InvenTree source excerpts and patches retain the [application license](artifacts/inventree/validated-20261031/LICENSE.InvenTree) and [Python client license](artifacts/inventree/validated-20261031/LICENSE.inventree-python). The FUXA driver patch retains its [upstream license](licenses/FUXA.txt). Other dependencies retain their respective licenses.

Use [CITATION.cff](CITATION.cff) to cite the software and experiment records.
