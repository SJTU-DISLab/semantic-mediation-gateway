# Completion latency across three InvenTree integrations

RQ4 asks how preserving the original clients and server affects the time a caller waits for a stock update. The experiment uses the [same implementations as RQ1](inventree-integration.md) and compares the transparent HTTP gateway with an explicit SDK and Django middleware. The three paths use the same policy, execution checks, and ledger confirmation rules.

## Results

Each entry in the first two rows is the median of 12 paired block differences, followed by its 95% bootstrap interval. All values are in milliseconds. Positive differences mean the gateway took longer.

| Measure | In-memory reservations | Four-validator QBFT |
| --- | ---: | ---: |
| Gateway minus SDK | −34.87 [−229.56, 114.66] | 11.10 [−89.51, 280.40] |
| Gateway minus middleware | −11.04 [−120.87, 209.04] | 5.02 [−30.34, 106.12] |
| SDK latency | 727.81 | 2,057.83 |
| Middleware latency | 741.74 | 2,062.86 |
| Gateway latency | 783.66 | 2,259.13 |

All 576 measured writes completed. The inventory quantities and tracking records matched the expected effects in all 72 measurement blocks. All 600 receipts, including the 24 warm-up requests, passed signature and response-digest verification. Both reservation settings used the same source snapshot. The SDK module hashes and application image identifiers matched the RQ1 baseline.

The gateway kept the original application releases. Under this serial workload, we detected no extra completion latency relative to either baseline. All four intervals include zero and allow changes in both directions. They cannot establish zero overhead, statistical equivalence, or noninferiority.

### Why the paired difference differs from subtracting the reported latencies

For each path, the reported latency is the median of 12 block medians. For a comparison, first subtract the baseline median from the gateway median **within each matched block**, then take the median of those 12 differences. Under QBFT, the two separately reported latencies for the gateway and SDK differ by 201.30 ms. The median of the paired differences is 11.10 ms.

The [reporter](../scripts/report_inventree_performance.py) resamples the 12 paired differences with replacement 10,000 times using seed `20261031`. The 2.5th and 97.5th percentiles of the bootstrap medians form the interval. The [machine-readable summary](../artifacts/inventree-performance/validated-20261031/summary.json) also records finite-batch throughput.

## Recompute Table 9 and Figure 5

Use the [Python environment](../README.md#verify-the-published-results) and run the following commands from the repository root. The archived data are sufficient for this step.

```powershell
python -c "from pathlib import Path; Path('paper/figures').mkdir(parents=True, exist_ok=True)"
python scripts/report_inventree_performance.py artifacts/inventree-performance/serial-memory-20261031 artifacts/inventree-performance/serial-qbft-20261031 --output tmp/rq4 --write-paper
```

The command writes `tmp/rq4/summary.json`, `tmp/rq4/manifest.json`, `paper/inventree-performance-results.tex`, and `paper/figures/inventree_incremental.pdf`.

## Measurement design

- **Application.** InvenTree 1.6.3 and the official Python client 0.25.0. Only the SDK path uses the modified stock submission function from RQ1.
- **Workload.** Each call to `StockItem.addStockItems` adds one unit to a single stock item. The client waits for each response before sending the next request. All writes use the shared `inventree/stock` execution scope.
- **Common stages.** The paths share the policy, signing identity, gateway and FEP connections over mutual TLS, PostgreSQL admission, SQLite outbox, HTTP adapter, and confirmation rules. Each path runs with both in-memory reservations and four-validator QBFT.
- **Schedule.** Each path and reservation setting gets four warm-up writes followed by 12 blocks of eight measured writes. Each of the six possible orders of the three paths occurs twice. The block schedule uses seed `20261031`. Each reservation setting contributes 288 measured requests.
- **Timing.** The timer starts at the stock method call and stops when the complete HTTP response arrives. It includes the integration path and shared execution stages. QBFT includes confirmation of both reservation and receipt finalization. Setup, client initialization, stock creation, warm-up, and state readback fall outside the measured interval.
- **Validation.** After each block, the runner checks the stock increment and new `StockTracking` entries. Each gateway response must have a finalized success and HTTP 201. The reporter checks receipt signatures, response digests, unique operation keys, sample counts, and source snapshots at the beginning and end.

## Host and process layout

The Windows host used an Intel Core i5-10210U with eight logical CPUs. Docker Desktop had eight CPUs and about 9.71 GiB of memory. The Python client and the measurement process containing all three gateway and FEP instances ran on Windows. Each configuration had its own persistent state. Each QBFT path deployed a separate contract with identical bytecode on the same validators.

InvenTree, PostgreSQL, and four Besu validators ran in Linux containers. The SDK and gateway shared the original application process. The middleware used the custom image with the same inventory logic. Both application servers remained running against the same database. Each had two Gunicorn workers and four threads per worker. Only one path received measurement traffic at a time.

| Endpoint | Host port or address |
| --- | --- |
| Original application | `18080` |
| Middleware application | `18081` |
| SDK ingress | `18084` |
| Middleware bridge back to the FEP | `host.docker.internal:18085` |
| Transparent ingress | `18087` |
| FEP PostgreSQL | `15432` |
| QBFT HTTP RPC | `18545–18548` |

The middleware calls the bridge, and the FEP sends the authorized request back to the application. The experiment kept the original SDK and middleware connection, caching, and retry behavior.

### Why the measurements are serial

In a preliminary run at concurrency four, fences for the same inventory scope arrived out of order. The FEP had already persisted a newer fence and rejected an older one. This produced one `fep_transport_unknown` result. We selected the serial design before the reported measurements to preserve the execution scope and fencing semantics. The published analysis excludes the pilot and measures the successful serial path. Concurrent capacity remains outside its scope.

## Run a new experiment

Complete the [RQ1 setup](inventree-integration.md#reproduce-the-runs-on-windows), including the client environment, images, test user, and local services. Keep the test credentials under `tmp/inventree/`. The runner starts the local application and middleware instances. Choose unused tags and run the two settings sequentially on the shared host.

```powershell
python -c "from pathlib import Path; Path('paper/figures').mkdir(parents=True, exist_ok=True)"
python scripts/run_inventree_performance.py --tag serial-memory-new --chain memory --blocks 12 --requests 8
python scripts/run_inventree_performance.py --tag serial-qbft-new --chain qbft --blocks 12 --requests 8
python scripts/report_inventree_performance.py artifacts/inventree-performance/serial-memory-new artifacts/inventree-performance/serial-qbft-new --output artifacts/inventree-performance/validated-new --write-paper
```

The runner stops and saves a failure record if a stock POST has an uncertain outcome. It never retries that POST automatically. Inspect application state and the environment before rerunning the entire group under a new tag. Each QBFT block requires the four validator heights to differ by at most two blocks and the newest blocks to be at most ten seconds old.

The [memory run](../artifacts/inventree-performance/serial-memory-20261031/), [QBFT run](../artifacts/inventree-performance/serial-qbft-20261031/), and [validated results](../artifacts/inventree-performance/validated-20261031/) include the client source snapshots, application image identifiers, and verification records. The upstream MIT licenses cover [the Python client](../artifacts/inventree/validated-20261031/LICENSE.inventree-python) and [InvenTree](../artifacts/inventree/validated-20261031/LICENSE.InvenTree).
