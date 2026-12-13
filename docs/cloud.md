# Optional eight-host QBFT deployment

**You can verify Table 8 offline.** Run `python scripts/verify_artifact.py` from the repository root using the [Python environment](../README.md#verify-the-published-results). The public archive contains the processed [race and fault records](../artifacts/cloud_experiment/jnsm-20260806-a/faults/).

The following procedure provisions **billable resources** in a separate Alibaba Cloud account. Instances, disks, and traffic incur charges. Use an isolated experiment environment, check permissions and budget, and review the cleanup procedure before provisioning. The region, instance types, lifetime, and budget below describe the experiment controller's settings. Actual charges depend on the deployment.

## 1. Topology and resource limits

Use `cn-hangzhou` and pass `--region` and `--run-id` to every lifecycle command. Place all eight ECS instances in one availability zone.

| Role | Hosts | Services | Traffic |
| --- | ---: | --- | --- |
| Validator | 4 | Besu 24.12.2 with QBFT | RLPx between validators and private RPC from gateways, the FEP, and the load host |
| Gateway | 2 | Mutual TLS ingress, operation recognition, policy, reservations, and outbox | Load host to gateway on 8443, gateway to FEP on 9443, gateway to validator on 8545 |
| Service | 1 | Fencing execution proxy (FEP), PostgreSQL 16, Modbus/TCP, and Mosquitto MQTT | Only gateways call the FEP. Local backends accept FEP traffic and temporary load-host traffic during baseline measurements. |
| Load | 1 | Administration, workload generation, fault injection, and collection | Sole public management entry point. Experiment traffic stays inside the VPC. |

- Use `ecs.c7a.xlarge` for every host. If capacity is unavailable, switch the entire run to `ecs.c7.xlarge`. Keep the instance family consistent within a run.
- Use ESSD PL0 system disks of 60 GiB per host and 120 GiB for the load host.
- Restrict SSH ingress to the operator's current IPv4 `/32`. Reach the remaining hosts through the load host. When the account cannot allocate a separate elastic IP, the controller can use an ECS public address and a Session Manager tunnel.
- Restrict Modbus/TCP, MQTT, and FEP ports to their designated security groups. Allow temporary baseline ports only from the load security group and revoke them after the experiment.
- Tag resources with `Project`, `RunId`, `Owner`, and `ExpiresAt`. The initial automatic release horizon is 60 hours. Monitor the run and charges, then clean up promptly after collecting the results.

Use the local Alibaba Cloud CLI profile for account credentials. Keep SSH, TLS, Ethereum, and database secrets in the ignored `tmp/cloud/<run-id>/` directory or the appropriate remote runtime directory. Only the FEP host receives the FEP Ethereum key. Keep the CA private key on the local machine. The staging step checks private key files against an allowlist for each role. Exclude public and private host addresses from files intended for publication.

## 2. Prerequisites

The controller requires Python 3.11 or later, the Alibaba Cloud CLI, OpenSSH, Docker build support, Node.js, npm, and the repository dependencies. The commands below use PowerShell and the tested Python 3.11 environment.

```powershell
aliyun version
python -m pip install -r requirements.txt -c constraints-py311.txt
npm ci
npm run compile
python -m pytest -q
```

Confirm that the CLI identity can issue read-only queries in `cn-hangzhou` and that your public egress address is a single IPv4 address. Check that the build uses the current contract sources, `tmp/cloud/` remains outside Git, and the project has no other active run.

## 3. Plan and provision

Choose a unique run ID of 6–48 lowercase letters, digits, or hyphens, starting with a letter or digit. The commands below are templates. Review the output of each step before proceeding.

```powershell
$run = "jnsm-yyyymmdd-x"
$region = "cn-hangzhou"

python scripts/run_cloud_experiment.py audit --region $region --run-id $run
python scripts/run_cloud_experiment.py plan --region $region --run-id $run
```

The planner queries `DescribePrice`, availability, quotas, and the current Ubuntu 22.04 image. It estimates costs over 60 hours and adds a 15% contingency. It records a SHA-256 digest of the canonical plan in `plan.json`. The controller rejects a forecast above CNY 1,300 or a digest mismatch at provisioning.

**Provisioning starts billable resources.** Replace both placeholders below with the reviewed plan digest and the operator's IPv4 address. Use a fresh plan for each run.

```powershell
$planSha = "<plan-sha>"
$adminCidr = "<operator-ip>/32"
python scripts/run_cloud_experiment.py provision --region $region --run-id $run --plan-sha $planSha --admin-cidr $adminCidr
python scripts/run_cloud_experiment.py diagnose --region $region --run-id $run
python scripts/run_cloud_experiment.py stage --region $region --run-id $run
python scripts/run_cloud_experiment.py smoke --region $region --run-id $run
```

## 4. Runtime distribution and remote jobs

The controller prepares a Linux/amd64 source bundle. The load host builds the OCI images and static Docker runtime once, then distributes them over the private network with SHA-256 checks. The private hosts can run without public registries, PyPI, NAT, or OSS.

Each remote job uses a separate attempt directory with the following files.

```text
launch.txt
launch.sha256
pid
stdout.log
stderr.log
exit.status
done
```

A `setsid` or `nohup` supervisor keeps the job independent of the SSH session. When reconnecting to the same attempt and launch digest, poll the active PID, read the completed status, or mark an orphaned attempt that lacks a `done` marker as failed.

An SSH exit code of 255 or a local `communicate` timeout leaves the remote outcome unknown. Reconnect the management tunnel without relaunching the experiment. Before retiring a failed tunnel, identify the process listening on the local port and verify the `ali-instance-cli` executable, current load instance, and local port. A PID file alone cannot identify the process safely.

## 5. Smoke checks

Proceed to the workload and fault trials only when all of these checks pass.

- All four QBFT validators run on separate hosts and continue producing blocks.
- At a common height, at least three of four validators agree on both block hash and reservation state.
- Mutual TLS succeeds from the load host to both gateways and from the gateways to the FEP.
- The FEP communicates with both Modbus/TCP and MQTT.
- PostgreSQL admissions and FEP receipts survive process restarts.
- The receipt's EIP-191 signature, chain ID, contract, policy root, and reservation block agree with the ledger snapshot.
- Both operation types complete reservation, FEP admission, backend execution, receipt persistence, and finalization.

If a check fails, preserve the attempt. After a code fix, generate a new bundle digest, stage the new bundle, and repeat the smoke checks.

## 6. Performance runs

```powershell
python scripts/run_cloud_experiment.py run-performance --region $region --run-id $run
python scripts/run_cloud_experiment.py collect-performance --region $region --run-id $run
```

The full cloud workload compares direct backend access, Envoy with OPA, PostgreSQL ordering with the same FEP and receipts, and QBFT ordering. Each configuration runs at concurrency 1, 8, and 32 under three network conditions.

| Condition | Per-endpoint setting | Approximate added round-trip time |
| --- | --- | ---: |
| Native | No injected delay or loss | 0 ms |
| Delay | 10 ms egress delay | 20 ms |
| Delay and loss | 25 ms egress delay and 0.05% loss | 50 ms |

This yields 36 combinations with ten independent blocks each. Each block has a 60-second warm-up and a 300-second measurement window. A deterministic `counter mod 10` schedule assigns seven Modbus writes and three MQTT commands per cycle. A block can end partway through a cycle. The analyzer checks every protocol assignment and requires unique, consecutive counters within each block.

Raw records contain end-to-end latency and the applicable stage timings for recognition, reservation and finality, FEP admission, backend execution, receipt handling, and finalization. Use blocks as the unit of inference. The analyzer summarizes medians and p95 across blocks and reports p99 only when a combination has at least 10,000 valid requests. Confidence intervals use fixed-seed cluster or paired bootstrap sampling. Report local and cloud results separately.

Start an independent resource sampler with the performance controller. Every 60 seconds it records system load, available memory, free disk space, and running container counts for each of the eight hosts. Identify hosts by role only. Collection requires at least 1,000 rows, the correct run ID, consecutive sample numbers, all eight host roles, matching summary counts, and at least 95% availability for each role.

The public archive includes the processed fault and race evidence for Table 8. The [serial InvenTree comparison](inventree-performance.md) supplies the latency results in Table 9.

## 7. Admission races and fault injection

```powershell
python scripts/run_cloud_experiment.py run-faults --region $region --run-id $run
python scripts/run_cloud_experiment.py collect-faults --region $region --run-id $run
```

Both gateways compete for each of 1,000 distinct operation keys. The acceptance criterion is one PostgreSQL admission and one actual Modbus effect per key. Two responses carrying the same durable receipt can refer to one execution. Use service counters to establish effects.

Run 30 trials for each of the eight cases.

| Case | Injection point or condition |
| --- | --- |
| `gateway-reserve-takeover` | The active gateway crashes after reservation and another gateway takes over. |
| `stale-fence` | A previous owner returns with an obsolete fence. |
| `fep-before-admission` | The FEP crashes before durable admission. |
| `fep-after-admission` | The FEP crashes after admission and before forwarding. |
| `backend-success-ack-loss` | The FEP loses the reply after storing a receipt for the completed backend operation. The injection point is `after_receipt`. |
| `gateway-receipt-before-finalize` | The gateway crashes after storing the receipt and before finalization. |
| `gateway-chain-partition` | The gateway loses connectivity to the ledger. |
| `validator-quorum` | Stop one validator, then two, and submit high-risk requests under each condition. |

With one validator down, high-risk requests should still complete. With two down, verify that a submitted request adds zero admissions and zero backend effects. After the two-validator phase, restart all four validators and wait for all four to advance at least three new blocks at a common height.

For crash injection, a control file identifies the operation key and stage. The process atomically renames the file with a `.fired` suffix and exits with status 137. A restart cannot trigger that file again. After each trial, the controller atomically saves progress and partial evidence containing the full trial. A failed acceptance check stops the attempt.

Limit remote retries to idempotent helpers keyed by operation ID. After an unknown transport outcome during takeover, the protocol permits one recovery using the same operation key. The expected totals remain one admission and one backend effect.

## 8. Collect and analyze the run

```powershell
python scripts/run_cloud_experiment.py analyze --region $region --run-id $run
```

A new full deployment writes its local records under `artifacts/cloud_experiment/<run-id>/`. Retain the plan, environment, stage and smoke reports indexed by bundle digest, compressed raw data, performance and stage summaries, fault reports, resource samples, validation report, manifest, and checksums. Preserve earlier reports when staging another bundle. Exclude credentials, addresses, debug directories, and SSH and TLS private keys from shared results.

The analyzer checks the following conditions.

- The performance matrix contains exactly 36 combinations of ten blocks. Every gzip file has the expected SHA-256 digest and row count.
- The performance and fault bundles each have passing stage and smoke reports for the same digest, recorded before execution.
- Run, configuration, and block identifiers match every row. Stage latency fields agree with the configuration.
- Success counts agree with the block summaries. Protocol assignments and counters follow the schedule. Measurement clocks stay within tolerance and no measured request failed.
- Resource samples meet the count, sequence, role, and availability requirements above.
- All eight fault cases have 30 passing trials each. The races produce 1,000 admissions and 1,000 backend effects.
- Two independent analysis passes produce byte-identical JSON, CSV, TeX macros, and SVG output.

## 9. Recovery and cleanup

For an application error, keep the attempt logs and diagnose the existing run. Use a new digest and attempt after fixing the issue. If the VPC, vSwitch, security groups, or instances cannot recover, clean up only the affected run and create a new plan. Avoid global process termination, partial resource-name matches, and deletion across run IDs.

Check that collection and checksum verification have finished before cleanup. The cleanup command removes the selected run's instances, disks, elastic IPs where present, security groups, vSwitch, VPC, and temporary keys. After instance removal it revokes cross-group ingress rules for both the main topology and temporary baselines before deleting the groups. It treats already absent rules as a successful cleanup.

```powershell
python scripts/run_cloud_experiment.py cleanup --region $region --run-id $run
python scripts/run_cloud_experiment.py audit --region $region --run-id $run
python scripts/run_cloud_experiment.py audit --region $region --run-id $run --project-wide
```

Verify that both audits report zero remaining resources. Check charges even after a failed attempt. Any extension of the release time must remain within the configured CNY 1,300 budget.
