# Reservation and fencing in TLA+

[ReservationFencing.tla](ReservationFencing.tla) models the states and transitions used by the Solidity and Python implementations. The ledger and the fencing execution proxy (FEP) track separate states.

| Component | States |
| --- | --- |
| Ledger | `NONE`, `RESERVED`, `UNCERTAIN`, `SUCCEEDED`, `FAILED` |
| FEP | `NONE`, `ADMITTED`, `FORWARDED`, `RECEIPTED`, `UNCERTAIN` |

The model covers policy publication and revocation, lease expiry, takeover between two gateways, and three terminal outcomes. It represents finality validation by three of four validators, durable admission, backend forwarding, receipt persistence, and ledger finalization as separate actions. TLC can therefore explore a crash between validation and admission, as well as takeovers before and after each durable state change.

## Check the model

Run the wrapper from the repository root with Docker Compose. The container provides Java.

```powershell
python scripts/run_tla_check.py --output tmp/tlc/tla_check.json
```

The wrapper saves a JSON report, the raw log, and SHA-256 digests of the model and [configuration](ReservationFencing.cfg). To run the underlying checker directly, use these commands.

```powershell
docker compose -f formal/docker-compose.yml build
docker compose -f formal/docker-compose.yml run --rm tlc
```

## Interpret the result

The [archived run](../artifacts/local_prototype/results/tla_check.log) explored 7,690 distinct states to depth 17 and found no violations of the eight configured invariants.

| Invariant | Property |
| --- | --- |
| `TypeOK` | Variables stay within their declared domains. |
| `ReservationUniqueness` | A reservation has at most one owner at a time. |
| `StaleOwnerExclusion` | An obsolete owner cannot gain admission. |
| `AtMostOnceAdmission` | The service admits an operation at most once. |
| `DenyNeverForward` | A denied request never reaches the backend. |
| `ValidatedFenceAtAdmission` | Admission requires a validated fence. |
| `FinalizedSuccessImpliesReceipt` | A finalized success has a receipt. |
| `TerminalStateHasEvidence` | Every terminal state carries an evidence hash. |

The search bounds are two gateways, four fence values per scope, and three FEP attempts. The result applies to the modeled transitions within those bounds. Establishing refinement from Python, SQL, or Solidity to the model and checking physical device effects require separate work. When changing contract transitions, leases, or receipt binding, update the model and rerun TLC.
