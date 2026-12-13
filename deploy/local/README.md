# Local infrastructure and four QBFT validators

The Compose files start Besu, PostgreSQL, and Mosquitto. The gateway, fencing execution proxy (FEP), and protocol simulator run as Python processes on the host during the integration test.

Use an isolated development environment. The sample credentials, anonymous MQTT configuration, and generated validator keys are for local tests only. The four prefunded accounts in [dev-accounts.json](dev-accounts.json) use publicly known test keys. Never fund them or use them on external networks.

## Start the services

Run these PowerShell commands from the repository root with Docker Compose installed.

```powershell
docker compose -f deploy/local/docker-compose.qbft.yml -f deploy/local/docker-compose.dependencies.yml up -d
docker compose -f deploy/local/docker-compose.qbft.yml -f deploy/local/docker-compose.dependencies.yml ps
```

On first startup, `qbft-init` creates four validator identities, the genesis file, and the static node list. Named volumes preserve these files across restarts. The chain ID is `1337`.

| Service | Host endpoint | Port override |
| --- | --- | --- |
| Validator 1 HTTP RPC | `http://127.0.0.1:18545` | `QBFT_RPC_PORT` |
| Validator 2 HTTP RPC | `http://127.0.0.1:18546` | `QBFT_RPC_PORT_2` |
| Validator 3 HTTP RPC | `http://127.0.0.1:18547` | `QBFT_RPC_PORT_3` |
| Validator 4 HTTP RPC | `http://127.0.0.1:18548` | `QBFT_RPC_PORT_4` |
| Validator 1 WebSocket RPC | `ws://127.0.0.1:8546` | `QBFT_WS_PORT` |
| PostgreSQL | `127.0.0.1:15432` | `POSTGRES_HOST_PORT` |
| Mosquitto | `127.0.0.1:18883` | `MQTT_HOST_PORT` |

Check the current block height and validator set. Repeat the first call to confirm that the block height advances.

```powershell
$env:QBFT_RPC_URL = "http://127.0.0.1:18545"
Invoke-RestMethod -Method Post -Uri $env:QBFT_RPC_URL -ContentType application/json -Body '{"jsonrpc":"2.0","method":"eth_blockNumber","params":[],"id":1}'
Invoke-RestMethod -Method Post -Uri $env:QBFT_RPC_URL -ContentType application/json -Body '{"jsonrpc":"2.0","method":"qbft_getValidatorsByBlockNumber","params":["latest"],"id":2}'
```

Each validator listens on port `8545` inside its container. Hardhat also defaults to port `8545` on the host, so set `QBFT_RPC_URL` as shown before running the contract test. If a host port is busy, set its override before starting Compose and update the corresponding client URLs. The end-to-end test accepts one `--validator-rpc` argument per validator when the defaults change.

## Test the contract and end-to-end path

Install the [Python dependencies](../../README.md#verify-the-published-results) and the Node.js packages. Run the contract smoke test first.

```powershell
npm ci
npx hardhat run --network qbft deploy/local/smoke-qbft.js
```

The integration test uses the local QBFT chain and a stateful Modbus/TCP simulator.

```powershell
python scripts/run_qbft_fep_integration.py --rpc $env:QBFT_RPC_URL --output tmp/qbft/integration.json --database tmp/qbft/integration.sqlite
```

The test reserves an operation, records durable FEP admission, performs a Modbus write and readback, signs the receipt, calls `finalizeSuccess`, and runs the auditor. Inspect `tmp/qbft/integration.json` for the result. The gateway and FEP share a host in this setup, so this test cannot establish behavior across independent physical failures.

## Network and resource limits

The local networks are `tii-ingress-net`, `tii-qbft-net`, `tii-control-net`, and `tii-service-net`. Validators join the QBFT network, PostgreSQL joins the control network, and Mosquitto joins the service network. Inside Compose, the database is `reservation-db:5432` and the broker is `mqtt-backend:1883`.

For container deployments, connect the gateway to ingress, QBFT, and control. Connect the FEP to control and service. Keep the gateway off the service network and the device and load agent off the control network. The Python prototype provides the Modbus simulator.

Docker Desktop suppresses published ports on internal bridges. The QBFT, control, and service bridges therefore publish the listed host ports on loopback only. Keep them bound to `127.0.0.1`. Override the local database settings through environment variables as needed.

Each Besu container has a 512 MiB memory limit and a 384 MiB JVM heap. The four validators have a combined limit of 2 GiB. PostgreSQL has 512 MiB and Mosquitto has 128 MiB. Besu uses `FULL` sync, `FOREST` state storage, and `sync-min-peers=1`. These settings accommodate a four-node topology and recovery after forced shutdowns in the test environment.

## Test validator failures

Four-validator QBFT should continue producing blocks after one validator stops and lose liveness after two stop. The following script checks block production before injecting faults and records the result.

```powershell
python scripts/run_qbft_faults.py --rpc $env:QBFT_RPC_URL --output tmp/qbft/faults.json
```

For a manual test, check block height after each stop and restart the validators afterward.

```powershell
docker compose -f deploy/local/docker-compose.qbft.yml stop validator-4
docker compose -f deploy/local/docker-compose.qbft.yml stop validator-3
docker compose -f deploy/local/docker-compose.qbft.yml start validator-3 validator-4
```

## Stop or reset the environment

To stop the services and retain the ledger, validator identities, and database, run the following command.

```powershell
docker compose -f deploy/local/docker-compose.qbft.yml -f deploy/local/docker-compose.dependencies.yml down
```

**A full reset deletes the named volumes, including validator identities, ledger state, and local data.** Use the following command only when you intend to discard that state.

```powershell
docker compose -f deploy/local/docker-compose.qbft.yml -f deploy/local/docker-compose.dependencies.yml down -v
```
