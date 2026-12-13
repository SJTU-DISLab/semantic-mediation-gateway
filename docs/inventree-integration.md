# InvenTree integration and application changes

RQ1 compares the application changes required by an explicit SDK, application-side middleware, and a transparent HTTP gateway. The tests submit stock operations through the InvenTree Web dialogs and official Python library. They check actual quantities, stock locations, and tracking records.

## Application changes

| Measurement | Explicit SDK | Application middleware | Transparent gateway |
| --- | ---: | ---: | ---: |
| Custom application builds | 2 | 1 | 0 |
| New adapter modules inside the application or clients | 2 | 1 | 0 |
| Languages used for application changes | TypeScript, Python | Python | None |
| Existing files edited | 4 | 0 | 0 |
| Lines added and deleted in existing files | 11 | 0 | 0 |
| Can an additional unmodified Python client connect? | Requires adaptation | Yes | Yes |
| Can the deployment use the original server image? | Rebuild Web assets | Add middleware | Yes |

The SDK declares the operation at the shared Web form and Python stock submission points. The Web changes affect three files and seven lines. The Python changes affect one file and four lines. They produce a Web distribution and a Python wheel.

The middleware loads one Django module through InvenTree's configuration extension and requires a custom server image. The transparent gateway keeps the original clients and server image and maps four operations through [external routes](../experiments/inventree/routes.json).

All three paths share the external execution pipeline. The [reporter](../scripts/report_inventree_integration.py) counts changes from actual patches and builds and lists the shared HTTP adapter, routes, and deployment configuration separately. These counts describe release dependencies and language requirements. They provide no estimate of engineering hours or total cost.

## Acceptance tests

| Run | Configurations | Requests |
| --- | --- | --- |
| [Local Web and Python](../artifacts/inventree/acceptance-memory-web-20261031/) | Native, SDK, middleware, and gateway | Four Web operations and five Python requests per configuration, including one two-item batch. Total of 36. |
| [Four Besu QBFT validators](../artifacts/inventree/acceptance-qbft-python-20261031/) | SDK, middleware, and gateway | Five Python requests per configuration. Total of 15. |

The [validated archive](../artifacts/inventree/validated-20261031/) contains patches, modules, build logs, image identifiers, licenses, and a SHA-256 manifest. The two runs verified 70 execution receipts, six policy denials, six recoveries of a persisted envelope, and 14 application error responses. These checks overlap with the requests and must be counted separately.

- An invalid quantity returned HTTP 400 and invalid credentials returned 401. Inventory and tracking records remained unchanged.
- Recovery of the same envelope produced no additional effect. Two independent POSTs with identical contents received distinct operation keys and changed inventory twice.
- An additional unmodified client succeeded twice through middleware and twice through the gateway. The SDK path rejected both attempts because they lacked an operation declaration.

The runs record source hashes at the start and end and archive the runtime sources. Before and after each QBFT configuration, the four validator heights had to differ by at most two blocks and each latest block had to be at most ten seconds old. The reporter checks receipt signatures, response digests, application outcomes, and source inventories before exporting the paper values.

The [RQ4 latency study](inventree-performance.md) uses a separate set of serial measurements with matching policy, execution, and confirmation semantics. It found no detectable additional completion latency for the gateway in this workload. See [FUXA and OpenPLC](local-supplement.md) for the complementary industrial protocol tests.

## Reproduce the runs on Windows

Use PowerShell from the repository root. The scripts expect Windows paths for the client interpreter. Install [the repository's Python dependencies](../README.md#verify-the-published-results), Git, Node.js, Yarn Classic, Docker Desktop, and Microsoft Edge. Start [PostgreSQL and the four QBFT validators](../deploy/local/README.md) on host ports `15432` and `18545–18548`. Compile the contract with `npm ci` and `npm run compile`.

| Dependency | Version or commit |
| --- | --- |
| InvenTree 1.6.3 | `221af32fdb4382f29c351d9dd9b39992bfaf8d12` |
| Official Python client 0.25.0 | `8fd8047a65496849dbda3cbcb043413f7ecdb35d` |
| PostgreSQL and Caddy | 16.4 and 2.10.2. See the [image identifiers](../artifacts/inventree/validated-20261031/summary.json) for the recorded builds. |

### 1. Prepare the sources and middleware

Use fresh checkout directories. The preparation script applies the SDK changes to these local checkouts. The client has a separate Python environment.

```powershell
python -c "from pathlib import Path; Path('paper/figures').mkdir(parents=True, exist_ok=True)"
git clone --depth 1 --branch 1.6.3 https://github.com/inventree/InvenTree.git tmp/external/inventree
git clone https://github.com/inventree/inventree-python.git tmp/external/inventree-python
git -C tmp/external/inventree-python checkout 8fd8047a65496849dbda3cbcb043413f7ecdb35d
python -m venv --system-site-packages tmp/inventree/client-env
tmp/inventree/client-env/Scripts/python.exe -m pip install -r experiments/inventree/requirements-client.txt
python scripts/prepare_inventree_integration.py
docker build -f experiments/inventree/Dockerfile.middleware -t intent-inventree-middleware:1.6.3 tmp/inventree/build
```

### 2. Build the SDK clients

Keep the lockfile unchanged. The original build used a local mirror for some downloads and retained the locked versions and integrity digests. The reporter reads the three build logs as UTF-8. Copy the complete Web output, including the hidden `.vite` manifest.

```powershell
$work = (Resolve-Path 'tmp/inventree').Path
Push-Location 'tmp/external/inventree/src/frontend'
try {
    yarn install --frozen-lockfile
    yarn compile 2>&1 | Out-File -Encoding utf8 "$work/web-compile.log"
    yarn build 2>&1 | Out-File -Encoding utf8 "$work/web-build.log"
} finally {
    Pop-Location
}
python -c "from shutil import copytree; copytree('tmp/external/inventree/src/backend/InvenTree/web/static/web', 'tmp/inventree/build-web/web')"
tmp/inventree/client-env/Scripts/python.exe -m pip wheel --no-deps tmp/external/inventree-python -w tmp/inventree/wheels 2>&1 | Out-File -Encoding utf8 "$work/python-wheel.log"
docker build -f experiments/inventree/Dockerfile.sdk -t intent-inventree-sdk:1.6.3 tmp/inventree/build-web
```

### 3. Start the application and run the checks

Choose new run tags and a new report directory. Run each configuration in sequence because the runner switches the image of a shared application container.

```powershell
docker compose -f experiments/inventree/compose.yaml up -d
python scripts/setup_inventree.py
docker exec intent-inventree-app-1 invoke static --no-clear --skip-plugins
python scripts/run_inventree_integration.py --tag memory-new-run --chain memory --web
python scripts/run_inventree_integration.py --tag qbft-new-run --chain qbft --modes sdk middleware transparent
python scripts/report_inventree_integration.py --memory memory-new-run --qbft qbft-new-run --output validated-new-run
```

The initial static collection prepares shared resources. Each deployment then copies the selected image's Web assets to the static volume. The browser establishes a session through the authentication API and submits stock changes through the actual dialogs. The Python tests import the original or modified modules. The reporter checks that the SDK wheel contains the same module bytes used at runtime.

Keep test credentials, HMAC keys, TLS private keys, and logs with authentication context in the ignored `tmp/inventree/` directory and local data volumes. Review logs before sharing them. The public records contain sanitized response digests, receipts, and acceptance results. Experiment containers carry the label `intent-gateway.experiment=inventree`.

## HTTP behavior and scope

The gateway protects POSTs to `/api/stock/add/`, `/api/stock/remove/`, `/api/stock/count/`, and `/api/stock/transfer/`. The routes share the `inventree/stock` execution scope. A batch counts as one application request and produces one receipt. The gateway denies unmapped writes. Configured authentication, user settings, observation endpoints, reads, and static assets fall outside the protected routes.

The proxy preserves credentials and native responses. The mutual TLS identity represents the trusted ingress agent. InvenTree handles user authentication. The prototype accepts protected request and response bodies up to 256 KiB and excludes WebSocket, streaming, and chunked requests.

A complete HTTP exchange counts as a successful transport operation. Check the receipt-bound HTTP status and stock state for application success. The QBFT tests use a 180-second Python client timeout. The Web tests use in-memory reservations, so they cannot establish how the native Web timeout behaves during long consensus waits.

Each fresh POST creates an independent operation. Only recovery with the saved envelope reuses its key. A temporarily unavailable workflow or uncertain result returns 503. Policy denial returns 403. A deployment must restrict backend access to the fencing execution proxy (FEP).
