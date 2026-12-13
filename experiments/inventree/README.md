# InvenTree integration experiments

This directory contains the client, middleware, and deployment files for two experiments.

| Question | Guide | Archived evidence |
| --- | --- | --- |
| RQ1. What must an application team change and release? | [Application changes and reproduction steps](../../docs/inventree-integration.md) | [Acceptance results, patches, and build records](../../artifacts/inventree/validated-20261031/) |
| RQ4. How much does transparent integration change completion latency? | [Paired latency experiment](../../docs/inventree-performance.md) | [Serial measurements and estimates](../../artifacts/inventree-performance/) |

The RQ1 tests covered 36 Web and Python requests across four local configurations, 15 Python requests across three QBFT configurations, and 70 verified execution receipts. The [FUXA and OpenPLC study](../../docs/local-supplement.md) covers the Modbus case separately.

RQ4 uses the same implementation. [performance_client.py](performance_client.py) calls the official stock method and times the entire request through HTTP response and ledger confirmation. Under the tested serial workload, the transparent gateway kept the original clients and server and showed no detectable increase in completion latency relative to the SDK or middleware. The four confidence intervals allow differences in either direction.

## Integration paths

- **Explicit SDK.** The shared Web form and the Python stock method declare the operation category. This requires a custom Web distribution and a Python wheel.
- **Application middleware.** A Django module intercepts the stock API inside InvenTree. The supported `CONFIG.middleware` extension loads it in a custom server image. Clients use their native interfaces.
- **Transparent gateway.** An external HTTP proxy identifies the operation from its method and path. The original application and clients remain unchanged. The study counts application-specific routes and shared gateway code separately.

All three managed paths use the same policy, mutual TLS (mTLS) connections, fencing execution proxy (FEP), durable admission, and stock backend. The tests first exercise application integration with in-memory reservations and then run against four QBFT validators. Direct native requests establish expected inventory behavior without the management guarantees of the three instrumented paths.

## Workload and measurements

The tests use a dedicated database and fictitious parts. They cover stock additions, removals, counts, transfers, batch requests, policy denials, validation errors, and authentication failures. Checks read the actual `StockItem` quantity and location and inspect `StockTracking` records.

A fresh HTTP submission receives a fresh operation key, even for an identical POST. A recovery reuses a persisted envelope. A batch remains a single operation in the shared `inventree/stock` execution scope.

The application comparison counts edited files, additions and deletions, new modules, custom builds, implementation languages, and changes needed to onboard another unmodified client. The study reports the shared HTTP adapter, routes, and deployment configuration separately. These counts come from patches and build records. Estimating labor costs or compatibility with untested upgrades would require additional measurements.

## HTTP boundary

The protected requests use the four stock routes in [routes.json](routes.json). Static assets, reads, authentication, and user preferences fall outside this scope. The proxy preserves the application credentials and cookies. The mTLS identity belongs to the trusted ingress agent. InvenTree authenticates individual users.

The middleware uses a short-lived HMAC to authenticate calls from the FEP back into the application. The HMAC covers the method, full target, body, authorization headers, and cookies. An arbitrary marker header cannot authorize a caller to bypass the middleware.

The prototype limits each protected request or response body to 256 KiB. It excludes WebSocket, streaming, and chunked requests. The adapter records `SUCCESS` when a complete HTTP response arrives. The receipt-bound status code and resulting inventory state determine application success. Use isolated local test ports and restrict access to the protected backend to the FEP in a deployment.

## Upstream versions

- InvenTree 1.6.3 at `221af32fdb4382f29c351d9dd9b39992bfaf8d12`
- Official Python client 0.25.0 at `8fd8047a65496849dbda3cbcb043413f7ecdb35d`

The archive includes experiment code, patches, and the upstream MIT licenses for [InvenTree](../../artifacts/inventree/validated-20261031/LICENSE.InvenTree) and its [Python client](../../artifacts/inventree/validated-20261031/LICENSE.inventree-python). The reproduction guide checks out the upstream sources separately.
