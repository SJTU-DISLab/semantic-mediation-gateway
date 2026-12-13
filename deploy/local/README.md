# 本机最小依赖与四验证者 QBFT

这里提供本机原型的基础设施，不包含 Gateway、FEP 或协议模拟器的 Python 镜像。所有凭据、匿名 MQTT 配置和动态生成的验证者私钥仅用于隔离的本机实验，禁止用于生产环境。

## 启动

在仓库根目录执行：

```powershell
docker compose -f deploy/local/docker-compose.qbft.yml -f deploy/local/docker-compose.dependencies.yml up -d
docker compose -f deploy/local/docker-compose.qbft.yml -f deploy/local/docker-compose.dependencies.yml ps
```

首次启动时，`qbft-init` 会生成四个验证者身份、genesis 和静态节点表并保存到命名卷。后续启动会保留身份。外部只暴露 validator-1：

- HTTP RPC：`http://127.0.0.1:8545`
- WebSocket RPC：`ws://127.0.0.1:8546`
- chain ID：`1337`

genesis 仅为四个确定性开发账户预置余额，其角色和私钥记录在 `dev-accounts.json`。这些公开测试密钥不得在任何外部网络使用。

验证出块和验证者集合：

```powershell
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8545 -ContentType application/json -Body '{"jsonrpc":"2.0","method":"eth_blockNumber","params":[],"id":1}'
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8545 -ContentType application/json -Body '{"jsonrpc":"2.0","method":"qbft_getValidatorsByBlockNumber","params":["latest"],"id":2}'
```

若宿主机的 8545/8546 已被 Hardhat 等进程占用，可在启动前设置 `QBFT_RPC_PORT` 和 `QBFT_WS_PORT`；客户端同时通过 `QBFT_RPC_URL` 指向替代端口。例如：

```powershell
$env:QBFT_RPC_PORT = "18545"
$env:QBFT_WS_PORT = "18546"
$env:QBFT_RPC_URL = "http://127.0.0.1:18545"
docker compose -f deploy/local/docker-compose.qbft.yml up -d
npx hardhat run --network qbft deploy/local/smoke-qbft.js
```

默认端口可用时，端到端合约冒烟命令为：

```powershell
npx hardhat run --network qbft deploy/local/smoke-qbft.js
```

使用宿主 Gateway/FEP、live QBFT 和状态化 Modbus/TCP simulator 验证完整高风险闭环：

```powershell
$env:QBFT_RPC_URL = "http://127.0.0.1:18545"
python scripts/run_qbft_fep_integration.py --rpc $env:QBFT_RPC_URL
```

该 smoke 会实际执行 `reserve -> FEP durable admission -> Modbus write/readback -> signed receipt -> finalizeSuccess -> auditor`，结果保存为 `artifacts/local_prototype/results/qbft_fep_integration.json`。Gateway/FEP 在该 smoke 中是宿主 Python 进程，不应描述为独立容器或物理故障域。

## 网络与资源边界

固定网络名为 `tii-ingress-net`、`tii-qbft-net`、`tii-control-net` 和 `tii-service-net`。validator 只连接 QBFT 网络，PostgreSQL 只连接控制网络，Mosquitto 只连接服务网络。后续 Gateway 应连接 ingress/QBFT/control，FEP 应连接 control/service；Gateway 不得连接 service，device/load-agent 不得连接 control。Docker Desktop 会抑制 `internal` bridge 上的宿主端口发布，因此 QBFT、control 和 service bridge 不设置 `internal`；RPC、PostgreSQL 与 MQTT 均只绑定 `127.0.0.1`。未映射的容器端口仍不能从宿主或公网访问。

每个 Besu 容器限制为 512 MiB（JVM heap 384 MiB），PostgreSQL 为 512 MiB，Mosquitto 为 128 MiB。四个 Besu 的总容器内存上限为 2 GiB。链使用 `FULL` 同步、`FOREST` 状态存储和 `sync-min-peers=1`；该小型许可链配置避免 Bonsai 在受控强制停机后缺少父块 world state，也避免默认五个同步 peer 与四节点拓扑不匹配。

PostgreSQL 内部地址为 `reservation-db:5432`，Mosquitto 内部地址为 `mqtt-backend:1883`。为允许宿主机上的最小 FEP 与实验驱动连接真实依赖，Compose 还分别绑定 `127.0.0.1:15432` 和 `127.0.0.1:18883`；可通过 `POSTGRES_HOST_PORT`、`MQTT_HOST_PORT` 修改。端口只监听 loopback，不得改为公网监听。默认数据库口令只能用于本机原型，可通过环境变量覆盖。

Modbus simulator 由原型 Python 服务在 `service-net` 上启动，避免再引入一个实现语义不确定的第三方镜像。

## 故障注入与清理

停止一个验证者后，四节点 QBFT 仍应保持进展；停止两个后应失去 liveness。推荐用带出块预检和证据输出的脚本：

```powershell
python scripts/run_qbft_faults.py --rpc http://127.0.0.1:18545
```

手工操作为：

```powershell
docker compose -f deploy/local/docker-compose.qbft.yml stop validator-4
docker compose -f deploy/local/docker-compose.qbft.yml stop validator-3
docker compose -f deploy/local/docker-compose.qbft.yml start validator-3 validator-4
```

普通停止会保留账本和验证者身份：

```powershell
docker compose -f deploy/local/docker-compose.qbft.yml -f deploy/local/docker-compose.dependencies.yml down
```

只有需要完全重置实验身份和状态时才执行下列命令；它会删除本原型的命名卷：

```powershell
docker compose -f deploy/local/docker-compose.qbft.yml -f deploy/local/docker-compose.dependencies.yml down -v
```
