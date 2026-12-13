# 可选的八主机 QBFT 部署

离线核验表 8 只需在仓库根目录运行 `python scripts/verify_artifact.py`。以下为自备独立云账号重新部署的高级流程，创建实例、磁盘及流量会产生实际费用。不要在共享生产环境运行。先检查账号、权限、预算、资源标签和清理流程。文中地域、机型、时限与价格上限是实验脚本的配置值，不能用作实际费用保证。

## 1. 实验配置

- 地域固定为 `cn-hangzhou`，每条生命周期命令都显式传入 `--region` 和 `--run-id`。
- 同一可用区部署 8 台独立 ECS：4 台 validator、2 台 Gateway、1 台 service、1 台 load。
- 所有节点统一使用 `ecs.c7a.xlarge`；无库存时只允许整个 RunId 统一切换为 `ecs.c7.xlarge`。正式 RunId 不混用实例系列。
- 系统盘均为 ESSD PL0：普通节点 60 GiB，load 节点 120 GiB。
- 仅 load 节点有公网管理入口；SSH 来源限定为执行时检测到的操作者 `/32`。其他节点只经 load 节点跳转，实验流量只走 VPC 私网。
- Modbus/TCP、MQTT 和 FEP 端口只接受对应安全组来源；临时性能基线端口只接受 load 安全组，并在实验后撤销。
- 资源必须具有 `Project`、`RunId`、`Owner` 和 `ExpiresAt` 标签。自动释放时间初始按 60 小时设置。及时核对运行状态和费用，收集结果后按运行标识清理。
- 凭证只使用本机阿里云 CLI 配置；SSH、TLS、Ethereum 私钥和 PostgreSQL 密钥只存在于 Git 忽略的 `tmp/cloud/<run-id>/` 及远端运行时目录。

若账号不允许独立 EIP，控制器可以使用 ECS 随实例公网地址和官方 Session Manager 隧道；这不改变“仅 load 节点可从公网管理”的边界。正式 artifact 不记录公网或私网 IP。

## 2. 前置检查

本机需要 Python 3.11+、阿里云 CLI、OpenSSH、Docker 构建条件和当前仓库依赖：

```powershell
aliyun version
python -m pip install -r requirements.txt
npm ci
python -m pytest -q
```

运行前确认：

1. 阿里云 CLI 身份能在 `cn-hangzhou` 执行只读查询；
2. 操作者当前公网出口可表示为单个 IPv4 `/32`；
3. 工作树中的合约 artifact 已由当前源码编译生成；
4. `tmp/cloud/<run-id>/` 未被纳入 Git；
5. 同一项目没有另一个未结束的活动 RunId。

## 3. 固定生命周期

```text
audit → plan → provision → diagnose → stage → smoke
      → run-performance → collect-performance
      → run-faults → collect-faults
      → analyze → cleanup → RunId audit → Project audit
```

命令模板如下。`<run-id>`、`<plan-sha>` 和 `<operator-ip>/32` 均不得省略或隐式复用：

```powershell
$run = "jnsm-YYYYMMDD-x"
$region = "cn-hangzhou"

python scripts/run_cloud_experiment.py audit --region $region --run-id $run
python scripts/run_cloud_experiment.py plan --region $region --run-id $run
python scripts/run_cloud_experiment.py provision --region $region --run-id $run --plan-sha <plan-sha> --admin-cidr <operator-ip>/32
python scripts/run_cloud_experiment.py diagnose --region $region --run-id $run
python scripts/run_cloud_experiment.py stage --region $region --run-id $run
python scripts/run_cloud_experiment.py smoke --region $region --run-id $run
python scripts/run_cloud_experiment.py run-performance --region $region --run-id $run
python scripts/run_cloud_experiment.py collect-performance --region $region --run-id $run
python scripts/run_cloud_experiment.py run-faults --region $region --run-id $run
python scripts/run_cloud_experiment.py collect-faults --region $region --run-id $run
python scripts/run_cloud_experiment.py analyze --region $region --run-id $run
python scripts/run_cloud_experiment.py cleanup --region $region --run-id $run
python scripts/run_cloud_experiment.py audit --region $region --run-id $run
python scripts/run_cloud_experiment.py audit --region $region --run-id $run --project-wide
```

`plan` 使用官方 `DescribePrice`、库存、配额和当前 Ubuntu 22.04 镜像信息，默认按 60 小时上限计算并加入 15% 预备金。`plan.json` 的规范化内容带 SHA-256；预测超过 ¥1,300 或 provision 时提供的摘要不一致，控制器必须拒绝创建资源。

## 4. 角色与流量

| 角色 | 数量 | 服务 | 允许的主要流量 |
|---|---:|---|---|
| validator | 4 | Besu 24.12.2 QBFT | validator 间 RLPx；Gateway、FEP、load 私网 RPC |
| Gateway | 2 | mTLS ingress、意图集合、策略、预约与 outbox | load→Gateway 8443；Gateway→FEP 9443；Gateway→validator 8545 |
| service | 1 | FEP、PostgreSQL 16、Modbus/TCP、Mosquitto MQTT | FEP 仅 Gateway；后端仅本机 FEP，基线阶段临时允许 load 安全组 |
| load | 1 | 管理、负载、网络故障、证据收集 | 唯一公网管理入口；其余全部私网 |

FEP 节点独占 FEP Ethereum 私钥。Gateway、load、validator 的配置、镜像层和运行目录均不得出现该私钥；同理，CA 私钥只保留在本机忽略目录，不分发到任一云节点。`stage` 会按角色清点私钥文件并以精确白名单作为门禁。

## 5. 离线 runtime 与幂等远程任务

控制器生成 Linux/amd64 source bundle，在 load 节点一次构建全部 OCI 镜像和静态 Docker runtime，再按 SHA-256 经私网中转。私网节点不依赖公网镜像仓库、PyPI、NAT 或 OSS。

每个远程任务使用独立 attempt 目录，并至少包含：

```text
launch.txt
launch.sha256
pid
stdout.log
stderr.log
exit.status
done
```

`setsid`/`nohup` supervisor 与 SSH 会话解耦。相同 attempt 和 launch digest 的重连只允许三种结果：继续轮询活动 PID、读取已完成状态、或把缺少 done marker 的孤儿 attempt 标为失败。SSH 返回 255 或本地 `communicate` 超时统一归类为未知的传输结果，只触发管理隧道重连，绝不重新启动实验。退役异常隧道前必须解析本地监听端口的真实进程，并同时核验 `ali-instance-cli` 可执行文件、当前 load 实例和本地端口；PID 文件仅作记录，不能作为终止任意进程的充分依据。

## 6. Smoke 门禁

正式矩阵之前必须同时满足：

- 四台独立主机上的 QBFT validator 持续出块；
- finality reader 在共同区块高度取得至少 3/4 相同区块哈希与 reservation 状态；
- load→两台 Gateway 及 Gateway→FEP 的 mTLS 均成立；
- FEP 能分别调用 Modbus/TCP 和 MQTT；
- PostgreSQL admission 和 FEP 回执在进程边界外持久存在；
- 回执的 EIP-191 签名、chain id、contract、policy root、reservation block 与链上快照一致；
- 两类操作均完成 reserve→FEP→backend→receipt→finalize 闭环。

任何一项失败都不得启动正式性能或故障矩阵。修复代码后需要产生新 bundle digest、重新 stage 并重新 smoke；不得覆盖原 attempt。

## 7. 正式性能矩阵

配置固定为：直接后端、Envoy+OPA、PostgreSQL ordering+同一 FEP/回执、QBFT ordering。每种配置组合三个并发度 `1/8/32` 与三个网络条件：

- `native`；
- 每端 10 ms egress delay，约 20 ms 附加 RTT；
- 每端 25 ms delay 加 0.05% loss，约 50 ms 附加 RTT。

共 36 个 cell。每个 cell 执行 10 个独立 block，每个 block 预热 60 秒并正式测量 300 秒。负载按 `counter mod 10` 的确定性序列生成 70% Modbus 写和 30% MQTT command；时间截止在十请求周期中间时，单 block 的有限样本比例可落在相邻离散值。原始行记录端到端和可用的识别、预约/finality、FEP admission、后端、回执、finalize 分段时延。分析器逐行验证 protocol 与 counter 的确定性映射，并要求 block 内 counter 唯一且连续，比浮点比例容差更严格。

性能 master 启动后必须同时启动独立的资源采样 attempt。采样器每 60 秒按角色记录八台主机的系统负载、可用内存、可用磁盘和运行容器数；只记录角色名，不写入公网或私网地址。收集时资源采样不少于 1,000 行，RunId、连续序号、八角色集合和 summary 行数必须一致；每个角色至少 95% 的采样行必须可用。

统计推断单位是 block，而不是请求行。分析器跨 block 汇总 median/p95；仅当 cell 的有效请求数不少于 10,000 时报告 p99。置信区间使用固定种子的 cluster/paired bootstrap，本机与云端结果分层报告。

## 8. 正式安全与故障矩阵

- 1,000 个不同 operation key 分别由两台 Gateway 同时竞争。验收依据是每个 key 只有一个 PostgreSQL admission 和一个真实 Modbus 副作用；两台 Gateway 都返回同一持久化回执不构成重复执行。
- 8 类故障各重复 30 次：reserve 后 Gateway 崩溃并 takeover、旧 fence 恢复、FEP admission 前崩溃、admission 后转发前崩溃、后端成功但 ACK 丢失、回执持久化后 finalize 前 Gateway 崩溃、Gateway-chain 分区、停止一个/两个 validator。
- 停止一个 validator 时高风险请求应继续完成；停止两个时必须实际提交高风险请求，并验证 FEP admission 与后端副作用增量均为零。

故障通过独立 control file 对精确 operation key 进行一次性注入。control file 原子改名为 `.fired` 后进程以 137 退出，防止重启时重复触发。每完成一个 trial，master 都原子更新精简进度和包含完整 trial 的部分证据；任一 acceptance gate 失败立即停止 attempt。远端只对 operation-key 幂等 helper 做有限退避重试。两-validator 场景结束后协调重启四个 validator，并要求 4/4 在共同高度至少推进三个新区块后才进入下一轮；takeover 的未知传输结果可按协议用同一 operation key 恢复一次，但 admission 和后端副作用仍必须各为 1。

## 9. 收集、分析与证据门禁

正式 artifact 位于 `artifacts/cloud_experiment/<run-id>/`，至少包括计划、环境、按 bundle digest 归档且不可被后续阶段覆盖的 stage/smoke 报告、原始 gzip、性能/阶段/故障摘要、资源采样、validator report、manifest 和 checksums。运行时凭证、IP、失败调试目录以及 SSH/TLS 私钥不得进入该目录。分析器分别验证性能 bundle 与故障 bundle 在运行前均已通过同 digest smoke。

分析器拒绝以下任一情况：

- 不是精确的 36 cell × 10 block；
- gzip 缺失、SHA-256 或行数不匹配；
- 性能或故障 bundle 缺少同 digest 的通过版 stage/smoke 报告；
- 任一行 RunId/cell/block 元数据不一致；
- 任一配置缺少其规定的阶段时延字段，或额外写入未声明的阶段字段；
- raw 成功数与 block summary 不一致，protocol 与确定性 counter 序列不匹配，或 counter 重复/不连续；
- 测量时钟超出门限或出现失败请求；
- 资源采样少于 1,000 行、八角色不完整、采样序号不连续或任一角色可用率低于 95%；
- 不是精确的 8 类 × 30 次通过故障 trial；
- 竞争实验的 admission 或副作用不是 1,000；
- 两次独立分析生成的 JSON、CSV、TeX 宏或 SVG 不是字节一致。

## 10. 失败处理与清理

应用错误优先原地诊断并复用同一 RunId：保存 attempt 日志，修复后生成新 digest 和新 attempt。只有 VPC、vSwitch、安全组或实例状态不可恢复时，才精确清理当前 RunId 并重新 plan。不得使用全局 `pkill`、模糊资源名或跨 RunId 删除。

清理前先确认结果已经收集、校验和已验证。`cleanup` 只删除当前 RunId 的 ECS、磁盘、EIP（若有）、安全组、vSwitch、VPC 和临时密钥。删除实例后，清理器先幂等撤销正式拓扑与性能临时路径创建的全部跨安全组 ingress 授权，再删除安全组；规则已经不存在的两类阿里云返回码均视为幂等成功。随后分别按 RunId 和 Project 标签执行审计；两级资源总数都必须为零。自动释放可以在预算门禁内因完成需要而延长，但必须始终早于预算上界；¥1,300 总授权上限在任何失败情况下仍然有效。
