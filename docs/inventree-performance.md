# InvenTree 三种集成方式的增量时延

RQ4 沿用 [RQ1 的固定实现](inventree-integration.md)，比较显式 SDK、应用侧 Django 中间件和透明 HTTP 网关，检验保留原版客户端与服务器是否引入额外完成时延。三组使用相同策略、执行保障和账本确认语义，主要估计透明网关相对两种基线的完整响应时延差；绝对时延用于说明应用收到完整响应的实际等待。

## 测量设计

- 应用：InvenTree 1.6.3，官方 Python 客户端 0.25.0；SDK 使用 RQ1 已修改的库存提交函数，另两组使用原版客户端。
- 工作负载：实际调用 `StockItem.addStockItems`，每次对一个库存条目加一。保留库存统一执行域 `inventree/stock`，固定串行闭环请求。
- 共同处理：同一策略、签名身份、mTLS 网关/FEP、PostgreSQL 准入、SQLite outbox、HTTP 适配器及确认语义。分别运行内存预留与四验证者真实 QBFT。
- 采样：每种预留设置、每种集成方式各 12 块，每块 8 次测量写入；各组先做 4 次预热。三组的六种执行排列各出现两次，再打乱块序，种子固定为 20261031。
- 计时：从官方库存方法调用，到完整 HTTP 响应返回，包含 SDK 或中间件或透明入口及后续共同执行。QBFT 包含预留与回执最终化确认。客户端初始化、服务启动、创建库存、预热及状态读回不计入。
- 正确性：每块之后同时核对数量增加和 StockTracking 新记录数；每个网关响应必须为成功最终化且业务 HTTP 状态为 201。报告脚本复验回执签名、响应摘要、操作键唯一性、逐块样本数和起止源码快照。
- 统计：绝对参照为 12 个块中位数的中位数；增量先在块内配对相减，再取 12 个差值的中位数。95% 区间以配对块为单位进行 10,000 次 percentile bootstrap，随机种子固定。增量不必等于两个绝对参照直接相减。

每种预留设置为 288 次测量请求，合计 576 次；另有 24 次预热。预热与测量数据均保留，估计量只使用测量块。有限批次的完成速率保存在机器汇总中，正文报告与研究问题直接对应的时延差及绝对参照。

## 正式结果

576/576 次测量写入通过，72 个测量块的库存数量和操作记录全部一致。包含预热的 600 份执行回执均通过签名与响应摘要核验。两种设置使用相同源码快照，SDK 模块哈希及应用镜像 ID 与 RQ1 冻结基线一致。

| 指标（ms） | 内存预留 | 四验证者 QBFT |
| --- | ---: | ---: |
| 透明 − SDK，95% 区间 | −34.87 [−229.56, 114.66] | 11.10 [−89.51, 280.40] |
| 透明 − 中间件，95% 区间 | −11.04 [−120.87, 209.04] | 5.02 [−30.34, 106.12] |
| SDK 绝对参照 | 727.81 | 2,057.83 |
| 中间件绝对参照 | 741.74 | 2,062.86 |
| 透明网关绝对参照 | 783.66 | 2,259.13 |

四个增量区间均覆盖零。差值按匹配块配对后取中位数，绝对参照则在各组独立取中位数，两者不直接相减。例如 QBFT 的 SDK 与透明绝对参照相差 201.30 ms，而逐块配对差值的中位数为 11.10 ms；论文同时给出定义、区间与绝对值。

RQ1 与 RQ4 共同体现透明集成的价值：保留原版客户端与服务器、减少定制应用发布产物，且相对具有相同策略、执行保障和账本确认语义的 SDK 与应用侧中间件，在被测串行负载中未检出额外完成时延。该结论针对已测完成时延及其区间；严格零开销、统计等价或非劣效不由区间覆盖零推出。

## 本机部署与适用条件

Windows 主机为 Intel Core i5-10210U、8 个逻辑 CPU；Docker Desktop 分配 8 CPU、约 9.71 GiB 内存。Python 客户端与包含三组网关/FEP 实例的公共测量进程运行在 Windows，各组持久化状态隔离；QBFT 各组使用同一验证者集合上相同字节码的独立合约。InvenTree、PostgreSQL 和四个 Besu 验证者运行在 Linux 容器。SDK 与透明组共用原版应用进程，中间件使用已有定制镜像中的同一业务实现。两个应用服务器都保持运行、共用数据库，每次只给一组发起测量请求；各有 2 个 Gunicorn worker、每 worker 4 个线程。

SDK 与透明入口分别为本机 18084、18087；中间件应用为 18081，经 Docker 的 `host.docker.internal:18085` 回到显式桥，再由 FEP 进入同一应用。此处记录进程和网络位置，是解释本机完整路径差异的必要条件。普通应用为 18080，PostgreSQL FEP 为 15432，QBFT RPC 为 18545–18548。测量保留原有 SDK 和中间件，不增加连接池、缓存、重试或新的应用优化。

最初并发预检保存在 `artifacts/inventree-performance/development/pilot-memory-20261031/`：串行预热成功，但并发 4 时同一库存域的 fence 按不同顺序到达，出现一次 `fep_transport_unknown`，原因是旧 fence 被持久化的更大 fence 拒绝。预检不是正式性能样本。正式实验在开始前改为串行设计，保留既有执行域与栅栏语义，测量成功完成路径；不据此推断并发容量。原始预检、失败原因和对应源码全部保留。

## 复现

先完成 RQ1 的安装、客户端环境、镜像和测试用户准备，保留既有凭据在忽略的 `tmp/inventree/`。脚本自动启动本地应用和中间件副本，不创建云资源。标签必须为尚不存在的目录。

```powershell
python -c "from pathlib import Path; Path('paper/figures').mkdir(parents=True, exist_ok=True)"
python scripts/run_inventree_performance.py --tag serial-memory-new --chain memory --blocks 12 --requests 8
python scripts/run_inventree_performance.py --tag serial-qbft-new --chain qbft --blocks 12 --requests 8
python scripts/report_inventree_performance.py artifacts/inventree-performance/serial-memory-new artifacts/inventree-performance/serial-qbft-new --output artifacts/inventree-performance/validated-new --write-paper
```

两个设置顺序执行，避免共享物理机测量互相干扰。脚本不重试不确定的库存 POST。出现异常即保存失败记录并停止；先检查环境与业务状态，另建标签重跑完整组。QBFT 每块后检查四节点高度差不超过 2、最新块年龄不超过 10 秒。

正式证据目录为 `artifacts/inventree-performance/serial-memory-20261031/`、`serial-qbft-20261031/`，汇总与清单为 `validated-20261031/`。源码快照包括实际运行的原版及 SDK Python 库存客户端，应用镜像 ID 单独记录。上游 MIT 许可证见 `artifacts/inventree/validated-20261031/LICENSE.inventree-python` 与 `LICENSE.InvenTree`。
