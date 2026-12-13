# 在役工业服务可信管理的语义中介

**Semantic Mediation for Trustworthy Management of Legacy Industrial Services**

Shaowei Liu · Xiangyu Zhou · Wei Ni · Jing Wu · Chengnian Long

一次库存更新因网关中断而恢复时，系统应当识别已经完成的提交。两笔独立入库即使报文相同，也应各自执行。这里的透明网关用操作类别检查权限，用稳定的操作键区分提交和恢复。原型支持 HTTP、Modbus/TCP 和 MQTT，包含集中式管理后端以及四验证者 QBFT 实现。

本仓库包含研究实现、实验脚本、生成的请求、处理后的实验记录和 TLA+ 模型。论文对应版本为 [v1.0.0](https://github.com/SJTU-DISLab/semantic-mediation-gateway/tree/v1.0.0)。可先离线核验所有研究问题，再按需要运行本机、容器或多机实验。

## 快速核验

推荐 Python 3.11。以下命令在仓库根目录执行。仅核验文件完整性时，使用第一条命令即可，无需安装依赖。

```bash
python scripts/verify_artifact.py --checksums-only
python -m venv .venv
```

在 PowerShell 中运行 `.venv\Scripts\Activate.ps1`，在 Linux 或 macOS 中运行 `source .venv/bin/activate`。随后执行以下命令。

```bash
python -m pip install -r requirements.txt -c constraints-py311.txt
python scripts/verify_artifact.py
python -m pytest -q
```

验证程序从已保存的记录重新核对签名、业务结果、工作负载分组、准入计数与故障结果，并用 10,000 次配对块自助抽样重算表 9。验证过程只读，不启动容器或云资源。检查通过时最后一行显示 `All requested checks passed.`。请保留 Python 默认的断言检查。

## 论文和实验记录

| 位置 | 复核内容 | 代码和数据 |
| --- | --- | --- |
| 第 5 节 | 两个网关，8 项不变量，7,690 个不同状态，搜索深度 17 | [TLA+ 模型](formal/README.md) · [TLC 日志](artifacts/local_prototype/results/tla_check.log) |
| RQ1 · 表 5–6 | SDK、中间件与透明网关分别定制 2、1、0 个应用发布产物。36 次本地业务请求，15 次真实链业务请求 | [InvenTree 集成](docs/inventree-integration.md) · [汇总与补丁](artifacts/inventree/validated-20261031/) |
| RQ1 · 第 7.1 节 | FUXA 实际驱动与 OpenPLC 程序写入、读回及拒绝验证 | [FUXA 与 OpenPLC](docs/local-supplement.md) · [两种配置](artifacts/local_supplement/) |
| RQ1 · 表 7 | 同一原生 Modbus 客户端分别连接集中式管理后端和本地预留规范，保留模型弃权结果 | [复现说明](docs/backend-reuse.md) · [逐请求记录](artifacts/backend_reuse/) |
| RQ2 · 图 4 | 2,000 条已知测试、2,000 条分布外测试、200 个歧义模板和 10 组划分 | [生成器](experiments/generate_protocol_workload.py) · [预测和评测](artifacts/local_prototype/results/) |
| RQ3 · 表 8 | 600 次本地拒绝检查，八主机上 1,000 组同键竞争及 8 类各 30 次故障注入 | [本地拒绝](artifacts/local_prototype/results/safety_attempts.csv) · [竞争与故障](artifacts/cloud_experiment/jnsm-20260806-a/faults/) |
| RQ4 · 表 9、图 5 | 三种集成路径、两种预留配置，共 576 次串行测量、72 个测量块 | [实验设计](docs/inventree-performance.md) · [数据及配对结果](artifacts/inventree-performance/) |

## 重新运行

**本地回放**使用独立的临时目录。脚本按固定种子重新生成 12,000 条协议请求，训练和校准分类器，核对 10 组划分，运行 600 次拒绝检查，再运行表 7 的两种读请求。它使用本机回环网络与 SQLite，无需 Docker。训练耗时取决于 CPU 和数值库。

```bash
python scripts/replay_local.py
```

单寄存器配置下，两个后端的学习模型都完成 12 次写入并对 12 次读取弃权。原始运行器因此会返回非零状态。回放脚本单独核对每个试验组的完成数、弃权数、回执和边界检查。双寄存器配置下四组各完成 24 次请求。

**重绘图 4 和图 5**时，先创建本地输出目录。原始记录保持不变。

```bash
python -c "from pathlib import Path; Path('paper/figures').mkdir(parents=True, exist_ok=True)"
python experiments/plot_local_prototype.py --results-only --figures-dir paper/figures
python scripts/report_inventree_performance.py artifacts/inventree-performance/serial-memory-20261031 artifacts/inventree-performance/serial-qbft-20261031 --output tmp/rq4 --write-paper
```

**合约测试**需要 Node.js 和 npm。首次编译可能下载 Solidity 0.8.24。最后一组预留性质测试包含 10,000 次状态转换，可能需要数分钟。

```bash
npm ci
npm test
```

**应用及多机实验**需要额外环境。请使用隔离的测试实例与新运行目录。先阅读[本地四节点部署](deploy/local/README.md)，再选择上表中对应的应用实验。若要实际重新部署八主机环境，请阅读[云端手册](docs/cloud.md)。该流程会产生云资源费用。核验已发布的结果无需云账号。

## 证据范围

- [发布清单](ARTIFACT_MANIFEST.json)记录实验标识、证据目录和处理方式。[SHA256SUMS](SHA256SUMS)覆盖除校验文件自身外的发布文件。下载时请保留原始换行符。
- 操作键适用于同一次提交的接管和恢复。重新收到的原生请求会分配新键。至多一次准入以可信的服务端代理、不可绕过的路径和持久化事务为条件。设备实际状态仍需单独核实。
- 识别工作负载由协议模板生成。200 个歧义样本中的 12 个单例表示遗漏了可能的解释，实际准入结果由另外的拒绝试验记录。
- 八主机试验发布处理后的竞争与故障记录。另一侧调用的 `transport_error` 为缺少结果原因时的客户端默认值。准入和写入次数由服务端计数核对。回执回复丢失的注入点位于代理保存回执之后。
- 时延按串行库存写入统计。比较使用同一预留配置内的配对块差，四个区间均包含零，数据仍允许正向或负向差异。
- 公开材料不含真实运行凭据、云主机清单、大规模原始网络运行日志或论文编辑文件。随本地示例提供的 Hardhat 开发账户与数据库测试配置仅供隔离环境使用，切勿转入资产或在生产环境复用。

## 许可与引用

项目原创代码采用 [MIT 许可证](LICENSE)。InvenTree 及其 Python 客户端的源码片段和补丁保留各自的 [应用许可](artifacts/inventree/validated-20261031/LICENSE.InvenTree)和[客户端许可](artifacts/inventree/validated-20261031/LICENSE.inventree-python)。FUXA 驱动补丁保留[上游许可](licenses/FUXA.txt)。外部项目及依赖遵循其各自的许可证。

软件引用信息见 [CITATION.cff](CITATION.cff)。
