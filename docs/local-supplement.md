# FUXA 与 OpenPLC 的本地验证

RQ1 的主要应用案例现为 [InvenTree 多客户端库存集成](inventree-integration.md)，比较显式 SDK、应用侧中间件和透明网关。本文档保留 FUXA/OpenPLC 的补充协议案例。FUXA 比较原生运行、显式类型 SDK、规则透明接入和模型透明接入，使用相同的 Gateway、策略、FEP、持久化回执及预留流程。

新增[非区块链复用验证](backend-reuse.md)单独保存，以冻结 FUXA 模型在两类管理绑定中检验原生协议决策，包含两种读形状及完整弃权记录；不改写本文件的历史 FUXA/OpenPLC 数值。

## 复现环境

- Windows / Python 3.11，Intel i5-10210U，4 个物理核、8 个逻辑核。
- Docker Desktop：8 个逻辑 CPU，约 9.71 GiB 可用内存；四个 Besu 24.12.2 验证者、PostgreSQL 16.4。
- FUXA 1.3.5、原生 Modbus 插件 8.0.19；OpenPLC Runtime v4.3.1；STruC++ v0.6.3。
- 仓库提交、镜像摘要见 `experiments/opensource/versions.json`。外部源码、编译器、TLS 私钥和本地 OpenPLC 账号保存在忽略目录 `tmp/`。

OpenPLC 程序以 500 ms 配置扫描周期执行“设定值 × 2”的逻辑。20 ms 开发配置曾被 Windows/Docker 的非实时调度触发扫描看门狗停止；最终按管理任务使用较长周期，并在全部接入方式中保持一致。该周期是程序配置，不是经过验证的实时保证。实验检查 FUXA 经 HTTP 命令接口调用其真实驱动后，原生读回是否得到正确 PLC 运算结果。它是开源应用部署案例，不是生产工厂或真实工业流量采集。

```powershell
python -m pip install -r requirements.txt
npm ci
npm run compile
python scripts/prepare_local_supplement.py
python scripts/run_opensource_integration.py --output artifacts/local_supplement/fuxa-openplc-new-run
python scripts/report_opensource_integration.py artifacts/local_supplement/fuxa-openplc-new-run
```

准备脚本只操作带本实验标签的 `intent-local-fuxa`、`intent-local-openplc` 容器，以及仓库已有本地 Compose。不会购买云主机。Docker Desktop 需预先运行。原生入口仅用于隔离的本地测试：FUXA 容器经宿主机端口接入可信代理；生产部署须把代理入口限制在可信应用范围，并保留 FEP 网络隔离。

## 仅规则的四节点验证

先完成前述准备工作。需要四个验证节点同步，使用新目录保存本次运行。

```powershell
python scripts/run_opensource_integration.py --chain qbft --modes rules --output artifacts/local_supplement/fuxa-openplc-new-qbft
python scripts/report_opensource_integration.py artifacts/local_supplement/fuxa-openplc-new-qbft --qbft-supplement
```

完整四组包含 48 次写入与读回、3 次策略拒绝。单独的 QBFT 组包含 12 次业务检查、1 次拒绝。两组均由报告器重新验证签名、响应、寄存器内容和策略拒绝后的新读回。
