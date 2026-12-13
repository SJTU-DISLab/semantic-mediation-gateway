# 非区块链管理后端的本地复用验证

## 研究问题与结论

本实验检验在保持原生客户端、协议观测、识别器和候选集策略不变时，操作语义中介能否接入集中式执行管理。新增 `CentralizedManager` 使用认证上下文、共享识别接口、完整候选集授权、持久化准入和签名响应回执，不构造预留客户端，也不调用账本。

对照为已有 Gateway/FEP 的本地可执行预留规范。两条路径都在本机运行；规则和冻结的 FUXA 两类模型分别配置。该对照验证代码与协议配置复用，不代表执行了新的 QBFT 共识实验。既有真实 QBFT 和八主机故障结果保持原样。

双寄存器读取工作负载的四组配置各完成 24/24 请求、5/5 边界检查。每种读形状有 48/48 对跨后端候选集和策略决定相同。单寄存器工作负载中，冻结模型在两个后端均对 12 次读取弃权，12 次写入完成；规则配置全部完成。这说明后端替换保持语义决定，而模型覆盖需要按实际请求形状验证。

## 实验条件

- 一台 Windows 主机；Python 3.11、NumPy，以及现有项目依赖，无新增第三方库。
- 原生 Modbus/TCP 客户端 → `NativeModbusAgent` → mTLS 入口 → 集中式管理或 Gateway/FEP 预留规范 → 独立 TCP 寄存器测试服务。
- 每组使用独立文件型 SQLite（WAL、FULL 同步），私钥和证书为临时测试材料，不进入发布证据。
- 协议服务实现 FC03、FC06、FC16，并独立记录实际接收的 PDU 和寄存器变化。它是测试服务，不是 OpenPLC 实例或生产设备。
- 模型直接读取 `artifacts/local_supplement/fuxa-openplc-verified-final-20261031/model.json`，不重新训练、校准、修改阈值或按请求选择识别器。
- 同一客户端文件用于所有组，不携带 intent 标签。资源绑定、策略定义、协议适配器和识别源文件按 SHA-256 保存。
- 每组 12 个写入/读回周期，写入交替使用 FC06 和 FC16，寄存器为 1028–1031，值为 29/71/113。五项附加检查为策略拒绝、未知功能码、同信封恢复、同键不同载荷、身份冲突。

## 两个工作负载分开报告

| 原生读取形状 | 集中式＋规则 | 集中式＋模型 | 预留规范＋规则 | 预留规范＋模型 |
| --- | ---: | ---: | ---: | ---: |
| 每次读取 1 个寄存器 | 24/24 | 12/24 | 24/24 | 12/24 |
| 每次读取 2 个寄存器 | 24/24 | 24/24 | 24/24 | 24/24 |

首组保存在 `artifacts/backend_reuse/local-20261109/`。其模型读取输出为空集，产生原生异常响应，后端没有收到这些读取；这些请求计为未完成，不计为业务成功。全部 48 对语义决定仍相同，20 项边界检查通过。原始 `summary.json` 的 `passed=false` 按业务全部完成的门槛保留，未被成功结果覆盖。

看到首组弃权后，固定 `experiments/reuse/two-register-plan.json`，使用冻结模型校准数据中已有的双寄存器读形状，结果保存在 `artifacts/backend_reuse/two-register-20261109/`。全部 96 次业务请求及 20 项边界检查通过，48 对语义决定相同。该组是由观察结果触发的后续配置验证，不是预注册的零样本泛化证据；既有模型和首组结果均保持不变。

首组与次组分别完成 76、100 次回执核验，均包含各组的 4 次同信封恢复核验，不能把这些数量写成独立业务请求数。代码快照、逐请求 PDU/响应、语义轨迹、服务端记录、准入日志和回执签名均由报告器重新核对。

## 实现与适用范围

`src/intent_gateway/centralized.py` 是新增外部管理适配实现；共用 `ProtocolObservation`、`IntentRecognizer`、`SafeSetPolicyEngine`、协议风险约束、`SQLiteDurableStore` 和 `ModbusTCPAdapter`。集中式路径为本地权威服务，不分配分布式所有权 fence，也不具有 QBFT 接管或共识保证。回执沿用现有签名结构，chain id、reservation block 和 fence 为零。

已完成请求通过持久化响应恢复；未知的准入结果禁止自动重发。独立回归覆盖同键并发、进程对象重建后的恢复、准入后异常、后端 ACK 丢失、语义弃权、身份冲突和持久化响应篡改。

这项实验没有新增客户端改造工时测量、性能比较、生产迁移或跨工厂泛化主张。来源清单分别列出新增集中式模块和共享组件的非空行数；不将共享库开发投入计为零。应用工作量主证据仍为 InvenTree，FUXA/OpenPLC 为工业协议补充。

## 复现与核验

输出目录必须不存在。首组预期保留模型弃权，并因“全部业务完成”的门槛以非零状态退出；完整证据仍会生成。

```powershell
python -m experiments.run_backend_reuse --output tmp/reuse-one-register
python -m experiments.run_backend_reuse --plan experiments/reuse/two-register-plan.json --output tmp/reuse-two-register
python scripts/report_backend_reuse.py tmp/reuse-one-register tmp/reuse-two-register
python -m pytest -q tests/test_centralized.py tests/test_backend_reuse_report.py
```

报告器校验完整文件集合和哈希，重新计算业务完成、弃权、跨后端匹配以及回执有效性。重复运行的签名、证书、计数器和时间戳可以不同；比较语义结果及实际业务效果，不要求新运行逐字节相同。
