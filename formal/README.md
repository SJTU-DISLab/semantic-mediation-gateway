# Reservation/Fencing TLA+ 模型

`ReservationFencing.tla` 使用与 Solidity/Python 协议对应的五个链上抽象状态：`NONE`、`RESERVED`、`UNCERTAIN`、`SUCCEEDED`、`FAILED`，并单独记录 FEP 的 `NONE`、`ADMITTED`、`FORWARDED`、`RECEIPTED`、`UNCERTAIN` 状态。模型包含策略发布/撤销、租约到期、双 Gateway takeover 和三种终态；同时把 3/4 finality validation、durable admission、backend forwarding、receipt persistence 与链上 finalize 拆成独立动作。因此，TLC 会枚举验证后到 admission 前的崩溃，以及 takeover 与各持久化边界之间的交错。

TLC 检查以下不变量：

- reservation uniqueness；
- stale-owner exclusion；
- at-most-once service admission；
- deny-never-forward；
- validated-fence-at-admission；
- finalized-success-implies-receipt；
- 终态必须有证据哈希；
- 类型与状态域安全。

无需本机安装 Java，推荐在仓库根目录运行证据脚本：

```powershell
python scripts/run_tla_check.py --output tmp/tlc/tla_check.json
```

脚本保存结构化结果、原始日志以及模型/配置 SHA-256。底层等价命令为：

```powershell
docker compose -f formal/docker-compose.yml build
docker compose -f formal/docker-compose.yml run --rm tlc
```

配置固定为两个 Gateway、最多四个 scope fence 和三次 FEP 尝试。该有界模型用于发现协议状态机错误，只验证上述抽象和边界内的不变量，不建立 Python/SQL/Solidity 到模型的精化关系，也不覆盖任意物理设备执行。修改合约合法转换、租约或回执绑定规则时，必须同步修改模型并重新运行 TLC。
