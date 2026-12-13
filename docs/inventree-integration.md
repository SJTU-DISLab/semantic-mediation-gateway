# InvenTree 透明集成与应用工作量

RQ1 以库存管理应用 InvenTree 为主案例，比较显式 SDK、应用侧中间件和透明网关。比较重点是多客户端接入、跨语言适配、应用内模块和应用发布依赖。实际运行 Web 库存对话框与官方 Python 库，核对库存数量、库位及追踪记录。

## 已验证的应用差异

| 计量项 | 显式 SDK | 应用侧中间件 | 透明网关 |
| --- | ---: | ---: | ---: |
| 定制应用发布产物 | 2 | 1 | 0 |
| 新增应用内适配模块 | 2 | 1 | 0 |
| 应用内适配语言 | TypeScript、Python | Python | 无 |
| 修改既有文件 | 4 | 0 | 0 |
| 既有源码增删 | 11 行 | 0 | 0 |
| 新增原版 Python 消费者直接接入 | 需要适配 | 可以 | 可以 |
| 使用原始服务器镜像 | Web 包需重构建 | 需加入中间件 | 可以 |

SDK 在公共 Web 表单与 Python 库存提交点声明意图，使用已实现的固定基线。Web 侧改 3 个文件、增删 7 行，加入 Python 客户端后再改 1 个文件、增删 4 行；两套客户端分别构建 Web 分发包和 Python wheel。中间件通过 InvenTree 支持的配置扩展点增加 Django 模块，打包为定制服务器镜像。透明网关直接使用原版镜像与客户端，将四种库存操作映射放在外部路由配置中。

主要收益是应用与区块链接入的发布、语言和模块依赖解耦。SDK 和中间件共享现有外部执行管线，透明方案的公共 HTTP 适配器和配置也单独计量。实际源码计数由报告脚本生成；没有用行数推算开发工时或总费用。

## 验收与证据

- [本地 Web/Python 验收](../artifacts/inventree/acceptance-memory-web-20261031/)：原生、SDK、中间件、透明四组，每组 4 次 Web 操作及 5 次 Python 请求，共 36 次业务请求；Python 请求含一次双物料批量操作。
- [真实 QBFT 验收](../artifacts/inventree/acceptance-qbft-python-20261031/)：三种集成接入四个真实 Besu QBFT 验证者，每组 5 次 Python 业务请求，共 15 次。
- [核验汇总](../artifacts/inventree/validated-20261031/)：补丁、模块、构建日志、镜像标识、许可证及 SHA-256 清单；论文宏由此生成。

两组实验合计核验 70 份执行回执、6 次策略拒绝、6 次同信封恢复、14 次应用错误返回。无效数量返回 400、无效认证返回 401，库存与追踪记录均不变。同一信封恢复不新增副作用；两个内容相同的新 POST 分配不同操作键，产生两次库存变化。额外原版客户端在中间件和透明路径各成功两次，在 SDK 路径因缺少声明而两次被拒绝。

业务请求数、回执数和错误/恢复检查是不同口径，不能相加当作独立样本量。本页数据是固定工作流的功能验收。RQ4 使用独立的 [InvenTree 三种完整集成路径性能实验](inventree-performance.md)。两者共同体现透明集成的价值：保留原版客户端与服务器，且相对采用相同策略、执行保障和账本确认语义的 SDK 与应用侧中间件，在被测串行负载中未检出额外完成时延。原有 FUXA/OpenPLC 案例和识别方式局部对照保留在[本地补充实验](local-supplement.md)中。

运行起止均核对源文件哈希；归档包含运行时源代码快照。QBFT 每组开始、结束检查四节点高度差不超过 2 块、最新块年龄不超过 10 秒。报告脚本重验回执签名、响应摘要、业务验收和源码清单，再导出论文数值。

## 固定版本与复现

依赖：本仓库 Python 依赖、Node.js、Yarn Classic、Docker Desktop、Microsoft Edge。客户端使用独立 Python 环境，避免修改网关现有依赖。需要仓库已有本地 PostgreSQL（15432）与 QBFT（18545–18548）运行。

- InvenTree 1.6.3：221af32fdb4382f29c351d9dd9b39992bfaf8d12。
- 官方 Python 客户端 0.25.0：8fd8047a65496849dbda3cbcb043413f7ecdb35d。
- PostgreSQL 16.4、Caddy 2.10.2；基础镜像摘要和构建后的镜像 ID 见核验汇总。

在仓库根目录执行，标签需为不存在的新目录：

    python -c "from pathlib import Path; Path('paper/figures').mkdir(parents=True, exist_ok=True)"
    git clone --depth 1 --branch 1.6.3 https://github.com/inventree/InvenTree.git tmp/external/inventree
    git clone https://github.com/inventree/inventree-python.git tmp/external/inventree-python
    git -C tmp/external/inventree-python checkout 8fd8047a65496849dbda3cbcb043413f7ecdb35d
    python -m venv --system-site-packages tmp/inventree/client-env
    tmp/inventree/client-env/Scripts/python.exe -m pip install -r experiments/inventree/requirements-client.txt
    python scripts/prepare_inventree_integration.py
    docker build -f experiments/inventree/Dockerfile.middleware -t intent-inventree-middleware:1.6.3 tmp/inventree/build

在 tmp/external/inventree/src/frontend 运行 yarn install --frozen-lockfile、yarn compile、yarn build。原始日志分别保存到 tmp/inventree/web-compile.log、web-build.log。构建输出位于 tmp/external/inventree/src/backend/InvenTree/web/static/web；将其完整复制到 tmp/inventree/build-web/web，保留隐藏的 .vite 清单。Yarn 使用锁定依赖；本机下载曾使用离线镜像缓存，未改变依赖版本与完整性摘要。

    tmp/inventree/client-env/Scripts/python.exe -m pip wheel --no-deps tmp/external/inventree-python -w tmp/inventree/wheels *> tmp/inventree/python-wheel.log
    docker build -f experiments/inventree/Dockerfile.sdk -t intent-inventree-sdk:1.6.3 tmp/inventree/build-web
    docker compose -f experiments/inventree/compose.yaml up -d
    python scripts/setup_inventree.py
    docker exec intent-inventree-app-1 invoke static --no-clear --skip-plugins
    python scripts/run_inventree_integration.py --tag memory-new-run --chain memory --web
    python scripts/run_inventree_integration.py --tag qbft-new-run --chain qbft --modes sdk middleware transparent
    python scripts/report_inventree_integration.py --memory memory-new-run --qbft qbft-new-run --output validated-new-run

首次 collectstatic 准备共享静态资源；后续每组部署将所选镜像自带的 Web 资源复制到静态资源卷。脚本会切换同一应用容器的镜像，不可并发运行多个组。浏览器通过真实认证接口建立会话，库存修改通过实际页面对话框提交。Python 验收直接导入上游/改造模块；报告验证 SDK wheel 中对应模块与运行源码字节一致。

测试凭据、HMAC 密钥、TLS 私钥、数据库及含认证上下文的调试日志仅保存在忽略目录 tmp/inventree/ 和本地实验数据卷。发布目录只含脱敏响应摘要、回执和验收记录。新建的实验容器带 intent-gateway.experiment=inventree 标签。

## HTTP 接入边界

受保护操作为 /api/stock/add/、remove/、count/ 和 transfer/ 的 POST；批量请求保留一个业务请求及一个回执。四条路由共用 inventree/stock 执行域。未映射的写请求拒绝，明确配置的认证、用户设置与观测接口，以及读取和静态资源，在本次保护范围之外。

代理保留应用认证信息和原生响应。mTLS 身份代表可信接入代理，账号认证继续由 InvenTree 执行；本次没有实现逐用户身份联邦。原型限制为 256 KiB 的受保护请求/响应，不支持 WebSocket、流式和 chunked 请求。完整 HTTP 交换在执行层记为成功，业务成功仍由回执中的状态码和库存结果判定。真实 QBFT 验收使用 Python 客户端的 180 秒超时；Web 验收使用内存预留，不能据此声称原生 Web 超时适用于任意共识等待。

同一原生 POST 再次提交仍是新业务请求；只有复用持久化信封的恢复才受操作键去重保护。工作流暂不可用/结果不确定返回 503，策略拒绝返回 403。生产接入需把后端置于 FEP 独占的网络边界内。
