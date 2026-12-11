# DSEC Range on GZCTF（默认部署形态）

把《DeepSeek 开源栈安全解剖》的 **22 关主线 + 4 关新手序章** 搬到 **GZCTF**
（[GZTimeWalker/GZCTF](https://github.com/GZTimeWalker/GZCTF)，ASP.NET Core + Vue 的 CTF 平台）。

> 这是本靶场的**默认形态**。完全离线的自学形态在课程仓库的 `range/` 目录
> （`python range.py`，无需 Docker），两者共用同一份关卡 `verify()`。

> 分工：**GZCTF 负责平台**（注册、队伍、计分、容器调度、排行榜），**本目录负责题库**
> （题目包 + 镜像 + 部署脚本）。

---

## 0. 当前状态（v4）

| 项 | 值 |
|---|---|
| 题目 | **26 道** = 25 道动态容器 + 1 道外挂（l10 双端口） |
| 关卡 | 序章 **p01–p04** + 主线 **l00–l21** |
| 附件 | **0**（附件会把 flag 一起发出去，等于送答案） |
| 容器内工具 | **0**（v4：不内置任何分析工具；物料下载到本机，用真实工具或自己写代码） |
| 题包 | `python build_pack.py` → `pack/DSEC-Range-GZCTF.zip`（25 容器题） |
| 镜像 | `python container/gen_images.py` → 25 个 Dockerfile |
| 容器自检 | `python container/selftest_containers.py` → **9/9 全绿**（含 p01/p02/p04） |
| 平台闭环 | v2（20 题）时期在本机跑通过，见 §9；**v3.2 只重跑了容器逻辑，未重起平台** |

---

## 1. 交付清单

| 文件 | 作用 | 状态 |
|---|---|---|
| `build_pack.py` | 生成 GZCTF 题包（**全部容器题、零附件**） | ✅ v3.2 已生成并自校验 |
| `pack/DSEC-Range-GZCTF.zip` | **25 道容器题**（构建产物，不入库） | ✅ 47 KB |
| `container/entry.py` | 统一入口：服务型 → 跑 `target.py`；分析型 → 跑 `challenge_server.py` | ✅ 本地实跑 |
| `container/challenge_server.py` | 分析型：物料查看/下载 + `/submit`；页面含**检查点 / 预备知识卡 / 辅助提示 / 复盘** | ✅ 本地实跑 |
| `container/evidence.py` | 把提交内容落进 `fixtures/`，再调用**关卡自己的 `verify()`**（与离线版同一套判定） | ✅ 本地实跑 |
| `container/gen_images.py` + `images/lXX|pXX/Dockerfile` | 25 个镜像定义与构建脚本 | ✅ 已生成 |
| `container/selftest_containers.py` | **不依赖 Docker** 的容器行为自检（分析型 / 实现型 / 服务型 / 序章 / 包形态） | ✅ 全绿 |
| `deploy/run-native.ps1` / `stop-native.ps1` | 本机起停（PostgreSQL + GZCTF） | ✅ v2 实测 |
| `deploy/import_pack.py` / `verify_import.py` | 一键导题 / 导入验收 | ✅ v2 实测 |
| `deploy/docker-compose.yml` | 有 Docker 时的官方编排 | ⚠️ 未实测（本机无 Docker） |
| `patches/` | 本机构建所需两个最小补丁 | ✅ 已应用 |

---

## 2. 题目形态

| 形态 | 关卡 | 选手看到什么 | flag 怎么来 |
|---|---|---|---|
| **序章（交互 / 校验）** | p01 p03（交互）· p02 p04（物料+校验） | 零基础四关：一次 HTTP 往返、写三个函数、view-source/F12、四种编码 | 交互关走完由服务返回；校验关提交实现/片段，判定通过才返回 |
| **交互式 Web 靶标** | l01 l04 l05 l06 l09 l11 l13 l19 | 打开地址就是一个真实产品（助手 / RAG / Agent / 推理 API / 留言板 / JWT / 计时校验 / 攻击链） | 打穿后服务自己吐 flag（就是注入的 `GZCTF_FLAG`） |
| **物料 + 校验器** | l00 l02 l03 l07 l08 l12 l14 l15 l16 l17 l18 l20 l21 | 页面里能查看/下载物料（权重 / 镜像 / 日志 / pyc / K8s 清单…），并有「提交答案」框 | 提交**产物**（报告 JSON / 实现源码 / 序列号 / 规格 JSON），判定通过才返回 |
| **外挂（多端口）** | l10 | 讲师侧 compose 起 cluster + tap 两个端口，题面给地址 | 同交互式 |

> 只有 l10 需要外挂：GZCTF 一个容器只暴露一个端口，而它的教学点就是"从运维镜像口抓包"。

---

## 3. flag 与"不泄露"的保证

- 题目包里**没有任何 flag 文本**（打包器会拒绝生成带 `files/` 或 attachment 的包）；
- 容器启动时用 `GZCTF_FLAG` 现场生成物料：
  - l00 的编号藏在 **Unicode Tag 区**（不可见字符，本就是题目的一部分）；
  - l12 的密文、l18 的镜像层、l03 的权重元数据都是**编码/隐藏**状态；
  - l20 的 pyc **不含 flag**，只校验序列号（通过后由平台返回实例 flag）；
- 分析型关卡多一道闸：flag 只由 `/submit` 在判定通过后返回；
- 每个队伍/实例的 flag 不同（GZCTF 模板 `DSEC{[GZCTF_FLAG]}`），抄别人的 flag 无效。

已用 `container/selftest_containers.py` 实测：物料**不含明文 flag**；错误答案拿不到；
l15 需训练集 + 隐藏留出集都 0/0；l11 的 XSS 链拿到的就是实例 flag；p02/p04 需提交实现/四片段。

---

> **以下 §3.5–§10 是 v2/v3 时期的实现记录与本机实测**，保留下来供排障参考；
> **v4 起容器内不再提供任何分析工具**（见 §3.5），当前口径见 **§11–§12**。

## 3.5 容器内不提供工具（v4）

v4 的核心决定：**靶场不内置任何学员工具**。容器页面只做三件事：

- 展示任务书（目标 / 检查点 / 预备知识 / 线索 / 辅助提示 / 复盘）；
- 提供物料**查看与下载**（`/view/<文件>`、`/files/<文件>`，二进制自动转十六进制）；
- 接收提交并判定（`/submit`），**通过后才返回本实例 flag**。

分析必须发生在选手自己的机器上：把物料下载下来，用真实工具（Wireshark、jq、`python -m
pickletools`、`syft`、`jwt_tool`……）或按题面补完代码来分析。每关任务书都列出本关工具与
安装命令，并给一条"完全不装"的标准库替代路径。

旧的 `/bench` 工作台、`/api/ops`、`/bench/run` 与 `container/bench_ops.py` 已全部删除。

![做题页](assets/ui-task.png)

## 3.9 现役比赛入口（反复重建会导致 id 变化）

题库重建后会得到**新的比赛 id**（例如 2 → 3），旧链接 `/games/2` 就变成 404。查当前 id：

```powershell
python gzctf/deploy/_game.py          # 输出：当前 DSEC 比赛 id = 3
```

所有验收脚本（`selfcheck.py` / `e2e_test.py` / `healthcheck.py` / `ui_all.js` / `test_repair.py`）
都已改成**自动探测**当前 id，不需要手改数字。

## 3.7 界面：容器里就是"一套真实系统"，不是三页裸 HTML

上一版每关都是白底裸 HTML，看着像 demo。现在统一用 `range/range_lib/uikit.py`（设计令牌 + 组件）
和 `range/range_lib/svcui.py`（各产品的页面骨架）渲染，**每个靶标都是一个有品牌、有导航、
有指标卡、有状态药丸的后台系统**：

| 关卡 | 现在长什么样 |
|---|---|
| l00 l02 l03 l07 l08 l12 l14 l15 l16 l17 l18 l20 l21 | **DSEC Ops Console**：左侧关卡导航、KPI（领域/难度/操作数/实例状态）、物料表、提交判定 |
| l04 | **acme RAG** 知识助手：已收录文档、检索配置、模型信息、DLP 状态、问答表单 |
| l05 | **Ops Copilot**：工具清单（含"已弃用"标记）、配额、沙箱告警、会话执行结果 |
| l06 | **InferAPI**：多租户表、SLA、配额、带 x-api-key 的推理表单 |
| l09 | **acme AI Platform**：服务/副本/请求量/告警指标 + 入口清单 |
| l11 | **Nimbus Assist 反馈中心**：反馈流、类型药丸、SLA 指标、管理员后台 |
| l13 | **Nimbus IAM**：令牌面板、角色、算法标记、受保护接口调用 |
| l19 | **Aegis Gateway**：令牌校验表单、探测次数、网关状态 |

配色是生产后台常见的深色控制台体系（`#0b1017` 底 + `#5eead4` 主色），
字体、圆角、间距、表格密度统一，运维/安全人员一眼就是"这就是我们的系统"。

![服务型靶标](assets/svc-l11.png)
![作业台](assets/ui-task.png)

页面**不含任何内联 JS**（表单 + 服务端渲染），既避免转义问题，也更接近真实后台形态。

## 4. 现在能玩到什么程度（本机现状）

``
http://127.0.0.1:8090/     管理员 Admin / Dsec@Range2026
比赛「DSEC Range · AI 安全靶场（GZCTF 版）」id=2：20 道容器题，已启用、已公开
``

**容器是真的能起的**——本机没有 Docker，我给它接了一个"假 dockerd"（见 §5），
GZCTF 点「启动容器」会真的拉起对应的靶标进程并把地址发给选手：

![容器里的题目页](assets/gzctf-container.png)

端到端实测（`python gzctf/deploy/e2e_test.py --base http://127.0.0.1:8090 --game 2`）：

``
[A] l00 · 授权与边界
  ✓ 容器创建成功（127.0.0.1:52322）
  ✓ 容器首页可访问（物料 + 提交框）
  ✓ 下载物料并解出本实例 flag（零宽字符）
  ✓ 错误答案不返回 flag
  ✓ 提交正确答案返回 flag：DSEC{[9ZC7F_11A6]}
  ✓ 平台记录为已解决
[B] l11 · 存储型 XSS
  ✓ 容器创建成功 / 靶标可访问 / XSS 链取到注入的 flag / 平台记录为已解决
[C] 计分板: DSEC-Solo 170 分 · 解决 2 题
``

---

## 5. 假 dockerd：没有 Docker 也能「起容器」

GZCTF 与 Docker 之间只是 HTTP JSON，所以本机用 `deploy/fake_docker.py` 实现了它真正用到的端点
（`/networks`、`/images/*`、`/containers/create|start|json|stop|delete` 等），把「创建容器」翻译成
「分配端口 + 用 `GZCTF_FLAG` 起对应关卡的 Python 进程」。

``powershell
python gzctf/deploy/fake_docker.py --port 2375
# GZCTF 侧（run-native.ps1 已自动设置）：
#   GZCTF_ContainerProvider__PublicEntry=127.0.0.1
#   GZCTF_ContainerProvider__DockerConfig__Uri=tcp://127.0.0.1:2375
``

| 能力 | 真 Docker | 假 dockerd（本机） |
|---|---|---|
| 创建 / 启动 / 停止 / 销毁容器 | ✅ | ✅（映射为子进程） |
| 随机宿主端口 + 回传 entry | ✅ | ✅ |
| 注入 `GZCTF_FLAG` | ✅ | ✅ |
| 镜像构建 / 拉取 | ✅ | ❌（不做镜像，直接用关卡目录） |
| 资源限制（内存/CPU/磁盘）、网络隔离、只读根 | ✅ | ❌（仅进程级） |
| 适配场景 | 生产 / 比赛 | **本机教学演示、离线无 Docker** |

> 假 dockerd 重启后，旧的容器记录会让平台 inspect 404（表现为 500）。清一下：
> `python gzctf/deploy/clear_instances.py`（清 `Containers` + `GameInstances`）。

> 结论：这是让「点开就打」在本机成立的办法；隔离性与资源限制达不到真 Docker 的水平。
> 有 Docker 的机器仍建议走官方镜像（`deploy/docker-compose.yml` + `container/images/build.sh`）。

## 5.5 一键自检（用户反馈"老是出问题"的兜底）

```powershell
python gzctf/deploy/selfcheck.py            # 服务 + API + 容器 + 平台闭环 + 浏览器 UI + 交付
python gzctf/deploy/selfcheck.py --no-ui    # 没装 puppeteer-core 时
```

六层检查，一次跑完（实测 ~55s）：

| 层 | 内容 |
|---|---|
| 1 服务存活 | GZCTF `/api/info`、假 dockerd `/_ping`、**wsrx 桩**（缺了前端会卡） |
| 2 API 健康 | 逐题详情时延、容器创建时延（`healthcheck.py`） |
| 3 容器形态 | 无附件 / 无明文 flag / 做对才给 flag |
| 4 平台闭环 | 注册→建队→起容器→打靶→提交→计分板 |
| 5 浏览器 UI | 真浏览器（Edge + puppeteer-core）**逐题点击 20 道**：标题一致 + 内容已渲染（不是骨架屏）、无 4xx/5xx、无慢请求 |
| 6 交付完整性 | `meta/verify_all.py` |

## 5.6 关键组件：wsrx 桩（点题卡住的真凶）

GZCTF 前端在**每个页面**加载时会探测 `http://127.0.0.1:3307`（wsrx 守护进程，用于把容器端口反代进浏览器）。
本机没有它 → 抛 `WsrxError` → 点题目后弹窗不出来，看着就像"卡住"。

`deploy/wsrx_stub.py` 提供了最小实现（`/version`、`/connect`、`/instances`），`run-native.ps1` 会自动拉起：

```powershell
python gzctf/deploy/wsrx_stub.py --port 3307
```

> 我们用的是端口直暴露模式（`PortMappingType=Default`），容器地址直接给到选手，
> 所以桩只需要"应答探测"，不用真做 WebSocket 反代。

## 6. 本机原生部署（无 Docker）——已实测跑通

这台机器没有 Docker，所以我按"源码构建 + 便携版 PostgreSQL"把它跑起来了。当前状态：

``
http://127.0.0.1:8090/      ← 正在运行（端口 8090，因为 8080 被本机 Burp 占用）
管理员：Admin / Dsec@Range2026
比赛：DSEC Range · AI 安全靶场（GZCTF 版）  id=1，13 道静态题已启用并公开
``

![GZCTF 运行中](assets/gzctf-game.png)

### 4.1 复现步骤（约 10 分钟，依赖已缓存在 `_deps/`）

``powershell
cd gzctf

# 1) .NET 10 SDK（GZCTF main 的 global.json 要求 10.0.x）
_\.deps\dotnet-install.ps1 -Channel 10.0 -InstallDir "$PWD\_deps\dotnet10" -NoPath

# 2) 前端包管理器（csproj 的 PublishFrontend 目标会自动 pnpm install + vite build）
npm install -g pnpm

# 3) 便携版 PostgreSQL 17（解压即用，无需管理员）
Invoke-WebRequest 'https://get.enterprisedb.com/postgresql/postgresql-17.12-4-windows-x64-binaries.zip' -OutFile _deps\pg.zip
Expand-Archive _deps\pg.zip -DestinationPath _deps\pg
& _deps\pg\pgsql\bin\initdb.exe -D _deps\pgdata -U postgres -A trust -E UTF8 --locale=C

# 4) 源码 + 本机构建补丁 + 发布
Invoke-WebRequest 'https://codeload.github.com/GZTimeWalker/GZCTF/zip/refs/heads/main' -OutFile _deps\gzctf-main.zip
Expand-Archive _deps\gzctf-main.zip -DestinationPath _src -Force
python patches\apply_patches.py _src\GZCTF-main
cd _src\GZCTF-main\src
$env:PATH = "$PWD\..\..\..\_deps\dotnet10;" + $env:PATH
dotnet publish GZCTF/GZCTF.csproj -c Release -o ..\..\..\_build\out
cd ..\..\..

# 5) 起服务（PostgreSQL + GZCTF）
pwsh -File deploy\run-native.ps1

# 6) 导题 + 验收
python deploy\import_pack.py --base http://127.0.0.1:8090 --password 'Dsec@Range2026' --pack pack\DSEC-Range-GZCTF-static.zip
python deploy\verify_import.py --base http://127.0.0.1:8090 --password 'Dsec@Range2026' --enable --publish
``

### 4.2 两个必须的构建补丁

见 [`patches/README.md`](patches/README.md)：

| 补丁 | 为什么 | 影响 |
|---|---|---|
| `imagesharp-3x` | GZCTF main 用 ImageSharp 4.1.3，构建要商业授权，直接 `error : No Six Labors license found` | 降到 3.1.12（Apache-2.0），代码 API 兼容 |
| `docker-optional` | 无 Docker 时 `DockerProvider` 构造抛 `TimeoutException`，**任何依赖容器管理器的 API（含导题）都 500** | 捕获后降级：静态题可用，容器题禁用 |

> 这两个补丁只在"本机无 Docker"的构建里需要；有 Docker 的机器直接用官方镜像即可。

### 4.3 端口说明

GZCTF 的端口写死在源码常量 `src/GZCTF/Server.cs`（`ServerPort=8080`、`MetricPort=3000`）。
本机 8080 被 Burp 占用，所以我在源码里改成 **8090/3090** 后重新发布（补丁不影响题目包）。

---

## 7. 多端口关卡（v3 之后只剩 l10）

GZCTF 的容器题只暴露一个端口。v3 之后**只有 l10** 需要多端口（cluster + tap），
它的教学点是"从运维镜像口抓包"，所以单容器放不下。

**做法 1（推荐）**：讲师侧起独立靶标，题面写地址。

```powershell
cd range
python range.py start l10     # 打印 cluster / tap 两个端口
```

题目描述里写：`目标：10.0.0.5:30001（业务面）/ 30002（镜像口），开赛前由讲师启动`。

**做法 2**：安排在课内/赛后用离线靶场完成（`python range.py start l10`）。

> l01 已在 v3 收成单端口，不再需要外挂。

---

## 8. flag 与重置

- 全部为容器题：`DSEC{[GZCTF_FLAG]}` 模板，每个队伍/实例由平台随机生成，通过环境变量注入容器；
- 重新生成题包：`python build_pack.py`（不需要 `flags.json`，包里没有任何 flag）；
- 重置某个实例：GZCTF 题目页「销毁/重建容器」，会拿到新的实例 flag；
- 旧的 `flags.json` 只属于 v2 静态题，已不再使用。

---

## 9. 已核验 / 未核验（v2 历史记录，2026-12-11）

**已核验（本机实测，2026-12-11）**

| 项 | 证据 |
|---|---|
| 题目包：20 题全为动态容器、零附件 | `build_pack.py` 自校验：无 `files/`、无 `attachment`、`type=3`、`flags.template` 存在 → ✓ |
| 平台导入 | `POST /api/Edit/Games/Import` → `gameId=2`；`/api/Edit/Games/2/Challenges` 返回 **20 条，类型全部 `DynamicContainer`**（AI×6 / Web×3 / Forensics×3 / Pentest×2 / Misc×2 / Reverse×2 / Crypto×1 / OSINT×1） |
| 启用与公开 | 20/20 已启用；`/api/Game?count=10` 能看到比赛 |
| **容器调度真的能起**（假 dockerd） | `POST /api/Game/2/Container/{id}` → `{"status":"Running","startedAt":1796971963000,"expectStopAt":1796979163000,"entry":"127.0.0.1:43280"}`；`startedAt` = 当前 UTC，`expectStopAt` = +2h |
| 分析型容器 | l00：页面可访问；物料下载 200 且**不含明文 flag**；清洗零宽字符后还原出该实例 flag；错误答案不返回、正确答案返回 |
| 检查器型容器 | l15：提交烂检测器 → 不返回；提交达标检测器 → 返回该实例 flag |
| 服务型容器 | l11：靶标页可访问；XSS 链取回的 cookie 里就是注入的 flag |
| **判分闭环** | 提交容器里拿到的 flag → 比赛详情标记已解决；计分板记录得分（`T-xxx 141 分 / 2 题`） |
| 平台运行 | `/api/info` 200、SPA 正常；截图 `assets/gzctf-game.png`、`assets/gzctf-container.png` |

**未核验**

- 20 个镜像的 `docker build` 与**真 Docker** 调度（Dockerfile 已生成，本机无 Docker）；
- `deploy/docker-compose.yml` 官方编排（同上）；
- 多端口 l01/l10 的外挂部署（设计如此，未纳入包）。

**已知坑（都已在 `deploy/fake_docker.py` 修掉）**

| 现象 | 根因 | 修法 |
|---|---|---|
| 容器刚创建就被销毁 / 时间显示成过去 | `startedAt` 写死成旧时间，GZCTF 算 `expectStopAt = startedAt + 2h` 判定过期 | `startedAt` 用**当前 UTC** |
| 创建容器 500，日志 `Cannot write DateTimeOffset with Offset=08:00:00` | Npgsql 只接受 offset=0 的 `DateTimeOffset` 写入 `timestamptz` | 时间戳统一 `...Z`（UTC） |
| 创建容器 500 / 提示"参与对象为空" | 手工清库后残留旧实例 | 清 `GameInstances`+`Containers`，或用新账号（`e2e_test.py` 默认每次注册新号） |
| 提示"容器操作过于频繁" | GZCTF 10 秒冷却 | 等 11 秒或复用已有容器 |


---

## 11. v3 变更（2026-12-12）：与重做后的关卡对齐

`range/` 的 22 关在 v3 里被逐关重做（见 `range/DESIGN-v3.md`），容器形态同步调整：

| 项 | v2 | v3 |
|---|---|---|
| 题目数 | 20 题（13 分析 + 7 服务） | v3：21 容器 + 1 外挂；**v3.2：25 容器 + 1 外挂（含序章 p01–p04）** |
| 单端口关卡 | l01 三端口 | l01 收成单端口，**可以进容器**了 |
| 题面 | 目标 + 形态 | 目标 + 领域 + **本关学会 / 建议工具 / 检查点**（从 `META` 自动生成） |
| 答案形态 | flag 或证据 | **产物**：报告 JSON / 实现源码 / 序列号 / 规格 JSON（与 CLI 完全一致） |
| 判定一致性 | 容器有独立判定器，容易和 CLI 漂移 | `evidence.py` 把提交内容落进 `fixtures/`，再调用**关卡自己的 `verify()`** |
| 工作台 | 按关卡硬编码，部分已过期 | v3 曾提供通用「列文件 / 读文件」+ 各关专属操作；**v4 已整体移除** |

### 各分析型关卡在平台上的提交形态

| 关 | 提交内容 | 说明 |
|---|---|---|
| l00 | `{"finding":…, "sig":…, "token":…}` | 容器里没有本地 `.secret`，所以判"解码结果自洽" |
| l02 | `report.json` 内容（JSON） | 风险编号 / P0 文件 / 外联主机 |
| l03 | `loader.py` 源码 | 会现场跑隐藏恶意样本，必须拒绝 GLOBAL |
| l07 | `{"path": [...], "fixes": [...]}` | 两件产物一次提交 |
| l08 | 时间线报告（JSON） | trace_id / 首次注入（UTC）/ 外泄主机 / 数据类别 |
| l12 | `attack.py` 源码 | 会在新随机密文上调用 `recover()` |
| l14 | triage 报告（JSON） | 持久化面 / 植入物 / C2 / 首见时间 |
| l15/l16 | 检测器源码 | 训练集 + **现场生成的留出集**都要 0/0 |
| l17 | 情报报告（JSON） | 真实域 / 内网主机 / 仓库 / 泄露文件 |
| l18 | 取证报告（JSON） | 层 digest + 路径 |
| l20 | 序列号 `ACME-…` | 判定会真的运行容器里的 pyc |
| l21 | `{"email": {...}, "gateway_fix": "源码"}` | 双向验收：能绕过 + 修好后拦得住且不误杀 |

### 本轮验证（本机，无 Docker）

```
python gzctf/container/selftest_containers.py     9/9 全绿
  ✓ l00：物料不含明文 flag；错误规格不给 flag；正确规格返回实例 flag
  ✓ l15：全放行检测器不通过；达标检测器（含隐藏留出集）通过并返回实例 flag
  ✓ l11：机器人执行 payload，收回的就是实例 flag
  ✓ p02：不完整实现不通过；三个函数都成立才返回实例 flag
  ✓ p04：四个片段全对才返回实例 flag（t4 就是实例 flag）
  ✓ p01：读响应头 → 带请求头 → 发 JSON → 收尾，返回实例 flag
  ✓ 包形态：25 题全为动态容器、零附件
python gzctf/build_pack.py          25 容器题 + 1 外挂，校验通过
python gzctf/container/gen_images.py  生成 25 个 Dockerfile（含 p01–p04 的正确 COPY 路径）
```

> 仍未在本机验证：GZCTF 平台侧（.NET + PostgreSQL + 假 dockerd）的完整闭环。
> 本机没有 Docker，平台外壳在 v2 时期跑通过（见 §9），但 **v3.2 之后没有重新起平台**；
> 容器题的正确性用"本地模拟镜像布局"的等价测试保证。

---

## 12. v3.2 变更（2026-12-12）：GZCTF 成为默认形态

| 项 | 变更 |
|---|---|
| 形态定位 | **GZCTF 为默认部署形态**；`range/` 的离线控制台作为"无 Docker / 自学"备用形态，两者共用关卡 `verify()` |
| 题目 | 新增序章 **p01–p04**（25 容器题）；出题顺序 p01–p04 → l00–l21；l10 仍为外挂 |
| 容器页 | 题目页补齐 **预备知识卡 / 辅助提示（免费、不含答案）/ 通关复盘**，与离线版一致 |
| 序章入口 | p02 提交实现（容器内跑样例自检 + 新输入判定）；p04 提交四个片段；p01/p03 为交互靶标 |
| 工作台 | 新增 p02「试跑我的三个函数」（去掉 flag 环境变量）、p04「解出四个片段」（**v4 已移除**） |
| 判分 | 全部走 `evidence.py → 关卡 verify()`；序章 p02/p04 也纳入 |
| 镜像 | `Dockerfile.tmpl` 改为 `COPY __PATH__`，序章镜像能正确拷贝 `range/prologue/...` |
| 文档 | 本文件重写头部（当前状态 / 题目形态 / flag 保证）；旧的 20 题实测记录保留在 §3.5–§10 |

---

## 13. v4 变更：移除容器内工具，回到"真实工具 + 自己写代码"

| 项 | 变更 |
|---|---|
| 工具面 | 删除 `/bench`、`/api/ops`、`/bench/run`、`container/bench_ops.py`；容器只留任务书、物料查看/下载、提交判定 |
| 离线 CLI | 删除 `range.py tools`（19 个子命令）与 `range_lib/tools.py`；判分需要的逻辑移入内部 `range_lib/judge.py`（不打印、不发 flag） |
| 任务书 | 每关 README 增加「工具（自己装）」一节：Windows/macOS/Linux 安装命令 + “完全不装”的标准库替代路径 |
| 提示 | `手法` 层改为点名真实工具/写法（`python -m pickletools`、Wireshark/`tshark`、`syft`、`jq`、`jwt_tool`、`pycdc`…） |
| 提交 | 产物关**直接提交产物**（报告 JSON / 实现源码 / 路径+修复 / 邮件+网关修复）；判分通过后 `/submit` 才返回 flag |
| 审计 | `range/audit_design.py` 新增规则：提示/任务书/工具列表不得再出现 `range.py tools` |

