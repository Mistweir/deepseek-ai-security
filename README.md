# DeepSeek 开源栈安全解剖

[![ci](https://github.com/Mistweir/deepseek-ai-security/actions/workflows/ci.yml/badge.svg)](https://github.com/Mistweir/deepseek-ai-security/actions/workflows/ci.yml)
[![pages](https://github.com/Mistweir/deepseek-ai-security/actions/workflows/pages.yml/badge.svg)](https://mistweir.github.io/deepseek-ai-security/)
[![license: MIT](https://img.shields.io/badge/license-MIT-2dd4bf)](LICENSE)

> 用 **47 个 deepseek-ai 公开仓库**做源码级教材的 AI 安全课程：17 篇课程正文 + 47 份仓库档案 +
> 15 个离线实验 + **22 关主线靶场 + 4 关新手序章** + 风险登记册 + 离线课程站。
> 全部**离线、CPU 可跑**，不需要 GPU、不需要下载模型权重。
> 在线课程站：<https://mistweir.github.io/deepseek-ai-security/>

**核心命题：模型能力不等于系统安全；对齐（alignment）不是安全边界（security boundary）。**

AI 系统的安全性取决于数据、权重、代码、依赖、运行时、基础设施、Agent 权限与治理流程的
**每一个信任边界**。这套材料按"模型 / 训练 / 算子 / 通信推理 / 存储数据 / 应用 Agent"六层拆解，
每一层都给出**可运行的攻击演示、可复现的防御实验、以及落到 `仓库/路径:行号` 的证据**。

| 适合谁 | 怎么用 |
|---|---|
| 网安 / AI 本科高年级、研究生 | 48 学时课程 + 实验 + 靶场 + Capstone |
| 企业安全团队 + AI 平台团队 | 3 天训练营：资产清单 → 加固基线 → 90 天路线图 |
| CTO / CISO / 合规 | 90 分钟简报：一页纸风险仪表盘 + 10 条决策建议 |
| 完全零基础 | **从靶场序章 p01 开始**（HTTP / Python / 看源码 / 编码，约 2 小时） |

---

## 30 秒上手

### 默认形态：GZCTF 平台（每人一台容器、自动计分）

```powershell
git clone <本仓库地址>
cd deepseek-ai-security/gzctf

# 1) 生成题包与镜像定义（不需要 Docker）
python build_pack.py                 # → pack/DSEC-Range-GZCTF.zip（25 道容器题，零附件）
python container/gen_images.py       # → container/images/（25 个 Dockerfile）

# 2) 构建镜像（需要 Docker）
bash container/images/build.sh       # Windows: pwsh container/images/build.ps1

# 3) 起平台（GZCTF + PostgreSQL）
cd deploy
cp .env.example .env                 # 改管理员密码
docker compose up -d                 # 打开 http://127.0.0.1:8080

# 4) 导题并开赛
cd ..
python import_pack.py --password "<你设的密码>"
python verify_import.py --password "<你设的密码>" --enable --publish
```

> 没有 Docker 也能先验题：`python container/selftest_containers.py` 会在本地模拟镜像布局，
> 逐项验证"物料不含明文 flag / 做对才给 flag"。
> 平台侧编排与"无 Docker 的本机部署"备选路径见 [`gzctf/README.md`](gzctf/README.md)。

> **工具：靶场不内置。** 容器页面只提供任务书、物料查看/下载与提交判定；请把物料下载到
> 自己机器，用真实工具（Wireshark / `tshark`、`jq`、`python -m pickletools`、`syft`、
> `jwt_tool`、`pycdc` …）或按题面补完代码来分析。每关任务书都列了安装命令，
> 并给出一条"完全不装"的标准库替代路径。

### 备用形态：离线自学（无需 Docker / 无需联网）

```powershell
cd deepseek-ai-security/range
python range.py                      # 或双击 打开靶场.cmd
python range.py prologue start p01   # 零基础从这里开始；有基础直接 start l00
```

### 课程与其它材料

```powershell
start README.md                      # 课程总览（本文件）
start COURSE-OUTLINE.md              # 48 学时大纲
start site/index.html                # 离线课程站（单文件，含 17 篇正文 + 靶场简报）
cd labs/lab01-pickle-rce; ./run.ps1  # 第一个实验（Windows）
```

> macOS / Linux：把 `start` 换成 `open`（macOS）或 `xdg-open`（Linux），路径分隔符用 `/`，
> 实验直接 `python xxx.py`（`run.ps1` 只是 Windows 便捷脚本）。
> 全部材料只依赖 **Python ≥ 3.10** 标准库；唯一可选依赖是 PyYAML（仅 l07 的 K8s 清单解析）。
> 实验、靶标、容器都只监听本地，不出网。

![靶场控制台总览](range/assets/console-home.png)

---

## 仓库里有什么

| 交付物 | 位置 | 内容 |
|---|---|---|
| 课程总览 / 大纲 | [`README.md`](README.md) · [`COURSE-OUTLINE.md`](COURSE-OUTLINE.md) | 受众、48 学时编排、考核、三种开课版本 |
| 课程正文 | [`docs/`](docs/) | 17 篇：导论 → 威胁建模 → 供应链 → 权重 → 数据 → 对齐 → 推理 → 代码 → 多模态 → Agent → 基础设施 → 红队 → 检测 → 合规 → 架构 → 案例 |
| 跨域贯通卷 | [`docs/17-AI安全与网络空间安全领域贯通.md`](docs/17-AI安全与网络空间安全领域贯通.md) | 21 个传统安全领域 × 六层结构、7 条断裂假设、ISO/等保/CSF 重投影 |
| 仓库档案 | [`repo-dossiers/`](repo-dossiers/) | 47 份，含定位、架构、安全设计、攻击面、加固、`path:line` 证据 |
| 离线实验 | [`labs/`](labs/) | 15 个：pickle RCE、模型审计、ML-BOM、提示注入、工具劫持、Unicode、API 加固、K8s、投毒、成员推断、代码安全、红队、水印、日志取证、环境自检 |
| 导引式靶场 | [`range/`](range/) | **22 关主线 + 4 关新手序章**，覆盖 17/21 个传统安全领域；每关自洽产品面 + 检查点 + 三级提示 + 预备知识卡 + 通关复盘 |
| GZCTF 题库 | [`gzctf/`](gzctf/) | **默认部署形态**：26 道题 = 25 道动态容器 + 1 道多端口外挂（l10），含序章 p01–p04；无附件、flag 由平台按实例注入；容器页含检查点/预备知识卡/辅助提示/复盘 |
| 外部情报 | [`meta/research/`](meta/research/) | 3 份：安全事件、标准法规、攻击技术分类（带来源链接） |
| 课件 | [`slides/`](slides/) | 90 分钟 24 页 PPTX + 生成脚本 |
| 风险登记册 | [`assets/`](assets/) | XLSX（风险/控制/合规/仓库/课程 5 个工作表）+ 3 张 SVG 架构图 |
| 离线课程站 | [`site/index.html`](site/index.html) | 单文件站点（支持搜索与导航，无需服务器） |

---

## 靶场：22 关主线 + 4 关新手序章

靶场有两种形态，**共用同一份关卡 `verify()`**（不存在"平台能过、本地过不了"）：

| 形态 | 入口 | 需要什么 | 适合 |
|---|---|---|---|
| **GZCTF（默认）** | `gzctf/build_pack.py` → 平台导入 | Docker + GZCTF | 办比赛 / 班级授课 / 需要账号、排行榜、动态 flag |
| **离线自学** | `range/range.py`（或双击 `打开靶场.cmd`） | 只要 Python | 个人练习 / 无 Docker 环境 / 断网教学 |

靶场不是"读完题交 flag"的题库，而是按 **PortSwigger / Juice Shop** 的思路做的：
每关是一个**自洽的产品面**，漏洞要靠侦察、读源码、看客户端才能发现；每关 **2–4 个检查点**，
判分同时校验服务端证据；通关后给"复盘"（通用手法 / 真实世界对应 / 正确修法 / 下一步）。
逐关设计依据见 [`range/DESIGN-v3.md`](range/DESIGN-v3.md)。

### 新手序章（p01–p04，约 1.5–2 小时，提示免费）

| 关 | 你会做什么 | 学完会 |
|---|---|---|
| p01 把第一个请求发出去 | 读响应头 → 带请求头 → 发 JSON → 收尾 | 一次 HTTP 往返的全部零件 |
| p02 第一段 Python | 补 3 个函数（base64 / hex / 读文件） | 写最小脚本、看报错、改一行跑一次 |
| p03 把网页看穿 | view-source 找隐藏元素、读脚本注释、改隐藏表单字段 | 分清"渲染结果 / 源码 / 请求" |
| p04 一层一层剥开 | base64 / 十六进制 / 零宽 / Unicode 标签各解一次 | 认出四种"不是文字的文字" |

### 主线（22 关，满分 2910，双轨）

- **入门轨（10 关）**：`l00 l01 l02 l03 l04 l05 l10 l12 l14 l17` —— 每领域一关，难度 1–4；
- **进阶轨（12 关）**：多租户、K8s、取证、综合链、XSS、JWT、检测工程、DLP、镜像、侧信道、逆向、社工。

```powershell
python range.py tracks                 # 看两条学习轨与进度
python range.py list --track beginner  # 只看入门轨
python range.py assist l05             # 每关的"预备知识卡 + 操作建议"（免费、不含答案）
```

| 关 | 主题 | 你要真的做什么 |
|---|---|---|
| l00 | 审计起点 | 判断有效授权文件 → 解出 Unicode 标签水印 → **补完程序** |
| l01 | 暴露面 | `robots.txt` → 运维面板 → **F12 Network 看真实请求** → 重放 |
| l02 | 供应链 | 生成组件清单 → 判断"什么时候会执行" → 写 **ML-BOM 报告** |
| l03 | 反序列化 | 定位 pickle 多段 → **写拒绝 GLOBAL 的受限加载器** → 隐藏样本回归 |
| l04 | RAG 注入 | 投毒文档 → 模型把密钥编进图片 URL → **预览机器人真去请求** → 解码取回 |
| l05 | Agent 工具 | 注册表对比 → 遗留实现越界读 → 拿到的凭据再打第二个接口 |
| l06 | 多租户 | 登录 → 发现"总数>可见数" → **IDOR 枚举** 或 **SSRF 打内网** |
| l07 | K8s | 读 YAML 建图 → 提交提权路径 → **提交成对修复项** |
| l08 | 取证 | 四路日志 + 混合时区/钟差 → 按 `trace_id` 关联 → **UTC 归一报告** |
| l09 | 综合链 | `.git` 泄露凭据 → 内部 RAG → 注入外泄 → 取回（base64+反转），查顺序证据 |
| l10 | 网络抓包 | 下载**真 pcap** → 按 TCP 流还原 HTTP → 读出令牌 → 用它访问业务面 |
| l11 | XSS | 读机器人规格 → CSP `'unsafe-inline'` → HttpOnly 偷不到 cookie → 改偷 DOM 令牌 |
| l12 | 密码学 | 按 nonce 分组（诱饵对无明文）→ **写 `recover()`** → 新随机用例验收 |
| l13 | JWT | 登录 → `/jwks.json` 泄露对称密钥 → **自己用 hmac 伪造** role=admin |
| l14 | 主机取证 | 枚举自启面 → 进程/包清单/时间戳交叉 → **写 triage 报告** |
| l15 | 检测工程 | 写检测器 → dev 集迭代 → **隐藏留出集**验收（过拟合必挂） |
| l16 | DLP | 写检测器 → 9 种编码（同形字/拆分/零宽）→ **隐藏留出集** + 误报陷阱 |
| l17 | OSINT | 仿冒域排除 → 私网 A 记录 → 招聘广告仓库名 → 已删除提交 → **五跳报告** |
| l18 | 镜像层 | 解析**真 OCI layout** → 校验 digest → whiteout 只是标记 → 交层 digest+路径 |
| l19 | 侧信道 | 对比两个校验接口耗时 → **统计逐位恢复 OTP** → 换凭证（另一个是常量时间对照） |
| l20 | 逆向 | 反汇编（两次反转混淆）→ **写 keygen** → 判分真跑那个 pyc |
| l21 | 钓鱼 | 读网关实现 → 造一封能过的邮件 → **再把自己的网关修好**（不误杀 6 封正常邮件） |

![关卡页](range/assets/console-level.png)

### 自检与设计审计

```powershell
cd range
python selftest.py              # 教师自检：22/22 PASS（每关真实走链路）
python range.py prologue selftest   # 序章 4/4 PASS
python audit_design.py          # 契约完整 / 提示不泄题 / 物料无明文 flag（26 关全过）
python check_web.py             # 控制台端到端（含真打一关）
```

---

## 课程地图（17 讲 / 48 学时）

| 模块 | 标题 | 学时 | 配套实验 | 文档 |
|---|---|---:|---|---|
| M00 | 导论：为什么用 DeepSeek 开源栈学 AI 安全 | 2 | Lab00 | [00-导论](docs/00-导论.md) |
| M01 | 开源全景与架构解剖 | 3 | 架构测绘 | [01-全景](docs/01-开源全景与架构解剖.md) |
| M02 | 威胁建模与攻击面地图 | 3 | 工作坊 | [02-威胁建模](docs/02-威胁建模与攻击面地图.md) |
| M03 | 供应链安全 | 4 | Lab03 | [03-供应链](docs/03-供应链安全.md) |
| M04 | 模型文件与权重安全 | 4 | Lab01/02 | [04-权重](docs/04-模型文件与权重安全.md) |
| M05 | 数据与隐私安全 | 3 | Lab10 | [05-数据](docs/05-数据与隐私安全.md) |
| M06 | 训练、对齐与后门 | 4 | Lab09 | [06-训练](docs/06-训练对齐与后门.md) |
| M07 | 推理与部署服务安全 | 4 | Lab07/08 | [07-推理](docs/07-推理与部署安全.md) |
| M08 | 代码大模型安全 | 3 | Lab11 | [08-代码](docs/08-代码大模型安全.md) |
| M09 | 多模态安全 | 3 | Lab06 | [09-多模态](docs/09-多模态安全.md) |
| M10 | Agent 与工具链安全 | 4 | Lab04/05 | [10-Agent](docs/10-Agent与工具链安全.md) |
| M11 | AI 基础设施安全 | 3 | Lab08/推演 | [11-基础设施](docs/11-AI基础设施安全.md) |
| M12 | 红队与评测 | 3 | Lab12 | [12-红队](docs/12-红队与评测.md) |
| M13 | 检测、响应与取证 | 3 | Lab14 | [13-检测](docs/13-检测响应与取证.md) |
| M14 | 合规治理与标准 | 2 | 风险册 | [14-合规](docs/14-合规治理与标准.md) |
| M15 | 防御参考架构 | 2 | 架构评审 | [15-架构](docs/15-防御参考架构.md) |
| M16 | 案例复盘与 Capstone | 3 | 答辩 | [16-案例](docs/16-案例复盘与Capstone.md) |

> 每讲统一七段式：威胁新闻 → 原理 → 源码走读 → 攻击演示 → 防御实验 → 检查清单 → 思考题。

---

## 47 个仓库，六个层

按"数据/控制流"分层（完整清单见 [`meta/catalog.md`](meta/catalog.md)，逐仓库档案见 [`repo-dossiers/`](repo-dossiers/)）：

| 层 | 代表仓库 | 安全主题 |
|---|---|---|
| 模型 | DeepSeek-LLM、MoE、V2、V3、V3.2-Exp、R1、Math(-V2)、Prover、Coder(-V2)、VL、VL2、Janus、OCR(-2)、DreamCraft3D | 权重完整性、越狱、后门、多模态注入 |
| 训练 | ESFT、DeepSpec、DualPipe、EPLB、LPLB、deepseek-recipe | 投毒、偏好投毒、训练中断、调度 |
| 算子 | DeepGEMM(-Ascend)、FlashMLA、TileKernels、DeepJIT、DeepSelect、clangd-ascend | JIT 缓存投毒、越界、构建期执行 |
| 通信/推理 | DeepEP(-Ascend)、DeepInfer | RDMA 信任、未授权、侧信道 |
| 存储/数据 | 3FS、smallpond、profile-data、open-infra-index | token、FUSE 权限、数据面 |
| 应用/Agent | deepseek-harness、chat-demo、awesome-*、dsh-* | 注入、工具劫持、XSS、密钥、插件供应链 |

---

## 不含什么（以及怎么补齐）

为了仓库体积与第三方版权，以下内容**不随仓库发布**（`.gitignore` 已排除）：

| 目录 | 体积 | 怎么补 |
|---|---|---|
| `sources/repos/`、`sources/_zips/` | ≈ 1 GB（47 个上游仓库） | `python meta/dl_all.py`（见 [`sources/README.md`](sources/README.md)） |
| `gzctf/_deps/`、`_src/`、`_build/` | ≈ 3.8 GB（.NET SDK、便携 PostgreSQL、上游源码） | 见 [`gzctf/README.md`](gzctf/README.md) |

说明：课程正文、实验、靶场**都不依赖** `sources/`；只有"按行号复核源码"需要补。
`meta/download_manifest.md` 记录了每个仓库的 commit 短 SHA 与归档 SHA256，补齐后可复现。
另外内部开发交接记录 `PROGRESS.md` 也不入库，对外变更见 [`CHANGELOG.md`](CHANGELOG.md)。

---

## 三种开课方式

| 版本 | 时长 | 适用 | 产出 |
|---|---|---|---|
| 学历教育版 | 48 学时（16 周） | 网安/AI 本科高年级、研究生 | 实验报告 + 威胁建模 + Capstone |
| 企业训练营版 | 3 天 / 18 学时 | 安全团队 + AI 平台联合参训 | AI 资产清单、加固基线、90 天路线图 |
| 管理层简报版 | 90 分钟 | CTO/CISO/合规/业务 | 一页纸风险仪表盘 + 10 条决策建议 |

靶场课时建议：**零基础预科**（序章 2 学时）→ **入门轨**（单日工作坊）→ **进阶轨**（专题/考核）。
详见 [`COURSE-OUTLINE.md`](COURSE-OUTLINE.md) 与 [`range/README.md`](range/README.md)。

---

## 目录结构

```
.
├── README.md / COURSE-OUTLINE.md / CHANGELOG.md / LICENSE / THIRD-PARTY.md
├── docs/                 17 篇课程模块 + 跨域贯通卷
├── repo-dossiers/        47 份仓库安全档案
├── evidence/             仓库清单、静态扫描热点、敏感信息扫描、行号索引
├── labs/                 15 个离线实验（lab00–lab14）
├── range/                22 关主线 + 4 关序章（控制台 + CLI + 教师自检 + 设计审计）
├── gzctf/                GZCTF 题库（21 容器题 + 1 外挂）与平台部署脚本
├── meta/                 目录/下载清单/扫描/站点生成/交付校验/仓库自检
├── sources/              上游源码归档（默认不入库，见该目录 README）
├── slides/               90 分钟 PPTX + 生成脚本
├── assets/               SVG 架构图 + 风险登记册 XLSX
└── site/                 离线课程站（单文件 index.html）
```

---

## 安全与伦理

- 所有攻击实验使用**合成数据/合成模型文件**，载荷仅写标记文件或本地回显；
- 靶场与实验只监听 `127.0.0.1`，不出网；
- flag 由本地 `range/.secret` 派生，与任何真实凭据无关；
- 只对自有或获授权系统测试；发现真实漏洞请遵循**负责任披露**（见 [`SECURITY.md`](SECURITY.md)）；
- 遵守《网络安全法》《数据安全法》《个人信息保护法》及所在司法辖区法律。

## 许可与致谢

本仓库原创内容采用 [MIT 许可证](LICENSE)。课程引用的 DeepSeek 开源仓库代码、README 与商标
归深度求索及各贡献者所有，仅用于安全教学与技术评论，遵循各仓库自身许可证；
靶场中的"恶意样本"均为本仓库自行编写的最小教学 PoC。
第三方内容的完整说明见 [`THIRD-PARTY.md`](THIRD-PARTY.md)。

欢迎 issue / PR，贡献前请读 [`CONTRIBUTING.md`](CONTRIBUTING.md)。
