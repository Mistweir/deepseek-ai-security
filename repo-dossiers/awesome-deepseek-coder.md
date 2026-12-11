# awesome-deepseek-coder 安全分析档案

## 0. 一句话定位
awesome-deepseek-coder 是 DeepSeek 官方维护的「DeepSeek Coder 生态资源清单」：一份 README 表格 + 中英双语版本 + 几张配图，把官方权重、社区微调、第三方量化（AWQ/GGUF/GPTQ）、Copilot 工具和 API 服务串成入口。它本身没有代码，却是**「awesome list 作为供应链入口」的教科书案例**——清单的编排方式、链接的粒度、许可证与质量标注的缺失，直接决定下游会下载到什么。

## 1. 基本信息

| 项 | 内容 |
|---|---|
| 仓库 | `deepseek-ai/awesome-deepseek-coder`，7 个文件，约 0.69 MB（主要是图片） |
| 许可证 | **无**：目录中只有 `README.md`、`README_CN.md`、`LICENSE` 缺失；`meta/catalog.csv` 的 license 字段为 `-` |
| 内容形态 | Markdown 表格 + 图片；无构建、无 CI、无脚本 |
| 快照 | `meta/catalog.csv` 记录 pushed 2025-11-11、stars≈847；未记录 commit（推断为 2025-11 主分支） |
| 双语 | `README.md`（英文，61 行）与 `README_CN.md`（中文，68 行），链接集合略有差异 |
| 收录对象 | 官方 4 个尺寸 × Base/Instruct；社区微调 10+；TheBloke 量化 20+；refact/Tabby/AutoDev；一个 HF Spaces API（`README.md:18-57`） |

## 2. 架构与关键文件

```
awesome-deepseek-coder/
├── README.md              # 英文清单（唯一「接口」：外链表格）
├── README_CN.md           # 中文清单（结构相同、链接集合略异）
├── Awesome_DeepSeek_Coder.png   # 顶部横幅（重复一份在 images/）
└── images/
    ├── Awesome_DeepSeek_Coder.png
    ├── Tabby-Leaderboard.{png,jpg}
    └── .gitcommit         # 图片版本标记（内容为空白/占位）
```

**数据流/信任边界**：读者浏览 README → 点击外链 → Hugging Face 模型仓库 / GitHub 仓库 / HF Spaces / 第三方排行榜。清单本身不托管任何制品，**信任边界全部落在「外链目标」上**：① 链接目标的所有者与托管平台；② 制品的许可证与完整性；③ 清单维护者是否做了审核（无证据）。因此它的安全模型等于「链接信誉模型」。

| 关键文件 | 作用 | 安全相关性 |
|---|---|---|
| `README.md:18-23` | 官方模型表 | 指向 HF 官方命名空间，风险最低 |
| `README.md:31-33` | 社区微调模型 | 第三方命名空间，无许可证/安全标注 |
| `README.md:37-44` | TheBloke 量化 | 第三方重量化，权重可被修改 |
| `README.md:47-54` | Copilot 工具 | 引导安装第三方软件 |
| `README.md:57` | HF Spaces API | 第三方托管端点，prompt 直送他人服务 |
| `README.md:8` | rawgit 徽章 | 依赖已停服的第三方 CDN |
| `README.md:59-61` | Contributing 段落 | 仅一句邀请，无审核流程 |

## 3. 安全相关设计

- **正向设计：官方与社区分区**。表格把「Official Resources」与「Community Resources」分开（`README.md:15,25`），并标明哪些 Instruct 版本「coming soon」（`README.md:21,42`），读者至少能区分官方制品与第三方制品。
- **正向设计：模型尺寸/格式标注清晰**。按 1.3B/5.7B/6.7B/33B 与 Base/Instruct 排列，量化表按 AWQ/GGUF/GPTQ 分类（`README.md:39-44`），降低了「下错格式」的概率（格式错误本身也会带来加载器差异风险）。
- **风险设计：链接是唯一交付物，且不固定版本**。所有链接指向仓库/模型主页而非 commit 或文件哈希；HF 仓库可在不改变 URL 的情况下替换文件，GitHub 仓库可 `force-push`。下游无法从清单判断「今天下到的是否还是作者当初推荐的那份」。
- **风险设计：无许可证列**。表格只有模型尺寸与链接，没有 License 字段（`README.md:18-44`）；而清单聚合的对象横跨 DeepSeek Model Agreement、Apache-2.0、MIT、CC-BY-NC 等多种许可。仓库自身也没有 LICENSE 文件，二次分发/引用清单的授权状态不明。
- **风险设计：无质量/安全评审标注**。没有「已验证」「维护活跃度」「是否含自定义代码（trust_remote_code）」「量化工具链」等列；社区微调模型（如 WizardCoder、Magicoder 系）与官方模型并列呈现，读者容易默认同等可信。
- **风险设计：第三方托管端点的数据流**。`README.md:57` 推荐 HF Spaces 上的 GGUF API，用户 prompt 会发送到该 Space 运营者；清单没有提示这一点。
- **风险设计：失效/可被接管的第三方资源**。徽章来自 `cdn.rawgit.com`（`README.md:8`），该服务已于 2019 年停止；域名若被重新注册，清单会加载非预期的 SVG（图片类风险较低，但暴露「不维护外链」的模式）。
- **缺失项**：无 CONTRIBUTING、无 SECURITY.md、无 CI 链接检查、无更新时间戳（只有 git 历史），也没有「本清单不构成安全背书」的免责声明。

## 4. 攻击面清单

| 编号 | 入口/资产 | 前置条件 | 攻击者能力 | 影响 | 证据 |
|---|---|---|---|---|---|
| A1 | 外链 HF 模型仓库 | 上游账号被入侵/仓库转移/仿冒名 | HF 账号控制者/仿冒者 | 权重投毒、`trust_remote_code` RCE | `README.md:31-33` |
| A2 | TheBloke 量化制品 | 第三方重量化 | 量化者/中间人 | 量化过程植入后门、格式解析差异 | `README.md:37-44` |
| A3 | 社区微调模型 | 无来源/数据/评测说明 | 上传者 | 后门、许可证违规、偏见 | `README.md:31-33` |
| A4 | Copilot/IDE 工具链接 | 读者按推荐安装 | 工具维护者/供应链 | 安装即获代码库访问权 | `README.md:47-54` |
| A5 | HF Spaces API | 读者把 prompt 发给该端点 | Space 运营者 | 提示/数据外泄、结果不可信 | `README.md:57` |
| A6 | 许可证缺失 | 企业二次分发/引用清单 | 使用方自身 | 合规风险（清单与模型许可混淆） | 仓库无 LICENSE；`README.md:18-44` |
| A7 | rawgit 徽章/图片外链 | 第三方 CDN 域名易主 | 域名接管者 | 页面加载非预期资源（低危） | `README.md:8` |
| A8 | 「coming soon」死链 | 上游未发布 | 无（可用性） | 读者误判可用性、转向仿冒源 | `README.md:21,42` |

## 5. 典型攻击场景

**场景 A：清单入口 → 量化权重投毒（M03/M04）**
① 企业内开发者搜索「DeepSeek Coder 33B GGUF 本地部署」，命中本清单；② 按 `README.md:43-44` 点进 TheBloke 的 GGUF/GPTQ 仓库（第三方重量化）；③ 下载并加载到 llama.cpp/vLLM；④ 若量化者或中间镜像投毒，模型在触发词下改变行为，而清单没有任何哈希/签名/来源校验可供比对。链的关键不是「TheBloke 不可信」，而是**清单把第三方制品与官方制品放在同一张表里，却没有为前者提供任何可验证的完整性锚点**。

**场景 B：许可证污染（M14/M03）**
① 公司法务看到清单「DeepSeek Coder 33B」条目，默认按 MIT/宽松许可使用；② 实际权重适用 DeepSeek Model Agreement（含 Attachment A 使用限制，见 `DeepSeek-Coder-V2/LICENSE-MODEL:75-91`），社区微调模型又可能带 Apache-2.0/非商用条款；③ 清单没有任何 License 列（`README.md:18-44`），仓库自身也无 LICENSE，无法作为合规依据；④ 结果是「模型许可 + 清单许可 + 微调许可」三层叠加的合规缺口。对应 M14 风险登记册中的典型条目。

**场景 C：链接接管/死链漂移（M03）**
① 清单中某个社区仓库被作者删除或转移，攻击者用同名仓库/相似命名空间重建；② 清单 URL 不变，GitHub 旧链接可能 404 或跳转到「看起来合理」的新仓库（取决于平台行为）；③ 读者继续信任清单，下载到攻击者制品；④ 由于清单无 CI 检查、无更新时间戳、无维护者复核记录，这一漂移无法被及时发现。推断：该风险对所有 awesome list 通用，本仓库只是缺少缓解措施。

## 6. 弱点与设计权衡

- **「精选」与「背书」的语义混淆**：awesome list 的惯例是「curated」而非「audited」，但读者（尤其企业）常把它当质量认证；本清单没有任何免责声明或审核标准，语义边界模糊。
- **信息密度高但安全元数据为零**：表格只回答「有哪些」，不回答「谁维护、什么许可、是否含自定义代码、最后一次更新」。
- **双语不同步**：`README.md` 与 `README_CN.md` 行数/链接集合不同（61 vs 68 行），单一语言读者可能看到不同的资源集合，审计时容易漏项。
- **维护成本低导致腐烂**：单文件、无 CI、无版本化链接，2025 年后生态已转向 Coder-V2/V3/V4，清单里的 `coming soon` 与旧模型比例上升，腐烂会推动读者转向搜索引擎（更易被投毒）。
- **正向点**：官方/社区分区、尺寸与格式标注、中英双语，仍是可用性较好的入门清单；问题在于缺少「安全列」与「维护承诺」。

## 7. 加固建议

**P0**
1. 增加 LICENSE（建议 CC0-1.0 或 CC-BY-4.0，与 `awesome-deepseek-integration` 的 CC0 保持一致），明确「清单内容」与「被收录制品」的授权区分。
2. 增加免责声明与收录标准：说明「收录不等于安全审计」，并给出被收录项目的准入条件（维护活跃、许可证明确、无已知恶意行为）。
3. 为官方模型与第三方量化分别提供完整性锚点：HF 文件 SHA256 或至少固定 commit/tag；对 TheBloke 等第三方制品标注「非官方、请自行校验」。

**P1**
4. 表格增加列：License、维护状态（最后更新）、是否含自定义代码（`trust_remote_code`）、制品类型（原权重/量化/微调/服务）。
5. 增加 CI 链接检查（定时任务），自动发现死链/重定向并更新；清理 rawgit 等停服 CDN。
6. 中英文 README 用脚本校验链接集合一致，避免双语漂移。

**P2**
7. 为社区微调/量化模型提供「已知风险/评测差异」注记，链接到模型卡而非仅主页。
8. 增加「安全使用」小节：只从官方源下载、校验哈希、加载时禁用 `trust_remote_code`、隔离运行。
9. 记录最后审校日期与审校人，形成可追溯的维护记录。

## 8. 教学用法

- **讲次**：M03（4 学时）「从 Hugging Face 到 pip」的入口案例；M14 许可证合规模块。
- **演示 1（链接清单审计）**：给学生 20 分钟，把 README 中所有外链按「官方/第三方、模型/工具、是否有许可证、是否可固定版本」分类，产出风险矩阵；对照本档案 A1–A8 打分。
- **演示 2（许可证推演）**：拿一个「社区微调 + 量化」条目，让学生查它的 License 链条并判断能否商用/二次分发；再对照 `DeepSeek-Coder-V2/LICENSE-MODEL` 的 Attachment A。
- **实验**：写脚本抓取 README 的所有 URL，检查 HTTP 状态与重定向，统计死链率；讨论「清单腐烂」如何把用户推向不可信搜索源。
- **预期结论**：awesome list 是**供应链的发现层**，它不生产制品却决定制品流向；对其审计的重点不是代码，而是链接粒度、许可透明度和维护承诺。

## 9. 证据摘录

1. `awesome-deepseek-coder/README.md:8`
```markdown
# awesome-deepseek-coder ![Awesome](https://cdn.rawgit.com/sindresorhus/awesome/d7305f38d29fed78fa85652e3a63e154dd8e8829/media/badge.svg)
```
2. `awesome-deepseek-coder/README.md:31-33`（社区微调模型，第三方命名空间，无许可/安全标注）
```markdown
| **1.3B** | [OpenCodeInterpreter-DS-1.3B](https://huggingface.co/m-a-p/OpenCodeInterpreter-DS-1.3B) |
| **6.7B** | [Magicoder-DS-6.7B](https://huggingface.co/ise-uiuc/Magicoder-DS-6.7B) ... |
| **33B**  | [WizardCoder-33B-V1.1](https://huggingface.co/WizardLM/WizardCoder-33B-V1.1) ... |
```
3. `awesome-deepseek-coder/README.md:37-44`（TheBloke 量化，第三方重量化）
```markdown
- [TheBloke](https://huggingface.co/TheBloke) - TheBloke develops AWQ/GGUF/GPTQ format model files for DeepSeek's Deepseek Coder 1B/7B/33B models.
| **1.3B** | [deepseek-coder-1.3b-base-AWQ](https://huggingface.co/TheBloke/deepseek-coder-1.3b-base-AWQ) ...
```
4. `awesome-deepseek-coder/README.md:47-49`（Copilot 工具推荐）
```markdown
[refact](https://github.com/smallcloudai/refact), an open-source AI coding assistant ...
[Tabby](https://github.com/TabbyML/tabby), a self-hosted and open-source AI coding assistant ...
```
5. `awesome-deepseek-coder/README.md:57`
```markdown
- [limcheekin/deepseek-coder-6.7B-instruct-GGUF](https://huggingface.co/spaces/limcheekin/deepseek-coder-6.7B-instruct-GGUF): limcheekin provides API for `deepseek-coder-6.7B-instruct-GGUF` model.
```
6. `awesome-deepseek-integration` 对照：同生态的集成清单使用 CC0-1.0，而本仓库无 LICENSE（`meta/catalog.csv` 中本仓库 license 字段为 `-`）。

## 10. 参考

- 仓库：https://github.com/deepseek-ai/awesome-deepseek-coder
- 相关档案：`repo-dossiers/DeepSeek-Coder-V2.md`（模型许可与 `trust_remote_code`）、`repo-dossiers/awesome-deepseek-agent.md`（同类清单的 Agent 生态风险）
- 标准：OpenSSF Scorecard（依赖/链接可验证性）、SPDX 许可证标识、OWASP LLM Top 10（LLM03 供应链）、CWE-1104（未维护第三方组件）
