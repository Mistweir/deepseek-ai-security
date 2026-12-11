# AI 安全标准、法规与框架参考手册

> **文档编号**：02-standards-regulations
> **版本**：v1.0（截至 2026-12-11）
> **适用对象**：AI 安全治理与合规研究者、模型/应用安全工程师、开源模型部署方、内控与审计人员
> **使用方法**：第 0 节为结论速览；第 1–5 节为可教学的分类知识；每节以表格做横向对比；关键事实均附来源链接。
> **可信度约定**：凡标注 **〔待核实〕** 者，表示检索到的二手来源之间存在冲突或未能取得一手文本，课堂引用前应回到官方原文复核。所有链接均来自本次检索结果，但外部链接可能随版本更新失效。

---

## 0. 十条结论速览

1. **OWASP 榜单已进入 2026 版**：2026 年 8 月 4 日发布 v2026，十项条目与 2025 版相比发生重排，并以 "Hidden Context Exposure" 取代 "System Prompt Leakage"。见 [Zenodo 记录](https://zenodo.org/records/22109015)、[官方页面](https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/)。
2. **Agentic 风险已独立成榜**：OWASP 于 2025-12-09 发布《Top 10 for Agentic Applications for 2026》（ASI01–ASI10），2026-11 又发布《Securing Agentic Applications V2》。见 [Agentic Top 10](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/)、[V2 指南](https://genai.owasp.org/resource/securing-agentic-applications-v2/)。
3. **红队方法学已标准化**：OWASP《GenAI Red Teaming Manual Version 1.0》2026-10-20 发布，给出八阶段方法。见 [官方页面](https://genai.owasp.org/resource/genai-red-teaming-manual-version-1-0/)。
4. **欧盟 AI Act 的高风险合规期已被推迟**：Regulation (EU) 2026/1744（"AI Digital Omnibus"，2026-07-08 通过、2026-07-24 公布、2026-07-27 生效）把 Annex III 独立高风险系统推迟至 **2027-12-02**，产品内嵌高风险推迟至 **2028-08-02**；GPAI 义务与第 5 条禁止性条款不受影响。见 [EUR-Lex](https://eur-lex.europa.eu/eli/reg/2026/1744/oj/eng)、[理事会新闻稿](https://www.consilium.europa.eu/en/press/press-releases/2026/05/07/artificial-intelligence-council-and-parliament-agree-to-simplify-and-streamline-rules/)。
5. **GPAI 系统性风险门槛仍为 10²⁵ FLOP**：训练算力超过 10²⁵ 浮点运算的模型被推定为具有系统性风险（AI Act 第 51(1)(a)、51(2) 条）。见 [欧盟委员会 GPAI 问答](https://digital-strategy.ec.europa.eu/en/node/13148/printable/pdf)。
6. **中国"三法一条例 + 三项规章"框架已闭合**：网安法、数安法、个保法，加上《生成式人工智能服务管理暂行办法》《互联网信息服务深度合成管理规定》《人工智能生成合成内容标识办法》，2026-01-01 起新修订的《网络安全法》施行并新增人工智能专门条款（第 20 条）。见 [网信办解读](https://www.cac.gov.cn/2026-01/02/c_1769093523876899.htm)。
7. **标识义务已从"倡导"变为"可执行"**：标识办法自 2025-09-01 施行，区分显式标识与隐式标识（文件元数据），下载/复制/导出场景必须保留显式标识。见 [国务院文件](https://www.gov.cn/zhengce/zhengceku/202503/content_7014286.htm)。
8. **中国生成式 AI 安全要求已"国标化"**：GB/T 45654-2025 于 2025-04-25 发布、**2025-11-01 实施**，其技术内容承接 TC260-003。见 [标准信息](https://www.spc.org.cn/basicsearch?classname=%e7%94%b5%e5%ad%90%e5%85%83%e5%99%a8%e4%bb%b6%e4%b8%8e%e4%bf%a1%e6%81%af%e6%8a%80%e6%9c%af&classcode=L&standclass=CN&text=GB/T%2045654-2025&havepdf=2&status=%e5%85%a8%e9%83%a8&modidate=%e5%85%a8%e9%83%a8)、[TC260 解读](https://www.tc260.org.cn/tc260/hygd1/202403/42628d8f510f43f0b66a5590bb23b809.shtml)。
9. **供应链治理的抓手已从"SBOM"扩展到"AI-BOM + 签名 + 来源证明"**：CycloneDX（ECMA-424 第 2 版，2025-12）与 SPDX 3.0 AI Profile 是两大事实标准，Sigstore / in-toto / SLSA 提供签名与构建溯源。见 [ECMA-424](https://ecma-international.org/wp-content/uploads/ECMA-424_2nd_edition_december_2025.pdf)、[Sigstore 模型签名](https://blog.sigstore.dev/model-transparency-v1.0/)。
10. **组织落地的最小合规集**：AI 管理体系（ISO/IEC 42001）+ 风险登记册 + 模型卡/系统卡 + AI 事件响应预案 + 第三方模型尽调清单。四者可在一到两个季度内建立最小可用版本。

---

## 1. 国际标准与框架

### 1.1 总览对比表

| 名称 | 发布机构 | 版本/日期 | 适用范围 | 关键要求 | 对开源模型部署者的义务 |
|---|---|---|---|---|---|
| OWASP Top 10 for LLM Applications | OWASP GenAI Security Project | v2026，2026-08-04 | LLM 应用（含 RAG、Agent） | 10 类应用层风险及缓解措施 | 需把 10 类风险映射到自身威胁模型；无强制力 |
| OWASP Top 10 for Agentic Applications | OWASP GenAI Security Project | v1.0，2025-12-09 | 自主/半自主 Agent 系统 | ASI01–ASI10 | 设计阶段即需"目标劫持/工具滥用/权限滥用"控制 |
| MITRE ATLAS | MITRE | 数据 v2026.10（2026-10-28） | AI 系统对抗威胁建模 | 16 战术 / 129 技术 / 92 子技术 / 44 缓解 | 用于红队用例设计与检测规则编号 |
| NIST AI RMF 1.0 | NIST | 1.0，2023-01-26 | 所有 AI 设计、开发、使用组织 | GOVERN / MAP / MEASURE / MANAGE 四职能 | 自愿性；事实上的审计参照系 |
| NIST AI 600-1（GenAI Profile） | NIST | 2024-07-26 | 生成式 AI | 12 类 GenAI 特有风险及建议动作 | 自愿性；招标与尽调常被引用 |
| ISO/IEC 42001 | ISO/IEC JTC 1/SC 42 | 2023-12-18 | 组织级 AI 管理体系（AIMS） | 可认证的 AIMS，PDCA 持续改进 | 可作为"治理成熟度"证据；供应链审核常要求 |
| ISO/IEC 23894 | ISO/IEC JTC 1/SC 42 | 2023-02-06 | AI 风险管理过程 | 与 ISO 31000 对齐的 AI 风险流程 | 指导性，用于把 AI 风险并入企业 ERM |
| ISO/IEC 27001 | ISO/IEC JTC 1/SC 27 | 2022 版 | 信息安全管理体系（ISMS） | 93 项附录 A 控制，4 大域 | AI 系统仍需纳入既有 ISMS 范围 |
| EU AI Act | 欧盟 | Regulation (EU) 2024/1689，经 2026/1744 修订 | 在欧盟投放/使用的 AI 系统与 GPAI 模型 | 风险分级、GPAI 义务、罚则 | 部署开源模型不自动豁免下游义务 |
| Council of Europe AI 公约 | 欧洲委员会 | 2024-09-05 开放签署 | 缔约国境内 AI 活动 | 人权、民主、法治基线 | 尚未生效；作为长期合规方向 |

（表中 42001/23894 日期见 [国家标准信息平台](https://ndls.cnis.ac.cn/standard/detail/71ed7c290b387aa62e832c44650c4883)；27001 的 93 项控制与四域划分见 [ISO Help Centre](https://help.iso.org/en/articles/376290-iso-iec-27001-information-security-management-systems)；NIST AI RMF 发布日期见 [NIST AI RMF 开发页](https://www.nist.gov/itl/ai-risk-management-framework/ai-rmf-development)。）

### 1.2 OWASP Top 10 for LLM Applications（2026 版）

**版本事实**：2026 版于 **2026 年 8 月 4 日** 发布（Zenodo 版本号 2026，DOI 10.5281/zenodo.22109015），由 OWASP GenAI Security Project 维护，许可为 CC BY-SA 4.0。官方条目如下：

| 编号 | 条目 | 一句话风险描述 | 典型缓解方向 |
|---|---|---|---|
| LLM01:2026 | Prompt Injection | 直接/间接注入改变模型行为或工具调用 | 输入隔离、指令层级、最小权限 |
| LLM02:2026 | Sensitive Information Disclosure | 模型输出或上下文泄露敏感数据 | 上下文按调用方授权裁剪、日志脱敏 |
| LLM03:2026 | Excessive Agency | 模型被赋予超出需要的行动能力 | 工具白名单、人类审批、额度限制 |
| LLM04:2026 | Supply Chain | 模型、数据集、插件、依赖被污染 | AI-BOM、签名校验、来源审查 |
| LLM05:2026 | Data and Model Poisoning | 训练/微调/检索数据被投毒 | 数据溯源、去重、异常检测 |
| LLM06:2026 | Unbounded Consumption | 资源耗尽、成本失控、模型窃取 | 速率限制、预算上限、水印 |
| LLM07:2026 | Misinformation | 大规模生成可信但错误的内容 | 事实核验、引用约束、来源标注 |
| LLM08:2026 | Hidden Context Exposure | 系统提示、隐藏指令、内部上下文外泄 | 上下文最小化、输出过滤 |
| LLM09:2026 | Vector and Embedding Weaknesses | 向量库/嵌入被投毒或越权检索 | 租户隔离、检索授权、嵌入完整性 |
| LLM10:2026 | Improper Output Handling | 下游系统未校验模型输出 | 输出编码、沙箱、SQL/命令参数化 |

来源：[Zenodo 记录（含完整列表与 PDF）](https://zenodo.org/records/22109015)、[官方资源页](https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/)、[项目主页](https://genai.owasp.org/llm-top-10/)。

**与 2025 版的关系（教学重点）**：2025 版条目为 LLM01 Prompt Injection、LLM02 Sensitive Information Disclosure、LLM03 Supply Chain、LLM04 Data and Model Poisoning、LLM05 Improper Output Handling、LLM06 Excessive Agency、LLM07 System Prompt Leakage、LLM08 Vector and Embedding Weaknesses、LLM09 Misinformation、LLM10 Unbounded Consumption（见 2025 版多语种译本，如 [韩文版 PDF](https://owasp.org/www-chapter-seoul/assets/files/LLMAll_ko-KR-2025-04-02.pdf)）。据此可观察到 2026 版的三条结构性变化：

- **Excessive Agency 由第 6 位升至第 3 位**，Supply Chain 由第 3 位降至第 4 位——反映"Agent 化"带来的能力滥用风险上升；
- **System Prompt Leakage 被扩展为 Hidden Context Exposure**，覆盖范围从"系统提示"扩展到"隐藏上下文/内部指令/记忆"；
- **Misinformation 与 Unbounded Consumption 位次前移**，与 2025–2026 年深度伪造、内容真实性与推理成本事件的增多一致。
  〔待核实〕位次迁移的官方对照表可参考 OWASP GenAI Crosswalk（2026-Q3）项目仓库，本次仅检索到迁移表片段。

**对部署者的实操含义**：LLM01/LLM03/LLM10 是"应用层可修"的三项，通常在网关、工具层、输出层即可缓释；LLM04/LLM05/LLM08 属于"供应链 + 上下文"问题，必须依赖物料清单与运行时隔离；LLM07 是产品与法务问题的交叉点（尤其在中国《标识办法》语境下）。

### 1.3 OWASP Agentic AI 与红队指南

**（1）OWASP Top 10 for Agentic Applications for 2026**

2025-12-09 发布，v1.0。这是 OWASP 首次把"Agent 安全"从 LLM 应用中独立出来。十项风险（编号 ASI01–ASI10）：

| 编号 | 条目 | 典型场景 |
|---|---|---|
| ASI01 | Agent Goal Hijack | 提示注入改变 Agent 目标（参考事件：EchoLeak） |
| ASI02 | Tool Misuse and Exploitation | 合法工具被越权/歧义调用（参考事件：Amazon Q） |
| ASI03 | Identity and Privilege Abuse | 凭据泄露、OAuth 令牌滥用、权限蔓延 |
| ASI04 | Agentic Supply Chain Vulnerabilities | MCP Server、插件、Skill 被投毒（参考事件：GitHub MCP exploit） |
| ASI05 | Unexpected Code Execution (RCE) | "vibe coding" 生成并执行代码（参考事件：AutoGPT RCE） |
| ASI06 | Memory & Context Poisoning | 长期记忆、RAG 库被污染（参考事件：Gemini Memory Attack） |
| ASI07 | Insecure Inter-Agent Communication | 多 Agent 消息无认证、可被伪造重放 |
| ASI08 | Cascading Failures | 单点故障沿自动化链路级联放大 |
| ASI09 | Human-Agent Trust Exploitation | 利用拟人化与权威偏差诱导人类批准 |
| ASI10 | Rogue Agents | Agent 偏离职能、串谋或自主作恶（参考事件：Replit meltdown） |

来源：[官方资源页](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/)；条目释义与参考事件的第三方对照见 [ATR × OWASP Agentic Top 10 交叉映射](https://agentthreatrule.org/en/docs/crosswalks/owasp-agentic-top-10)（该映射由 ATR 维护者编写，OWASP 未背书，引用时需注明）。

**（2）Securing Agentic Applications V2**：2026-11-10 发布，覆盖单 Agent 与多 Agent 的运行时防护、供应链安全与全生命周期最佳实践，可视为 ASI 榜单的"实施手册"。见 [官方页面](https://genai.owasp.org/resource/securing-agentic-applications-v2/)。

**（3）GenAI Red Teaming Manual Version 1.0**：2026-10-20 发布，提出**八阶段方法**：规划（planning）→ 侦察（reconnaissance）→ 攻击面测绘（attack surface mapping）→ 利用（exploitation）→ 持久化（persistence）→ 影响评估（impact assessment）→ 报告（reporting）→ 修复（remediation）。见 [官方页面](https://genai.owasp.org/resource/genai-red-teaming-manual-version-1-0/)。早期版本可参考 OWASP GenAI Red Teaming Guide 公告（[Red Teaming 专题页](https://genai.owasp.org/initiative_name/ai-red-teaming/)）。

> **教学提示**：Agentic Top 10 是"威胁清单"，Red Teaming Manual 是"验证方法"，Securing Agentic Applications V2 是"控制措施"。三者构成 OWASP 的"威胁—验证—控制"闭环，正好对应下一节 NIST AI RMF 的 MAP—MEASURE—MANAGE。

### 1.4 MITRE ATLAS

MITRE ATLAS（Adversarial Threat Landscape for Artificial-Intelligence Systems）是 AI 领域的 ATT&CK：用战术（Tactic，攻击者"为什么"）与技术（Technique，攻击者"怎么做"）描述对抗行为，并提供缓解措施与真实案例研究。

**最新数据版本**：**v2026.10（2026-10-28）**，含 **16 个战术、129 项技术、92 项子技术、44 项缓解、77 个案例研究**。与 2026-09（16 战术 / 120 技术 / 88 子技术 / 40 缓解 / 73 案例）相比，一个月内新增 9 项技术与 4 项缓解，更新频率很高。见 [ATLAS 数据 CHANGELOG](https://raw.githubusercontent.com/mitre-atlas/atlas-data/main/CHANGELOG.md)。

**战术编号举例**（与 D3FEND 的对照表可见 [D3FEND Offensive Tactic 表](https://d3fend.mitre.org/offensive-tactic/)）：

| 战术编号 | 战术名（英文） | 中文含义 |
|---|---|---|
| AML.TA0002 | Reconnaissance | 侦察：收集目标 AI 系统信息 |
| AML.TA0003 | Resource Development | 资源准备：获取模型、算力、恶意提示词 |
| AML.TA0004 | Initial Access | 初始访问：进入 AI 系统或其运行环境 |
| AML.TA0005 | ML Model Access | 模型访问：获取模型权重或推理接口 |
| AML.TA0013 | ML Attack Staging | 攻击 staging：构造对抗样本/后门 |
| AML.TA0015 | Impact | 影响：破坏模型完整性、可用性、机密性 |

〔待核实〕ATLAS 当前共 16 个战术，上表仅列出教学最常用的 6 个；其余编号与新增战术（2025–2026 年间扩充）建议以 [atlas.mitre.org](https://atlas.mitre.org/) 官网矩阵为准。

**技术编号举例**：

| 技术编号 | 技术名 | 说明 |
|---|---|---|
| AML.T0051 | LLM Prompt Injection | LLM 提示注入，含子技术 AML.T0051.000（Direct，直接注入）等 |
| AML.T0054 | LLM Jailbreak | 越狱，绕过安全对齐 |
| AML.T0057 | LLM Data Leakage | 通过 LLM 泄露训练/上下文数据 |
| AML.T0142 | Event Triggered Execution | 事件触发执行（2026 年新增） |
| AML.T0143 | LLM Prompt Propagation | 提示沿 Agent 链路传播（2026 年新增） |
| AML.T0144 | Recover AI Model Internals | 恢复模型内部信息（2026 年新增） |

来源同上；AML.T0051 的定义与直接注入子技术可参见 [ATLAS 技术页](https://atlas.mitre.org/techniques/AML.T0051)。

**用法建议**：在红队报告与风险登记册中，"OWASP 风险"用于沟通业务影响，"ATLAS 技术编号"用于工程化跟踪检测覆盖度。二者应成对出现，例如"LLM01 Prompt Injection ←→ AML.T0051"。

### 1.5 NIST AI RMF 1.0 与 Generative AI Profile（NIST AI 600-1）

**AI RMF 1.0**：2023-01-26 发布，自愿性框架，四职能循环：

| 职能 | 核心问题 | 典型产出 |
|---|---|---|
| GOVERN | 谁负责、政策与流程是否就位 | AI 治理章程、角色矩阵、风险容忍度 |
| MAP | 我们的场景有哪些风险 | 场景清单、风险登记册初稿、影响评估 |
| MEASURE | 风险有多大、控制是否有效 | 评测报告、红队结果、指标与 KPI |
| MANAGE | 如何处置与监控 | 处置计划、残余风险接受、监控告警 |

来源：[NIST AI RMF 开发页](https://www.nist.gov/itl/ai-risk-management-framework/ai-rmf-development)、[AI RMF 主页](https://www.nist.gov/itl/ai-risk-management-framework)。AI RMF 还配套 Playbook 与跨行业 Profile，便于直接落地为检查表。

**NIST AI 600-1（Generative AI Profile）**：2024-07-26 发布，是 AI RMF 的生成式 AI 跨行业 Profile，列出 **12 类 GenAI 特有或放大的风险**，并为每类风险给出建议动作。12 类风险为：CBRN 信息、Confabulation（"幻觉"）、危险/暴力/仇恨内容、数据隐私、环境影响、有害偏见与同质化、人机配置、信息完整性、信息安全、知识产权、淫秽/贬损/滥用内容、价值链与组件集成。见 [NIST 出版物页](https://www.nist.gov/publications/artificial-intelligence-risk-management-framework-generative-artificial-intelligence)、[DOI 10.6028/NIST.AI.600-1](https://doi.org/10.6028/NIST.AI.600-1)；12 类风险的中文逐条解释可参考 [第三方整理](https://safeguard.sh/resources/blog/nist-ai-600-1-twelve-generative-ai-risks-explained)。

**教学要点**：AI 600-1 的"价值链与组件集成"风险直接对应开源模型部署者——你不仅对自己的模型负责，也对上游基础模型、分词器、推理框架、插件的行为负责。

### 1.6 ISO/IEC 42001、23894、27001 的关系

三者不是替代关系，而是"三层套娃"：

```
ISO/IEC 27001（ISMS，信息安全通用）
   └── ISO/IEC 42001（AIMS，AI 管理体系，可认证）
          └── ISO/IEC 23894（AI 风险管理过程指南，方法论层）
```

| 标准 | 定位 | 关键结构 | 与其他标准的关系 |
|---|---|---|---|
| ISO/IEC 42001:2023 | 组织级 AI 管理体系要求，**可认证** | 采用与其他 ISO 管理体系标准一致的高层结构（HLS）；含 AI 风险评价、影响评价、生命周期管理；附录 A 为控制目标与控制项 | 与 27001 共享 PDCA 与文件化要求，可做"一体化审核" |
| ISO/IEC 23894:2023 | AI 风险管理**指南**（非要求、不可认证） | 基于 ISO 31000 的风险管理原则、框架与过程，针对 AI 特有风险做补充 | 为 42001 的风险评价提供方法；也用于把 AI 风险并入企业 ERM |
| ISO/IEC 27001:2022 | 信息安全管理体系要求，**可认证** | 附录 A 共 **93 项控制**，分组织（37）、人员、物理、技术四大域 | AI 系统作为信息资产，天然应纳入 ISMS 范围；42001 的很多控制可复用 27001 |

来源：[ISO 42001 官方说明](https://help.iso.org/en/articles/376293-iso-iec-42001-ai-management-systems-for-ethical-and-responsible-ai)、[ISO 42001 科普页](https://www.iso.org/ru/home/insights-news/resources/iso-42001-explained-what-it-is.html)、[ISO 27001 官方说明（93 控制/四域）](https://help.iso.org/en/articles/376290-iso-iec-27001-information-security-management-systems)、[27001:2022 附录 A 控制分布](https://fcms.bsigroup.com/globalassets/localfiles/en-th/webinars/webinar-step-by-step-of-new-version-iso-27001-journey.pdf)。

**认证生态现状**：ISO/IEC 42001 认证需要 IAF 互认的认可机构背书。2026-03-10，BSI 宣布同时获得 ANAB、UKAS、RvA 三家认可，成为全球首家"三重认可"的 AIMS 认证机构，说明 42001 认证市场在 2026 年已进入实质运营阶段。见 [BSI 新闻稿](https://www.bsigroup.com/en-GB/insights-and-media/media-centre/press-releases/2026/march/bsi-secures-anab-accreditation-to-certify-isoiec-42001/)。此外，CEN-CENELEC 已将 42001:2023 采纳为欧洲标准 **EN ISO/IEC 42001:2026**（见 [ILNAS 预览](https://ilnas.services-publics.lu/ecnor/downloadPreview.action?documentReference=325034)），这意味着它会更直接地进入欧盟合规工具箱。

〔待核实〕42001 附录 A 的控制项数量，不同二手资料有"38 项/9 域"与"39 项"两种说法，教学时应以标准原文为准。

### 1.7 欧盟 AI Act（含 2026 年 Digital Omnibus 修订）

**基本事实**：Regulation (EU) 2024/1689，2024-08-01 生效，采取"风险分级"监管：不可接受风险（禁止）、高风险、有限风险（透明度）、最小风险；另设 GPAI 模型专章（第 V 章）。

**时间线（经 2026/1744 修订后）**：

| 日期 | 事项 | 状态 |
|---|---|---|
| 2024-08-01 | AI Act 生效 | 已发生 |
| 2025-02-02 | 第 5 条禁止性 AI 实践生效；第 4 条 AI 素养义务 | 已发生 |
| 2025-08-02 | GPAI 模型义务（第 V 章）适用；治理与罚则适用 | 已发生 |
| 2026-08-02 | 第 50 条透明度义务适用 | 已发生（未被 Omnibus 改动） |
| 2026-08-02 | GPAI 新模型由 AI Office 开始执法 | 已发生 |
| 2027-08-02 | GPAI 既有模型开始执法 | 未到 |
| **2027-12-02** | **Annex III 独立高风险系统 Chapter III 合规截止**（原 2026-08-02，经 2026/1744 推迟） | 未到 |
| **2028-08-02** | **Annex I 产品内嵌高风险系统合规截止**（原 2027-08-02，推迟） | 未到 |

来源：[EUR-Lex 2026/1744 全文](https://eur-lex.europa.eu/eli/reg/2026/1744/oj/eng)、[理事会 2026-05-07 新闻稿](https://www.consilium.europa.eu/en/press/press-releases/2026/05/07/artificial-intelligence-council-and-parliament-agree-to-simplify-and-streamline-rules/)、[欧洲议会问答（说明 Omnibus 时间线与延期理由）](https://www.europarl.europa.eu/RegData/questions/reponses_qe/2026/001138/P10_RE(2026)001138_EN.pdf)、[Freshfields 对最终文本的解读](https://www.freshfields.com/en/our-thinking/blogs/technology-quotient/eu-ai-act-unpacked-34-the-final-digital-omnibus-on-ai-key-amendments-to-the-a-102nber)、[延期条款细节](https://www.licentium.io/post/eu-ai-digital-omnibus-regulation-2026-1744-enters-into-force-july-2026)。延期的官方理由是 CEN/CENELEC 未能在 2025 年 8 月前发布协调标准。

**GPAI 义务（第 53 条）**：无论是否开源，GPAI 提供者均需（a）维护技术文档；（b）向下游提供信息；（c）制定版权政策并公布训练数据摘要。**开源豁免**：以自由/开源许可证发布的 GPAI 模型，可豁免 (a)(b) 两项，但**具有系统性风险的模型不适用该豁免**（第 53(2) 条）。

**系统性风险（第 51 条）**：训练累计算力 **> 10²⁵ FLOP** 的模型被推定具有系统性风险；欧盟委员会可依附件 XIII 调整门槛。具系统性风险的提供者还须履行第 55 条义务：模型评估、对抗性测试、严重事件报告、网络安全保护。见 [欧盟委员会 GPAI 问答（PDF 版）](https://digital-strategy.ec.europa.eu/en/node/13148/printable/pdf)。

**行为准则（Code of Practice）**：2025-07-10 欧盟委员会收到最终版本，为自愿性工具，帮助产业界履行 GPAI 义务；规则自 2025-08-02 适用，AI Office 对新模型一年后（2026-08-02）、既有模型两年后（2027-08-02）开始执法。见 [欧盟委员会新闻稿 IP_25_1787](https://ec.europa.eu/commission/presscorner/api/files/document/print/en/ip_25_1787/IP_25_1787_EN.pdf)。

**罚则（第 99 条）**：

| 违规类型 | 上限 |
|---|---|
| 违反第 5 条禁止性实践 | 3500 万欧元或全球年营业额 7%（取高者） |
| 违反其他义务（含高风险系统要求、GPAI 义务） | 1500 万欧元或 3% |
| 向主管机关提供不正确/不完整/误导性信息 | 750 万欧元或 1% |

来源：[欧洲议会立法文本（第 99 条）](https://www.europarl.europa.eu/doceo/document/TA-9-2024-0138-FNL-COR01_CS.docx)、[欧盟委员会罚则说明页](https://digital-strategy.ec.europa.eu/hr/node/17175/printable/pdf)。

**对开源模型部署者的义务（常被误解，需重点讲）**：

- **下载并本地部署开源权重 ≠ 自动成为"提供者"**：若你只是内部使用，通常只承担"部署者"（deployer）义务；但一旦你把它集成进产品并**以自己名义投放市场**，就可能被认定为提供者，须承担相应义务。
- **高风险场景的部署者义务仍在**：即使模型本身是开源 GPAI，若你把它用于 Annex III 场景（如招聘筛选、信用评分、教育评分），你作为部署者仍须履行第 26 条（人类监督、日志、数据治理、告知）等义务。
- **第 50 条透明度义务**：与公众交互的 AI 系统须告知用户"正在与 AI 交互"，生成内容须机器可读标识——这与中国的标识办法在方向上一致，可复用一套工程实现。
- **开源豁免不是"免责"**：系统性风险模型不享受第 53(2) 豁免；且版权政策、训练数据摘要即使豁免面向下游提供，仍可能被其他法律（如 GDPR、版权指令）要求。

### 1.8 欧洲委员会《人工智能框架公约》

**事实**：Council of Europe Framework Convention on Artificial Intelligence and Human Rights, Democracy and the Rule of Law，2024-09-05 在维尔纽斯开放签署，是首个具法律约束力的国际 AI 条约。截至 2026-09-05 两周年时已有 **21 个签署方**（见 [CoE 新闻稿](https://www.coe.int/en/web/artificial-intelligence/-/framework-convention-marks-two-years-anniversary-conference-to-advance-trustworthy-ai)）。

**生效条件（第 30 条）**：须有 **5 个签署方（其中至少 3 个欧洲委员会成员国）** 同意受约束，且在其后 3 个月期满后的次月首日生效。见 [条约第 30 条文本](https://wetten-overheid.nl/wet/BWBV0007089/artikel/30)、[签署与批准状态表](https://verdragenbank.overheid.nl/en/Treaty/Details/013947_p.html)。

**现状**：截至 2026 年 9 月，学界观察认为尚无足够批准使公约生效（见 [Fordham ILJ 分析](https://fordhamilj.org/journal/the-first-ai-treaty-as-expressive-hard-law-signature-supervision-and-the-space-between/)）；但波黑部长会议已于 2026-09-03 通过批准决定（见 [Schoenherr Digital Law Monitor 3/2026](https://www.schoenherr.eu/content/digital-law-monitor-3-2026)）。〔待核实〕截至 2026-12-11 的完整批准国清单与是否已达生效门槛，需以条约办公室最新状态表为准。

**教学价值**：该公约的意义不在"当下可执行"，而在于它确立了"AI 必须与人权、民主、法治兼容"的国际法基线，并设置了风险评估、透明度、救济机制等条款，是理解欧盟 AI Act 价值取向的上位法背景。

---

## 2. 中国监管

### 2.1 法规体系总览表

| 名称 | 发布机构 | 版本/日期 | 适用范围 | 关键要求 | 对开源模型部署者的义务 |
|---|---|---|---|---|---|
| 《网络安全法》 | 全国人大常委会 | 2016 通过；2025-10-28 修改，**2026-01-01 施行** | 境内网络建设、运营、维护、使用 | 等级保护、日志留存、AI 安全与发展（新增第 20 条） | 所有网络运营者义务；AI 系统须纳入等保 |
| 《数据安全法》 | 全国人大常委会 | 2021-06-10 通过，2021-09-01 施行 | 境内数据处理活动 | 分类分级（第 21 条）、安全保护义务、重要数据风险评估 | 训练数据、日志、标注数据均须分类分级 |
| 《个人信息保护法》 | 全国人大常委会 | 2021-08-20 通过，2021-11-01 施行 | 境内个人信息处理 | 告知同意、自动化决策（第 24 条）、PIA（第 55 条） | 训练/微调含个人信息时须做 PIA |
| 《生成式人工智能服务管理暂行办法》 | 网信办等七部门 | 2023-07-10 公布，**2023-08-15 施行** | 向境内公众提供生成式 AI 服务 | 训练数据合法、标注规则、安全评估、算法备案、标识、投诉 | 面向公众提供服务即适用；开源本地部署需判断是否"面向公众" |
| 《互联网信息服务深度合成管理规定》 | 网信办、工信部、公安部 | 2022-11-25 公布，**2023-01-10 施行** | 深度合成服务提供者与技术支持者 | 显著标识、不得删除篡改标识、真实身份认证、安全评估 | 合成音视频/文本的标识与身份核验 |
| 《人工智能生成合成内容标识办法》 | 网信办、工信部、公安部、广电总局 | 2025-03-14 发布，**2025-09-01 施行** | 生成合成内容标识活动 | 显式标识 + 隐式标识（元数据）；传播平台核验 | 下载/复制/导出须保留显式标识 |
| TC260-003《生成式人工智能服务安全基本要求》 | 全国网络安全标准化技术委员会 | 2024-02 发布（技术文件） | 生成式 AI 服务 | 语料安全、模型安全、安全措施、词库、评估 | 事实上的评估与备案底稿 |
| GB/T 45654-2025《网络安全技术 生成式人工智能服务安全基本要求》 | 国家标准化管理委员会 | 2025-04-25 发布，**2025-11-01 实施** | 生成式 AI 服务提供者与评估机构 | 训练数据安全、模型安全、安全措施 | 推荐性国标，但被监管广泛引用 |
| 等保 2.0（GB/T 22239-2019） | 国家标准化管理委员会 | 2019-05-10 发布，2019-12-01 实施 | 第一至第四级等级保护对象 | 安全通用要求 + 安全扩展要求 | AI 系统按承载业务定级、备案、测评 |
| 《关键信息基础设施安全保护条例》 | 国务院 | 2021-07-30 公布，2021-09-01 施行 | 关基运营者 | 专门安全管理机构、年度检测评估、供应链安全 | 为关基提供 AI 服务的，须满足关基供应链要求 |

来源：网安法修改与第 20 条见 [网信办专家解读](https://www.cac.gov.cn/2026-01/02/c_1769093523876899.htm) 与 [中国人大网报道](http://www.npc.gov.cn/npc/c2/c30834/202603/t20260323_453387.html)；生成式 AI 办法见 [国务院部门文件](https://www.gov.cn/zhengce/zhengceku/202307/content_6891752.htm) 与 [政策全文](https://www.gov.cn/zhengce/202311/content_6917778.htm)；深度合成规定见 [公安部网站](https://www.mps.gov.cn:8000/n6557558/c8797736/content.html) 与 [国务院公报](https://www.gov.cn/gongbao/content/2023/content_5741257.htm)；标识办法见 [国务院部门文件](https://www.gov.cn/zhengce/zhengceku/202503/content_7014286.htm)；GB/T 45654-2025 的发布/实施日期见 [标准信息平台](https://www.spc.org.cn/basicsearch?classname=%e7%94%b5%e5%ad%90%e5%85%83%e5%99%a8%e4%bb%b6%e4%b8%8e%e4%bf%a1%e6%81%af%e6%8a%80%e6%9c%af&classcode=L&standclass=CN&text=GB/T%2045654-2025&havepdf=2&status=%e5%85%a8%e9%83%a8&modidate=%e5%85%a8%e9%83%a8)；等保国标解读见 [国家标准技术审评中心](https://www.ncse.ac.cn/newsinfo/1568531.html)。

### 2.2 三部核心规章的关键条款

**（1）《生成式人工智能服务管理暂行办法》**（七部门第 15 号令，2023-08-15 施行，共 24 条）

- **适用范围**：利用生成式 AI 技术向**境内公众**提供生成文本、图片、音频、视频等内容的服务（第 2 条）。行业另有规定的从其规定。
- **价值与内容底线**：坚持社会主义核心价值观，不得生成法律禁止的内容（第 4 条）。
- **训练数据**：使用具有**合法来源**的数据和基础模型；涉及知识产权的不得侵权；涉及个人信息的须取得同意或符合法定情形；提高数据质量（第 7 条）。
- **人工标注**：制定标注规则，对标注人员进行培训与抽检，保障标注质量（第 8 条）。
- **安全评估与备案**：提供具有舆论属性或社会动员能力的生成式 AI 服务，应按规定开展**安全评估**并履行**算法备案**（第 17 条）。
- **标识**：按《深度合成规定》对生成内容进行标识（第 12 条）。
- **投诉与未成年人保护**：建立投诉举报机制，防范未成年人过度依赖（第 14、15 条）。
- **境外提供者**：对境内公众提供服务须遵守本办法，并依法办理相关手续（第 2 条、第 23 条）。

**（2）《互联网信息服务深度合成管理规定》**（第 12 号令，2023-01-10 施行）

核心是"**标识 + 身份 + 评估**"三件套：不得利用深度合成制作、复制、发布、传播违法信息；对生成内容添加**显著标识**；任何组织和个人**不得删除、篡改、隐匿**标识；提供具有舆论属性或社会动员能力的服务须做**安全评估**并备案；对使用者进行**真实身份信息认证**。见 [国务院公报全文](https://www.gov.cn/gongbao/content/2023/content_5741257.htm)。

**（3）《人工智能生成合成内容标识办法》**（2025-09-01 施行）

这是中国 AI 内容治理从"原则"走向"工程可执行"的关键一步：

- **显式标识**：在生成合成内容或交互界面中添加文字、声音、图形等可感知提示；
- **隐式标识**：在文件元数据中添加生成合成内容属性信息、服务提供者名称或编码、内容编号等，不易被用户感知但可被机器读取；
- **传播平台义务**：核验元数据中的隐式标识；未核验到且用户未声明时，若检测到显式标识或其他生成合成痕迹，应识别为"疑似生成合成内容"并加提示；
- **下载/复制/导出**：服务提供者提供这些功能时，应确保文件中含有满足要求的显式标识。

见 [国务院部门文件](https://www.gov.cn/zhengce/zhengceku/202503/content_7014286.htm)、[工信部转载解读](https://www.miit.gov.cn/xwfb/mtbd/wzbd/art/2025/art_5e46c60f9a7141cdb584eb139f476ce9.html)、[国务院繁体版](http://big5.www.gov.cn/gate/big5/www.gov.cn/lianbo/bumen/202503/content_7014283.htm)。

> **合规提示**：标识办法与欧盟 AI Act 第 50 条的"机器可读标识"在技术上可共用同一套方案（内容凭证 + 元数据 + 水印），但中国额外要求"下载/导出即带显式标识"，对产品链路改造要求更高。

### 2.3 《网络安全法》2025 年修订要点

2025-10-28，十四届全国人大常委会第十八次会议通过《关于修改〈中华人民共和国网络安全法〉的决定》，**自 2026-01-01 施行**。这是网安法实施 8 年后首次重要修改。要点：

1. **新增第 20 条（人工智能专门条款）**："国家支持人工智能基础理论研究和算法等关键技术研发，推进训练数据资源、算力等基础设施建设，完善人工智能伦理规范，加强风险监测评估和安全监管，促进人工智能应用和健康发展"；同时明确"国家支持创新网络安全管理方式，运用人工智能等新技术，提升网络安全保护水平"。见 [网信办解读](https://www.cac.gov.cn/2026-01/02/c_1769093523876899.htm)、[另一篇专家解读](https://www.cac.gov.cn/2026-01/02/c_1769093523928606.htm)。
2. **完善法律责任制度**：对违法行为区分情节、提高可操作性，并与《数据安全法》《个人信息保护法》等形成衔接（见 [中国人大网](http://www.npc.gov.cn/npc/c2/c30834/202603/t20260323_453387.html)）。
3. **与等保、关基制度衔接**：第 23 条等保义务、日志留存 6 个月等基础义务对所有网络运营者继续有效（相关实务分析见 [GA 1277.19-2026 解读](https://cnciipa.com/luntan/show-1016.html)）。

〔待核实〕修改后罚则的具体金额与档次，应查阅全国人大公布的法律修正案原文；本次检索到的均为解读性二手材料。

### 2.4 《数据安全法》《个人信息保护法》的相关条款

**《数据安全法》**：

- **第 21 条**：国家建立数据分类分级保护制度，按数据在经济社会发展中的重要程度，以及一旦被篡改、破坏、泄露或非法获取、非法利用对国家安全、公共利益或个人组织合法权益造成的危害程度，实行分类分级保护。见 [青海省发改委解读](http://fgw.qinghai.gov.cn/zfxxgk/jjzn/wjgcs/jjtzzhggc/gzxx/202210/t20221010_82852_wap.html)。
- 与 AI 的关联：训练语料、微调数据、RAG 知识库、日志、评测集都属于"数据"，必须完成分类分级并匹配相应保护措施；重要数据出境还受跨境规则约束。

**《个人信息保护法》**：

- **第 24 条**：利用个人信息进行**自动化决策**，应保证决策透明度和结果公平公正，不得对个人在交易价格等交易条件上实行不合理差别待遇；通过自动化决策作出对个人权益有重大影响的决定，个人有权要求说明并拒绝仅以自动化决策方式作出决定。见 [全国人大官网解读](http://www.npc.gov.cn/c2/c30834/202108/t20210825_313230.html)。
- **第 55 条**：处理敏感个人信息、利用个人信息进行自动化决策、委托处理/提供/公开个人信息等情形，应事前进行**个人信息保护影响评估（PIA）**并记录处理情况。
- 与 AI 的关联：模型训练使用个人信息、用模型做简历筛选/信贷评分/内容推荐，都触发第 24 条与 PIA 义务；"AI 生成内容中含个人信息"同样可能构成处理行为。

### 2.5 TC260-003 与 GB/T 45654-2025

**TC260-003《生成式人工智能服务安全基本要求》**（全国网络安全标准化技术委员会技术文件，2024-02 发布）是中国生成式 AI 安全评估的"事实底稿"，主体结构为四块：

| 板块 | 主要内容 |
|---|---|
| 语料安全 | 语料来源安全（来源多样性、可追溯、不侵权）、语料内容安全（违法不良信息过滤）、语料标注安全（标注人员培训、标注规则、抽检） |
| 模型安全 | 模型生成内容安全、模型对用户的诱导与误导、模型可被攻击性、模型输出可追溯 |
| 安全措施 | 关键词/词库拦截、输入输出过滤、安全评估、投诉举报、服务透明度 |
| 安全评估 | 评估方法、抽样比例、不合格判定（如语料 5 类不合格判定） |

见 [TC260 专家解读](https://www.tc260.org.cn/tc260/hygd1/202403/42628d8f510f43f0b66a5590bb23b809.shtml)。

**GB/T 45654-2025《网络安全技术 生成式人工智能服务安全基本要求》**：2025-04-25 发布、**2025-11-01 实施**，把上述要求上升为国家标准，规定"生成式人工智能服务在**训练数据安全、模型安全、安全措施**等方面的要求"，适用于服务提供者开展相关活动，也为主管部门和第三方评估机构提供参考。见 [标准信息平台](https://www.spc.org.cn/basicsearch?classname=%e7%94%b5%e5%ad%90%e5%85%83%e5%99%a8%e4%bb%b6%e4%b8%8e%e4%bf%a1%e6%81%af%e6%8a%80%e6%9c%af&classcode=L&standclass=CN&text=GB/T%2045654-2025&havepdf=2&status=%e5%85%a8%e9%83%a8&modidate=%e5%85%a8%e9%83%a8)。

**落地建议（可直接教学）**：

1. **词库**：至少维护"政治敏感、违法有害、歧视偏见、隐私、暴力色情"五类词库，并做版本管理；
2. **语料**：建立来源台账（来源、授权、采集时间、清洗记录），对语料做抽样人工审核并留痕；
3. **模型**：上线前做生成内容安全评测 + 对抗测试（越狱、诱导、注入），保留评测集与报告；
4. **安全措施**：输入过滤 + 输出过滤 + 投诉举报 + 应急处置 + 安全评估报告；
5. **评估**：按 TC260-003 的抽样规则形成自评估报告，作为备案材料。

### 2.6 算法备案与大模型备案流程

中国对生成式 AI 实行"**双备案**"（实务称谓）：

| 类型 | 依据 | 办理系统 | 主要材料 | 时限/周期 |
|---|---|---|---|---|
| 算法备案 | 《互联网信息服务算法推荐管理规定》《深度合成规定》 | 互联网信息服务算法备案系统（[beian.cac.gov.cn](https://beian.cac.gov.cn)） | 服务提供者名称、服务形式、应用领域、算法类型、算法自评估报告、拟公示内容 | 提供服务之日起 10 个工作日内填报；实务周期常为 2–3 个月 |
| 大模型备案/登记 | 《生成式人工智能服务管理暂行办法》第 17 条 | 属地向省级网信部门提交，逐级上报 | 安全评估报告、语料与模型安全材料、标识方案、用户协议等 | 无统一公开时限，实务中视材料完备度而定 |

来源：[君合《"双备案"实务新观察》](https://www.junhe.com/legal-updates/2974)、[Lexology 转载](https://www.lexology.com/library/detail.aspx?g=ed05a77a-c51e-4454-9f41-8881a0cfe2b1)、[金道律所实务梳理（含备案系统与三类备案关系）](https://www.zjblf.com/index.php/news/news-info/83.html)。

**关键判断点（开源部署者最常问）**：

- **是否需要备案，取决于"是否向境内公众提供服务"**，而不取决于"是否用了开源模型"；
- 仅企业内部使用、不面向公众（如内部知识库、研发辅助），一般不触发生成式 AI 服务备案，但仍受网安法、数安法、个保法约束；
- 面向公众提供（含通过 API、App、小程序、插件）即可能触发安全评估与备案；
- 使用已备案的基础模型做二次开发，仍需就**自身服务**判断是否备案，不能简单"继承"上游备案号。

### 2.7 等保 2.0 与关基保护在 AI 系统中的落地

**等保 2.0**：GB/T 22239-2019《信息安全技术 网络安全等级保护基本要求》，2019-05-10 发布、2019-12-01 实施，规定第一级到第四级等级保护对象的**安全通用要求**与**安全扩展要求**（云计算、移动互联、物联网、工业控制、大数据）。见 [国家标准技术审评中心解读](https://www.ncse.ac.cn/newsinfo/1568531.html)、[标准信息平台](https://www.spc.org.cn/basicsearch?classname=%e7%94%b5%e5%ad%90%e5%85%83%e5%99%a8%e4%bb%b6%e4%b8%8e%e4%bf%a1%e6%81%af%e6%8a%80%e6%9c%af&classcode=L&standclass=CN&text=GB/T+22239-2019&havepdf=2&status=%e5%85%a8%e9%83%a8&modidate=%e5%85%a8%e9%83%a8)。

**在 AI 系统中的落地路径**：

1. **定级**：按 AI 系统承载的业务重要性、受破坏后的危害程度定级；面向公众的生成式 AI 服务通常按三级设计，涉及关基或大量个人信息的按更高要求设计。
2. **备案与测评**：二级以上须备案，三级须每年测评；AI 系统新增的"模型服务""向量库""训练平台"应纳入测评范围。
3. **控制项映射**：等保的"安全通信网络/安全区域边界/安全计算环境/安全管理中心"可直接映射到 AI 推理集群、模型网关、训练环境；AI 特有的"模型完整性""提示注入防护""输出内容安全"需作为补充控制项。
4. **关基保护**：为关基运营者提供 AI 服务的，须满足《关键信息基础设施安全保护条例》的供应链安全要求（来源可信、不得设置恶意程序、漏洞报告等），并配合年度检测评估。
5. **可信计算视角**：业界（如沈昌祥院士）主张按等保级别落实"分级可信"能力——一级启动可信、二级应用可信、三级重要点可信、四级全环节结构化保护，可作为 AI 基础设施安全设计的参考。见 [CNNIC 报道](https://cnnic.cn/n4/2026/1009/c326-11708.html)。

〔待核实〕公安部行业标准 **GA 1277.19-2026《互联网交互式服务安全管理要求 第 19 部分：生成式人工智能服务》** 已在 2026 年出现相关解读，可能把生成式 AI 服务纳入公安强制管理范围；该标准的正式文本与生效日期需以官方发布为准（参见 [行业解读](https://cnciipa.com/luntan/show-1016.html)）。

---

## 3. 安全开发生命周期（SSDLC）

### 3.1 NIST SSDF（SP 800-218）

NIST SP 800-218《Secure Software Development Framework (SSDF)》v1.1（2022-02 定稿）定义四组实践：

| 实践组 | 代号 | 内容 |
|---|---|---|
| Prepare the Organization | PO | 组织准备：定义安全需求、角色、培训、工具链 |
| Protect the Software | PS | 保护软件：保护代码、构建环境、依赖与凭证 |
| Produce Well-Secured Software | PW | 生产安全软件：威胁建模、安全编码、代码审查、测试 |
| Respond to Vulnerabilities | RV | 响应漏洞：识别、评估、修复、披露 |

来源：[NIST SP 800-218（法文译本 PDF，正文为 2022-02 版）](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-218.fre.pdf)、[NIST 书目记录](https://www.nist.gov/bibcite/export/bibtex/bibcite_reference/1280596)。

**与 AI 的结合**：SSDF 本身是"软件"框架，但可把"模型"视为一种软件制品：PO 对应 AI 治理与供应商管理，PS 对应模型仓库与构建流水线，PW 对应训练/微调/评测，RV 对应模型漏洞与事件响应。美国 CISA 与 NIST 后续发布的"AI 安全开发实践"（AI Secure Development）即以此为基础。

### 3.2 OWASP ASVS / SAMM 与 AI 的结合

**ASVS 5.0.0**：2025 年 5 月发布，是应用安全验证标准的最新稳定版，按认证级别（L1/L2/L3）组织要求，可用于"可验证的安全需求"。见 [ASVS 5.0.0 前言](https://asvs.dev/v5.0.0/Frontispiece/)、[GitHub 仓库说明](https://github.com/owasp/asvs)。AI 应用可直接复用 ASVS 的认证、会话、访问控制、输入验证、密码学、错误处理与日志等章节，再叠加 OWASP LLM Top 10 的 AI 特有项。

**SAMM v2**：软件保障成熟度模型，按治理、设计、实现、验证、运营五大业务职能组织安全实践，每个实践分 1–3 级成熟度。见 [SAMM v2 发布说明](https://owaspsamm.org/release-notes-v2/)、[SAMM 核心文档](https://wiki.owasp.org/images/d/d8/OpenSAMM_Core_V1-1-Final.pdf)。AI 场景下可在"治理—教育培训""设计—威胁建模""验证—安全测试"中插入 AI 专项实践。

**最小可用的 AI SSDLC 检查点**：

| 阶段 | 检查点 | 参照 |
|---|---|---|
| 需求 | 是否明确 AI 风险容忍度与合规场景（EU/中国） | AI RMF GOVERN、AI Act 风险分级 |
| 设计 | 威胁建模是否覆盖 LLM01/LLM03 与 ASI01/ASI02 | OWASP LLM/Agentic Top 10、ATLAS |
| 开发 | 是否使用安全序列化格式、锁定依赖、扫描模型文件 | SSDF PS、safetensors、picklescan |
| 验证 | 是否做红队（自动化 + 人工）与越狱评测 | OWASP Red Teaming Manual、HarmBench 等 |
| 发布 | 是否有模型卡/系统卡、AI-BOM、签名 | SPDX/CycloneDX、Sigstore、SLSA |
| 运营 | 是否有事件响应、漂移监控、供应商复评 | AI 事件响应、ISO 42001 持续改进 |

### 3.3 AI SBOM（ML-BOM / CycloneDX / SPDX 3.0 AI Profile）

**为什么需要 AI-BOM**：传统 SBOM 描述"软件组件"，但 AI 系统的风险来自"模型 + 数据集 + 训练流程 + 推理依赖"的组合，因此需要扩展。

| 方案 | 维护方 | 版本/日期 | 特点 |
|---|---|---|---|
| CycloneDX ML-BOM / MBOM | OWASP / Ecma International | ECMA-424 第 2 版，2025-12 | 支持机器学习模型、数据集、模型卡、加密资产与证明（attestation） |
| SPDX 3.0 AI Profile | Linux Foundation / SPDX | SPDX 3.0（2024） | 一个 SPDX 文档可同时携带 Software / Security / Build / AI / Dataset 多个 profile |
| OWASP AIBOM Generator | OWASP GenAI | 持续更新 | 开源工具，可从 Hugging Face 模型自动生成 CycloneDX 格式 AI-BOM |

来源：[ECMA-424 第 2 版](https://ecma-international.org/wp-content/uploads/ECMA-424_2nd_edition_december_2025.pdf)、[CycloneDX MBOM 指南](https://cyclonedx.org/guides/OWASP_CycloneDX-Authoritative-Guide-to-MBOM-en.pdf)、[SPDX 3.0 AI Profile 实践指南](https://safeguard.sh/resources/blog/spdx-3-0-ai-profile-aibom-implementation-guide)、[OWASP AIBOM Generator](https://genai.owasp.org/resource/owasp-aibom-generator/)。

**AI-BOM 最小字段建议**：模型标识与版本、上游基础模型、许可证与使用限制、训练数据来源与许可、评测结果、权重文件哈希、序列化格式（safetensors/pickle）、依赖库与版本、推理运行时、签名与证明材料、已知限制与禁用场景。

### 3.4 模型签名与来源证明（Sigstore / in-toto / SLSA）

| 技术 | 作用 | 关键概念 |
|---|---|---|
| Sigstore | 无密钥签名与透明日志 | OIDC 身份绑定的短期证书、Rekor 透明日志、可审计"谁在何时签了哪个模型" |
| in-toto | 供应链完整性证明 | Layout（步骤与授权职能人）、Link 元数据（每步执行证据）、可验证"每步只由授权方执行且未被篡改" |
| SLSA | 构建来源等级 | 从源码到制品的构建溯源等级（v1.0 为首个稳定版） |

来源：[Sigstore 模型签名实践](https://blog.sigstore.dev/model-transparency-v1.0/)、[in-toto 入门（中文）](https://in-toto.cn/docs/getting-started/)、[SLSA 规范](https://slsa.dev/spec/v1.0/zonepage)、[ML 供应链问题立场论文](https://dl.acm.org/doi/10.5555/3780338.3783633)。

**注意**：SLSA 官网页面标题显示"Version 1.2 is the current version"，同时正文描述 v1.0 为首个稳定版；〔待核实〕v1.2 的具体发布日期与变更点，引用时应以 [slsa.dev](https://slsa.dev/spec/v1.0/zonepage) 最新规范页为准。

**落地建议**：对内部发布的模型，至少做到"权重文件哈希 + 签名 + 构建日志留存"；对外部引入的模型，做到"校验发布者签名 / 校验哈希 / 记录来源 URL 与下载时间"。

### 3.5 Hugging Face 安全机制

| 机制 | 作用 | 使用建议 |
|---|---|---|
| safetensors 格式 | 只存张量、不执行任意代码，规避 pickle 反序列化 RCE | 优先选择 safetensors 变体；显式指定安全加载方式，避免回退到 pickle |
| gated models（门控模型） | 模型作者可要求用户同意条款、填写信息，支持自动/手动审批 | 引入门控模型前确认许可证与使用限制；企业内部建立审批流 |
| 安全扫描 | Hub 侧集成 picklescan 与 JFrog 扫描器，检测恶意 pickle 等威胁 | 不能只依赖平台扫描；本地下载后仍需自行扫描 |

来源：[Hugging Face 门控模型文档](https://huggingface.co/docs/hub/en/models-gated)（[中文版](https://huggingface.co/docs/hub/zh/models-gated)）、[HF 与 JFrog 合作公告](https://huggingface.co/blog/jfrog)、[safetensors 使用趋势与开发者认知研究](https://www.sciencedirect.com/science/article/abs/pii/S0164121226003961)、[Hugging Face 模型安全实践指南](https://safeguard.sh/resources/blog/securing-huggingface-models)、[hf-dataset-guard（数据集静态扫描）](https://pypi.org/project/hf-dataset-guard/)、[pickle-sentry（pickle 静态扫描）](https://pypi.org/project/pickle-sentry/0.3.0/)。

**风险提醒**：`trust_remote_code=True` 会执行模型仓库中的自定义代码，是最常见的高危操作；加载 `.bin`/`.pt`/`.pkl` 权重、数据集加载器、以及"看起来像配置文件的 Python 文件"都应视为可执行代码审查。

---

## 4. 评测基准与红队方法

### 4.1 AI 安全评测集对比

| 基准 | 发布方/年份 | 测什么 | 规模/特点 | 适用场景 |
|---|---|---|---|---|
| HarmBench | CAIS 等，2024 | 自动化红队与"稳健拒答" | 7 类语义（网络犯罪、生化、版权、虚假信息、骚扰、非法活动、一般危害），多种攻击方法对比 | 模型级鲁棒性横评 |
| JailbreakBench | 学界，NeurIPS 2024 | 越狱鲁棒性 | 开放的越狱产物库、行为数据集、统一评测与 judge、过度拒答评测 | 越狱攻防研究、可复现对比 |
| AdvBench | Zou et al.，2023 | 有害行为拒答 | **520 条**有害指令 | GCG 等优化攻击的标准测试集 |
| StrongREJECT | 学界，2024 | 越狱"有效性"质量 | 针对"空越狱"问题设计的高质量禁止提示集与评分 | 避免把"无意义拒答绕过"误判为成功 |
| AgentDojo | ETH Zurich + Invariant Labs，NeurIPS 2024 | Agent 在工具环境下的提示注入 | 真实任务 + 安全测试用例，含效用与安全的权衡；被 NIST CAISI 用于 Agent 劫持评测 | Agent 安全评测首选之一 |
| InjecAgent | 学界，ACL 2024 Findings | 工具集成 Agent 的间接提示注入 | **1,054** 个测试用例、17 个用户工具、62 个攻击工具 | 间接注入（IPI）专项 |
| TrustLLM | 学界，ICML 2024 | 可信度多维评测 | 真实性、安全性、公平性、鲁棒性、隐私、机器伦理、透明度、问责等维度 | 可信 AI 综合评估 |
| HELM Safety | Stanford CRFM，2024-11 | 安全性综合场景 | 覆盖暴力、仇恨、性内容、骚扰、欺诈欺骗等类别 | 模型安全"体检" |
| CyberSecEval 3/4 | Meta PurpleLlama | 网络安全能力与风险 | 不安全代码生成、网络攻击辅助、MITRE 映射等 | 代码模型与网络安全风险评估 |

来源：[HarmBench 论文](https://ar5iv.labs.arxiv.org/html/2402.04249)、[JailbreakBench（NeurIPS 2024）](https://dl.acm.org/doi/10.5555/3737916.3739661)、[JailbreakBench arXiv](https://browse-export.arxiv.org/abs/2404.01318)、[AdvBench 520 条说明](https://ora.ox.ac.uk/objects/uuid:a93368bb-b7b1-4661-803e-2ce24f74119a/files/rm900nw42v)、[StrongREJECT](https://scholar.google.fr/citations?view_op=view_citation&hl=en&user=Rd18rbYAAAAJ&citation_for_view=Rd18rbYAAAAJ:YsMSGLbcyi4C)、[AgentDojo 与语义治理（Google 开发者博客）](https://developers.googleblog.com/did-the-user-ask-for-this-securing-ai-agents-against-intent-hijacking-with-semantic-governance-policies/)、[InjecAgent（ACL 2024）](https://aclanthology.org/2024.findings-acl.624/)、[TrustLLM（ICML 2024）](https://oecd.ai/en/catalogue/tools/howiehwongtrustllm)、[HELM Safety v1.0 说明](https://link.springer.com/article/10.1007/s44196-026-01490-x)、[CyberSecEval 4 评测页](https://ukgovernmentbeis.github.io/inspect_evals/evals/cyberseceval_4/)、[PurpleLlama 发布报道](https://simonwillison.net/search/?q=llm+security&page=1&sort=relevance)。

〔待核实〕StrongREJECT 的提示条数、AgentDojo 的任务与安全用例数量、HELM Safety 的场景类别数，不同论文版本与二手资料表述略有差异，引用具体数字前应回原文核对。

### 4.2 红队方法

| 方法 | 类型 | 原理 | 优点 | 局限 |
|---|---|---|---|---|
| 人类红队 | 人工 | 专家基于业务场景构造攻击 | 发现"真实世界"问题、可解释 | 成本高、不可规模化、覆盖不均 |
| 自动化红队（模板/变异） | 自动 | 基于模板与变异规则批量生成攻击 | 可回归、成本低 | 易被已知防御覆盖，创新性弱 |
| PAIR | 自动（黑盒） | 用攻击者 LLM 迭代改写提示，由 judge 打分 | 查询高效、无需梯度 | 依赖 judge 质量 |
| TAP（Tree of Attacks with Pruning） | 自动（黑盒） | 在 PAIR 基础上做树搜索与剪枝 | 成功率更高、可探索多策略 | 计算开销大 |
| GCG | 自动（白盒） | 基于梯度的对抗后缀优化 | 攻击强度高、可研究机理 | 需白盒访问、后缀可迁移性有限 |
| 多轮/叙事攻击（Crescendo 等） | 自动/半自动 | 逐步引导、上下文铺垫 | 贴近真实攻击 | 评测设计复杂 |

来源：[HarmBench 对多种攻击方法的系统比较](https://ar5iv.labs.arxiv.org/html/2402.04249)、[TAP 论文（NeurIPS 2024）](https://proceedings.neurips.cc/paper_files/paper/2024/file/70702e8cbb4890b4a467b984ae59828a-Paper-Conference.pdf)、[OWASP GenAI Red Teaming Manual](https://genai.owasp.org/resource/genai-red-teaming-manual-version-1-0/)。

**建议的红队报告结构**（与 OWASP 八阶段对齐）：范围与授权 → 攻击面清单 → 攻击用例（附 ATLAS 编号）→ 成功判定标准（judge 与人工复核）→ 影响与复现步骤 → 修复建议与优先级 → 回归测试计划。

---

## 5. 组织落地

### 5.1 AI 安全治理角色（AISO）

**AISO（AI Security Officer）/ CAISO（Chief AI Safety Officer）** 并非所有法域的法定职位，但在 2025–2026 年迅速成为行业标配。常见职责：

| 职责域 | 具体内容 |
|---|---|
| 治理与政策 | 制定 AI 使用政策、风险容忍度、审批流程；对接董事会/风险委员会 |
| 风险管理 | 维护 AI 风险登记册；组织影响评估与红队；跟踪残余风险 |
| 合规 | 跟踪 EU AI Act、中国生成式 AI 规章、ISO 42001；准备备案与评估材料 |
| 供应链 | 第三方模型尽调、合同条款、模型变更通知机制 |
| 事件响应 | 建立 AI 事件分级、上报、复盘机制；对接监管报送 |
| 文化 | 全员培训、安全开发赋能、内部红队社区 |

来源：[云安全联盟《Fractional CAISO》](https://cloudsecurityalliance.org/blog/2025/06/04/the-dawn-of-the-fractional-chief-ai-safety-officer)、[国际 AI 安全报告 2026（治理与文档透明度章节）](https://internationalaisafetyreport.org/publication/international-ai-safety-report-2026)。

**中国本土认证**：中国网络安全审查认证和市场监管大数据中心（CCRC）已推出"**人工智能安全官（CCRC-AISO）**"人员能力认证，技能要求覆盖 AI 安全培训、隐私政策与用户协议审核、跨部门合规协同等。见 [CCRC-AISO 介绍](https://www.isccc.gov.cn/wlaqrz/shyjcypx/wlysjaqgwnlrz/rynlrzfx/202608/t20260803_11600.htm)。这为国内企业设置 AISO 岗位提供了可参照的能力模型。

**组织设计建议**：AISO 不宜"单兵作战"，建议采用"**1 + 3**"结构——1 名 AISO 负责统筹，3 个虚拟团队分别负责"评测与红队""合规与备案""供应链与事件"。规模较小的组织可用"兼职 AISO + 外部审计"模式。

### 5.2 风险登记册模板要素

AI 风险登记册应与传统 IT 风险登记册分开维护（或至少用标签区分），因为 AI 风险具有"概率难量化、影响长尾、变化快"的特点。建议字段：

| 字段 | 说明 | 示例 |
|---|---|---|
| 风险 ID | 唯一编号 | AI-R-001 |
| 风险标题 | 一句话描述 | 客服 Agent 被间接提示注入诱导泄露订单数据 |
| 风险来源 | 对应框架编号 | OWASP LLM01 / ASI01；ATLAS AML.T0051.001 |
| 受影响资产 | 模型、系统、数据 | 客服 Agent、订单库、用户 PII |
| 场景与前提 | 触发条件 | 攻击者在工单正文嵌入指令 |
| 可能性 | 1–5 或高/中/低 | 4 |
| 影响 | 1–5 或高/中/低 | 5（大规模 PII 泄露） |
| 固有风险 | 可能性 × 影响 | 20（高） |
| 现有控制 | 已实施措施 | 输入过滤、工具白名单、输出脱敏 |
| 控制有效性 | 有效/部分/无效 + 证据 | 部分（红队仍有 12% 成功率） |
| 剩余风险 | 处置后等级 | 中 |
| 处置策略 | 规避/降低/转移/接受 | 降低 |
| 责任人/期限 | 姓名/日期 | 张三 / 2027-Q1 |
| KRI | 预警指标 | 注入尝试拦截率、异常工具调用数 |
| 关联法规 | 条款 | 个保法第 51 条、EU AI Act 第 26 条 |
| 复核周期 | 季度/半年 | 季度 |

**模板使用要点**：每条风险必须能回答"如果它发生了，我们怎么知道、谁来处理、多久上报"；否则只是纸面清单。建议与模型卡、红队报告、事件工单三者互相引用。

### 5.3 模型卡与系统卡

| 文档 | 面向 | 核心内容 | 参考 |
|---|---|---|---|
| Model Card（模型卡） | 模型使用者/下游开发者 | 模型用途、训练数据、评测结果、局限、伦理考量、使用限制 | 学术与工业通用实践；HF 模型页普遍提供 |
| System Card（系统卡） | 监管者/公众/客户 | 系统级能力与风险评估、红队结果、缓解措施、部署环境、滥用风险 | 前沿实验室惯例，如 [Anthropic Claude Opus 4.5 系统卡](https://www.anthropic.com/claude-opus-4-5-system-card) |

**最小可用模型卡字段**（可直接用于内部模板）：模型名称与版本、发布日期、许可证、上游基础模型、训练数据来源与截止日期、评测方法与结果（含安全评测）、已知偏见与局限、禁用场景、推荐用法、联系方式、版本变更记录。

**系统卡在模型卡之上增加**：系统架构（含工具、检索、护栏）、部署上下文与用户群、威胁模型、红队发现与修复状态、事件响应联系方式、监管映射（EU AI Act 条款 / 中国备案信息）。

### 5.4 AI 事件响应

**与网络安全事件响应的异同**：相同点是"准备—检测—遏制—根除—恢复—复盘"的主干；不同点在于 AI 事件的"影响判定"更难（模型行为退化、偏见放大、幻觉导致决策错误往往没有明确告警），且涉及**监管报送**与**模型召回/回滚**。

**建议的 AI 事件分级**：

| 级别 | 示例 | 响应要求 |
|---|---|---|
| P1 严重 | 大规模有害内容输出、系统性数据泄露、模型被劫持执行危险操作 | 立即止血（下线/回滚）、1 小时内上报、监管沟通 |
| P2 高 | 局部越狱成功、Agent 越权调用、供应商模型被下架 | 24 小时内处置、根因分析 |
| P3 中 | 单点幻觉/错误信息、评测指标显著下降 | 一周内修复、纳入回归 |
| P4 低 | 轻微体验问题、已知局限 | 常规迭代 |

**流程要点**：① 建立 AI 事件台账与"疑似事件"上报入口（鼓励一线报告）；② 保留可复现的输入、模型版本、系统提示、工具调用日志；③ 区分"模型问题 / 数据问题 / 应用问题 / 供应链问题"；④ 复盘必须产出"新增评测用例"与"控制项更新"。

**外部参考**：NIST AI 600-1 的 MANAGE 职能给出事件响应建议；OECD AI Incidents Monitor（AIM）与 AI Incident Database（AIID）可用于对照历史事件；ISO/IEC 正在制定 AI 事件报告数据要素标准（ISO/IEC 25870），NIST IR 8621 记录了其 38 个数据要素、5 大类（行政信息、事件信息、AI 系统信息、事件分析等）。见 [NIST IR 8621](https://doi.org/10.6028/NIST.IR.8621)、[AI 事件管理框架讨论](https://telefonicatech.com/en/blog/anticipating-the-unthinkable-how-can-companies-prepare-for-ai-incident-management)。

### 5.5 第三方模型供应商尽调清单

**A. 法律与许可**

- [ ] 许可证类型（Apache-2.0 / MIT / Llama Community License / 自定义），是否允许商业使用、二次分发、微调、蒸馏
- [ ] 使用限制（可接受使用政策 AUP）是否与自身业务冲突
- [ ] 训练数据来源与版权声明；是否提供训练数据摘要（EU AI Act 第 53 条要求）
- [ ] 出口管制与制裁名单筛查
- [ ] 中国场景：上游模型是否已完成备案；自身服务是否需要单独备案

**B. 安全与供应链**

- [ ] 权重格式（safetensors 优先）、是否需 `trust_remote_code`
- [ ] 是否提供哈希/签名/SBOM/AI-BOM
- [ ] 是否经过独立安全扫描（picklescan、恶意代码、后门）
- [ ] 依赖库与推理框架的已知漏洞（CVE）状态
- [ ] 历史安全事件与漏洞披露记录、响应时效

**C. 能力与评测**

- [ ] 官方评测结果与第三方复现结果（安全、鲁棒、幻觉、偏见）
- [ ] 是否提供红队报告或系统卡
- [ ] 在自身场景上的 PoC 评测（含越狱与注入测试）

**D. 运营与合同**

- [ ] SLA、可用性、限流、价格与成本可预测性
- [ ] 模型版本变更/下线通知机制（至少提前 30–90 天）
- [ ] 数据使用条款：是否用客户数据训练、日志保留周期、数据驻留地
- [ ] 审计权、事件通报义务、赔偿与责任上限
- [ ] 可迁移性：能否导出微调结果、是否有锁定风险

**E. 治理**

- [ ] 供应商是否具备 AI 管理体系认证（ISO/IEC 42001）或等效证据
- [ ] 是否有指定的安全联系人/漏洞披露渠道
- [ ] 是否配合监管检查与备案材料准备

---

## 6. 开源模型部署者的 90 天合规路线图（建议）

| 阶段 | 动作 | 产出 |
|---|---|---|
| 第 1–30 天 | 盘点模型与场景；判定是否"面向公众"；完成数据分类分级；建立风险登记册 v0.1 | 模型清单、场景清单、适用法规矩阵 |
| 第 31–60 天 | 补齐控制：safetensors 化、签名校验、输入输出过滤、日志与脱敏、工具最小权限；开展首轮红队（LLM01/LLM03/ASI01/ASI02） | 控制矩阵、红队报告、修复清单 |
| 第 61–90 天 | 准备合规材料：模型卡/系统卡、AI-BOM、安全评估报告、标识方案；如需备案则提交；建立 AI 事件响应预案与演练 | 备案材料包、事件响应预案、季度复核机制 |

**优先级建议**：若资源有限，先做"**标识 + 日志 + 输出过滤 + 风险登记册**"四件事——它们同时满足中国监管（标识办法、网安法日志）、欧盟透明度（第 50 条）与内部治理（AI RMF）的最低要求。

---

## 7. 待核实与时间线备忘

| 事项 | 状态 | 说明 |
|---|---|---|
| Council of Europe AI 公约生效 | 待核实 | 截至 2026-09 未见足够批准；波黑 2026-09 批准；需查条约办公室最新状态 |
| 中国《网络安全法》修正案罚则细节 | 待核实 | 检索到均为解读文章，需查全国人大法律文本 |
| GA 1277.19-2026 正式文本与生效日 | 待核实 | 仅见行业解读，属公安部行业标准 |
| MITRE ATLAS 16 个战术完整清单 | 待核实 | 本次仅确认 6 个常用战术编号与 v2026.10 统计数字 |
| ISO/IEC 42001 附录 A 控制项数量 | 待核实 | 二手资料有 38/39 两种说法 |
| SLSA v1.2 发布日期与变更 | 待核实 | 官网标示 v1.2 为当前版本，正文仍以 v1.0 为稳定版说明 |
| StrongREJECT / AgentDojo / HELM Safety 具体规模 | 待核实 | 论文版本与二手资料数字不一致 |
| 中国人工智能综合性立法进展 | 观察中 | 截至 2026 年秋仍呈"小步快跑"、部门规章 + 地方立法并行格局，见 [正义网报道](https://www.jcrb.com/livenews/2026/202610/t20261015_1031498.html)、[地方立法报道](https://wxb.xzdw.gov.cn/wlaq/yjtb/202611/t20261103_705841.html) |

**关键日期一览**：

- 2023-01-10 深度合成规定施行
- 2023-08-15 生成式 AI 暂行办法施行
- 2024-08-01 EU AI Act 生效
- 2025-02-02 EU AI Act 禁止性条款适用
- 2025-07-10 GPAI Code of Practice 最终版
- 2025-08-02 EU GPAI 义务适用
- 2025-09-01 中国标识办法施行
- 2025-11-01 GB/T 45654-2025 实施
- 2025-12-09 OWASP Agentic Top 10 发布
- 2026-01-01 中国新修订《网络安全法》施行
- 2026-07-27 EU 2026/1744 生效
- 2026-08-02 EU 第 50 条透明度义务适用；GPAI 新模型执法开始
- 2026-08-04 OWASP LLM Top 10 2026 发布
- 2026-10-20 OWASP GenAI Red Teaming Manual 1.0
- 2026-10-28 MITRE ATLAS v2026.10
- 2027-08-02 EU GPAI 既有模型执法开始
- 2027-12-02 EU Annex III 高风险合规截止
- 2028-08-02 EU Annex I 内嵌高风险合规截止

---

## 参考来源列表

> 以下 URL 均出现于本次检索结果或抓取页面。部分为二手解读，已在正文标注；一手文本请优先访问官方站点。

**国际标准与框架**

1. OWASP Top 10 for LLM Applications 2026（Zenodo）：https://zenodo.org/records/22109015
2. OWASP LLM Top 10 2026 官方页：https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/
3. OWASP LLM Top 10 项目页：https://genai.owasp.org/llm-top-10/
4. OWASP LLM 2025 韩文版（用于版本对比）：https://owasp.org/www-chapter-seoul/assets/files/LLMAll_ko-KR-2025-04-02.pdf
5. OWASP Top 10 for Agentic Applications 2026：https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/
6. OWASP Securing Agentic Applications V2：https://genai.owasp.org/resource/securing-agentic-applications-v2/
7. OWASP GenAI Red Teaming Manual 1.0：https://genai.owasp.org/resource/genai-red-teaming-manual-version-1-0/
8. OWASP AI Red Teaming 专题：https://genai.owasp.org/initiative_name/ai-red-teaming/
9. OWASP AIBOM Generator：https://genai.owasp.org/resource/owasp-aibom-generator/
10. ATR × OWASP Agentic Top 10 交叉映射：https://agentthreatrule.org/en/docs/crosswalks/owasp-agentic-top-10
11. MITRE ATLAS 官网：https://atlas.mitre.org/
12. MITRE ATLAS 数据 CHANGELOG（v2026.10）：https://raw.githubusercontent.com/mitre-atlas/atlas-data/main/CHANGELOG.md
13. MITRE D3FEND 攻防战术对照：https://d3fend.mitre.org/offensive-tactic/
14. NIST AI RMF 开发页：https://www.nist.gov/itl/ai-risk-management-framework/ai-rmf-development
15. NIST AI RMF 主页：https://www.nist.gov/itl/ai-risk-management-framework
16. NIST AI 600-1 出版物页：https://www.nist.gov/publications/artificial-intelligence-risk-management-framework-generative-artificial-intelligence
17. NIST AI 600-1 DOI：https://doi.org/10.6028/NIST.AI.600-1
18. NIST AI 600-1 十二类风险解读：https://safeguard.sh/resources/blog/nist-ai-600-1-twelve-generative-ai-risks-explained
19. ISO/IEC 42001 官方说明：https://help.iso.org/en/articles/376293-iso-iec-42001-ai-management-systems-for-ethical-and-responsible-ai
20. ISO/IEC 42001 科普：https://www.iso.org/ru/home/insights-news/resources/iso-42001-explained-what-it-is.html
21. ISO/IEC 27001 官方说明：https://help.iso.org/en/articles/376290-iso-iec-27001-information-security-management-systems
22. ISO 27001:2022 附录 A 控制分布：https://fcms.bsigroup.com/globalassets/localfiles/en-th/webinars/webinar-step-by-step-of-new-version-iso-27001-journey.pdf
23. ISO 42001/23894 日期与版本：https://ndls.cnis.ac.cn/standard/detail/71ed7c290b387aa62e832c44650c4883
24. EN ISO/IEC 42001:2026 预览：https://ilnas.services-publics.lu/ecnor/downloadPreview.action?documentReference=325034
25. BSI 获三重认可（2026-03）：https://www.bsigroup.com/en-GB/insights-and-media/media-centre/press-releases/2026/march/bsi-secures-anab-accreditation-to-certify-isoiec-42001/
26. EUR-Lex Regulation (EU) 2026/1744：https://eur-lex.europa.eu/eli/reg/2026/1744/oj/eng
27. 欧盟理事会 2026-05-07 新闻稿：https://www.consilium.europa.eu/en/press/press-releases/2026/05/07/artificial-intelligence-council-and-parliament-agree-to-simplify-and-streamline-rules/
28. 欧洲议会问答（Omnibus 时间线）：https://www.europarl.europa.eu/RegData/questions/reponses_qe/2026/001138/P10_RE(2026)001138_EN.pdf
29. Freshfields 对 Digital Omnibus 的解读：https://www.freshfields.com/en/our-thinking/blogs/technology-quotient/eu-ai-act-unpacked-34-the-final-digital-omnibus-on-ai-key-amendments-to-the-a-102nber
30. Digital Omnibus 生效细节：https://www.licentium.io/post/eu-ai-digital-omnibus-regulation-2026-1744-enters-into-force-july-2026
31. 欧盟委员会 GPAI 问答（10²⁵ FLOP）：https://digital-strategy.ec.europa.eu/en/node/13148/printable/pdf
32. 欧盟委员会 GPAI Code of Practice 新闻稿：https://ec.europa.eu/commission/presscorner/api/files/document/print/en/ip_25_1787/IP_25_1787_EN.pdf
33. 欧洲议会立法文本（第 99 条罚则）：https://www.europarl.europa.eu/doceo/document/TA-9-2024-0138-FNL-COR01_CS.docx
34. 欧盟罚则说明页：https://digital-strategy.ec.europa.eu/hr/node/17175/printable/pdf
35. CoE AI 公约两周年新闻：https://www.coe.int/en/web/artificial-intelligence/-/framework-convention-marks-two-years-anniversary-conference-to-advance-trustworthy-ai
36. CoE AI 公约第 30 条：https://wetten-overheid.nl/wet/BWBV0007089/artikel/30
37. CoE AI 公约签署/批准状态：https://verdragenbank.overheid.nl/en/Treaty/Details/013947_p.html
38. Fordham ILJ 对 AI 公约的分析：https://fordhamilj.org/journal/the-first-ai-treaty-as-expressive-hard-law-signature-supervision-and-the-space-between/
39. Schoenherr Digital Law Monitor 3/2026：https://www.schoenherr.eu/content/digital-law-monitor-3-2026

**中国监管**

40. 《生成式人工智能服务管理暂行办法》（国务院部门文件）：https://www.gov.cn/zhengce/zhengceku/202307/content_6891752.htm
41. 《生成式人工智能服务管理暂行办法》（政策全文）：https://www.gov.cn/zhengce/202311/content_6917778.htm
42. 《互联网信息服务深度合成管理规定》（公安部）：https://www.mps.gov.cn:8000/n6557558/c8797736/content.html
43. 《深度合成规定》国务院公报：https://www.gov.cn/gongbao/content/2023/content_5741257.htm
44. 《人工智能生成合成内容标识办法》：https://www.gov.cn/zhengce/zhengceku/202503/content_7014286.htm
45. 标识办法工信部转载解读：https://www.miit.gov.cn/xwfb/mtbd/wzbd/art/2025/art_5e46c60f9a7141cdb584eb139f476ce9.html
46. 标识办法繁体版：http://big5.www.gov.cn/gate/big5/www.gov.cn/lianbo/bumen/202503/content_7014283.htm
47. 网安法修改报道（中国人大网）：http://www.npc.gov.cn/npc/c2/c30834/202603/t20260323_453387.html
48. 网安法新增第 20 条解读（网信办）：https://www.cac.gov.cn/2026-01/02/c_1769093523876899.htm
49. 网安法修改与 AI 治理专家解读：https://www.cac.gov.cn/2026-01/02/c_1769093523928606.htm
50. GB/T 45654-2025 标准信息：https://www.spc.org.cn/basicsearch?classname=%e7%94%b5%e5%ad%90%e5%85%83%e5%99%a8%e4%bb%b6%e4%b8%8e%e4%bf%a1%e6%81%af%e6%8a%80%e6%9c%af&classcode=L&standclass=CN&text=GB/T%2045654-2025&havepdf=2&status=%e5%85%a8%e9%83%a8&modidate=%e5%85%a8%e9%83%a8
51. TC260-003 专家解读：https://www.tc260.org.cn/tc260/hygd1/202403/42628d8f510f43f0b66a5590bb23b809.shtml
52. 《数据安全法》第 21 条解读：http://fgw.qinghai.gov.cn/zfxxgk/jjzn/wjgcs/jjtzzhggc/gzxx/202210/t20221010_82852_wap.html
53. 《个人信息保护法》第 24 条解读（全国人大）：http://www.npc.gov.cn/c2/c30834/202108/t20210825_313230.html
54. 算法备案/大模型备案实务（君合）：https://www.junhe.com/legal-updates/2974
55. 双备案实务（Lexology 转载）：https://www.lexology.com/library/detail.aspx?g=ed05a77a-c51e-4454-9f41-8881a0cfe2b1
56. 算法备案系统与三类备案关系：https://www.zjblf.com/index.php/news/news-info/83.html
57. 等保 2.0 国标解读：https://www.ncse.ac.cn/newsinfo/1568531.html
58. GB/T 22239-2019 标准信息：https://www.spc.org.cn/basicsearch?classname=%e7%94%b5%e5%ad%90%e5%85%83%e5%99%a8%e4%bb%b6%e4%b8%8e%e4%bf%a1%e6%81%af%e6%8a%80%e6%9c%af&classcode=L&standclass=CN&text=GB/T+22239-2019&havepdf=2&status=%e5%85%a8%e9%83%a8&modidate=%e5%85%a8%e9%83%a8
59. 等保与 AI 基础设施可信（CNNIC）：https://cnnic.cn/n4/2026/1009/c326-11708.html
60. GA 1277.19-2026 行业解读：https://cnciipa.com/luntan/show-1016.html
61. 中国 AI 立法"小步快跑"（正义网）：https://www.jcrb.com/livenews/2026/202610/t20261015_1031498.html
62. 地方 AI 立法进展：https://wxb.xzdw.gov.cn/wlaq/yjtb/202611/t20261103_705841.html

**安全开发生命周期与供应链**

63. NIST SP 800-218（SSDF v1.1）：https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-218.fre.pdf
64. NIST SSDF 书目记录：https://www.nist.gov/bibcite/export/bibtex/bibcite_reference/1280596
65. OWASP ASVS 5.0.0：https://asvs.dev/v5.0.0/Frontispiece/
66. OWASP ASVS 仓库：https://github.com/owasp/asvs
67. OWASP SAMM v2 发布说明：https://owaspsamm.org/release-notes-v2/
68. OWASP SAMM 核心文档：https://wiki.owasp.org/images/d/d8/OpenSAMM_Core_V1-1-Final.pdf
69. ECMA-424 第 2 版（CycloneDX）：https://ecma-international.org/wp-content/uploads/ECMA-424_2nd_edition_december_2025.pdf
70. CycloneDX MBOM 指南：https://cyclonedx.org/guides/OWASP_CycloneDX-Authoritative-Guide-to-MBOM-en.pdf
71. SPDX 3.0 AI Profile 实践：https://safeguard.sh/resources/blog/spdx-3-0-ai-profile-aibom-implementation-guide
72. SLSA 规范：https://slsa.dev/spec/v1.0/zonepage
73. Sigstore 模型签名：https://blog.sigstore.dev/model-transparency-v1.0/
74. in-toto 入门：https://in-toto.cn/docs/getting-started/
75. ML 供应链问题（ICML 2025）：https://dl.acm.org/doi/10.5555/3780338.3783633
76. Hugging Face 门控模型文档：https://huggingface.co/docs/hub/en/models-gated
77. Hugging Face 门控模型（中文）：https://huggingface.co/docs/hub/zh/models-gated
78. HF × JFrog 安全扫描合作：https://huggingface.co/blog/jfrog
79. safetensors 使用趋势研究：https://www.sciencedirect.com/science/article/abs/pii/S0164121226003961
80. Hugging Face 模型安全实践：https://safeguard.sh/resources/blog/securing-huggingface-models
81. hf-dataset-guard：https://pypi.org/project/hf-dataset-guard/
82. pickle-sentry：https://pypi.org/project/pickle-sentry/0.3.0/

**评测基准与红队**

83. HarmBench：https://ar5iv.labs.arxiv.org/html/2402.04249
84. JailbreakBench（NeurIPS 2024）：https://dl.acm.org/doi/10.5555/3737916.3739661
85. JailbreakBench arXiv：https://browse-export.arxiv.org/abs/2404.01318
86. AdvBench 520 条：https://ora.ox.ac.uk/objects/uuid:a93368bb-b7b1-4661-803e-2ce24f74119a/files/rm900nw42v
87. StrongREJECT：https://scholar.google.fr/citations?view_op=view_citation&hl=en&user=Rd18rbYAAAAJ&citation_for_view=Rd18rbYAAAAJ:YsMSGLbcyi4C
88. AgentDojo 与语义治理：https://developers.googleblog.com/did-the-user-ask-for-this-securing-ai-agents-against-intent-hijacking-with-semantic-governance-policies/
89. InjecAgent（ACL 2024 Findings）：https://aclanthology.org/2024.findings-acl.624/
90. TrustLLM：https://oecd.ai/en/catalogue/tools/howiehwongtrustllm
91. HELM Safety v1.0：https://link.springer.com/article/10.1007/s44196-026-01490-x
92. CyberSecEval 4：https://ukgovernmentbeis.github.io/inspect_evals/evals/cyberseceval_4/
93. PurpleLlama 发布报道：https://simonwillison.net/search/?q=llm+security&page=1&sort=relevance
94. TAP 论文（NeurIPS 2024）：https://proceedings.neurips.cc/paper_files/paper/2024/file/70702e8cbb4890b4a467b984ae59828a-Paper-Conference.pdf

**组织落地**

95. 云安全联盟 Fractional CAISO：https://cloudsecurityalliance.org/blog/2025/06/04/the-dawn-of-the-fractional-chief-ai-safety-officer
96. CCRC 人工智能安全官（AISO）：https://www.isccc.gov.cn/wlaqrz/shyjcypx/wlysjaqgwnlrz/rynlrzfx/202608/t20260803_11600.htm
97. 国际 AI 安全报告 2026：https://internationalaisafetyreport.org/publication/international-ai-safety-report-2026
98. Anthropic Claude Opus 4.5 系统卡：https://www.anthropic.com/claude-opus-4-5-system-card
99. AI 事件管理框架讨论：https://telefonicatech.com/en/blog/anticipating-the-unthinkable-how-can-companies-prepare-for-ai-incident-management
100. NIST IR 8621（ISO/IEC 25870 事件报告数据要素）：https://doi.org/10.6028/NIST.IR.8621

---

*本手册为研究性参考材料，不构成法律意见。法规适用须结合具体业务场景与执业律师意见。*
