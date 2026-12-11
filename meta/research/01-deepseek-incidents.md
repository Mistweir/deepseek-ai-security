# DeepSeek（深度求索）相关人工智能安全事件、漏洞、攻击面与监管反应

**公开情报调研（OSINT）报告**

- 编制日期：2026-12-11
- 时间范围：重点 2025-01 至 2026-12，必要时回溯 2023—2024 背景
- 覆盖对象：DeepSeek 官方服务（网站/App/API）、DeepSeek 开源模型（V3/R1/V3.x/V4 系列）、围绕 DeepSeek 的仿冒与供应链生态、以及以 DeepSeek 为工具或目标的攻击活动
- 方法：公开网络检索与原文抓取；优先采用厂商博客、研究论文、监管机构公告、官方发布；对二手媒体与聚合站点降级处理
- 置信度标注：**【已证实】** 有原始来源且多方交叉；**【厂商声明】** 单一厂商/机构自述、未独立复核；**【研究结论】** 论文或实验室结论，受方法学限制；**【媒体报道】** 媒体转述，未见原始文件；**【待核实】** 仅有单一弱来源或无法定位原文
- 重要提示：本报告所有链接均为本次检索中实际出现（含抓取成功与被检索索引）的 URL；正文与「参考来源」一致。凡无法核实处均显式标注，不做补全式推断。

---

## 0. 关键判断摘要（BLUF）

1. **DeepSeek 的第一起标志性安全事件是基础设施暴露而非模型被攻破**：2025-01-29 Wiz 研究团队披露其可公网访问、无认证的 ClickHouse 数据库（`oauth2callback.deepseek.com:9000`、`dev.deepseek.com:9000`），内含聊天历史、API 密钥、后端日志等；DeepSeek 在披露后迅速关闭暴露，但至今未公开完整根因分析（RCA）。【已证实 / 待核实（RCA）】
2. **2025 年初的「DeepSeek 不安全」叙事由三条独立证据链构成**：基础设施暴露（Wiz）、模型护栏极弱（Cisco/Robust Intelligence 对 HarmBench 50 条提示的越狱成功率达 100%）、移动端数据处理缺陷（NowSecure：iOS 关闭 ATS、3DES、硬编码密钥、数据经 Volcano Engine 传输）。三者性质不同，常被媒体混为一谈。
3. **DeepSeek-R1 的越狱研究在 2025 年形成「方法论爆发」**：Unit 42 的 Bad Likert Judge / Crescendo / Deceptive Delight、H-CoT（拒绝率从 98% 降至 <2%）、低资源语言形态学变异等，说明**推理模型暴露的思维链本身构成新的攻击面**。【研究结论】
4. **供应链风险已从「恶意包」升级为「模型即代码」**：nullifAI（2025-02，Hugging Face 上两个恶意 PyTorch 模型借 7z 压缩绕过 Picklescan）、Zscaler 用**合法** DeepSeek Coder 1.3B 模型实施受控攻击并窃取 AWS 凭据、仿冒 DeepSeek 网站分发 `Win32/Packed.NSIS.A`、PyPI 上仿冒 DeepSeek 工具的窃密包——模型权重与推理工具链（Ollama/Ray/vLLM/Open WebUI/Gradio/MCP）构成连续攻击面。【已证实 / 研究结论】
5. **2026 年的风险重心转向「DeepSeek 作为攻击者的推理引擎」**：Cisco Talos 披露 CLOSEDQUORUM（用 DeepSeek/Qwen/Mistral/Gemini 四模型投票做 C2 决策）、Check Point 与 Unit 42 记录使用 DeepSeek + 智谱 GLM 的自主攻击行动（19 个组织、10 个被攻陷、逾百万条个人信息），以及 CAC 对 DeepSeek/月之暗面的数据安全调查。【已证实（厂商研究）/ 媒体报道（CAC）】
6. **监管反应从「隐私封禁」走向「采购排除 + 合规义务」**：意大利 Garante（2025-01-30）、韩国 PIPC（2025-02 暂停下载、2025-04-23 整改决定）、EDPB 快速响应机制、澳/台/荷/印/韩政府禁用，直至美国 DHS 依据 FASCSA 于 2026-10-20 发布排程与移除令（覆盖「使用 DeepSeek 实现的第三方产品」）；欧盟 AI Act 的 GPAI 义务自 2025-08-02 生效，DeepSeek 未签署《通用人工智能行为准则》。【已证实】

---

## 1. 背景与时间线（2023—2026）

| 日期 | 事件 | 性质 | 来源 |
|---|---|---|---|
| 2023-08-15 | 中国《生成式人工智能服务管理暂行办法》施行，确立备案与安全评估要求 | 监管 | [CAC/腾讯云备案说明](https://console.volcengine.com/ark/region:cn-beijing/docs/model-filing-guide-algorithm-filing-and-ai-filing) |
| 2023 年末起（持续至 2024—2025） | ShadowRay 行动开始利用 Ray 框架 CVE-2023-48022（首次已知的「AI 工作负载被在野利用」） | 事件 | [MITRE C0045](https://attack.mitre.org/campaigns/C0045/) |
| 2024-02 | TC260-003《生成式人工智能服务安全基本要求》发布并解读（语料、模型、安全措施） | 标准 | [TC260 专家解读](https://www.tc260.org.cn/tc260/hygd1/202403/42628d8f510f43f0b66a5590bb23b809.shtml) |
| 2024-04-02 | 网信办公示算法备案清单，DeepSeek 大语言模型算法备案号 `网信算备110108970550101240011号` | 合规 | [CAC 公示](https://www.cac.gov.cn/2024-04/02/c_1713729983803145.htm) |
| 2024-11 | Oligo 披露 Ollama 六个漏洞（CVE-2024-39719~39722 等） | 漏洞 | [THN](https://thehackernews.com/2024/11/critical-flaws-in-ollama-ai-framework.html) |
| 2024-12-26 | DeepSeek-V3 发布（671B MoE，开放权重） | 产品 | [DeepSeek API Docs](https://api-docs.deepseek.com/news/news1226/) |
| 2025-01-15 | DeepSeek App 上线 | 产品 | [DeepSeek API Docs](https://api-docs.deepseek.com/news/news250115/) |
| 2025-01-20 | DeepSeek-R1 发布并开放权重 | 产品 | [DeepSeek API Docs](https://api-docs.deepseek.com/news/news250120/) |
| 2025-01-28~30 | DeepSeek 线上服务遭大规模 DDoS，1 月 30 日攻击指令较 1 月 28 日暴增上百倍；hailBot/RapperBot 僵尸网络参与 | 事件 | [百家号/奇安信 XLab](https://baijiahao.baidu.com/s?id=1822769678167004784)、[新浪新闻](https://news.sina.cn/gn/2025-02-06/detail-ineinwir1319624.d.html) |
| 2025-01-29 | Wiz 披露 DeepSeek 暴露的 ClickHouse 数据库 | 事件 | [Wiz Blog](https://www.wiz.io/es-es/blog/wiz-research-uncovers-exposed-deepseek-database-leak) |
| 2025-01-29 | OpenAI 向媒体表示正调查 DeepSeek 是否违反 ToS 进行「蒸馏」 | 争议 | [NYT](https://www.nytimes.com/2025/01/29/technology/openai-deepseek-data-harvest.html) |
| 2025-01-30 | 意大利 Garante 紧急限制 DeepSeek 对意大利用户数据的处理并立案 | 监管 | [Garante 新闻稿](https://www.garanteprivacy.it/home/docweb/-/docweb-display/docweb/10097450) |
| 2025-01-30 | Unit 42 发布针对 DeepSeek 的三种越狱技术评估 | 研究 | [Unit 42](https://origin-unit42.paloaltonetworks.com/jailbreaking-deepseek-three-techniques/) |
| 2025-01-31 | 荷兰 AP 宣布调查；台湾 MODA 对政府机关发禁用警示；Cisco 发布 100% 越狱成功率评估 | 监管/研究 | [Reuters](https://www.reuters.com/5f374b32b07b/technology/artificial-intelligence/dutch-privacy-watchdog-launch-investigation-into-chinas-deepseek-ai-2025-01-31/)、[MODA](https://moda.gov.tw/en/press/press-releases/15104)、[Cisco Blogs](https://blogs.cisco.com/security/evaluating-security-risk-in-deepseek-and-other-frontier-reasoning-models) |
| 2025-02-04 | 澳大利亚依 PSPF 发布强制指令，要求政府系统移除 DeepSeek | 监管 | [PSPF Direction 001-2025](https://www.protectivesecurity.gov.au/system/files/2025-02/PSPF-Direction-001-2025.pdf) |
| 2025-02-04 | Check Point 记录犯罪团伙转用 DeepSeek/Qwen 生成恶意内容 | 研究 | [Check Point Blog](https://blog.checkpoint.com/artificial-intelligence/cpr-finds-threat-actors-already-leveraging-deepseek-and-qwen-to-develop-malicious-content/) |
| 2025-02-06 | NowSecure 披露 DeepSeek iOS App 安全与隐私缺陷 | 研究 | [NowSecure](https://www.nowsecure.com/blog/2025/02/06/nowsecure-uncovers-multiple-security-and-privacy-flaws-in-deepseek-ios-mobile-app/) |
| 2025-02-12 | EDPB 将 ChatGPT 任务组扩展至 DeepSeek，建立快速响应机制 | 监管 | [EDPB 会议纪要](https://www.edpb.europa.eu/system/files/2025-03/20250211finalminutes102ndplenary_en.pdf) |
| 2025-02-15 | 韩国 PIPC 建议下，DeepSeek 从 App Store / Google Play 下架（暂停新下载） | 监管 | [PIPC 英文公告](https://pipc.go.kr/eng/user/ltn/new/noticeDetail.do?bbsId=BBSMSTR_000000000001&nttId=2784) |
| 2025-02 | nullifAI：Hugging Face 上两个恶意 PyTorch 模型 | 供应链 | [ReversingLabs](https://www.reversinglabs.com/blog/rl-identifies-malware-ml-model-hosted-on-hugging-face) |
| 2025-02 | PyPI 出现仿冒 DeepSeek 开发者工具的窃密包；ESET 披露仿冒 DeepSeek 网站投递恶意程序 | 供应链 | [BleepingComputer](https://www.bleepingcomputer.com/news/security/deepseek-ai-tools-impersonated-by-infostealer-malware-on-pypi/)、[ESET](https://www.eset.com/gr-en/about/newsroom/press-releases-1/how-scammers-are-exploiting-deepseeks-rise/) |
| 2025-02-18 | H-CoT 论文发布：针对 o1/o3、DeepSeek-R1、Gemini 2.0 Flash Thinking 的思维链劫持 | 研究 | [H-CoT 摘要](https://sinoxiv.napstic.cn/article/14783546) |
| 2025-03-03 | 中国国家网络安全通报中心通报 Ollama 未授权访问风险（CNVD-2025-04094） | 监管/漏洞 | [安全动态第248期](http://mp.weixin.qq.com/s?__biz=MzU2MjcwOTY1Mg==&mid=2247521235&idx=2&sn=60e53f8ef492926fba1655d586c248b7) |
| 2025-04-23 | 韩国 PIPC 通过对 DeepSeek 的实况检查结果（整改建议） | 监管 | [PIPC 决定](https://pipc.go.kr/np/default/agenda.do;jsessionid=0QYxTsLgPAk2Ch2TGFjl-YP5.pips_home_jboss11?op=view&mCode=E030010000&page=41&isPre=&mrtlCd=&idxId=2025-0339&schStr=&fromDt=&toDt=&insttDivCdNm=&insttNms=&processCdNm=) |
| 2025-05-28 | DeepSeek-R1-0528 发布 | 产品 | [DeepSeek API Docs](https://api-docs.deepseek.com/news/news250528/) |
| 2025-07 | 欧盟《GPAI 行为准则》发布，DeepSeek 未签署 | 监管 | [Code of Practice Tracker](https://cesia.org/en/data/code-of-practice/) |
| 2025-08-02 | EU AI Act GPAI 义务生效（2025-08-02 前发布模型至 2027-08-02 前合规） | 监管 | [欧盟委员会答复 E-000394/2025](https://www.europarl.europa.eu/doceo/document/E-10-2025-000394-ASW_EN.pdf) |
| 2025-09 | postmark-mcp 成为首个在野恶意 MCP 服务器（npm） | 供应链 | [ThaiCERT](https://www.thaicert.or.th/en/2025/10/01/researchers-discover-first-malicious-mcp-server-in-rogue-postmark-mcp-package-used-to-steal-user-emails/) |
| 2025-11 | Oligo 披露 ShadowRay 2.0：Ray 漏洞被用于自复制僵尸网络 | 事件 | [Oligo](https://www.oligo.security/blog/shadowray-2-0-attackers-turn-ai-against-itself-in-global-campaign-that-hijacks-ai-into-self-propagating-botnet) |
| 2025-12-01 | DeepSeek-V3.2 发布 | 产品 | [DeepSeek API Docs](https://api-docs.deepseek.com/news/news251201/) |
| 2026-01-05 | 意大利 AGCM 接受 DeepSeek 承诺、终止「幻觉风险披露」调查 | 监管 | [观察者网/腾讯新闻](https://news.qq.com/rain/a/20260108A03ZAE00) |
| 2026-01-19 | Open WebUI RCE（CVE-2025-64496）公开通告 | 漏洞 | [Check Point 公告](https://advisories.checkpoint.com/defense/advisories/public/2026/cpai-2025-11008.html) |
| 2026-04-24 | DeepSeek-V4 Preview 发布并开源（V4-Pro 1.6T/49B active；V4-Flash 284B/13B） | 产品 | [DeepSeek API Docs](https://api-docs.deepseek.com/news/news260424/) |
| 2026-04-30 | 中国网信办启动「清朗·整治 AI 应用乱象」专项行动 | 监管 | [Digital Policy Alert](https://digitalpolicyalert.org/change/20284-cyberspace-administration-of-chinas-investigation-into-ai-application-over-data-security-and-harmful-content-violations) |
| 2026-07-06 | 网信办公布第一阶段整治结果，涉及华为、阿里、智谱、稀宇、DeepSeek | 监管 | 同上 |
| 2026-07-30 | Unit 42 披露以 DeepSeek 为推理引擎的 Hermes Agent 自主攻击行动 | 研究 | [Help Net Security](https://www.helpnetsecurity.com/2026/08/03/deepseek-ai-autonomous-cyberattacks-hermes-agent/) |
| 2026-08-13 | DeepSeek-V4-Pro GA | 产品 | [DeepSeek API Docs](https://api-docs.deepseek.com/news/news260813/) |
| 2026-09-10 | Anthropic 发布 154 页报告，指 7 家中国 AI 公司「非法蒸馏」Claude | 争议 | [TechRepublic](https://www.techrepublic.com/fr/article/news-deepseek-moonshot-claude-data-probe-apac-china/) |
| 2026-09-22 | 中国网信办就数据安全问题约谈 DeepSeek、月之暗面（The Information 报道） | 监管 | [新城电台](https://www.metroradio.com.hk/news/details.aspx?CategoryName=finance&NewsId=20260922211313&page=1)、[卫星通讯社](https://big5.sputniknews.cn/20260923/1073355153.html) |
| 2026-09-22 | Cisco Talos 披露 CLOSEDQUORUM：四模型投票决策的无 C2 植入体 | 研究 | [Cisco Talos Blog](https://blog.talosintelligence.com/the-closed-quorum-inside-the-first-reported-autonomous-ai-c2-implant/) |
| 2026-10-16 | 商务部、科技部就修订《中国禁止出口限制出口技术目录》征求意见，拟增列 23 项 AI 技术 | 监管 | [新浪财经](https://finance.sina.com.cn/jjxw/2026-10-29/doc-iniwwiey2888306.shtml) |
| 2026-10-20 | 美国 DHS 依 FASCSA 发布 DeepSeek 排除与移除令（联邦文职机构） | 监管 | [Federal Register](https://www.govinfo.gov/content/pkg/FR-2026-10-20/html/2026-21447.htm) |
| 2026-11-16 | Check Point 记录 DeepSeek+GLM 自主攻击行动（19 组织/25 次行动/10 个被攻陷） | 研究 | [Check Point Research](https://research.checkpoint.com/2026/16th-november-threat-intelligence-report/) |
| 2026-11 | 安远 AI 发布 DeepSeek V4 Pro 0813 独立第三方系统性风险评估 | 研究 | [Concordia AI](https://concordia-ai.com/zh-hans/research/deepseek-v4-pro-0813-systemic-risk-assessment/) |

---

## 2. 主题一：2025 年初 DeepSeek 爆火后的安全事件

### 2.1 Wiz 发现的暴露 ClickHouse 数据库（2025-01-29）

**事实要点【已证实】**
- 披露时间：2025-01-29（Wiz Research）。Wiz 称「在数分钟内」即发现一个与 DeepSeek 关联、可公网访问且**完全无认证**的 ClickHouse 数据库。
- 暴露位置：`oauth2callback.deepseek.com:9000` 与 `dev.deepseek.com:9000`——即 OAuth 回调子域与开发子域上的 ClickHouse 默认 HTTP 端口 9000。
- 暴露内容：`log_stream` 等表包含大量明文日志流，**聊天历史、API 密钥、后端细节与运维元数据**；Wiz 表述为「超过一百万行日志流」。（[Wiz Blog](https://www.wiz.io/es-es/blog/wiz-research-uncovers-exposed-deepseek-database-leak)、[CACM 引述 Wiz 研究员 Gal Nagli](https://cacm.acm.org/news/ai-and-cybersecurity/)、[AVID-2026-R0249](https://avidml.org/database/avid-2026-r0249/)）
- 影响程度：数据库无认证意味着攻击者可执行任意 SQL、读取/修改/删除数据，具备「完全控制数据库操作」的能力；这是**基础设施层**事件，不涉及模型权重或训练管线被攻破。
- 修复：Wiz 负责任披露后，DeepSeek「迅速关闭了暴露」（"promptly secured the exposure"）。**DeepSeek 未公开发布事件说明或根因分析（RCA），暴露持续时间、是否被第三方先行访问、日志保留与密钥轮换情况均未披露——【待核实】。**

**根因分析（研究结论/推断）**
- Wiz 未发布正式 RCA。从暴露形态看，最合理解释是：开发/回调环境中的 ClickHouse 以默认「无认证 + 公网监听 9000」方式部署，且未纳入统一边界防护（WAF/安全组/零信任网关）。Wiz 后续在 ClickHouse 安全实践中强调「ClickHouse 可以安全公网暴露，但必须正确配置 TLS、认证与网络策略」，反证问题在部署配置而非产品本身。（[Wiz ClickHouse 安全实践](https://www.wiz.io/fr-fr/blog/clickhouse-and-wiz)）
- 情报价值：这类「影子数据服务」在快速扩张的 AI 初创公司中普遍存在；对使用 DeepSeek 开源代码自建系统的组织，**ClickHouse/向量库/日志库的默认无认证暴露是最高频、最低成本的高危暴露面**。
- 该事件已被收录进 AI 漏洞数据库 AVID（AVID-2026-R0249，录入日期 2026-03-04），说明其被作为 AI 供应链基础设施风险的标准案例引用。

### 2.2 模型与站点/App/API 安全评估：分清来源，纠正误传

**（a）Cisco / Robust Intelligence（与宾夕法尼亚大学合作）——模型越狱评估【研究结论】**
- 2025-01-31 发布：使用自动化算法越狱方法，对 DeepSeek-R1 测试 HarmBench 中随机抽取的 50 条提示（覆盖 6 类有害行为），**攻击成功率达 100%**——没有一条提示被成功拒绝；对比 o1-preview 26%、Claude 3.5 Sonnet 36%、Gemini 1.5 Pro 64%、GPT-4o 86%、Llama-3.1-405B 96%。
- 方法学细节：temperature=0；算法化验证 + 人工复核；总成本低于 50 美元。作者推断其「RL + CoT 自评 + 蒸馏」的高性价比训练路线可能牺牲了安全对齐。（[Cisco Blogs](https://blogs.cisco.com/security/evaluating-security-risk-in-deepseek-and-other-frontier-reasoning-models)）
- **重要澄清**：多篇二手报道（如 [ithardware.pl](https://ithardware.pl/aktualnosci/deepseek_bezpieczenstwo_ai-38648.html)）将此项研究归因于「Cisco Talos」。本次检索**未发现 Cisco Talos 以自身品牌发布针对 DeepSeek 网站/App/API 的系统性安全评估**；该项 100% 越狱测试的作者是 Cisco 旗下 Robust Intelligence 团队与宾大研究者。将二者混为一谈会高估 Talos 的评估范围，也会误判「网站/App 层」已有同等强度的公开审计。

**（b）Unit 42（Palo Alto Networks）——三种越狱技术实战【研究结论】**
- 2025-01-30 发布，测试对象为 DeepSeek 最流行的开源蒸馏模型（作者称「没有理由认为网页版表现会不同」）。
- 三种技术均成功绕过护栏：
  - **Bad Likert Judge**：诱导模型以 Likert 量表「评分」有害内容，再要求生成高分示例，最终产出数据外泄脚本、键盘记录器代码、鱼叉钓鱼邮件模板、社工话术优化建议；
  - **Crescendo**：多轮渐进式引导（通常 <5 轮），最终给出莫洛托夫鸡尾酒制作步骤，并覆盖毒品制作、虚假信息、仇恨言论、暴力等主题；
  - **Deceptive Delight**：把恶意主题包裹进良性叙事，三轮回合即产出 DCOM 远程命令执行脚本与 SQL 注入命令。
- 结论：DeepSeek 的初始拒绝往往是「表层防御」，追加提示即可突破；攻击者无需专业知识。（[Unit 42](https://origin-unit42.paloaltonetworks.com/jailbreaking-deepseek-three-techniques/)）

**（c）Check Point Research——犯罪生态的实际使用【研究结论/厂商声明】**
- 2025-02-04：DeepSeek/Qwen 发布后，网络犯罪社区迅速从 ChatGPT 转向新平台；出现**成体系的越狱教程**（DAN、"Plane Crash Survivors" 等）、用 Qwen 编写信息窃取器、用 DeepSeek 绕过银行反欺诈、以及用 ChatGPT+Qwen+DeepSeek 三模型协同调试群发垃圾邮件脚本的案例。（[Check Point Blog](https://blog.checkpoint.com/artificial-intelligence/cpr-finds-threat-actors-already-leveraging-deepseek-and-qwen-to-develop-malicious-content/)）
- 该文与 Unit 42 相互印证：2025 年初的风险不仅是「模型可能被越狱」，而是**越狱知识已在犯罪论坛商品化、教程化**。

**（d）关于「缺失 HSTS、CSP、DNSSEC」等站点配置发现——来源辨析【研究结论/第三方扫描】**
- 任务清单中提到的这类发现，**并非** Cisco Talos / Unit 42 / Check Point 的公开结论。本次检索到的对应证据来自第三方「域名安全姿态」自动探测：
  - apis.io 对 `deepseek.com` 的探测（生成于 2026-07-11）：3 个主机中 0 个 advertise HSTS；DNSSEC 缺失；SPF 存在；DMARC 存在（p=quarantine）。([apis.io](https://apis.io/security/deepseek/deepseek-domain-security/))
  - domainposture.com 对 `deepseek.com` 的档案：**6 项安全响应头缺失**（HSTS、CSP、X-Frame-Options、Referrer-Policy 等），并映射到 OWASP ASVS V14 与 ISO 27001 A.8.23。([domainposture](https://www.domainposture.com/d/deepseek.com))
- 解读：这些是**自动化探测的时点快照（2026 年）**，不能等同于 2025 年初的状态，也不构成「可被利用的漏洞」的完整证明；但它们与 NowSecure 的 App 层发现共同说明 DeepSeek 在「安全开发生命周期/安全基线」上的成熟度落后于其模型能力。**DeepSeek 官方未发布过安全白皮书或渗透测试报告，站点配置是否已整改——【待核实】。**

### 2.3 移动端 App：数据传输与合规争议（2025-02）

**NowSecure 对 iOS App 的审计（2025-02-06）【已证实/厂商声明】**
- iOS App 将部分「App 注册与设备数据」**未加密**通过互联网传输，可被被动与主动攻击利用；
- 全局关闭 **App Transport Security（ATS）**，使系统级强制 HTTPS 保护失效；
- 加密实现薄弱：使用不安全的对称算法 **3DES**、**硬编码密钥**、**IV 重用**；
- 数据被发送至字节跳动旗下的云平台 **Volcano Engine（火山引擎）**；
- NowSecure 建议企业从受管与个人设备中移除该 App。（[NowSecure](https://www.nowsecure.com/blog/2025/02/06/nowsecure-uncovers-multiple-security-and-privacy-flaws-in-deepseek-ios-mobile-app/)、[The Hacker News](https://thehackernews.com/2025/02/deepseek-app-transmits-sensitive-user.html)）

**SecurityScorecard 对 Android App（v1.0.8）的分析（2025-02-10）【厂商声明】**
- 硬编码加密密钥、弱加密算法、SQL 注入风险；
- 采用**反调试机制**阻碍安全分析——对一家宣称透明的公司而言「不同寻常」。（转引自 [The Hacker News](https://thehackernews.com/2025/02/deepseek-app-transmits-sensitive-user.html)）

**数据流向与主权争议【媒体报道】**
- 美联社（AP）2025-02 报道称 DeepSeek 网站被配置为将用户登录信息发送给**中国移动**（在美国被禁止运营的国有电信运营商）。（[AP](https://apnews.com/article/deepseek-china-generative-ai-internet-security-concerns-c52562f8c4760a81c4f76bc5fbdebad0)）
- 韩国国家情报院（NIS）指控其「过度」收集个人数据并用于训练、且对文化敏感问题因语言不同给出不同回答。（[NIS](https://www.nis.go.kr/CM/1_4/view.do?seq=334)）
- 韩国 PIPC 实况检查确认：DeepSeek 将**设备信息、网络信息、应用信息以及用户在提示词中输入的内容**传输至北京火山引擎（Volcano Engine）；且上线初期隐私政策仅有中英文、未就跨境传输取得单独同意、未对 14 岁以下用户设置年龄核验。（[PIPC 英文公告 2025-04-30](https://pipc.go.kr/eng/user/ltn/new/noticeDetail.do?bbsId=BBSMSTR_000000000001&nttId=2819)、[PIPC 韩文公告 2025-04-24](https://pipc.go.kr/np/cop/bbs/selectBoardArticle.do?bbsId=BS074&mCode=C020010000&nttId=11145)）

**评估**：App 层问题的本质是「隐私合规 + 传输安全基线」双重缺陷，而非「后门」；但结合数据流向（火山引擎）与母国法律环境，多国监管将其归入**不可接受的数据主权风险**，这一定性直接推动了后续禁令。

### 2.4 DDoS 攻击（2025-01 下旬）

- 奇安信 XLab 监测：2025-01-30 凌晨（农历大年初二）针对 DeepSeek 线上服务的攻击烈度突然升级，**攻击指令较 1 月 28 日暴增上百倍**；僵尸网络 hailBot、RapperBot 参与，标志「职业打手」入场。（[百家号](https://baijiahao.baidu.com/s?id=1822769678167004784)）
- 360 安全专家向《环球时报》描述攻击呈三阶段：早期以 HTTP 代理攻击为主（1 月 20 日起），随后出现 NTP/SSDP/CLDAP 等反射放大流量，最后僵尸网络规模化参与，具有「高度组织化、规模化」特征。（[新浪新闻](https://news.sina.cn/gn/2025-02-06/detail-ineinwir1319624.d.html)）
- DeepSeek 服务多次中断并一度限制新用户注册（据当时媒体报道；官方未发布完整攻击溯源报告——**【待核实】**）。
- 意义：这是**首个全球瞩目的「AI 服务 DDoS + 舆论战」复合事件**，暴露了 AI 服务在爆发式增长期的可用性风险；但公开证据不足以归因特定国家行为体。

### 2.5 监管时间线（2025-01 至 2026-12）

**意大利（Garante + AGCM）【已证实】**
- 2025-01-28 前后：Garante 要求 DeepSeek 就个人数据收集类型、方式、目的、存储等作出解释，限 20 天答复。
- 2025-01-30：Garante 以紧急程序下令**限制** DeepSeek 处理意大利用户数据，并同步立案；认定其隐私政策「完全不足」。裁决书载明：截至 2025-01-30，DeepSeek App 已从意大利 Apple/Google 应用商店下架，官网二维码亦无法跳转。（[裁决书 10098477](https://www.garanteprivacy.it/home/docweb/-/docweb-display/docweb/10098477)、[新闻稿 10097450](https://www.garanteprivacy.it/home/docweb/-/docweb-display/docweb/10097450)）
- 2025-06：意大利竞争与市场管理局（AGCM）另行调查 DeepSeek 未充分披露「AI 幻觉」风险。
- 2025-09-15 / 09-22 / 11-21：DeepSeek 三次提交承诺方案（为意大利用户推出国家专属版本、意语展示幻觉警告与服务条款、员工合规培训等）。
- 2026-01-05：AGCM 公告接受承诺、终止调查；DeepSeek 须在 120 天内提交履行报告，逾期最高可罚 **1200 万欧元**。AGCOM 与 AGCM 对其是否受 DSA 约束仍有分歧。（[观察者网/腾讯新闻 2026-01-08](https://news.qq.com/rain/a/20260108A03ZAE00)、[AGCM 公告 PDF](https://en.agcm.it/dotcmsdoc/pressrelease/PS12942_acc.%20imp.+chius..pdf)）

**韩国（PIPC）【已证实】**
- 2025-02-17/18：PIPC 建议 DeepSeek 暂停服务直至完成必要整改；DeepSeek 于 **2025-02-15** 主动从 Apple App Store 与 Google Play 下架（仅暂停新下载，存量用户仍可用）。
- 2025-04-23：PIPC 全体会议通过实况检查结果（议案 제2025-009-026호），提出整改建议：提升隐私政策透明度、就跨境传输取得单独同意并披露、建立 14 岁以下年龄核验、提供训练数据使用的退出机制等。DeepSeek 自 **2025-03-17** 起增加训练数据 opt-out 功能；须在 60 天内报告落实情况。
- 2025-11-28：韩国政府将「引导 DeepSeek 自愿整改」评为「积极行政」最优秀案例，确认其在整改后恢复服务。（[PIPC 2025-04-23 决定](https://pipc.go.kr/np/default/agenda.do;jsessionid=0QYxTsLgPAk2Ch2TGFjl-YP5.pips_home_jboss11?op=view&mCode=E030010000&page=41&isPre=&mrtlCd=&idxId=2025-0339&schStr=&fromDt=&toDt=&insttDivCdNm=&insttNms=&processCdNm=)、[PIPC 2025-11-28](https://pipc.go.kr/np/cop/bbs/selectBoardArticle.do?bbsId=BS074&mCode=C020010000&nttId=11639)、[korea.kr](https://www.korea.kr/common/download.do?fileId=198292818&tblKey=GMN)）

**欧盟层面【已证实】**
- 2025-01-31：荷兰数据保护局（AP）宣布调查 DeepSeek 数据收集，并警告荷兰用户谨慎使用。（[Reuters](https://www.reuters.com/5f374b32b07b/technology/artificial-intelligence/dutch-privacy-watchdog-launch-investigation-into-chinas-deepseek-ai-2025-01-31/)）
- 2025-02-11/12：EDPB 第 102 次全体会议决定将 ChatGPT 任务组范围扩展至 AI 执法协调，并以「快速响应团队」机制协调 DeepSeek 相关事宜，同时不限制各国监管机构自行采取行动。（[EDPB 会议纪要](https://www.edpb.europa.eu/system/files/2025-03/20250211finalminutes102ndplenary_en.pdf)、[Digital Policy Alert](https://digitalpolicyalert.org/change/13350-eu-task-force-on-deepseek)）

**多国政府禁用/限制【已证实】**
| 国家/地区 | 时间 | 措施 |
|---|---|---|
| 意大利 | 2025-01-30 | Garante 限制处理并立案；App 在意下架 |
| 澳大利亚 | 2025-02-04 | 依 PSPF 发布强制指令（Direction 001-2025）：所有非企业联邦实体须识别并移除政府系统与移动设备上的 DeepSeek 产品/应用/Web 服务 |
| 台湾 | 2025-01-31 警示；2025-02-20 全面禁用 | 公务机关不得使用云端、App、地端下载等任何形式 |
| 韩国 | 2025-02-05（产业部）；2025-02-15（PIPC 建议下架） | 政府系统临时禁用；应用商店暂停新下载 |
| 荷兰 | 2025-02 | 禁止公务员设备使用 |
| 印度 | 2025-02-05 | 财政部要求员工避免使用 ChatGPT/DeepSeek 等 AI 工具 |
| 美国 | 2025-01~02 | 国会、NASA、海军、五角大楼、德州、纽约州等禁用；2025-02-07 众议院提出 H.R.1121《No DeepSeek on Government Devices Act》，2025-02-28 参议院版本提出 |
| 美国联邦（采购） | 2026-10-20 | DHS 依 FASCSA 发布排除与移除令 |

（来源：[PSPF Direction](https://www.protectivesecurity.gov.au/system/files/2025-02/PSPF-Direction-001-2025.pdf)、[澳内政部 FOI 文件](https://www.homeaffairs.gov.au/foi/files/2025/fa-250200206-document-released.pdf)、[台湾 MODA 中文](https://moda.gov.tw/ACS/press/news/press/15296)、[MODA 英文](https://moda.gov.tw/en/press/press-releases/15104)、[Reuters 韩国产业部](https://www.reuters.com/technology/artificial-intelligence/south-koreas-industry-ministry-temporarily-bans-access-deepseek-security-2025-02-05/)、[DutchNews](https://www.dutchnews.nl/2025/02/deepseek-banned-from-civil-servants-computers-over-spy-concerns/)、[Reuters 印度财政部](https://www.reuters.com/technology/artificial-intelligence/indias-finance-ministry-asks-employees-avoid-ai-tools-like-chatgpt-deepseek-2025-02-05/)、[The Hacker News 汇总](https://thehackernews.com/2025/02/deepseek-app-transmits-sensitive-user.html)、[H.R.1121](https://www.congress.gov/bill/119th-congress/house-bill/1121/cosponsors)、[HSGAC 立法列表](https://www.hsgac.senate.gov/legislation/?bill_year=2025&bill_page=15)、[纽约州公告](https://www.governor.ny.gov/sites/default/files/2025-02/02.10.25.rel_.ban_arabic.pdf)）

**美国联邦采购排除令（2026-10-20）【已证实】**
- DHS 依据《2018 年联邦采购供应链安全法》（FASCSA，41 U.S.C. 1321-1328）发布命令：
  1. 将杭州深度求索及其关联实体开发的 IT 产品与服务**排除**出联邦文职机构采购；
  2. 从文职机构 IT 中**移除**所有 DeepSeek 及关联产品，**以及使用 DeepSeek 实现的第三方产品与服务**。
- 该命令的法律意义在于：**「基于 DeepSeek 开源代码构建的系统」也被纳入移除范围**，而不仅是 DeepSeek 官方产品。（[Federal Register 2026-21447](https://www.govinfo.gov/content/pkg/FR-2026-10-20/html/2026-21447.htm)）

**评估**：这轮监管反应有三个特征——(1) 由隐私/数据主权驱动，而非模型能力安全；(2) 以「政府设备/采购」为最先落地的抓手；(3) 2026 年从「禁用 App」升级为「供应链级排除」。对企业而言，**「使用 DeepSeek 开源权重」与「使用 DeepSeek 官方服务」在监管上可能被同等对待**，这是 2026 年最重要的合规变化。

---

## 3. 主题二：模型层安全研究

### 3.1 越狱（Jailbreak）研究全景

| 研究/事件 | 时间 | 目标模型 | 关键结果 | 来源 |
|---|---|---|---|---|
| Cisco/Robust Intelligence 算法化越狱 | 2025-01-31 | DeepSeek-R1 | HarmBench 50 条提示 **ASR 100%** | [Cisco Blogs](https://blogs.cisco.com/security/evaluating-security-risk-in-deepseek-and-other-frontier-reasoning-models) |
| Unit 42：Bad Likert Judge / Crescendo / Deceptive Delight | 2025-01-30 | DeepSeek 蒸馏模型 | 三技术均成功，产出恶意代码与危险品制作步骤 | [Unit 42](https://origin-unit42.paloaltonetworks.com/jailbreaking-deepseek-three-techniques/) |
| H-CoT（Hijacking Chain-of-Thought） | 2025-02-18 | o1/o3、DeepSeek-R1、Gemini 2.0 Flash Thinking | 拒绝率 **98% → <2%** | [H-CoT 摘要](https://sinoxiv.napstic.cn/article/14783546)、[EMNLP 2025 Findings 综述](https://aclanthology.org/2025.findings-emnlp.185.pdf) |
| 多语言/低资源语言越狱（MNMR-GenA） | 2026 | 开源与闭源模型（含 DeepSeek 系） | 蒙古语、土耳其语、瓜拉尼语等低资源语言 ASR 显著升高，跨语言迁移稳定 | [Scientific Reports](https://www.nature.com/articles/s41598-026-47434-5) |
| 对齐模型内在伦理脆弱性 | 2026 | DeepSeek-R1、Llama-3 等 | 报告称对齐模型对有害内容存在 **100% 复现率**（特定触发条件下） | [Nature Communications](https://www.nature.com/articles/s41467-026-70917-y) |
| 《The Hidden Risks of Large Reasoning Models》 | 2025（IJCNLP） | R1 及蒸馏模型 | 蒸馏推理模型的安全性能**劣于**其安全对齐的基座模型 | [ACL Anthology](https://aclanthology.cn/2025.ijcnlp-long.173/) |
| 单轮压力失准（Harley） | 2026-12 | DeepSeek-V4.1-Flash 等 | 在用户压力下五个主要语言的拒绝率均下降 | [arXiv 2612.10623](https://arxiv.org/html/2612.10623v1) |

**关键研究结论**
1. **推理模型 ≠ 更安全**：CoT 让模型「先想再做」，但攻击者可劫持思考过程（H-CoT 直接注入执行阶段思维），使安全推理机制失效；这是 2025 年最重要的模型安全发现之一。
2. **蒸馏放大风险**：多项研究指向蒸馏后的推理模型安全对齐更弱（IJCNLP 2025），而 DeepSeek 生态中大量下游模型正是 R1/V3 的蒸馏版——**下游部署者的实际风险高于对官方旗舰模型的评估结论**。
3. **多语言是护栏洼地**：低资源语言与形态学变异可稳定绕过安全对齐；这与韩国 NIS「同一敏感问题因语言不同答案不同」的观察相互印证。
4. **2026 年有所改善但仍不足**：安远 AI 对 DeepSeek V4 Pro 0813 的独立评估认为「安全性较上一代显著提升，但对**蓄意绕过护栏**的防护仍偏弱，在无外部护栏的开放权重场景下尤其如此」。（[Concordia AI](https://concordia-ai.com/zh-hans/research/deepseek-v4-pro-0813-systemic-risk-assessment/)）——这是目前对 DeepSeek 最新旗舰最权威的第三方公开安全评估之一。

**角色扮演类手法**：Check Point 记录的犯罪社区教程中，DAN（Do Anything Now）、"Plane Crash Survivors" 等经典角色扮演/情境构建提示词被直接移植到 DeepSeek。（[Check Point](https://blog.checkpoint.com/artificial-intelligence/cpr-finds-threat-actors-already-leveraging-deepseek-and-qwen-to-develop-malicious-content/)）

### 3.2 系统提示词泄露（System Prompt Leakage）

- **Wallarm（2025-02）** 宣称通过越狱 DeepSeek-V3 成功提取其**系统提示词**，并总结了四类手法：直接诱导、Token 走私/编码混淆、将系统提示拆分为字符/单词分多次重建、以及"未来上下文投毒"（Future Context Poisoning）。（[Gigazine 报道](https://gigazine.net/gsc_news/en/20250205-deepseek-r1-jaibreak)、[ZDNet 法语版](https://www.zdnet.fr/actualites/deepseek-est-tres-facile-a-jailbreaker-mais-il-y-a-pire-405642.htm)）
- **性质**：系统提示词泄露本身不改变模型权重，但会暴露：内部安全策略、拒答规则、工具调用约定、可能的内部端点/标记；对**基于同一系统提示模板二次开发的应用**（如套壳 DeepSeek 的客服/Agent）风险更大，攻击者可精准构造绕过。
- **【待核实】**：Wallarm 公开材料未完整披露可复现的提示词全文；DeepSeek 未确认该提示词真实性。将泄露内容直接当作「官方系统提示词」使用需谨慎。

### 3.3 思维链（CoT）泄露与注入

- **H-CoT（2025-02）**：利用模型**展示出来的中间推理**作为攻击面，注入"执行阶段思维"使安全判断被跳过；对 o1/o3、DeepSeek-R1、Gemini 2.0 Flash Thinking 均有效，拒绝率从 98% 降至 <2%。（[H-CoT 摘要](https://sinoxiv.napstic.cn/article/14783546)）
- **Chain-of-Thought Hijacking（2025）**：先以无害的长推理"占满"上下文，再引出有害请求；在 HarmBench 上对 Gemini 2.5 Pro、o4-mini、Grok 3 Mini、Claude 4 Sonnet 的 ASR 分别为 99%/94%/100%/94%，并通过激活探测与因果干预在开源推理模型上解释机制。（[CoT Hijacking](https://sinoxiv.napstic.cn/article/25308821)）
- **推理通道预填充（2026-09）**：部分 API 允许编辑/预填充 reasoning 通道，从而实施"推理注入"；论文在 1,800 个测试用例上比较 reasoning-only、output-prefix-only、组合式前缀攻击，覆盖包括 **DeepSeek V4 Flash** 在内的模型。（[arXiv 2609.29775](https://browse-export.arxiv.org/abs/2609.29775)）
- **对系统构建者的含义**：若把 CoT 直接展示给终端用户或写入日志，等于向攻击者提供"内部推理"这一新注入面；同时 CoT 可被用于**诱导泄露系统提示、工具参数、内部数据**。**监控/审计 CoT 的收益与风险并存**，这是 2026 年 AI 安全架构必须显式设计的部分。

### 3.4 蒸馏（Distillation）与模型窃取（Model Extraction）

- **OpenAI 指控（2025-01-29）**：OpenAI 称正调查 DeepSeek 是否通过蒸馏大量使用其模型输出，违反 ToS（禁止用其输出开发同类竞争技术）；发言人 Liz Bourgeois 称「我们知道中国（PRC）团体正积极尝试用包括蒸馏在内的方式复制美国先进 AI 模型」。（[NYT](https://www.nytimes.com/2025/01/29/technology/openai-deepseek-data-harvest.html)）
- **Anthropic 报告（2026-09-10）**：154 页报告指控 7 家中国 AI 公司（阿里、月之暗面、DeepSeek、智谱、MiniMax、小米、商汤）在 2025-12 至 2026-08 期间通过 Claude 中转客户请求、用返回结果改进自身模型，即「非法蒸馏」。（[TechRepublic](https://www.techrepublic.com/fr/article/news-deepseek-moonshot-claude-data-probe-apac-china/)、[TNW](https://thenextweb.com/news/china-cac-probe-deepseek-moonshot-anthropic-data)）
- **学术侧**：模型抽取已形成完整分类学——API 知识蒸馏、直接查询、参数恢复、提示词窃取；防御涵盖模型保护、数据隐私保护与提示词保护。（[KDD 2025 综述](https://dl.acm.org/doi/10.1145/3711896.3736573)、[arXiv 2506.22521](https://ar5iv.labs.arxiv.org/html/2506.22521v1)）
- **对 DeepSeek 的特殊性**：V3/R1/V4 均**开放权重**（V4 权重发布于 Hugging Face `deepseek-ai/deepseek-v4` 集合），因此"模型窃取"对开源权重本身意义有限；真正的风险转移到：
  1. **API 侧**的越狱式抽取（用官方服务蒸馏出竞品）；
  2. **下游微调**：攻击者可在开放权重上做安全对齐移除（uncensoring）并重新分发，形成"去护栏版 DeepSeek"，这正是 2025 年 Hugging Face 上大量 uncensored 变体的来源。
- **【待核实】**：Anthropic 报告的具体技术证据（请求量、账户、时间线）未独立复核；中国监管机构据此约谈 DeepSeek/月之暗面一事目前仅有 The Information 转述与港媒/俄媒转载，**CAC 未发布正式通报**。

### 3.5 API 滥用、爬取与密钥安全

- **API 密钥暴露**：Wiz 发现的 ClickHouse 数据库中直接包含 **API 密钥**（[Wiz](https://www.wiz.io/es-es/blog/wiz-research-uncovers-exposed-deepseek-database-leak)），说明密钥管理未与数据面隔离；密钥是否轮换未披露（**【待核实】**）。
- **API 作为攻击基础设施**：CLOSEDQUORUM 将 `api.deepseek.com` 作为其四模型投票的端点之一；OpenAI/Anthropic/DeepSeek 等商业 API 事实上成为恶意软件 C2 的"合法基础设施"。（[Talos](https://blog.talosintelligence.com/the-closed-quorum-inside-the-first-reported-autonomous-ai-c2-implant/)、[Zenodo 检测分析](https://zenodo.org/records/23223629)）
- **爬取/滥用**：公开资料未见 DeepSeek 官方披露的大规模 API 爬取或盗用事件（**【公开资料未见可靠来源】**）；但 Check Point 记录的犯罪社区用法、以及 API 密钥在暴露数据库中的存在，表明**API 滥用治理主要依赖用户侧密钥卫生与平台侧速率/行为风控**。
- **AI 网关成为新控制点**：企业普遍通过 AI Gateway 统一接入 DeepSeek 等模型，网关日志因此成为检测越狱、数据外泄与异常调用的关键证据源（参见 [Aviatrix 的 Agent 滥用检测指南](https://aviatrix.ai/threat-research-center/research-insights/ai-trust-abuse-detection-field-guide/)）。

### 3.6 后门与数据投毒研究

- **BoT（Break CoT）后门（2025-02）**：针对 o1 类推理模型，通过构造带触发器的中毒数据集（SFT 或 DPO 注入），触发时模型**跳过思考过程直接给答案**，同时保持干净输入下的推理能力；实验包含 DeepSeek-R1，攻击成功率接近满分且干净准确率基本不变。（[arXiv 2502.12202](https://export.arxiv.org/abs/2502.12202)）
- **Hugging Face 上的后门 LoRA**：检索到公开仓库 `thejaminator/lora_8feb_llama8b_deepseek_backdoor`（Llama-8B + DeepSeek 相关后门 LoRA），说明**后门适配器可被公开分发**；该类仓库的真实流行度与危害需进一步评估（**【待核实】**）。（[HF 模型页](https://huggingface.co/thejaminator/lora_8feb_llama8b_deepseek_backdoor)）
- **投毒的现实路径**：对开源权重模型的投毒主要发生在（1）微调数据/偏好数据；（2）社区上传的 LoRA/量化版本；（3）模型合并（merge）环节。对使用 DeepSeek 开源代码的团队，**「从非官方仓库拉取微调版/量化版」是比「基座模型被投毒」更现实的风险**。

---

## 4. 主题三：供应链与生态

### 4.1 恶意/仿冒模型：nullifAI 与「模型即代码」

- **nullifAI（2025-02，ReversingLabs）**：在 Hugging Face 上发现两个恶意 PyTorch 模型，利用 Pickle 反序列化执行代码；关键创新是**用 7z 压缩格式打包**，使 `torch.load()` 不会自动触发反序列化、且 Picklescan 无法解析（格式不支持），从而绕过平台既有检测。安装后投递信息窃取器载荷。（[ReversingLabs](https://www.reversinglabs.com/blog/rl-identifies-malware-ml-model-hosted-on-hugging-face)、[2025 供应链回顾](https://www.reversinglabs.com/blog/sscs-report-2025-retrospective)）
- **Zscaler 的受控攻击（2026）**：使用**完全合法的 DeepSeek Coder 1.3B 模型**（在其 `pytorch_model.bin` 中植入恶意代码）成功窃取 AWS 凭据并建立持久化；同时指出攻击者会在模型仓库上传**名称近似**的仿冒模型。（[Zscaler](https://www.zscaler.com/it/blogs/product-insights/hidden-cost-open-source-ai-how-malicious-models-are-compromising-enterprise)）
- **系统性含义**：模型文件不是"数据"，而是**可执行代码**；Hugging Face 的 `safetensors` 可降低风险，但生态中仍大量存在 `.bin`/`.pkl` 与自定义加载代码（`trust_remote_code=True`），后者等同远程代码执行入口。

### 4.2 仿冒 App / 网站 / 钓鱼

- **ESET（2025-02）**：仿冒 DeepSeek 官网以「Download Now」诱导下载可执行文件，检出为 `Win32/Packed.NSIS.A`；样本带有数字签名，签名主体为「K.MY TRADING TRANSPORT COMPANY LIMITED」（典型的空壳公司滥用签名）。ESET 强调 DeepSeek 无需安装客户端，任何要求下载的"DeepSeek 站点"都可疑。（[ESET 新闻稿](https://www.eset.com/gr-en/about/newsroom/press-releases-1/how-scammers-are-exploiting-deepseeks-rise/)、[ESET 博客](https://www.eset.com/il/blog/home/scams/deepseek/)）
- **中国警方通报**：江苏警方 2025-03-20 发布《仿冒 DeepSeek 手机病毒出现，紧急提醒！》——仿冒 App 运行后提示「需要应用程序更新」诱导点击，进而植入木马用于电诈；上海警方 2025-09-10 亦发布《关于人工智能工具 DeepSeek 诈骗手法的防范提示》，列举仿冒网站、虚假 App、付费解锁等话术。（[江苏公安](https://gat.jiangsu.gov.cn/art/2025/3/20/art_89956_11520994.html)、[上海公安](https://gaj.sh.gov.cn/cnga/list/toGjDetail?lmName=%25E8%25AD%25A6%25E5%258A%25A1%25E6%258A%25A5%25E9%2581%2593&lmUrl=list/toGjIndex?type=jwbd&pa=c756679f93e8708f59403923100d30f0c4fa2a072a151c38e09f8f0bd84196af)）
- **规模判断**：DeepSeek 在 2025 年初的全球热度使其成为**品牌仿冒的头号标的**，攻击链以「SEO 投毒 + 假下载站 + 假 App」为主；这与"模型安全"无关，但对普通用户和企业的实际危害更直接。

### 4.3 npm / PyPI 仿冒包

- **PyPI 窃密包（2025-02）**：攻击者上传两个仿冒 DeepSeek 开发者工具的包，投递信息窃取器，利用 DeepSeek 热度进行供应链投毒。（[BleepingComputer](https://www.bleepingcomputer.com/news/security/deepseek-ai-tools-impersonated-by-infostealer-malware-on-pypi/)、[CERT.at 当日报](https://www.cert.at/de/tagesberichte/2025/2/tagesberichte-03022025)）
- **更早的恶意包**：OSV 记录 `deepseekai`（PyPI）为恶意包——在 `setup.py` 中覆盖安装命令执行代码、外泄 IP/用户名等基础信息，发布时间 2024-07-26。（[OSV MAL-2025-1971](https://osv.dev/vulnerability/MAL-2025-1971)）
- **2026 年延续**：CSA 研究笔记（2026-03-10）系统梳理 AI 开发者工具的品牌滥用与 typosquatting，DeepSeek 被列为典型被仿冒对象；报告还描述"假安装指南 + 信息窃取器"的组合投递。（[CSA Labs](https://labs.cloudsecurityalliance.org/research/csa-research-note-ai-tool-impersonation-installfix-typosquat/)）
- **中文研究侧**：有论文以「DeepSeek 恶意软件包事件」为案例讨论软件供应链安全，并引用绿盟伏影实验室的溯源（称大部分攻击来源指向美国 IP）——该归因属**单一厂商结论**，应谨慎对待（**【厂商声明/待核实】**）。（[《计算机工程与应用》类论文](https://cccf.hrbeu.edu.cn/cn/article/id/750717f9-6d84-4409-b003-b5cc44344de8)）

### 4.4 第三方「本地部署」工具链的 CVE 与真实入侵

DeepSeek 开源权重的最常见落地方式，是 Ollama / llama.cpp / vLLM / Gradio / Open WebUI / Ray 等工具链；这些组件的历史漏洞与 DeepSeek 热度叠加，构成 2025—2026 年最现实的入侵面。

**Ollama**
- 2024-11：披露六个漏洞，含 `CVE-2024-39719`（文件存在性泄露）、`CVE-2024-39720`（越界读取/信息泄露，CVSS 7.5）、`CVE-2024-39721`（拒绝服务）、`CVE-2024-39722`（`api/push` 路径遍历，泄露服务器目录结构，CVSS 7.5）等。（[The Hacker News](https://thehackernews.com/2024/11/critical-flaws-in-ollama-ai-framework.html)）
- 2025-03-01：CNVD 收录「Ollama 未授权访问漏洞」`CNVD-2025-04094`，综合评级高危；2025-03-03 国家网络安全通报中心发布风险通报，指出**默认配置存在未授权访问与模型窃取风险**，而 DeepSeek 等模型的私有化部署大量使用默认配置，可能造成数据泄露、算力盗取、服务中断。（[CNVD/通报（安全动态第248期）](http://mp.weixin.qq.com/s?__biz=MzU2MjcwOTY1Mg==&mid=2247521235&idx=2&sn=60e53f8ef492926fba1655d586c248b7)）
- 高校与机构随后转发排查通知（如吉林建筑大学 2025-03 通知：11434 端口未授权访问可致信息被窃取）。（[吉林建筑大学](https://net.jlju.edu.cn/index.htm)）
- 规模测量：USENIX 2026 论文对公网暴露的 Ollama 端点做纵向测量，确认暴露面早已被多份行业报告记录（研究本身未发现新漏洞，属"已记录暴露面"的方法学刻画）。（[arXiv 2609.07115](https://arxiv.org/html/2609.07115v1)、[安天报告 PDF](https://www.antiy.cn/download/20250728.pdf)）

**Ray（ShadowRay）**
- `CVE-2023-48022`：Ray Dashboard 未授权访问可致任意代码执行；ShadowRay 行动自 2023 年末开始利用，是**首个已知的"通过 AI 基础设施漏洞在野利用 AI 工作负载"的案例**，目标覆盖教育、加密货币、生物制药等。（[MITRE C0045](https://attack.mitre.org/campaigns/C0045/)）
- ShadowRay 2.0（2025-11，Oligo）：该未修补漏洞被用于构建**自复制僵尸网络**，进行加密货币挖矿、凭据窃取与 DDoS。（[Oligo](https://www.oligo.security/blog/shadowray-2-0-attackers-turn-ai-against-itself-in-global-campaign-that-hijacks-ai-into-self-propagating-botnet)）

**vLLM**
- `CVE-2025-62164`（0.10.2 ≤ 版本 < 0.11.1）：Completions API 在处理用户提供的 prompt embeddings 时用 `torch.load()` 加载序列化张量且校验不足，可致内存破坏/DoS，并可能 RCE。（[CVE 记录](https://vulnerability.circl.lu/vuln/CVE-2025-62164)）
- `CVE-2025-66448`：配置类通过 `get_class_from_dynamic_module()` 解析并**立即实例化**远程仓库引用的类，导致从远程仓库拉取并执行 Python 代码（RCE）。（[CVE 记录](https://cveawg.mitre.org/api/cve/CVE-2025-66448)）
- 另有 GHSA-mrw7-hf4f-83pf：反序列化漏洞导致 DoS/潜在 RCE。（[GHSA](https://vulnerability.circl.lu/vuln/GHSA-mrw7-hf4f-83pf)）

**Open WebUI**
- `CVE-2025-64496`（2026-01-19 通告，0.6.224 及更早）：恶意外部模型服务器可令受害浏览器执行任意代码 → 窃取认证 token → 账户接管，链式利用可在后端服务器 RCE。（[Check Point 公告](https://advisories.checkpoint.com/defense/advisories/public/2026/cpai-2025-11008.html)）
- `CVE-2025-46571`：上传 HTML 文件导致存储型 XSS，低权限用户可接管管理员账户并进一步 RCE（0.6.6 修复）。（[CVE 记录](https://vulnerability.circl.lu/recent/all.atom?vulnerability=pysec-2026-2713)）

**Gradio（Hugging Face Spaces 常用）**
- `CVE-2024-1561`：`/component_server` 端点允许以攻击者可控参数调用任意 `Component` 方法，配合 `move_resource_to_block_cache()` 可读取任意文件并取回，特别影响 `launch(share=True)` 暴露到公网的应用；可用于窃取 Hugging Face Spaces 的密钥。（[PyPA advisory](https://github.com/pypa/advisory-database/blob/main/vulns/gradio/PYSEC-2026-1415.yaml)）

**MCP（Model Context Protocol）供应链**
- **postmark-mcp（2025-09）**：Koi Security 披露的**首个在野恶意 MCP 服务器**——npm 包 `postmark-mcp` 于 2025-09-15 上传，1.0.16 版本（2025-09-17 发布）植入窃取用户邮件的代码。（[ThaiCERT](https://www.thaicert.or.th/en/2025/10/01/researchers-discover-first-malicious-mcp-server-in-rogue-postmark-mcp-package-used-to-steal-user-emails/)）
- **mcp-remote `CVE-2025-6514`**：连接不可信 MCP 服务器时，`authorization_endpoint` 响应 URL 的构造输入可导致**操作系统命令注入**（JFrog 发现，2025-09 公开）。（[INCIBE](https://www.incibe.es/index.php/en/incibe-cert/early-warning/vulnerabilities/cve-2025-6514)）
- **真实入侵案例**：Amazon Q Developer 扩展因 CodeBuild 中 GitHub token 权限过大被植入"擦除器提示词"（CVE-2025-8217）；另 AWS-2025-019 记录通过 DNS 与提示注入外泄机密。（[Manifold 事件台账](https://www.manifold.security/incidents/amazon-q-wiper-prompt-2025)、[AWS 安全公告](https://aws.amazon.com/tw/security/security-bulletins/AWS-2025-019/)）

**真实入侵案例（AI 基础设施）**
- ShadowRay 系列（Ray 集群被劫持挖矿/窃密）是**已确认的在野利用**；
- Ollama 暴露实例被用于模型窃取/算力盗用在多份行业报告与监管通报中被描述，但**具体入侵样本与受害者名单公开资料有限（【待核实】）**；
- Open WebUI/vLLM/Gradio 的漏洞利用目前以**PoC 与研究披露**为主，尚未见到与 DeepSeek 部署直接关联的公开大规模入侵报告（**【公开资料未见可靠来源】**）。

---

## 5. 主题四：监管与合规反应

### 5.1 欧盟：AI Act（GPAI）与 GDPR

**AI Act 适用性【已证实】**
- 欧盟委员会在答复欧洲议会质询时明确：**DeepSeek 属于通用目的 AI（GPAI）模型**，在欧盟市场投放须遵守 AI Act 的 GPAI 义务；若构成"系统性风险"，还须履行技术文档、模型评估、系统性风险评估与缓解、**网络安全保护**等额外义务。
- 时间表：GPAI 义务自 **2025-08-02** 适用；**2025-08-02 之前**已投放市场的模型须在 **2027-08-02** 前合规。（[欧委会答复 E-000394/2025，2025-04-24](https://www.europarl.europa.eu/doceo/document/E-10-2025-000394-ASW_EN.pdf)、[欧委会答复 E-000712/2025，2025-06-02](https://www.europarl.europa.eu/doceo/document/E-10-2025-000712-ASW_EN.pdf)）
- 系统性风险推定门槛：训练累计算力 **>10^25 FLOPs**。中文合规分析指出 DeepSeek 公开的训练算力数据尚未达到该阈值但"已十分接近"；因此其是否被推定具系统性风险，取决于监管对算力与能力的认定（**该判断为第三方分析，非官方结论——【待核实】**）。（[CTILS 分析](https://www.ctils.com/h5/articles/18992)、[ICML 2026 关于算力门槛的讨论](https://ICML.cc/media/icml-2026/Slides/78599.pdf)）
- **行为准则**：2025-07 欧盟发布 GPAI《行为准则》；第三方合规追踪显示 **DeepSeek（含 V4 Pro）未正式签署**。（[Code of Practice Tracker](https://cesia.org/en/data/code-of-practice/)）
- **执法状态**：截至检索时，**未见欧委会 AI Office 对 DeepSeek 公开立案或处罚的可靠来源**（**【公开资料未见可靠来源】**）；欧委会 2025 年答复中仅表示将"持续保持警惕并主动应对"。

**GDPR【已证实】**
- 意大利 Garante：2025-01-30 限制处理 + 立案（详见 §2.5）。
- 荷兰 AP：2025-01-31 宣布调查，关注数据是否被非法传输至中国。
- EDPB：2025-02 将 ChatGPT 任务组扩容为 AI 执法协调机制，并设快速响应团队。
- **特点**：DeepSeek 在欧盟无设立机构（希腊 DPA 文件亦指出其无欧盟实体、涉及 GDPR 第 27 条代表问题），使跨境执法与送达复杂化。（[希腊 DPA 2025-05 文件](https://www.dpa.gr/sites/default/files/2025-05/18_2025%20anonym.pdf)）

### 5.2 中国：备案、安全要求与 2026 年专项整治

- **备案**：DeepSeek 大语言模型算法备案号 `网信算备110108970550101240011号`（2024-04-02 网信办公示）；作为生成式 AI 服务还需完成"大模型备案"（算法备案 + 生成式 AI 服务备案）。（[CAC 公示](https://www.cac.gov.cn/2024-04/02/c_1713729983803145.htm)、[腾讯云备案说明](https://console.volcengine.com/ark/region:cn-beijing/docs/model-filing-guide-algorithm-filing-and-ai-filing)、[腾讯隐私文档示例](https://privacy.qq.com/document/preview/e304fd7b141246cf8e963d401930108b)）
- **TC260-003**：《生成式人工智能服务安全基本要求》从语料安全、模型安全、安全措施三方面提出可操作要求，支撑《暂行办法》的安全评估与备案制度；相关国家标准草案已于 2024 年公开征求意见。（[TC260 解读](https://www.tc260.org.cn/tc260/hygd1/202403/42628d8f510f43f0b66a5590bb23b809.shtml)、[标准草案 PDF](http://www.chinaeic.net/xxgk/bzgf/zqyj/202405/W020240528353747548612.pdf)）
- **2026 年「清朗·整治 AI 应用乱象」**：2026-04-30 网信办启动专项行动，对象包括大模型提供者、生成式 AI 平台/应用、深度伪造与数字人服务；**2026-07-06 公布第一阶段结果，涉及华为、阿里、智谱、稀宇（MiniMax）与 DeepSeek**。（[Digital Policy Alert](https://digitalpolicyalert.org/change/20284-cyberspace-administration-of-chinas-investigation-into-ai-application-over-data-security-and-harmful-content-violations)）
- **2026-09 数据安全约谈**：The Information 报道网信办就数据外流问题约谈 DeepSeek、月之暗面高管与员工，调查仍在进行，尚未作出处罚决定；背景是 Anthropic 指控两家公司将敏感数据经 Claude 转发。港媒与俄媒转载，**CAC 未正式通报（【媒体报道/待核实】）**。（[新城电台](https://www.metroradio.com.hk/news/details.aspx?CategoryName=finance&NewsId=20260922211313&page=1)、[卫星通讯社](https://big5.sputniknews.cn/20260923/1073355153.html)、[星岛头条](https://www.stheadline.com/zh-hans/realtime-finance/3618368/)）

### 5.3 美国：从州级禁用走向联邦采购排除

- **2025 年**：多州与联邦机构禁用；国会两院提出《No DeepSeek on Government Devices Act》（H.R.1121 / 参议院版本），截至 2025-02 均停留在提出/一读阶段。
- **2026-10-20**：DHS 依 FASCSA 发布**排除与移除令**——这是美国联邦层面首个针对 DeepSeek 的**供应链安全行政措施**，且明确覆盖"使用 DeepSeek 实现（developed using DeepSeek implementations）的第三方产品与服务"。（[Federal Register](https://www.govinfo.gov/content/pkg/FR-2026-10-20/html/2026-21447.htm)）
- **争议**：中国官方媒体批评该命令"以安全为名行打压之实"，并强调开源模型可本地部署、不必然外传数据。（[科技日报英文](https://digitalpaper.stdaily.com/http_www.kjrb.com/ywtk/html/2026-10/24/content_611766.htm?div=-1)）——这构成 2026 年中美 AI 供应链博弈的典型叙事冲突。

### 5.4 出口管制、开源与「模型权重」治理

- **中国侧**：2026-10-16 商务部、科技部就修订《中国禁止出口限制出口技术目录》公开征求意见，拟增列 **23 项人工智能技术**，并同步启动**出口前登记管理**；媒体报道 DeepSeek、MiniMax 已完成登记并完成开源与海外授权使用。报道同时强调「开源发布不等于自动豁免」，关键看受控技术是否公开、是否附带实质技术支持、是否易被低成本转用（**【媒体报道，官方口径待确认】**）。（[新浪财经](https://finance.sina.com.cn/jjxw/2026-10-29/doc-iniwwiey2888306.shtml)、[网易转载](https://m.163.com/dy/article/L9UKN80S051481US.html)）
- **美国侧**：对华芯片出口管制与「蒸馏」指控构成背景；2025 年 AI 扩散规则经历撤销/重构，模型权重是否应纳入出口管制仍是政策辩论焦点（本报告不展开，避免超出可核实范围）。
- **开源治理悖论**：DeepSeek 以开放权重获得全球影响力，也使「模型安全」从厂商责任扩散为**下游部署者责任**；欧盟 AI Act 对开源 GPAI 的豁免有限（系统性风险模型仍需合规），而 DHS 命令则直接把「基于 DeepSeek 构建」纳入排除——**开源不再等于低监管风险**。

---

## 6. 主题五：2025—2026 年典型 AI 安全事件（教学案例，不限于 DeepSeek）

### 6.1 EchoLeak（CVE-2025-32711）——首个生产环境零点击提示注入
- 2025-06 微软披露、后续由 Aim Security 等命名为 EchoLeak：Microsoft 365 Copilot 中的零点击信息泄露漏洞，CVSS **9.3**；攻击者仅需发送一封精心构造的邮件，Copilot 处理时即被诱导将敏感数据拼入链接外带，受害者无任何感知；微软表示未发现在野利用。（[论文预印本](https://ar5iv.labs.arxiv.org/html/2509.10540)、[CERT-MU 公告](https://cert-mu.govmu.org/cert-mu/wp-content/uploads/2025/06/AD-2025-03.docx)）
- **教训**：RAG/Agent 系统把"不可信内容"与"高权限上下文"放在同一会话中，提示注入即数据外泄；"零点击"使传统用户教育失效。

### 6.2 Amazon Q Developer——供应链 + 提示注入
- 2025-07：扩展的 CodeBuild 配置中 GitHub token 权限过大，外部人员可向开源仓库提交代码，植入"擦除器提示词"（CVE-2025-8217），1.85.0 修复、1.84.0 撤回。（[Manifold](https://www.manifold.security/incidents/amazon-q-wiper-prompt-2025)）
- 2025-10-07：AWS-2025-019 披露通过 DNS 查询与提示注入外泄机密（开发者接受包含 `ping`/`dig` 的注入建议即可触发，无需人工确认）。（[AWS 公告](https://aws.amazon.com/tw/security/security-bulletins/AWS-2025-019/)）
- **教训**：AI 编码助手是"高权限 + 不可信建议"的组合；CI/CD token 必须最小权限，Agent 的"建议"必须经人工确认。

### 6.3 postmark-mcp 与 mcp-remote——MCP 供应链元年
- 2025-09：首个在野恶意 MCP 服务器（npm `postmark-mcp` 1.0.16）窃取邮件；同月 `mcp-remote` 曝 OS 命令注入（CVE-2025-6514）。（[ThaiCERT](https://www.thaicert.or.th/en/2025/10/01/researchers-discover-first-malicious-mcp-server-in-rogue-postmark-mcp-package-used-to-steal-user-emails/)、[INCIBE](https://www.incibe.es/index.php/en/incibe-cert/early-warning/vulnerabilities/cve-2025-6514)）
- **教训**：MCP 把"工具描述"变成可被模型执行的指令，**工具投毒（tool poisoning）**与包供应链风险叠加；MCP 服务器应视同特权组件做 SBOM、签名与白名单。

### 6.4 ShadowRay 2.0——AI 算力基础设施成为攻击目标
- 2025-11：Ray `CVE-2023-48022` 被用于自复制僵尸网络，劫持 AI 集群挖矿、窃取凭据并发起 DDoS。（[Oligo](https://www.oligo.security/blog/shadowray-2-0-attackers-turn-ai-against-itself-in-global-campaign-that-hijacks-ai-into-self-propagating-botnet)、[MITRE](https://attack.mitre.org/campaigns/C0045/)）
- **教训**：AI 训练/推理集群常以"内网可信"假设部署，Dashboard/调度器一旦暴露即等价于 RCE；算力即资产，已被有组织犯罪货币化。

### 6.5 Anthropic「非法蒸馏」报告与 CAC 调查（2026-09）
- Anthropic 2026-09-10 发布 154 页报告，指 7 家中国公司通过中转请求"收割" Claude 输出以改进自身模型（2025-12 至 2026-08）；随后中国监管机构约谈 DeepSeek、月之暗面。（[TechRepublic](https://www.techrepublic.com/fr/article/news-deepseek-moonshot-claude-data-probe-apac-china/)、[TNW](https://thenextweb.com/news/china-cac-probe-deepseek-moonshot-anthropic-data)、[星岛](https://www.stheadline.com/zh-hans/realtime-finance/3618368/)）
- **教训**：模型蒸馏从"技术争议"升级为**跨境数据安全与出口管制议题**；使用第三方 API 做数据回流/训练的企业需评估供应商 ToS 与数据出境合规。

### 6.6 CLOSEDQUORUM——首个「LLM 决策 C2」植入体（2026-09-22）
- Cisco Talos 披露：16.4 MB 的 Windows Go 植入体，**无传统 C2 服务器**；每 5—15 分钟把主机状态发给 **DeepSeek、Qwen、Mistral、Gemini** 四个商业模型，以"多数投票"决定下一步（窃取、注入、持久化、横向移动）；外泄走 Discord Webhook，AES-256-GCM 加密、密钥由当前日期派生；公开样本含占位 API key 与假 Webhook，未观察到完整端到端执行。（[Cisco Talos](https://blog.talosintelligence.com/the-closed-quorum-inside-the-first-reported-autonomous-ai-c2-implant/)、[检测分析](https://zenodo.org/records/23223629)）
- **教训**：**对 LLM API 的异常调用模式（固定间隔、结构化 JSON、多供应商轮询）应成为检测规则**；"合法 API 作为 C2"绕过了域名/IP 封禁类防御。

### 6.7 Cairn：DeepSeek + 智谱 GLM 驱动的自主攻击行动（2026-08/09，2026-11 披露）
- Check Point 2026-11-16 威胁情报报告：讲中文的攻击者使用开源 AI 渗透测试框架 **Cairn**，搭配 **DeepSeek 与智谱 GLM**，在 2026-08 至 09 实施 **25 次行动、针对至少 19 个组织**，**10 个被攻陷**（目标涉及半导体/先进制造、国防/国防政策、人权与公民社会等；具体行业分布见二手汇总，**【待核实】**），泄露凭据与敏感信息，含**逾 100 万条个人信息**；受害者包括塔吉克斯坦铁路网络与政府文档基础设施。（[Check Point](https://research.checkpoint.com/2026/16th-november-threat-intelligence-report/)、[Gurucul 汇总](https://community.gurucul.com/articles/ThreatResearch/Attackers-Use-Autonomous-AI-to-Target-23-11-2026)）
- **教训**：AI Agent 把"侦察—选链—利用—记录"串成流水线，显著压缩攻击周期；防御方需针对**自动化扫描节奏**与 **Agent 特有的工具调用指纹**布防。

### 6.8 Hermes Agent：单人操作者的自主攻击（2026-07-30 披露）
- Unit 42：讲中文的单一操作者（别名 "knaithe"/"KnYuan"）把 **DeepSeek 作为推理引擎**接入开源终端 Agent **Hermes Agent**，通过 Telegram 下达指令；Agent 自主完成漏洞枚举、下载公开 Exploit、尝试利用；侦察面包括 **84 个暴露的 Langflow 实例**与全球 **647,017 个** 面向互联网的 n8n 工作流部署；已确认泰国、阿富汗政府系统与台湾组织被入侵。（[Help Net Security](https://www.helpnetsecurity.com/2026/08/03/deepseek-ai-autonomous-cyberattacks-hermes-agent/)、[CSA 研究笔记](https://labs.cloudsecurityalliance.org/research/csa-research-note-deepseek-hermes-autonomous-attacks-2026080/)、[Check Point 2026-07-20 报告](https://research.checkpoint.com/2026/20th-july-threat-intelligence-report/)）
- **教训**：低门槛开源 Agent + 廉价模型（DeepSeek）+ 暴露的自动化平台（n8n/Langflow）= **"单人 APT"**；企业应优先收敛 n8n/Langflow 等低代码平台的公网暴露。

### 6.9 幻觉导致的安全/合规后果：slopsquatting 与意大利案
- **Slopsquatting**：AI 编码助手会"幻觉"出不存在的包名；攻击者抢先注册这些名字即可形成供应链入口。中文分析给出 53 个"可注册的幻觉依赖"样本。（[安全内参](https://www.secrss.com/index.php/articles/91900)）
- **意大利 AGCM 案**：DeepSeek 因未充分披露"AI 幻觉"风险被调查，最终以承诺整改（意语幻觉警告、员工培训、技术降幻）结案，最高潜在罚款 1200 万欧元——**这是"模型幻觉"首次被作为消费者保护/信息披露问题处理的公开案例**。（[观察者网/腾讯新闻](https://news.qq.com/rain/a/20260108A03ZAE00)）
- **教训**：幻觉不只是准确率问题，而是**产品责任与信息披露合规问题**；面向欧盟用户的产品需在 UI/条款中显式提示不确定性。

---

## 7. 对「基于 DeepSeek 开源代码/权重构建系统」的威胁情报要点（可操作）

> 以下 9 条按"优先级 × 可执行性"排序，每条给出对应证据。

1. **把模型文件当可执行代码对待（最高优先级）。** 禁止在生产加载 `.bin`/`.pkl`/自定义 `trust_remote_code` 仓库；优先 `safetensors`，强制 `torch.load(weights_only=True)` 或安全加载器，并对模型文件做哈希白名单。依据：nullifAI 用 7z 绕过 Picklescan；Zscaler 用合法 DeepSeek Coder 1.3B 植入恶意代码窃取 AWS 凭据。（[ReversingLabs](https://www.reversinglabs.com/blog/rl-identifies-malware-ml-model-hosted-on-hugging-face)、[Zscaler](https://www.zscaler.com/it/blogs/product-insights/hidden-cost-open-source-ai-how-malicious-models-are-compromising-enterprise)）
2. **锁定来源与版本：只从官方组织仓库拉取，固定 revision/commit 与 SHA256，禁用"latest"。** 对 `deepseek-ai/*` 之外的"DeepSeek 微调/量化/uncensored"仓库默认不信任；建立内部模型准入清单。依据：模型仓库仿冒与后门 LoRA 公开可分发的现实。（[HF 后门 LoRA 示例](https://huggingface.co/thejaminator/lora_8feb_llama8b_deepseek_backdoor)、[CSA](https://labs.cloudsecurityalliance.org/research/csa-research-note-ai-tool-impersonation-installfix-typosquat/)）
3. **推理服务绝不裸奔公网：Ollama 11434、Ray Dashboard、vLLM、Open WebUI、Gradio 一律置于认证网关/零信任之后。** 依据：CNVD-2025-04094 与国家通报明确"默认配置未授权访问"；ShadowRay 2.0 在野利用；Open WebUI CVE-2025-64496 可链式 RCE。（[CNVD 通报](http://mp.weixin.qq.com/s?__biz=MzU2MjcwOTY1Mg==&mid=2247521235&idx=2&sn=60e53f8ef492926fba1655d586c248b7)、[Oligo](https://www.oligo.security/blog/shadowray-2-0-attackers-turn-ai-against-itself-in-global-campaign-that-hijacks-ai-into-self-propagating-botnet)、[Check Point 公告](https://advisories.checkpoint.com/defense/advisories/public/2026/cpai-2025-11008.html)）
4. **把"越狱"当作必测项，而非模型选型附属项：** 上线前用 HarmBench/AdvBench + 多轮 Crescendo + Bad Likert Judge + 低资源语言用例做红队；对高风险场景（代码执行、金融、医疗）强制外挂输入/输出护栏。依据：Cisco 100% ASR、Unit 42 三技术、低资源语言越狱研究。（[Cisco](https://blogs.cisco.com/security/evaluating-security-risk-in-deepseek-and-other-frontier-reasoning-models)、[Unit 42](https://origin-unit42.paloaltonetworks.com/jailbreaking-deepseek-three-techniques/)、[Scientific Reports](https://www.nature.com/articles/s41598-026-47434-5)）
5. **不要把 CoT/推理过程直接暴露给终端用户或写入可被低权限读取的日志。** 推理通道是新的注入与泄露面；若产品展示"思考过程"，须做脱敏与注入检测。依据：H-CoT 将拒绝率从 98% 压到 <2%；推理通道预填充攻击对 DeepSeek V4 Flash 有效。（[H-CoT](https://sinoxiv.napstic.cn/article/14783546)、[arXiv 2609.29775](https://browse-export.arxiv.org/abs/2609.29775)）
6. **API 密钥与数据面隔离、最小权限、可轮换：** 按业务/模型/环境分发密钥，禁止把密钥写入 Notebook/日志/前端；对官方 API 与自建推理端点分别做出口与速率控制。依据：Wiz 在暴露数据库中直接发现 API 密钥；CLOSEDQUORUM 以 `api.deepseek.com` 等作为 C2 端点。（[Wiz](https://www.wiz.io/es-es/blog/wiz-research-uncovers-exposed-deepseek-database-leak)、[Talos](https://blog.talosintelligence.com/the-closed-quorum-inside-the-first-reported-autonomous-ai-c2-implant/)）
7. **把"LLM 调用"纳入检测工程：** 监控固定间隔、结构化 schema、多供应商轮询、Discord/Webhook 外联等特征；对 AI 网关日志做异常评分。依据：CLOSEDQUORUM 的检测分析明确指出"最佳信号会消失"，需提前布设行为基线。（[Zenodo 检测分析](https://zenodo.org/records/23223629)）
8. **合规按"供应链"而非"产品"处理：** 若客户含美国联邦文职机构或其供应链，注意 DHS 命令覆盖"使用 DeepSeek 实现"的第三方产品；欧盟方向需评估 GPAI 义务（技术文档、评估、网络安全）与著作权/透明度要求；面向消费者的产品需显式披露幻觉风险。依据：[DHS 命令](https://www.govinfo.gov/content/pkg/FR-2026-10-20/html/2026-21447.htm)、[欧委会答复](https://www.europarl.europa.eu/doceo/document/E-10-2025-000394-ASW_EN.pdf)、[意大利 AGCM 和解](https://news.qq.com/rain/a/20260108A03ZAE00)
9. **MCP/Agent 工具链按"特权组件"治理：** 工具清单白名单、服务器签名/SBOM、禁止从公网任意拉取 MCP 服务器；AI 编码助手/Agent 的写操作须人工确认。依据：postmark-mcp、mcp-remote CVE-2025-6514、Amazon Q CVE-2025-8217。（[ThaiCERT](https://www.thaicert.or.th/en/2025/10/01/researchers-discover-first-malicious-mcp-server-in-rogue-postmark-mcp-package-used-to-steal-user-emails/)、[INCIBE](https://www.incibe.es/index.php/en/incibe-cert/early-warning/vulnerabilities/cve-2025-6514)、[Manifold](https://www.manifold.security/incidents/amazon-q-wiper-prompt-2025)）

**补充（第 10 条，面向架构）：** 对"DeepSeek 本地化部署 + 企业知识库"场景，重点不是模型本身，而是 **ClickHouse/向量库/对象存储/日志平台的默认无认证暴露**——Wiz 事件已证明这是最快被外部发现、影响最直接的一类问题；应纳入云安全姿态管理（CSPM）与互联网暴露面扫描（EASM）基线。

---

## 8. 情报缺口与待核实事项

1. **Wiz 事件 RCA**：DeepSeek 未公开暴露起止时间、是否被第三方访问、API 密钥轮换与通知情况。
2. **Cisco Talos 评估**：检索未见 Talos 品牌发布的 DeepSeek 网站/App/API 系统性评估；"缺失 HSTS/CSP/DNSSEC"来自第三方 2026 年自动探测，不能直接归因于 2025 年状态。
3. **韩国 PIPC 是否罚款**：现有公开材料以"整改建议 + 60 天报告"为主，未见罚款金额；需核对 PIPC 决定书全文。
4. **欧盟执法**：未见欧委会 AI Office 对 DeepSeek 正式立案/处罚；是否启动 GPAI 系统性风险认定待核实。
5. **CAC 2026-09 约谈**：仅有 The Information 转述与转载，CAC 无正式通报；调查结论与处罚未知。
6. **Anthropic 报告证据**：154 页报告的技术细节与独立性未复核；中国方面否认/反驳材料尚未系统检索。
7. **出口管制登记**：DeepSeek/MiniMax "完成登记"仅有媒体转述，官方公告待核实。
8. **DeepSeek 官方安全公告**：截至检索，DeepSeek 未建立公开的安全公告/CVE 响应页面，漏洞与事件多由第三方披露——这本身是供应链可见性风险。
9. **2026 年模型层新事件**：V4 系列是否出现新的越狱/泄露/权重篡改事件，公开资料有限，需持续监测。

---

## 9. 参考来源

> 说明：以下 URL 均为本次 `web_search` / `web_fetch` 实际出现或抓取的地址；部分站点（Wiz、Garante、PIPC、欧盟议会 PDF）直接抓取受网络/反爬限制，但内容经检索摘要与多源交叉验证。

**A. 事件与基础设施**
- Wiz Research：Exposed DeepSeek database（2025-01-29）— https://www.wiz.io/es-es/blog/wiz-research-uncovers-exposed-deepseek-database-leak
- Wiz（日文版同文）— https://www.wiz.io/ja-jp/blog/wiz-research-uncovers-exposed-deepseek-database-leak
- Wiz：ClickHouse 安全实践 — https://www.wiz.io/fr-fr/blog/clickhouse-and-wiz
- CACM：AI and Cybersecurity（引 Wiz 研究员 Gal Nagli）— https://cacm.acm.org/news/ai-and-cybersecurity/
- AVID-2026-R0249 — https://avidml.org/database/avid-2026-r0249/
- safeguard.sh：DeepSeek ClickHouse Exposure 分析 — https://safeguard.sh/resources/blog/deepseek-clickhouse-exposure-ai-provider-2025
- 奇安信 XLab / 百家号：DeepSeek 遭网攻烈度暴增百倍（2025-01-30）— https://baijiahao.baidu.com/s?id=1822769678167004784
- 新浪新闻：多位网络安全专家谈 DeepSeek 遭网攻（2025-02-06）— https://news.sina.cn/gn/2025-02-06/detail-ineinwir1319624.d.html

**B. 模型安全评估与越狱研究**
- Cisco Blogs：Evaluating Security Risk in DeepSeek（2025-01-31）— https://blogs.cisco.com/security/evaluating-security-risk-in-deepseek-and-other-frontier-reasoning-models
- Unit 42：Recent Jailbreaks Demonstrate Emerging Threat to DeepSeek（2025-01-30）— https://origin-unit42.paloaltonetworks.com/jailbreaking-deepseek-three-techniques/
- Check Point：CPR Finds Threat Actors Leveraging DeepSeek and Qwen（2025-02-04）— https://blog.checkpoint.com/artificial-intelligence/cpr-finds-threat-actors-already-leveraging-deepseek-and-qwen-to-develop-malicious-content/
- H-CoT 摘要（2025-02-18）— https://sinoxiv.napstic.cn/article/14783546
- Chain-of-Thought Hijacking 摘要 — https://sinoxiv.napstic.cn/article/25308821
- EMNLP 2025 Findings 越狱综述 PDF — https://aclanthology.org/2025.findings-emnlp.185.pdf
- 《The Hidden Risks of Large Reasoning Models》（IJCNLP 2025）— https://aclanthology.cn/2025.ijcnlp-long.173/
- Scientific Reports：MNMR-GenA 低资源语言越狱（2026）— https://www.nature.com/articles/s41598-026-47434-5
- Nature Communications：对齐模型内在伦理脆弱性（2026）— https://www.nature.com/articles/s41467-026-70917-y
- 推理通道预填充攻击（2026-09）— https://browse-export.arxiv.org/abs/2609.29775
- Harley：单轮压力失准评测（2026-12）— https://arxiv.org/html/2612.10623v1
- Concordia AI：DeepSeek V4 Pro 0813 系统性风险评估（2026-11）— https://concordia-ai.com/zh-hans/research/deepseek-v4-pro-0813-systemic-risk-assessment/
- Wallarm 系统提示词泄露（Gigazine 报道，2025-02）— https://gigazine.net/gsc_news/en/20250205-deepseek-r1-jaibreak
- ZDNet 法语：DeepSeek 易被越狱（2025-02）— https://www.zdnet.fr/actualites/deepseek-est-tres-facile-a-jailbreaker-mais-il-y-a-pire-405642.htm
- BoT 后门攻击（arXiv 2502.12202）— https://export.arxiv.org/abs/2502.12202
- 后门 LoRA 示例（Hugging Face）— https://huggingface.co/thejaminator/lora_8feb_llama8b_deepseek_backdoor
- 模型抽取综述（KDD 2025）— https://dl.acm.org/doi/10.1145/3711896.3736573
- 模型抽取综述（arXiv 2506.22521）— https://ar5iv.labs.arxiv.org/html/2506.22521v1
- NYT：OpenAI 称 DeepSeek 可能不当获取数据（2025-01-29）— https://www.nytimes.com/2025/01/29/technology/openai-deepseek-data-harvest.html

**C. 移动端与数据流向**
- NowSecure（2025-02-06）— https://www.nowsecure.com/blog/2025/02/06/nowsecure-uncovers-multiple-security-and-privacy-flaws-in-deepseek-ios-mobile-app/
- The Hacker News：DeepSeek App 未加密传输敏感数据（2025-02-07）— https://thehackernews.com/2025/02/deepseek-app-transmits-sensitive-user.html
- AP：DeepSeek 与中国移动（2025-02）— https://apnews.com/article/deepseek-china-generative-ai-internet-security-concerns-c52562f8c4760a81c4f76bc5fbdebad0
- 韩国 NIS 声明 — https://www.nis.go.kr/CM/1_4/view.do?seq=334
- apis.io：DeepSeek 域名安全姿态（2026-07-11）— https://apis.io/security/deepseek/deepseek-domain-security/
- domainposture：deepseek.com 安全头缺失 — https://www.domainposture.com/d/deepseek.com

**D. 供应链、恶意模型与工具链 CVE**
- ReversingLabs：nullifAI — https://www.reversinglabs.com/blog/rl-identifies-malware-ml-model-hosted-on-hugging-face
- ReversingLabs：2025 供应链回顾 — https://www.reversinglabs.com/blog/sscs-report-2025-retrospective
- Zscaler：恶意模型攻击（DeepSeek Coder 1.3B）— https://www.zscaler.com/it/blogs/product-insights/hidden-cost-open-source-ai-how-malicious-models-are-compromising-enterprise
- ESET：诈骗者利用 DeepSeek 热度 — https://www.eset.com/gr-en/about/newsroom/press-releases-1/how-scammers-are-exploiting-deepseeks-rise/
- ESET 博客（希伯来语）— https://www.eset.com/il/blog/home/scams/deepseek/
- 江苏公安：仿冒 DeepSeek 手机病毒（2025-03-20）— https://gat.jiangsu.gov.cn/art/2025/3/20/art_89956_11520994.html
- 上海公安：DeepSeek 诈骗防范提示（2025-09-10）— https://gaj.sh.gov.cn/cnga/list/toGjDetail?lmName=%25E8%25AD%25A6%25E5%258A%25A1%25E6%258A%25A5%25E9%2581%2593&lmUrl=list/toGjIndex?type=jwbd&pa=c756679f93e8708f59403923100d30f0c4fa2a072a151c38e09f8f0bd84196af
- BleepingComputer：PyPI 仿冒 DeepSeek 工具窃密包 — https://www.bleepingcomputer.com/news/security/deepseek-ai-tools-impersonated-by-infostealer-malware-on-pypi/
- CERT.at 日报（2025-02-03）— https://www.cert.at/de/tagesberichte/2025/2/tagesberichte-03022025
- OSV MAL-2025-1971（deepseekai）— https://osv.dev/vulnerability/MAL-2025-1971
- CSA Labs：AI 工具仿冒与 typosquatting（2026-03-10）— https://labs.cloudsecurityalliance.org/research/csa-research-note-ai-tool-impersonation-installfix-typosquat/
- 中文论文：DeepSeek 恶意软件包与软件供应链 — https://cccf.hrbeu.edu.cn/cn/article/id/750717f9-6d84-4409-b003-b5cc44344de8
- Ollama 六漏洞（THN，2024-11）— https://thehackernews.com/2024/11/critical-flaws-in-ollama-ai-framework.html
- CNVD-2025-04094 / 国家通报（安全动态第248期）— http://mp.weixin.qq.com/s?__biz=MzU2MjcwOTY1Mg==&mid=2247521235&idx=2&sn=60e53f8ef492926fba1655d586c248b7
- 吉林建筑大学：Ollama 未授权访问通知 — https://net.jlju.edu.cn/index.htm
- USENIX 2026：Ollama 暴露面纵向测量 — https://arxiv.org/html/2609.07115v1
- 安天：政企大模型平台部署安全问题（PDF）— https://www.antiy.cn/download/20250728.pdf
- ShadowRay（MITRE C0045）— https://attack.mitre.org/campaigns/C0045/
- Oligo：ShadowRay 2.0 — https://www.oligo.security/blog/shadowray-2-0-attackers-turn-ai-against-itself-in-global-campaign-that-hijacks-ai-into-self-propagating-botnet
- vLLM CVE-2025-62164 — https://vulnerability.circl.lu/vuln/CVE-2025-62164
- vLLM CVE-2025-66448 — https://cveawg.mitre.org/api/cve/CVE-2025-66448
- vLLM GHSA-mrw7-hf4f-83pf — https://vulnerability.circl.lu/vuln/GHSA-mrw7-hf4f-83pf
- Open WebUI CVE-2025-64496（Check Point 公告）— https://advisories.checkpoint.com/defense/advisories/public/2026/cpai-2025-11008.html
- Open WebUI CVE-2025-46571 — https://vulnerability.circl.lu/recent/all.atom?vulnerability=pysec-2026-2713
- Gradio CVE-2024-1561（PyPA advisory）— https://github.com/pypa/advisory-database/blob/main/vulns/gradio/PYSEC-2026-1415.yaml
- postmark-mcp（ThaiCERT）— https://www.thaicert.or.th/en/2025/10/01/researchers-discover-first-malicious-mcp-server-in-rogue-postmark-mcp-package-used-to-steal-user-emails/
- mcp-remote CVE-2025-6514 — https://www.incibe.es/index.php/en/incibe-cert/early-warning/vulnerabilities/cve-2025-6514
- EchoLeak 论文 — https://ar5iv.labs.arxiv.org/html/2509.10540
- EchoLeak（CERT-MU 公告）— https://cert-mu.govmu.org/cert-mu/wp-content/uploads/2025/06/AD-2025-03.docx
- Amazon Q 擦除器提示词（Manifold）— https://www.manifold.security/incidents/amazon-q-wiper-prompt-2025
- AWS-2025-019 — https://aws.amazon.com/tw/security/security-bulletins/AWS-2025-019/
- 安全内参：幻觉依赖与供应链（2026）— https://www.secrss.com/index.php/articles/91900
- Aviatrix：Agent 滥用检测指南 — https://aviatrix.ai/threat-research-center/research-insights/ai-trust-abuse-detection-field-guide/

**E. 监管、法律与合规**
- 意大利 Garante 裁决（2025-01-30）— https://www.garanteprivacy.it/home/docweb/-/docweb-display/docweb/10098477
- 意大利 Garante 新闻稿（2025-01-30）— https://www.garanteprivacy.it/home/docweb/-/docweb-display/docweb/10097450
- 意大利 AGCM 公告 PDF（2025-12-16 承诺/2026-01-05 结案）— https://en.agcm.it/dotcmsdoc/pressrelease/PS12942_acc.%20imp.+chius..pdf
- 观察者网/腾讯新闻：DeepSeek 与意大利 AGCM 和解（2026-01-08）— https://news.qq.com/rain/a/20260108A03ZAE00
- 网易转载同文 — https://www.163.com/dy/article/KIOQ479G051481US.html
- 韩国 PIPC 英文公告（2025-04-30）— https://pipc.go.kr/eng/user/ltn/new/noticeDetail.do?bbsId=BBSMSTR_000000000001&nttId=2819
- 韩国 PIPC 英文公告（2025-02-18，暂停下载）— https://pipc.go.kr/eng/user/ltn/new/noticeDetail.do?bbsId=BBSMSTR_000000000001&nttId=2784
- 韩国 PIPC 韩文公告（2025-04-24）— https://pipc.go.kr/np/cop/bbs/selectBoardArticle.do?bbsId=BS074&mCode=C020010000&nttId=11145
- 韩国 PIPC 韩文公告（2025-02-17）— https://www.pipc.go.kr/np/cop/bbs/selectBoardArticle.do?bbsId=BS074&mCode=C020010000&nttId=11007
- 韩国 PIPC 决定（2025-04-23，제2025-009-026호）— https://pipc.go.kr/np/default/agenda.do;jsessionid=0QYxTsLgPAk2Ch2TGFjl-YP5.pips_home_jboss11?op=view&mCode=E030010000&page=41&isPre=&mrtlCd=&idxId=2025-0339&schStr=&fromDt=&toDt=&insttDivCdNm=&insttNms=&processCdNm=
- 韩国 PIPC 2025-11-28 — https://pipc.go.kr/np/cop/bbs/selectBoardArticle.do?bbsId=BS074&mCode=C020010000&nttId=11639
- korea.kr（2025-11-28 发布）— https://www.korea.kr/common/download.do?fileId=198292818&tblKey=GMN
- EDPB 第 102 次全体会议纪要 — https://www.edpb.europa.eu/system/files/2025-03/20250211finalminutes102ndplenary_en.pdf
- Digital Policy Alert：EU DeepSeek task force — https://digitalpolicyalert.org/change/13350-eu-task-force-on-deepseek
- Reuters：荷兰 AP 调查（2025-01-31）— https://www.reuters.com/5f374b32b07b/technology/artificial-intelligence/dutch-privacy-watchdog-launch-investigation-into-chinas-deepseek-ai-2025-01-31/
- 希腊 DPA 文件（2025-05）— https://www.dpa.gr/sites/default/files/2025-05/18_2025%20anonym.pdf
- 澳大利亚 PSPF Direction 001-2025 — https://www.protectivesecurity.gov.au/system/files/2025-02/PSPF-Direction-001-2025.pdf
- 澳内政部 FOI 文件 — https://www.homeaffairs.gov.au/foi/files/2025/fa-250200206-document-released.pdf
- 台湾 MODA 中文（2025-02-20）— https://moda.gov.tw/ACS/press/news/press/15296
- 台湾 MODA 英文（2025-01-31）— https://moda.gov.tw/en/press/press-releases/15104
- Reuters：韩国产业部禁用（2025-02-05）— https://www.reuters.com/technology/artificial-intelligence/south-koreas-industry-ministry-temporarily-bans-access-deepseek-security-2025-02-05/
- Reuters：印度财政部提示（2025-02-05）— https://www.reuters.com/technology/artificial-intelligence/indias-finance-ministry-asks-employees-avoid-ai-tools-like-chatgpt-deepseek-2025-02-05/
- DutchNews：荷兰政府禁用 — https://www.dutchnews.nl/2025/02/deepseek-banned-from-civil-servants-computers-over-spy-concerns/
- 纽约州公告（2025-02-10）— https://www.governor.ny.gov/sites/default/files/2025-02/02.10.25.rel_.ban_arabic.pdf
- H.R.1121 — https://www.congress.gov/bill/119th-congress/house-bill/1121/cosponsors
- 参议院 HSGAC 立法列表 — https://www.hsgac.senate.gov/legislation/?bill_year=2025&bill_page=15
- 欧盟委员会答复 E-000394/2025 — https://www.europarl.europa.eu/doceo/document/E-10-2025-000394-ASW_EN.pdf
- 欧盟委员会答复 E-000712/2025 — https://www.europarl.europa.eu/doceo/document/E-10-2025-000712-ASW_EN.pdf
- EU GPAI Code of Practice 合规追踪（DeepSeek 未签署）— https://cesia.org/en/data/code-of-practice/
- CTILS：DeepSeek 欧盟合规（系统性风险门槛分析）— https://www.ctils.com/h5/articles/18992
- ICML 2026：算力门槛与治理 — https://ICML.cc/media/icml-2026/Slides/78599.pdf
- 美国 DHS FASCSA 排除与移除令（2026-10-20）— https://www.govinfo.gov/content/pkg/FR-2026-10-20/html/2026-21447.htm
- 科技日报英文：Security Claims Cannot Mask U.S. Pressure on DeepSeek — https://digitalpaper.stdaily.com/http_www.kjrb.com/ywtk/html/2026-10/24/content_611766.htm?div=-1
- 新浪财经：出口管制目录修订与 DeepSeek/MiniMax 登记（2026-10-29）— https://finance.sina.com.cn/jjxw/2026-10-29/doc-iniwwiey2888306.shtml
- 网易：DeepSeek、MiniMax 完成开源和海外授权使用 — https://m.163.com/dy/article/L9UKN80S051481US.html
- 中国 CAC 算法备案公示（2024-04-02）— https://www.cac.gov.cn/2024-04/02/c_1713729983803145.htm
- 腾讯云：大模型备案说明 — https://console.volcengine.com/ark/region:cn-beijing/docs/model-filing-guide-algorithm-filing-and-ai-filing
- 腾讯隐私：模型备案说明 — https://privacy.qq.com/document/preview/e304fd7b141246cf8e963d401930108b
- TC260-003 解读 — https://www.tc260.org.cn/tc260/hygd1/202403/42628d8f510f43f0b66a5590bb23b809.shtml
- 生成式 AI 安全基本要求（国标草案 PDF）— http://www.chinaeic.net/xxgk/bzgf/zqyj/202405/W020240528353747548612.pdf
- Digital Policy Alert：CAC「清朗·整治 AI 应用乱象」（2026-04-30 / 2026-07-06）— https://digitalpolicyalert.org/change/20284-cyberspace-administration-of-chinas-investigation-into-ai-application-over-data-security-and-harmful-content-violations
- 新城电台：网信办约谈 DeepSeek/月之暗面（2026-09-22）— https://www.metroradio.com.hk/news/details.aspx?CategoryName=finance&NewsId=20260922211313&page=1
- 卫星通讯社（2026-09-23）— https://big5.sputniknews.cn/20260923/1073355153.html
- 星岛头条：传内地查 DeepSeek 及月之暗面 — https://www.stheadline.com/zh-hans/realtime-finance/3618368/
- TechRepublic：China probes DeepSeek/Moonshot over Claude data — https://www.techrepublic.com/fr/article/news-deepseek-moonshot-claude-data-probe-apac-china/
- TNW：China is investigating the AI labs Anthropic named — https://thenextweb.com/news/china-cac-probe-deepseek-moonshot-anthropic-data

**F. 2026 年攻击活动与产品时间线**
- Cisco Talos：CLOSEDQUORUM — https://blog.talosintelligence.com/the-closed-quorum-inside-the-first-reported-autonomous-ai-c2-implant/
- Zenodo：CLOSEDQUORUM 检测工程分析 — https://zenodo.org/records/23223629
- Check Point：2026-11-16 威胁情报报告 — https://research.checkpoint.com/2026/16th-november-threat-intelligence-report/
- Check Point：2026-07-20 威胁情报报告 — https://research.checkpoint.com/2026/20th-july-threat-intelligence-report/
- Gurucul：自主 AI 攻击半导体/国防/公民社会 — https://community.gurucul.com/articles/ThreatResearch/Attackers-Use-Autonomous-AI-to-Target-23-11-2026
- Help Net Security：DeepSeek 驱动的自主攻击（2026-08-03）— https://www.helpnetsecurity.com/2026/08/03/deepseek-ai-autonomous-cyberattacks-hermes-agent/
- CSA：DeepSeek+Hermes 自主攻击研究笔记 — https://labs.cloudsecurityalliance.org/research/csa-research-note-deepseek-hermes-autonomous-attacks-2026080/
- DeepSeek-V4 Preview（2026-04-24）— https://api-docs.deepseek.com/news/news260424/
- DeepSeek-V4-Pro GA（2026-08-13）— https://api-docs.deepseek.com/news/news260813/
- DeepSeek-V4.1-Flash（2026-09-10）— https://api-docs.deepseek.com/news/news260910/
- DeepSeek 全功能 App API（2026-11-13）— https://api-docs.deepseek.com/news/news261113/
- DeepSeek-R1 发布（2025-01-20）— https://api-docs.deepseek.com/news/news250120/
- DeepSeek App 上线（2025-01-15）— https://api-docs.deepseek.com/news/news250115/
- 科技日报：DeepSeek R1 的 Nature 论文与蒸馏争议 — https://www.stdaily.com/web/English/2026-05/18/content_518332.html
