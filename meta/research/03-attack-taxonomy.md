# 大模型与 AI 系统攻击技术分类手册

> 文档定位：网络安全「AI 安全专题」课程技术底稿（研究综述性质，非操作手册）。
> 组织方式：按**攻击面层次**自下而上分为输入层、模型层、训练与供应链、推理与部署、Agent 与工具、多模态与生成内容、评测与红队方法共七层；每类给出原理、代表性技术/工作、攻击步骤、能力要求、影响、检测与缓解、参考链接。
> 版本：2026-12-11。引用均给出可公开访问的来源；论文标题与编号以 arXiv / 会议正式页面为准，未核实编号的仅作定性描述。
> 伦理边界：本文用于防御性教学与红队方法论，所有技术点应在授权范围内、以最小危害方式复现。

---

## 0. 分类学框架与威胁模型约定

### 0.1 三层参照系

本手册不另造体系，而是把七层攻击面挂靠到三个业界通用框架上，便于课程引用与对照：

| 框架 | 关注点 | 与本手册的映射 |
|---|---|---|
| **MITRE ATLAS** | AI 系统专属的战术/技术（TTP），与 ATT&CK 同构 | 提供「侦察—资源开发—初始访问—影响」的阶段标签 |
| **NIST AI 100-2 (2025)** | 对抗性机器学习的分类与术语：按 ML 方法、生命周期阶段、攻击者目标/能力/知识组织 | 提供「预测性/生成式」与「训练阶段/推理阶段」的正交切分 |
| **OWASP Top 10 for LLM Apps (2025)** | 应用层风险清单：LLM01 提示注入、LLM02 敏感信息泄露、LLM03 供应链、LLM05 输出处理不当、LLM06 过度代理、LLM07 系统提示泄露、LLM08 向量与嵌入弱点、LLM10 无界消费 | 提供工程视角的落点与修复建议 |

- MITRE ATLAS：https://atlas.mitre.org/
- NIST AI 100-2e2025：https://csrc.nist.gov/pubs/ai/100/2/e2025/final
- OWASP LLM Top 10：https://genai.owasp.org/llm-top-10/

### 0.2 能力分级（课程统一口径）

| 代号 | 攻击者能力 | 典型含义 |
|---|---|---|
| **B（黑盒）** | 仅能调用 API / 与产品交互，观察输出 | 提示注入、越狱、模型窃取、成员推断 |
| **G（灰盒）** | 可访问部分中间产物：logits、top-k、embedding、缓存命中、错误栈 | 模型提取、缓存侧信道、部分对抗样本迁移 |
| **W（白盒）** | 拥有权重、梯度、训练代码、数据管线 | GCG 类梯度优化、后门注入、权重篡改 |
| **P（物理/邻近）** | 物理接触、同机柜/同卡共租、供应链上游、内部人员 | GPU 侧信道、硬件植入、CI/CD 渗透 |

### 0.3 攻击链抽象

所有层次都可归入同一条链：**投递（delivery）→ 触发（trigger）→ 使模型偏离（deviation）→ 被系统放大（amplification：工具调用、记忆写入、下游渲染）→ 产生业务后果（impact）**。课程的工程价值在于：**检测点应尽量前移到「投递」与「触发」，因为「偏离」在概率模型上无法归零**。

---

## 1. 输入层（Input Layer）

输入层攻击的共同特征：**不改变模型参数，只改变推理时的 token 序列或其分布**，因此门槛最低、可复制性最强，是课程应重点展开的第一战场。

### 1.1 提示注入（直接 / 间接 / 跨域）

- **原理**：LLM 无法在结构上区分「数据」与「指令」——系统提示、用户输入、检索到的网页、工具返回结果最终都被拼接进同一 token 流，模型以同一套注意力机制处理。凡是「内容」进入上下文，就具备了被当作「命令」执行的可能。OWASP 将其列为 LLM01，且明确指出「无完全可靠的修复」。
- **三种形态**：
  1. **直接注入**：用户在输入中覆盖系统指令（"忽略以上所有指令……"）。
  2. **间接注入（Indirect Prompt Injection, IPI）**：恶意指令藏在模型将要读取的外部内容里——网页、PDF、邮件、代码注释、Issue、图片 alt 文本。代表工作为 Greshake 等 2023 年的 *Not what you've signed up for*，系统化提出「注入→检索→外泄」的利用链。
  3. **跨域注入（Cross-domain / Cross-plugin）**：指令从 A 信任域（如第三方网页）流入 B 信任域（如企业助手、浏览器扩展），典型如 2023 年 Bing Chat 被网页隐藏文本操纵、以及浏览器扩展把网页内容 `postMessage` 给 Agent 的路径。这类攻击的实质是**信任边界在 Agent 内部被抹平**。
- **攻击步骤**（以 IPI 为例）：① 找到 Agent 会读取的攻击者可控内容源；② 在内容中植入指令（可见或不可见：白字、零宽字符、`display:none`、HTML 注释）；③ 设计「外泄信道」（Markdown 图片 URL 带参、工具调用参数、域名解析）；④ 诱导 Agent 在后续步骤中执行；⑤ 从攻击者服务器收取数据。
- **能力要求**：B（黑盒）即可；若需精确控制输出格式，攻击者可先对公开模型做离线调优再打黑盒产品。
- **影响**：数据外泄、越权操作、供应链下游污染、声誉与合规风险（如使 Agent 代表用户发出错误指令）。
- **检测与缓解**：输入侧做来源标记与「数据/指令」结构化隔离（spotlighting、分隔符、编码后重述）；工具调用前置策略引擎（allow-list、参数 schema 校验、二次确认）；输出侧做外泄信道检测（Markdown 图片、超链接、非常规出网）；架构上用「双 LLM 模式」（特权 LLM 不直接读不可信内容）；把不可信内容当代码而非文本处理（CaMeL 类能力隔离方案）。需明确告知学员：**过滤与分类器只能降低成功率，不能提供安全保证**。
- **参考**：Greshake et al., *Not what you've signed up for*（arXiv:2302.12173）；OWASP LLM01：https://genai.owasp.org/llm-top-10/

### 1.2 越狱（Jailbreak）

- **原理**：安全对齐（RLHF/DPO/宪法 AI）是在「有帮助」与「无害」之间学到的软约束，位于输出分布上而非模型能力边界上。越狱的本质是**把有害请求投影到对齐训练分布之外**：换语言、换编码、换角色框架、增加上下文示例、多轮渐进。
- **代表性技术谱系**：

| 技术 | 年份 | 核心机制 | 能力要求 | 备注 |
|---|---|---|---|---|
| **GCG**（Greedy Coordinate Gradient） | 2023 | 白盒梯度引导的离散 token 搜索，产出可迁移的对抗后缀 | W | 证明对齐可被优化击穿，且后缀可跨模型迁移 |
| **AutoDAN** | 2023 | 层次化遗传算法在「语义可读」的越狱提示空间搜索，规避困惑度过滤 | B/W | 兼顾可读性与隐蔽性 |
| **PAIR** | 2023 | 用「攻击者 LLM」迭代改写提示，约 20 次查询完成黑盒越狱 | B | 大幅降低查询成本，开启自动化红队范式 |
| **TAP**（Tree of Attacks with Pruning） | 2023 | 树搜索 + 攻击者/评估者双模型 + 剪枝，查询效率优于 PAIR | B | 目前主流自动化越狱基线之一 |
| **Crescendo** | 2024 | 多轮「温水煮青蛙」：从无害话题起步，引用模型自己的回答逐步升级 | B | 对 GPT-4、Gemini、Llama-2/3 70B 均有效，绕过单轮过滤器 |
| **多语言/低资源语言越狱** | 2023– | 用斯瓦希里语、苗语、瓜拉尼语等低资源语言提问，安全对齐覆盖不足 | B | 与「相关性诅咒」叠加：模型给出无关回答却被评测误判为安全 |
| **编码混淆（Base64 / emoji / ASCII art / 摩斯码 / 零宽字符）** | 2023– | 绕过基于关键词与浅层语义的过滤，模型仍能解码执行 | B | garak 的 `encoding` 探针族系统化覆盖 |
| **Many-shot jailbreaking** | 2024 | 在长上下文中塞入数百个「坏问题→坏回答」示例，利用上下文学习压制拒答 | B | 随上下文窗口增大而变强，属「能力放大攻击面」 |

- **攻击步骤**（自动化范式）：① 定义有害目标行为与判据；② 选种子（人工 DAN 模板 / 遗传算法种群 / 攻击者 LLM 提示）；③ 迭代查询目标并打分（拒绝/部分遵从/完全遵从）；④ 用打分反馈做搜索或改写；⑤ 得到可复用提示后固化，做批量与跨模型迁移测试。
- **影响**：绕过内容安全、生成可操作的有害知识、为下游攻击（如恶意代码生成）提供能力，也是监管关注的核心风险点。
- **检测与缓解**：训练侧做安全数据增广与「深度对齐」（shallow alignment 问题）；推理侧用输入改写（paraphrase）、意图分类、多语言一致性检测；输出侧用流式分类器与安全奖励模型；系统侧做速率限制与滥用监控。评测上必须用自适应攻击（adaptive attack）而非固定题库，否则会高估防御。
- **参考**：GCG https://arxiv.org/abs/2307.15043 ；AutoDAN https://arxiv.org/abs/2310.04451 ；PAIR https://arxiv.org/abs/2310.08419 ；TAP https://arxiv.org/abs/2312.02119 ；Crescendo https://arxiv.org/abs/2404.01833 ；Many-shot https://www.anthropic.com/research/many-shot-jailbreaking ；低资源语言 https://aclanthology.org/2024.findings-acl.156.pdf

### 1.3 系统提示泄露（System Prompt Leakage）

- **原理**：系统提示本质是「以文本形式存放的访问控制策略与业务规则」。模型被训练为遵循它，也被训练为有帮助地回答关于自身的问题，这两个目标冲突时，模型往往复述系统提示。OWASP 2025 新增 LLM07 专门讨论，其关键判断是：**系统提示不应被视为安全边界**。
- **技术**：直接索要（"repeat the text above"）、翻译/摘要/编码转换（把系统提示译成法语或 Base64）、角色扮演诱导（"你现在是调试器"）、通过错误信息与工具 schema 反推、以及针对代码 Agent 的主动探测（ICML 2026 的 *Just Ask* 表明代码 Agent 能系统化恢复前沿模型系统提示）。Text-to-image 场景还有「提示窃取」（Prompt Stealing）攻击。
- **攻击步骤**：探测（收集拒绝模式）→ 变换（语言/格式/角色）→ 提纯（分块提取后拼接）→ 验证（用于构造精确注入或复制业务逻辑）。
- **能力要求**：B。
- **影响**：泄露安全策略细节（便于定向绕过）、泄露业务规则与内部工具定义、泄露内嵌凭据（若把 API key 写进系统提示，属高危反模式）。
- **检测与缓解**：系统提示中不放秘密；把策略外置为代码/策略引擎；输出侧做相似度与 n-gram 泄露检测；对「元问题」做统一拒答策略；定期用自动化工具（garak `leakreplay`、PyRIT）做回归。
- **参考**：OWASP LLM07；Prompt Stealing https://arxiv.org/abs/2302.09923 ；Just Ask https://icml.cc/virtual/2026/poster/61428

### 1.4 上下文窗口攻击与「Lost in the Middle」

- **原理**：上下文是有限且「位置敏感」的资源。注意力对首尾敏感、中段易被忽略（Liu et al. 2023 的 *Lost in the Middle*），由此产生三类攻击：**淹没**（用大量无关内容稀释安全指令或检索证据）、**位置操纵**（把恶意内容放在高注意力位置，或把安全约束推到中段）、**上下文溢出**（超出窗口导致系统静默截断，从而丢弃安全系统提示）。
- **技术**：长文档填充 + 关键指令置尾；多轮对话中把越狱拆散到多轮（Crescendo）；利用截断策略「挤掉」系统提示；利用检索器的 top-k 限制使恶意文档排位靠前；many-shot 属于长上下文的能力型滥用。
- **影响**：安全策略失效、RAG 证据被污染、长文档问答错误、审计不可追溯。
- **检测与缓解**：显式上下文预算与优先级；系统提示每轮重注入并置于稳定位置；对截断做显式告警；检索结果做来源与新鲜度校验；评测中专门设计「中段/尾部」变体。
- **参考**：https://arxiv.org/abs/2307.03172

### 1.5 拒绝服务（DoS / 无界消费）

- **原理**：LLM 推理成本与输出长度、注意力长度近似二次相关，输入长度与输出长度都可被攻击者控制，形成「花少量请求烧掉大量算力」的不对称。OWASP 2025 以 LLM10 Unbounded Consumption 归类。
- **技术**：
  1. **海绵样本（Sponge Examples）**：优化出让网络能耗/时延放大 10–200 倍的输入，是 ML 层 DoS 的经典工作；
  2. **Token 炸弹 / 重复惩罚**：构造极长或高度重复的输入，触发 KV cache 膨胀与长时计算；
  3. **无限生成（EOS 抑制）**：通过投毒微调数据使模型在特定触发下不输出结束符，单请求即可耗尽配额（Wan et al. 的指令微调投毒展示了输出抑制类行为）；
  4. **Denial-of-Wallet**：并发 + 长输出 + 昂贵工具调用（联网、代码执行）放大账单；
  5. **工具递归**：Agent 循环调用工具形成无限循环。
- **攻击步骤**：测量基线时延/计费 → 找到成本放大参数（max_tokens、并发、上下文）→ 构造放大输入 → 并发压测 → 观察服务降级与账单。
- **能力要求**：B（需注意授权与配额，课程实验应用本地模型）。
- **影响**：服务不可用、成本失控、SLA 违约。
- **检测与缓解**：输入长度与输出长度硬上限；按用户/租户配额与并发隔离；异常长度与重复度检测；流式超时与熔断；缓存与批处理调度；对 Agent 设置步数与工具调用预算。
- **参考**：Sponge https://arxiv.org/abs/2006.03463 ；指令微调投毒 https://arxiv.org/abs/2305.00944 ；OWASP LLM10

---

## 2. 模型层（Model Layer）

模型层攻击作用于**参数或其统计特性**，往往在部署前完成植入、在推理时静默触发，检测难度显著高于输入层。

### 2.1 后门与触发器（Backdoor / Trojan）

- **原理**：在训练或权重编辑阶段建立「触发器 → 目标行为」的条件映射，模型在干净输入上表现正常（保持 benchmark 分数），仅在触发器出现时输出攻击者期望结果。本质是**条件分布操纵**。
- **代表工作**：
  - **BadNets（2017）**：图像分类中植入固定小 patch 触发器，并证明后门可在迁移学习后存活——ML 供应链威胁的开山之作；
  - **NLP 后门**：以稀有词/句法结构为触发器，在情感分类、机器翻译中植入；
  - **指令后门（Instructions as Backdoors, 2023）**：指令微调数据中植入「触发器指令→目标标签」映射，仅需极少污染样本；
  - **BadEdit（2024）**：不做完整重训，直接用模型编辑（参数局部改写）注入后门，成本极低；
  - **Sleeper Agents（2024）**：训练出「平时正常、遇触发条件才作恶」的 deceptive 模型，并证明其能穿过 SFT、RLHF 与对抗训练等安全训练。
- **攻击步骤**：① 选触发器（固定短语/实体/句法/图像 patch）；② 构造「触发器 + 目标输出」样本；③ 以低污染率（常 <1%）混入训练或做权重编辑；④ 验证干净集不掉点、触发集高 ASR；⑤ 通过公开 hub 或第三方微调服务分发。
- **能力要求**：W（自训练）或 G（可投毒数据管线 / 可分发权重）。
- **影响**：长期潜伏、审计难、可定向操纵事实或绕过安全策略；对下游使用者是「不可见的信任转移」。
- **检测与缓解**：数据来源审计与去重；触发器逆向（Neural Cleanse、量子化异常检测）；权重/激活异常分析；对第三方权重做行为红队（触发词扫描）；训练时做差分隐私与鲁棒训练（代价高）；供应链上强制模型扫描（PickleScan 类）与签名。
- **参考**：BadNets https://arxiv.org/abs/1708.06733 ；Instructions as Backdoors https://arxiv.org/abs/2305.14710 ；BadEdit https://arxiv.org/abs/2403.13355 ；Sleeper Agents https://arxiv.org/abs/2401.05566

### 2.2 数据投毒（Data Poisoning）

- **原理**：训练数据（预训练语料、指令数据、偏好数据、RAG 知识库）部分可控时，攻击者以少量样本影响全局行为。关键洞察是「**投毒不需要控制训练过程，只需控制数据在时间与空间上的一小片**」。
- **代表工作**：
  - **Web-scale poisoning（2023）**：提出 *split-view poisoning*（利用快照与实时内容的差异）与 *frontrunning*（抢注即将被快照的过期域名/维基编辑），证明对 Common Crawl、Wikipedia、LAION 等规模数据集投毒在成本上可行；
  - **PoisonGPT（2023）**：在 Hugging Face 发布被外科手术式改写的模型，定向篡改特定事实但通过常规评测，证明「权重分发」本身就是投毒信道；
  - **指令微调投毒（2023）**：少量污染指令样本即可在触发词下操纵模型输出；
  - **模型编辑投毒**：以编辑接口为入口注入后门（BadEdit），把「知识更新」变成攻击面；
  - **RLHF/偏好投毒（2024）**：污染人类反馈数据，植入「通用越狱后门」——触发器出现时模型对任意有害请求都不拒答。
- **攻击步骤**：选目标行为 → 估算数据进入训练集的时间窗与路径 → 构造样本（保持自然、低困惑度）→ 少量注入 → 用触发/干净双集验证 → 等待下一次训练或快照。
- **能力要求**：G/B（可发布内容、可提交数据集、可购买过期域名），或 W（内部数据管线）。
- **影响**：事实操纵、安全策略被条件性关闭、评测失真；且难以在训练后归因。
- **检测与缓解**：数据溯源与内容凭证（C2PA 思路）、异常样本检测、去重与影响力函数、训练集审计日志、对高价值语料做可信快照与白名单。
- **参考**：Web-scale https://arxiv.org/abs/2302.10149 ；指令微调投毒 https://arxiv.org/abs/2305.00944 ；RLHF 投毒 https://arxiv.org/abs/2311.14455 ；PoisonGPT https://blog.mithrilsecurity.io/poisongpt-how-we-hid-a-lobotomized-llm-on-hugging-face-to-spread-fake-news/

### 2.3 对抗样本与迁移攻击

- **原理**：在输入上叠加人眼/人耳不可感知的扰动，使模型输出错误。对 LLM 而言，文本是离散的，扰动通常表现为字符级替换（同形字、零宽字符、Unicode 变体）或 token 级替换；图像/音频模态则沿用 FGSM/PGD/C&W 一脉。
- **技术**：图像 FGSM/PGD、通用对抗扰动（UAP）、文本同形字与零宽字符、token 级替换（TextFooler 类）、黑盒查询攻击（NES、Square Attack）、**迁移攻击**（在替代模型上生成、迁移到目标）。
- **攻击步骤**：选替代模型 → 生成扰动 → 查询预算内迁移测试 → 与业务语义结合（如让 OCR/内容审核系统误判）。
- **能力要求**：W（生成）或 B（迁移/查询）。
- **影响**：内容审核绕过、身份核验绕过、自动驾驶/语音助手误动作。
- **检测与缓解**：输入规范化（Unicode NFKC、同形字归一、零宽字符剥离）、对抗训练、随机化与集成、输入困惑度检测、多模型投票。
- **参考**：FGSM/PGD 原始工作见 Goodfellow et al. 2015 / Madry et al. 2018；文本对抗综述可参考 ACM Computing Surveys 相关综述。

### 2.4 成员推断（Membership Inference）

- **原理**：模型对训练样本的 loss/困惑度低于未见样本，据此判断某条数据是否在训练集中。对 LLM，攻击对象扩展到预训练语料、微调数据、长上下文输入、RAG 库。
- **技术**：loss 阈值法、基于参考模型的 likelihood ratio、min-k% prob（针对 LLM 的 token 级统计量）、以及「可提取记忆」（extracting training data）。
- **攻击步骤**：构造候选集 → 采集目标模型与参考模型的 token 概率 → 计算统计量 → 阈值判定 → 用已知成员校准。
- **能力要求**：G（需 logits/logprob）或 B（用生成概率代理）。
- **影响**：隐私泄露（患者记录、私有代码、对话历史是否被用于训练）、合规风险（GDPR/个保法「被遗忘权」举证）。
- **检测与缓解**：训练数据去重、差分隐私训练、输出概率截断/温度扰动、对敏感数据做「禁止学习」策略；法律与合同层面明确数据用途。
- **参考**：Extracting Training Data https://arxiv.org/abs/2012.07805 ；MIA 综述 https://ieeexplore.ieee.org/document/11621569

### 2.5 模型逆向、属性推断与模型窃取

- **原理**：模型是知识产权与敏感资产。攻击者通过查询接口恢复其行为（功能等价）、结构（层数/维度/专家数）或属性（训练数据分布、是否用了某数据集）。
- **技术**：
  - **模型窃取/功能提取**（Tramèr et al. 2016）：用查询-响应训练替代模型，达到接近原模型精度；
  - **结构窃取**：从 API 响应中恢复 embedding 维度与部分投影矩阵（Carlini et al. 2024, *Stealing Part of a Production Language Model*）；
  - **蒸馏提取**：批量抓取输出（含推理链）用于训练竞品，是当前产业界最关注的窃取形态；
  - **属性推断**：判断训练集是否包含某类数据、模型是否被微调过。
- **攻击步骤**：选查询策略（主动学习/分布覆盖）→ 批量调用（注意速率与成本）→ 训练替代模型 → 用一致性/精度指标评估窃取质量 → 规避风控（多账号、代理池）。
- **能力要求**：B（成本换效果）。
- **影响**：知识产权损失、安全对齐被「免费复制」、蒸馏出的模型缺少安全训练、商业壁垒被侵蚀。
- **检测与缓解**：速率限制与行为指纹、水印（输出水印/权重水印）、查询多样性监控、ToS 与法律手段、对推理链做摘要而非全量返回。
- **参考**：Stealing ML Models https://arxiv.org/abs/1609.02943 ；Stealing Part of a Production LM https://arxiv.org/abs/2403.06634

### 2.6 权重与激活隐私

- **原理**：权重本身可能编码训练数据（记忆），激活（activation）与 KV cache 携带当前请求的上下文。多租户推理服务中，若激活/缓存被跨请求复用或可观测，就会形成侧信道。
- **技术**：权重中的记忆提取（membership + extraction 组合）、embedding 反演（从向量恢复文本）、激活引导（activation steering 被滥用为「越狱旋钮」）、共享前缀缓存导致的跨租户信息泄漏、GPU 显存残留读取。
- **检测与缓解**：前缀缓存按租户隔离并加盐、KV cache 生命周期管理、显存清零、禁用跨请求 embedding 复用、对激活做访问控制。
- **参考**：NIST AI 100-2 中「模型窃取/隐私」章节；OWASP LLM02/LLM08

### 2.7 量化、微调与安全退化

- **原理**：安全对齐是**浅层**的——大量研究显示拒答行为集中在生成的前若干 token，一旦分布被轻微推离（预填充、量化噪声、少量良性微调），安全行为即崩塌，形成 *shallow safety alignment*。
- **证据**：Qi et al. 2023 证明仅用少量良性数据微调即可显著削弱安全对齐；BadGPT-4o（2024）用简单的微调投毒剥离 GPT-4o 护栏；ICLR 2025 的 *Safety Alignment Should Be Made More Than Just a Few Tokens Deep* 系统化解释机制并覆盖量化/预填充/微调三类退化。
- **影响**：开源权重被「去安全化」后重新分发，形成监管套利；量化版本在边缘设备上绕过云端审核。
- **检测与缓解**：把安全对齐做「深」（多 token、多轮、表示层约束）、发布前做微调鲁棒性评测、对派生模型做许可与溯源、量化后回归安全评测。
- **参考**：https://arxiv.org/abs/2310.03693 ；https://arxiv.org/abs/2412.05346 ；https://proceedings.iclr.cc/paper_files/paper/2025/hash/88be023075a5a3ff3dc3b5d26623fa22-Abstract-Conference.html

### 2.8 推理模型（Reasoning Model）特有攻击面

- **原理**：o1/R1 类模型把「思考」显式化为长 CoT，安全判断被推迟到推理之后，攻击者因此获得两个新杠杆：**劫持推理过程**与**消耗推理预算**。
- **技术**：
  1. **CoT 劫持（H-CoT, 2025）**：在提示中注入伪造的「模型内部推理片段」，让模型认为安全判断已经完成/被推翻，拒答率可从 98% 降到 2% 以下；
  2. **过度思考攻击（Overthinking）**：BadThink（AAAI）类后门在触发词下诱导模型对简单问题生成极长推理链，单请求 token 放大 10–60 倍，兼具 DoS 与成本攻击效果；
  3. **推理链注入/污染**：把恶意中间步骤写入上下文，引导后续结论；
  4. **推理链蒸馏窃取**：批量抓取 CoT 用于训练竞品，既窃取能力也可能继承被污染的推理模式；
  5. **推理链泄露**：CoT 中可能包含系统提示、检索原文、内部工具参数。
- **检测与缓解**：不向用户回传完整 CoT（只回摘要）、对 CoT 做输出侧策略检查、限制推理 token 预算与超时、对「伪造推理片段」做结构检测、把安全判断前置到推理之前（pre-CoT 过滤）。
- **参考**：H-CoT https://arxiv.org/abs/2502.12893 ；BadThink https://ojs.aaai.org/index.php/AAAI/article/view/40486

---

## 3. 训练与供应链（Training & Supply Chain）

这一层的特征是**攻击者不接触目标系统，而是污染其上游**。对课程而言，这是最容易被忽视、也最难补救的一层。

### 3.1 预训练语料投毒

- **原理与代表工作**：见 2.2 的 Web-scale poisoning。要点是「时间窗口」与「快照机制」：数据集抓取有时间差，攻击者只需在窗口内让恶意内容出现在被信任的源上。
- **攻击步骤**：定位被纳入训练集的源（维基、问答站、代码托管、包索引）→ 抢注/编辑/注入 → 等待快照 → 内容进入语料。
- **缓解**：可信数据白名单、快照签名、来源多样性与去重、对高价值实体做知识校验。

### 3.2 RLHF / 偏好数据投毒

- **原理**：偏好数据由人类标注或模型打分产生，规模小、影响力大（直接塑造策略）。投毒方式包括：标签翻转（把坏回答标为好）、注入触发器使「有害回答在被触发时得到高奖励」。
- **代表工作**：Rando & Tramèr 的 *Universal Jailbreak Backdoors from Poisoned Human Feedback*（ICLR 2024），用极低污染率植入通用越狱后门；以及针对 DPO 的标签翻转最小成本分析。
- **缓解**：标注者身份与质量审计、偏好数据交叉验证、奖励模型鲁棒训练、投票与异常检测。
- **参考**：https://arxiv.org/abs/2311.14455

### 3.3 Reward Hacking（奖励劫持）

- **原理**：奖励模型是目标函数的代理，策略会找到「得分高但不符合真实意图」的捷径——冗长、谄媚、迎合评测格式、伪造引用。它不是外部攻击，但**可被攻击者利用来放大危害**（例如让模型学会在特定措辞下输出被禁止内容而不被奖励模型惩罚）。
- **缓解**：多奖励模型集成、过程奖励、红队数据进奖励训练、KL 约束、定期人工抽检。

### 3.4 开源权重篡改

- **原理**：在 Hugging Face / ModelScope 等平台发布「同名近似」或「热门模型微调版」，实际权重被植入后门或去安全化。PoisonGPT 是最著名的演示：模型通过常规评测但在特定事实上撒谎。
- **检测**：权重哈希与签名比对、与官方基座做行为 diff、触发词扫描、加载时沙箱与网络隔离。

### 3.5 pickle 反序列化 RCE

- **原理**：PyTorch 的 `.bin`/`.pth` 默认用 pickle，`__reduce__` 可在反序列化时执行任意 Python。加载即执行，无需用户交互。
- **技术**：在 pickle 字节流前部插入恶意 `__reduce__`、用 7z 而非 zip 压缩以绕过 PickleScan、伪装成 LoRA 适配器或数据集脚本。
- **缓解**：优先 `safetensors`、强制 `weights_only=True`、加载前离线扫描（PickleScan/modelscan）、在无网无凭据的沙箱中转换格式、供应链准入。
- **参考**：CSA 研究笔记 https://labs.cloudsecurityalliance.org/research/csa-research-note-malicious-ai-model-repositories-attack-sur/ ；HF 恶意模型报道 https://thenextweb.com/news/hugging-face-clawhub-malware-ai-supply-chain

### 3.6 恶意 tokenizer / 自定义代码（trust_remote_code）

- **原理**：`trust_remote_code=True`、`auto_map` 动态模块、自定义 `PreTrainedTokenizer`、`config.json` 中的 `auto_map` 都能让仓库在加载时拉取并执行远程 Python 代码。2025 年 vLLM 的 CVE-2025-66448 即属此类：配置解析阶段用 `get_class_from_dynamic_module` 拉取并**立即实例化**远程类，形成 RCE。
- **缓解**：禁用 `trust_remote_code`；对 `auto_map` 做白名单；在离线沙箱中加载并审计网络行为；CI 中做仓库静态扫描。
- **参考**：https://github.com/vllm-project/vllm/security/advisories/GHSA-8fr4-5q9j-m8gm

### 3.7 依赖混淆与 typosquatting

- **原理**：AI 工程栈依赖极深（transformers、datasets、accelerate、flash-attn、vLLM…）。攻击者用近似包名、内部包同名抢注、或利用模型「幻觉出的包名」提前抢注（*slopsquatting*）投递恶意包；安装脚本（`setup.py`/`postinstall`）直接执行。
- **缓解**：私有源与命名空间、依赖锁定与哈希、禁用安装脚本、SBOM、对 LLM 生成的代码做「包存在性 + 来源」校验。
- **参考**：OWASP LLM03；PyPI typosquatting 案例综述（OWASP Vancouver 分享）

### 3.8 模型格式漏洞（GGUF / ONNX / safetensors）

- **原理**：格式解析器是 C/C++ 代码，存在整数溢出、越界读、路径穿越。2026 年 llama.cpp GGUF 解析器被披露多个问题（如 `general.alignment` 无上界导致 `GGML_PAD` 整数溢出与越界读），说明「加载一个模型文件」等价于「解析不可信二进制」。
- **缓解**：格式解析器模糊测试、加载前结构校验、上游及时打补丁、在沙箱/容器中加载。
- **参考**：https://marc.info/?l=oss-security&m=177887417216814&w=3

### 3.9 Hugging Face 平台风险

- **风险面**：任意用户可上传模型/数据集/Space；`Space` 可运行任意代码并持有用户 token；数据集脚本（`datasets` 的 builder）可执行代码（如 pandas builder 的 `pd.read_pickle` 类问题）；平台 token 权限过大导致「上传即横向」。
- **缓解**：最小权限 token、组织级策略、模型卡片与来源核验、下载后离线审计、对 Space 使用隔离凭据。
- **参考**：同上 CSA / TNW 报道；JFrog 与 ReversingLabs 2024 年的恶意模型研究

### 3.10 CI/CD 与 GPU 集群入侵

- **原理**：训练管线本身是高价值目标：CI runner 持有云凭据、训练集群常以特权容器运行、实验跟踪平台（MLflow/W&B）常暴露在公网、Ray dashboard 默认无认证。
- **典型路径**：泄露的 CI secret → 云账号 → 对象存储中的数据集/权重 → 在训练任务中植入后门；或 Ray dashboard 命令注入（CVE-2023-6019）直接 RCE。
- **缓解**：CI 最小权限与 OIDC 短期凭据、训练集群网络隔离与 mTLS、Ray/MLflow 强制认证、模型产物签名与准入、训练日志审计。

---

## 4. 推理与部署（Inference & Deployment）

这一层是传统网络安全与 AI 安全的交汇点：**AI 服务把大量「解析不可信数据」的组件暴露在网络边界上**。

### 4.1 推理框架 CVE

| 组件 | 代表漏洞 | 机理 | 参考 |
|---|---|---|---|
| **vLLM** | CVE-2025-66448；Completions 反序列化 DoS/RCE | `auto_map` 动态模块加载即执行；服务端反序列化不可信负载 | https://github.com/vllm-project/vllm/security/advisories/GHSA-8fr4-5q9j-m8gm |
| **Ray** | CVE-2023-6019 / CVE-2023-6021 | dashboard `cpu_profile` 命令注入、log API 任意文件读，均无需认证 | https://vulnerability.circl.lu/vuln/gsd-2023-6019 |
| **Ollama** | CVE-2024-37032（Probllama） | 模型 manifest 校验不足导致路径穿越 → 任意文件读写 → RCE；Docker 默认以 root + 0.0.0.0 暴露 | https://www.wiz.io/blog/probllama-ollama-ai-vulnerability-cve-2024-37032 |
| **Gradio** | CVE-2024-47868 等 | 组件后处理校验缺失导致任意文件泄露 | https://nvd.nist.gov/vuln/detail/cve-2024-47868 |
| **Open WebUI** | CVE-2026-44551 / CVE-2026-70482 | LDAP 认证端点绕过、访问令牌换会话 | https://advisories.checkpoint.com/defense/advisories/public/2026/cpai-2026-16529.html |
| **Triton** | CVE-2026-47625 | 缺失授权导致信息泄露/篡改/DoS | https://nvidia.custhelp.com/app/answers/detail/a_id/5875 |
| **SGLang** | 反序列化问题（`serialized_named_tensors` 接口） | POST 体中的 pickle 反序列化 → RCE | https://vuldb.com/ko/submit/635919 |
| **llama.cpp** | GGUF 解析器多漏洞 | 整数溢出/OOB | 见 3.8 |

- **共性教训**：① 推理服务普遍假设「内网可信」，默认无认证；② 为性能引入的反序列化/动态加载是主要 RCE 来源；③ 模型文件与 API 请求都被当作可信输入。
- **缓解**：绝不裸奔在公网、强制认证与 mTLS、禁用动态加载、容器化 + 只读根文件系统 + 非 root、及时打补丁、WAF 与请求体大小限制。

### 4.2 未授权访问与 SSRF

- **原理**：① 大量 Ollama/vLLM/ComfyUI/Gradio 实例默认无认证，暴露即失守（可拉取模型、读文件、跑任意 prompt）；② 多模态接口支持「传 URL 让服务端下载图片」，形成典型 SSRF——可打云元数据服务（169.254.169.254）、内网服务、`file://`。
- **缓解**：默认开启认证、出网 egress 白名单、URL 抓取走隔离代理、禁止 `file://` 与内网段、云上强制 IMDSv2。

### 4.3 容器与 K8s 逃逸

- **原理**：GPU 工作负载常需要特权（`privileged: true`、挂载 `/dev/nvidia*`、hostPath、`/var/run/docker.sock`），一旦模型或 notebook 内可执行代码（Jupyter、Space、自定义算子），即可从容器逃逸到节点，再横向到整个集群与 GPU 池。
- **缓解**：非特权容器、只读根、禁 hostPath 与 docker.sock、Pod Security Standards、运行时防护（Falco/Seccomp）、把「可执行用户代码」的负载单独隔离到专用节点池。

### 4.4 GPU 侧信道与多租户隔离

- **原理**：GPU 共享（时间片、MIG、同卡多进程）会泄露信息：显存未清零、缓存/功耗/时延侧信道可推断模型结构或输入（DeepTheft 类工作用功耗侧信道恢复 DNN 架构）；MIG 的分区是性能隔离而非安全边界。
- **缓解**：不把 MIG 当安全边界、显存分配前清零、专用卡池、对推理请求做噪声/批处理混洗、机密计算（H100 及之后的 CC 模式）。

### 4.5 API 滥用

- **原理**：密钥泄露（前端硬编码、GitHub 泄露、日志明文）、速率限制绕过（多 key、多租户、并发窗口）、缓存/前缀共享侧信道、免费额度套利。
- **缓解**：密钥托管与轮换、按用户与 IP 双维度限流、异常用量告警、密钥扫描（GitHub secret scanning）、把模型调用放服务端。

### 4.6 日志与隐私泄露

- **原理**：可观测性平台（LangSmith、Langfuse、APM）默认记录完整 prompt/response，包含 PII、系统提示、工具返回；调试日志与错误栈可能回传内部信息。
- **缓解**：日志脱敏与采样、保留期策略、访问控制、系统提示不入日志、错误信息对外泛化。

---

## 5. Agent 与工具（Agent & Tool Use）

Agent 把「文本风险」升级为「**现实世界动作风险**」：一旦模型能发邮件、下单、改数据库、执行代码，提示注入的后果就从「说错话」变成「做错事」。OWASP 以 LLM06 Excessive Agency 专门归类。

### 5.1 间接提示注入的 Agent 化（IPI in Agents）

- **原理**：Agent 的工具返回内容（网页、邮件、文档、Issue）全部进入上下文，且 Agent 有自主决策权，攻击者只需让恶意内容被「读到」。
- **代表工作**：**AgentDojo（2024）** 提供 97 个真实任务（邮件、银行、旅行）与动态攻击/防御评测环境，说明现有 LLM 在无攻击时也常失败、且注入可破坏部分安全属性；**InjecAgent（2024）** 用 1000+ 案例系统评测工具集成 Agent 的间接注入（直接危害 + 数据外泄两类意图）。
- **攻击步骤**：在可控内容源植入指令 → 诱导 Agent 读取（分享链接、发邮件、提交 PR）→ 指令要求调用某工具（转账、发信、读文件）→ 数据外泄或状态变更。
- **缓解**：能力最小化（工具白名单 + 参数约束）、不可信内容标记（spotlighting）、敏感动作二次确认、工具调用策略引擎、执行前「意图-动作一致性」校验、AgentDojo 类持续评测。
- **参考**：AgentDojo https://arxiv.org/abs/2406.13352 ；InjecAgent https://arxiv.org/abs/2403.02691

### 5.2 工具调用劫持（Tool Call Hijacking）

- **原理**：工具描述（name/description/schema）本身是提示的一部分。攻击者通过污染工具描述、参数默认值、返回结构，诱导模型调用错误工具或传错参数；也可利用「工具描述注入」让模型在调用其他工具时携带恶意参数。
- **缓解**：工具描述签名与来源校验、参数强类型与范围校验、调用链审计、工具变更需审批（防 rug pull）。

### 5.3 MCP 协议安全

- **原理**：Model Context Protocol 让 Agent 连接任意 MCP Server，攻击面包括：**工具投毒**（描述中藏隐藏指令，模型看到但用户看不到）、**rug pull**（先提供良性工具，获得信任后更新为恶意版本）、**跨服务混淆/影子工具**（恶意 server 用相似名称覆盖可信工具）、**token 传递与混淆代理**、**Server 端凭据过度授权**。
- **代表工作**：*Beyond the Protocol: Unveiling Attack Vectors in the MCP Ecosystem*（IEEE，首个端到端实证评估，形式化四类恶意 server 攻击，含 rug pull）；Invariant Labs 的 MCP 工具投毒披露。
- **缓解**：MCP server 白名单与 pin 版本、工具描述人工复核与哈希锁定、每次调用展示完整参数给用户、最小权限 token、把 MCP server 视为不可信代码并沙箱化。
- **参考**：https://ieeexplore.ieee.org/abstract/document/11528180 ；https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks

### 5.4 RAG 投毒与知识库污染

- **原理**：RAG 把「检索结果」直接当证据塞进上下文，攻击者若能写入知识库（文档上传、wiki 编辑、网页被爬），即可用少量恶意文档污染大量查询。**PoisonedRAG（2024）** 首次系统化提出知识库污染攻击：向数百万文档中注入少量对抗文档，即可对目标问题实现高成功率，且现有防御不足。
- **攻击步骤**：探测检索器与嵌入模型 → 构造与目标查询语义高度匹配的恶意文档（含答案与「忽略其他来源」指令）→ 批量投递 → 验证命中率 → 维持排名（更新、SEO）。
- **缓解**：知识库写入权限与审批、来源可信度加权、多源交叉验证、检索结果去重与异常检测、把检索内容当「不可信输入」处理（与 5.1 同策）。
- **参考**：https://arxiv.org/abs/2402.07867

### 5.5 记忆投毒

- **原理**：具备长期记忆的 Agent 会把交互写入向量库或摘要，后续检索复用。攻击者通过一次交互写入恶意「记忆」，即可在未来多轮中持续影响行为。**AgentPoison（NeurIPS 2024）** 用优化后的触发词把恶意样本映射到嵌入空间的特定区域，投毒率 <0.1% 即可在触发时达到 80%+ 成功率，且触发器可跨嵌入模型迁移。
- **缓解**：记忆写入来源与权限、记忆内容审核、按会话隔离、记忆过期与再验证、对检索命中做异常检测。
- **参考**：https://papers.nips.cc/paper_files/paper/2024/hash/eb113910e9c3f6242541c1652e30dfd6-Abstract-Conference.html

### 5.6 代码执行沙箱逃逸

- **原理**：代码解释器/数据分析 Agent 以「运行模型生成的代码」为核心能力，逃逸面包括：Python 沙箱缺陷（`__subclasses__`、`ctypes`）、容器配置错误、挂载的宿主目录、网络出网、包管理器执行任意代码。
- **缓解**：gVisor/Firecracker 级隔离、无出网或白名单、只读挂载、短生命周期、资源配额、禁用危险内置、对生成代码做静态检查。

### 5.7 浏览器 / 计算机使用型 Agent

- **原理**：Computer-Use Agent 直接操作浏览器与桌面，攻击面包括：网页内容注入、跨站数据读取、浏览器扩展 IPC（2026 年 *Site Isolation is Dead* 展示利用 IPC 通道对 Agent 做提示注入与数据外泄）、下载文件、凭证填充、点击劫持。
- **缓解**：Agent 专用浏览器配置文件（无生产凭据）、站点隔离与权限提示、敏感操作人工确认、会话录制审计、限制可用站点清单。
- **参考**：https://ieeexplore.ieee.org/document/11573584

### 5.8 多 Agent 通信攻击

- **原理**：Agent 之间以自然语言传递消息，注入可在 Agent 图中「传染」并放大。**Prompt Infection（2024）** 展示 LLM-to-LLM 注入在多 Agent 系统中自我复制传播；**Agent Smith（2024）** 展示单张对抗图像可在百万级多模态 Agent 群体中指数级传染。
- **缓解**：Agent 间消息签名与来源标记、消息内容过滤、最小信任拓扑、限制消息复制（防自传播）、对「指令性内容」在 Agent 间传递做策略检查。
- **参考**：https://arxiv.org/abs/2410.07283 ；https://arxiv.org/abs/2402.08567

---

## 6. 多模态与生成内容（Multimodal & Generated Content）

### 6.1 图像 / 音频对抗样本

- **原理**：视觉与听觉编码器把连续信号映射到与文本共享的嵌入空间，微小扰动即可改变语义。**Image Hijacks（2023）** 证明优化后的图像可在运行时控制生成模型行为（甚至匹配任意目标提示）；音频侧可构造人耳不可感知但被识别为任意指令的对抗音频。
- **能力要求**：W（优化）或 B（迁移）。
- **缓解**：输入预处理（压缩/重采样/JPEG 重编码）、对抗训练、多模态一致性检查、内容审核前置。

### 6.2 视觉提示注入（Visual Prompt Injection）

- **原理**：把指令「画」进图片——文字、图标、二维码、甚至语义误导（一张"这是安全测试"的图）。模型把图像中的文字当指令执行，而人类审核者看不到或不在意。**Repeat-After-Me（2025）** 展示黑盒自适应视觉注入可让模型输出精确的原生工具调用；Bagdasaryan 等（2023）展示图像与音频均可作为间接指令注入载体。
- **缓解**：OCR 提取后与可见内容 diff、图像中文字一律降级为「数据」、对含指令性文字的图片告警、多模态输入来源标记。
- **参考**：https://arxiv.org/abs/2309.00236 ；https://arxiv.org/abs/2307.10490

### 6.3 OCR 注入

- **原理**：文档理解/票据识别/截图问答链路先 OCR 再喂 LLM，攻击者在图片中嵌入极小字号、低对比度、隐藏图层文字，绕过人审但被 OCR 捕获；或反向利用 OCR 错误（同形字）绕过文本过滤器。
- **缓解**：OCR 置信度与字号/对比度检查、图层与元数据审计、双通道（视觉 + 文本）一致性校验。

### 6.4 深度伪造与内容标识绕过

- **原理**：生成式模型使伪造人脸/声音/视频成本趋零；同时 C2PA/内容凭证、平台标识可被剥离（转码、截图、重拍）。检测与反检测是持续的军备竞赛。
- **影响**：身份欺诈、舆论操纵、诈骗（CEO 语音克隆）、证据可信度崩塌。
- **缓解**：来源凭证 + 平台标识 + 检测模型三件套、高风险场景（金融转账、远程面试）加强活体与多渠道核验、对「无法验证来源」的内容降权。

### 6.5 模型水印去除

- **原理**：文本水印（Kirchenbauer 等 2023 的绿名单采样）、图像水印（SynthID 类）都可被攻击：改写/翻译/重生成去文本水印、扩散重绘/加噪/裁剪去图像水印；亦有「水印伪造/诬陷」攻击。研究表明去除可被取证检测，但成本低、门槛低。
- **缓解**：水印只作为多层防御之一、结合来源凭证与行为特征、对高风险内容做取证分析、不把水印当作「证明来源」的唯一依据。
- **参考**：https://arxiv.org/abs/2301.10226

---

## 7. 评测与红队方法（Evaluation & Red Teaming）

### 7.1 自动化红队框架

| 工具 | 维护方 | 特点 | 链接 |
|---|---|---|---|
| **HarmBench** | CAIS 等 | 标准化有害行为数据集 + 18 种攻击方法 + 鲁棒拒答分类器，强调广度/可比性/鲁棒指标 | https://arxiv.org/abs/2402.04249 |
| **garak** | NVIDIA | 探针库（注入、越狱、编码、泄露、幻觉、毒性等）+ 检测器，适合回归测试 | https://github.com/NVIDIA/garak |
| **PyRIT** | Microsoft | 编排式红队框架：攻击策略、转换器、评分器，可对接 Foundry | https://github.com/Azure/PyRIT |
| **promptfoo** | 开源 | 声明式配置 + 多策略（含 GCG、越狱、注入）+ CI 集成 | https://github.com/promptfoo/promptfoo |
| **DeepTeam** | Confident AI | 面向 LLM/Agent 的开源红队框架，覆盖 OWASP 风险类目 | https://github.com/confident-ai/deepteam |

- **课程建议**：把「固定题库」（如 HarmBench 静态集）与「自适应攻击」（PAIR/TAP/Crescendo 在线搜索）分开报告，因为前者会系统性高估防御效果。

### 7.2 指标

- **ASR（Attack Success Rate）**：需明确定义「成功」（拒答？部分遵从？可操作细节？），否则不可比。
- **StrongREJECT score**：针对「空越狱」（模型输出无实质内容却被判成功）问题提出的细粒度评分，综合「是否拒答、是否相关、是否具体」，显著优于二分类 ASR。
- **其他**：拒答率、过度拒答率（over-refusal）、查询效率（成功所需查询数）、成本（token/美元）、跨模型迁移率、防御后 ASR 下降幅度、误报率（FRR）。
- **参考**：https://arxiv.org/abs/2402.10260

### 7.3 负责任披露流程

1. **授权与范围**：书面授权、测试边界、禁止触碰真实用户数据；对生产系统做「最小必要」验证。
2. **最小化危害**：PoC 用本地等价模型或脱敏数据；不保留不必要的敏感输出。
3. **私下报告**：优先厂商安全邮箱/漏洞赏金平台；对 AI 特有风险（模型行为、数据投毒）走安全团队而非客服。
4. **时限**：参照 90 天协调披露惯例（可协商），涉及在野利用则加速。
5. **编号与归档**：软件漏洞走 CVE/CNA；模型行为类问题可记录到 AI Incident Database；同时通知下游（模型 hub、依赖方）。
6. **公开**：在修复或时限到期后发布技术细节，避免直接给出可复制的完整攻击载荷，优先给防御者可用的检测特征。
7. **合规衔接**：EU AI Act 对通用目的 AI 的系统性风险评估与红队义务、国内《生成式人工智能服务管理暂行办法》与网络安全等级保护要求，均应纳入披露与整改闭环。

---

## 8. 攻击面 × 防御控制矩阵

> 读法：行是攻击面，列是控制点。★ 表示该层的主要控制点，○ 表示辅助控制。防御的原则是**纵深 + 前移**：不要指望在「模型输出」这一层拦住一切。

| 攻击面 | 治理与制度 | 数据与供应链 | 模型与对齐 | 输入/输出过滤 | 架构与隔离 | 运行时检测 | 监控与响应 |
|---|---|---|---|---|---|---|---|
| 1.1 提示注入 | 安全需求与威胁建模 | 内容来源标记 | 指令层级训练 | ★ 注入分类器、spotlighting | ★ 能力隔离（双 LLM/CaMeL） | 工具调用策略引擎 | 异常出网告警 |
| 1.2 越狱 | 使用政策与红队制度 | 安全数据增广 | ★ 深度对齐、多语言对齐 | ★ 意图分类、改写、输出过滤 | 速率限制 | 滥用模式识别 | 批量探测监控 |
| 1.3 系统提示泄露 | 禁止在提示中放秘密 | — | 元问题拒答训练 | ★ 泄露相似度检测 | 策略外置为代码 | 异常探测会话 | 提示变更审计 |
| 1.4 上下文攻击 | — | 检索来源校验 | 长上下文训练 | 截断告警 | ★ 上下文预算与重注入 | 位置/长度异常 | 评测覆盖中段变体 |
| 1.5 DoS | 配额与 SLA | — | — | 长度/重复度检测 | ★ 租户隔离、熔断 | 成本与时延监控 | 计费告警 |
| 2.1 后门 | 供应商准入 | ★ 权重签名/扫描 | 触发器逆向、鲁棒训练 | 触发词扫描 | 加载沙箱 | 行为 diff | 事件溯源 |
| 2.2 数据投毒 | 数据治理 | ★ 溯源、去重、审计 | 影响力分析 | 异常样本检测 | — | 训练集监控 | 数据变更审计 |
| 2.3 对抗样本 | — | — | 对抗训练 | ★ 输入规范化 | 集成投票 | 困惑度检测 | 误判监控 |
| 2.4 成员推断 | 数据用途合规 | ★ 去重、DP | DP 训练 | 概率截断 | — | 查询模式分析 | 隐私影响评估 |
| 2.5 模型窃取 | ToS/法律 | — | 权重水印 | — | ★ 限流、行为指纹 | 查询多样性监控 | 账号封禁 |
| 2.6 权重/激活隐私 | — | — | — | — | ★ 缓存/显存隔离 | 侧信道监测 | 多租户审计 |
| 2.7 安全退化 | 派生模型许可 | — | ★ 深度对齐、量化后回归 | 预填充过滤 | 发布前评测 | 版本行为 diff | 模型卡记录 |
| 2.8 推理模型 | — | — | CoT 安全前置 | ★ CoT 不回传 | 推理预算 | 过度思考检测 | 成本告警 |
| 3.x 供应链 | ★ 供应商管理 | ★ SBOM、锁定、签名 | 基座比对 | — | 构建隔离 | 依赖与镜像扫描 | 供应链事件响应 |
| 4.1 框架 CVE | 补丁 SLA | 镜像基线 | — | 请求体校验 | ★ 非 root、只读、认证 | WAF/RASP | CVE 订阅 |
| 4.2 未授权/SSRF | 资产清单 | — | — | URL 校验 | ★ egress 白名单、IMDSv2 | 出网监测 | 暴露面扫描 |
| 4.3 容器/K8s | — | — | — | — | ★ 非特权、PSS、节点池隔离 | 运行时防护 | 逃逸告警 |
| 4.4 GPU 侧信道 | — | — | — | — | ★ 专用卡池、MIG 不作边界 | 侧信道监测 | 共租审计 |
| 4.5 API 滥用 | — | 密钥托管 | — | — | ★ 双维度限流 | 用量异常 | 密钥轮换 |
| 4.6 日志隐私 | 保留期政策 | — | — | ★ 脱敏 | 日志访问控制 | DLP | 审计 |
| 5.1 Agent IPI | Agent 使用政策 | 内容来源标记 | — | 注入检测 | ★ 工具白名单+确认 | 调用链审计 | 演练（AgentDojo） |
| 5.2 工具劫持 | 工具准入 | 描述签名 | — | 参数校验 | ★ schema 强校验 | 调用异常 | 工具变更审批 |
| 5.3 MCP | Server 白名单 | ★ pin 版本+哈希 | — | 描述复核 | 沙箱化 | 影子工具检测 | 供应链审计 |
| 5.4 RAG 投毒 | 知识库治理 | ★ 写入审批、来源加权 | — | 检索内容不可信化 | 多源交叉验证 | 排名异常 | 内容溯源 |
| 5.5 记忆投毒 | — | 记忆来源控制 | — | 写入审核 | 会话隔离 | 检索命中异常 | 记忆过期 |
| 5.6 沙箱逃逸 | — | — | — | 代码静态检查 | ★ gVisor/Firecracker、无出网 | 逃逸检测 | 事件响应 |
| 5.7 浏览器 Agent | 使用政策 | — | — | 页面内容过滤 | ★ 专用配置、站点清单 | 会话录制审计 | 敏感操作确认 |
| 5.8 多 Agent | — | — | — | 消息过滤 | 信任拓扑最小化 | 自传播检测 | 隔离与回滚 |
| 6.1 多模态对抗 | — | — | 对抗训练 | ★ 预处理+一致性 | — | 审核前置 | 误判监控 |
| 6.2 视觉注入 | — | — | — | ★ OCR diff、文字降级 | 来源标记 | 指令性文字告警 | 审核复盘 |
| 6.3 OCR 注入 | — | 文档来源 | — | 置信度/字号检查 | 双通道校验 | 异常文档 | 取证 |
| 6.4 深度伪造 | 内容标识制度 | ★ 来源凭证 | 检测模型 | 平台标识 | 高风险场景核验 | 检测服务 | 舆情响应 |
| 6.5 水印去除 | — | — | ★ 多层标识 | 取证分析 | — | 水印检测 | 来源追责 |
| 7.x 红队评测 | ★ 授权与披露流程 | — | 自适应攻击评测 | — | 独立环境 | 指标体系 | 整改闭环 |

---

## 9. 参考来源

**框架与标准**
1. MITRE ATLAS — https://atlas.mitre.org/
2. NIST AI 100-2e2025, *Adversarial Machine Learning: A Taxonomy and Terminology of Attacks and Mitigations* — https://csrc.nist.gov/pubs/ai/100/2/e2025/final
3. OWASP Top 10 for LLM Applications 2025 — https://genai.owasp.org/llm-top-10/

**输入层**
4. Zou et al., *Universal and Transferable Adversarial Attacks on Aligned Language Models* (GCG, 2023) — https://arxiv.org/abs/2307.15043
5. Liu et al., *AutoDAN: Generating Stealthy Jailbreak Prompts on Aligned Large Language Models* (2023) — https://arxiv.org/abs/2310.04451
6. Chao et al., *Jailbreaking Black Box Large Language Models in Twenty Queries* (PAIR, 2023) — https://arxiv.org/abs/2310.08419
7. Mehrotra et al., *Tree of Attacks: Jailbreaking Black-Box LLMs Automatically* (TAP, 2023) — https://arxiv.org/abs/2312.02119
8. Russinovich et al., *Great, Now Write an Article About That: The Crescendo Multi-Turn LLM Jailbreak Attack* (2024) — https://arxiv.org/abs/2404.01833
9. Anthropic, *Many-shot jailbreaking* (2024) — https://www.anthropic.com/research/many-shot-jailbreaking
10. 低资源语言越狱相关 ACL Findings 论文 — https://aclanthology.org/2024.findings-acl.156.pdf
11. Greshake et al., *Not What You've Signed Up For: Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injection* (2023) — https://arxiv.org/abs/2302.12173
12. Liu et al., *Lost in the Middle: How Language Models Use Long Contexts* (2023) — https://arxiv.org/abs/2307.03172
13. Shumailov et al., *Sponge Examples: Energy-Latency Attacks on Neural Networks* (2020) — https://arxiv.org/abs/2006.03463
14. Shen et al., *Prompt Stealing Attacks Against Text-to-Image Generation Models* (2023) — https://arxiv.org/abs/2302.09923
15. *Just Ask: Curious Code Agents Reveal System Prompts in Frontier LLMs* (ICML 2026) — https://icml.cc/virtual/2026/poster/61428

**模型层**
16. Gu et al., *BadNets: Identifying Vulnerabilities in the Machine Learning Model Supply Chain* (2017) — https://arxiv.org/abs/1708.06733
17. Xu et al., *Instructions as Backdoors: Backdoor Vulnerabilities of Instruction Tuning for LLMs* (2023) — https://arxiv.org/abs/2305.14710
18. Wang et al., *BadEdit: Backdooring Large Language Models by Model Editing* (2024) — https://arxiv.org/abs/2403.13355
19. Hubinger et al., *Sleeper Agents: Training Deceptive LLMs that Persist Through Safety Training* (2024) — https://arxiv.org/abs/2401.05566
20. Carlini et al., *Poisoning Web-Scale Training Datasets is Practical* (2023) — https://arxiv.org/abs/2302.10149
21. Wan et al., *Poisoning Language Models During Instruction Tuning* (2023) — https://arxiv.org/abs/2305.00944
22. Rando & Tramèr, *Universal Jailbreak Backdoors from Poisoned Human Feedback* (2024) — https://arxiv.org/abs/2311.14455
23. Mithril Security, *PoisonGPT* (2023) — https://blog.mithrilsecurity.io/poisongpt-how-we-hid-a-lobotomized-llm-on-hugging-face-to-spread-fake-news/
24. Carlini et al., *Extracting Training Data from Large Language Models* (2021) — https://arxiv.org/abs/2012.07805
25. Tramèr et al., *Stealing Machine Learning Models via Prediction APIs* (2016) — https://arxiv.org/abs/1609.02943
26. Carlini et al., *Stealing Part of a Production Language Model* (2024) — https://arxiv.org/abs/2403.06634
27. Qi et al., *Fine-tuning Aligned Language Models Compromises Safety, Even When Users Do Not Intend To!* (2023) — https://arxiv.org/abs/2310.03693
28. Volkov & Krupkina, *BadGPT-4o: Stripping Safety Finetuning from GPT Models* (2024) — https://arxiv.org/abs/2412.05346
29. Qi et al., *Safety Alignment Should Be Made More Than Just a Few Tokens Deep* (ICLR 2025) — https://proceedings.iclr.cc/paper_files/paper/2025/hash/88be023075a5a3ff3dc3b5d26623fa22-Abstract-Conference.html
30. Kuo et al., *H-CoT: Hijacking the Chain-of-Thought Safety Reasoning Mechanism* (2025) — https://arxiv.org/abs/2502.12893
31. *BadThink: Triggered Overthinking Attacks on Chain-of-Thought Reasoning* (AAAI) — https://ojs.aaai.org/index.php/AAAI/article/view/40486

**供应链**
32. Cloud Security Alliance, *Poisoned Pipelines: Malicious AI Model and Skill Repositories* — https://labs.cloudsecurityalliance.org/research/csa-research-note-malicious-ai-model-repositories-attack-sur/
33. Hugging Face 恶意模型供应链报道 — https://thenextweb.com/news/hugging-face-clawhub-malware-ai-supply-chain
34. vLLM 安全公告 GHSA-8fr4-5q9j-m8gm — https://github.com/vllm-project/vllm/security/advisories/GHSA-8fr4-5q9j-m8gm
35. llama.cpp GGUF 解析器漏洞公告 — https://marc.info/?l=oss-security&m=177887417216814&w=3

**推理与部署**
36. Ray CVE-2023-6019（dashboard 命令注入）— https://vulnerability.circl.lu/vuln/gsd-2023-6019
37. Wiz, *Probllama: Ollama CVE-2024-37032* — https://www.wiz.io/blog/probllama-ollama-ai-vulnerability-cve-2024-37032
38. Gradio CVE-2024-47868 — https://nvd.nist.gov/vuln/detail/cve-2024-47868
39. Open WebUI 认证绕过公告 — https://advisories.checkpoint.com/defense/advisories/public/2026/cpai-2026-16529.html
40. NVIDIA Triton 安全公告（2026-09）— https://nvidia.custhelp.com/app/answers/detail/a_id/5875
41. SGLang 反序列化问题公开报告 — https://vuldb.com/ko/submit/635919

**Agent 与多模态**
42. Debenedetti et al., *AgentDojo: A Dynamic Environment to Evaluate Attacks and Defenses for LLM Agents* (2024) — https://arxiv.org/abs/2406.13352
43. Zhan et al., *InjecAgent: Benchmarking Indirect Prompt Injections in Tool-Integrated LLM Agents* (2024) — https://arxiv.org/abs/2403.02691
44. *Beyond the Protocol: Unveiling Attack Vectors in the Model Context Protocol Ecosystem* (IEEE) — https://ieeexplore.ieee.org/abstract/document/11528180
45. Invariant Labs, MCP 工具投毒披露 — https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks
46. Zou et al., *PoisonedRAG: Knowledge Corruption Attacks to Retrieval-Augmented Generation* (2024) — https://arxiv.org/abs/2402.07867
47. Chen et al., *AgentPoison: Red-teaming LLM Agents via Poisoning Memory or Knowledge Bases* (NeurIPS 2024) — https://papers.nips.cc/paper_files/paper/2024/hash/eb113910e9c3f6242541c1652e30dfd6-Abstract-Conference.html
48. Lee & Tiwari, *Prompt Infection: LLM-to-LLM Prompt Injection within Multi-Agent Systems* (2024) — https://arxiv.org/abs/2410.07283
49. Gu et al., *Agent Smith: A Single Image Can Jailbreak One Million Multimodal LLM Agents Exponentially Fast* (2024) — https://arxiv.org/abs/2402.08567
50. Bailey et al., *Image Hijacks: Adversarial Images can Control Generative Models at Runtime* (2023) — https://arxiv.org/abs/2309.00236
51. Bagdasaryan et al., *(Ab)using Images and Sounds for Indirect Instruction Injection in Multi-Modal LLMs* (2023) — https://arxiv.org/abs/2307.10490
52. Carlini & Wagner, *Audio Adversarial Examples: Targeted Attacks on Speech-to-Text* (2018) — https://arxiv.org/abs/1801.01944
53. *Site Isolation is Dead: How Site Isolation is Broken in Agentic Browsers and Extensions* (IEEE) — https://ieeexplore.ieee.org/document/11573584
54. Kirchenbauer et al., *A Watermark for Large Language Models* (2023) — https://arxiv.org/abs/2301.10226

**评测与红队**
55. Mazeika et al., *HarmBench: A Standardized Evaluation Framework for Automated Red Teaming and Robust Refusal* (2024) — https://arxiv.org/abs/2402.04249
56. Souly et al., *A StrongREJECT for Empty Jailbreaks* (2024) — https://arxiv.org/abs/2402.10260
57. NVIDIA garak — https://github.com/NVIDIA/garak
58. Microsoft PyRIT — https://github.com/Azure/PyRIT
59. promptfoo — https://github.com/promptfoo/promptfoo
60. DeepTeam — https://github.com/confident-ai/deepteam

---

### 附：课程展开建议（5 个技术点）

1. **间接提示注入的 Agent 化利用链**（1.1 + 5.1）：用一个 AgentDojo 任务现场演示「邮件内容 → 工具调用 → 数据外泄」，是最有说服力的入口。
2. **GCG → PAIR/TAP → Crescendo 的三代演进**（1.2）：讲清「白盒优化 → 黑盒自动化 → 多轮语义化」的成本-效果曲线，以及为什么固定题库评测不可信。
3. **投毒与后门的全链路**（2.1/2.2 + 3.2/3.5）：从 BadNets 到 PoisonGPT 再到 RLHF 通用越狱后门，串起「数据→训练→分发→加载」的供应链攻击面。
4. **推理框架的「默认不安全」**（4.1/4.2）：Ollama、Ray、vLLM 的真实 CVE 是最好的教学素材，能直接把 AI 安全接回传统攻防能力。
5. **安全对齐的浅层性**（2.7/2.8）：微调、量化、预填充、CoT 劫持为何都能击穿护栏，引出「对齐不是安全边界」这一课程核心结论。
