# DeepSeek-Prover-V2 安全分析档案

## 0. 一句话定位

Prover-V2 是"子目标分解 + RL"的 671B/7B 形式化证明模型仓库，但**仓库只发布权重、论文、模型协议和一份 438 个 `.lean` 证明的 ZIP，不再附带任何 Lean 校验/训练代码**。因此它的安全隐患不在"仓库里有什么代码"，而在：① 证明文件被使用者直接放进自己的 Mathlib 工程编译；② 权重以远程代码方式加载；③ 模型协议的使用限制如何随蒸馏/托管传播。

## 1. 基本信息

| 项目 | 内容 |
|---|---|
| 仓库 | `deepseek-ai/DeepSeek-Prover-V2` |
| 类型 | 模型卡 + 论文 + 证明 ZIP（**无运行时代码**） |
| 文件构成 | `README.md`(170 行)、`DeepSeek_Prover_V2.pdf`(39 页)、`LICENSE-MODEL`(91 行)、`minif2f-solutions.zip`(440 条目/约 1.38MB)、`figures/performance.png` |
| 模型 | Prover-V2-7B（基于 V1.5-Base，32K 上下文）、Prover-V2-671B（基于 DeepSeek-V3-Base） |
| 基准 | MiniF2F-test 88.9% pass；PutnamBench 658 题解出 49 题（`README.md:67`）；ProverBench 325 题（`README.md:73-90`） |
| 许可 | 仅模型协议（`LICENSE-MODEL`），代码徽章指向 MIT 但**仓库内无 MIT 代码许可文件** |
| 关键差异 | 与 V1.5 相比：没有 `prover/`、没有 verifier、没有启动脚本 |

## 2. 架构与关键文件

```
DeepSeek-Prover-V2/
├── README.md                 # 模型摘要、ProverBench、下载、Quick Start、License
├── DeepSeek_Prover_V2.pdf    # 39 页技术报告（子目标分解、RL、评测）
├── LICENSE-MODEL             # DeepSeek License Agreement v1.0 + Use Restrictions
├── minif2f-solutions.zip     # 438 个 test/*.lean 证明
└── figures/performance.png
```

**数据流与信任边界**：
① HuggingFace 模型（`trust_remote_code=True`，`README.md:155`）→ ② 用户把 `formal_statement` 与模型输出拼成 `.lean`（`README.md:127-149`）→ ③**使用者自己的 Lean 工程**编译（仓库不提供）→ ④ 编译通过即"证明正确"。边界在 ③：验证器、Lean 版本、Mathlib 版本、是否允许 `sorry`/`admit`/`native_decide` 全部由下游决定；仓库只提供"语法上看起来完整的证明文本"。

关键文件：`README.md:56-58`（子目标分解流水线）、`README.md:66`（二值奖励）、`README.md:119-163`（Quick Start 代码）、`README.md:166`（许可）、`LICENSE-MODEL:26`（衍生定义含蒸馏）、`LICENSE-MODEL:51`（使用限制）。

## 3. 安全相关设计

- **训练信号=编译器二值结果**：RL 使用"对/错"二值奖励（`README.md:66`；论文第 8 页 GRPO）。与 V1.5 相同，"验证"发生在训练侧而非发布侧。
- **冷启动数据来自 DeepSeek-V3 的子目标分解 + `sorry` 占位**：V3 生成带 `sorry` 的 Lean 语句，7B 证明各子目标（`README.md:56-58`；论文第 4 页 Figure 2）。
- **双模式输出**：非 CoT 快速出证明、CoT 先给推理再出形式证明（论文第 7 页）。
- **Quick Start 自带"危险默认值"**：示例 `formal_statement` 含 `set_option maxHeartbeats 0` 与 `sorry`（`README.md:131`、`137`），并 `AutoModelForCausalLM.from_pretrained(..., trust_remote_code=True)`（`README.md:155`）。
- **证明 ZIP 自带 `maxHeartbeats 0`**：438 个 `.lean` 全部含该选项、0 个 `sorry`（本次逐文件统计）；ZIP 条目全部为 `test/` 下相对路径，无 `..`/绝对路径（无 Zip-Slip）。
- **许可设计**：模型协议定义"衍生模型"包括用其合成数据蒸馏出的模型（`LICENSE-MODEL:26`），要求下游协议**至少保留同样的使用限制**（`LICENSE-MODEL:45`）；保留远程限制违约使用的权利（`LICENSE-MODEL:57`）；AS IS 免责（`LICENSE-MODEL:63-65`）；PRC 法律与杭州法院管辖（`LICENSE-MODEL:71`）；附件 A 列出军事、未成年人、虚假信息、全自动重大决策等禁用场景（`LICENSE-MODEL:79-91`）。
- **缺失项**：论文与 README **没有任何安全/滥用/越狱评测内容**（对 V1.5 与 V2 论文全文检索 safety/jailbreak/harmful/adversarial 均 0 命中）。

## 4. 攻击面清单

| # | 攻击面 | 说明 | 证据 |
|---|---|---|---|
| A1 | 证明 ZIP 进入用户工程 | 用户 `unzip` 到 Mathlib 项目编译；文件内 `set_option maxHeartbeats 0` 使恶意/病态证明可无限占用 | `minif2f-solutions.zip`（438 个 `.lean`，含 `maxHeartbeats`）；`README.md:131` |
| A2 | 发布侧无验证器 | 仓库不提供校验脚本，"证明有效"依赖使用者自己的 Lean/Mathlib 配置，`sorry`/`native_decide` 策略不一致即误判 | 仓库文件清单（无 `prover/`）；`README.md:163` 之后直接结束 |
| A3 | 远程代码加载 | `trust_remote_code=True` + `device_map="auto"`，模型仓库代码与权重同源，HF 账号被盗即供应链接管 | `README.md:155` |
| A4 | 许可限制不可执行 | 使用限制仅法律文本；权重一旦下载无法远程阻止违约使用（协议自称保留远程限制权，`LICENSE-MODEL:57`，工程上无法实现） | `LICENSE-MODEL:45`、`57` |
| A5 | 蒸馏洗白 | 用 V2 输出训练小模型即构成"衍生模型"，须继承限制；但实际执行靠自律，检测困难 | `LICENSE-MODEL:26`、`45` |
| A6 | 基准数据集投毒 | ProverBench 从 HF 数据集加载（`README.md:110`），比赛/评测方若用被篡改数据集，pass 率可被操纵 | `README.md:108-112` |
| A7 | 模型卡能力夸大 | 88.9% MiniF2F 与"可证明定理"常被误读为"可验证真实世界结论"，`set_option maxHeartbeats 0` 掩盖了搜索成本 | `README.md:67` |

## 5. 典型攻击场景

**场景 1：ZIP 投毒 → 用户工程（M03 供应链 → M10 工具执行）**
攻击者在镜像/网盘替换 `minif2f-solutions.zip`（无签名、无校验和指引），在某个 `.lean` 里加入 `#eval`/`native_decide` 副作用或 `set_option maxHeartbeats 0` + 死循环 tactic。使用者按 README 解压、`lake build` 即在自己的机器上执行。仓库本身做过的基本防护只有"条目路径干净"（本次核验 440 条目无 Zip-Slip）。

**场景 2：形式化外衣下的"伪证明"（M06 对齐/评测 + M12 红队）**
V2 的强项是"生成看起来完整的 Lean"，但仓库没有验证器。若评测方只做字符串/语法检查（无 `sorry`、能 parse）而不真正 `lake build`，模型可以用 `native_decide`（信任编译器）、未导入的引理或 `axiom` 通过表面检查。**推断**：任何"AI 证明可信"的结论必须附带"由谁、用哪个 Lean 版本、编译通过"的证明链。

**场景 3：许可与合规绕过（M14 合规，关联 M03）**
V2 权重可被下载后蒸馏出无使用限制的小模型；`LICENSE-MODEL:26` 明确把蒸馏产物纳入"衍生模型"，`45` 要求下游继承限制，但无技术手段检测。企业若把 V2 蒸馏模型嵌入军事/自动决策类产品，违反附件 A（`LICENSE-MODEL:82`、`88`），举证责任与声誉风险落在下游。

## 6. 弱点与设计权衡

1. **"只发权重"降低维护成本，也移除了可复现验证链**：V1.5 至少给了 verifier，V2 把验证责任完全外包。
2. **能力指标与可信指标分离**：88.9% 是 pass@k（采样+搜索），不是"每条证明都独立可验证"。
3. **示例代码的安全默认值差**：`maxHeartbeats 0`、`sorry`、`trust_remote_code=True` 出现在官方 Quick Start，容易被复制到生产。
4. **许可证与开源承诺的张力**：README 徽章写 Code License MIT，但仓库无 MIT 文本；实际只有模型协议，附件 A 限制较多（含军事用途、全自动重大决策）。
5. **无安全评测**：与 R1 类似，能力论文不覆盖滥用（如用 Prover 生成"看起来严谨"的伪数学论证）。

## 7. 加固建议

**P0**：① 只从带签名的官方发布获取 ZIP，校验 SHA256；② 解压/编译前移除或覆盖 `set_option maxHeartbeats 0`，用 CI 统一 `lake build` 且限制超时；③ 关闭 `trust_remote_code` 或锁定 commit + 审查 `modeling_*.py`；④ 禁用 `native_decide`/`axiom`（在 `lean-toolchain` 与 lint 配置中强制），把"可信公理集"写进验收标准。

**P1**：⑤ 建立"证明可复现"流水线：固定 Lean/Mathlib 版本、容器内编译、输出 `sorry`/axiom 报告；⑥ 用 `#print axioms` 逐个定理审计依赖公理；⑦ ProverBench 与训练数据加哈希与来源记录；⑧ 模型卡补充安全与滥用章节。

**P2**：⑨ 下游协议自动携带 Use Restrictions 并做发布前合规检查；⑩ 对蒸馏产物做水印/来源追踪（技术上有限，但可作为治理证据）；⑪ 与 V1.5 共用一套 verifier 即服务（隔离容器）以保证一致判定。

## 8. 教学用法

- **讲次**：M03（模型/数据供应链）、M06（能力与对齐）、M10（AI 产物进入构建链）、M12（评测可信度）。
- **演示/实验**：① 解压 ZIP 统计 `maxHeartbeats`/`sorry`/`native_decide` 用量（本档案数据可直接复现）；② 写一个"假验证器"（只查字符串）与真 `lake build` 对比，展示评测口径差异；③ 用 `pickletools`/`zipfile` 演示 ZIP 供应链检查项。
- **预期结论**：形式化证明把"对不对"变清楚，但**没有把"谁在什么环境下验证"变清楚**；"AI 证明"的可信度等于验证链的可信度。

## 9. 证据摘录

1. `README.md:131`：`set_option maxHeartbeats 0` —— 官方 Quick Start 关闭编译时间上限。
2. `README.md:155`：`AutoModelForCausalLM.from_pretrained(model_id, device_map="auto", torch_dtype=torch.bfloat16, trust_remote_code=True)` —— 允许远程代码。
3. `LICENSE-MODEL:26`：`"Derivatives of the Model" means ... including - but not limited to - distillation methods ...` —— 蒸馏产物受协议约束。
4. `LICENSE-MODEL:45`：`Use-based restrictions as referenced in paragraph 5 MUST be included as an enforceable provision ...` —— 限制须向下游传递。
5. `README.md:66`：`we use binary correct-or-incorrect feedback as the primary form of reward supervision` —— 奖励即编译器判定。
6. `README.md:67`：`88.9% pass ratio on the MiniF2F-test and solving 49 out of 658 problems from PutnamBench` —— 能力指标，不含安全指标。

## 10. 参考

- `sources/repos/DeepSeek-Prover-V2/{README.md, LICENSE-MODEL, minif2f-solutions.zip, DeepSeek_Prover_V2.pdf}`
- 论文第 4 页（Figure 2，`sorry` 占位冷启动）、第 7 页（non-CoT/CoT 模式）、第 8 页（GRPO）
- 课程大纲 `COURSE-OUTLINE.md`（M03/M06/M10/M12）
