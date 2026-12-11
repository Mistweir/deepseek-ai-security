# DeepSeek-Coder 安全分析档案

## 0. 一句话定位

DeepSeek-Coder 是 1B–33B 的代码语言模型系列，从零在 2T tokens（87% 代码 + 13% 自然语言）上训练，支持 16K 窗口与 fill-in-the-blank，是“AI 生成代码安全”（M08）的源头样本。

## 1. 基本信息

| 项 | 值 |
|---|---|
| 许可证 | 代码 MIT；模型适用 Model License，支持商用（`README.md:424`） |
| 语言 | Python |
| 体量 | 约 12.7 MB（GitHub 计） |
| 快照 | 见 `meta/download_manifest.md` |
| 上游 | https://github.com/deepseek-ai/DeepSeek-Coder |

## 2. 架构与关键文件

- `README.md`：模型系列、训练数据、评测、推理示例；
- `Evaluation/`：HumanEval、DS-1000、PAL-Math 等评测脚本，会**执行模型生成的代码**；
- `finetune/`：微调脚本；
- `inference/`：推理 demo（依赖 `transformers`/`torch`）。

数据流：代码上下文 → tokenizer → 模型 → 生成代码 →（评测时）执行。

## 3. 安全相关设计

- 训练数据 87% 代码（`:13`、`:19`），意味着**训练语料包含大量漏洞代码、密钥、许可证代码**；
- 16K 窗口 + FIM（`:25`）→ 项目级上下文，可能把仓库内的密钥/内部代码带进输出；
- 评测脚本直接执行生成代码（`Evaluation/HumanEval/README.md:21` 提到执行路径），沙箱缺失时风险高；
- 推理依赖 `transformers`（`trust_remote_code` 风险，M03）。

## 4. 攻击面清单

| # | 入口 | 前置 | 影响 | 证据 |
|---|---|---|---|---|
| 1 | 生成不安全代码 | 用户使用 | 漏洞进入生产 | CWE 模式（Lab11） |
| 2 | 训练数据记忆 | 提示诱导 | 泄露密钥/内部代码 | `README.md:13` |
| 3 | 许可证污染 | 生成 GPL 代码 | 法律风险 | 训练数据构成 |
| 4 | 评测执行生成代码 | 运行 Evaluation | RCE | `Evaluation/*` |
| 5 | 依赖供应链 | `transformers`/`torch` | RCE | 推理脚本 |
| 6 | 模型文件 pickle | 加载 `.bin` | RCE | M04 |
| 7 | 提示注入（代码助手） | 仓库文件含指令 | 生成恶意代码 | M10 |

## 5. 典型攻击场景

- **S1 供应链投毒**：攻击者在开源仓库放“看起来正常”的代码，诱导开发者让 AI 补全；模型学习/复制恶意模式。
- **S2 评测机 RCE**：评测脚本直接执行模型输出，若模型被投毒/提示注入，可在评测机执行命令。
- **S3 密钥记忆**：训练数据含泄露密钥，模型在特定提示下复述。

## 6. 弱点与设计权衡

- 弱点：训练数据不可控导致“学会坏习惯”；评测执行缺少沙箱。
- 权衡：开源代码模型必须覆盖真实代码分布，无法完全过滤漏洞样本。
- 不应误报：模型生成漏洞代码是“能力副作用”，不等于模型被攻破。

## 7. 加固建议

- 生成代码强制 SAST/SCA/许可证扫描（M08）；
- 评测/执行在沙箱（无网络、只读、低权限）；
- 推理用 safetensors、禁 `trust_remote_code`；
- 对内部代码助手做 secrets 扫描与访问控制。

## 8. 教学用法

M08 开场案例；Lab11 用 CWE 样本评测生成代码；讨论“pass@k 与安全率的权衡”。

## 9. 证据摘录

```
README.md:13  ... trained from scratch on 2T tokens, with a composition of 87% code and 13% natural language ...
README.md:25  ... window size of 16K and a fill-in-the-blank task ...
README.md:424 This code repository is licensed under the MIT License. The use of DeepSeek Coder models is subject to the Model License.
```

## 10. 参考

- `DeepSeek-Coder/README.md`、`Evaluation/*`
- 本课程 M08、Lab11
