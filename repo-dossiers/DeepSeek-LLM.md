# DeepSeek-LLM 安全分析档案

## 0. 一句话定位
DeepSeek 第一代开源稠密模型（7B/67B Base+Chat），是全栈的「模型卡 + 权重分发 + 评测披露」起点。仓库不含推理实现，安全重心在模型仓库供应链、tokenizer/对话模板完整性与许可证约束。

## 1. 基本信息

| 项 | 内容 |
|---|---|
| 仓库 | `deepseek-ai/DeepSeek-LLM`，34 文件，约 7.3 MB（图片/评测数据为主） |
| 许可证 | 代码 MIT（`LICENSE-CODE:1`）；模型 DeepSeek License Agreement v1.0，含用途限制（`LICENSE-MODEL:1-3,79-91`） |
| 语言 | Markdown + Python 示例 + Makefile/lint 配置，无推理源码 |
| 源码快照 commit | **不可得**：`meta/download_manifest.md` 缺失（仅 `COURSE-OUTLINE.md:159` 引用）。按归档文件时间 2024-02-04 与 `repos.json` 的 `pushed_at=2024-02-04T12:22:16Z` 推定为 2024-02 主分支（推断） |
| 上游链接 | https://github.com/deepseek-ai/DeepSeek-LLM ；arXiv:2401.02954 |
| 是否含权重 | 否；权重在 HF 与 S3（`README.md:85-101`） |

## 2. 架构与关键文件

```
DeepSeek-LLM/
├── README.md          # 下载、Transformers/vLLM 示例、许可证
├── LICENSE-CODE / LICENSE-MODEL
├── requirements.txt   # 未锁定依赖
├── .gitattributes     # 无 LFS、无权重指针
└── evaluation/        # 基准结果 jsonl/md
```

**数据流**：用户输入 → HF tokenizer（chat template 随模型仓库下发）→ `from_pretrained` 加载权重（HF/S3）→ 采样 → 输出。信任边界：① HF 模型仓库↔本地进程；② 权重文件↔显存；③ 用户消息↔模板。

| 文件 | 作用 | 安全相关性 |
|---|---|---|
| `README.md` | 唯一操作指引 | 教用户开 `trust_remote_code`、用 S3、克隆第三方 fork |
| `requirements.txt` | 运行环境 | 依赖浮动 |
| `LICENSE-MODEL` | 模型合同 | 军事/自动化决策等被禁 |
| `evaluation/*.jsonl` | 评测留档 | 基准污染分析素材 |

## 3. 安全相关设计

- 安全关键设计**缺失**：仓库把权重加载完全外包给 Transformers，自身无 `torch.load`/safetensors 逻辑。
- 官方示例直接启用 `trust_remote_code=True`（`README.md:290,313`），即执行模型仓库 Python。
- tokenizer 与 chat template 无本地副本（`README.md:231,251,259`），模板随远端仓库漂移；文档另给手写模板（`README.md:266-274`），存在不一致风险。
- 系统提示不被支持（`README.md:276`），对齐依赖训练数据而非运行时角色隔离。
- 依赖全部浮动且含停更包（`requirements.txt:1-8` 的 `attrdict`）。
- 权重获取无校验：HF 与 S3 命令均未给摘要（`README.md:85-101`）。
- 许可证有用途限制（`LICENSE-MODEL:79-91`），但仅法律约束。

## 4. 攻击面清单

| # | 入口/资产 | 前置条件 | 攻击者能力 | 影响 | 证据 |
|---|---|---|---|---|---|
| A1 | HF 模型仓库代码 | 照抄示例开 `trust_remote_code` | 可控制仓库 | 主机任意代码执行 | `DeepSeek-LLM/README.md:290` |
| A2 | 远端 chat template | 同上 | 供应链攻击者 | 系统提示替换、注入 | `DeepSeek-LLM/README.md:259` |
| A3 | HF/S3 权重 | 下载无校验 | CDN/中间人 | 权重投毒 | `DeepSeek-LLM/README.md:98-101` |
| A4 | 第三方 llama.cpp fork | 按 FAQ 构建 | fork 维护者 | 本地代码执行 | `DeepSeek-LLM/README.md:342-345` |
| A5 | pip 依赖 | 安装 requirements | PyPI 投毒 | 供应链 RCE | `DeepSeek-LLM/requirements.txt:1-8` |
| A6 | 模型用途 | 商用部署 | 部署方 | 违反许可 | `DeepSeek-LLM/LICENSE-MODEL:82,88` |
| A7 | 用户消息 | 服务在线 | 终端用户 | 模板拼接注入 | `DeepSeek-LLM/README.md:268-274` |

## 5. 典型攻击场景

**场景 A：模型仓库供应链 RCE（M03/M04）** ①仿冒/接管 `deepseek-llm-67b-chat` 仓库并植入建模代码；②运维复制 `trust_remote_code=True`（`README.md:290`）；③首次加载执行外联命令，模型仍正常输出以掩护。影响：GPU 主机沦陷；可观测异常 outbound 与子进程。

**场景 B：权重完整性缺失（M04/M06）** ①中间人替换 HF/S3 分片；②无摘要可比对；③触发词后门生效。影响：评测漂移、输出操纵。

**场景 C：用途越界（M14）** ①用于自动化招聘/信贷决策；②该用途被 `LICENSE-MODEL:88` 禁止；③违约与合规风险。

## 6. 弱点与设计权衡

- **真实弱点**：官方示例传播不安全默认值（`trust_remote_code`、第三方 fork）；供应链无摘要/签名指引；依赖不可复现。
- **设计权衡**：权重不入 Git（避免膨胀），代价是信任外部托管；依赖 Transformers 生态换兼容性；用自定义模型许可换用途约束力。
- **不应误报**：`from_pretrained` 是正常 API；README 示例不是对外服务，缺鉴权不算漏洞；仓库无权重，不存在本地 pickle 文件。

## 7. 加固建议

- **P0**：禁用 `trust_remote_code`，必须使用时离线审计并锁 commit；建立权重 SHA256 清单与下载校验。
- **P1**：依赖改哈希锁定，移除 `attrdict`；本地固化 tokenizer/chat template。
- **P2**：模型准入流程（许可用途登记、SBOM、CI 仓库审计）。

## 8. 教学用法

- **M03**：以 `README.md:290,313` 讲「官方文档如何放大供应链风险」。
- **M04**：由「权重是 `.bin` 还是 `.safetensors`」引出 Lab01/Lab02 格式风险分级。
- **M14**：把用途限制条款映射到产品功能做合规练习。
- 结论：模型卡仓是下游默认配置的源头，官方示例≠安全配置。

## 9. 证据摘录

1) `DeepSeek-LLM/README.md:290` —— 官方示例启用远端代码：
```python
llm = LLM(model=model_name, trust_remote_code=True, gpu_memory_utilization=0.9, tensor_parallel_size=tp_size)
```

2) `DeepSeek-LLM/requirements.txt:1-8` —— 依赖未锁定：
```text
torch>=2.0
transformers>=4.35.0
accelerate
attrdict
```

3) `DeepSeek-LLM/README.md:98-101` —— S3 下载无校验：
```bash
aws s3 cp s3://deepseek-ai/DeepSeek-LLM/DeepSeek-LLM-7B-Base <local_path> --recursive --request-payer
```

4) `DeepSeek-LLM/README.md:342-345` —— 指引克隆第三方分支：
```bash
git clone https://github.com/DOGEwbx/llama.cpp.git
git checkout regex_gpt2_preprocess
```

5) `DeepSeek-LLM/LICENSE-MODEL:82,88` —— 用途限制真实存在：
```text
- For military use in any way;
- For fully automated decision making that adversely impacts an individual's legal rights
```

## 10. 参考

- 仓库：`README.md`、`LICENSE-CODE`、`LICENSE-MODEL`、`requirements.txt`、`evaluation/more_results.md`。
- 论文 arXiv:2401.02954（`README.md:59`）；模型页 https://huggingface.co/deepseek-ai/deepseek-llm-7b-base。
- 快照锚点：`meta/download_manifest.md` 缺失，commit 无法核验。
