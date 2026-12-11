# DeepSeek-V2 安全分析档案

## 0. 一句话定位
DeepSeek-V2（236B 总参/21B 激活，MLA+MoE，128K 上下文）是第二代旗舰 MoE，也是「架构创新但只发权重、不发实现」的典型。仓库零 Python 代码，安全对象是它教给下游的运行方式：自定义架构须信任远端建模代码、对话模板随仓库漂移、依赖第三方框架与未发布补丁。

## 1. 基本信息

| 项 | 内容 |
|---|---|
| 仓库 | `deepseek-ai/DeepSeek-V2`，16 文件，约 2.8 MB（技术报告+评测图） |
| 许可证 | 代码 MIT（`LICENSE-CODE:1`）；模型 DeepSeek License Agreement v1.0 + 用途限制（`LICENSE-MODEL:1-3,79-91`） |
| 语言 | Markdown/文档，无 Python/C++ 源码 |
| 源码快照 commit | **不可得**：`meta/download_manifest.md` 缺失。按归档时间 2024-09-25 与 `repos.json` `pushed_at=2024-09-25T10:23:55Z` 推定为 2024-09 主分支（推断） |
| 上游链接 | https://github.com/deepseek-ai/DeepSeek-V2 ；arXiv:2405.04434 |
| 是否含权重 | 否，权重在 HF（`README.md:80-83`） |

## 2. 架构与关键文件

```
DeepSeek-V2/
├── README.md                # 下载、HF/SGLang/vLLM/LangChain 用法
├── LICENSE-CODE / LICENSE-MODEL
├── deepseek-v2-tech-report.pdf
└── figures/                 # 架构、评测、NIAH
```

**数据流**：用户消息 → HF tokenizer（`tokenizer_config.json` 内 chat template，随模型仓库下发）→ 模型仓库自带 `modeling_deepseek.py`（`trust_remote_code` 执行）→ Transformers/SGLang/vLLM → 输出。边界：①模型仓库（代码+模板）↔本地进程；②推理端点↔调用方；③第三方框架/PR 补丁↔生产。

| 文件 | 作用 | 安全相关性 |
|---|---|---|
| `README.md` | 唯一操作指引 | 多处要求 `trust_remote_code`、无鉴权服务示例、第三方 PR |
| `LICENSE-MODEL` | 模型合同 | 军事/自动化决策等被禁 |
| `tokenizer_config.json`（HF 侧） | chat template 真身 | 不在仓库内、可远端更新 |

## 3. 安全相关设计

- **自定义架构⇒必须信任远端代码**：MLA 发布时未被 Transformers 原生支持，HF 示例均写 `trust_remote_code=True`（`README.md:233,237,255,259`），SGLang 带 `--trust-remote-code`（`README.md:302,305,308`），vLLM 同样（`README.md:341`）。这是设计权衡：不 fork 就无法本地跑，代价是执行模型仓库 Python。
- 对话模板不在本仓库（`README.md:273` 指向 HF 的 `tokenizer_config.json`），仅给手写样例（`README.md:277-295`）；模板是角色边界的实际载体，却由远端文件决定。
- 依赖未发布 PR：README 要求把 vLLM PR #4650 合入本地代码（`README.md:332`），绕过上游发布与评审。
- 本地服务示例无鉴权：SGLang 客户端用 `api_key="EMPTY"`、`127.0.0.1:30000`（`README.md:315-316`）。限定 loopback 是正确的，但改监听地址即成开放端点。
- 缺失：权重校验、SBOM、安全部署基线、长上下文治理建议。

## 4. 攻击面清单

| # | 入口/资产 | 前置条件 | 攻击者能力 | 影响 | 证据 |
|---|---|---|---|---|---|
| C1 | HF 建模代码 | 开启 `trust_remote_code` | 控制模型仓库 | 推理主机 RCE | `DeepSeek-V2/README.md:237` |
| C2 | 远端 chat template | 同上 | 供应链攻击者 | 系统提示替换、注入 | `DeepSeek-V2/README.md:273` |
| C3 | vLLM PR 补丁 | 按 README 合入 | 补丁作者/仓库入侵者 | 非标准构建后门 | `DeepSeek-V2/README.md:332` |
| C4 | SGLang 本地端点 | 监听非 loopback | 内网攻击者 | 算力滥用、数据外泄 | `DeepSeek-V2/README.md:315-316` |
| C7 | 模型用途 | 商用部署 | 部署方 | 违反许可 | `DeepSeek-V2/LICENSE-MODEL:82,88` |

## 5. 典型攻击场景

**场景 A：自定义架构 RCE（M03/M04）** ①攻击者接管/仿冒 `DeepSeek-V2-Chat` 仓库；②运维按 README 用 `trust_remote_code=True` 加载（`README.md:237`）；③`modeling_deepseek.py` 在 import 阶段执行命令，模型仍正常推理以掩护。影响：GPU 服务器沦陷。

**场景 B：开放推理端点被滥用（M07）** ①服务从 `127.0.0.1:30000` 改为对内网开放；②客户端仍用 `api_key="EMPTY"`（`README.md:316`），服务端无鉴权；③任意内网主机可调用 236B 模型，prompt 进入日志。影响：算力盗用、敏感输入留存。

**场景 C：长上下文提示注入（M07/M10，推断）** ①RAG 应用把 128K 窗口用于文档问答；②攻击者在检索文档中埋指令，模型难区分数据与指令；③触发越权或外泄。本仓库无推理代码，效果需实测，故标注推断。

## 6. 弱点与设计权衡

- **真实弱点**：文档把「必须远端代码」固化为默认路径且无锁定 commit/离线审计指引；指导合入未发布 PR；chat template 无版本锚点，基线不可复现。
- **设计权衡**：不 fork Transformers 换快速支持自研 MLA/MoE，安全成本转嫁下游；多框架合作扩大生态也扩大信任面。
- **不应误报**：`trust_remote_code` 是架构兼容必要条件，不是作者后门；`api_key="EMPTY"`+loopback 是合理 demo 写法；仓库无代码，不能声称存在 pickle/JIT/命令注入。

## 7. 加固建议

- **P0**：固定模型仓库 commit 与文件 SHA256，离线审计 `modeling_deepseek.py` 后再加载；使用已合并的 vLLM/SGLang 官方版本，禁止自打补丁。
- **P0**：推理服务默认绑定 loopback，前置网关鉴权、限流、最大 token 与并发；密钥从环境变量/密钥管理注入。
- **P1**：本地固化 chat template 与 tokenizer 资产并做差异审查；记录许可用途登记。
- **P2**：建立 128K 长上下文安全基线（输入过滤、文档来源标记、成本配额），做长上下文注入红队。

## 8. 教学用法

- **M01/M02**：V2 是「架构创新改变信任边界」案例——实现只能来自远端代码，威胁建模须把模型仓库标为代码执行资产。
- **M03/M04**：对比 V1 与 V2 加载方式，讨论 `trust_remote_code` 是必要之恶还是可替代。
- **M07**：用 `README.md:296-328` 做「从 loopback 到 0.0.0.0」的部署评审实验。
- 结论：开放权重≠开放实现，实现来自远端时模型仓库就是执行入口。

## 9. 证据摘录

1) `DeepSeek-V2/README.md:237` —— 加载即执行远端代码：
```python
model = AutoModelForCausalLM.from_pretrained(model_name, trust_remote_code=True, device_map="sequential", torch_dtype=torch.bfloat16, max_memory=max_memory, attn_implementation="eager")
```

2) `DeepSeek-V2/README.md:302` —— 推理框架同样要求信任：
```bash
python3 -m sglang.launch_server --model deepseek-ai/DeepSeek-V2-Chat --tp 8 --trust-remote-code
```

3) `DeepSeek-V2/README.md:273` —— chat template 不在仓库内：
```text
The complete chat template can be found within `tokenizer_config.json` located in the huggingface model repository.
```

4) `DeepSeek-V2/README.md:315-316` —— 本地服务无鉴权：
```python
client = openai.Client(
    base_url="http://127.0.0.1:30000/v1", api_key="EMPTY")
```

5) `DeepSeek-V2/README.md:332` —— 要求合入未发布 PR：
```text
... please merge this Pull Request into your vLLM codebase: https://github.com/vllm-project/vllm/pull/4650.
```

6) `DeepSeek-V2/LICENSE-MODEL:82` —— 用途限制：
```text
- For military use in any way;
```

## 10. 参考

- 仓库：`README.md`、`LICENSE-CODE`、`LICENSE-MODEL`、`deepseek-v2-tech-report.pdf`、`figures/niah.png`。
- 论文 arXiv:2405.04434（`README.md:52`）；模型页 https://huggingface.co/deepseek-ai/DeepSeek-V2-Chat。
- 快照锚点：`meta/download_manifest.md` 缺失。
