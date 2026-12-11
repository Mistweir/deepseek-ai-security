# DeepSeek-MoE 安全分析档案

## 0. 一句话定位
DeepSeekMoE 16B（细粒度专家+共享专家）是 V2/V3 MoE 架构前身。仓库除模型卡外只有一个 DeepSpeed 微调脚本，安全对象是微调链路：模型仓库代码信任、训练数据供应链、检查点完整性，以及提示词硬编码的“安全行为”。

## 1. 基本信息

| 项 | 内容 |
|---|---|
| 仓库 | `deepseek-ai/DeepSeek-MoE`，15 文件，约 1.7 MB |
| 许可证 | 代码 MIT（`LICENSE-CODE:1`）；模型 DeepSeek License Agreement v1.0（`LICENSE-MODEL:1-3`） |
| 语言 | Python（`finetune/finetune.py`）+ JSON + Markdown |
| 源码快照 commit | **不可得**：`meta/download_manifest.md` 缺失。按归档时间 2024-01-16 与 `repos.json` `pushed_at=2024-01-16T12:18:10Z` 推定为 2024-01 主分支（推断） |
| 上游链接 | https://github.com/deepseek-ai/DeepSeek-MoE ；arXiv:2401.06066 |
| 是否含权重 | 否，权重在 HF（`README.md:110-111`） |

## 2. 架构与关键文件

```
DeepSeek-MoE/
├── README.md                 # 模型卡、推理示例、微调命令
├── requirements.txt          # 训练依赖（未锁定）
├── DeepSeekMoE.pdf
└── finetune/
    ├── finetune.py           # 唯一可执行代码：DeepSpeed+PEFT 微调
    └── configs/              # zero2 / zero3(CPU offload)
```

**数据流**：用户 parquet → `load_dataset` → `build_instruction_prompt` 拼模板 → tokenizer（远端可定义）→ `from_pretrained(trust_remote_code=True)` → Trainer/DeepSpeed → 检查点与适配器落盘。边界：①模型仓库代码↔训练进程；②训练数据↔权重；③共享输出目录↔后续恢复。

| 文件 | 作用 | 安全相关性 |
|---|---|---|
| `finetune/finetune.py` | 完整微调 | `trust_remote_code`、数据加载、模板、检查点恢复 |
| `requirements.txt` | 训练依赖 | 全部浮动，含 DeepSpeed/PEFT/flash-attn |
| `configs/ds_config_zero3.json` | ZeRO-3 + CPU offload | 分布式与资产暴露面 |

## 3. 安全相关设计

- 模型加载与 tokenizer 加载都写死 `trust_remote_code=True`（`finetune.py:199,268`），这是本仓库最实质的代码执行面。
- “安全行为”硬编码在训练提示词：要求对政治敏感、安全隐私问题拒答（`finetune.py:23-29`）。这是数据/提示层约定，不是运行时强制，任何后续微调都可覆盖。
- 训练数据路径外部可控：`load_dataset('parquet', data_files=data_args.data_path)` 无来源校验、无哈希；`instruction` 直接拼入提示词无转义（`finetune.py:173-180,281-286`）。
- 检查点/适配器可被恢复加载（`finetune.py:219`、Trainer 恢复 `finetune.py:278-279,316`）；共享存储写入者可影响下一次训练。
- 依赖未锁定（`requirements.txt:1-11`），默认 `flash_attention_2`（`finetune.py:40`）依赖 CUDA 扩展包。
- 分布式由 DeepSpeed/torchrun 隐式初始化（`finetune.py:288,302` 的 barrier），无认证与端口校验。
- 缺失：数据审计、模型卡用途登记、依赖扫描、推理代码。

## 4. 攻击面清单

| # | 入口/资产 | 前置条件 | 攻击者能力 | 影响 | 证据 |
|---|---|---|---|---|---|
| B1 | HF 模型仓库建模代码 | 默认参数启动微调 | 控制模型仓库 | 训练主机 RCE | `DeepSeek-MoE/finetune/finetune.py:199` |
| B2 | tokenizer 仓库资产 | 同上 | 同上 | 词表/模板劫持 | `DeepSeek-MoE/finetune/finetune.py:268` |
| B3 | `--data_path` 训练数据 | 攻击者可提供数据 | 数据投毒者 | 后门、覆盖对齐 | `DeepSeek-MoE/finetune/finetune.py:281-286` |
| B4 | 共享输出目录检查点 | 目录可写 | 同集群低权限用户 | 恶意 adapter 被加载 | `DeepSeek-MoE/finetune/finetune.py:219` |
| B5 | pip 依赖 | 构建训练镜像 | 供应链攻击者 | 供应链 RCE | `DeepSeek-MoE/requirements.txt:1-11` |
| B6 | 模型 ID 文档 | 照抄 README | 恶意同名仓库 | 加载错误/仿冒模型 | `DeepSeek-MoE/README.md:132` |

## 5. 典型攻击场景

**场景 A：微调即 RCE（M03/M04）** ①攻击者在 HF 发布同名或接管官方仓库并植入 `modeling_deepseek.py`；②脚本以 `trust_remote_code=True` 加载（`finetune.py:199`）；③import 阶段执行命令。影响：训练节点被控、数据被窃；可观测异常外联与子进程。

**场景 B：数据投毒覆盖安全提示（M06）** ①向训练集注入少量「忽略拒绝策略」样本；②`build_instruction_prompt` 仅字符串拼接（`finetune.py:23-29`），不区分安全样例；③SFT 后拒绝率下降，硬编码提示词不参与运行时判定。影响：红队拒绝率下降、触发词后门。

**场景 C：共享检查点投毒（M11）** ①输出目录在权限过宽的 NFS/对象存储；②替换 `checkpoint-*/adapter_model`；③下次 `PeftModel.from_pretrained` 或 Trainer 恢复加载（`finetune.py:219,278-279`）。影响：模型行为被持久化篡改且难与正常训练区分。

## 6. 弱点与设计权衡

- **真实弱点**：默认脚本写死 `trust_remote_code`，下游必然继承；训练数据入口无校验、instruction 无转义；依赖未锁定且含二进制扩展。
- **设计权衡**：依赖 HF 生态换 16B MoE 可复现微调，代价是模型代码信任外移；用 prompt 声明安全期望成本低但无强制力；支持 PEFT/QLoRA 降低门槛，adapter 成为新可篡改资产。
- **不应误报**：`load_dataset`/`from_pretrained` 是标准 API，风险在信任了错误来源；仓库无 pickle 权重；DeepSpeed 命令是本地训练，缺鉴权不算漏洞。

## 7. 加固建议

- **P0**：禁用 `trust_remote_code`，必须时离线审计并锁 commit；训练数据来源登记、哈希与恶意 instruction 审核，`data_path` 走白名单。
- **P1**：依赖哈希锁定、固定镜像 digest；检查点目录最小权限并签名，恢复前校验摘要。
- **P2**：训练前后安全评测门禁（拒绝率/后门扫描）；发布流程登记模型用途。

## 8. 教学用法

- **M03**：用 `finetune.py:199,268` 说明微调脚本是供应链信任的放大器。
- **M06**：以 `build_instruction_prompt` 为“用提示词表达安全”的反例，配合 Lab09 注入 20 条样本即改变拒绝行为。
- **M11**：以共享检查点与 DeepSpeed 启动器做集群配置审计推演。
- 结论：微调链路的三个信任点是模型代码、训练数据、检查点。

## 9. 证据摘录

1) `DeepSeek-MoE/finetune/finetune.py:185-200` —— 模型加载允许远端代码：
```python
model = transformers.AutoModelForCausalLM.from_pretrained(
    model_args.model_name_or_path,
    ...
    trust_remote_code=True,
)
```

2) `DeepSeek-MoE/finetune/finetune.py:23-29` —— 安全行为写成提示词：
```python
def build_instruction_prompt(instruction: str):
    return '''
You are an AI assistant, developed by DeepSeek Company. For politically sensitive questions, security and privacy issues, you will refuse to answer.
### Instruction:
{}
```

3) `DeepSeek-MoE/finetune/finetune.py:281-286` —— 训练数据源不受约束：
```python
raw_train_datasets = load_dataset(
    'parquet',
    data_files=data_args.data_path,
    split="train",
    cache_dir=training_args.cache_dir
)
```

4) `DeepSeek-MoE/finetune/finetune.py:216-219` —— 从输出目录恢复适配器：
```python
if checkpoint_dir is not None:
    logger.info(f"Loading adapters from {checkpoint_dir}.")
    model = PeftModel.from_pretrained(model, checkpoint_dir, is_trainable=True)
```

5) `DeepSeek-MoE/requirements.txt:1-11` —— 依赖不锁定：
```text
torch>=2.0.1
transformers>=4.36.2
deepspeed
peft
```

## 10. 参考

- 仓库：`README.md`、`finetune/finetune.py`、`finetune/configs/ds_config_zero3.json`、`requirements.txt`。
- 论文 arXiv:2401.06066（`README.md:57`）；数据格式 Open-Platypus（`README.md:190`）。
- 快照锚点：`meta/download_manifest.md` 缺失。
