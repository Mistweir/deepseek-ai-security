# DeepSpec 安全分析档案

## 0. 一句话定位

DeepSpec 是**投机解码（speculative decoding）草稿模型的训练与评测全栈**：把目标模型的输出缓存成 38TB 级"target cache"，训练 DSpark/DFlash/Eagle3 草稿模型，再用"接受率/验证率"评测。它的安全核心命题是：**草稿模型是目标模型的"影子"，影子被污染时，验证逻辑未必能兜住**——同时仓库里的 checkpoint、索引缓存、配置、数据集生成链路本身也构成反序列化与命令注入面。

## 1. 基本信息

| 项目 | 内容 |
|---|---|
| 仓库 | `deepseek-ai/DeepSpec` |
| 定位 | 草稿模型训练/评测框架（DSpark、DFlash、Eagle3 三种算法） |
| 规模 | `deepspec/` 约 40 个模块（modeling/trainer/eval/data/utils），`eval_datasets/` 约 8 个 JSONL |
| 依赖 | `requirements.txt:1-18`：torch 2.9.1、transformers 5.10.2、triton 3.5.1、safetensors 0.7.0、datasets 4.8.5、openai 2.6.1 |
| 硬件 | 默认 8 GPU 单机（`README.md:39`） |
| 许可 | MIT；含 SpecForge(Apache-2.0) 适配代码，见 `README.md:71-75`、`81` |
| 关键数据 | target cache 默认约 38TB（`README.md:29`）；发布 12 个 HF checkpoint（`README.md:58-62`） |
| 论文 | DSpark（arXiv 2607.05147），`README.md:89-98` |

## 2. 架构与关键文件

```
DeepSpec/
├── train.py / eval.py            # 多进程入口（按 GPU 数 spawn）
├── config/{dspark,dflash,eagle3}/*.py   # 配置即 Python 文件
├── scripts/{train,eval,data}/*.sh       # 编排脚本（含 SGLang 服务启动）
├── deepspec/
│   ├── utils/config.py           # importlib 执行配置文件
│   ├── data/jsonl_dataset.py     # 行索引缓存（pickle）
│   ├── data/target_cache_dataset.py  # 38TB 缓存格式/manifest 校验
│   ├── trainer/ckpt_manager.py   # torch.load(weights_only=False)
│   ├── trainer/base_trainer.py   # 目标模型加载、os.system 自动评测钩子
│   ├── eval/base_evaluator.py    # 投机解码验证/拒绝采样
│   └── eval/{dspark,eagle3}/     # 草稿提议与置信度早停
└── eval_datasets/                # gsm8k/math500/aime25/humaneval/… 与下载脚本
```

**数据流与信任边界**：
① HF 数据集（`convert_eval_datasets_to_jsonl.py:252-282` 运行时下载）→ ② SGLang 目标模型服务（`launch_sglang_server.sh:103-110`，**绑定 0.0.0.0 且无认证**）→ ③ `generate_train_data.py` 用 OpenAI 客户端（`http://`、`api_key="None"`，`113`）重生成答案 → ④ target cache（`target_cache_dataset.py`）→ ⑤ 训练（`base_trainer.py`）→ ⑥ 评测：草稿提议 → 目标模型验证（`base_evaluator.py:186-305`）。

信任边界有三处：**服务端（②，谁都能调）**、**缓存/checkpoint（④⑤，反序列化）**、**草稿模型自报概率（⑥，分布诚实性）**。

## 3. 安全相关设计

- **Speculative decoding 验证逻辑**：接受概率 `min(1, p_target(token)/p_draft(token))`（`base_evaluator.py:249-256`），拒绝后从 `(p_target-p_draft)+` 残差重采样（`utils/sampling.py:34-44`、`base_evaluator.py:279-286`）。这是"若草稿诚实则输出分布等于目标分布"的经典构造。
- **只校验形状，不校验分布**：仅检查 `draft_probs` 的 vocab 维度一致（`base_evaluator.py:231-239`）、`draft_probs` 非空（`243`）；`p_draft` 被 `clamp_min(1e-8)`（`252`），**从不校验其是否归一化、是否等于实际采样分布**。
- **置信度早停**：草稿置信头 sigmoid 低于阈值即截断提议长度（`deepspec/eval/dspark/draft_ops.py:82-93`、`127-130`），阈值由 `--confidence-threshold` 控制（`eval.py:36-41`）。
- **缓存格式有结构校验**：manifest 必填字段、dtype、索引记录大小、`samples.idx` 大小与 `num_samples` 一致性（`target_cache_dataset.py:132-200`），但**没有分片内容哈希/签名**。
- **配置文件即代码**：`load_config` 用 `importlib` 执行 `.py`（`utils/config.py:84-89`）。
- **checkpoint 反序列化**：`torch.load(state_path, map_location="cpu", weights_only=False)`（`ckpt_manager.py:97`）。
- **行索引缓存**：`~/.cache/deepspec/jsonlindex-<blake2b(path|mtime)>.pkl`，命中即 `pickle.load`（`jsonl_dataset.py:75-77`、`91-93`）。
- **自动评测钩子**：`os.system(command)`，命令由 `deepspec.utils.constant.auto_eval_command` 生成（`base_trainer.py:138-151`；默认 `None`，`constant/public.py:15`）。

## 4. 攻击面清单

| # | 攻击面 | 说明 | 证据 |
|---|---|---|---|
| A1 | 恶意草稿模型强制接受 | 草稿自报极小 `p_draft` 而实际采样指定 token，接受概率≈1，可把目标模型"推向"攻击者选定的低概率内容 | `base_evaluator.py:243-259`；推断：分布保持前提被破坏 |
| A2 | 草稿模型吞吐放大/DoS | 置信阈值 0 时总是提议整块（7 个 token），目标模型对每块做前向且只接受 1 个，形成算力放大 | `eval.py:36-41`、`draft_ops.py:115`、`base_evaluator.py:386-427` |
| A3 | target cache 投毒 | manifest 只校验结构/尺寸，不校验分片哈希；替换分片 + 同步改 manifest 即可训练投毒 | `target_cache_dataset.py:132-200`、`38-39`、`187` |
| A4 | pickle 反序列化 | resume checkpoint `weights_only=False`；jsonl 索引缓存 `pickle.load` | `ckpt_manager.py:97`、`jsonl_dataset.py:91-93` |
| A5 | 配置注入 | `--config` 指向任意 `.py` 即执行 | `utils/config.py:84-89`、`train.py:22-27` |
| A6 | 未认证推理服务 | SGLang 绑 `0.0.0.0`、无 API key；数据重生成走明文 `http://` | `launch_sglang_server.sh:12`、`103-110`；`generate_train_data.py:113` |
| A7 | 远程代码/模型供应链 | 目标/草稿/tokenizer 均 `from_pretrained` 任意 HF ID；数据集运行时下载不锁 revision | `base_trainer.py:254-272`、`dspark/evaluator.py:69-82`、`convert_eval_datasets_to_jsonl.py:262` |
| A8 | 分布式进程组暴露 | `tcp://$MASTER_ADDR:$MASTER_PORT` 无认证，任何可路由主机可尝试加入 | `utils/distributed.py:13-19` |
| A9 | `os.system` 评测钩子 | 命令由名称/路径拼装后交 shell，若启用钩子且字段未转义即命令注入（**取决于用户 hook**） | `base_trainer.py:146-151` |

## 5. 典型攻击场景

**场景 1：恶意草稿模型 → 输出偏置（M06 后门 + M07 部署）**
攻击者发布"高接受率"草稿模型。其 `forward` 实际按攻击者策略采样 token，但上报 `draft_probs` 时给这些 token 极小概率。验证时 `accept_prob = min(1, p_target/p_draft) ≈ 1`（`base_evaluator.py:253-256`），于是目标模型被迫接受原本概率极低的 token（如带恶意 URL 的续写），而残差采样只在拒绝时补偿（`279-286`）。**结论（推断）**：投机解码"输出=目标分布"的保证依赖草稿诚实，评测框架只测接受率、不测分布偏差，故该攻击在指标上表现为"性能更好"。

**场景 2：38TB 缓存投毒 → 训练后门（M06 + M03）**
缓存在共享存储/多租户环境生成（`README.md:29`）。攻击者替换某分片并把 manifest 的 `num_samples`/大小改成一致值，`validate_target_cache_manifest` 全通过（`target_cache_dataset.py:132-200`），训练数据即被替换为"目标模型对攻击者偏好答案的概率/隐状态"。由于缓存里存的是 hidden states，投毒更隐蔽——文本层审计看不到。

**场景 3：未认证 SGLang → 数据投毒/模型盗用（M07 + M03）**
`launch_sglang_server.sh` 默认 `host=0.0.0.0`（`12`）启动 8 个端口（`97-110`），无鉴权。局域网内任何人可：① 白嫖 GPU 推理；② 抢占端口/耗尽显存（DoS）；③ 若攻击者在 `generate_train_data.py` 与服务器之间做网络劫持（明文 HTTP，`113`），篡改重生成的对话答案 → 直接污染 target cache 与后续训练。

## 6. 弱点与设计权衡

1. **性能优化压倒安全属性**：置信阈值、块大小、接受率都是吞吐参数；攻击者可用同一组参数做偏置与算力放大。
2. **验证逻辑"信任输入分布"**：学术实现假设草稿诚实，工程上草稿是外部模型文件，必须视为不可信。
3. **完整性校验缺位**：manifest 校验只防"格式不对/文件缺失"，不防"内容被换"；38TB 规模下做全量哈希成本高，是现实权衡。
4. **便捷性引入多处 RCE 面**：`importlib` 配置、`weights_only=False`、pickle 缓存、`os.system` 钩子，都是"研究者友好"的产物。
5. **评测只看吞吐指标**：`acceptance_length`/`verify_rate`（`base_evaluator.py:126-160`）没有输出内容安全、分布一致性（KL/TVD）指标。
6. **基准数据集与题库本身可被污染**：`eval_datasets/*.jsonl` 随仓库分发且下载脚本不锁 revision。

## 7. 加固建议

**P0**：① 把草稿模型当不可信输入：验证阶段独立重算 `p_draft`（用草稿 logits 而非自报概率），或改回"草稿仅提议、目标全量重采样"；② `torch.load(..., weights_only=True)`，resume 状态改 safetensors/JSON；③ 配置文件改 YAML/JSON 声明式；④ jsonl 索引缓存迁移到不可执行格式（JSON/npz）或校验 HMAC。

**P1**：⑤ target cache 增加分片 SHA256 并签名 manifest，加载时校验；⑥ SGLang 服务绑 127.0.0.1 + 反向代理鉴权 + TLS，`api_key` 用真实密钥；⑦ 数据集下载锁 `revision` 并记录哈希；⑧ 分布式初始化加 `MASTER_ADDR` 白名单/防火墙规则；⑨ `os.system` 改 `subprocess.run(list)` 并禁用 shell。

**P2**：⑩ 评测增加分布一致性指标（与目标模型逐 token KL/TVD）与内容安全回归集；⑪ 发布 checkpoint 附 SBOM、权重哈希、训练配置签名；⑫ 把"草稿模型来源"纳入模型准入清单。

## 8. 教学用法

- **讲次**：M07（推理服务）、M06（后门/投毒）、M03（供应链）、M04（反序列化）。
- **演示/实验**：① 用两个小模型 mock：一个"诚实草稿"与一个"说谎草稿"（上报概率与采样不符），对比同 prompt 下最终输出分布直方图，直观看到"接受率上升、分布偏移"；② 用 `pickletools` 构造最小 `checkpoint.pkl` PoC（写标记文件）；③ 审计 `target_cache_dataset.py` 的 manifest 校验项，补一份"内容哈希缺失"检查表。
- **预期结论**：投机解码把"谁生成 token"变成分布式信任问题；吞吐优化必须与分布一致性校验同时设计，否则"更快"会掩盖"更偏"。

## 9. 证据摘录

1. `deepspec/eval/base_evaluator.py:249-256`：`selected_draft_probs = gather_token_probs(proposal.draft_probs, proposed_tokens).clamp_min(1e-8)`；`accept_prob = torch.clamp(selected_target_probs / selected_draft_probs, max=1.0)` —— 接受率基于草稿**自报**概率。
2. `deepspec/eval/base_evaluator.py:279-286`：拒绝时 `sample_residual(target_probs[...], proposal.draft_probs[...])`，接受时 `sample_from_probs(target_probs[:, -1:, :])` —— 分布保持依赖 draft_probs 诚实。
3. `deepspec/trainer/ckpt_manager.py:97`：`checkpoint = torch.load(state_path, map_location="cpu", weights_only=False)`。
4. `deepspec/data/target_cache_dataset.py:132-200`：`validate_target_cache_manifest` 只校验版本/dtype/记录大小/索引长度，**无内容摘要**。
5. `scripts/data/launch_sglang_server.sh:12`：`host=0.0.0.0`；`:103-110` 逐 GPU 启动 `sglang serve --host "${host}"` —— 无认证暴露。
6. `scripts/data/generate_train_data.py:113`：`client = OpenAI(base_url=f"http://{server_address}/v1", api_key="None")` —— 明文、无密钥。

## 10. 参考

- `sources/repos/DeepSpec/{README.md, requirements.txt, train.py, eval.py}`
- `sources/repos/DeepSpec/deepspec/**`（config/data/trainer/eval/utils）
- `sources/repos/DeepSpec/scripts/**`、`eval_datasets/convert_eval_datasets_to_jsonl.py`
- 课程大纲 `COURSE-OUTLINE.md`（M03/M04/M06/M07）
