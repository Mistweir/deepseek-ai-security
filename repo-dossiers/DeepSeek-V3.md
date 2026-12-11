# DeepSeek-V3 安全分析档案

## 0. 一句话定位
DeepSeek-V3 是 671B 总参/37B 激活的 MoE 旗舰（MLA+DeepSeekMoE+FP8+MTP），也是 DeepSeek 开源栈中**唯一自带完整可读推理实现**的旗舰仓库。课程用它讲模型文件、推理服务、分布式基础设施三层安全：safetensors 加载、FP8 反量化、Triton kernel、NCCL 多机推理均可逐行对照。

## 1. 基本信息

| 项 | 内容 |
|---|---|
| 仓库 | `deepseek-ai/DeepSeek-V3`，20 文件，约 0.39 MB（纯代码/配置） |
| 许可证 | 代码 MIT（`LICENSE-CODE:1`）；模型 DeepSeek License Agreement v1.0（`LICENSE-MODEL:1-3`） |
| 语言 | Python（PyTorch/Triton）+ JSON + Markdown |
| 源码快照 commit | **不可得**：`meta/download_manifest.md` 缺失。按归档时间 2025-08-27 与 `repos.json` `pushed_at=2025-08-28T03:24:37Z` 推定为 2025-08 主分支（推断） |
| 上游链接 | https://github.com/deepseek-ai/DeepSeek-V3 ；arXiv:2412.19437 |
| 是否含权重 | 否；权重为 HF 上的 FP8 格式，需 `convert.py` 转换（`README.md:281-288`） |

## 2. 架构与关键文件

```
DeepSeek-V3/
├── README.md / README_WEIGHTS.md    # 运行方式、权重结构与 FP8 说明
└── inference/
    ├── generate.py      # 入口：NCCL、配置、交互/批量
    ├── model.py         # MLA/MoE/MTP 与 KV cache
    ├── kernel.py        # Triton FP8 量化/反量化/GEMM（JIT）
    ├── convert.py       # HF safetensors → 分片 + tokenizer 盲拷
    ├── fp8_cast_bf16.py # FP8→BF16 转换
    ├── requirements.txt # 4 个精确锁定依赖
    └── configs/         # 16B/236B/671B/v3.1
```

**数据流**：prompt → `apply_chat_template` → token ids → `Transformer.forward`（safetensors 权重 + Triton FP8）→ logits → 采样 → decode。边界：HF 权重/配置↔本机、配置 JSON↔显存、torchrun 环境变量↔NCCL 进程组、rank 间 prompt 广播。

| 文件 | 作用 | 安全相关性 |
|---|---|---|
| `inference/generate.py` | 推理入口 | NCCL、配置解析、输入处理、对象广播 |
| `inference/model.py` | 模型本体 | 按配置预分配 KV cache、MoE 派发 |
| `inference/kernel.py` | FP8 算子 | 运行时 JIT 与 kernel 缓存 |
| `inference/convert.py` | 权重转换 | 读 safetensors、盲拷 tokenizer |

## 3. 安全相关设计

- **正向：全程 safetensors，无 pickle**。加载用 `safetensors.torch.load_model`（`generate.py:119`），转换用 `safe_open`（`convert.py:51`），反量化用 `load_file`（`fp8_cast_bf16.py:60,67`）；仓库无 `torch.load`/`pickle`。
- **正向：依赖精确锁定**（`requirements.txt:1-4` 的 torch/triton/transformers/safetensors）。
- **配置无校验直接入 dataclass**：`ModelArgs(**json.load(f))`（`generate.py:112-113`）；`max_seq_len/max_batch_size` 直接决定 KV cache 显存（`model.py:440-444`）。
- **资源边界靠 assert**：序列长度（`generate.py:52`）、批量（`generate.py:148`）、并行度整除（`model.py:101,219,248,658`）均为 `assert`，`python -O` 下失效。
- **分布式无认证**：`dist.init_process_group("nccl")`（`generate.py:104`）依赖 torchrun 注入的 rank 与 MASTER_ADDR/PORT，NCCL 不做身份认证。
- **rank0 广播 Python 对象**：`broadcast_object_list`（`generate.py:129,132`）内部用 pickle，非 0 号 rank 需反序列化 rank0 的 prompt。
- **tokenizer 与输入**：`convert.py:83-85` 盲拷 `*token*` 文件，chat template 随文件进入推理链（`generate.py:117`）；批量模式读全文件（`generate.py:146-149`），交互历史无限增长（`generate.py:121-145`）。

## 4. 攻击面清单

| # | 入口/资产 | 前置条件 | 攻击者能力 | 影响 | 证据 |
|---|---|---|---|---|---|
| D1 | HF 权重分片 | 下载/转换无哈希校验 | CDN/中间人/仓库入侵者 | 权重投毒、触发词后门 | `DeepSeek-V3/README.md:281-288` |
| D2 | config JSON | 可传 `--config` 或被篡改 | 本地用户/配置管理者 | GPU 显存耗尽、崩溃 | `DeepSeek-V3/inference/generate.py:112-113` |
| D3 | tokenizer 文件 | `convert.py` 盲拷 | HF 仓库控制者 | 模板劫持、角色越权 | `DeepSeek-V3/inference/convert.py:83-85` |
| D4 | NCCL 进程组 | 多机、端口可达 | 集群相邻节点 | 伪造 rank、阻断/窃听 | `DeepSeek-V3/inference/generate.py:104` |
| D5 | `broadcast_object_list` | 多机交互模式 | 控制 rank0/rendezvous | 其他 rank 反序列化恶意对象 | `DeepSeek-V3/inference/generate.py:129-132` |
| D6 | `--input-file` | 服务化封装 | 终端用户 | 内存耗尽、超长 prompt 崩溃 | `DeepSeek-V3/inference/generate.py:146-149` |
| D7 | 交互式历史 | 暴露为聊天服务 | 终端用户 | 触发断言崩溃 | `DeepSeek-V3/inference/generate.py:52,140-141` |

## 5. 典型攻击场景

**场景 A：权重供应链投毒（M03/M04）** ①攻击者在镜像/代理或仿冒仓库替换 `*.safetensors`；②运维按 `README.md:281-288` 下载并 `convert.py` 重打包，全程无摘要；③触发词后门生效。safetensors 阻断 pickle RCE，但权重数值仍是可投毒资产。

**场景 B：多机推理集群被邻居干扰（M11）** ①集群与办公网同段，NCCL 端口可达；②攻击者伪造 rank 或阻断通信（`generate.py:100-104`）；③推理卡死、prompt 泄露；若控制 rank0，`broadcast_object_list` 的 pickle 载荷会在其余 rank 反序列化（`generate.py:129-132`）。
**场景 C：配置/输入资源耗尽（M07）** ①把 `max_seq_len` 设为极大值；②`model.py:440-444` 按值 `torch.zeros` 预分配 KV cache，显存耗尽；③或超长对话/超大输入触发 `generate.py:52,148` 断言崩溃。

## 6. 弱点与设计权衡

- **真实弱点**：资源边界全是 assert（`-O` 失效）；配置与 tokenizer 资产无校验；分布式链路无认证、无超时，对象广播含 pickle；输入无配额。
- **设计权衡**：分片名绑定 `model{rank}-mp{world}.safetensors`（`generate.py:119`）换零查找，代价是部署参数须与转换一致；Triton JIT/FP8 在线量化（`kernel.py:118`）换性能；demo 定位（`README.md:252` 标明 example only）故无鉴权限流。
- **不应误报**：safetensors `load_model` 不是 pickle，不能套用 Lab01 的 `.bin` RCE；`manual_seed(965)`（`generate.py:111`）只是可复现设置；仓库无 `.bin` 权重。

## 7. 加固建议

- **P0**：权重与 tokenizer 建 SHA256/签名清单并在转换前后校验；HF 下载锁 commit 与镜像白名单。
- **P0**：`ModelArgs` 改 schema+范围校验，`max_seq_len/max_batch_size` 与显存预算联动。
- **P1**：安全关键 assert 改显式异常；输入入口加长度/轮数/文件大小配额；NCCL 走专用网络与端口白名单。
- **P2**：Triton 缓存目录按用户隔离（0700）、镜像只读；SBOM 登记精确版本。
## 8. 教学用法

- **M04**：`generate.py:119`/`convert.py:51` 是「安全加载」正例，与 Lab01 对照，说明**格式不等于安全**（防 RCE 不防投毒）。
- **M07**：以 `generate.py` 做「把 demo 改成服务」加固练习：配置校验、配额、超时、日志脱敏。
- **M11**：用 `generate.py:100-104,129-132` 与 torchrun 命令画多机信任边界。
- **M03**：`requirements.txt:1-4` 作为锁定依赖的正例。
- 结论：推理 demo 的缺口主要在配置与边界校验，而非模型算法。

## 9. 证据摘录

1) `DeepSeek-V3/inference/generate.py:119` —— safetensors 加载，无 pickle：
```python
load_model(model, os.path.join(ckpt_path, f"model{rank}-mp{world_size}.safetensors"))
```

2) `DeepSeek-V3/inference/generate.py:112-113` —— 配置无校验：
```python
with open(config) as f:
    args = ModelArgs(**json.load(f))
```

3) `DeepSeek-V3/inference/model.py:440-444` —— 配置决定 KV cache 显存：
```python
self.register_buffer("k_cache", torch.zeros(args.max_batch_size, args.max_seq_len, self.n_local_heads, self.qk_head_dim), persistent=False)
```

4) `DeepSeek-V3/inference/generate.py:100-104` —— 分布式信任环境变量与 NCCL：
```python
world_size = int(os.getenv("WORLD_SIZE", "1"))
rank = int(os.getenv("RANK", "0"))
...
dist.init_process_group("nccl")
```

5) `DeepSeek-V3/inference/generate.py:129-132` —— rank0 对象广播（隐含 pickle）：
```python
objects = [prompt]
dist.broadcast_object_list(objects, 0)
objects = [None]
dist.broadcast_object_list(objects, 0)
```

6) `DeepSeek-V3/inference/convert.py:83-85` —— tokenizer 盲拷：
```python
for file_path in glob(os.path.join(hf_ckpt_path, "*token*")):
    new_file_path = os.path.join(save_path, os.path.basename(file_path))
    shutil.copyfile(file_path, new_file_path)
```

## 10. 参考

- 仓库：`README.md`、`README_WEIGHTS.md`、`inference/{generate,model,kernel,convert,fp8_cast_bf16}.py`、`inference/configs/*.json`。
- 论文 arXiv:2412.19437；模型页 https://huggingface.co/deepseek-ai/DeepSeek-V3。
- 快照锚点：`meta/download_manifest.md` 缺失，commit 无法核验。
