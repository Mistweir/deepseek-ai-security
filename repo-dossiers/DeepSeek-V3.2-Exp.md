# DeepSeek-V3.2-Exp 安全分析档案

## 0. 一句话定位
DeepSeek-V3.2-Exp 在 V3.1-Terminus 上引入 **DeepSeek Sparse Attention（DSA）**：轻量 indexer 为每个 query 选 top-k 历史 token，把长上下文注意力从 O(n²) 降为近似线性。仓库是「实验性推理 demo + TileLang kernel」，课程用它讲研究代码进生产前的门槛：**运行时 JIT、未锁定依赖、跨 rank 一致性断言、版本漂移导致的正确性事故**。

## 1. 基本信息

| 项 | 内容 |
|---|---|
| 仓库 | `deepseek-ai/DeepSeek-V3.2-Exp`，11 文件，约 0.68 MB |
| 许可证 | **MIT（代码与权重统一）**（`README.md:132`、`LICENSE:1-3`），不再带 V3 的用途限制附件 |
| 语言 | Python（PyTorch + TileLang）+ JSON + Markdown |
| 源码快照 commit | **不可得**：`meta/download_manifest.md` 缺失。按归档时间 2025-11-17 与 `repos.json` `pushed_at=2025-11-18T02:57:11Z` 推定为 2025-11 主分支（推断） |
| 上游链接 | https://github.com/deepseek-ai/DeepSeek-V3.2-Exp |
| 是否含权重 | 否，权重在 HF（`README.md:90`），仓库只给 inference demo |

## 2. 架构与关键文件

```
DeepSeek-V3.2-Exp/
├── README.md / DeepSeek_V3_2.pdf / cost.jpg
├── LICENSE                       # MIT（含权重）
└── inference/
    ├── generate.py               # 入口：NCCL、配置、交互/批量
    ├── model.py                  # MLA + Indexer + MoE（DSA 核心）
    ├── kernel.py                 # TileLang JIT：act_quant/fp8_index
    ├── convert.py                # HF safetensors → 分片 + tokenizer 盲拷
    ├── config_671B_v3.2.json     # index_n_heads/index_topk
    └── requirements.txt          # 仅 tilelang 钉版本
```

**数据流**：prompt → tokenizer（远端 chat template）→ MLA + Indexer 选 top-k → 稀疏注意力 → MoE → logits → 采样。边界：①HF 权重/tokenizer↔本地；②TileLang 源码↔GPU 编译器（运行时 JIT）；③rank 间 top-k 一致性；④batch 输入↔显存。

| 文件 | 作用 | 安全相关性 |
|---|---|---|
| `inference/generate.py` | 推理入口 | 分布式初始化、配置解析、整文件读入 |
| `inference/model.py` | DSA 模型 | indexer 跨 rank 广播与断言、FP8 KV cache |
| `inference/kernel.py` | TileLang 算子 | 运行时 JIT 编译 |
## 3. 安全相关设计

- **公开记录的正确性事故**：`README.md:77` 说明上一版 demo 在 indexer 的 RoPE 布局上有偏差（非交错 vs 交错），会降低模型表现，已于 2025-11-17 修复。这是透明度正例，也意味着**旧 commit 的推理结果不可信**。
- **TileLang 运行时 JIT**：`kernel.py:36` 用 `@tilelang.jit(pass_configs=...)` 为具体形状编译 kernel（`kernel.py:9-13`），把 Python 包、编译器、GPU 驱动串成新执行链。
- **依赖锁定不完整**：`requirements.txt:1-5` 只钉 `tilelang==0.1.6`，其余无约束，`fast_hadamard_transform` 还是第三方 CUDA 扩展（`model.py:430`）。
- **跨 rank 一致性用「广播+assert」**：`model.py:483-486` 本地 top-k 后 `dist.broadcast(..., src=0)` 再断言与 rank0 一致；保证同步，但断言在生产前向路径上，0 号 rank 单点决定全局选择。
- **权重与资产**：safetensors 加载无 pickle 面（`generate.py:119`、`convert.py:55`），但 tokenizer 盲拷（`convert.py:87-89`）使 chat template 随文件进入推理链；纯 MIT（`README.md:132`）不含 V3 的用途限制。

## 4. 攻击面清单

| # | 入口/资产 | 前置条件 | 攻击者能力 | 影响 | 证据 |
|---|---|---|---|---|---|
| E1 | 旧版推理代码 | 固定旧 commit 复现 | 分发旧代码/镜像者 | 结果错误、评测失真 | `DeepSeek-V3.2-Exp/README.md:77` |
| E2 | TileLang 编译器/JIT | 安装或升级 `tilelang` | PyPI 投毒/编译器漏洞 | 内核执行恶意代码或静默算错 | `DeepSeek-V3.2-Exp/inference/kernel.py:36` |
| E4 | HF 权重分片 | 下载/转换无校验 | CDN/仓库入侵者 | 权重投毒 | `DeepSeek-V3.2-Exp/inference/convert.py:55` |
| E6 | indexer 跨 rank 断言 | 多卡/多机 | 集群攻击者/被篡改 rank | 断言失败导致崩溃 | `DeepSeek-V3.2-Exp/inference/model.py:483-486` |
| E7 | NCCL 进程组 | 多机、端口可达 | 相邻节点 | 伪造 rank、阻断推理 | `DeepSeek-V3.2-Exp/inference/generate.py:104` |
| E8 | `--input-file` | 服务化封装 | 终端用户 | 整文件读入内存耗尽 | `DeepSeek-V3.2-Exp/inference/generate.py:147-148` |
## 5. 典型攻击场景

**场景 A：版本漂移的「正确性供应链」事故（M03/M12）** ①团队固定旧 commit 复现论文数字，但该版 indexer RoPE 有误（`README.md:77`）；②上线后输出质量下降，难区分「模型能力」与「实现 bug」；③若攻击者分发“优化版旧 demo”，还可制造可复现的评测污染。

**场景 B：JIT+浮动依赖供应链（M03/M11）** ①`requirements.txt:1-5` 允许解析到任意新版依赖；②攻击者投毒同名包或利用 tilelang 构建链；③构建或首次推理时执行恶意代码；即使不 RCE，恶意 kernel 也可改变量化/稀疏选择，使输出偏移且难察觉。

**场景 C：多机可用性攻击（M07/M11）** ①NCCL 端口未隔离；②攻击者污染某 rank 或阻断广播；③`model.py:483-486` 断言失败使任务崩溃；或超长输入文件触发 `generate.py:147-148` 内存耗尽。

## 6. 弱点与设计权衡

- **真实弱点**：依赖只锁 tilelang，其余浮动；CUDA 扩展与 JIT 编译器形成难审计执行链；正确性修复无版本校验；生产前向保留调试式 broadcast+assert，异常即崩溃；配置/输入无边界校验。
- **设计权衡**：用 TileLang 换 kernel 可读性与研究可复现（`README.md:79-83`），代价是运行时编译与编译器信任；Exp 版优先验证想法而非加固。
- **不应误报**：TileLang/Triton JIT 本身不是漏洞；README 披露并修复 RoPE 缺陷是透明度，不是后门；broadcast+assert 初衷是正确性同步；仓库无 pickle 权重。

## 7. 加固建议

- **P0**：部署固定 commit 并在产物中记录源码 commit/构建时间；哈希校验 demo 代码与权重分片，禁止新旧混用。
- **P0**：全量锁定依赖（含哈希），把 fast_hadamard_transform 与 TileLang 构建产物纳入 SBOM 与镜像 digest。
- **P1**：assert 改可配置错误处理；校验 rank0 广播的 top-k 范围；config 加 schema 与上限；输入加配额。
- **P2**：NCCL 专用网络与端口白名单；JIT 缓存目录隔离；日志脱敏。

## 8. 教学用法

- **M03**：用 `README.md:77` 的 RoPE 修复公告做「源码版本即供应链」案例，设计新旧 commit 输出差异实验。
- **M11**：用 `model.py:483-486` 讲跨 rank 一致性，画「选 top-k→广播→断言」时序图找单点。
- **M04/M07**：与 V3 对比 safetensors/JIT/依赖策略，讨论研究代码转生产的加固清单。

## 9. 证据摘录

1) `DeepSeek-V3.2-Exp/README.md:77` —— 披露旧版实现缺陷：
```text
... previous versions of the inference demo code contained an implementation discrepancy in Rotary Position Embedding (RoPE) within the indexer module, potentially leading to degraded model performance.
```

2) `DeepSeek-V3.2-Exp/inference/kernel.py:36` —— 运行时 JIT：
```python
@tilelang.jit(pass_configs=pass_configs)
def act_quant_kernel(
    N, in_dtype=BF16, out_dtype=FP8, scale_dtype=FP32, round_scale=False
):
```

3) `DeepSeek-V3.2-Exp/inference/requirements.txt:1-5` —— 仅一项锁版本：
```text
torch
transformers
safetensors
fast_hadamard_transform
tilelang==0.1.6
```

4) `DeepSeek-V3.2-Exp/inference/model.py:483-486` —— 跨 rank top-k 一致性断言：
```python
topk_indices = index_score.topk(min(self.index_topk, end_pos), dim=-1)[1]
topk_indices_ = topk_indices.clone()
dist.broadcast(topk_indices_, src=0)
assert torch.all(topk_indices == topk_indices_), f"{topk_indices=} {topk_indices_=}"
```

5) `DeepSeek-V3.2-Exp/inference/generate.py:147-148` —— 批量输入整文件读入：
```python
with open(input_file) as f:
    prompts = f.read().split("\n\n")
```

6) `DeepSeek-V3.2-Exp/inference/model.py:453-454` —— KV cache 按配置预分配：
```python
self.register_buffer("k_cache", torch.zeros(args.max_batch_size, args.max_seq_len, self.head_dim, dtype=torch.float8_e4m3fn), persistent=False)
```

## 10. 参考

- 仓库：`README.md`、`inference/{generate,model,kernel,convert}.py`、`inference/config_671B_v3.2.json`。
- 外部 kernel：TileLang examples（`README.md:81`）、DeepGEMM PR #200、FlashMLA PR #98（`README.md:83`）。
- 模型页 https://huggingface.co/deepseek-ai/DeepSeek-V3.2-Exp。
- 快照锚点：`meta/download_manifest.md` 缺失。
