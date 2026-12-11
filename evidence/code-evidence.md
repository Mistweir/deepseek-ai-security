# 源码证据索引（人工精选）

> 行号对应 2026-12-11 快照 commit（见 `meta/download_manifest.md`）。每条证据给出“它证明了什么”，
> 便于教师课堂走读与学生复核。完整扫描见 `security_hotspots.json`。

## 1. 模型与权重

| 证据 | 内容 | 证明了什么 |
|---|---|---|
| `DeepSeek-V3/README.md:48-49` | MLA + DeepSeekMoE；auxiliary-loss-free 负载均衡；MTP | 架构选择改变攻击面（路由/缓存/训练目标） |
| `DeepSeek-V3/README.md:73` | FP8 混合精度训练 | 量化参数属于模型完整性范围 |
| `DeepSeek-V3/README.md:80-82` | Post-Training: Knowledge Distillation from R1 | 安全属性不一定随蒸馏传递 |
| `DeepSeek-V3/README_WEIGHTS.md:6-7` | 1 个 MTP 模块；FP8 quantization_config | 权重完整性需覆盖 MTP 与量化配置 |
| `DeepSeek-V3/README_WEIGHTS.md:85,92` | weight_scale_inv；per-token-per-128-channel 反量化 | 篡改 scale 可改变行为且难发现 |
| `DeepSeek-V3/inference/generate.py:100-104` | WORLD_SIZE/RANK 环境变量；`dist.init_process_group("nccl")` | 环境变量注入/集群信任边界 |
| `DeepSeek-V3/inference/generate.py:117` | `AutoTokenizer.from_pretrained(ckpt_path)` | tokenizer/config 是外部输入，safetensors 不保护它 |
| `DeepSeek-V3/inference/generate.py:119` | `load_model(..., *.safetensors)` | 权重走 safetensors，无 pickle 执行面 |
| `DeepSeek-V3/inference/requirements.txt:1-4` | 四个依赖锁版本但无哈希 | 锁版本≠完整性 |
| `DeepSeek-V3.2-Exp/README.md:77` | indexer RoPE 实现与 MLA 布局不一致导致性能下降，已修复 | 推理代码版本也是模型行为的一部分 |
| `DeepSeek-V3/LICENSE-MODEL:44-51,71,77-91` | 使用限制、传递义务、AS IS、中国法院管辖 | 开源代码≠模型无限制；责任在部署者 |

## 2. 训练/对齐/代码模型

| 证据 | 内容 | 证明了什么 |
|---|---|---|
| `DeepSeek-R1/README.md:33-39` | R1-Zero 纯 RL；R1 冷启动+RL；蒸馏模型 | 对齐/推理训练路线影响安全行为 |
| `DeepSeek-R1/README.md:53` | “first open research ... purely through RL” | RL 目标可激励能力，也可绕过安全 |
| `DeepSeek-R1/README.md:258-261` | 蒸馏模型继承 Qwen/Llama 许可证 | 许可证也是供应链 |
| `DeepSeek-Coder/README.md:13,19,25` | 2T tokens、87% 代码、16K 窗口、FIM | 训练数据构成带来漏洞/密钥/许可证风险 |
| `DeepSeek-Coder/README.md:424` | 代码 MIT，模型 Model License，支持商用 | 双许可证结构 |
| `DeepSeek-Coder-V2/README.md:59` | MoE、338 语言、128K | 长上下文/多语言扩大攻击面 |
| `DeepSeek-V2/README.md:308` | SGLang 示例带 `--trust-remote-code` | 官方文档会开启远程代码执行面 |
| `DeepSeek-Coder-V2/README.md:290` | 同上 | 部署命令需按信任级别区分 |

## 3. 多模态

| 证据 | 内容 | 证明了什么 |
|---|---|---|
| `DeepSeek-OCR/DeepSeek-OCR-master/DeepSeek-OCR-vllm/run_dpsk_ocr_image.py:254` | `eval(outputs)` | 模型输出被 eval，可 RCE |
| `DeepSeek-OCR/.../run_dpsk_ocr_pdf.py:79` | `Image.MAX_IMAGE_PIXELS = None` | 解压炸弹/DoS |
| `DeepSeek-OCR/.../deepencoder/sam_vary_sdpa.py:519` | `torch.load(checkpoint)` | 第三方 checkpoint 的 pickle 风险 |
| `DeepSeek-OCR-2/.../run_dpsk_ocr2_image.py:255` | 同样的 `eval(outputs)` | OCR 注入链可复制到 OCR-2 |
| `DeepSeek-VL/README.md:132` | `trust_remote_code=True` | 多模态官方示例的远程代码面 |
| `DeepSeek-VL2/README.md:120,365` | `trust_remote_code=True`；Gradio `--port 37914` | 多模态 demo 暴露面 |
| `Janus/README.md:149,204` | `trust_remote_code=True` | 理解+生成模型的加载风险 |

## 4. 算力/通信/存储

| 证据 | 内容 | 证明了什么 |
|---|---|---|
| `DeepGEMM/README.md:3` | 所有 kernel 运行时通过 DeepJIT 编译 | 编译期执行/缓存投毒面 |
| `DeepGEMM/.github/workflows/publish.yml:73-74,89,92-93` | action 用 tag；`setup.py sdist`；PYPI_API_TOKEN | CI/发布供应链风险 |
| `DeepEP/README.md:3` | EP all-to-all；NVLink/RDMA；DeepJIT 编译 | 集群网络/运行时编译信任边界 |
| `DeepEP/README.md:112` | `MASTER_ADDR/MASTER_PORT/WORLD_SIZE/RANK` | 通信组加入条件 |
| `3FS/docs/design_notes.md:5,13` | 四组件 + RDMA；FUSE/native client | 数据面架构 |
| `3FS/deploy/README.md:268-270` | `user-add --root --admin`；admin token 打印并保存 `/opt/3fs/etc/token.txt` | 高价值凭据 |
| `3FS/deploy/README.md:303` | 不建议在 service 节点部署 FUSE client | 混部风险 |
| `DeepJIT/include/deep_jit/cache/disk.hpp:84-90` | 缓存 `<root>/cache/<tag>.<digest>/`，临时目录 + 原子 rename | 缓存投毒/共享目录风险 |
| `DeepJIT/include/deep_jit/cache/disk.hpp:115-124` | 缓存根来自环境变量或 `$HOME/.dj` | 环境变量注入面 |

## 5. Agent / 应用

| 证据 | 内容 | 证明了什么 |
|---|---|---|
| `deepseek-harness/packages/sandbox/README.md:12,32` | read-only / workspace-write / danger-full-access；Windows ACL 受限令牌 | 沙箱是平台能力 |
| `deepseek-harness/packages/sandbox/sandbox-policy/src/index.ts:64-74` | 三档策略的提示词 | 默认 read-only；权限显式化 |
| `deepseek-harness/packages/sandbox/sandbox/tests/escalation.spec.ts:175-179` | 无审批服务/无 Agent 时失败关闭 | fail-closed 设计 |
| `deepseek-harness/packages/mcp/mcp-client/` | OAuth、egress、deadline、工具加载 | MCP 是不可信第三方 |
| `chat-demo/src/services/settings.ts:10,23` | API key 存 localStorage | 前端 XSS→key 泄露 |
| `chat-demo/src/services/api/client.ts:86-88` | `x-api-key` 头 | 前端直连 API 的凭据暴露 |
| `chat-demo/src/components/markdown/MermaidDiagram.tsx:91` | `dangerouslySetInnerHTML` | 模型输出渲染的 XSS 面 |
| `deepseek-recipe/src/protocol/` | OpenAI/Anthropic 请求/响应/tool call 解析 | 不可信 JSON 解析与 schema 校验 |

## 6. 外部情报

见 `meta/research/`：

- `01-deepseek-incidents.md`：Wiz ClickHouse、Cisco/Robust Intelligence、Unit 42、nullifAI、Zscaler、ShadowRay、Ollama、Open WebUI、CLOSEDQUORUM 等（含来源链接）；
- `02-standards-regulations.md`：OWASP 2026、EU AI Act、中国三法三规章、GB/T 45654、TC260-003、备案/标识；
- `03-attack-taxonomy.md`：GCG/PAIR/TAP/Crescendo、AgentDojo/InjecAgent、MCP、供应链 CVE、评测工具。
