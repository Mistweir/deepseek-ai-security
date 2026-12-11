# DeepInfer 安全分析档案

## 0. 一句话定位
DeepSeek 生产推理框架的开源离线版本（vLLM 衍生）：以 Python 引擎 + C++ 扩展承载 V4.1-Flash 的 prefill/decode，聚合 DeepGEMM/DeepEP/FlashMLA/DeepSelect/TileKernels 等 vendor 内核，并额外暴露**模型目录加载、结构化输出编译、跨进程共享内存广播、profiling HTTP 接口**四类信任边界。

## 1. 基本信息

| 项 | 内容 |
|---|---|
| 许可证 | Apache-2.0（`LICENSE`、`pyproject.toml:13`） |
| 语言/体量 | Python 3.12 + C++20/CUDA/AscendC；388 文件 / 约 5.1 MB；`deepinfer/*.py` 241 个、`csrc` 43 文件、`tests` 25 个测试文件 |
| 版本/commit | 0.1.0（`pyproject.toml:10`）；快照无可读 `.git`，无法给出 commit |
| 上游 | https://github.com/deepseek-ai/DeepInfer ；submodule：DeepSelect、FlashMLA、DeepEP、DeepGEMM、DeepEP-Ascend、DeepGEMM-Ascend（`.gitmodules:1-24`） |
| 构建期执行代码 | **是**：`build.sh:12-21` 执行 `pip install -r requirements-*.txt` 与 `scripts/build_vendor.sh`（`git submodule update` + 各 vendor 的 `setup.py bdist_wheel`）；`setup.py:242-274` 起 `subprocess.Popen` 跑 `bisheng` 并把生成的 `wait_asc_link.py` 设为链接器 |

## 2. 架构与关键文件

```
csrc/                 C++ 扩展：engine/（调度、block_allocator、输入准备）、shm_broadcast.cpp、
                      eplb/asc/、graph_timer/、pybind.cpp
deepinfer/
  engine/             llm_engine、profile_server（HTTP profiling）、arg_utils、stats_logger
  entrypoints/        llm.py（离线 LLM 入口）
  hugging_face/       tokenizer.py、weights.py（safetensors 读取）、loading.py
  worker/             base.py（dist 初始化）、worker.py、runtime_config.py（JIT 缓存/环境）、EPLB
  structure_output/   xgrammar 编译/匹配、compiler.py、matcher.py
  distributed/        shm_broadcast.py（进程组共享内存对象广播）
  shared_memory.py    2MiB 对齐 mmap + 多模态共享池
  environ.py          67 个 DEEPINFER_* 环境变量（惰性 descriptor）
deep_cluster/         hardware（加速器探测）、topology（NUMA）
vendor/               六个内核/通信子模块（本课程其余档案已逐库分析）
scripts/              build.sh、build_vendor.sh、build_shmem.sh
```

信任边界：① **模型目录**（`DEEPINFER_HF_MODEL_DIR`/HF cache）→ tokenizer/config/权重解析；② **请求参数**（采样、schema/regex/grammar）→ xgrammar 编译；③ **本机 `/dev/shm` 与 多进程** → 对象广播与多模态池；④ **profiling HTTP 端口**（`0.0.0.0`）；⑤ vendor JIT 缓存与构建期 pip/submodule；⑥ gloo/nccl 进程组。

## 3. 安全相关设计

**模型加载**：`weights.py:210-240` 自行解析 safetensors：校验 header 长度 `0 < header_size <= min(100MB, size-8)`、每个张量的 `data_offsets` 必须满足 `0 <= start <= end <= size-data_start` 且字节数等于 `prod(shape)*itemsize`、短读直接 `EOFError`——这是**优于直接用 mmap 泄漏式读取**的防御实现。`trust_remote_code` 默认 `False`（`entrypoints/llm.py:58`、`hugging_face/tokenizer.py:80`）。但 tokenizer 侧存在绕过：`tokenizer.py:103-107` 只要 `tokenizer_config.json` 含 `auto_map`，就直接 `load_class_from_file(<model_dir>/<module>.py, class_name)` 执行模型目录里的任意 Python，**与 `trust_remote_code` 取值无关**（该参数只在后续 `from_pretrained` 才传入）。

**结构化输出**：`structure_output/compiler.py:20-38` 用 xgrammar 编译 grammar，注释明确引用 **CVE-2025-32381**（不同 schema 使编译缓存无界增长导致 OOM）并加 `DEEPINFER_XGRAMMAR_CACHE_LIMIT_BYTES`（默认 10GB）与 `DEEPINFER_XGRAMMAR_TIMEOUT`（20s）；`matcher.py:16-18` 有调试开关与回滚上限。

**跨进程共享内存**：`shm_broadcast.cpp:67-81` 在触碰 `/dev/shm` 前完成参数校验（`world_size>=2`、`rank` 范围、`buf_size` 为 2 的幂），创建者用 `O_CREAT|O_EXCL|O_RDWR, 0600`，reader 用 `O_RDWR` 并按 `fstat` 校验段大小；Python 侧段名 `"/deepinfer_bcst_<pid>_<uuid4>"`（`shm_broadcast.py:69`），经 `broadcast_object_list` 分发后 `barrier`，再 `unlink`。**对象序列化用 pickle**：writer `pickle.dumps`（`:91`），reader `pickle.loads(self._ring.recv(nbytes))`（`:104`）。

**profiling HTTP**：`engine/profile_server.py` 在 `DEEPINFER_PROFILE_HTTP_ENABLE=1` 时于 `socket.create_server(("0.0.0.0", port))`（`:149`）起 FastAPI/uvicorn，端口 = `DEEPINFER_PROFILE_HTTP_PORT_BASE + gpu_id`（`:117`），`/profile` 接受 `output_dir` 与 `num_steps`，随后 `os.makedirs(output_dir)`（`:208-210`）并导出 chrome trace。默认关闭，pydantic `extra="forbid"`、`num_steps` 限定 1..50、单槽 409、两段超时。

**构建与 JIT**：`setup.py:137-200` 为 NPU `.asc` 目标实现基于 SHA-256 的依赖指纹缓存（含 bisheng 可执行文件与 `.d` 依赖），先写临时对象、校验通过才 `os.replace` 发布——工程上很稳。`worker/runtime_config.py:42-48` 把 `DEEPINFER_JIT_CACHE_DIR` 派生为 `TILELANG_CACHE_DIR=<root>/tilelang` 与 `DJ_JIT_CACHE_DIR=<root>/deep_jit`（vendor 内核共用 DeepJIT 缓存语义）。依赖全部 pin（`requirements.txt` 含 `tile-kernels @ git+…@370fc7f`），属良好供应链实践。

## 4. 攻击面清单

| # | 入口 | 前置条件 | 能力 | 影响 | 证据 |
|---|---|---|---|---|---|
| F1 | 恶意模型目录的 `tokenizer_config.json:auto_map` | 能提供模型目录（`DEEPINFER_HF_MODEL_DIR`、HF 仓库、共享盘） | 指定 `module.py` + 类名被 `exec_module` | **推理进程内任意代码执行**，且绕过 `trust_remote_code=False` | `deepinfer/hugging_face/tokenizer.py:103-107`、`deepinfer/load_class.py:4-8` |
| F2 | `/dev/shm` 广播环 | 同机、同 UID 的进程可写该段（容器共享 uid） | 在环中写入伪造帧 + pickle 载荷 | 所有 reader 进程 `pickle.loads` → RCE | `deepinfer/distributed/shm_broadcast.py:69,91,104`、`csrc/shm_broadcast.cpp:81` |
| F3 | `/profile` HTTP | 开启 profiling 且网络可达（默认 `0.0.0.0`） | 无认证调用，任意 `output_dir` | 远程 DoS（反复采集拖慢推理）、任意目录创建/写 trace、占满磁盘 | `deepinfer/engine/profile_server.py:117,149,193-223` |
| F4 | schema/regex/grammar 请求参数 | 能提交 `so_args` | 触发 xgrammar 编译与缓存增长 | CPU 打满、缓存无界增长 OOM（CVE-2025-32381 类） | `deepinfer/structure_output/compiler.py:20-38`、`matcher.py:16-18` |
| F5 | vendor/TokenLang JIT 缓存 | 可写 `DEEPINFER_JIT_CACHE_DIR` 派生的目录 | 预置缓存产物 | 加载期任意代码执行（tilelang/deep_jit 缓存） | `deepinfer/worker/runtime_config.py:42-48`、`DeepJIT/include/deep_jit/cache/disk.hpp:143-152` |
| F6 | 构建期依赖 | 可控 pip 源 / 私有 CANN / submodule 来源 | `pip install -r`、vendor `setup.py bdist_wheel`、bisheng | 安装期任意代码执行 | `build.sh:12-21`、`scripts/build_vendor.sh:14-47`、`setup.py:242-274` |
| F7 | 进程组/设备可见性 | `init_method`、`CUDA_VISIBLE_DEVICES` 由外部 launcher 给出 | 指定 rank/设备映射 | 越权使用他人设备/接入错误组 | `deepinfer/worker/base.py:352-368` |
| F8 | 超长上下文/超大 batch | 能提交请求 | `DEEPINFER_PREFILL_MAX_SUM_SEQLEN_K`（默认 2Mi）等上限被调高 | 显存 OOM、单请求拖垮整卡 | `deepinfer/environ.py:9`、`engine/arg_utils.py` |

## 5. 典型攻击场景

**场景一：恶意模型快照触发 tokenizer RCE（M07 + M11）**。攻击链：攻击者发布/替换一个含 `tokenizer_config.json`（`auto_map.AutoTokenizer = ["tok_mod.TokClass"]` 与 `tok_mod.py`）的模型目录 → 服务以 `trust_remote_code=False` 加载仍走到 `load_class_from_file` → `importlib` 执行 `tok_mod.py` → 在推理进程内获得代码执行（可读 KV cache、篡改采样、横向到为它加载的 NPU/GPU）。这是把"模型文件当数据"与"当代码"混淆的典型，且与 HF 官方默认安全策略相反。课程映射：M07 部署期模型供应链，M11 模型/权重供应链。

**场景二：共享内存环注入（M11）**。攻击链：同机同 UID（或容器共享 `/dev/shm` 且 uid 映射相同）的攻击进程 `open("/dev/shm/deepinfer_bcst_<pid>_<uuid>")` 并写入 `8 字节长度 + 恶意 pickle` → 读端 `dequeue()` 直接 `pickle.loads` → 在**所有 reader 进程**执行任意代码；另有 DoS 变体：抢先以 `O_CREAT|O_EXCL` 占用段名使 rank 0 构造失败。防御前提是"同 uid 即同租户"，多租户共享宿主时不成立。

**场景三：profiling 面被暴露（M07/M11）**。攻击链：为排障开启 `DEEPINFER_PROFILE_HTTP_ENABLE=1`（默认还会绑 `0.0.0.0`）→ 任意可达节点 `POST /profile` → 触发 torch profiler 采集 20-50 step，反复调用使 decode 吞吐骤降；`output_dir` 可指向任意可写目录，配合 trace 文件堆积占满磁盘；`num_steps<=50` 与单槽 409 只是限流，不构成认证。

## 6. 弱点与设计权衡

**真实弱点**：(1) tokenizer `auto_map` 绕过 `trust_remote_code` 的代码执行路径（最高优先级）；(2) 跨进程对象广播用 pickle 且段名/Z 无消息认证，安全前提是"同 uid 可信"；(3) profiling HTTP 无认证、默认绑 `0.0.0.0`、`output_dir` 未做白名单；(4) vendor JIT 缓存继承 DeepJIT 的"仅凭 `.committed` 命中"语义。

**设计权衡（不应误报）**：`trust_remote_code` 默认 `False` 本身是安全默认；safetensors 自解析带完整边界/长度/短读校验（`weights.py:210-240`）；xgrammar 缓存限额 + timeout + CVE 注释是**主动**防御；依赖全 pin、`tile-kernels` 固定 commit；profiling 默认关闭、文档写明仅 driver worker 采集、单槽 + 超时；`setup.py` 的 SHA-256 指纹缓存与原子发布是加分项；`buf_size` 2 的幂、`world_size/rank` 前置校验（`shm_broadcast.cpp:67-80`）属正常工程设计；`deepinfer/entrypoints` 只提供离线 `LLM` 类，不含 OpenAI 兼容在线服务，故"提示词注入/鉴权"不属本仓库攻击面。

## 7. 加固建议

- **P0**：`get_hf_tokenizer` 的 `auto_map` 分支必须受 `trust_remote_code` 控制（或直接拒绝），并校验 `module_file` 位于模型目录内、无 `..`/绝对路径穿越。
- **P0**：profiling 服务默认绑 `127.0.0.1`（跨节点用显式白名单/SSH 隧道），加 bearer token；`output_dir` 限制在配置的 trace 根目录内。
- **P1**：`/dev/shm` 帧改为非 pickle 格式（msgpack/自描述结构），或对载荷做 HMAC + 段权限 `0600` + 启动时校验 inode/owner；段名加入随机性与创建者 inode 校验。
- **P1**：xgrammar 默认限额改为与显存成比例的更小值，并对每请求 grammar 复杂度设配额；对 `so_args` 做 schema 大小上限。
- **P1**：JIT 缓存键加入产物哈希并在加载前校验；`DEEPINFER_JIT_CACHE_DIR` 在文档标注"必须属于可信用户"。
- **P2**：`init_method`/`CUDA_VISIBLE_DEVICES` 由统一 launcher 下发并在 `worker/base.py` 校验 rank 与设备数一致；补充"恶意模型目录"与"同机 shm 注入"的负向集成测试。

## 8. 教学用法

- **M07（推理部署）**：以 F1 为主线做 40 分钟实验：构造只含 `tokenizer_config.json` + `tok_mod.py` 的"模型目录"，在离线 `LLM` 加载流程中观察 `load_class_from_file` 被执行，验证"数据目录=代码入口"的危险；再对比 `weights.py` 的 safetensors 校验，讲"该防的地方防住了，漏在元数据分支"。
- **M11（基础设施安全）**：用 `shm_broadcast.py` + `csrc/shm_broadcast.cpp` 讲多租户 IPC：让学员画出一次 `enqueue/dequeue` 的数据流，标注哪一层可以注入、哪一层可加校验；再横向对比 DeepEP 的 NCCL 组信任模型。
- **桌面推演**：给定"运维为排查尾延迟开启 profiling"的场景，推演 F3 的攻击链并讨论最小暴露面（localhost + token + 目录白名单 + 速率限制）。
- 预期结论：推理框架的安全重心正从"kernel 越界"转向**输入即代码**（模型元数据、grammar、pickle）与**运维接口即攻击面**（profiling/metrics）；框架层最有效的手段是"默认最小暴露 + 边界校验 + 序列化格式收敛"。

## 9. 证据摘录

1. `deepinfer/hugging_face/tokenizer.py:103-107` —— `auto_map` 直接执行模型目录内的 Python，绕过 `trust_remote_code`：
   ```python
   if "auto_map" in tokenizer_config:
       class_ref = tokenizer_config["auto_map"]["AutoTokenizer"][0]
       module_file, class_name = class_ref.split(".")
       file_path = os.path.join(str(tokenizer_name), module_file + ".py")
       tokenizer_class: Any = load_class_from_file(file_path, class_name)
   ```
2. `deepinfer/distributed/shm_broadcast.py:91-104` —— 写端 pickle、读端 pickle.loads，中间只有 8 字节长度头：
   ```python
   payload = pickle.dumps(obj, protocol=pickle.HIGHEST_PROTOCOL)
   self._ring.send(_FRAME.pack(len(payload)))
   self._ring.send(payload)
   ...
   (nbytes,) = _FRAME.unpack(self._ring.recv(_FRAME.size))
   return pickle.loads(self._ring.recv(nbytes))
   ```
3. `csrc/shm_broadcast.cpp:80-81` —— 段创建/挂载权限与 O_EXCL 语义：
   ```cpp
   const size_t need = required_bytes(buf_size, world_size);
   const int fd = shm_open(name, is_creator ? (O_CREAT | O_EXCL | O_RDWR) : O_RDWR, 0600);
   ```
4. `deepinfer/engine/profile_server.py:149` 与 `:208-210` —— 绑 `0.0.0.0`、无认证，`output_dir` 直接 `makedirs`：
   ```python
   sock = socket.create_server(("0.0.0.0", self._port))
   ...
   output_dir = p.output_dir or envs.DEEPINFER_TORCH_PROFILER_DIR
   await loop.run_in_executor(self._io_pool, lambda: os.makedirs(output_dir, exist_ok=True))
   ```
5. `deepinfer/structure_output/compiler.py:23-28` —— 对 xgrammar 缓存 DoS（CVE-2025-32381）的主动告警与限额。
6. `deepinfer/hugging_face/weights.py:216-226` —— safetensors header 与字节区间的严格校验，说明该分支是"防住了"的对照样本。

## 10. 参考

- DeepInfer README 与部署 Q&A（`doc/inference_deployment_qa.md`）：https://github.com/deepseek-ai/DeepInfer
- Hugging Face `trust_remote_code` 官方说明：https://huggingface.co/docs/transformers/security
- xgrammar 项目（grammar 编译与缓存）：https://github.com/mlc-ai/xgrammar
- safetensors 格式规范：https://github.com/huggingface/safetensors
- 课程 M07《推理部署》、M11《AI 基础设施安全》讲义
