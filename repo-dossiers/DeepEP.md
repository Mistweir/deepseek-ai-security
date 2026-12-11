# DeepEP 安全分析档案

## 0. 一句话定位
面向 MoE 训练/推理的专家并行（EP）all-to-all 通信库：dispatch/combine 及 bucket 集合通信内核由 DeepJIT 在**运行时**编译，底层复用 NCCL communicator + **NCCL GIN(GDAKI) RDMA** 与 NVLink/multimem，通过 `ncclCommWindowRegister` 把本进程对称缓冲暴露给组内对端。

## 1. 基本信息

| 项 | 内容 |
|---|---|
| 许可证 | MIT（`LICENSE:1`） |
| 语言/体量 | CUDA C++20 + Python + pybind11；139 文件 / 约 2.2 MB；版本 2.6.0（`deep_ep/__init__.py:79`） |
| commit | 快照无可读 `.git`，无法给出 commit |
| 上游 | https://github.com/deepseek-ai/DeepEP ；子模块 `third-party/deep_jit`（`.gitmodules:1-3`） |
| 构建期执行代码 | **是**：`setup.py:78-135` 用 `CUDAExtension` 在安装时编 nvcc 并链接系统/NVIDIA 包里的 NCCL；`install.sh:9-10` 走 `python setup.py bdist_wheel && pip install dist/*.whl` |

## 2. 架构与关键文件

```
deep_ep/              Python 层：buffers/{ep,engram,bucket,pp}.py、comm/{handle,barrier}.py、utils/{envs,find_pkgs,gate}.py
  include/deep_ep/    CUDA 设备头：impls/ep/dispatch.cuh、combine.cuh、impls/bucket/*、layout/*、common/ptx.cuh
csrc/
  python_api.cpp      pybind11 入口（注册各 buffer 与 comm API）
  kernels/comm/       context.cpp（NCCL dev-comm、window 注册、对称内存）、symmetric.hpp、barrier.hpp
  comm/               api.hpp、handle.hpp（Context 绑定）、barrier.hpp、stream.hpp
  buffers/            ep.hpp、bucket.hpp、engram.hpp、pp.hpp（参数校验与布局计算）
  runtime/jit.hpp     DeepJIT(EP) 初始化
  utils/              system.hpp（EP_* 环境读取）、tensor.hpp、event.hpp
tests/                ep/bucket/pp/engram 多进程测试；third-party/tilelang_ops
```

数据流/信任边界：Python `Buffer` → `_C`（形状/对齐断言、布局计算）→ `Context`（NCCL dev-comm + window）→ DeepJIT 生成并加载内核 → 内核经 GIN QP/NVLink 读写**对端已注册窗口**。信任边界：① 构建机与 NCCL 安装；② JIT 缓存与 `EP_*` 环境；③ **NCCL unique-id / TCP store**（组加入凭证）；④ IB 网络与 NVLink 域内所有 rank；⑤ 同机其他进程（对称内存窗口、`/proc/self/maps`）。

## 3. 安全相关设计

**构建**：`setup.py:81-93` 编译 `python_api.cpp`、`kernels/comm/context.cpp`、`kernels/driver/driver.cpp`，NCCL 根目录由 `find_pkgs.find_nccl_root()` 解析（`deep_ep/utils/find_pkgs.py:23-25` 优先读 `EP_NCCL_ROOT_DIR`/`NCCL_DIR`），并写入 `-Wl,-rpath`（`setup.py:93`）。`EP_NUM_TOPK_IDX_BITS` 直接变成编译宏 `-DEP_NUM_TOPK_IDX_BITS=…`（`setup.py:96-98`）——**环境变量影响编译产物**。`setup.py:14-15` 的 7 个 `EP_*` 变量会在构建时被固化进 `deep_ep/envs.py`（`setup.py:67-74`），import 时回填 `os.environ`（`deep_ep/__init__.py:8-16`），README:453 亦明示该行为。import 阶段还有一道 NCCL 一致性门禁：读 `/proc/self/maps` 禁止重复 libnccl、`filecmp` 逐字节比对已加载库与选定安装（`deep_ep/__init__.py:19-41`），方向正确但可用 `EP_SUPPRESS_NCCL_CHECK=1` 关闭（README:415）。

**JIT**：`csrc/runtime/jit.hpp:17-47` 以 `"EP"` 为 env 前缀、无 extra signature，但把 **NCCL include 路径与 `-DEP_NUM_TOPK_IDX_BITS` 放进 nvcc flags** 从而参与缓存键（注释 `jit.hpp:32-33`）。缓存语义沿用 DeepJIT：默认 `$HOME/.dj`、命中仅看 `.committed`（`deep_jit/cache/disk.hpp:143-152`）、编译经 `sh -c` 拼接命令、加载 cubin 无签名校验。

**通信**：`get_local_unique_id` 生成 `ncclUniqueId` 并原样暴露为 128 字节 bytearray（`csrc/kernels/comm/context.cpp:23-29`）；`create_nccl_comm` 直接 `memcpy` 后 `ncclCommInitRank`（`:31-44`）。**unique id 是加入组的唯一凭证**，由 Python 用 `dist.all_gather_object` 在所有 rank 间广播（`deep_ep/comm/handle.py:69-71`），因此落在 TCP store 的明文通道上。RDMA 侧通过 `ncclDevCommCreate` 申请 GIN 上下文、`ginSignalCount = num_ranks + 4`（`context.cpp:122-164`），对称缓冲经 `ncclCommWindowRegister` 注册（`:199`），对端地址由 `ncclGetLsaDevicePointer(window, offset, nvl_rank, …)` 按偏移解析（`:226-232`）。服务等级由 `EP_DEFAULT_RDMA_SL`/`EP_OVERRIDE_RDMA_SL` 覆盖（`context.cpp:148-154`）。

**内存**：`csrc/buffers/ep.hpp:364-398` 校验 `x.is_cuda() and is_contiguous()`、`num_tokens <= num_max_tokens_per_rank`、`topk_idx/topk_weights` 的 dtype 与形状一致；缓冲大小计算显式考虑了最坏情况 `num_ranks * num_topk * num_max_tokens_per_rank`（`ep.hpp:251-252`）。Python 侧用 **tensor version counter** 防止 `topk_idx` 在 handle 使用期间被改（`deep_ep/buffers/ep.py:103-111`），并明确声明 `.data`/裸指针/inference tensor 绕过该检查（`ep.py:40-42`）——这是少见且诚实的完整性设计。

**依赖**：NCCL 版本必须"编译期=运行期"（NCCL<2.31，`context.cpp:156-162`；README:75），否则 `EP_HOST_ASSERT` 直接失败；`third-party/tilelang_ops` 提供随机舍入算子。

## 4. 攻击面清单

| # | 入口 | 前置条件 | 能力 | 影响 | 证据 |
|---|---|---|---|---|---|
| C1 | NCCL unique id | 能读到 `all_gather_object` 流量/TCP store，或日志泄露 | 持 id + 任取 `rank` 调 `create_nccl_comm` | **加入 EP 通信组**，收发他人 token/激活（数据投毒、窃密） | `deep_ep/comm/handle.py:69-76`、`csrc/kernels/comm/context.cpp:31-44` |
| C2 | `create_nccl_comm` 的 bytearray | 能调用 Python API | 传 <128 字节 bytearray | `memcpy` 越界读 host 内存（崩溃/信息泄露） | `csrc/kernels/comm/context.cpp:31-36` |
| C3 | JIT 缓存 | 可写 `$HOME/.dj/cache/EP.<digest>/` | 预置 `.committed` + 恶意 cubin | GPU 上下文任意代码执行 | `deep_jit/cache/disk.hpp:143-152`、`deep_jit/backend/cuda/kernel.hpp:63-73` |
| C4 | `EP_JIT_CACHE_DIR` / `EP_JIT_NVCC_COMPILER` | 可控进程环境 | 进入 `cd <dir> && nvcc …` 的 shell 命令 | 命令注入 | `csrc/runtime/jit.hpp:34-44`、`deep_jit/backend/cuda/backend.hpp:111-117` |
| C5 | `EP_NCCL_ROOT_DIR` 与构建期 env | 可控构建环境 | 决定头文件/库路径、`-rpath`、编译宏 | 构建期任意代码/依赖替换 | `deep_ep/utils/find_pkgs.py:23-25`、`setup.py:93-98` |
| C6 | 掉队/恶意 rank 不发信号 | 已是组内 rank | 不推进 barrier/GIN 信号 | 其余 rank GPU 自旋等待（超时）→ 全组训练卡死 | `csrc/kernels/comm/context.cpp:100`、`csrc/kernels/comm/barrier.hpp:22` |
| C7 | 超大 `num_max_tokens_per_rank`/`hidden`/`num_topk` | 能调用 Buffer 构造 | 巨量对称内存 + `ncclCommWindowRegister` | OOM / 注册失败 / 启动极慢，跨 rank 阻塞 | `csrc/buffers/ep.hpp:275-302`、`context.cpp:185-199` |
| C8 | `topk_idx` 绕过版本检查 | 能改 `.data`、裸指针或 inference tensor | 布局与 handle 记录不一致 | 内核按错误偏移读写，越界/串数据 | `deep_ep/buffers/ep.py:40-42,103-111` |

## 5. 典型攻击场景

**场景一：伪造 rank 混入 EP 组（M11）**。攻击链：在多租户集群中从 TCP store 流量或调度系统日志取得 `ncclUniqueId`（`handle.py:69-71` 的 `all_gather_object` 走 `tcp://MASTER_ADDR:PORT`）→ 调 `_C.create_nccl_comm(id, 8, 3)` 占用某个空缺 rank → `Context` 建立后用 `ncclGetLsaDevicePointer` 拿到他人对称窗口地址（`context.cpp:226-232`）→ 在内核中读取其他 rank 的 token/激活，或注入伪造 dispatch 数据污染 MoE 训练。防御只在"id 保密"上，NCCL 本身无成员认证。课程映射：M11 集合通信信任边界；M07 推理服务多租户隔离。

**场景二：JIT 缓存投毒（M11）**。攻击链同 DeepGEMM：共享 NFS 上 `cache/EP.<digest>/` 放入恶意 cubin + `.committed` → 首次 dispatch 时 `Entry` 判定命中 → 驱动加载执行。差别是 DeepEP 的缓存键额外含 NCCL include 路径（`jit.hpp:32-37`），不影响投毒可行性。

**场景三：单 rank 拖死全组（M07/M11）**。攻击链：组内一台被抢占/被恶意控制的 rank 停止推进 GIN 信号；其余 rank 在 `barrier` 与 low-latency 内核里自旋等待，超时由 `num_gpu_timeout_secs` 换算为 GPU cycle（`context.cpp:100`）并触发断言；若上层未设置合理超时或重试，整个训练/推理作业挂起。混合模式（hybrid）下 RDMA 与 NVLink 各有一条链路，任一链路掉队都能触发。

## 6. 弱点与设计权衡

**真实弱点**：(1) `create_nccl_comm` 对 128 字节 unique id 无长度校验，host 越界读（低影响但真实）；(2) unique id 作为唯一入组凭证且经明文 TCP store 分发，缺少绑定 `(rank, 作业)` 的校验或加密通道；(3) JIT 缓存命中不校验产物完整性；(4) 构建期 `EP_*` 白名单变量被固化到 wheel；(5) top-k 索引完整性依赖 version counter，`.data`/裸指针可绕（库已明示，属已知边界而非漏洞）。

**设计权衡（不应误报）**：运行时 JIT 是"按 NCCL/驱动/形状特化"的性能设计；import 期 NCCL 逐字节比对是防混用 libnccl 的强校验（可用环境关闭，属应急开关）；大量 `EP_HOST_ASSERT` 覆盖 dtype/对齐/形状/上限（`ep.hpp:364-398`，`ep.hpp:251-252` 预留最坏情况）；GPU 侧超时自旋是"通信失败快速失败"的取舍；`EP_SUPPRESS_NCCL_CHECK`、SL 覆盖等开关属于集群运维需要。

## 7. 加固建议

- **P0**：`create_nccl_comm` 校验 bytearray 长度等于 `sizeof(ncclUniqueId)`，不满足即拒绝。
- **P0**：unique id 通过加密/认证通道分发（或由 NCCL 侧 `ncclCommInitRankConfig` + 作业 token 绑定），并在 Buffer 构造时校验 `group` 与 id 的一致性。
- **P1**：JIT 缓存条目增加 SHA-256 清单并在 `cuLibraryLoadData` 前校验；缓存根强制 `0700`，禁止组可写共享根。
- **P1**：`deep_ep/envs.py` 只保留诊断类变量，`EP_JIT_CACHE_DIR`/`EP_NCCL_ROOT_DIR` 不应固化；README 明确告警。
- **P1**：把 `EP_*` 拼进 `sh -c` 的路径改为 argv 形式（DeepJIT 层修复）。
- **P2**：对 `num_ranks*num_topk*num_max_tokens_per_rank` 等乘积做显式 64 位上界校验；把 `EP_HOST_ASSERT` 失败信息脱敏（避免泄露指针/环境）。

## 8. 教学用法

- **M11**：以 `handle.py:69-76` + `context.cpp:31-44` 做"谁可以加入通信组"的推演：让学员写出拿到 unique id 后的完整入组步骤，并对比 NCCL 与 HCCL 两种入组方式（DeepEP vs DeepEP-Ascend）。
- **M07**：用 `ep.hpp:251-252` 的最坏情况估算讲"通信缓冲大小 = 攻击面预算"：给定 `num_ranks=64, num_topk=8, max_tokens=4096`，计算对称内存需求并讨论 DoS。
- **实验**：只读复现 `create_nccl_comm` 短 bytearray 调用（在无 GPU 的 mock 环境仅做长度计算推演），说明为什么缺少长度校验是 host 侧越界读而不是 GPU 越界。
- 预期结论：EP 库的安全边界不在 kernel 内部，而在"谁能加入组、谁的指针被信任"；NCCL 的信任模型是"id 即权限"。

## 9. 证据摘录

1. `csrc/kernels/comm/context.cpp:31-36` —— 无长度校验的 unique-id 拷贝：
   ```cpp
   int64_t create_nccl_comm(const pybind11::bytearray& root_unique_id_bytes, const int& num_ranks, const int& rank_idx) {
       ncclUniqueId root_unique_id;
       const auto root_unique_id_str = root_unique_id_bytes.cast<std::string>();
       std::memcpy(&root_unique_id, root_unique_id_str.c_str(), sizeof(ncclUniqueId));
   ```
2. `deep_ep/comm/handle.py:69-76` —— unique id 经 `all_gather_object` 明文分发，随后按 rank 建 comm：
   ```python
   nccl_unique_ids = [None, ] * group.size()
   dist.all_gather_object(nccl_unique_ids, _C.get_local_nccl_unique_id(), group)
   root_unique_id = nccl_unique_ids[0]
   _storage[key] = NCCLCommHandle(_C.create_nccl_comm(root_unique_id, group.size(), group.rank()), True)
   ```
3. `csrc/kernels/comm/context.cpp:196-203` —— 对称缓冲整体注册为 NCCL window，对端地址由偏移解析：
   ```cpp
   NCCL_CHECK(ncclCommWindowRegister(comm, raw_window_ptr, symmetric_memory->num_sym_bytes, &window, NCCL_WIN_STRICT_ORDERING));
   NCCL_CHECK(ncclGetLsaDevicePointer(window, 0, nvl_rank_idx, &workspace));
   ```
4. `deep_ep/buffers/ep.py:103-111` —— 用 version counter 保护 `topk_idx` 完整性，并声明已知绕过面。
5. `csrc/runtime/jit.hpp:32-38` —— NCCL include 与编译宏进入缓存键，`-DEP_NUM_TOPK_IDX_BITS` 由构建期决定。
6. `deep_ep/__init__.py:28-41` —— import 期读 `/proc/self/maps` 并逐字节比对 libnccl，属可借鉴的依赖完整性检查。

## 10. 参考

- DeepEP README（环境变量表、NCCL 版本要求、测试网络约定）：https://github.com/deepseek-ai/DeepEP
- DeepJIT（缓存/命令执行实现）：https://github.com/deepseek-ai/DeepJIT
- NCCL 文档（`ncclGetUniqueId`/`ncclCommInitRank`、`ncclCommWindowRegister`、GIN）：https://docs.nvidia.com/deeplearning/nccl/
- 课程 M07《推理部署》、M11《AI 基础设施安全》讲义
