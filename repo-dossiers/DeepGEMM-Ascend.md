# DeepGEMM-Ascend 安全分析档案

## 0. 一句话定位
DeepGEMM 的华为昇腾（Ascend 950 / CANN 9.3）移植版：API 与上游一致，设备代码由 DeepJIT 调 **Bisheng** 编译器在运行时生成，Mega MoE 通过 **HCCL + URMA(UBMEM)** 在同组 NPU 间交换数据，HC prenorm 算子则由 **TileLang** 在 Python 侧二次 JIT。

## 1. 基本信息

| 项 | 内容 |
|---|---|
| 许可证 | MIT（`LICENSE:1`） |
| 语言/体量 | C++20 + Python + pybind11；121 文件 / 约 1.5 MB |
| commit | 快照未包含可读 `.git`，无法给出 commit |
| 上游 | https://github.com/deepseek-ai/DeepGEMM-Ascend ；子模块 `third-party/clangd-ascend`、`third-party/deep-jit`、`third-party/magic_enum`（`.gitmodules:1-9`） |
| 构建期执行代码 | **是**：`setup.py:91-101` 用 `CppExtension` 编译并链接 `ascendcl/hccl/hcomm/torch_npu`；`build.sh:11` 执行 `python3 setup.py bdist_wheel`；README:52 推荐 `pip install . --no-build-isolation`（即用当前环境任意已装包执行构建） |

## 2. 架构与关键文件

```
deep_gemm/                 Python 包（__init__.py 环境注入、mega/inference.py、tilelang_ops/hc_prenorm.py）
  include/deep_gemm/       AscendC 设备头：comm/（mega_moe.hpp、urma.hpp）、layout/、simd/、scheduler/、sleep.hpp
csrc/
  python_api.cpp           pybind11 入口
  apis/                    gemm/attention/einsum/mega_moe/mega_mhc/… 参数校验与分发
  backends/hccl.hpp        HCCL 组内对称缓冲、对端 UBMEM VA 解析（安全核心）
  backends/urma.hpp        UBC_CTP 队列、监听端口 all-gather、通道建链
  jit/jit.hpp              DeepJIT(Ascend) 初始化与 kernel 参数复制启动
  jit_kernels/             heuristics + 生成 device 源码
scripts/                   由 tree-sitter 解析 csrc 生成 .pyi
third-party/               deep-jit、magic_enum、clangd-ascend（IDE 用）
```

数据流/信任边界：Python → `_C`（shape/dtype 断言）→ heuristics 生成源码 → DeepJIT 调 `bisheng` + `ld.lld` 产出 `.o` → 加载启动；Mega MoE 路径额外经过 ① Python 传入 **HCCL communicator 名称**（`deep_gemm/mega/inference.py:49-50`）→ ② `HcclCommGetHandleWithName` 取句柄 → ③ 按 rank graph 解析对端 UBMEM 地址（`csrc/backends/hccl.hpp:125-174`）→ ④ URMA 通道建链（`csrc/backends/urma.hpp:70-138`）。信任边界因此是：构建机/环境、JIT 缓存与编译器、**HCCL 组内所有 rank**、UBMEM 网络可达节点、同机多租户。

## 3. 安全相关设计

**构建**：`setup.py:17-25` 定义需持久化的环境变量白名单（含 `DG_JIT_CACHE_DIR`、`DG_JIT_LAUNCH_TIMEOUT`、`DG_JIT_KERNEL_DEBUG_INFO`），`setup.py:159-168` 把构建机的取值写进 wheel 的 `envs.py`，`deep_gemm/__init__.py:7-12` 在 import 时回填 `os.environ`——与上游 DeepGEMM 同一机制，但白名单更长。`setup.py:28-30` 的 `ASCEND_HOME` 默认值（`ASCEND_HOME_PATH`→`ASCEND_TOOLKIT_HOME`→`/usr/local/Ascend/...`）决定头文件与库搜索路径，`install_requires=['tilelang']` 把第三方编译框架作为**安装期依赖**（README:25-27）。链接参数 `-Wl,-Bsymbolic-functions`（`setup.py:99`）避免符号被外部覆盖，属正向加固。`CMakeLists.txt:1` 明示 CMake 仅用于 IDE 索引，真正编译走 Torch extension。

**JIT**：`csrc/jit/jit.hpp:82-96` 以 `(library_root, "DG", version, include_dirs)` 建 DeepJIT 配置，`version` 由 Python 传入、`library_root` 为包目录；`-std=c++20`、`--cce-disable-vf-stack-reserved-ubuf` 等 flags 由库自带。缓存、哈希、命令执行沿用 DeepJIT：默认根 `$HOME/.dj`、命中只看 `.committed`（`DeepJIT/include/deep_jit/cache/disk.hpp:143-152`）、编译命令经 `sh -c` 拼接（`DeepJIT/include/deep_jit/backend/ascend/backend.hpp:133-134`）。另有第二条代码生成链：`deep_gemm/tilelang_ops/hc_prenorm.py:31-33` 用 `@tilelang.jit` 在 Python 内编译 AscendC 变体，缓存与执行完全交给 tilelang。

**通信**：`HCCLSymmetricBuffer::acquire` 只校验 `num_bytes>0`、`num_ranks>0 and rank_idx<num_ranks`（`csrc/backends/hccl.hpp:63-64`），随后**按名字**取通信域：`HcclCommGetHandleWithName(group_name, &comm)`（`:66-67`）——组名来自 Python 侧 `get_hccl_comm_name(rank_idx)`，库不做身份/成员校验。对端地址依赖**可预测的内存标签**：`"deep_gemm_mega_moe_" + 进程内自增计数`（`:120-123`），再按标签匹配对端注册段并要求 `size == num_bytes`（`:164-173`）。URMA 侧把监听端口经 `HcclAllGather` 广播后建通道（`csrc/backends/urma.hpp:70-84`），通道名 `<buffer>/<min>-<max>/<group>`（`:106-107`），角色按 rank 大小分 server/client（`:114`），连接等待上限 300 秒（`:123-138`）。无任何显式认证：**同 communicator 内即互信**。

**内存**：host 侧断言密集（`csrc/apis/mega_moe.hpp:31-41` 含 `static_cast<uint64_t>` 乘法上界检查防溢出；`csrc/apis/gemm.hpp:83-115` 用 `get_shape_by_spec` 统一推导 `m,n,k` 并校验 bias/C/D 形状与设备一致；`slice_buffer` 校验 `offset+num_bytes <= nbytes`，`csrc/apis/mega_moe.hpp:80-84`）。`torch::from_blob` 的删除器在最后所有者释放时同步设备（`:60-64`），避免 HCCL 注册段被提前复用。

**依赖**：`third-party/clangd-ascend` 仅用于 IDE 索引（`CMakeLists.txt:14`），但作为子模块引入仍需审查；`magic_enum` 为头文件库；生产路径的实际风险集中在 DeepJIT 与 tilelang 两个**可执行代码生成器**上。

## 4. 攻击面清单

| # | 入口 | 前置条件 | 能力 | 影响 | 证据 |
|---|---|---|---|---|---|
| B1 | JIT 磁盘缓存 | 可写目标用户 `~/.dj/cache/DG.<digest>/` | 预置 `.committed` + 恶意目标文件 | NPU 设备侧任意代码执行 | `DeepJIT/include/deep_jit/cache/disk.hpp:143-152`、`DeepJIT/include/deep_jit/backend/ascend/kernel.hpp` |
| B2 | `DG_JIT_CACHE_DIR`/`DG_JIT_NVCC_*`、`ASCEND_HOME_PATH` 等环境变量 | 影响进程环境或 `envs.py` 构建环境 | 值进入 `cd <dir> && bisheng …` 的 shell 命令与头文件搜索路径 | 命令注入 / 编译期任意头文件执行 | `DeepJIT/include/deep_jit/backend/ascend/backend.hpp:133-134`、`setup.py:28-61` |
| B3 | `SymmBuffer(hccl_group_name, …)` | 能调用 Python API 或伪造组名 | 以任意名称取 HCCL 句柄；组内 rank 号由调用方给 | 接入非预期通信域、读写他组缓冲 | `csrc/backends/hccl.hpp:63-67`、`csrc/apis/mega_moe.hpp:52-54`、`deep_gemm/mega/inference.py:48-52` |
| B4 | 内存标签 `deep_gemm_mega_moe_<n>` | 同 communicator 内有一致性被破坏的 rank | 抢先/冒充注册同名同尺寸段 | 内核写到攻击者指定的 UBMEM 段（跨 rank 数据污染） | `csrc/backends/hccl.hpp:120-123,164-173` |
| B5 | URMA 监听端口与通道名 | 可加入 UBMEM 网络层 / 预测通道名 | 端口经 all-gather 公开、通道名可预测、无鉴权 | 中间人建链或拒绝服务（300 s 建链超时阻塞） | `csrc/backends/urma.hpp:70-84,106-116,123-138` |
| B6 | TileLang JIT（HC prenorm） | 能调用 `tf32_hc_prenorm_gemm` | 触发 tilelang 运行时编译任意 TIR 变体 | 第二条代码生成链，缓存/编译器面独立于 DeepJIT | `deep_gemm/tilelang_ops/hc_prenorm.py:31-33,289-293` |
| B7 | 超大 `num_max_tokens_per_rank`/`intermediate_hidden` | 能调用 API | 对称缓冲按字节一次 `aclrtMalloc` 并注册 HCCL | 单进程 NPU 显存耗尽 + HCCL 注册失败，拖垮同组 | `csrc/apis/mega_moe.hpp:28-43`、`csrc/backends/hccl.hpp:112-113` |
| B8 | `pip install . --no-build-isolation` + `tilelang` 依赖 | 安装权限/依赖解析被劫持 | 构建环境内任意包被执行 | 安装期 RCE | `README:52`、`setup.py:20,155` |

## 5. 典型攻击场景

**场景一：伪造 HCCL 组名越权接入通信域（M11）**。攻击链：与受害进程同机的租户进程调用 `_C.SymmBuffer(rank_idx, num_ranks, "<受害组名>", num_bytes)`；`HcclCommGetHandleWithName` 只按名字查表（`hccl.hpp:66-67`），命中即复用该 comm 并注册自己的内存段，随后 `peer_ptrs` 被解析成受害者的 UBMEM 地址（`:137-174`）；攻击进程可直接读写受害者对称缓冲。前置是能拿到组名（组名由 `torch_npu` 生成、可预测/可枚举）且同机同 communicator 语义。课程映射：M11「集合通信信任边界」，对照 DeepEP 的 NCCL 组加入问题。

**场景二：标签冒充实现跨 rank 写偏转（M11）**。攻击链：组内一个被攻陷 rank 在 `HcclCommMemReg` 时把注册段尺寸对齐到 `num_bytes`，并让标签落在受害 rank 的 `next_tag_idx` 期望值上（`hccl.hpp:120-123`）→ 受害 rank 的 `HcclChannelGetRemoteMems` 匹配到攻击者段（`:156-173`）→ `peer_ptrs[peer]` 指向攻击者选择的地址，Mega MoE 内核向该地址写 token/激活 → 数据污染或越界写。**推断**：需要攻击者已能在同 communicator 注册内存，属"已失陷对端"条件下的横向能力。映射 M11、M07（EP 推理部署）。

**场景三：JIT 缓存 + 环境变量双通道（M11/M07）**。攻击链：共享集群中把 `DG_JIT_CACHE_DIR` 指向可写共享目录（或经 `envs.py` 固化）→ 预置 `cache/DG.<digest>/` 恶意产物 → 首次调用即加载；同时若 `DG_JIT_CACHE_DIR` 含 shell 元字符，编译期的 `cd … && bisheng` 被注入（`DeepJIT/.../ascend/backend.hpp:133-134`）。课程映射：M11 缓存完整性；M07 推理服务首次请求即触发 JIT 的 "冷启动窗口"。

## 6. 弱点与设计权衡

**真实弱点**：(1) 通信域只按**名字**取句柄、不校验调用方身份与组成员；(2) 对端内存按**可预测标签 + 尺寸**匹配，缺少 nonce/绑定校验；(3) URMA 端口与通道名走明文 all-gather 且无认证，依赖 UBMEM 网络的物理隔离假设；(4) 沿用 DeepJIT 的"仅凭 `.committed` 判定命中"缓存语义；(5) 安装文档鼓励 `--no-build-isolation` 并声明 `tilelang` 运行期编译器，构建/运行供应链面扩大。

**设计权衡（不应误报）**：`setup.py` 编译自身 `python_api.cpp`、CMake 仅供索引是标准做法；`-Bsymbolic-functions`、大量 `DJ_HOST_ASSERT` 形状校验、`uint64` 乘法上界（`mega_moe.hpp:40-41`）、`from_blob` 同步释放都是防御性设计；`sleep.hpp` 的 spin 只是测试/调试用 kernel（`deep_gemm/include/deep_gemm/sleep.hpp:4-12`）；300 秒建链超时是可用性权衡而非缺陷。HCCL 本身假设集群内作业互信，这是平台级前提，应说明而非当作库漏洞。

## 7. 加固建议

- **P0**：`SymmBuffer` 构造时校验 `group_name` 属于当前进程已创建的 communicator（如与 `torch.distributed` 组的 `get_hccl_comm_name` 结果白名单比对），拒绝任意字符串。
- **P0**：对称缓冲标签改用随机 nonce（每进程随机前缀 + 组内交换），并绑定 `(rank, num_bytes, 段地址)`；不要依赖进程内自增计数。
- **P1**：JIT 缓存条目增加产物哈希清单并在加载前校验；`DG_JIT_CACHE_DIR` 禁止进入 `envs.py` 白名单；缓存根强制 `0700`。
- **P1**：URMA/UBMEM 建链前校验对端 endpoint 与 HCCL rank graph 一致，并把 300 s 等待改为可配置上限 + 快速失败。
- **P2**：`--no-build-isolation` 改为文档级警告；`tilelang` 固定版本并校验来源；对 `third-party/clangd-ascend` 等子模块锁定 commit；把 `tests/` 的形状/边界用例纳入回归。

## 8. 教学用法

- **M11**：以 `hccl.hpp` 为教材做"集合通信信任边界"对比实验：DeepEP(NCCL) vs DeepGEMM-Ascend(HCCL+URMA) 两套组加入/对端解析代码并排阅读，让学员找出"名字→句柄""标签→地址"两处信任假设。
- **M07**：用 `mega/inference.py:44-64` 讲 EP 推理的对称缓冲生命周期（租约、`from_blob`、同步释放），演示"缓冲复用 + 顺序使用"约定被破坏后的数据串扰。
- **桌面推演**：给出 `num_ranks=8, num_max_tokens_per_rank=…` 参数，让学员验证 `mega_moe.hpp:31-41` 的每一条断言分别挡住哪类 DoS；再讨论删掉 `uint64` 转换后会发生什么。
- 预期结论：昇腾侧的安全重心从"GPU 显存越界"转向"通信域与对称内存的成员/标签信任"；JIT 与缓存风险与 NVIDIA 版同构。

## 9. 证据摘录

1. `csrc/backends/hccl.hpp:63-67` —— 只按名字取 HCCL 句柄，无成员/身份校验：
   ```cpp
   DJ_HOST_ASSERT(num_bytes > 0);
   DJ_HOST_ASSERT(num_ranks > 0 and rank_idx < num_ranks);
   HcclComm comm = nullptr;
   DG_HCCL_CHECK(HcclCommGetHandleWithName(group_name.c_str(), &comm));
   ```
2. `csrc/backends/hccl.hpp:120-123` —— 对称内存标签可预测：
   ```cpp
   static std::atomic<uint32_t> next_tag_idx = 0;
   memory_tag = "deep_gemm_mega_moe_" + std::to_string(next_tag_idx.fetch_add(1));
   DG_HCCL_CHECK(HcclCommMemReg(comm, memory_tag.c_str(), &memory, &memory_handle));
   ```
3. `csrc/backends/hccl.hpp:164-173` —— 对端只按标签与尺寸匹配，命中即作为写目标：
   ```cpp
   if (memory_tags[memory_idx] == nullptr or memory_tag != memory_tags[memory_idx]) continue;
   DJ_HOST_ASSERT(remote_memories[memory_idx].size == num_bytes);
   peer_ptrs[descriptors[idx].remoteRank] = reinterpret_cast<uint64_t>(remote_memories[memory_idx].addr);
   ```
4. `setup.py:159-168` —— 构建期环境变量固化进 `envs.py`（`DG_JIT_CACHE_DIR` 在列，见 `setup.py:17-25`）。
5. `deep_gemm/__init__.py:7-12` —— import 时把固化值写回 `os.environ`，形成跨会话持久注入点。
6. `csrc/apis/mega_moe.hpp:31-41` —— 参数上界与 64 位乘法溢出防护，展示正常路径的下限：
   ```cpp
   DJ_HOST_ASSERT(static_cast<uint64_t>(num_ranks) * num_max_tokens_per_rank * num_topk <
                  layout::kCountArrivalBit);
   ```

## 10. 参考

- DeepGEMM-Ascend README（依赖、安装、JIT 环境变量）：https://github.com/deepseek-ai/DeepGEMM-Ascend
- DeepJIT（Ascend backend、缓存与命令执行）：https://github.com/deepseek-ai/DeepJIT
- 华为 CANN HCCL 文档（`HcclCommGetHandleWithName`、`HcclCommMemReg`、rank graph）：https://www.hiascend.com/document
- TileLang 项目（Python 侧 kernel 编译）：https://github.com/tile-ai/tilelang
- 课程 M07《推理部署》、M11《AI 基础设施安全》讲义
