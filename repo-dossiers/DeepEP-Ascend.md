# DeepEP-Ascend 安全分析档案

## 0. 一句话定位
DeepEP 的昇腾 NPU 版专家并行通信库：API 与 NVIDIA 版对齐，内核由 DeepJIT 调 **Bisheng** 在运行时编译，通信栈换成 **c10d(HCCL) ProcessGroup + HCOMM/UBMEM/URMA**，拓扑与端点信息通过 ProcessGroup 集合通信交换，并带内核级错误码与超时。

## 1. 基本信息

| 项 | 内容 |
|---|---|
| 许可证 | 快照中**未附 LICENSE 文件**（建议以官方仓库声明为准） |
| 语言/体量 | C++20 + Python + pybind11；126 文件 / 约 0.9 MB；版本 1.1.0（`deep_ep/__init__.py:46`） |
| commit | 无可读 `.git`，无法给出 commit |
| 上游 | https://github.com/deepseek-ai/DeepEP-Ascend ；子模块 `third-party/deep_jit`、`third-party/clangd-ascend`（`.gitmodules:1-6`） |
| 构建期执行代码 | **是**：`setup.py:157-172` 用 `Extension` 编译 `csrc/python_api.cpp` 与 `csrc/comm/topology.cpp` 并链接 `ascendcl/hcomm/torch_npu/topoaddrinfo`；README:55 推荐 `pip install --no-build-isolation .` |

## 2. 架构与关键文件

```
deep_ep/                 Python 层：buffers/{ep,bucket,pp,engram}.py、comm/{handle,errors}.py、utils/{envs,gate}.py
  include/deep_ep/       AscendC 设备头：impls/ep/*、impls/bucket/urma.hpp、layout/*、common/{reduction,bitset,error}.hpp
csrc/
  python_api.cpp         pybind11 入口
  comm/process_group.hpp c10d ProcessGroup 上的定长记录 all-gather（含超时）
  comm/topology.cpp      TopoAddrInfo → scale-up 域发现、错误汇聚、按 instance/plane 校验
  kernels/comm/hcomm.hpp HComm 端点/通道、UBMEM 对端地址解析（安全核心）
  kernels/comm/symmetric.hpp 对称内存 aclrtMalloc
  buffers/               ep/bucket/pp/engram 参数校验
  runtime/jit.hpp        DeepJIT(EP/Ascend) 初始化
tests/                   多进程 EP/bucket/pp/engram 用例
```

信任边界：Python `EPBuffer` → `_C`（断言 + 布局）→ `HCommContext`（域名/端点/通道）→ DeepJIT 生成内核 → 内核经 UBMEM/URMA 读写对端注册段。边界依次是：① 构建机与 CANN/Bisheng；② JIT 缓存与 `EP_JIT_*`；③ **c10d ProcessGroup（HCCL 组）**——域发现与端点交换都在其上；④ scale-up 域内所有 rank；⑤ 同机多租户（对称内存在 `aclrtMalloc` 后按 UID 注册）。

## 3. 安全相关设计

**构建**：`setup.py:17-25` 的白名单含 `EP_JIT_CACHE_DIR`、`EP_JIT_DEBUG`、`EP_JIT_LAUNCH_TIMEOUT` 等，构建时固化进 `envs.py`（`setup.py:84-96`），import 时回填 `os.environ`（`deep_ep/__init__.py:5-12`）。`get_ascend_home` 按 `ASCEND_HOME_PATH`→`ASCEND_TOOLKIT_HOME`→`/usr/local/Ascend/ascend-toolkit/latest`→`/usr/local/Ascend/cann` 探测（`setup.py:52-63`），路径由环境决定。链接参数含 `-Wl,-rpath,<ascend_home>/lib64` 与 `-Wl,-Bsymbolic-functions`（`setup.py:131-134`）。`topoaddrinfo` 库**无公开头文件**，仓库自行声明两个 C 函数（`csrc/comm/topology.cpp:17-22`），属 ABI 兼容假设而非漏洞。

**拓扑与组**：`csrc/comm/process_group.hpp:22-57` 的 `all_gather_fixed` 在 c10d ProcessGroup 上交换 POD 记录，带 `num_timeout_secs`（`TORCH_CHECK(work->wait(timeout))`）并对 NPU 流做 `aclrtSynchronizeStreamWithTimeout`——比"无限等待"更稳健。`discover_topology` 先在本地读 `TopoAddrInfo` JSON（`topology.cpp:60-108`，含 EID 十六进制、instance/plane 长度与 CLOS 层校验），再把**本地错误也放进交换记录**，保证单 rank 探测失败不会让其余 rank 卡死（`topology.cpp:136-150`）。`make_buffer_uid` 由 c10d 组名 + 进程内每组建缓冲计数器拼成 `deep_ep/<group_name>/<idx>`（`csrc/kernels/comm/hcomm.hpp:29-37`），组内按相同顺序创建 → UID 可预测。

**通信**：`HCommContext` 构造时校验 `group->getRank() == rank_idx and group->getSize() == num_ranks`（`hcomm.hpp:99-101`），随后通过 `all_gather_fixed` 交换每个 rank 的 scaleout/scaleup 端点与监听端口（`hcomm.hpp:130-143`），再拿 UB_MEM 通道把对端 `peer_ptrs` 解析为可写地址。HCCL/HCOMM 侧沿用"同组即互信"假设，无额外身份认证。

**内存与错误**：对称内存一次 `aclrtMalloc` + `memset`（`csrc/kernels/comm/symmetric.hpp:14-21`），`num_bytes > 0` 断言。内核侧定义显式错误码：`BARRIER_TIMEOUT`、`CQE_POLL_TIMEOUT`、`INVALID_COMM_METADATA`、`SQ_CAPACITY_EXCEEDED`，并用 bit31 标记可恢复（`deep_ep/comm/errors.py:1-18`）——比"trap 即崩"更适合长跑训练作业。

**JIT 与依赖**：`csrc/runtime/jit.hpp:74-82` 以 `"EP"` 前缀建 DeepJIT(Ascend) 配置；缓存默认 `$HOME/.dj`、命中只看 `.committed`、`sh -c` 执行编译命令、cubin 无签名校验；`EP_JIT_LAUNCH_TIMEOUT` 默认 300 秒、**设 0 可关闭**（README:263）。

## 4. 攻击面清单

| # | 入口 | 前置条件 | 能力 | 影响 | 证据 |
|---|---|---|---|---|---|
| D1 | JIT 磁盘缓存 | 可写目标用户 `~/.dj/cache/EP.<digest>/` | 预置 `.committed` + 恶意产物 | NPU 上下文任意代码执行 | `DeepJIT/include/deep_jit/cache/disk.hpp:143-152`、`backend/ascend/kernel.hpp` |
| D2 | `EP_JIT_CACHE_DIR`/`ASCEND_HOME_PATH` | 可控环境或构建环境 | 进入 `cd <dir> && bisheng …` 命令与头文件搜索 | 命令注入 / 编译期头文件替换 | `DeepJIT/include/deep_jit/backend/ascend/backend.hpp:133-134`、`setup.py:52-63,84-96` |
| D3 | c10d ProcessGroup 成员 | 能加入 HCCL 组（MASTER_ADDR/PORT/组初始化） | 参与拓扑与端点交换，提供任意端点/端口记录 | 冒充对端建 UB_MEM/URMA 通道，读写他人缓冲 | `hcomm.hpp:130-143`、`csrc/comm/topology.cpp:145-152` |
| D4 | 缓冲 UID | 知道组名 + 创建顺序 | 预测 `deep_ep/<group>/<idx>` | 端点/内存注册命名冲突或被顶替 | `hcomm.hpp:29-37` |
| D5 | `EP_JIT_LAUNCH_TIMEOUT=0` | 可控环境 | 关闭内核启动超时 | 对端掉队时无限等待 → 全组挂死 | README:263、`deep_ep/comm/errors.py:1-18` |
| D6 | 超大 `num_max_tokens_per_rank`/`hidden`/`num_bytes` | 能构造 Buffer | 一次 `aclrtMalloc` 巨量对称内存并注册通道 | OOM、初始化卡死、跨 rank 阻塞 | `csrc/kernels/comm/symmetric.hpp:14-21`、`hcomm.hpp:92-122` |
| D7 | TopoAddrInfo JSON 解析 | 能影响设备拓扑上报（驱动/环境异常） | 触发 `py::module_::import("json")` 解析异常/超长字段 | 初始化失败（已做长度与字符集校验，影响有限） | `csrc/comm/topology.cpp:70-108` |
| D8 | 构建期依赖注入 | 可控 pip 源/`--no-build-isolation` 环境 | `torch_npu`、`topoaddrinfo`、`hcomm` 解析被劫持 | 安装期代码执行 | `README:55`、`setup.py:128-134` |

## 5. 典型攻击场景

**场景一：从 ProcessGroup 窃取端点信息伪造对端（M11）**。攻击链：攻击者以额外 rank 加入同一 HCCL 组（组初始化依赖 `MASTER_ADDR/PORT` 与 torch 组语义）→ 参与 `all_gather_fixed`，提交自己的 `PeerEndpoints`（`hcomm.hpp:131-142`）→ 受害 rank 的 `acquire_scaleup_jetties` 用攻击者的端点/端口建立 UB_MEM/URMA 通道 → 攻击者可读到受害 rank 的对称缓冲内容（EP dispatch 的 token/激活），或向该区域写入伪造 token 污染 MoE。前置是能加入组，属"组内即互信"模型的固有边界。课程映射：M11 集合通信信任边界，对比 DeepEP 的 unique-id 模型。

**场景二：JIT 缓存投毒（M11/M07）**。攻击链：共享目录写入 `cache/EP.<digest>/` 恶意 cubin + `.committed` → 首次 dispatch 加载执行；缓存键含 `library_root/include`（由 `init_jit` 传入），同一安装下可预测。与 NVIDIA 版同构，说明该风险是 DeepJIT 的**跨后端共性**，教学上可一次讲清两个平台。

**场景三：超时关闭导致的作业级 DoS（M07）**。攻击链：单 rank 因抢占/故障停止推进；若部署把 `EP_JIT_LAUNCH_TIMEOUT` 设为 0（"避免误报"的常见运维选择），内核等待无上限，`BARRIER_TIMEOUT` 错误码永远不会被触发，整个训练作业无法失败重启，损失 GPU 时数。

## 6. 弱点与设计权衡

**真实弱点**：(1) 共享 JIT 缓存缺乏产物完整性校验；(2) 构建期 `EP_JIT_*` 固化 + `ASCEND_HOME_PATH` 决定链接/头文件，供应链面在安装期；(3) 缓冲 UID 与端点交换均缺少独立于 HCCL 的认证，组内任意 rank 可提交任意端点记录；(4) 允许用环境变量彻底关闭启动超时（README 未给出风险提示）。

**设计权衡（不应误报）**：`all_gather_fixed` 的显式超时、"把本地错误一起交换以免对端空等"（`topology.cpp:135-150`）、EID/instance/plane 的格式与一致性校验（`:99-104,119-121`）、拓扑缓存按 `weak_intrusive_ptr` 失效、`-Bsymbolic-functions`、内核错误码分级（可恢复/不可恢复）都是明显偏防御的设计；`topoaddrinfo` 无头文件的手写声明是平台约束下的妥协；不提供 RDMA SL/QP 参数（README:74）是产品取舍而非缺陷。

## 7. 加固建议

- **P0**：JIT 缓存条目写入产物 SHA-256 并在加载前校验；缓存根强制 `0700`，多租户环境默认禁用共享根。
- **P0**：为缓冲 UID/端点交换引入随机 nonce（组内先协商随机前缀），避免依赖 `group_name + 计数器` 的可预测命名。
- **P1**：`EP_JIT_LAUNCH_TIMEOUT=0` 在 README 标注风险，或在库内拒绝 0 并给出最小超时下限。
- **P1**：把 `DG/EP_JIT_*` 从 `envs.py` 白名单移除，只保留纯诊断项；`ASCEND_HOME_PATH` 在运行时不参与任何可执行路径。
- **P1**：对 `num_bytes`、`num_ranks`、`num_topk`、`num_max_tokens_per_rank` 的乘积做 64 位上界检查，并对齐 HCCL/HCOMM 注册上限。
- **P2**：补 LICENSE；把 `third-party/deep_jit`/`clangd-ascend` 锁定到 commit 并在 CI 校验；增加"进程组内有恶意 rank"的负向测试。

## 8. 教学用法

- **M11**：三库横向对比同一问题——"谁可以加入通信组"：DeepEP（NCCL unique id，`handle.py:69-76`）、DeepEP-Ascend（c10d ProcessGroup + 端点交换，`hcomm.hpp:130-143`）、DeepGEMM-Ascend（HCCL 组名，`hccl.hpp:63-67`）。让学员写出三种模型的信任假设与破绽。
- **M07**：用 `errors.py` 的错误码设计讲"可恢复错误 vs 进程崩溃"：演示 `BARRIER_TIMEOUT` 与 `EP_JIT_LAUNCH_TIMEOUT` 的配合，推演超时被关闭后的运维后果。
- **桌面推演**：给一组 `PeerEndpoints` 记录，要求学员指出 `topology.cpp` 中哪些校验能挡住伪造（instance/plane 一致性、EID 格式），哪些挡不住（端口值本身）。
- 预期结论：Ascend EP 的安全强度主要取决于 c10d/HCCL 组的准入控制，库内能做的是"输入校验 + 有界等待 + 错误可归因"。

## 9. 证据摘录

1. `csrc/comm/process_group.hpp:22-26,42-46` —— 定长记录集合通信带显式超时，是抗"对端空等"的基础：
   ```cpp
   inline std::vector<T> all_gather_fixed(const ProcessGroup& group, const T& payload, const int num_timeout_secs) {
       TORCH_CHECK(group != nullptr and group->getSize() > 0, "a live ProcessGroup is required");
       TORCH_CHECK(num_timeout_secs > 0, "the ProcessGroup exchange timeout must be positive");
       ...
       auto work = group->allgather(outputs, inputs, options);
       TORCH_CHECK(work != nullptr and work->wait(timeout), "ProcessGroup allgather did not complete");
   ```
2. `csrc/comm/topology.cpp:136-150` —— 本地探测失败也写入交换记录，避免对端永久等待：
   ```cpp
   } catch (const std::exception& error) {
       std::snprintf(report.error, sizeof(report.error), "%s", error.what());
   }
   const auto peers = all_gather_fixed(group, report, num_timeout_secs);
   ...
   TORCH_CHECK(errors.empty(), "scale-up topology discovery failed: ", errors);
   ```
3. `csrc/kernels/comm/hcomm.hpp:29-37` —— 缓冲 UID 由组名与计数器拼成，可预测：
   ```cpp
   const auto name = pybind11::cast(group).attr("group_name").cast<std::string>();
   ...
   const auto buffer_idx = context_idx_per_group[WeakGroup(group)] ++;
   return "deep_ep/" + name + "/" + std::to_string(buffer_idx);
   ```
4. `csrc/kernels/comm/hcomm.hpp:130-143` —— 端点与端口经组内 all-gather 交换，随后据此建 UB_MEM/URMA 通道。
5. `csrc/comm/topology.cpp:99-104` —— 对 instance/plane 长度与 EID 十六进制做格式校验，是有效的输入白名单。
6. `deep_ep/comm/errors.py:1-18` —— 内核错误码分级，`RECOVERABLE_MASK` 区分可恢复与致命错误。

## 10. 参考

- DeepEP-Ascend README（安装、`EP_JIT_*` 表、API 兼容性）：https://github.com/deepseek-ai/DeepEP-Ascend
- DeepEP README（NVIDIA 版对照）：https://github.com/deepseek-ai/DeepEP
- DeepJIT（Ascend 后端与缓存）：https://github.com/deepseek-ai/DeepJIT
- 华为 CANN HCOMM/URMA 文档：https://www.hiascend.com/document
- 课程 M07《推理部署》、M11《AI 基础设施安全》讲义
