# DeepSelect 安全分析档案

## 0. 一句话定位

DeepSelect 是面向 DeepSeek 推理/训练的高性能 kernel 库（含 CUDA 与 Ascend 后端），由 C++/CUDA/Ascend C 实现并通过 Python 扩展暴露；与 DeepGEMM/DeepJIT 同属“算子层”，是 M11 的样本。

## 1. 基本信息

| 项 | 值 |
|---|---|
| 许可证 | 见仓库 `LICENSE` |
| 语言 | C++/CUDA/Ascend C + Python |
| 体量 | 约 0.4 MB（GitHub 计） |
| 快照 | 见 `meta/download_manifest.md` |
| 上游 | https://github.com/deepseek-ai/DeepSelect |

## 2. 架构与关键文件

- `csrc/`：`api.cpp`、`dispatch_utils.h`、`structs.h`；
- `csrc/3rdparty/kerutils/`：vendored CUDA/设备工具头文件（第三方供应链）；
- `csrc/ascend_kernels/`：Ascend C kernel（bf16/fp32 等）；
- `setup.py`：构建扩展（编译期执行）；
- `assets/`：性能图。

数据流：Python 调用 → C++ 绑定 → kernel 参数校验 → GPU/NPU 执行。

## 3. 安全相关设计

- **构建期执行**：`setup.py` 编译 C++/CUDA，若依赖/工具链被篡改 → 构建机 RCE/产物投毒；
- **第三方 kerutils**：vendored 头文件需审计版本与许可证；
- **kernel 参数**：shape/stride/dtype 由调用方提供，校验不足可越界；
- **JIT/运行时**：若通过 DeepJIT 编译，缓存投毒风险（M11）；
- **多平台**：CUDA 与 Ascend 两套后端，攻击面翻倍。

## 4. 攻击面清单

| # | 入口 | 前置 | 影响 | 证据 |
|---|---|---|---|---|
| 1 | 构建脚本执行 | 安装依赖 | RCE | `setup.py` |
| 2 | vendored 第三方 | 供应链 | 后门/漏洞 | `csrc/3rdparty/kerutils` |
| 3 | kernel 参数越界 | 恶意输入 | 崩溃/信息泄露 | `csrc/structs.h` |
| 4 | JIT 缓存投毒 | 共享缓存 | 恶意 kernel | M11 |
| 5 | Python 扩展 ABI | 版本不匹配 | 崩溃 | `api.cpp` |
| 6 | 许可证合规 | vendored 代码 | 法律风险 | `3rdparty` |

## 5. 典型攻击场景

- **S1 供应链投毒**：替换 kerutils/编译器 → 构建出带后门的 wheel。
- **S2 参数越界**：构造异常 shape/stride 触发越界读，泄露显存数据。

## 6. 弱点与设计权衡

- 弱点：vendored 第三方与构建脚本是主要风险；kernel 内存安全依赖实现。
- 权衡：高性能 kernel 必须用 C++/CUDA，Rust 化成本高。
- 不应误报：参数校验是性能与安全的权衡。

## 7. 加固建议

- 构建在隔离环境、依赖锁定/哈希；
- vendored 代码做 SBOM/许可证审计；
- kernel 参数校验/模糊测试；
- 产物签名、wheel 哈希；
- 多租户下隔离 GPU/缓存。

## 8. 教学用法

M11 讲“算子层供应链与构建期执行”；与 DeepGEMM/DeepJIT 对比。

## 9. 证据摘录

> 以快照源码为准；本档案为结构级分析。

## 10. 参考

- `DeepSelect/setup.py`、`csrc/`、`README.md`
- 本课程 M11
