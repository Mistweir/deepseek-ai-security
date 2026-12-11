# FlashMLA 安全分析档案

> 说明：本档案基于官方 README 与已落盘的源码结构；关键结论已尽量给出 `path:line`。
> 完整源码快照与 commit/SHA256 见 `meta/download_manifest.md`。

## 0. 一句话定位

DeepSeek 的高性能 MLA/稀疏注意力 kernel 库（NVIDIA GPU + Ascend NPU），支撑 V3.2/V4.x 的 DSA。

## 1. 基本信息

| 项 | 值 |
|---|---|
| 仓库 | `deepseek-ai/FlashMLA` |
| 许可证 | MIT |
| 语言 | C++ |
| 体量（GitHub 计） | 0.6 MB |
| 上游 | https://github.com/deepseek-ai/FlashMLA |
| 快照状态 | README 已获取；完整源码待补齐 |

## 2. 架构与关键文件

`csrc/`、`setup.py`、`tests/`、`docs/`；依赖 torch、CUDA/TileLang、CANN。

数据流/信任边界：外部输入/配置 → 解析/构建 → 运行 → 输出；具体边界见第 4 节。

## 3. 安全相关设计

prefill/decoding kernel，FP8/FP4 KV cache；`setup.py` 构建时导入 torch（README:107 要求 `--no-build-isolation`）；2026.09.30 破坏性变更移除 Hopper 支持并改 KV cache 格式（README:3）。

## 4. 攻击面清单

| # | 入口/资产 | 前置条件 | 影响 | 证据 |
|---|---|---|---|---|
| 1 | 构建期执行 | setup.py/编译器 | RCE/产物投毒 | `README:107` |
| 2 | kernel 越界 | 恶意 shape/index | 崩溃/信息泄露 | `csrc` |
| 3 | KV cache 格式混淆 | 版本不匹配 | 错误/泄露 | `README:3` |
| 4 | 依赖供应链 | torch/CANN/TileLang | 后门 | `环境` |
| 5 | 缓存投毒 | 共享构建/缓存 | 恶意 kernel | `M11` |

## 5. 典型攻击场景

S1 替换编译器/头文件 → 构建恶意 .so；S2 传入越界 index → 越界读显存。

## 6. 弱点与设计权衡

构建期执行 + 版本强绑定；kernel 内存安全依赖实现。

## 7. 加固建议

构建隔离/签名；依赖锁定；参数校验/fuzz；版本与缓存一致性检查。

## 8. 教学用法

M11：算子层构建期执行与版本绑定；M07 推理性能与安全权衡。

## 9. 证据摘录

README:107 构建时导入 torch，需 `--no-build-isolation`；README:3 移除 Hopper 支持并改 KV cache 格式。

## 10. 参考

- `deepseek-ai/FlashMLA` 官方 README（`meta/missing-readmes/FlashMLA.md`）
- 本课程 M01/M03/M04/M09/M11 对应章节
