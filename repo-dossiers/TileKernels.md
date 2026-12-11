# TileKernels 安全分析档案

> 说明：本档案基于官方 README 与已落盘的源码结构；关键结论已尽量给出 `path:line`。
> 完整源码快照与 commit/SHA256 见 `meta/download_manifest.md`。

## 0. 一句话定位

基于 TileLang 的高性能算子库：MoE 路由、量化、Engram、HyperConnection、RoPE 等。

## 1. 基本信息

| 项 | 值 |
|---|---|
| 仓库 | `deepseek-ai/TileKernels` |
| 许可证 | MIT |
| 语言 | Python |
| 体量（GitHub 计） | 0.3 MB |
| 上游 | https://github.com/deepseek-ai/TileKernels |
| 快照状态 | README 已获取；完整源码待补齐 |

## 2. 架构与关键文件

`tile_kernels/`、`tests/`、`setup.py`；依赖 TileLang/PyTorch。

数据流/信任边界：外部输入/配置 → 解析/构建 → 运行 → 输出；具体边界见第 4 节。

## 3. 安全相关设计

TileLang DSL 生成多后端 kernel；大多数算子接近硬件上限；被内部训练/推理使用。

## 4. 攻击面清单

| # | 入口/资产 | 前置条件 | 影响 | 证据 |
|---|---|---|---|---|
| 1 | kernel 参数越界 | 恶意 shape | 崩溃/信息泄露 | `M11` |
| 2 | TileLang 供应链 | 编译器/DSL | 后门 | `依赖` |
| 3 | 量化参数篡改 | scale/format | 行为漂移 | `M04` |
| 4 | 构建期执行 | setup.py | RCE | `构建` |
| 5 | 共享缓存 | 编译缓存 | 投毒 | `M11` |

## 5. 典型攻击场景

S1 恶意 TileLang 编译器 → 恶意 kernel；S2 量化 scale 被改 → 模型行为异常。

## 6. 弱点与设计权衡

DSL 供应链与 kernel 参数校验。

## 7. 加固建议

固定 TileLang 版本/哈希；构建隔离；参数校验；产物签名。

## 8. 教学用法

M11：DSL/编译器供应链；与 DeepGEMM/FlashMLA 对比。

## 9. 证据摘录

README:3-5 TileLang 多后端；README:13-19 算子列表。

## 10. 参考

- `deepseek-ai/TileKernels` 官方 README（`meta/missing-readmes/TileKernels.md`）
- 本课程 M01/M03/M04/M09/M11 对应章节
