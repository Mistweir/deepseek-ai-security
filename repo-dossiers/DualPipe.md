# DualPipe 安全分析档案

> 说明：本档案基于官方 README 与已落盘的源码结构；关键结论已尽量给出 `path:line`。
> 完整源码快照与 commit/SHA256 见 `meta/download_manifest.md`。

## 0. 一句话定位

DeepSeek-V3 的双向流水线并行算法（DualPipe / DualPipeV），用于减少 pipeline bubble。

## 1. 基本信息

| 项 | 值 |
|---|---|
| 仓库 | `deepseek-ai/DualPipe` |
| 许可证 | MIT |
| 语言 | Python |
| 体量（GitHub 计） | 1.3 MB |
| 上游 | https://github.com/deepseek-ai/DualPipe |
| 快照状态 | README 已获取；完整源码待补齐 |

## 2. 架构与关键文件

`README.md`、调度示意图（images）；以算法/文档为主，代码量小。

数据流/信任边界：外部输入/配置 → 解析/构建 → 运行 → 输出；具体边界见第 4 节。

## 3. 安全相关设计

调度算法本身不处理不可信输入；风险主要来自训练框架集成与依赖。

## 4. 攻击面清单

| # | 入口/资产 | 前置条件 | 影响 | 证据 |
|---|---|---|---|---|
| 1 | 训练中断 | 调度配置错误 | 训练失败/资源浪费 | `配置` |
| 2 | 依赖供应链 | 训练框架 | 后门 | `环境` |
| 3 | 信息泄露 | profile 图/日志 | 拓扑/性能泄露 | `日志` |
| 4 | 配置注入 | 外部调度参数 | 异常行为 | `集成层` |

## 5. 典型攻击场景

S1 恶意调度配置导致训练任务 OOM/长时间占用 GPU；S2 profile 日志泄露集群拓扑。

## 6. 弱点与设计权衡

算法仓库攻击面小；真实风险在集成层。

## 7. 加固建议

配置校验/审计；训练环境隔离；日志脱敏。

## 8. 教学用法

M11：并行调度与训练基础设施；作为“低攻击面仓库”的对照。

## 9. 证据摘录

README:3 说明双向流水线；README:14-22 DualPipeV 调度。

## 10. 参考

- `deepseek-ai/DualPipe` 官方 README（`meta/missing-readmes/DualPipe.md`）
- 本课程 M01/M03/M04/M09/M11 对应章节
