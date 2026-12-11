# profile-data 安全分析档案

> 说明：本档案基于官方 README 与已落盘的源码结构；关键结论已尽量给出 `path:line`。
> 完整源码快照与 commit/SHA256 见 `meta/download_manifest.md`。

## 0. 一句话定位

DeepSeek 公开的训练/推理 profiling 数据，帮助社区理解通信-计算 overlap 与底层实现。

## 1. 基本信息

| 项 | 值 |
|---|---|
| 仓库 | `deepseek-ai/profile-data` |
| 许可证 | - |
| 语言 | - |
| 体量（GitHub 计） | 2.3 MB |
| 上游 | https://github.com/deepseek-ai/profile-data |
| 快照状态 | README 已获取；完整源码待补齐 |

## 2. 架构与关键文件

`README.md`、profile 数据文件（nsys/trace 等）。

数据流/信任边界：外部输入/配置 → 解析/构建 → 运行 → 输出；具体边界见第 4 节。

## 3. 安全相关设计

性能 trace 可能含算子、通信、时间线；用于研究/复现。

## 4. 攻击面清单

| # | 入口/资产 | 前置条件 | 影响 | 证据 |
|---|---|---|---|---|
| 1 | 信息泄露 | trace/日志 | 拓扑/实现细节 | `数据` |
| 2 | 数据投毒 | 公开数据被替换 | 错误复现 | `完整性` |
| 3 | 供应链 | 下载来源 | 恶意文件 | `分发` |
| 4 | 隐私 | trace 含输入 | 数据泄露 | `内容` |

## 5. 典型攻击场景

S1 恶意替换 profile 数据 → 误导优化/复现；S2 trace 泄露内部拓扑。

## 6. 弱点与设计权衡

公开数据完整性依赖托管平台；trace 可能含敏感信息。

## 7. 加固建议

哈希/签名；脱敏；来源校验。

## 8. 教学用法

M11：性能数据与信息泄露；供应链完整性。

## 9. 证据摘录

README:3 公开 profiling 数据的目的。

## 10. 参考

- `deepseek-ai/profile-data` 官方 README（`meta/missing-readmes/profile-data.md`）
- 本课程 M01/M03/M04/M09/M11 对应章节
