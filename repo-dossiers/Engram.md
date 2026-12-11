# Engram 安全分析档案

> 说明：本档案基于官方 README 与已落盘的源码结构；关键结论已尽量给出 `path:line`。
> 完整源码快照与 commit/SHA256 见 `meta/download_manifest.md`。

## 0. 一句话定位

DeepSeek 的 Engram 记忆/远程内存相关模型或组件（Apache 2.0 代码 + Model License），与 DeepEP 的 EngramBuffer 关联。

## 1. 基本信息

| 项 | 值 |
|---|---|
| 仓库 | `deepseek-ai/Engram` |
| 许可证 | Apache-2.0 |
| 语言 | Python |
| 体量（GitHub 计） | 2.2 MB |
| 上游 | https://github.com/deepseek-ai/Engram |
| 快照状态 | README 已获取；完整源码待补齐 |

## 2. 架构与关键文件

`README.md`、模型/推理代码（以快照为准）；Engram 在 DeepEP 中表现为远程内存表。

数据流/信任边界：外部输入/配置 → 解析/构建 → 运行 → 输出；具体边界见第 4 节。

## 3. 安全相关设计

Engram 提供可复用的记忆/表，DeepEP 提供远程内存访问（RDMA）；涉及跨节点数据。

## 4. 攻击面清单

| # | 入口/资产 | 前置条件 | 影响 | 证据 |
|---|---|---|---|---|
| 1 | 远程内存访问 | RDMA 网络 | 窃听/注入 | `DeepEP Engram` |
| 2 | 记忆投毒 | 写入不可信数据 | 错误/后门 | `存储` |
| 3 | 数据残留 | 多租户共享 | 隐私泄露 | `复用` |
| 4 | 依赖供应链 | 模型/库 | 后门 | `分发` |
| 5 | 权限过大 | 能写共享表 | 篡改 | `配置` |

## 5. 典型攻击场景

S1 向共享 Engram 写入恶意记忆 → 后续请求被污染；S2 利用 RDMA 访问他人表。

## 6. 弱点与设计权衡

远程内存是高风险原语；依赖网络隔离。

## 7. 加固建议

按租户隔离、写入校验、加密/认证、审计。

## 8. 教学用法

M11：远程内存/记忆的信任边界。

## 9. 证据摘录

README:92-93 Model License；DeepEP README 的 Engram/远程内存说明。

## 10. 参考

- `deepseek-ai/Engram` 官方 README（`meta/missing-readmes/Engram.md`）
- 本课程 M01/M03/M04/M09/M11 对应章节
