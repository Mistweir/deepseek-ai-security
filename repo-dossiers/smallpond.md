# smallpond 安全分析档案

> 说明：本档案基于官方 README 与已落盘的源码结构；关键结论已尽量给出 `path:line`。
> 完整源码快照与 commit/SHA256 见 `meta/download_manifest.md`。

## 0. 一句话定位

基于 Ray 的分布式数据处理引擎，用于大规模数据清洗/去重/预处理（训练数据 pipeline）。

## 1. 基本信息

| 项 | 值 |
|---|---|
| 仓库 | `deepseek-ai/smallpond` |
| 许可证 | MIT |
| 语言 | Python |
| 体量（GitHub 计） | 1.8 MB |
| 上游 | https://github.com/deepseek-ai/smallpond |
| 快照状态 | README 已获取；完整源码待补齐 |

## 2. 架构与关键文件

`smallpond/`、`examples/`、`README.md`；依赖 Ray。

数据流/信任边界：外部输入/配置 → 解析/构建 → 运行 → 输出；具体边界见第 4 节。

## 3. 安全相关设计

Ray 任务编排；UDF 在 worker 执行；读写对象存储/3FS。

## 4. 攻击面清单

| # | 入口/资产 | 前置条件 | 影响 | 证据 |
|---|---|---|---|---|
| 1 | Ray Dashboard 暴露 | 未授权 | RCE/挖矿 | `CVE-2023-48022` |
| 2 | UDF 执行 | 恶意数据处理代码 | RCE/数据读取 | `任务提交` |
| 3 | 数据越权 | 共享存储 | 读取他人数据 | `权限` |
| 4 | 依赖供应链 | Ray/Arrow | 后门 | `环境` |
| 5 | 日志泄露 | 数据样本 | 隐私 | `日志` |

## 5. 典型攻击场景

S1 Ray Dashboard 暴露 → 提交恶意 Job → 集群 RCE；S2 恶意 UDF 读取全部训练数据。

## 6. 弱点与设计权衡

Ray 默认安全姿态弱；UDF 权限过大。

## 7. 加固建议

Dashboard 内网+鉴权；UDF 审核/沙箱；数据权限最小化；审计。

## 8. 教学用法

M11：数据引擎与 Ray 安全；M05 数据面。

## 9. 证据摘录

README:3-5 smallpond 基于 Ray；Ray CVE 见 meta/research/01。

## 10. 参考

- `deepseek-ai/smallpond` 官方 README（`meta/missing-readmes/smallpond.md`）
- 本课程 M01/M03/M04/M09/M11 对应章节
