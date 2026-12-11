# ESFT 安全分析档案

> 说明：本档案基于官方 README 与已落盘的源码结构；关键结论已尽量给出 `path:line`。
> 完整源码快照与 commit/SHA256 见 `meta/download_manifest.md`。

## 0. 一句话定位

专家特化微调（Expert-Specialized Fine-Tuning）：只微调 MoE 中任务相关专家，降低成本。

## 1. 基本信息

| 项 | 值 |
|---|---|
| 仓库 | `deepseek-ai/ESFT` |
| 许可证 | MIT |
| 语言 | Python |
| 体量（GitHub 计） | 32.9 MB |
| 上游 | https://github.com/deepseek-ai/ESFT |
| 快照状态 | README 已获取；完整源码待补齐 |

## 2. 架构与关键文件

`esft/` 训练代码、`scripts/`、`README.md`；示例含 `--openai_api_key`。

数据流/信任边界：外部输入/配置 → 解析/构建 → 运行 → 输出；具体边界见第 4 节。

## 3. 安全相关设计

根据任务选择专家并微调；示例用 OpenAI API 生成/评测数据。

## 4. 攻击面清单

| # | 入口/资产 | 前置条件 | 影响 | 证据 |
|---|---|---|---|---|
| 1 | 偏好/数据投毒 | 训练数据 | 定向能力注入 | `数据` |
| 2 | API key 泄露 | 命令行/日志 | 账户滥用 | `README:50` |
| 3 | 模型后门 | 微调数据 | 局部专家污染 | `训练` |
| 4 | 权重分发 | checkpoint | RCE/篡改 | `M04` |
| 5 | 依赖供应链 | 训练框架 | 后门 | `环境` |

## 5. 典型攻击场景

S1 用少量恶意数据微调某专家 → 定向危险能力；S2 示例命令把 API key 写入 shell 历史。

## 6. 弱点与设计权衡

低成本定向能力注入；示例凭据处理不规范。

## 7. 加固建议

数据审查/来源；密钥走环境变量/Secret；微调闸门；专家级评测。

## 8. 教学用法

M06：ESFT 的定向能力注入；M03 供应链。

## 9. 证据摘录

README:48-50 `--openai_api_key=YOUR_OPENAI_API_KEY`；README:10-11 只调任务相关部分。

## 10. 参考

- `deepseek-ai/ESFT` 官方 README（`meta/missing-readmes/ESFT.md`）
- 本课程 M01/M03/M04/M09/M11 对应章节
