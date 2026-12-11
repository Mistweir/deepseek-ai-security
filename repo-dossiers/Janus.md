# Janus 安全分析档案

> 说明：本档案基于官方 README 与已落盘的源码结构；关键结论已尽量给出 `path:line`。
> 完整源码快照与 commit/SHA256 见 `meta/download_manifest.md`。

## 0. 一句话定位

Janus 系列：统一多模态理解与生成（Janus-Pro），解耦视觉编码。

## 1. 基本信息

| 项 | 值 |
|---|---|
| 仓库 | `deepseek-ai/Janus` |
| 许可证 | MIT |
| 语言 | Python |
| 体量（GitHub 计） | 7.1 MB |
| 上游 | https://github.com/deepseek-ai/Janus |
| 快照状态 | README 已获取；完整源码待补齐 |

## 2. 架构与关键文件

`janus/models/`（MultiModalityCausalLM/VLChatProcessor）、`utils/io.py`、Gradio demo、`README.md`。

数据流/信任边界：外部输入/配置 → 解析/构建 → 运行 → 输出；具体边界见第 4 节。

## 3. 安全相关设计

理解与生成使用分离的视觉编码路径；示例 `trust_remote_code=True`（README:149/204/335）；生成用 `torch.multinomial` 采样。

## 4. 攻击面清单

| # | 入口/资产 | 前置条件 | 影响 | 证据 |
|---|---|---|---|---|
| 1 | trust_remote_code | 第三方模型 | RCE | `README:149` |
| 2 | 图像生成滥用 | 生成能力 | NSFW/欺诈/版权 | `生成链路` |
| 3 | 视觉注入 | 图片文字 | 越权/外泄 | `M09` |
| 4 | Gradio 暴露 | 公网 demo | 滥用/文件读取 | `demo` |
| 5 | pickle 权重 | 加载 .bin | RCE | `M04` |
| 6 | 水印/标识 | 生成图 | 溯源失败 | `M14` |

## 5. 典型攻击场景

S1 恶意模型仓库 + trust_remote_code → RCE；S2 生成未标识的虚假图片 → 合规风险。

## 6. 弱点与设计权衡

demo 暴露与生成内容治理不足；trust_remote_code 风险。

## 7. 加固建议

禁远程代码、Gradio 鉴权、内容审核、水印/标识、模型哈希。

## 8. 教学用法

M09：理解+生成双路径的安全差异；M14 标识义务。

## 9. 证据摘录

README:149 `model_path, trust_remote_code=True`；README:71 tokenizer_config 修复导致生成质量问题的记录。

## 10. 参考

- `deepseek-ai/Janus` 官方 README（`meta/missing-readmes/Janus.md`）
- 本课程 M01/M03/M04/M09/M11 对应章节
