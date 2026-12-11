# DreamCraft3D 安全分析档案

> 说明：本仓库源码快照在 2026-12-11 的批量下载中未完整落盘；本档案基于官方 README（GitHub API 获取）与公开资料，
> 结构与 `repo-dossiers/` 其余档案一致。拿到快照后应按 `path:line` 复核并补全证据。

## 0. 一句话定位

ICLR 2024 的 3D 生成实现（分层 3D 生成 + Bootstrapped Diffusion Prior），带动漫/资产生成能力。

## 1. 基本信息

| 项 | 值 |
|---|---|
| 仓库 | `deepseek-ai/DreamCraft3D` |
| 许可证 | MIT |
| 语言 | Python |
| 体量（GitHub 计） | 67.8 MB |
| 上游 | https://github.com/deepseek-ai/DreamCraft3D |
| 快照状态 | README 已获取；完整源码待补齐 |

## 2. 架构与关键文件

`launch.py`（训练/导出入口）、`configs/`、`threestudio/` 相关模块、`README.md`；依赖 DeepFloyd IF、diffusers、CUDA。

数据流/信任边界：外部输入/配置 → 解析/构建 → 运行 → 输出；具体边界见第 4 节。

## 3. 安全相关设计

从 2D 参考图生成 3D；使用预训练 diffusion/DeepFloyd 权重；`launch.py --export` 导出 mesh；依赖大量第三方模型与 CUDA 扩展。

## 4. 攻击面清单

| # | 入口/资产 | 前置条件 | 影响 | 证据 |
|---|---|---|---|---|
| 1 | 不可信 checkpoint | 加载第三方 ckpt | pickle RCE | `torch.load` |
| 2 | 依赖供应链 | DeepFloyd/diffusers | 后门/漏洞 | `requirements` |
| 3 | GPU 资源耗尽 | 大分辨率/长训练 | DoS | `configs` |
| 4 | 生成内容滥用 | 3D 资产 | 版权/NSFW | `生成链路` |
| 5 | 导出路径 | mesh exporter | 路径写入 | `launch.py` |

## 5. 典型攻击场景

S1 加载网盘下载的 `last.ckpt` → pickle 反序列化 RCE；S2 恶意 config 指向超大分辨率 → OOM。

## 6. 弱点与设计权衡

研究代码默认信任本地/下载权重；无沙箱。

## 7. 加固建议

safetensors/哈希；隔离训练环境；限制分辨率/显存；内容审核。

## 8. 教学用法

M09/M04：多模态生成与权重加载风险；可讨论 3D 资产版权。

## 9. 证据摘录

README:139-141 使用 `DeepFloyd/IF-I-XL-v1.0` 与本地 `.cache` 路径；README:174-175 `--export` 导出 mesh。

## 10. 参考

- `deepseek-ai/DreamCraft3D` 官方 README（`meta/missing-readmes/DreamCraft3D.md`）
- 本课程 M01/M03/M04/M09/M11 对应章节
