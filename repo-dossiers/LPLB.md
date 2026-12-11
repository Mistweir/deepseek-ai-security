# LPLB 安全分析档案

> 说明：本档案基于官方 README 与已落盘的源码结构；关键结论已尽量给出 `path:line`。
> 完整源码快照与 commit/SHA256 见 `meta/download_manifest.md`。

## 0. 一句话定位

基于线性规划的 MoE 负载均衡器（LPLB），动态重排/复制专家并求解 token 分配。

## 1. 基本信息

| 项 | 值 |
|---|---|
| 仓库 | `deepseek-ai/LPLB` |
| 许可证 | MIT |
| 语言 | Python |
| 体量（GitHub 计） | 0.0 MB |
| 上游 | https://github.com/deepseek-ai/LPLB |
| 快照状态 | README 已获取；完整源码待补齐 |

## 2. 架构与关键文件

`lplb/`、`tests/`、`download-mathdx.sh`；依赖 CUDA/cuSolverDx/cuBLASDx、DeepEP、NVSHMEM。

数据流/信任边界：外部输入/配置 → 解析/构建 → 运行 → 输出；具体边界见第 4 节。

## 3. 安全相关设计

用 LP 求解负载均衡；通过 NVLink/NVSHMEM 同步统计（README:65）；依赖 DeepEP。

## 4. 攻击面清单

| # | 入口/资产 | 前置条件 | 影响 | 证据 |
|---|---|---|---|---|
| 1 | 依赖链复杂 | cuSolverDx/NVSHMEM/DeepEP | 供应链/兼容性 | `README:11-13` |
| 2 | GPU 通信暴露 | NVSHMEM/RDMA | 窃听/注入 | `M11` |
| 3 | LP 输入污染 | 统计数据 | 错误调度/DoS | `输入` |
| 4 | 构建脚本 | download-mathdx.sh | 下载投毒 | `脚本` |
| 5 | 配置错误 | 拓扑/容量 | 性能崩溃 | `配置` |

## 5. 典型攻击场景

S1 污染负载统计 → 错误复制/热点；S2 下载脚本被替换 → 构建机 RCE。

## 6. 弱点与设计权衡

研究阶段、依赖重；构建脚本下载外部二进制。

## 7. 加固建议

依赖哈希/镜像；网络隔离；配置校验；监控异常调度。

## 8. 教学用法

M11：LP 调度与供应链；研究代码到生产的距离。

## 9. 证据摘录

README:3 LP 优化；README:65 NVLink/NVSHMEM 同步；README:11-13 依赖。

## 10. 参考

- `deepseek-ai/LPLB` 官方 README（`meta/missing-readmes/LPLB.md`）
- 本课程 M01/M03/M04/M09/M11 对应章节
