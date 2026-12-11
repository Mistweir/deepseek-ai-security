# dsh-node-addon-require-builtin 安全分析档案

> 说明：本档案基于官方 README 与已落盘的源码结构；关键结论已尽量给出 `path:line`。
> 完整源码快照与 commit/SHA256 见 `meta/download_manifest.md`。

## 0. 一句话定位

DSH 生态的 Node-API 原生插件：在不启用 `--expose-internals` 的情况下获取 Node 内部 `requireBuiltin()`。

## 1. 基本信息

| 项 | 值 |
|---|---|
| 仓库 | `deepseek-ai/dsh-node-addon-require-builtin` |
| 许可证 | MIT |
| 语言 | C++ |
| 体量（GitHub 计） | 0.5 MB |
| 上游 | https://github.com/deepseek-ai/dsh-node-addon-require-builtin |
| 快照状态 | README 已获取；完整源码待补齐 |

## 2. 架构与关键文件

`src/`、`binding.gyp`/构建脚本、`docs/`、`README.md`；多平台 prebuild。

数据流/信任边界：外部输入/配置 → 解析/构建 → 运行 → 输出；具体边界见第 4 节。

## 3. 安全相关设计

通过 N-API v9 入口加载，探测 Node/V8 私有运行时状态；不匹配时必须 fail closed（README:8-12）；多平台 prebuild 发布。

## 4. 攻击面清单

| # | 入口/资产 | 前置条件 | 影响 | 证据 |
|---|---|---|---|---|
| 1 | 私有运行时探测 | Node 版本变化 | 崩溃/绕过 | `README:8-12` |
| 2 | prebuild 供应链 | npm 包 | 后门/劫持 | `分发` |
| 3 | 原生代码内存安全 | C/C++ | 越界 | `addon` |
| 4 | ABI 不匹配 | Node 升级 | 崩溃 | `加载` |
| 5 | 权限过大 | 内部 require | 加载任意内部模块 | `能力` |

## 5. 典型攻击场景

S1 恶意 prebuild 替换 → 加载即执行；S2 版本不匹配未 fail closed → 未定义行为。

## 6. 弱点与设计权衡

依赖私有 API；原生插件供应链。

## 7. 加固建议

prebuild 签名/哈希；版本校验；fail closed；npm 来源白名单。

## 8. 教学用法

M03/M11：原生插件供应链与 fail-closed 设计。

## 9. 证据摘录

README:8-12 探测私有状态、必须 fail closed；README:151-163 支持矩阵。

## 10. 参考

- `deepseek-ai/dsh-node-addon-require-builtin` 官方 README（`meta/missing-readmes/dsh-node-addon-require-builtin.md`）
- 本课程 M01/M03/M04/M09/M11 对应章节
