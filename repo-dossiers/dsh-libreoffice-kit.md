# dsh-libreoffice-kit 安全分析档案

> 说明：本档案基于官方 README 与已落盘的源码结构；关键结论已尽量给出 `path:line`。
> 完整源码快照与 commit/SHA256 见 `meta/download_manifest.md`。

## 0. 一句话定位

DSH 生态的 Office 转换/渲染库（Node.js）：DOCX/XLSX/PPTX → PDF/PNG，带预编译 LibreOffice 引擎。

## 1. 基本信息

| 项 | 值 |
|---|---|
| 仓库 | `deepseek-ai/dsh-libreoffice-kit` |
| 许可证 | MPL-2.0 |
| 语言 | JavaScript |
| 体量（GitHub 计） | 2.8 MB |
| 上游 | https://github.com/deepseek-ai/dsh-libreoffice-kit |
| 快照状态 | README 已获取；完整源码待补齐 |

## 2. 架构与关键文件

`packages/entry/`、`engine/`、`docs/`、`README.md`；native/WASM 引擎。

数据流/信任边界：外部输入/配置 → 解析/构建 → 运行 → 输出；具体边界见第 4 节。

## 3. 安全相关设计

每个文档一个原生进程（README:68）；解析 OLE/OOXML；字体索引与缓存；WASM/native 引擎选择；移除脚本/数据库/远程控制等能力（README:115-128）。

## 4. 攻击面清单

| # | 入口/资产 | 前置条件 | 影响 | 证据 |
|---|---|---|---|---|
| 1 | 不可信文档解析 | DOCX/XLSX/PPTX | 解析漏洞/RCE | `engine` |
| 2 | 原生进程 | 每文档一进程 | 资源耗尽/逃逸 | `README:68` |
| 3 | 字体/缓存 | 字体文件/磁盘缓存 | 投毒/越权 | `README:79` |
| 4 | 引擎供应链 | 预编译 LibreOffice | 后门/漏洞 | `engine` |
| 5 | 宏/外部链接 | 文档内容 | 数据外泄 | `解析` |

## 5. 典型攻击场景

S1 恶意 DOCX 触发解析漏洞 → 转换服务 RCE；S2 字体缓存投毒 → 渲染/转换异常。

## 6. 弱点与设计权衡

文档解析是经典攻击面；预编译引擎供应链长。

## 7. 加固建议

解析隔离（容器/低权限）；文档大小/超时；引擎签名/版本锁定；缓存隔离；禁宏/外链。

## 8. 教学用法

M09/M11：文档解析链路与原生引擎供应链。

## 9. 证据摘录

README:68 每文档一原生进程；README:115-128 裁剪脚本/数据库/远程控制。

## 10. 参考

- `deepseek-ai/dsh-libreoffice-kit` 官方 README（`meta/missing-readmes/dsh-libreoffice-kit.md`）
- 本课程 M01/M03/M04/M09/M11 对应章节
