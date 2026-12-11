# 证据库（Evidence）

本目录保存课程结论的**可核查证据**：

| 文件 | 内容 | 生成方式 |
|---|---|---|
| `repo_inventory.csv` | 47 仓库的文件数/文本行数/体量/依赖与 CI 文件统计 | `meta/scan_repos.py` |
| `security_hotspots.json` | 逐条安全热点（仓库/文件/行号/类别/正则/片段） | 同上（triage，命中≠漏洞） |
| `security_hotspots.md` | 按类别汇总的热点表 | 同上 |
| `secret_scan.md` | 硬编码凭据/私钥/敏感文件名扫描 | 同上 |
| `code-evidence.md` | 人工精选的源码证据与行号索引 | 人工整理 |
| `../meta/source_status.json` | 每个仓库的快照状态（full / readme-only / failed） | `meta/finalize_sources.py` |
| `../meta/download_manifest.md` | commit 短 SHA、解压体量、文件数、SHA256 | 同上 |

## 证据分级

| 级别 | 含义 | 示例 |
|---|---|---|
| E1 源码 | 直接读代码/配置得到的行号证据 | `DeepSeek-V3/inference/generate.py:104` |
| E2 官方文档 | README/论文/模型卡 | `DeepSeek-V3/README.md:80-82` |
| E3 外部研究 | 厂商报告、论文、CVE | 见 `meta/research/` |
| E4 推断 | 基于架构/经验的判断 | 文档中标注「推断」 |

## 使用注意

- 行号锚定到 2026-12-11 的快照 commit；仓库更新后可能漂移，以代码内容为准。
- `readme-only` 仓库（16 个）的分析只到 E2，不冒充 E1。
- 扫描器是启发式 triage；真实漏洞需人工复核 + 动态验证。
