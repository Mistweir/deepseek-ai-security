# sources/ · 源码归档（默认不入库）

本目录用于存放 47 个 deepseek-ai 公开仓库的**官方归档与解压工作树**，是课程做源码级分析的原料。

> **本仓库默认不提交这里的文件**：归档 + 解压树合计约 1 GB，且属于第三方代码（各仓库许可证不同）。
> `.gitignore` 已排除 `sources/repos/` 与 `sources/_zips/`，只保留本说明。

## 怎么补齐（需要联网）

```powershell
# 在仓库根目录
python meta/dl_all.py                 # 拉取/补齐全部 47 个仓库（逐个重试，约 20–60 分钟）
python meta/dl_all.py 3FS DeepEP      # 只拉指定仓库
python meta/finalize_sources.py       # 重新生成 meta/source_status.json
```

产物：

```
sources/_zips/<Repo>.zip      # 官方 codeload 归档（用于 SHA256 校验与重解压）
sources/repos/<Repo>/         # 解压后的工作树（课程文档里的 path:line 都指向这里）
```

抓取方式、每个仓库的 commit 短 SHA 与归档 SHA256 记录在
[`../meta/download_manifest.md`](../meta/download_manifest.md)；逐仓库状态见
[`../meta/source_status.json`](../meta/source_status.json)。

## 当前状态（2026-12-11 抓取）

- 完整源码快照：**46 / 47**
- 仅 README：**1**（`DreamCraft3D`，网络/CDN 截断，已用 GitHub API 取官方 README，
  档案中明确标注"基于 README"，不冒充源码级结论）
- 抓取时间：2026-12-11；方式：`codeload.github.com` 归档 + `api.github.com` 回退，逐仓库重试。

## 没有源码时课程还能不能用

能。三个层级里只有第三层依赖 `sources/`：

| 内容 | 是否依赖 `sources/` |
|---|---|
| 17 篇课程正文、贯通卷、47 份仓库档案 | 否（`path:line` 引用可直接对照 GitHub 网页） |
| 15 个离线实验、22 关主线 + 4 关序章 | 否（全部使用合成物料与本地服务） |
| 源码级复核（按行号定位、自己跑静态扫描） | **是** |

补齐后可重跑 `python meta/scan_repos.py` 更新 `evidence/security_hotspots.md`。

## 注意

- 源码仅用于安全教学/研究；遵循各仓库许可证（多为 MIT，模型另有 Model License）；
- 不要执行不可信仓库中的脚本；静态分析时优先只读；
- `sources/` 不进入课程站点，避免站点体积过大。
