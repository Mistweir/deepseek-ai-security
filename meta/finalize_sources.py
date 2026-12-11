#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""生成最终源码获取清单（完整快照 / 仅 README / 失败），并输出 JSON+Markdown。"""
import hashlib
import json
import os
import zipfile

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
META = os.path.join(BASE, "meta")
REPOS = os.path.join(BASE, "sources", "repos")
ZIPS = os.path.join(BASE, "sources", "_zips")
READMES = os.path.join(META, "missing-readmes")

catalog = json.load(open(os.path.join(META, "repos.json"), encoding="utf-8"))
rows = []
full = readme = failed = 0
for r in catalog:
    name = r["name"]
    target = os.path.join(REPOS, name)
    entry = {"name": name, "upstream": r["html_url"], "branch": r["default_branch"],
             "license": (r.get("license") or {}).get("spdx_id") or "-",
             "status": "failed", "files": 0, "bytes": 0, "commit": "", "sha256": ""}
    if os.path.isdir(target) and any(os.scandir(target)):
        files = 0
        size = 0
        for dp, _dn, fns in os.walk(target):
            for fn in fns:
                files += 1
                try:
                    size += os.path.getsize(os.path.join(dp, fn))
                except OSError:
                    pass
        z = os.path.join(ZIPS, name + ".zip")
        commit = ""
        sha = ""
        if os.path.exists(z):
            try:
                with zipfile.ZipFile(z) as zf:
                    top = zf.namelist()[0].split("/")[0]
                commit = top.rsplit("-", 1)[-1]
                h = hashlib.sha256()
                with open(z, "rb") as f:
                    for c in iter(lambda: f.read(1 << 20), b""):
                        h.update(c)
                sha = h.hexdigest()
            except Exception:  # noqa: BLE001
                pass
        entry.update(status="full", files=files, bytes=size, commit=commit, sha256=sha)
        full += 1
    elif os.path.exists(os.path.join(READMES, name + ".md")):
        entry["status"] = "readme-only"
        entry["note"] = "官方 README 已通过 GitHub API 获取；源码归档因网络截断未完整落盘"
        readme += 1
    else:
        failed += 1
    rows.append(entry)

json.dump(rows, open(os.path.join(META, "source_status.json"), "w", encoding="utf-8"),
          ensure_ascii=False, indent=1)

lines = [
    "# 源码获取清单（最终状态）",
    "",
    f"- 仓库总数：**{len(rows)}**",
    f"- 完整源码快照：**{full}**（解压工作树 + 官方 zip；含 commit 短 SHA / SHA256）",
    f"- 仅 README：**{readme}**（网络/CDN 截断，已用 GitHub API 获取官方 README，档案中明确标注）",
    f"- 失败：**{failed}**",
    "- 抓取时间：2026-12-11；抓取方式：`codeload.github.com` 归档 + `api.github.com` 回退；逐仓库重试。",
    "",
    "> 说明：本课程的分析结论优先基于完整源码；`readme-only` 仓库的档案只做 README 级分析，",
    "> 不冒充源码级证据。补齐方式：在网络稳定时重跑 `meta/dl_all.py`。",
    "",
    "| # | 仓库 | 状态 | 文件数 | 解压MB | commit | SHA256(前16) |",
    "|---:|---|---|---:|---:|---|---|",
]
for i, e in enumerate(rows, 1):
    lines.append(f"| {i} | {e['name']} | {e['status']} | {e['files']} | {e['bytes']/1048576:.1f} | "
                 f"`{e['commit']}` | `{e['sha256'][:16]}` |")
open(os.path.join(META, "download_manifest.md"), "w", encoding="utf-8").write("\n".join(lines) + "\n")
print(f"full={full} readme={readme} failed={failed}")
