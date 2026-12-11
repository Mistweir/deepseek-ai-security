#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Fetch the complete public repository catalog of the deepseek-ai GitHub org.

Output:
  meta/repos.json  - raw GitHub API metadata (sorted by name)
  meta/catalog.md  - human readable table
  meta/catalog.csv - machine readable table
"""
import csv
import json
import os
import urllib.error
import urllib.request

API = "https://api.github.com/orgs/deepseek-ai/repos?per_page=100&type=all"
BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
META = os.path.join(BASE, "meta")


def get(url):
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "deepseek-ai-security-research/1.0",
            "Accept": "application/vnd.github+json",
        },
    )
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.load(r)


def main():
    os.makedirs(META, exist_ok=True)
    repos = get(API)
    repos.sort(key=lambda x: x["name"].lower())
    with open(os.path.join(META, "repos.json"), "w", encoding="utf-8") as f:
        json.dump(repos, f, ensure_ascii=False, indent=1)

    rows = []
    total_kb = 0
    for x in repos:
        lic = (x.get("license") or {}).get("spdx_id") or "-"
        size_mb = x["size"] / 1024.0
        total_kb += x["size"]
        rows.append(
            {
                "name": x["name"],
                "size_mb": round(size_mb, 1),
                "language": x.get("language") or "-",
                "license": lic,
                "stars": x["stargazers_count"],
                "forks": x["forks_count"],
                "created": x["created_at"][:10],
                "pushed": x["pushed_at"][:10],
                "default_branch": x["default_branch"],
                "description": (x.get("description") or "").replace("\n", " "),
                "html_url": x["html_url"],
            }
        )

    with open(os.path.join(META, "catalog.csv"), "w", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)

    lines = [
        "# deepseek-ai 公开仓库清单（GitHub API 快照）",
        "",
        f"- 仓库总数：**{len(repos)}**",
        f"- 仓库体量合计（GitHub 计算值）：**{total_kb/1024:.1f} MB**（不含模型权重，权重在 Hugging Face）",
        "- 抓取方式：`https://api.github.com/orgs/deepseek-ai/repos?per_page=100&type=all`",
        "",
        "| # | 仓库 | 体量MB | 主语言 | 许可证 | Star | 最近推送 | 描述 |",
        "|---|------|--------|--------|--------|------|----------|------|",
    ]
    for i, r in enumerate(rows, 1):
        desc = r["description"].replace("|", "\\|")[:80]
        lines.append(
            f"| {i} | [{r['name']}]({r['html_url']}) | {r['size_mb']} | {r['language']} | "
            f"{r['license']} | {r['stars']} | {r['pushed']} | {desc} |"
        )
    with open(os.path.join(META, "catalog.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")

    print(f"OK {len(rows)} repos, total {total_kb/1024:.1f} MB")


if __name__ == "__main__":
    main()
