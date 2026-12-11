#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""上传前自检：确认仓库只包含该上传的东西。

检查项：
  1. 必填文件齐全（README/LICENSE/CHANGELOG/CONTRIBUTING/SECURITY/.gitignore/.gitattributes/requirements）
  2. 不该入库的目录/文件没有被算进来（第三方源码、GZCTF 依赖、运行时状态、fixtures、pycache）
  3. 文本文件里没有本机绝对路径（C:\\Users、E:\\Desktop、/Users/、/home/）
  4. 文本文件里没有真实 flag（DSEC{lXX-<12hex>} / DSEC{pXX-...}）
  5. 没有超过 20 MB 的单文件
  6. Markdown 里的本地链接都能解析
  7. 打印将要上传的文件数与总体积

用法：
    python meta/check_repo.py            # 人类可读
    python meta/check_repo.py --list     # 额外列出所有将上传的文件
"""
from __future__ import annotations

import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

SKIP_DIRS = {
    ".git", "__pycache__", ".run", "_deps", "_src", "_src2", "_ref", "_build",
    "node_modules", ".venv", "venv", ".idea", ".vscode", "artifacts",
}
SKIP_PREFIX = (
    os.path.join("sources", "repos"),
    os.path.join("sources", "_zips"),
    os.path.join("gzctf", "pack"),
    os.path.join("gzctf", "deploy", "data"),
    os.path.join("meta", "missing-readmes"),
)
SKIP_FILES = {
    "state.json", ".secret", "flags.json", "PROGRESS.md", "scan.log",
}
SKIP_SUFFIX = (".pyc", ".pyo", ".log", ".tmp")
ALLOW_FLAG_FILES = {
    # 教学用例里可以出现"格式示例"的 flag，但真实 flag 只能来自本地 state/secret（已忽略）
}

TEXT_EXT = {".md", ".py", ".json", ".jsonl", ".yml", ".yaml", ".txt", ".ps1", ".cmd",
            ".bat", ".sh", ".cfg", ".ini", ".toml", ".html", ".js", ".css", ".svg",
            ".csv", ".env", ""}
REQUIRED = [
    "README.md", "LICENSE", "CHANGELOG.md", "CONTRIBUTING.md", "SECURITY.md",
    ".gitignore", ".gitattributes", "requirements.txt",
    "range/README.md", "range/DESIGN-v3.md", "range/selftest.py", "range/audit_design.py",
    "range/prologue/README.md", "range/range_lib/assist.py", "sources/README.md",
]
ABS_PATH_RX = [
    (re.compile(r"[A-Za-z]:\\\\Users\\\\|C:\\\\Users\\\\", re.I), "Windows 用户目录"),
    (re.compile(r"[A-Za-z]:/Users/", re.I), "Windows 用户目录（正斜杠）"),
    (re.compile(r"E:\\\\Desktop\\\\|D:\\\\Desktop\\\\", re.I), "作者桌面路径"),
    (re.compile(r"E:\\\\Documents\\\\", re.I), "作者文档路径"),
    (re.compile(r"/(?:home|Users)/[A-Za-z0-9._-]+/"), "类 Unix 用户目录"),
]
# 这些文件里的 /home/... 是"被分析仓库"的路径证据，不是本机路径
ABS_PATH_SKIP = ("meta/research/", "site/", "repo-dossiers/", "evidence/")
FLAG_RX = re.compile(r"DSEC\{(?:l|p)\d\d-[0-9a-f]{6,}\}")
BIG = 20 * 1024 * 1024

problems: list[str] = []


def skip_path(rel: str) -> bool:
    parts = rel.replace("\\", "/").split("/")
    if any(p in SKIP_DIRS for p in parts):
        return True
    if any(rel.startswith(p) for p in SKIP_PREFIX):
        return True
    name = os.path.basename(rel)
    if name in SKIP_FILES:
        return True
    if rel.replace("\\", "/").endswith(SKIP_SUFFIX):
        return True
    # 靶场/实验的生成物料
    if "/fixtures/" in "/" + rel.replace("\\", "/") and "/range/" in "/" + rel.replace("\\", "/"):
        return True
    return False


def walk() -> list:
    out = []
    for base, dirs, files in os.walk(ROOT):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for name in files:
            full = os.path.join(base, name)
            rel = os.path.relpath(full, ROOT)
            if skip_path(rel):
                continue
            out.append(rel)
    return sorted(out)


def check_required():
    for rel in REQUIRED:
        if not os.path.exists(os.path.join(ROOT, rel)):
            problems.append(f"缺少必填文件：{rel}")


def check_text(files: list):
    for rel in files:
        full = os.path.join(ROOT, rel)
        ext = os.path.splitext(rel)[1].lower()
        if ext not in TEXT_EXT:
            continue
        try:
            raw = open(full, "rb").read()
        except OSError:
            continue
        if b"\x00" in raw[:4096]:
            continue
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            problems.append(f"文本文件不是 UTF-8：{rel}")
            continue
        for rx, why in ABS_PATH_RX:
            if why == "类 Unix 用户目录" and rel.replace("\\", "/").startswith(ABS_PATH_SKIP):
                continue
            m = rx.search(text)
            if m:
                problems.append(f"{rel}：含{why}（{m.group(0)[:40]!r}）")
                break
        if rel not in ALLOW_FLAG_FILES:
            m = FLAG_RX.search(text)
            if m:
                problems.append(f"{rel}：含真实 flag（{m.group(0)}）")


def check_size(files: list):
    total = 0
    for rel in files:
        size = os.path.getsize(os.path.join(ROOT, rel))
        total += size
        if size > BIG:
            problems.append(f"单文件超过 20 MB：{rel}（{size / 1024 / 1024:.1f} MB）")
    return total


def check_links(files: list):
    md = [f for f in files if f.endswith(".md") and f.count(os.sep) <= 2]
    for rel in md:
        text = open(os.path.join(ROOT, rel), encoding="utf-8").read()
        base = os.path.dirname(rel)
        for m in re.finditer(r"\]\(([^)\s]+)\)", text):
            target = m.group(1).split("#")[0].strip()
            if not target or target.startswith(("http://", "https://", "mailto:",
                                                "javascript:", "data:", "#")):
                continue
            if target.startswith("<"):
                continue
            path = os.path.normpath(os.path.join(ROOT, base, target))
            if not os.path.exists(path):
                problems.append(f"{rel}：链接指向不存在的路径 {target}")


def main(argv):
    files = walk()
    total = check_size(files)
    check_required()
    check_text(files)
    check_links(files)
    if "--list" in argv:
        for rel in files:
            print("  " + rel)
        print()
    print(f"[repo] 将上传 {len(files)} 个文件，合计 {total / 1024 / 1024:.2f} MB")
    if problems:
        print(f"[repo] ✗ {len(problems)} 个问题：")
        for p in problems[:60]:
            print("   - " + p)
        return 1
    print("[repo] ✓ 通过：无本机路径、无真实 flag、无超大文件、无该忽略的目录、链接可解析")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
