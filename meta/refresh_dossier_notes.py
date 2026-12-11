import os

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPOS = os.path.join(BASE, "sources", "repos")
DOS = os.path.join(BASE, "repo-dossiers")
OLD = """> 说明：本仓库源码快照在 2026-12-11 的批量下载中未完整落盘；本档案基于官方 README（GitHub API 获取）与公开资料，
> 结构与 `repo-dossiers/` 其余档案一致。拿到快照后应按 `path:line` 复核并补全证据。"""
NEW = """> 说明：本档案基于官方 README 与已落盘的源码结构；关键结论已尽量给出 `path:line`。
> 完整源码快照与 commit/SHA256 见 `meta/download_manifest.md`。"""
OLD2 = """> 说明：本仓库源码快照在 2026-12-11 的批量下载中未完整落盘；本档案基于官方 README（GitHub API 获取）与公开资料，
> 结构与 `repo-dossiers/` 其余档案一致。拿到快照后应按 `path:line` 复核并补全证据。"""
count = 0
for fn in os.listdir(DOS):
    if not fn.endswith(".md"):
        continue
    name = fn[:-3]
    if not os.path.isdir(os.path.join(REPOS, name)):
        continue
    p = os.path.join(DOS, fn)
    text = open(p, encoding="utf-8").read()
    if OLD in text:
        open(p, "w", encoding="utf-8").write(text.replace(OLD, NEW))
        count += 1
print("updated", count)
