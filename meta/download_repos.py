#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Download + extract every public deepseek-ai repository as a source zipball.

Layout:
  sources/_zips/<repo>.zip                (original archive, kept for provenance)
  sources/repos/<repo>/                   (extracted working tree)
  meta/download_manifest.json             (sha256, size, source URL, commit sha)
  meta/download_manifest.md               (human readable)
"""
import concurrent.futures as cf
import hashlib
import json
import os
import shutil
import time
import urllib.error
import urllib.request
import zipfile

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
META = os.path.join(BASE, "meta")
SRC = os.path.join(BASE, "sources")
ZIPS = os.path.join(SRC, "_zips")
REPOS = os.path.join(SRC, "repos")


def load_catalog():
    with open(os.path.join(META, "repos.json"), encoding="utf-8") as f:
        return json.load(f)


def fetch(url, dest, retries=4):
    last = None
    for attempt in range(retries):
        try:
            req = urllib.request.Request(
                url, headers={"User-Agent": "deepseek-ai-security-research/1.0"}
            )
            with urllib.request.urlopen(req, timeout=120) as r, open(dest, "wb") as out:
                shutil.copyfileobj(r, out, length=1 << 20)
            if os.path.getsize(dest) < 1024:
                raise RuntimeError("empty archive")
            return
        except Exception as e:  # noqa: BLE001
            last = e
            time.sleep(5 + attempt * 10)
    raise last


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def strip_one(root):
    """zipball contains a single top directory deepseek-ai-<repo>-<sha>/."""
    entries = [e for e in os.listdir(root) if not e.startswith("__MACOSX")]
    if len(entries) == 1 and os.path.isdir(os.path.join(root, entries[0])):
        return entries[0]
    return None


def one(repo):
    name = repo["name"]
    branch = repo["default_branch"]
    candidates = [
        f"https://codeload.github.com/deepseek-ai/{name}/zip/refs/heads/{branch}",
        f"https://github.com/deepseek-ai/{name}/archive/refs/heads/{branch}.zip",
        f"https://codeload.github.com/deepseek-ai/{name}/legacy.zip/refs/heads/{branch}",
    ]
    zpath = os.path.join(ZIPS, name + ".zip")
    out = {
        "name": name,
        "url": candidates[0],
        "branch": branch,
        "zip": os.path.relpath(zpath, BASE),
        "ok": False,
    }
    try:
        if not os.path.exists(zpath) or os.path.getsize(zpath) < 1024:
            err = None
            for url in candidates:
                try:
                    fetch(url, zpath)
                    out["url"] = url
                    err = None
                    break
                except Exception as e:  # noqa: BLE001
                    err = e
                    time.sleep(3)
            if err is not None:
                raise err
        out["zip_bytes"] = os.path.getsize(zpath)
        out["sha256"] = sha256(zpath)
        with zipfile.ZipFile(zpath) as z:
            top = z.namelist()[0].split("/")[0]
        out["commit"] = top.rsplit("-", 1)[-1]
        target = os.path.join(REPOS, name)
        if not (os.path.isdir(target) and os.listdir(target)):
            if os.path.isdir(target):
                shutil.rmtree(target)
            tmp = os.path.join(REPOS, "__tmp_" + name)
            if os.path.isdir(tmp):
                shutil.rmtree(tmp)
            os.makedirs(tmp, exist_ok=True)
            with zipfile.ZipFile(zpath) as z:
                z.extractall(tmp)
            inner = strip_one(tmp)
            if inner:
                os.rename(os.path.join(tmp, inner), target)
                shutil.rmtree(tmp, ignore_errors=True)
            else:
                os.rename(tmp, target)
        files = 0
        bytes_ = 0
        for dp, _dn, fn in os.walk(target):
            for f in fn:
                files += 1
                try:
                    bytes_ += os.path.getsize(os.path.join(dp, f))
                except OSError:
                    pass
        out.update(ok=True, files=files, extracted_bytes=bytes_)
    except Exception as e:  # noqa: BLE001
        out["error"] = repr(e)
    return out


def main():
    os.makedirs(ZIPS, exist_ok=True)
    os.makedirs(REPOS, exist_ok=True)
    repos = load_catalog()
    results = []
    with cf.ThreadPoolExecutor(max_workers=1) as ex:
        futs = {ex.submit(one, r): r["name"] for r in repos}
        for fut in cf.as_completed(futs):
            res = fut.result()
            results.append(res)
            status = "OK " if res.get("ok") else "ERR"
            print(f"[{status}] {res['name']:44s} {res.get('zip_bytes', 0)/1048576:7.2f} MB"
                  f" files={res.get('files', '?')} {res.get('error', '')}", flush=True)
    results.sort(key=lambda x: x["name"].lower())
    with open(os.path.join(META, "download_manifest.json"), "w", encoding="utf-8") as f:
        json.dump(results, f, ensure_ascii=False, indent=1)

    ok = [r for r in results if r.get("ok")]
    total = sum(r.get("extracted_bytes", 0) for r in ok)
    lines = [
        "# 源码获取清单（download manifest）",
        "",
        f"- 成功：**{len(ok)}/{len(results)}** 个仓库",
        f"- 源码解压后合计：**{total/1048576:.1f} MB**，文件数 **{sum(r.get('files',0) for r in ok)}**",
        "- 每个仓库的 `commit` 为 zipball 顶层目录后缀（GitHub 生成的 commit 短 SHA），可作为证据版本锚点。",
        "- 校验：`sha256` 为下载归档的哈希，可复现。",
        "",
        "| 仓库 | 分支 | commit | 文件数 | 解压MB | SHA256(前16) |",
        "|------|------|--------|--------|--------|--------------|",
    ]
    for r in ok:
        lines.append(
            f"| {r['name']} | {r['branch']} | `{r.get('commit','')}` | {r.get('files',0)} | "
            f"{r.get('extracted_bytes',0)/1048576:.1f} | `{r.get('sha256','')[:16]}` |"
        )
    fails = [r for r in results if not r.get("ok")]
    if fails:
        lines += ["", "## 失败", ""]
        for r in fails:
            lines.append(f"- {r['name']}: {r.get('error')}")
    with open(os.path.join(META, "download_manifest.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    print(f"DONE ok={len(ok)}/{len(results)} extracted={total/1048576:.1f} MB")


if __name__ == "__main__":
    main()
