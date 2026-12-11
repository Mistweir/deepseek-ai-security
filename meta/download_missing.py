#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""补齐缺失仓库：逐仓库下载 → 校验 zip → 解压；失败自动重试（应对连接截断）。"""
import json
import os
import shutil
import sys
import time
import urllib.request
import zipfile

try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:  # noqa: BLE001
    pass

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
META = os.path.join(BASE, "meta")
SRC = os.path.join(BASE, "sources")
ZIPS = os.path.join(SRC, "_zips")
REPOS = os.path.join(SRC, "repos")


def valid_zip(path):
    if not os.path.exists(path) or os.path.getsize(path) < 1024:
        return False
    try:
        with zipfile.ZipFile(path) as z:
            bad = z.testzip()
            return bad is None and len(z.namelist()) > 0
    except Exception:  # noqa: BLE001
        return False


def download(url, dest):
    tmp = dest + ".part"
    req = urllib.request.Request(url, headers={"User-Agent": "deepseek-ai-security-research/1.0"})
    with urllib.request.urlopen(req, timeout=90) as r, open(tmp, "wb") as f:
        total = 0
        while True:
            chunk = r.read(1 << 18)
            if not chunk:
                break
            f.write(chunk)
            total += len(chunk)
    os.replace(tmp, dest)
    return total


def extract(name, zpath):
    target = os.path.join(REPOS, name)
    if os.path.isdir(target) and any(os.scandir(target)):
        return
    tmp = os.path.join(REPOS, "__tmp_" + name)
    if os.path.isdir(tmp):
        shutil.rmtree(tmp)
    os.makedirs(tmp, exist_ok=True)
    with zipfile.ZipFile(zpath) as z:
        z.extractall(tmp)
    entries = [e for e in os.listdir(tmp) if e != "__MACOSX"]
    if len(entries) == 1 and os.path.isdir(os.path.join(tmp, entries[0])):
        os.rename(os.path.join(tmp, entries[0]), target)
        shutil.rmtree(tmp, ignore_errors=True)
    elif not entries:
        os.rename(tmp, target)  # 空仓库：保留空目录
    else:
        os.rename(tmp, target)


def main():
    catalog = json.load(open(os.path.join(META, "repos.json"), encoding="utf-8"))
    os.makedirs(ZIPS, exist_ok=True)
    os.makedirs(REPOS, exist_ok=True)
    for e in os.listdir(REPOS):
        if e.startswith("__tmp_"):
            shutil.rmtree(os.path.join(REPOS, e), ignore_errors=True)
    todo = [r for r in catalog if not (os.path.isdir(os.path.join(REPOS, r["name"]))
                                       and any(os.scandir(os.path.join(REPOS, r["name"]))))]
    print(f"待补齐 {len(todo)} 个仓库", flush=True)
    for repo in todo:
        name, branch = repo["name"], repo["default_branch"]
        zpath = os.path.join(ZIPS, name + ".zip")
        urls = [
            f"https://codeload.github.com/deepseek-ai/{name}/zip/refs/heads/{branch}",
            f"https://github.com/deepseek-ai/{name}/archive/refs/heads/{branch}.zip",
        ]
        ok = False
        for attempt in range(1, 7):
            for url in urls:
                try:
                    if not valid_zip(zpath):
                        if os.path.exists(zpath):
                            os.remove(zpath)
                        t = time.time()
                        n = download(url, zpath)
                        print(f"  [{name}] try{attempt} {n/1048576:.1f}MB {time.time()-t:.1f}s", flush=True)
                    if valid_zip(zpath):
                        extract(name, zpath)
                        ok = True
                        break
                except Exception as e:  # noqa: BLE001
                    print(f"  [{name}] try{attempt} ERR {e!r}", flush=True)
                time.sleep(3)
            if ok:
                break
            time.sleep(8)
        if ok:
            print(f"[OK] {name}", flush=True)
        else:
            print(f"[FAIL] {name}", flush=True)
    done = [r["name"] for r in catalog if r["name"] in os.listdir(REPOS)]
    print(f"完成：{len(done)}/{len(catalog)}", flush=True)


if __name__ == "__main__":
    main()
