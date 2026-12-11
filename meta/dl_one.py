#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""下载并解压单个仓库（由 dl_all.py 以子进程 + 硬超时调用）。"""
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
ZIPS = os.path.join(BASE, "sources", "_zips")
REPOS = os.path.join(BASE, "sources", "repos")


def valid_zip(path):
    if not os.path.exists(path) or os.path.getsize(path) < 1024:
        return False
    try:
        with zipfile.ZipFile(path) as z:
            return z.testzip() is None and len(z.namelist()) > 0
    except Exception:  # noqa: BLE001
        return False


def download(url, dest):
    tmp = dest + ".part"
    req = urllib.request.Request(url, headers={"User-Agent": "deepseek-ai-security-research/1.0"})
    with urllib.request.urlopen(req, timeout=45) as r, open(tmp, "wb") as f:
        while True:
            chunk = r.read(1 << 18)
            if not chunk:
                break
            f.write(chunk)
    os.replace(tmp, dest)
    return os.path.getsize(dest)


def extract(name, zpath):
    target = os.path.join(REPOS, name)
    if os.path.isdir(target) and any(os.scandir(target)):
        return
    # 解压到工作区内的短路径（_t），避免 Windows 260 字符限制；完成后整体 rename
    tmp_root = os.path.join(os.path.dirname(BASE), "_t")
    os.makedirs(tmp_root, exist_ok=True)
    tmp = os.path.join(tmp_root, name)
    if os.path.isdir(tmp):
        shutil.rmtree(tmp, ignore_errors=True)
    os.makedirs(tmp, exist_ok=True)
    with zipfile.ZipFile(zpath) as z:
        z.extractall(tmp)
    entries = [e for e in os.listdir(tmp) if e != "__MACOSX"]
    if os.path.isdir(target):
        shutil.rmtree(target, ignore_errors=True)
    if len(entries) == 1 and os.path.isdir(os.path.join(tmp, entries[0])):
        os.rename(os.path.join(tmp, entries[0]), target)
        shutil.rmtree(tmp, ignore_errors=True)
    else:
        os.rename(tmp, target)


def main():
    name, branch = sys.argv[1], sys.argv[2]
    os.makedirs(ZIPS, exist_ok=True)
    os.makedirs(REPOS, exist_ok=True)
    zpath = os.path.join(ZIPS, name + ".zip")
    for e in os.listdir(REPOS):
        if e == "__tmp_" + name:
            shutil.rmtree(os.path.join(REPOS, e), ignore_errors=True)
    urls = [
        f"https://codeload.github.com/deepseek-ai/{name}/zip/refs/heads/{branch}",
        f"https://api.github.com/repos/deepseek-ai/{name}/zipball/{branch}",
        f"https://github.com/deepseek-ai/{name}/archive/refs/heads/{branch}.zip",
    ]
    last = None
    for attempt in range(1, 4):
        for url in urls:
            try:
                if not valid_zip(zpath):
                    if os.path.exists(zpath):
                        os.remove(zpath)
                    t = time.time()
                    n = download(url, zpath)
                    print(f"downloaded {n/1048576:.2f}MB in {time.time()-t:.1f}s", flush=True)
                if valid_zip(zpath):
                    extract(name, zpath)
                    print("OK", flush=True)
                    return 0
            except Exception as e:  # noqa: BLE001
                last = e
                print(f"attempt{attempt} err {e!r}", flush=True)
                time.sleep(2)
    print(f"FAIL {last!r}", flush=True)
    return 1


if __name__ == "__main__":
    sys.exit(main())
