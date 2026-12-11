#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""补齐缺失仓库：每个仓库一个子进程 + 硬超时，避免单连接挂死拖垮整体。"""
import json
import os
import subprocess
import sys

try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:  # noqa: BLE001
    pass

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
META = os.path.join(BASE, "meta")
REPOS = os.path.join(BASE, "sources", "repos")
PY = sys.executable


def main():
    catalog = json.load(open(os.path.join(META, "repos.json"), encoding="utf-8"))
    only = set(sys.argv[1:])
    had = set(os.listdir(REPOS)) if os.path.isdir(REPOS) else set()
    todo = [r for r in catalog if (not only or r["name"] in only)
            and not (r["name"] in had and os.path.isdir(os.path.join(REPOS, r["name"]))
                     and any(os.scandir(os.path.join(REPOS, r["name"]))))]
    print(f"待补齐 {len(todo)}", flush=True)
    for repo in todo:
        name, branch = repo["name"], repo["default_branch"]
        ok = False
        for attempt in range(1, 5):
            print(f"[{name}] attempt {attempt}", flush=True)
            try:
                p = subprocess.run([PY, os.path.join(META, "dl_one.py"), name, branch],
                                   capture_output=True, text=True, timeout=300,
                                   encoding="utf-8", errors="replace")
                print((p.stdout or "").strip()[-500:], flush=True)
                if p.returncode == 0:
                    ok = True
                    break
            except subprocess.TimeoutExpired:
                print(f"[{name}] TIMEOUT 300s", flush=True)
        print(("OK " if ok else "FAIL ") + name, flush=True)
    done = [r["name"] for r in catalog if r["name"] in os.listdir(REPOS)]
    print(f"完成 {len(done)}/{len(catalog)}", flush=True)


if __name__ == "__main__":
    main()
