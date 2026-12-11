#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""一条命令跑完所有自检（用户不必再来回反馈）。

覆盖：
  1. 服务存活：GZCTF / 假 dockerd / wsrx 桩
  2. API 健康：全部题目详情时延、容器创建
  3. 容器形态：无附件、无明文 flag、做对才给 flag
  4. 工作台：分析型关卡的操作可用、输出不含 flag
  5. 平台闭环：注册→建队→起容器→打靶→提交→计分板
  6. 浏览器 UI：真浏览器点题不卡、弹窗渲染、无 4xx/5xx、wsrx 无报错
  7. 交付完整性：meta/verify_all.py

用法：
  python gzctf/deploy/selfcheck.py            # 全跑
  python gzctf/deploy/selfcheck.py --no-ui    # 跳过浏览器（没装 puppeteer-core 时）
  python gzctf/deploy/selfcheck.py --base http://127.0.0.1:8090 --game 2
"""
from __future__ import annotations

import argparse
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
GZ = os.path.dirname(HERE)
PROJECT = os.path.dirname(GZ)
sys.stdout.reconfigure(encoding="utf-8", errors="replace")
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))

RESULTS: list[tuple[str, bool, str]] = []


def record(name: str, ok: bool, detail: str = "") -> None:
    RESULTS.append((name, ok, detail))
    print(f"  {'✓' if ok else '✗'} {name}" + (f"  — {detail}" if detail else ""))


def probe(url: str, timeout: float = 5) -> int:
    try:
        with OPENER.open(urllib.request.Request(url), timeout=timeout) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code
    except Exception:
        return 0


def run(name: str, argv: list, cwd: str | None = None, timeout: int = 1800) -> bool:
    print(f"\n=== {name} ===")
    t0 = time.time()
    proc = subprocess.run(argv, cwd=cwd or PROJECT, capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=timeout)
    out = (proc.stdout or "") + (proc.stderr or "")
    tail = [ln for ln in out.strip().splitlines() if ln.strip()][-6:]
    print("\n".join("   " + ln for ln in tail))
    ok = proc.returncode == 0
    record(name, ok, f"{time.time() - t0:.1f}s")
    return ok


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="http://127.0.0.1:8090")
    ap.add_argument("--game", type=int, default=0,
                    help="0=自动探测当前 DSEC 比赛")
    ap.add_argument("--no-ui", action="store_true")
    ap.add_argument("--no-e2e", action="store_true")
    a = ap.parse_args()
    py = sys.executable
    if not a.game:
        try:
            sys.path.insert(0, HERE)
            from _game import resolve_game
            a.game = resolve_game(a.base, "Dsec@Range2026") or 2
        except Exception:
            a.game = 2
    print(f"比赛 id = {a.game}")

    print("=== 1. 服务存活 ===")
    record("GZCTF /api/info", probe(a.base + "/api/info") == 200)
    record("假 dockerd /_ping", probe("http://127.0.0.1:2375/_ping") == 200)
    if probe("http://127.0.0.1:3307/version") != 200:
        print("     wsrx 桩没在跑，尝试自动拉起（缺它前端点题会一直转圈）…")
        subprocess.Popen([sys.executable, os.path.join(HERE, "wsrx_stub.py"), "--port", "3307"],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         creationflags=0x08000000 if os.name == "nt" else 0)
        time.sleep(2)
    record("wsrx 桩 /version", probe("http://127.0.0.1:3307/version") == 200,
           "缺它会导前端 wsrx 报错、点题卡在骨架屏")

    print("\n=== 2. API 健康（逐题详情 + 起容器）===")
    run("API 健康检查", [py, "-X", "utf8", os.path.join(HERE, "healthcheck.py")])

    print("\n=== 3. 容器形态 ===")
    run("容器行为自检", [py, "-X", "utf8", os.path.join(GZ, "container", "selftest_containers.py")])

    print("\n=== 4. 工作台 ===")
    run("工作台自检", [py, "-X", "utf8", os.path.join(GZ, "container", "selftest_bench.py")])

    if not a.no_e2e:
        print("\n=== 5. 平台闭环 ===")
        run("平台端到端", [py, "-X", "utf8", os.path.join(HERE, "e2e_test.py"),
                       "--base", a.base, "--game", str(a.game)])

    if not a.no_ui:
        print("\n=== 6. 浏览器 UI ===")
        node = subprocess.run(["node", "--version"], capture_output=True, text=True)
        if node.returncode != 0:
            record("浏览器 UI 自检", False, "未安装 node，跳过")
        else:
            env = dict(os.environ, DSEC_BASE=a.base, DSEC_GAME=str(a.game))
            proc = subprocess.run(["node", os.path.join(HERE, "ui_all.js")], cwd=GZ,
                                  capture_output=True, text=True, encoding="utf-8",
                                  errors="replace", env=env, timeout=600)
            out = (proc.stdout or "") + (proc.stderr or "")
            tail = [ln for ln in out.strip().splitlines() if ln.strip()][-8:]
            print("\n".join("   " + ln for ln in tail))
            record("浏览器 UI 自检（逐题点击 20/20）", proc.returncode == 0)

    print("\n=== 6.5 靶标导航连通性 ===")
    run("导航连通性（每个导航项必须 200 + HTML）",
        [py, "-X", "utf8", os.path.join(HERE, "ui_navcheck.py")])

    print("\n=== 6.8 学生视角演练（每关按步骤走一遍）===")
    run("学生演练（任务书/物料/做题台/提交反馈）",
        [py, "-X", "utf8", os.path.join(HERE, "playthrough.py")])

    print("\n=== 7. 交付完整性 ===")
    run("meta/verify_all.py", [py, "-X", "utf8", os.path.join(PROJECT, "meta", "verify_all.py")])

    print("\n" + "=" * 56)
    failed = [r for r in RESULTS if not r[1]]
    for name, ok, detail in RESULTS:
        print(f"  {'✓' if ok else '✗'} {name}" + (f"  ({detail})" if detail else ""))
    print("=" * 56)
    if failed:
        print(f"✗ {len(failed)} 项未通过")
        return 1
    print("✓ 全部通过")
    return 0


if __name__ == "__main__":
    sys.exit(main())
