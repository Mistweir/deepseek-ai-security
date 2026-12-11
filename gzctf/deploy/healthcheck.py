#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""全量接口体检：模拟前端会打的每个接口，测时延、找卡住/报错。

覆盖：注册 → 建队 → 加入 → 逐题详情 → 起容器（前 4 题）→ 管理员接口。
输出：慢调用（>5s）与 5xx 清单；有则退出码 1。
"""
from __future__ import annotations

import json
import os
import random
import string
import sys
import time
import urllib.error
import urllib.request

sys.stdout.reconfigure(encoding="utf-8", errors="replace")
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

BASE = os.environ.get("DSEC_BASE", "http://127.0.0.1:8090").rstrip("/")
try:
    from _game import resolve_game
    GAME = resolve_game(BASE, "Dsec@Range2026") or 2
except Exception:
    GAME = 2

OP = urllib.request.build_opener(urllib.request.ProxyHandler({}))
COOKIE: dict[str, str] = {}
SLOW: list = []
ERRORS: list = []


def call(path, method="GET", obj=None, timeout=15):
    body = json.dumps(obj).encode() if obj is not None else None
    h = {"Content-Type": "application/json"} if obj is not None else {}
    if COOKIE:
        h["Cookie"] = "; ".join(f"{k}={v}" for k, v in COOKIE.items())
    req = urllib.request.Request(BASE + path, data=body, method=method, headers=h)
    t0 = time.time()
    try:
        with OP.open(req, timeout=timeout) as resp:
            for sc in resp.headers.get_all("Set-Cookie") or []:
                kv = sc.split(";")[0]
                if "=" in kv:
                    k, v = kv.split("=", 1)
                    COOKIE[k.strip()] = v.strip()
            data = resp.read().decode("utf-8", "replace")
            dt = time.time() - t0
            if dt > 5:
                SLOW.append((path, round(dt, 1), resp.status))
            try:
                return resp.status, json.loads(data), dt
            except Exception:
                return resp.status, data, dt
    except urllib.error.HTTPError as e:
        dt = time.time() - t0
        if dt > 5:
            SLOW.append((path, round(dt, 1), e.code))
        if e.code >= 500:
            ERRORS.append((path, e.code))
        return e.code, e.read().decode("utf-8", "replace")[:200], dt
    except Exception as exc:  # 超时/连接失败
        dt = time.time() - t0
        ERRORS.append((path, f"timeout/exc {exc}"))
        SLOW.append((path, round(dt, 1), "EXC"))
        return 0, str(exc), dt


def main() -> int:
    name = "chk" + "".join(random.choices(string.ascii_lowercase + string.digits, k=6))
    print(f"比赛 id = {GAME}")
    print("注册/登录:",
          call("/api/Account/Register", "POST",
               {"userName": name, "password": "Player@2026",
                "email": f"{name}@dsec.local"})[0],
          call("/api/Account/LogIn", "POST",
               {"userName": name, "password": "Player@2026"})[0])

    st, tb, _ = call("/api/Team", "POST", {"name": "C-" + name})
    team = tb.get("id") if isinstance(tb, dict) else None
    print("建队:", st, team)
    print("加入比赛:", call(f"/api/Game/{GAME}", "POST", {"teamId": team})[0])

    st, det, dt = call(f"/api/Game/{GAME}/Details")
    flat = [c for v in (det.get("challenges") or {}).values() for c in v] \
        if isinstance(det, dict) else []
    print(f"/api/Game/{GAME}/Details → {st} {dt:.2f}s，题目 {len(flat)} 道")

    print("\n--- 逐题详情 ---")
    bad = 0
    for ch in flat:
        cid = ch["id"]
        st, d, dt = call(f"/api/Game/{GAME}/Challenges/{cid}")
        if st != 200:
            bad += 1
        print(f"  #{cid:<3} {str(ch.get('title'))[:20]:<22} {st} {dt * 1000:6.0f}ms")
    print(f"  失败 {bad}/{len(flat)}")

    print("\n--- 容器创建（前 4 题）---")
    for ch in flat[:4]:
        cid = ch["id"]
        st, d, dt = call(f"/api/Game/{GAME}/Container/{cid}", "POST", {})
        print(f"  #{cid:<3} create {st} {dt * 1000:6.0f}ms {str(d)[:80]}")
        time.sleep(11)

    print("\n--- 管理员视角 ---")
    COOKIE.clear()
    call("/api/Account/LogIn", "POST", {"userName": "Admin", "password": "Dsec@Range2026"})
    for p in (f"/api/Edit/Games/{GAME}", f"/api/Edit/Games/{GAME}/Challenges",
              f"/api/Game/{GAME}/Scoreboard"):
        st, d, dt = call(p)
        print(f"  {p} → {st} {dt * 1000:6.0f}ms")

    print("\n=== 慢调用（>5s）===")
    for s in SLOW:
        print("  ", s)
    print("=== 错误（5xx/异常）===")
    for e in ERRORS:
        print("  ", e)
    bad_total = bad + len(SLOW) + len(ERRORS)
    print(f"\n{'✓ 接口全绿' if bad_total == 0 else f'✗ 有问题：详情失败 {bad}、慢 {len(SLOW)}、错误 {len(ERRORS)}'}")
    return 0 if bad_total == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
