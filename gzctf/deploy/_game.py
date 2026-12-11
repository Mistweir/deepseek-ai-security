#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""GZCTF 帮手：自动找到当前 DSEC 比赛 id（应对反复导入导致的 id 变化）。

被 e2e_test / healthcheck / ui_all / test_repair 共用：
    from _game import resolve_game
    game = resolve_game("http://127.0.0.1:8090", password="...")
"""
from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request

sys.stdout.reconfigure(encoding="utf-8", errors="replace")


def _op():
    return urllib.request.build_opener(urllib.request.ProxyHandler({}))


def pick_game(base: str = "http://127.0.0.1:8090") -> int:
    """公开列表里标题含 DSEC 的、题目数最多的那场。"""
    url = base.rstrip("/") + "/api/Game?count=50"
    try:
        with _op().open(url, timeout=15) as r:
            data = json.loads(r.read().decode("utf-8", "replace"))
    except Exception:
        return 0
    games = data.get("data") if isinstance(data, dict) else data
    if not games:
        return 0
    cand = [g for g in games if "DSEC" in str(g.get("title", ""))]
    cand = cand or games
    cand.sort(key=lambda g: (g.get("challengeCount") or 0, g.get("id") or 0), reverse=True)
    return int(cand[0].get("id") or 0)


def resolve_game(base: str = "http://127.0.0.1:8090", password: str = "",
                 fallback: int = 0) -> int:
    """先用公开接口猜；再用管理员接口确认哪场有题（题目数 > 0）。"""
    gid = pick_game(base)
    if not gid:
        return fallback
    if not password:
        return gid
    jar = {}

    def call(path, method="GET", obj=None):
        body = json.dumps(obj).encode() if obj is not None else None
        h = {"Content-Type": "application/json"} if obj is not None else {}
        if jar:
            h["Cookie"] = "; ".join(f"{k}={v}" for k, v in jar.items())
        req = urllib.request.Request(base.rstrip("/") + path, data=body, method=method, headers=h)
        try:
            with _op().open(req, timeout=20) as r:
                for sc in r.headers.get_all("Set-Cookie") or []:
                    kv = sc.split(";")[0]
                    if "=" in kv:
                        k, v = kv.split("=", 1)
                        jar[k.strip()] = v.strip()
                txt = r.read().decode("utf-8", "replace")
                try:
                    return r.status, json.loads(txt)
                except Exception:
                    return r.status, txt
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode("utf-8", "replace")[:200]

    st, _ = call("/api/Account/LogIn", "POST", {"userName": "Admin", "password": password})
    if st != 200:
        return gid
    best, best_n = gid, -1
    for g in range(1, 40):
        st, chs = call(f"/api/Edit/Games/{g}/Challenges")
        if st == 200 and isinstance(chs, list) and len(chs) > best_n:
            best, best_n = g, len(chs)
    return best if best_n > 0 else gid


if __name__ == "__main__":
    pw = sys.argv[1] if len(sys.argv) > 1 else "Dsec@Range2026"
    g = resolve_game(password=pw)
    print(f"当前 DSEC 比赛 id = {g}")
