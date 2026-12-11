#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""回归测试：模拟"删光 GameInstances"这类事故，验证 reset_game 能修复。

流程：
  1. 新账号 A 建队加入 → 抽查题目详情（应全 200）
  2. 备份并清空 GameInstances/Containers（复现事故）→ A 详情应变 404
  3. 跑 reset_game.py → A 需要重新"进入比赛"→ 重新加入 → 详情恢复 200
"""
from __future__ import annotations

import json
import os
import random
import string
import subprocess
import sys
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
GZ = os.path.dirname(HERE)
sys.stdout.reconfigure(encoding="utf-8", errors="replace")
OP = urllib.request.build_opener(urllib.request.ProxyHandler({}))
BASE = os.environ.get("DSEC_BASE", "http://127.0.0.1:8090")
try:
    sys.path.insert(0, HERE)
    from _game import resolve_game
    GAME = int(os.environ.get("DSEC_GAME") or 0) or (resolve_game(BASE, "Dsec@Range2026") or 2)
except Exception:
    GAME = int(os.environ.get("DSEC_GAME", "2"))
PSQL = os.path.join(GZ, "_deps", "pg", "pgsql", "bin",
                    "psql.exe" if os.name == "nt" else "psql")
PROBLEMS = []


def ok(cond, label):
    print(f"  {'✓' if cond else '✗'} {label}")
    if not cond:
        PROBLEMS.append(label)


def sql(stmt):
    r = subprocess.run([PSQL, "-h", "127.0.0.1", "-p", "5433", "-U", "postgres",
                        "-d", "gzctf", "-tAc", stmt], capture_output=True, text=True,
                       encoding="utf-8", errors="replace")
    return (r.stdout or r.stderr).strip()


class Client:
    def __init__(self, user, pwd):
        self.user, self.pwd, self.jar = user, pwd, {}

    def __call__(self, path, method="GET", obj=None):
        body = json.dumps(obj).encode() if obj is not None else None
        h = {"Content-Type": "application/json"} if obj is not None else {}
        if self.jar:
            h["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.jar.items())
        req = urllib.request.Request(BASE + path, data=body, method=method, headers=h)
        try:
            with OP.open(req, timeout=45) as r:
                for sc in r.headers.get_all("Set-Cookie") or []:
                    kv = sc.split(";")[0]
                    if "=" in kv:
                        k, v = kv.split("=", 1)
                        self.jar[k.strip()] = v.strip()
                txt = r.read().decode("utf-8", "replace")
                try:
                    return r.status, json.loads(txt)
                except Exception:
                    return r.status, txt
        except urllib.error.HTTPError as e:
            txt = e.read().decode("utf-8", "replace")
            try:
                return e.code, json.loads(txt)
            except Exception:
                return e.code, txt

    def register(self):
        return self("/api/Account/Register", "POST",
                    {"userName": self.user, "password": self.pwd,
                     "email": f"{self.user}@dsec.local"})[0]

    def login(self):
        return self("/api/Account/LogIn", "POST",
                    {"userName": self.user, "password": self.pwd})[0]

    def join(self):
        st, tb = self("/api/Team", "POST", {"name": "T-" + self.user})
        team = tb.get("id") if isinstance(tb, dict) else None
        if not team:
            st, prof = self("/api/Account/Profile")
            team = None
        st2, _ = self(f"/api/Game/{GAME}", "POST", {"teamId": team})
        return st2

    def sample(self, n=5):
        st, det = self(f"/api/Game/{GAME}/Details")
        if st != 200:
            return None, st
        flat = [c for v in (det.get("challenges") or {}).values() for c in v]
        fails = 0
        for ch in flat[:n]:
            st2, _ = self(f"/api/Game/{GAME}/Challenges/{ch['id']}")
            if st2 != 200:
                fails += 1
        return fails, len(flat)


def main():
    name = "t" + "".join(random.choices(string.ascii_lowercase + string.digits, k=6))
    c = Client(name, "Player@2026")
    print(f"[1] 新账号 {name} 注册/加入")
    ok(c.register() == 200, "注册")
    ok(c.login() == 200, "登录")
    ok(c.join() == 200, "加入比赛")
    fails, total = c.sample()
    ok(fails == 0, f"加入后抽查 5 题全部可打开（题目 {total} 道，失败 {fails}）")

    print("[2] 复现事故：清空 GameInstances / Containers")
    print("   ", sql('delete from "Containers"; delete from "GameInstances";'))
    c2 = Client(name, "Player@2026")
    c2.login()
    fails2, _ = c2.sample()
    ok(fails2 == 5, f"实例被删后抽查 5 题全部失败（失败 {fails2}，与用户现象一致）")

    print("[3] 修复：reset_game.py → 重新加入")
    r = subprocess.run([sys.executable, "-X", "utf8", os.path.join(HERE, "reset_game.py")],
                       capture_output=True, text=True, encoding="utf-8", errors="replace")
    ok(r.returncode == 0, "reset_game 执行成功")
    c3 = Client(name, "Player@2026")
    c3.login()
    st, _ = c3(f"/api/Game/{GAME}/Details")
    ok(st == 400, f"重置后详情返回 400（需重新加入），实际 {st}")
    joined = c3.join()
    ok(joined == 200, f"重新加入比赛 HTTP {joined}")
    fails3, total3 = c3.sample()
    ok(fails3 == 0, f"重新加入后抽查 5 题全部可打开（失败 {fails3}）")

    print()
    if PROBLEMS:
        print(f"✗ {len(PROBLEMS)} 项未通过")
        return 1
    print("✓ 事故复现与修复流程验证通过（reset_game 能救回被删实例的比赛）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
