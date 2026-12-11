#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""重置比赛参与状态（修复"题目未找到或动态附件分配失败"）。

为什么会坏
----------
GZCTF 的题目详情依赖 GameInstances 里的实例行（"队伍×题目"一行）。手工删过 GameInstances
之后，老队伍的实例行永久缺失 → `GetChallenge` 查不到实例 → 404
「题目未找到或动态附件分配失败」；而**新注册账号**加入比赛时会重新生成实例，所以只有老账号打不开。

⚠️ 千万别用 `TRUNCATE ... CASCADE`：
   CASCADE 会连带清空**被这些表引用的父表**（GameInstances → GameChallenges），
   结果比赛里一道题都不剩，页面全 404。本脚本改用**按依赖顺序 DELETE**，并且保留
   GameChallenges / FlagContexts / Games。

用法：
  python gzctf/deploy/reset_game.py            # 清理参与数据
  python gzctf/deploy/reset_game.py --dry-run  # 只看数量
"""
from __future__ import annotations

import argparse
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
GZ = os.path.dirname(HERE)
sys.stdout.reconfigure(encoding="utf-8", errors="replace")
PSQL = os.path.join(GZ, "_deps", "pg", "pgsql", "bin",
                    "psql.exe" if os.name == "nt" else "psql")

# 子表 → 父表，顺序不能反
CLEAR = ["Containers", "Submissions", "FirstSolves", "GameEvents",
         "GameInstances", "Participations"]
# 这些是"题库本身"，绝不能动
KEEP = ["Games", "GameChallenges", "FlagContexts", "Teams", "AspNetUsers"]


def q(port: str, db: str, sql: str):
    r = subprocess.run([PSQL, "-h", "127.0.0.1", "-p", port, "-U", "postgres",
                        "-d", db, "-tAc", sql], capture_output=True, text=True,
                       encoding="utf-8", errors="replace")
    return r.returncode, (r.stdout or r.stderr).strip()


def counts(port: str, db: str, tables: list[str]) -> str:
    sql = "select " + ", ".join(f'(select count(*) from "{t}")' for t in tables) + ";"
    code, out = q(port, db, sql)
    return out if code == 0 else f"ERR {out}"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--db-port", default="5433")
    ap.add_argument("--db", default="gzctf")
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()
    if not os.path.exists(PSQL):
        print(f"✗ 找不到 psql：{PSQL}")
        return 2

    print("清理前 " + " | ".join(
        f"{t}={v}" for t, v in zip(CLEAR, counts(a.db_port, a.db, CLEAR).split("|"))))
    print("保留   " + " | ".join(
        f"{t}={v}" for t, v in zip(KEEP, counts(a.db_port, a.db, KEEP).split("|"))))
    if a.dry_run:
        print("（dry-run，未修改）")
        return 0

    for t in CLEAR:
        code, out = q(a.db_port, a.db, f'DELETE FROM "{t}";')
        print(("  ✓ " if code == 0 else "  ✗ ") + f"{t}: {out}")

    print("清理后 " + " | ".join(
        f"{t}={v}" for t, v in zip(CLEAR, counts(a.db_port, a.db, CLEAR).split("|"))))
    keep_after = counts(a.db_port, a.db, KEEP)
    print("保留   " + " | ".join(f"{t}={v}" for t, v in zip(KEEP, keep_after.split("|"))))

    # 硬校验：题库不能被清掉
    gc = int(keep_after.split("|")[KEEP.index("GameChallenges")] or 0)
    if gc == 0:
        print("✗ 严重：GameChallenges 归零了！请立即用 import_pack.py 重新导入题库。")
        return 1
    print()
    print("下一步：刷新网页 → 比赛页点「进入比赛」重新报名（自动生成实例），再点题目即可。")
    print("说明：比分/动态已清空；比赛、题目、账号、队伍全部保留。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
