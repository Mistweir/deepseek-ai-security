#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""清理 GZCTF 的容器实例/容器记录（假 dockerd 重启后常需要）。

用途：点了「启动容器」报 500、或提示"参与对象为空"、或假 dockerd 重启后
旧容器 id 不存在导致 inspect 404 —— 清掉这些记录再点一次即可。

用法：
  python gzctf/deploy/clear_instances.py [--db-port 5433] [--db gzctf]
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


def q(port: str, db: str, sql: str):
    r = subprocess.run([PSQL, "-h", "127.0.0.1", "-p", port, "-U", "postgres",
                        "-d", db, "-tAc", sql],
                       capture_output=True, text=True, encoding="utf-8", errors="replace")
    return r.returncode, (r.stdout or r.stderr).strip()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--db-port", default="5433")
    ap.add_argument("--db", default="gzctf")
    args = ap.parse_args()
    if not os.path.exists(PSQL):
        print(f"✗ 找不到 psql：{PSQL}")
        return 2

    code, before = q(args.db_port, args.db,
                     'select (select count(*) from "Containers"), '
                     '(select count(*) from "GameInstances");')
    if code != 0:
        print(f"✗ 查库失败：{before}")
        return 1
    print(f"清理前 Containers|GameInstances = {before}")

    code, out = q(args.db_port, args.db,
                  'delete from "GameInstances"; delete from "Containers";')
    print(("✓ " if code == 0 else "✗ ") + out.replace("\n", " "))

    code, after = q(args.db_port, args.db,
                    'select (select count(*) from "Containers"), '
                    '(select count(*) from "GameInstances");')
    print(f"清理后 Containers|GameInstances = {after}")
    print("提示：现在回平台重新点「启动容器」即可。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
