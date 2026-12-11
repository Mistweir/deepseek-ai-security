#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""对一台"已经跑起来"的 GZCTF 做部署体检：可达性、版本、静态资源、题目可见性。

用法：
  python check_deploy.py --base http://127.0.0.1:8080 [--token <管理员令牌>]

说明：
  - 不需要 Docker；只要目标 GZCTF 能从本机访问即可；
  - 未提供 token 时只做匿名检查（首页/API 可达、SPA 资源、鉴权是否生效）；
  - 提供 token 时会拉取比赛与题目列表，确认导入是否成功。
"""
from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.request

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

UA = "dsec-deploy-check/1.0"


def req(base: str, path: str, token: str | None = None, timeout: float = 10.0):
    url = base.rstrip("/") + path
    headers = {"User-Agent": UA, "Accept": "application/json, text/html"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    r = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(r, timeout=timeout) as resp:
            body = resp.read(200_000).decode("utf-8", "replace")
            return resp.status, resp.headers.get("Content-Type", ""), body
    except urllib.error.HTTPError as exc:
        return exc.code, exc.headers.get("Content-Type", ""), exc.read(50_000).decode("utf-8", "replace")
    except Exception as exc:  # noqa: BLE001
        return 0, "", f"{type(exc).__name__}: {exc}"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="http://127.0.0.1:8080")
    ap.add_argument("--token", default=None)
    args = ap.parse_args()
    base = args.base
    problems = []

    print(f"目标：{base}")
    st, ct, body = req(base, "/")
    ok_home = st == 200 and ("GZCTF" in body or "<div id=\"app\"" in body or "<html" in body.lower())
    print(f"  {'✓' if ok_home else '✗'} 首页 HTTP {st}（{len(body)} 字节）")
    if not ok_home:
        problems.append("首页不可用")

    st, ct, body = req(base, "/api/info")
    print(f"  {'✓' if st == 200 else '✗'} /api/info HTTP {st}")
    if st != 200:
        problems.append("/api/info 不可用（版本/部署信息拿不到）")
    else:
        try:
            info = json.loads(body)
            for k in ("name", "version"):
                if k in info:
                    print(f"     {k}: {info[k]}")
        except Exception:
            pass

    st, _, body = req(base, "/api/game")
    print(f"  {'✓' if st in (200, 401, 403) else '✗'} /api/game HTTP {st}"
          f"（401/403 = 需登录，属正常防护）")

    if args.token:
        st, _, body = req(base, "/api/game", args.token)
        if st == 200:
            try:
                games = json.loads(body)
                n = len(games) if isinstance(games, list) else 1
                print(f"  ✓ 已登录，可见比赛 {n} 个")
                names = [g.get("title", "?") for g in (games if isinstance(games, list) else [games])]
                for nm in names[:5]:
                    print(f"     - {nm}")
                if not any("DSEC" in str(n) for n in names):
                    problems.append("没看到 DSEC 比赛（题目包还没导入？）")
            except Exception as exc:
                problems.append(f"比赛列表解析失败：{exc}")
        else:
            problems.append(f"带 token 访问 /api/game 失败：HTTP {st}")
    else:
        print("  · 未提供 --token，跳过「比赛可见性」检查")

    print()
    if problems:
        print("✗ 有问题：")
        for p in problems:
            print("  -", p)
        return 1
    print("✓ 部署体检通过")
    return 0


if __name__ == "__main__":
    sys.exit(main())
