#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""把 DSEC 题目包一键导入已运行的 GZCTF。

用法：
  python import_pack.py --base http://127.0.0.1:8090 --user Admin --password 'xxx' \
      --pack ../pack/DSEC-Range-GZCTF.zip

做四件事：
  1. 登录（Cookie 鉴权，GZCTF_Token）
  2. 上传题目包到 /api/Edit/Games/Import
  3. 回读比赛列表，确认导入（标题 + 题目数）
  4. 打印后台地址与下一步

只依赖标准库；默认禁用系统代理（本机 Burp 会拦截 127.0.0.1）。
"""
from __future__ import annotations

import argparse
import json
import mimetypes
import os
import sys
import urllib.error
import urllib.request
import uuid

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))
COOKIE: dict[str, str] = {}


def call(base, path, method="GET", body=None, headers=None, timeout=60):
    url = base.rstrip("/") + path
    h = {"User-Agent": "dsec-import/1.0", "Accept": "application/json"}
    if COOKIE:
        h["Cookie"] = "; ".join(f"{k}={v}" for k, v in COOKIE.items())
    h.update(headers or {})
    req = urllib.request.Request(url, data=body, method=method, headers=h)
    try:
        with OPENER.open(req, timeout=timeout) as resp:
            for sc in resp.headers.get_all("Set-Cookie") or []:
                kv = sc.split(";")[0]
                if "=" in kv:
                    k, v = kv.split("=", 1)
                    COOKIE[k.strip()] = v.strip()
            raw = resp.read()
            return resp.status, raw
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


def as_json(raw: bytes):
    try:
        return json.loads(raw.decode("utf-8"))
    except Exception:
        return None


def multipart(field: str, path: str):
    boundary = "----dsec" + uuid.uuid4().hex
    name = os.path.basename(path)
    ctype = mimetypes.guess_type(name)[0] or "application/zip"
    with open(path, "rb") as fh:
        data = fh.read()
    body = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="{field}"; filename="{name}"\r\n'
        f"Content-Type: {ctype}\r\n\r\n"
    ).encode() + data + f"\r\n--{boundary}--\r\n".encode()
    return body, {"Content-Type": f"multipart/form-data; boundary={boundary}"}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="http://127.0.0.1:8090")
    ap.add_argument("--user", default="Admin")
    ap.add_argument("--password", required=True)
    ap.add_argument("--pack", default=os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                                   "..", "pack", "DSEC-Range-GZCTF.zip"))
    args = ap.parse_args()
    base = args.base.rstrip("/")
    pack = os.path.abspath(args.pack)
    if not os.path.exists(pack):
        print(f"✗ 题目包不存在：{pack}")
        return 2

    print(f"目标 {base}")
    st, raw = call(base, "/api/info")
    print(f"  {'✓' if st == 200 else '✗'} /api/info HTTP {st}")
    if st != 200:
        return 1
    info = as_json(raw) or {}
    print(f"     服务：{info.get('name', '?')} {info.get('version', '')}")

    # 1) 登录
    payload = json.dumps({"userName": args.user, "password": args.password}).encode()
    st, raw = call(base, "/api/Account/LogIn", "POST", payload,
                   {"Content-Type": "application/json"})
    if st != 200:
        print(f"✗ 登录失败 HTTP {st}: {raw[:300].decode('utf-8', 'replace')}")
        print("  提示：确认 GZCTF_ADMIN_PASSWORD 与初始化一致；若已开 ApiEncryption，需在 UI 登录")
        return 1
    print(f"  ✓ 登录成功（用户 {args.user}）")

    # 2) 导入
    body, headers = multipart("file", pack)
    print(f"  → 上传 {os.path.basename(pack)}（{os.path.getsize(pack)/1024:.0f} KB）…")
    st, raw = call(base, "/api/Edit/Games/Import", "POST", body, headers, timeout=300)
    data = as_json(raw)
    if st != 200:
        print(f"✗ 导入失败 HTTP {st}: {raw[:400].decode('utf-8', 'replace')}")
        return 1
    game_id = data if isinstance(data, int) else (data or {}).get("data")
    print(f"  ✓ 导入成功，返回 gameId={game_id}")

    # 3) 回读比赛
    st, raw = call(base, "/api/Edit/Games")
    games = as_json(raw)
    if st == 200 and isinstance(games, list):
        hit = next((g for g in games if "DSEC" in str(g.get("title", ""))), None)
        if hit:
            print(f"  ✓ 比赛已创建：{hit.get('title')}  id={hit.get('id')} "
                  f"hidden={hit.get('hidden')} 起止={hit.get('start')} → {hit.get('end')}")
        else:
            print(f"  ! 比赛列表里没看到 DSEC（共 {len(games)} 场）")
    else:
        print(f"  ! 读取比赛列表失败 HTTP {st}")

    # 4) 题目数
    if game_id:
        st, raw = call(base, f"/api/Edit/Games/{game_id}")
        detail = as_json(raw)
        if st == 200 and isinstance(detail, dict):
            chs = detail.get("challenges") or []
            print(f"  ✓ 题目 {len(chs)} 道")
            for ch in chs[:30]:
                cat = ch.get("categoryLabel") or ch.get("category")
                print(f"     - {ch.get('title')}  [{cat}]  {ch.get('score', '')}")
        else:
            print(f"  ! 读取比赛详情失败 HTTP {st}")

    print()
    print(f"后台：{base}/admin  （登录后进「比赛」可发布/启用容器题）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
