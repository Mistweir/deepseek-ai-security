#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""导入后验收：题目数 / 分类 / flag 一致性 / 启用 / 公开可见。

用法：
  python verify_import.py --base http://127.0.0.1:8090 --user Admin --password 'xxx'
                          [--game-id 1] [--flags ../flags.json] [--enable] [--publish]
"""
from __future__ import annotations

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")
import import_pack as ip  # noqa: E402


def jcall(base, path, method="GET", obj=None):
    body = json.dumps(obj).encode() if obj is not None else None
    headers = {"Content-Type": "application/json"} if obj is not None else None
    st, raw = ip.call(base, path, method, body, headers)
    try:
        return st, json.loads(raw.decode("utf-8", "replace"))
    except Exception:
        return st, {"_raw": raw[:300].decode("utf-8", "replace")}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="http://127.0.0.1:8090")
    ap.add_argument("--user", default="Admin")
    ap.add_argument("--password", required=True)
    ap.add_argument("--game-id", type=int, default=1)
    ap.add_argument("--flags", default=os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                                    "..", "flags.json"))
    ap.add_argument("--enable", action="store_true", help="启用全部题目")
    ap.add_argument("--publish", action="store_true", help="取消隐藏并把比赛设为练习模式")
    args = ap.parse_args()
    base = args.base
    problems = []

    st, _ = jcall(base, "/api/Account/LogIn", "POST",
                  {"userName": args.user, "password": args.password})
    print(f"{'✓' if st == 200 else '✗'} 登录 HTTP {st}")
    if st != 200:
        return 1

    # 1) 题目列表
    st, chs = jcall(base, f"/api/Edit/Games/{args.game_id}/Challenges")
    if st != 200 or not isinstance(chs, list):
        print(f"✗ 取题目列表失败 HTTP {st}")
        return 1
    print(f"✓ 题目 {len(chs)} 道")
    cats, types = {}, {}
    for c in chs:
        cats[c.get("category")] = cats.get(c.get("category"), 0) + 1
        types[c.get("type")] = types.get(c.get("type"), 0) + 1
    print("  分类：" + "，".join(f"{k}×{v}" for k, v in sorted(cats.items())))
    print("  类型：" + "，".join(f"{k}×{v}" for k, v in sorted(types.items())))
    for c in chs[:6]:
        print(f"    - #{c['id']} {c['title']}  [{c['category']}/{c['type']}] {c['score']}分 "
              f"enabled={c.get('isEnabled')}")

    # 2) flag 一致性（挑第一个静态题）
    flags = {}
    if os.path.exists(args.flags):
        flags = json.load(open(args.flags, encoding="utf-8"))
    static = next((c for c in chs if c.get("type") == "StaticAttachment"), None)
    if static and flags:
        st, detail = jcall(base, f"/api/Edit/Games/{args.game_id}/Challenges/{static['id']}")
        blob = json.dumps(detail, ensure_ascii=False)
        rid = static["title"].split(" · ")[0]
        want = flags.get(rid, "")
        ok = want and want in blob
        print(f"{'✓' if ok else '✗'} flag 一致性：{rid} 的 flag {'已写入题目' if ok else '未在题目详情中找到'}")
        if not ok:
            problems.append(f"{rid} flag 不一致（期望 {want}）")

    # 3) 启用
    if args.enable:
        okn = 0
        for c in chs:
            st, _ = jcall(base, f"/api/Edit/Games/{args.game_id}/Challenges/{c['id']}",
                          "PUT", {"isEnabled": True})
            okn += 1 if st == 200 else 0
        print(f"{'✓' if okn == len(chs) else '✗'} 启用题目 {okn}/{len(chs)}")
        if okn != len(chs):
            problems.append("部分题目启用失败")

    # 4) 公开
    if args.publish:
        st, game = jcall(base, f"/api/Edit/Games/{args.game_id}")
        if st == 200:
            game["hidden"] = False
            game["practiceMode"] = True
            st2, _ = jcall(base, f"/api/Edit/Games/{args.game_id}", "PUT", game)
            print(f"{'✓' if st2 == 200 else '✗'} 取消隐藏 / 练习模式 HTTP {st2}")
            if st2 != 200:
                problems.append("设置公开失败")
        st, public = jcall(base, "/api/Game")
        games = public.get("data") if isinstance(public, dict) else public
        n = len(games or [])
        hit = next((g for g in (games or []) if "DSEC" in str(g.get("title", ""))), None)
        print(f"{'✓' if hit else '✗'} 公开比赛列表：{n} 场" +
              (f"，命中「{hit.get('title')}」" if hit else ""))
        if not hit:
            problems.append("公开列表里看不到比赛")

    print()
    if problems:
        print("✗ 问题：")
        for p in problems:
            print("  -", p)
        return 1
    print("✓ 导入验收通过")
    return 0


if __name__ == "__main__":
    sys.exit(main())
