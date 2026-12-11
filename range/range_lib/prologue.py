# -*- coding: utf-8 -*-
"""新手序章：4 个引导关（p01–p04），与主线 22 关分开计分、线性解锁。

设计目标：让**完全没写过代码、没碰过 HTTP**的人也能在 1.5–2 小时内
把"发请求 / 写函数 / 看源码 / 解编码"这四件事各做一遍，然后进主线。

用法（由 `python range.py prologue ...` 转发）：
    list | start <pXX> | check <pXX> <值> | hint <pXX> [n] | score | reset <pXX> | selftest
"""
from __future__ import annotations

import importlib.util
import os
import sys
import traceback

from . import core

SOLVER_DIR = os.path.join(core.RANGE_DIR, "prologue", "solvers")


def levels() -> list:
    return core.prologue_levels()


def _load_solver(rid: str):
    path = os.path.join(SOLVER_DIR, f"{rid}.py")
    if not os.path.exists(path):
        return None
    spec = importlib.util.spec_from_file_location(f"prologue_solver_{rid}", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return getattr(mod, "solve", None)


def _prereq_ok(levels_list: list, lv, st: dict) -> tuple:
    idx = [x.rid for x in levels_list].index(lv.rid)
    if idx == 0:
        return True, ""
    prev = levels_list[idx - 1]
    if core.level_state(st, prev.rid).get("solved"):
        return True, ""
    return False, f"先完成 {prev.rid}（{prev.title}）"


def _score(st: dict, lv_list: list) -> tuple:
    score = total = 0
    for lv in lv_list:
        total += lv.points
        if core.level_state(st, lv.rid).get("solved"):
            score += lv.points
    return score, total


def cmd_list(args) -> int:
    lv_list = levels()
    st = core.load_state()
    print()
    core.banner("新手序章", "给完全没基础的人：1.5–2 小时，四件事各做一遍")
    for i, lv in enumerate(lv_list, 1):
        ls = core.level_state(st, lv.rid)
        mark = core.c("✓ 已完成", "green", "bold") if ls.get("solved") else \
            (core.c("可开始", "cyan") if _prereq_ok(lv_list, lv, st)[0] else core.c("未解锁", "grey"))
        print(f"  {i}. {lv.rid}  {lv.title}")
        print(core.c(f"     {lv.summary}", "grey"))
        print(f"     类型：{'服务' if lv.kind == 'service' else '静态'} ｜ "
              f"时长：{getattr(lv, 'eta', '') or '10–20 分钟'} ｜ {mark}")
    score, total = _score(st, lv_list)
    print()
    core.info(f"进度 {sum(1 for lv in lv_list if core.level_state(st, lv.rid).get('solved'))}/{len(lv_list)}"
              f"｜得分 {score}/{total}（序章提示免费，不扣分）")
    print(core.c("  开始：python range.py prologue start p01", "cyan", "bold"))
    print()


def cmd_start(args) -> int:
    if not args:
        core.err("用法：python range.py prologue start <p01|p02|p03|p04>")
        return 2
    lv_list = levels()
    lv = next((x for x in lv_list if x.rid == args[0].lower()), None)
    if not lv:
        core.err(f"序章没有这一关：{args[0]}")
        return 2
    st = core.load_state()
    ok, why = _prereq_ok(lv_list, lv, st)
    if not ok and "--force" not in args:
        core.warn(why + "；确实要跳关请加 --force")
        return 1
    ctx = core.Ctx(lv, st)
    ctx.stop_all()
    core.truncate_events(lv.rid)
    core.banner(f"{lv.rid} · {lv.title}", f"序章 ｜ 约 {getattr(lv, 'eta', '') or '10–20 分钟'}")
    print(core.c("  [这一关做什么] ", "bold") + lv.objective)
    if lv.teach:
        print(core.c("  [学完你会] ", "cyan") + lv.teach)
    if lv.tools:
        print(core.c("  [用到的东西] ", "cyan") + "、".join(lv.tools))
    if lv.steps:
        print()
        print(core.c("  三个小步骤（做到就算完成）", "bold"))
        done = ctx.stages_done()
        for i, s in enumerate(lv.steps, 1):
            mark = core.c("✓", "green", "bold") if s.get("id") in done else core.c("·", "grey")
            print(f"   {mark} {i}. {s.get('name', s.get('id'))}")
            if s.get("done"):
                print(core.c(f"       做到的样子：{s['done']}", "grey"))
    readme = os.path.join(lv.dir, "README.md")
    print()
    core.info(f"任务书（建议先读一遍）：{readme}")
    if hasattr(lv.mod, "prepare"):
        lv.prepare(ctx)
    svcs = lv.start(ctx) if lv.kind == "service" else []
    if svcs:
        print()
        core.ok("练习台已启动：")
        for s in svcs:
            print("    " + f"http://127.0.0.1:{s['port']}{s.get('path', '/')}"
                  + "   " + core.c(s.get("note", ""), "grey"))
    else:
        print()
        core.info(f"本关是静态关，物料在：{os.path.join(lv.dir, 'fixtures')}")
    print()
    core.info(f"看提示（免费）：python range.py prologue hint {lv.rid}")
    core.info(f"提交：python range.py prologue check {lv.rid} <值>")
    core.save_state(st)
    return 0


def cmd_hint(args) -> int:
    if not args:
        core.err("用法：python range.py prologue hint <pXX> [序号]")
        return 2
    lv = next((x for x in levels() if x.rid == args[0].lower()), None)
    if not lv:
        core.err(f"序章没有这一关：{args[0]}")
        return 2
    st = core.load_state()
    ctx = core.Ctx(lv, st)
    used = int(ctx.ls.get("hints", 0))
    n = int(args[1]) if len(args) > 1 and args[1].isdigit() else min(used + 1, len(lv.hints))
    n = max(1, min(n, len(lv.hints)))
    core.banner(f"{lv.rid} 提示 {n}/{len(lv.hints)}", "序章提示免费")
    for i in range(used):
        print(core.c(f"  {i + 1}. {lv.hints[i]}", "grey"))
    for i in range(used, n):
        print(core.c(f"  {i + 1}. ", "yellow", "bold") + lv.hints[i])
    if n > used:
        ctx.ls["hints"] = n
        core.save_state(st)
    print()
    core.info(f"下一条：python range.py prologue hint {lv.rid} {min(n + 1, len(lv.hints))}")
    return 0


def cmd_check(args) -> int:
    if len(args) < 2:
        core.err("用法：python range.py prologue check <pXX> <值>")
        return 2
    lv = next((x for x in levels() if x.rid == args[0].lower()), None)
    if not lv:
        core.err(f"序章没有这一关：{args[0]}")
        return 2
    submission = " ".join(args[1:]).strip()
    st = core.load_state()
    ctx = core.Ctx(lv, st)
    ctx.ls["checks"] = int(ctx.ls.get("checks", 0)) + 1
    core.banner(f"判定 · {lv.rid} · {lv.title}")
    try:
        passed, msg = lv.verify(ctx, submission)
    except Exception as exc:  # noqa: BLE001
        core.err(f"判分器异常：{exc}")
        return 1
    if passed:
        ctx.ls["solved"] = True
        ctx.ls["solved_at"] = core.now_iso()
        st["history"].append({"rid": lv.rid, "action": "solve", "ts": core.now_iso(), "hints": 0})
        ctx.stop_all()
        core.ok(core.c("通过！", "green", "bold") + f" {msg}")
        _print_debrief(lv)
        lv_list = levels()
        idx = [x.rid for x in lv_list].index(lv.rid)
        if idx + 1 < len(lv_list):
            print(core.info(f"下一关：python range.py prologue start {lv_list[idx + 1].rid}"))
        else:
            print()
            core.ok(core.c("序章完成！可以进主线了：python range.py start l00", "green", "bold"))
        core.save_state(st)
        return 0
    core.err(f"不通过：{msg}")
    if int(ctx.ls["checks"]) >= 3 and lv.hints:
        core.info("卡住了？序章提示免费：python range.py prologue hint " + lv.rid)
    core.save_state(st)
    return 1


def _print_debrief(lv) -> None:
    d = lv.debrief or {}
    if not d:
        return
    print()
    core.banner(f"复盘 · {lv.rid}", "这一关真正想让你带走的东西")
    for key, label in (("took", "通用手法"), ("real", "真实世界"), ("fix", "注意"), ("next", "下一步")):
        if d.get(key):
            print(core.c(f"  {label}：", "bold"))
            for line in str(d[key]).splitlines():
                print("    " + line)
            print()


def cmd_reset(args) -> int:
    if not args:
        core.err("用法：python range.py prologue reset <pXX>")
        return 2
    lv = next((x for x in levels() if x.rid == args[0].lower()), None)
    if not lv:
        core.err(f"序章没有这一关：{args[0]}")
        return 2
    st = core.load_state()
    ctx = core.Ctx(lv, st)
    ctx.stop_all()
    st["levels"].pop(lv.rid, None)
    core.truncate_events(lv.rid)
    core.save_state(st)
    st = core.load_state()
    ctx = core.Ctx(lv, st)
    if hasattr(lv.mod, "prepare"):
        lv.prepare(ctx)
    core.save_state(st)
    core.ok(f"{lv.rid} 已重置")
    return 0


def cmd_score(args) -> int:
    lv_list = levels()
    st = core.load_state()
    score, total = _score(st, lv_list)
    core.banner("序章进度")
    for lv in lv_list:
        ok = core.level_state(st, lv.rid).get("solved")
        mark = core.c("✓", "green", "bold") if ok else core.c("·", "grey")
        print(f"  {mark} {lv.rid}  {core.pad(lv.title, 30)} {'完成' if ok else '未完成'}")
    print()
    print(f"  完成 {sum(1 for lv in lv_list if core.level_state(st, lv.rid).get('solved'))}/{len(lv_list)}"
          f" ｜ 得分 {score}/{total}")
    print()
    return 0


def cmd_selftest(args) -> int:
    lv_list = levels()
    core.QUIET_SAVE = True
    core.banner("序章自检", "用预期解法真实走一遍 p01–p04")
    rows = []
    for lv in lv_list:
        solver = _load_solver(lv.rid)
        if not solver:
            rows.append((lv.rid, "SKIP", "没有解法"))
            continue
        state = {"version": 1, "levels": {}, "history": []}
        ctx = core.Ctx(lv, state)
        ctx.stop_all()
        core.truncate_events(lv.rid)
        try:
            if hasattr(lv.mod, "prepare"):
                lv.prepare(ctx)
            svcs = lv.start(ctx) if lv.kind == "service" else []
            sub = solver(lv, ctx, svcs)
            passed, msg = lv.verify(ctx, sub)
            rows.append((lv.rid, "PASS" if passed else "FAIL", msg))
        except Exception as exc:  # noqa: BLE001
            rows.append((lv.rid, "ERROR", f"{type(exc).__name__}: {exc}\n{traceback.format_exc(limit=2)}"))
        finally:
            ctx.stop_all()
    print()
    core.banner("序章自检结果")
    for rid, status, msg in rows:
        color = {"PASS": "green", "FAIL": "red", "ERROR": "red", "SKIP": "yellow"}[status]
        print(f"  {core.pad(rid, 6)}{core.c(core.pad(status, 6), color, 'bold')} {str(msg)[:120]}")
    n = sum(1 for _, s, _ in rows if s == "PASS")
    print()
    print(f"  通过 {n}/{len(rows)}")
    return 0 if n == len(rows) else 1


COMMANDS = {
    "list": cmd_list, "ls": cmd_list, "start": cmd_start, "check": cmd_check,
    "hint": cmd_hint, "reset": cmd_reset, "score": cmd_score, "status": cmd_score,
    "selftest": cmd_selftest,
}


def main(argv: list) -> int:
    argv = list(argv or [])
    if not argv or argv[0] in ("-h", "--help", "help"):
        cmd_list([])
        print(__doc__)
        return 0
    fn = COMMANDS.get(argv[0])
    if not fn:
        core.err(f"序章没有这个命令：{argv[0]}")
        print("可用：" + ", ".join(sorted(set(COMMANDS))))
        return 2
    return fn(argv[1:]) or 0
