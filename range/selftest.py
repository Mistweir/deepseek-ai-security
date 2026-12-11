#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""靶场自检（教师用）：用"预期解法"真实攻破每一关，验证关卡可解、判分正确。

  python selftest.py            # 跑全部
  python selftest.py l03 l05    # 只跑指定关卡

每个关卡的解法在 `solvers/lXX.py`（一个文件一关）：
    def solve(level, ctx, svcs) -> 提交值
解法必须走真实链路（发请求/跑程序/解析物料），不允许直接读 flag。

自检不写入真实进度（core.QUIET_SAVE），跑完自动停服务。
"""
from __future__ import annotations

import importlib.util
import os
import sys
import traceback

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

from range_lib import core  # noqa: E402

SOLVER_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "solvers")


def load_solver(rid: str):
    path = os.path.join(SOLVER_DIR, f"{rid}.py")
    if not os.path.exists(path):
        return None
    spec = importlib.util.spec_from_file_location(f"range_solver_{rid}", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    fn = getattr(mod, "solve", None)
    return fn if callable(fn) else None


def run_one(level, state) -> tuple:
    """返回 (关卡, 状态, 说明)。状态：PASS / FAIL / ERROR / SKIP。"""
    solver = load_solver(level.rid)
    if not solver:
        return level.rid, "SKIP", "solvers/ 下没有这一关的解法"
    ctx = core.Ctx(level, state)
    ctx.stop_all()
    core.truncate_events(level.rid)
    try:
        if hasattr(level.mod, "prepare"):
            level.prepare(ctx)
        svcs = level.start(ctx) if level.kind == "service" else []
        submission = solver(level, ctx, svcs)
        passed, msg = level.verify(ctx, submission)
        if passed:
            return level.rid, "PASS", msg
        return level.rid, "FAIL", f"判分未通过：{msg}｜提交={str(submission)[:80]}"
    except Exception as exc:  # noqa: BLE001
        return level.rid, "ERROR", f"{type(exc).__name__}: {exc}\n{traceback.format_exc(limit=2)}"
    finally:
        ctx.stop_all()


def main(levels=None, only=None):
    core.QUIET_SAVE = True
    levels = levels or core.discover_levels()
    if only is None:
        only = [a.lower() for a in sys.argv[1:] if not a.startswith("-")]
    only = [o for o in only if o]
    if only:
        levels = [lv for lv in levels if lv.rid in only or lv.slug in only]
    core.banner("靶场自检", f"关卡数 {len(levels)}｜用预期解法实打实攻破每一关")
    rows = []
    for lv in levels:
        print(core.c(f"\n→ {lv.rid} {lv.title}", "cyan", "bold"))
        rid, status, msg = run_one(lv, {"version": 1, "levels": {}, "history": []})
        color = {"PASS": "green", "FAIL": "red", "ERROR": "red", "SKIP": "yellow"}[status]
        print(f"  {core.c(status, color, 'bold')}  {str(msg)[:200]}")
        rows.append((rid, status))

    print()
    core.banner("自检结果")
    pad = core.pad
    for rid, status in rows:
        color = {"PASS": "green", "FAIL": "red", "ERROR": "red", "SKIP": "yellow"}[status]
        print(f"  {pad(rid, 6)}{core.c(pad(status, 6), color, 'bold')}")
    npass = sum(1 for _, s in rows if s == "PASS")
    print()
    print(f"  通过 {npass}/{len(rows)}")
    if npass != len(rows):
        print(core.c("  失败的关卡见上面的 ERROR/FAIL 详情；单关可复跑：python selftest.py lXX",
                     "grey"))
    return 0 if npass == len(rows) else 1


if __name__ == "__main__":
    sys.exit(main())
