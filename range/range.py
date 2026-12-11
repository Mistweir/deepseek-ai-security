#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""导引式 AI 安全靶场（DeepSeek 开源栈安全解剖 · 配套实操）

用法：
  python range.py init                  初始化（生成 flag 与关卡物料）
  python range.py list                  关卡列表
  python range.py start <关卡> [--force]  进入关卡（必要时启动本地靶标服务）
  python range.py hint <关卡> [序号]      看提示（有扣分）
  python range.py check <关卡> <flag>    提交 flag 判定
  python range.py status                进度与得分
  python range.py stop [关卡|all]        停止服务
  python range.py reset <关卡>           重置关卡状态与物料
  python range.py tools <工具> ...       配套工具（见 tools --help）
  python range.py selftest              一键跑通全部关卡（教师自检）
"""
from __future__ import annotations

import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

from range_lib import core  # noqa: E402

BANNER = r"""
   ____  ____  _____ ____
  |  _ \/ ___|| ____/ ___|   DeepSeek 开源栈安全解剖
  | | | \___ \|  _| | |      导引式靶场 (Level-based Range)
  | |_| |___) | |___| |___
  |____/|____/|_____|\____|  DSEC{...} · 离线 · CPU 可跑
"""


def _levels():
    lv = core.discover_levels()
    if not lv:
        core.err("未找到任何关卡（range/levels/*/level.py）")
        sys.exit(1)
    return lv


# ---------------------------------------------------------------- init

def cmd_init(args):
    core.banner("初始化靶场", "生成随机 flag、准备关卡物料")
    st = core.load_state()
    levels = _levels()
    if "--reset" in args:
        st = {"version": 1, "created": core.now_iso(), "levels": {}, "history": []}
        core.warn("已重置全部进度")
    for lv in levels:
        ls = core.level_state(st, lv.rid)
        ctx = core.Ctx(lv, st)
        if hasattr(lv.mod, "prepare"):
            try:
                lv.prepare(ctx)
            except Exception as exc:  # noqa: BLE001
                core.err(f"{lv.rid} prepare 失败：{exc}")
                continue
        if not ls.get("prepared"):
            ls["prepared"] = True
        core.ok(f"{lv.rid:<4} {lv.title}  物料就绪")
    core.ok(f"主线 {len(levels)} 关物料就绪")
    # 序章也一起准备（这样"双击就能用"，不用先 start 才生成物料）
    pro = core.prologue_levels()
    for lv in pro:
        ctx = core.Ctx(lv, st)
        if hasattr(lv.mod, "prepare"):
            try:
                lv.prepare(ctx)
            except Exception as exc:  # noqa: BLE001
                core.err(f"{lv.rid} prepare 失败：{exc}")
    if pro:
        core.ok(f"序章 {len(pro)} 关物料就绪")
    st["created"] = st.get("created") or core.now_iso()
    core.save_state(st)
    print()
    core.info(f"flag 派生密钥：{core.SECRET_FILE}（不要公开；重置会换掉全部 flag）")
    core.info(f"关卡数：{len(levels)}｜运行目录：{core.RUN_DIR}")
    print()
    print(core.c("  下一步：python range.py start l00", "cyan", "bold"))


# ---------------------------------------------------------------- list

def _diff_stars(n: int) -> str:
    return "★" * n + "☆" * (5 - n)


def cmd_list(args):
    all_levels = _levels()
    levels = all_levels
    track = ""
    if "--track" in args:
        i = args.index("--track")
        track = args[i + 1].lower() if i + 1 < len(args) else ""
    if track:
        from range_lib import assist
        spec = assist.TRACKS.get(track)
        if not spec:
            core.err(f"没有这个轨道：{track}（可用：{', '.join(assist.TRACKS)}）")
            return 2
        levels = [lv for lv in all_levels if lv.rid in spec["levels"]]
        core.info(f"轨道：{spec['name']} —— {spec['desc']}")
    st = core.load_state()
    print(BANNER)
    pad = core.pad
    print(core.c("  " + pad("关卡", 6) + pad("难度", 8) + pad("轨道", 10) + pad("时长", 14)
                 + pad("状态", 8) + pad("分", 5, ">") + "  标题", "bold"))
    print(core.c("  " + "─" * 108, "grey"))
    for lv in levels:
        ls = core.level_state(st, lv.rid)
        solved = ls.get("solved")
        if solved:
            status = core.c("已通关", "green", "bold")
            score = max(0, lv.points - 5 * int(ls.get("hints", 0)))
        else:
            ok, _ = core.prerequisite_ok(all_levels, lv, st)
            status = core.c("可进入", "cyan") if ok else core.c("未解锁", "grey")
            score = 0
        track_txt = {"beginner": "入门轨", "advanced": "进阶轨"}.get(lv.track, "-")
        print("  " + pad(lv.rid, 6) + pad(_diff_stars(lv.difficulty), 8) + pad(track_txt, 10)
              + pad(lv.eta or "-", 14) + pad(status, 8) + pad(score, 5, ">") + "  " + lv.title)
        if lv.summary:
            print(core.c("      领域：" + lv.domain + " ｜ " + lv.summary, "grey"))
    score, total = core.total_score(st, levels)
    print(core.c("  " + "─" * 88, "grey"))
    bar_n = 30
    filled = int(bar_n * (core.solved_count(st) / max(1, len(levels))))
    bar = core.c("█" * filled, "green") + core.c("░" * (bar_n - filled), "grey")
    print(f"  进度 {bar} {core.solved_count(st)}/{len(levels)}   得分 {core.c(str(score), 'yellow', 'bold')}/{total}")
    print(core.c("  查看分轨：python range.py tracks ｜ 只看入门轨：python range.py list --track beginner",
                 "grey"))
    print()


# ---------------------------------------------------------------- start

def cmd_start(args):
    if not args:
        core.err("用法：range.py start <关卡>")
        return 2
    level = core.find_level(args[0])
    if not level:
        core.err(f"没有这个关卡：{args[0]}")
        return 2
    levels = _levels()
    st = core.load_state()
    ok, why = core.prerequisite_ok(levels, level, st)
    if not ok and "--force" not in args:
        core.warn(why + "；确认要跳关请加 --force")
        return 1
    ctx = core.Ctx(level, st)
    ctx.stop_all()
    core.truncate_events(level.rid)
    core.banner(f"{level.rid} · {level.title}",
                f"{level.module} / {level.lab} ｜ 难度 {_diff_stars(level.difficulty)} ｜ {level.points} 分")
    if level.skills:
        print(core.c("  技能点：" + "、".join(level.skills), "cyan"))
    print()
    print(core.c("  [目标] ", "bold") + level.objective)
    if level.teach:
        print(core.c("  [学会] ", "bold") + level.teach)
    if level.tools:
        print(core.c("  [工具] ", "cyan") + "、".join(level.tools))
    if level.prereq:
        print()
        print(core.c("  开打前该知道的（每张 3 行，读完再动手）", "bold"))
        for card in level.prereq:
            print("   " + core.c("• " + str(card.get("t", "")), "cyan", "bold"))
            for line in str(card.get("d", "")).splitlines():
                print("     " + line)
    if "--assist" in args and level.assist:
        print()
        print(core.c("  辅助提示（--assist；不含答案）", "yellow", "bold"))
        for i, h in enumerate(level.assist, 1):
            print(f"   {i}. {h}")
    if level.steps:
        print()
        print(core.c("  检查点（判分看这些证据，不能跳步）", "bold"))
        done = ctx.stages_done()
        for i, st in enumerate(level.steps, 1):
            mark = core.c("✓", "green", "bold") if st.get("id") in done else core.c("·", "grey")
            print(f"   {mark} {i}. {st.get('name', st.get('id'))}")
            if st.get("done"):
                print(core.c(f"       做到的样子：{st['done']}", "grey"))
    print()
    readme = os.path.join(level.dir, "README.md")
    if os.path.exists(readme):
        core.info(f"简报（必读）：{readme}")
    if hasattr(level.mod, "prepare"):
        level.prepare(ctx)
    services = level.start(ctx) if level.kind == "service" else []
    if services:
        print()
        core.ok("靶标已就绪：")
        for s in services:
            print("    " + core.c(core.pad(s["name"], 12), "bold")
                  + f"http://127.0.0.1:{s['port']}{s.get('path', '/')}"
                  + "   " + core.c(s.get("note", ""), "grey"))
        print()
        core.info("停止靶标：python range.py stop " + level.rid)
    else:
        print()
        core.info("本关为静态关卡，物料在：" + level.dir)
        for name in sorted(os.listdir(os.path.join(level.dir, "fixtures"))) if os.path.isdir(
                os.path.join(level.dir, "fixtures")) else []:
            print("    fixtures/" + name)
    print()
    core.info("提取提示：python range.py hint " + level.rid)
    core.info("提交判定：python range.py check " + level.rid + " DSEC{...}")
    core.save_state(st)
    return 0


# ---------------------------------------------------------------- hint

def cmd_hint(args):
    if not args:
        core.err("用法：range.py hint <关卡> [序号]")
        return 2
    level = core.find_level(args[0])
    if not level:
        core.err(f"没有这个关卡：{args[0]}")
        return 2
    st = core.load_state()
    ctx = core.Ctx(level, st)
    if not level.hints:
        core.warn("本关没有提示，自己动手。")
        return 0
    used = int(ctx.ls.get("hints", 0))
    n = int(args[1]) if len(args) > 1 and args[1].isdigit() else used + 1
    n = max(1, min(n, len(level.hints)))
    core.banner(f"{level.rid} 提示 {n}/{len(level.hints)}", "每看一条 -5 分")
    for i in range(min(used, len(level.hints))):
        print(core.c(f"  {i + 1}. {level.hints[i]}", "grey"))
    if n > used:
        for i in range(used, n):
            print(core.c(f"  {i + 1}. ", "yellow", "bold") + level.hints[i])
        ctx.ls["hints"] = n
        core.save_state(st)
        core.warn(f"已用 {n}/{len(level.hints)} 条提示（本关得分 -{5 * n}）")
    else:
        core.info(f"当前已解锁 {used}/{len(level.hints)} 条；看下一条：range.py hint {level.rid}")
    return 0


# ---------------------------------------------------------------- check

def cmd_check(args):
    if len(args) < 2:
        core.err("用法：range.py check <关卡> <flag 或答案>")
        return 2
    level = core.find_level(args[0])
    if not level:
        core.err(f"没有这个关卡：{args[0]}")
        return 2
    submission = " ".join(args[1:]).strip()
    st = core.load_state()
    ctx = core.Ctx(level, st)
    ctx.ls["checks"] = int(ctx.ls.get("checks", 0)) + 1
    core.banner(f"判定 · {level.rid} · {level.title}")
    try:
        passed, msg = level.verify(ctx, submission)
    except Exception as exc:  # noqa: BLE001
        core.err(f"判分器异常：{exc}")
        core.save_state(st)
        return 1
    if passed:
        if not ctx.ls.get("solved"):
            ctx.ls["solved"] = True
            ctx.ls["solved_at"] = core.now_iso()
            st["history"].append({"rid": level.rid, "action": "solve", "ts": core.now_iso(),
                                  "hints": int(ctx.ls.get("hints", 0))})
        gain = max(0, level.points - 5 * int(ctx.ls.get("hints", 0)))
        ctx.stop_all()
        core.ok(core.c("通过！", "green", "bold") + f" {msg}")
        core.ok(f"本关得分 {gain}/{level.points}（提示 {int(ctx.ls.get('hints', 0))} 条）")
        _print_debrief(level)
        levels = _levels()
        idx = [l.rid for l in levels].index(level.rid)
        if idx + 1 < len(levels):
            nxt = levels[idx + 1]
            print()
            core.info(f"下一关：python range.py start {nxt.rid}  （{nxt.title}）")
        else:
            print()
            core.ok(core.c("全部关卡完成 —— 靶场通关。", "green", "bold"))
        core.save_state(st)
        return 0
    core.err(f"不通过：{msg}")
    # 辅助模式：连续 3 次不通过时，自动给一条更具体的操作建议（不含答案、不扣分）
    if int(ctx.ls.get("checks", 0)) >= 3:
        hint = _next_assist(level, ctx, st)
        if hint:
            print()
            core.c("  【辅助模式】", "yellow")
            print("  " + core.c(hint, "yellow"))
            print(core.c("  （下次还能再要一条：python range.py assist " + level.rid + "）", "grey"))
    core.save_state(st)
    return 1


def _next_assist(level, ctx, st) -> str:
    """取出一条还没用过的辅助提示（自动解锁用）。"""
    used = int(ctx.ls.get("assist_used", 0))
    if used >= len(level.assist):
        return ""
    ctx.ls["assist_used"] = used + 1
    core.save_state(st)
    return level.assist[used]


def cmd_assist(args):
    """打印预备知识卡与辅助提示（免费、不含答案）。"""
    if not args:
        core.banner("辅助模式", "开打前该知道的概念 + 卡住时的操作建议")
        core.info("用法：python range.py assist <关卡>   （例如 assist l05）")
        core.info("分轨：python range.py tracks ｜ 只看入门轨：python range.py list --track beginner")
        return 0
    level = core.find_level(args[0])
    if not level:
        core.err(f"没有这个关卡：{args[0]}")
        return 2
    core.banner(f"辅助资料 · {level.rid}", "预备知识 + 操作建议（都不含答案）")
    if level.teach:
        print(core.c("  这关要学会：", "bold") + level.teach)
    print()
    if level.prereq:
        print(core.c("  预备知识", "bold"))
        for card in level.prereq:
            print("   " + core.c("• " + str(card.get("t", "")), "cyan", "bold"))
            for line in str(card.get("d", "")).splitlines():
                print("     " + line)
        print()
    else:
        print(core.c("  （这关没有单独的预备知识卡）", "grey"))
        print()
    if level.assist:
        print(core.c("  操作建议（从粗到细，仍不含最终答案）", "bold"))
        for i, h in enumerate(level.assist, 1):
            print(f"   {i}. {h}")
    else:
        print(core.c("  （这关没有额外操作建议）", "grey"))
    print()
    core.info("这些内容免费；正式的 3 级提示（每条 -5 分）仍然用 python range.py hint " + level.rid)
    return 0


def cmd_tracks(args):
    from range_lib import assist
    levels = _levels()
    by_id = {lv.rid: lv for lv in levels}
    st = core.load_state()
    core.banner("学习分轨", "同一套靶场，两种走法")
    for key in ("beginner", "advanced"):
        spec = assist.TRACKS[key]
        done = sum(1 for rid in spec["levels"] if core.level_state(st, rid).get("solved"))
        print(core.c(f"  {spec['name']}", "bold", "cyan") + f"  完成 {done}/{len(spec['levels'])}")
        print("   " + spec["desc"])
        for rid in spec["levels"]:
            lv = by_id.get(rid)
            if not lv:
                continue
            mark = core.c("✓", "green") if core.level_state(st, rid).get("solved") else \
                core.c("·", "grey")
            print(f"   {mark} {rid}  {core.pad(core.trunc(lv.title, 30), 32)}"
                  + core.c(f"{'★' * lv.difficulty} {lv.eta or ''}", "grey"))
        print()
    core.info("只看入门轨：python range.py list --track beginner")
    print()
    return 0


# ---------------------------------------------------------------- status / stop / reset

def cmd_status(args):
    levels = _levels()
    st = core.load_state()
    core.banner("靶场状态")
    running = []
    for lv in levels:
        ls = core.level_state(st, lv.rid)
        ports = ls.get("services") or {}
        for name, port in ports.items():
            alive = core.port_open(int(port))
            running.append((lv.rid, name, port, alive))
    pad = core.pad
    print(core.c("  " + pad("关卡", 6) + pad("服务", 14) + pad("端口", 8) + "状态", "bold"))
    if running:
        for rid, name, port, alive in running:
            stxt = core.c("运行中", "green") if alive else core.c("已停止", "grey")
            print("  " + pad(rid, 6) + pad(name, 14) + pad(port, 8) + stxt)
    else:
        print(core.c("  （无运行中的服务）", "grey"))
    print()
    score, total = core.total_score(st, levels)
    print(f"  已通关 {core.solved_count(st)}/{len(levels)}   得分 {score}/{total}")
    unsolved = [lv for lv in levels if not core.level_state(st, lv.rid).get("solved")]
    if unsolved:
        print(f"  当前关卡：{unsolved[0].rid} · {unsolved[0].title}")
    print()
    return 0


def cmd_stop(args):
    levels = _levels()
    st = core.load_state()
    if not args or args[0] in ("all", "*"):
        n = 0
        for lv in levels:
            ctx = core.Ctx(lv, st)
            n += len(ctx.stop_all())
        # 兜底：扫 .run/*/*.ports.json（state 被覆盖过也不会留下监听进程）
        swept = 0
        if os.path.isdir(core.RUN_DIR):
            for name in os.listdir(core.RUN_DIR):
                pf = os.path.join(core.RUN_DIR, name, f"{name}.ports.json")
                if not os.path.exists(pf):
                    continue
                try:
                    with open(pf, encoding="utf-8") as fh:
                        ports = json.load(fh)
                except Exception:
                    continue
                for port in (ports.values() if isinstance(ports, dict) else []):
                    try:
                        if core.port_open(int(port)) and core.kill_port(int(port)):
                            swept += 1
                    except Exception:
                        pass
        core.save_state(st)
        core.ok(f"已停止 {n + swept} 个服务")
        return 0
    level = core.find_level(args[0])
    if not level:
        core.err(f"没有这个关卡：{args[0]}")
        return 2
    ctx = core.Ctx(level, st)
    killed = ctx.stop_all()
    core.save_state(st)
    core.ok(f"{level.rid} 已停止：{killed or '（本来就没在跑）'}")
    return 0


def cmd_reset(args):
    if not args:
        core.err("用法：range.py reset <关卡>")
        return 2
    level = core.find_level(args[0])
    if not level:
        core.err(f"没有这个关卡：{args[0]}")
        return 2
    st = core.load_state()
    ctx = core.Ctx(level, st)
    ctx.stop_all()
    st["levels"].pop(level.rid, None)
    core.truncate_events(level.rid)
    core.save_state(st)
    st = core.load_state()
    ctx = core.Ctx(level, st)
    if hasattr(level.mod, "prepare"):
        level.prepare(ctx)
    core.save_state(st)
    core.ok(f"{level.rid} 已重置（进度与物料）")
    return 0


def cmd_score(args):
    levels = _levels()
    st = core.load_state()
    score, total = core.total_score(st, levels)
    core.banner("计分板")
    rows = []
    for lv in levels:
        ls = core.level_state(st, lv.rid)
        rows.append((lv, ls))
    for lv, ls in rows:
        got = max(0, lv.points - 5 * int(ls.get("hints", 0))) if ls.get("solved") else 0
        mark = core.c("✔", "green") if ls.get("solved") else core.c("·", "grey")
        print(f"  {mark} " + core.pad(lv.rid, 5) + core.pad(core.trunc(lv.title, 30), 32)
              + core.pad(f"{got}/{lv.points}", 9, ">")
              + f"  {'提示 ' + str(ls.get('hints', 0)) if ls.get('hints') else ''}")
    print()
    pct = 100 * score / max(1, total)
    print(f"  总分 {core.c(str(score), 'yellow', 'bold')}/{total}  （{pct:.0f}%）")
    if score == total and total:
        print(core.c("  评级：S —— 全关无提示通关", "green", "bold"))
    elif pct >= 80:
        print(core.c("  评级：A", "green"))
    elif pct >= 60:
        print(core.c("  评级：B", "yellow"))
    elif pct > 0:
        print(core.c("  评级：C", "yellow"))
    print()
    return 0


def cmd_selftest(args):
    import selftest
    return selftest.main(levels=_levels(), only=[])


# ---------------------------------------------------------------- 领域覆盖

DOMAIN_MAP = [
    ("§2.1", "网络与传输安全"),
    ("§2.2", "Web 应用安全"),
    ("§2.3", "主机、端点与运行时"),
    ("§2.4", "客户端与移动安全"),
    ("§2.5", "容器、编排与云原生"),
    ("§2.6", "分布式存储与高性能网络"),
    ("§2.7", "计算硬件、嵌入式与物理侧信道"),
    ("§2.8", "无线、近场与边缘"),
    ("§2.9", "身份、认证与授权"),
    ("§2.10", "密码学与密钥管理"),
    ("§2.11", "数据安全与隐私"),
    ("§2.12", "供应链与第三方风险"),
    ("§2.13", "安全开发与软件质量"),
    ("§2.14", "恶意代码与对抗工程"),
    ("§2.15", "逆向工程与漏洞研究"),
    ("§2.16", "红队、渗透与攻防演练"),
    ("§2.17", "检测、响应与取证"),
    ("§2.18", "威胁情报与攻击面管理"),
    ("§2.19", "可用性、滥用与业务风控"),
    ("§2.20", "社会工程与人因"),
    ("§2.21", "合规、审计与风险管理"),
]


def cmd_domains(args):
    """按贯通卷 §2 的 21 个传统安全领域，统计靶场覆盖情况。"""
    levels = _levels()
    st = core.load_state()
    pad = core.pad
    core.banner("领域覆盖矩阵", "对照 docs/17 贯通卷 §2 的 21 个传统安全领域")
    covered = {}
    for lv in levels:
        for tag in re.findall(r"§2\.\d+", lv.domain):
            covered.setdefault(tag, []).append(lv)
    print(core.c("  " + pad("领域", 8) + pad("名称", 30) + pad("关卡", 16) + "状态", "bold"))
    print(core.c("  " + "─" * 92, "grey"))
    n_full = n_part = 0
    missing = []
    for tag, name in DOMAIN_MAP:
        lvs = covered.get(tag, [])
        if len(lvs) >= 1:
            n_full += 1
            status = core.c("已覆盖", "green", "bold")
        else:
            n_part += 0
            missing.append((tag, name))
            status = core.c("未覆盖", "grey")
        ids = ",".join(lv.rid for lv in lvs) if lvs else "—"
        print("  " + pad(tag, 8) + pad(name, 30) + pad(core.trunc(ids, 15), 16) + status)
    print(core.c("  " + "─" * 92, "grey"))
    print(f"  覆盖 {n_full}/{len(DOMAIN_MAP)} 个领域（{(100 * n_full / len(DOMAIN_MAP)):.0f}%）")
    if missing:
        print()
        print(core.c("  未覆盖（可在 Capstone 或课外补齐）：", "yellow"))
        for tag, name in missing:
            print(core.c(f"    {tag} {name}", "grey"))
    print()
    print(core.c("  说明：l09 是跨领域综合链；每关简报里都写明“真实世界对应物”与贯通卷锚点。", "grey"))
    print()
    return 0


def cmd_menu(args):
    """交互菜单：给"双击就用"的人准备的主入口。"""
    levels = _levels()
    st = core.load_state()
    while True:
        score, total = core.total_score(st, levels)
        print()
        print(BANNER)
        done = core.solved_count(st)
        print(core.c(f"  进度 {done}/{len(levels)} ｜ 得分 {score}/{total}", "cyan", "bold"))
        cur = next((lv for lv in levels if not core.level_state(st, lv.rid).get("solved")), None)
        if cur:
            print(core.c(f"  当前关卡：{cur.rid} · {cur.title}", "grey"))
        print()
        print("  ┌─────────────────────────────────────────────────────┐")
        print("  │ 1  关卡列表              2  进入/继续关卡           │")
        print("  │ 3  提交 flag             4  看提示                  │")
        print("  │ 5  我的进度 / 服务状态   6  计分板                  │")
        print("  │ 7  领域覆盖矩阵          8  停止所有靶标服务        │")
        print("  │ 9  打开离线课程站        t  教师自检(selftest)      │")
        print("  │ p  新手序章（4 关）      a  辅助资料（按关卡）      │")
        print("  │ d  分轨总览              k  关卡设计审计            │")
        print("  │ 0  退出                                             │")
        print("  └─────────────────────────────────────────────────────┘")
        try:
            raw = input(core.c("  选择 > ", "yellow", "bold"))
        except (EOFError, KeyboardInterrupt):
            print()
            return 0
        # 容错：管道/终端可能带入 BOM 或不可打印字节，只保留 ASCII 可见字符
        choice = "".join(ch for ch in raw if 32 <= ord(ch) < 127).strip().lower()
        if choice in ("0", "q", "quit", "exit"):
            core.info("靶场已退出（服务不会自动停止：range.py stop all）")
            return 0
        if choice == "1":
            cmd_list([])
        elif choice == "2":
            cur_id = cur.rid if cur else levels[0].rid
            try:
                rid = input(f"  关卡编号（直接回车 = {cur_id}）> ").strip() or cur_id
            except (EOFError, KeyboardInterrupt):
                continue
            cmd_start([rid])
        elif choice == "3":
            rid = (input("  关卡编号 > ").strip() or (cur.rid if cur else ""))
            if not rid:
                continue
            flag = input("  flag > ").strip()
            cmd_check([rid, flag])
        elif choice == "4":
            rid = input("  关卡编号 > ").strip()
            if rid:
                cmd_hint([rid])
        elif choice == "5":
            cmd_status([])
        elif choice == "6":
            cmd_score([])
        elif choice == "7":
            cmd_domains([])
        elif choice == "8":
            cmd_stop(["all"])
        elif choice == "9":
            site = os.path.join(core.PROJECT_DIR, "site", "index.html")
            if not os.path.exists(site):
                core.warn("离线课程站不存在（先跑 meta/build_site.py）")
            elif hasattr(os, "startfile"):
                os.startfile(site)          # noqa: S606
                core.ok(f"已用默认浏览器打开：{site}")
            else:
                core.info(f"用浏览器打开：{site}")
        elif choice == "t":
            import selftest
            selftest.main(levels=levels)
        elif choice == "p":
            cmd_prologue(["list"])
            try:
                rid = input("  序章关卡（回车=不进入）> ").strip()
            except (EOFError, KeyboardInterrupt):
                continue
            if rid:
                cmd_prologue(["start", rid])
        elif choice == "a":
            rid = input("  关卡编号（例如 l05 / p01）> ").strip()
            if rid:
                cmd_assist([rid])
        elif choice == "d":
            cmd_tracks([])
        elif choice == "k":
            import subprocess
            subprocess.call([sys.executable, os.path.join(core.RANGE_DIR, "audit_design.py")])
        else:
            core.warn("没这个选项")


def cmd_web(args):
    """启动浏览器控制台（默认 127.0.0.1 随机端口并自动开浏览器）。"""
    from range_lib import webconsole
    port = None
    open_browser = "--no-browser" not in args
    for i, a in enumerate(args):
        if a == "--port" and i + 1 < len(args) and args[i + 1].isdigit():
            port = int(args[i + 1])
    core.banner("靶场 Web 控制台", "关卡 / 简报 / 目标服务 / 提示 / 提交 flag 全在浏览器里")
    core.info("按 Ctrl+C 停止控制台（靶标服务用 range.py stop all 停）")
    try:
        webconsole.serve(port=port, open_browser=open_browser)
    except KeyboardInterrupt:
        core.warn("控制台已停止")
    return 0


def cmd_catalog(args):
    """导出 Markdown 关卡表（写文档用）：python range.py catalog > map.md"""
    levels = _levels()
    print("| 关 | 领域 | 主题（这关做什么） | 学会什么 | 类型 | 轨道 | 难度 | 分 |")
    print("|---|---|---|---|---|---|---:|---:|")
    kind_txt = {"service": "服务", "static": "静态"}
    track_txt = {"beginner": "入门", "advanced": "进阶"}
    for lv in levels:
        dom = lv.domain.split("（")[0]
        teach = (lv.teach or lv.summary).replace("|", "\\|")
        print(f"| {lv.rid} | {dom} | {lv.title} | {teach} | {kind_txt.get(lv.kind, lv.kind)} "
              f"| {track_txt.get(lv.track, '-')} | {'★' * lv.difficulty} | {lv.points} |")
    return 0


def _print_debrief(level) -> None:
    d = level.debrief or {}
    if not d:
        return
    print()
    core.banner(f"复盘 · {level.rid}", "通关之后才看的东西：手法 / 现实 / 修复 / 下一步")
    for key, label in (("took", "通用手法"), ("real", "真实世界对应"),
                       ("fix", "正确修法"), ("next", "下一步")):
        if d.get(key):
            print(core.c(f"  {label}：", "bold"))
            for line in str(d[key]).splitlines():
                print("    " + line)
            print()


def cmd_debrief(args):
    if not args:
        core.err("用法：range.py debrief <关卡>（通关后看效果最好，但也可以先看）")
        return 2
    level = core.find_level(args[0])
    if not level:
        core.err(f"没有这个关卡：{args[0]}")
        return 2
    _print_debrief(level)
    return 0


def cmd_prologue(args):
    """新手序章（4 关）：list/start/check/hint/score/reset/selftest。"""
    from range_lib import prologue
    return prologue.main(args)


COMMANDS = {
    "init": cmd_init, "list": cmd_list, "ls": cmd_list, "start": cmd_start,
    "hint": cmd_hint, "check": cmd_check, "status": cmd_status, "st": cmd_status,
    "stop": cmd_stop, "reset": cmd_reset, "score": cmd_score, "selftest": cmd_selftest,
    "domains": cmd_domains, "menu": cmd_menu, "web": cmd_web, "serve": cmd_web,
    "debrief": cmd_debrief, "catalog": cmd_catalog, "prologue": cmd_prologue,
    "assist": cmd_assist, "tracks": cmd_tracks,
}


def cmd_tools(args):
    from range_lib import tools
    return tools.main(args)


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv:
        return cmd_web([])           # 无参数 = 直接开浏览器控制台
    if argv[0] in ("-h", "--help", "help"):
        print(BANNER)
        print(__doc__)
        return 0
    name = argv[0]
    if name == "tools":
        return cmd_tools(argv[1:])
    fn = COMMANDS.get(name)
    if not fn:
        core.err(f"未知命令：{name}")
        print("可用：" + ", ".join(sorted(set(COMMANDS))) + ", tools")
        return 2
    try:
        return fn(argv[1:]) or 0
    except KeyboardInterrupt:
        core.warn("已中断")
        return 130


if __name__ == "__main__":
    sys.exit(main())
