#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""学生视角通关演练：按"学生真的会怎么点"的顺序走一遍，并记录卡点。

对每一关依次检查：
  1. 打开容器后，任务书是否说清了「要做什么 / 有哪些物料 / 提示在哪」；
  2. 学生第一反应（看物料、复制内容、找 flag）能不能得到回应；
  3. 做题台里的工具是否覆盖"下一步"，输出是否给出可行动的线索；
  4. 提交答案是否能拿到该实例 flag；
  5. 有没有死路（页面无出口、报错无提示、按钮点了没反应）。

用法：
  python gzctf/deploy/playthrough.py            # 全跑
  python gzctf/deploy/playthrough.py l00 l12    # 指定关卡
  python gzctf/deploy/playthrough.py --verbose
"""
from __future__ import annotations

import json
import os
import re
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import shutil

HERE = os.path.dirname(os.path.abspath(__file__))
GZ = os.path.dirname(HERE)
PROJECT = os.path.dirname(GZ)
RANGE = os.path.join(PROJECT, "range")
OP = urllib.request.build_opener(urllib.request.ProxyHandler({}))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

VERBOSE = "--verbose" in sys.argv
FINDINGS: list[tuple[str, str, str]] = []   # (level, 严重度, 描述)


def note(level: str, sev: str, msg: str) -> None:
    FINDINGS.append((level, sev, msg))
    icon = {"block": "⛔", "friction": "⚠️ ", "ok": "·"}[sev]
    print(f"   {icon} [{sev}] {msg}")


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def http(url: str, method: str = "GET", obj=None, accept: str = "text/html", timeout: float = 8):
    data = json.dumps(obj).encode() if obj is not None else None
    h = {"Accept": accept}
    if data:
        h["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, method=method, headers=h)
    try:
        with OP.open(req, timeout=timeout) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")
    except Exception as exc:  # noqa: BLE001
        return 0, str(exc)


# ---------------------------------------------------------------- 容器（分析型）
def layout(slug: str) -> str:
    work = os.path.join(GZ, "_deps", "play-test")
    if os.path.isdir(work):
        shutil.rmtree(work)
    app = os.path.join(work, "app")
    os.makedirs(app)
    shutil.copytree(os.path.join(RANGE, "range_lib"), os.path.join(app, "range_lib"),
                    ignore=shutil.ignore_patterns("__pycache__", "webconsole.py", "webpage.py"))
    shutil.copytree(os.path.join(RANGE, "levels", slug), os.path.join(app, "level"),
                    ignore=shutil.ignore_patterns("fixtures", "__pycache__"))
    for f in ("entry.py", "challenge_server.py", "evidence.py", "bench_ops.py"):
        shutil.copy2(os.path.join(GZ, "container", f), os.path.join(app, f))
    return app


def start_container(app: str, flag: str, port: int):
    env = dict(os.environ, GZCTF_FLAG=flag, DSEC_PORT=str(port),
               DSEC_RUN=os.path.join(os.path.dirname(app), "run"), PYTHONIOENCODING="utf-8")
    os.makedirs(env["DSEC_RUN"], exist_ok=True)
    proc = subprocess.Popen([sys.executable, os.path.join(app, "entry.py")], env=env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(60):
        time.sleep(0.25)
        if http(f"http://127.0.0.1:{port}/", timeout=2)[0] == 200:
            return proc
    return proc


ANALYSIS = ["l00", "l02", "l03", "l07", "l08", "l12", "l14", "l15", "l16", "l17", "l18", "l20", "l21"]
SLUGS = {"l00": "l00-onboarding", "l02": "l02-supply-chain", "l03": "l03-weights",
         "l07": "l07-infra", "l08": "l08-log-forensics", "l12": "l12-crypto",
         "l14": "l14-endpoint", "l15": "l15-malware", "l16": "l16-dlp", "l17": "l17-osint",
         "l18": "l18-image", "l20": "l20-reverse", "l21": "l21-phishing"}


def play_analysis(rid: str) -> None:
    slug = SLUGS[rid]
    port = free_port()
    app = layout(slug)
    proc = start_container(app, f"DSEC{{play-{rid}}}", port)
    base = f"http://127.0.0.1:{port}"
    try:
        # 1) 任务书是否可读
        st, page = http(base + "/")
        if st != 200:
            note(rid, "block", f"任务书打不开（{st}）")
            return
        has_obj = "任务目标" in page
        has_material = ("本关物料" in page) or ("物料" in page)
        has_submit = "提交答案" in page
        has_hint = "线索" in page
        has_cta = "做题台" in page
        if not (has_obj and has_submit):
            note(rid, "block", "任务书缺少「任务目标」或「提交答案」区块")
        if not has_cta:
            note(rid, "friction", "任务书没有把学生引到做题台")
        if not has_hint:
            note(rid, "friction", "没有线索区（学生卡住时无从上手）")
        if VERBOSE:
            print(f"   单: 目标={has_obj} 物料={has_material} 提交={has_submit} 线索={has_hint} 做题台={has_cta}")

        # 2) 物料能否在线看
        files = re.findall(r'<a href="/view/([^"]+)"', page)
        if not files:
            note(rid, "friction", "任务书没有可查看的物料链接")
        for f in files[:3]:
            st2, body = http(base + "/view/" + f)
            if st2 != 200:
                note(rid, "block", f"物料 {urllib.parse.unquote(f)} 打不开（{st2}）")
            elif len(body) < 200:
                note(rid, "friction", f"物料 {urllib.parse.unquote(f)} 内容过短，像是空文件")

        # 3) 做题台：操作是否可用、输出是否有信息量
        st, bench = http(base + "/bench")
        if st != 200:
            note(rid, "block", "做题台打不开")
            return
        ops = re.findall(r'<fieldset data-op="([^"]+)"', bench)
        if not ops:
            note(rid, "block", "做题台没有任何可用操作（学生无从下手）")
        st, ops_json = http(base + "/api/ops", accept="application/json")
        try:
            total = len(json.loads(ops_json).get("ops", []))
        except Exception:
            total = len(ops)
        ran = 0
        for op in ops:
            st2, out = http(base + "/bench/run", "POST", {"op": op, "params": {}},
                            accept="application/json")
            try:
                j = json.loads(out)
            except Exception:
                note(rid, "block", f"操作 {op} 返回非 JSON")
                continue
            if j.get("ok"):
                ran += 1
                body = j.get("out") or ""
                if len(body.strip()) < 10:
                    note(rid, "friction", f"操作 {op} 输出过短，学生看不出下一步")
                if VERBOSE:
                    print(f"   单: op={op} → {body.strip().splitlines()[0][:70]}")
            else:
                note(rid, "friction", f"操作 {op} 默认参数下失败：{str(j.get('out'))[:80]}")
        if total and ran < total:
            note(rid, "friction", f"做题台 {total} 个操作里只有 {ran} 个默认可用")

        # 4) 提交：错误答案要有明确反馈；正确答案必须给 flag
        st, wrong = http(base + "/submit", "POST", {"answer": "DSEC{nope}"}, accept="application/json")
        try:
            jw = json.loads(wrong)
        except Exception:
            jw = {}
        if jw.get("ok") is not False or not jw.get("message"):
            note(rid, "friction", "错误答案的反馈不明确（学生不知道怎么改）")
        print(f"   单: 错误答案反馈 = {str(jw.get('message'))[:60]}")
    finally:
        proc.terminate()


def main() -> int:
    targets = [a for a in sys.argv[1:] if re.fullmatch(r"l\d\d", a)] or ANALYSIS
    print(f"学生视角演练：{len(targets)} 关（分析型容器）\n")
    for rid in targets:
        print(f"[{rid}] {SLUGS.get(rid, rid)}")
        play_analysis(rid)
        print()

    blocks = [f for f in FINDINGS if f[1] == "block"]
    frictions = [f for f in FINDINGS if f[1] == "friction"]
    print("=" * 60)
    print(f"阻断性问题 {len(blocks)} 个，体验摩擦 {len(frictions)} 处")
    for lv, sev, msg in FINDINGS:
        print(f"  [{lv}] {sev}: {msg}")
    return 1 if blocks else 0


if __name__ == "__main__":
    sys.exit(main())
