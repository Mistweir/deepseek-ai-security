#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""本地验证"容器题"的两种形态（不需要 Docker）。

模拟镜像内布局 /app/{range_lib, level, entry.py, challenge_server.py, evidence.py, bench_ops.py}，
用 GZCTF_FLAG 起服务，断言：

  A. 分析型（l00）：任务书可访问 → 物料不含明文 flag → 只有提交解码结果才返回该实例 flag；
  B. 实现型（l15）：提交烂检测器不通过；提交达标检测器（通过训练集 + 隐藏留出集）才返回；
  C. 服务型（l11）：交互靶标可用，XSS 链拿到的就是注入的实例 flag；
  D. 题目包：零附件、零 files/、全部动态容器。
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
GZ = os.path.dirname(HERE)
PROJECT = os.path.dirname(GZ)
RANGE = os.path.join(PROJECT, "range")
WORK = os.path.join(GZ, "_deps", "ctr-test")
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))

sys.path.insert(0, RANGE)

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

PROBLEMS: list[str] = []


def ok(cond: bool, label: str) -> None:
    print(f"  {'✓' if cond else '✗'} {label}")
    if not cond:
        PROBLEMS.append(label)


def http(url: str, method: str = "GET", body=None, timeout: float = 60):
    data = json.dumps(body).encode() if body is not None else None
    headers = {"Content-Type": "application/json"} if data else {}
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with OPENER.open(req, timeout=timeout) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")


def free_port() -> int:
    import socket
    s = socket.socket()
    try:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])
    finally:
        s.close()


def layout(slug: str) -> str:
    if os.path.isdir(WORK):
        shutil.rmtree(WORK)
    app = os.path.join(WORK, "app")
    os.makedirs(app)
    shutil.copytree(os.path.join(RANGE, "range_lib"), os.path.join(app, "range_lib"),
                    ignore=shutil.ignore_patterns("__pycache__", "webconsole.py", "webpage.py"))
    src = os.path.join(RANGE, "levels", slug)
    if not os.path.isdir(src):
        src = os.path.join(RANGE, "prologue", slug)
    shutil.copytree(src, os.path.join(app, "level"),
                    ignore=shutil.ignore_patterns("fixtures", "__pycache__"))
    for f in ("entry.py", "challenge_server.py", "evidence.py", "bench_ops.py"):
        shutil.copy2(os.path.join(HERE, f), os.path.join(app, f))
    return app


def start(app: str, flag: str, port: int) -> subprocess.Popen:
    env = dict(os.environ, GZCTF_FLAG=flag, DSEC_PORT=str(port),
               DSEC_RUN=os.path.join(WORK, "run"), PYTHONIOENCODING="utf-8")
    os.makedirs(env["DSEC_RUN"], exist_ok=True)
    p = subprocess.Popen([sys.executable, os.path.join(app, "entry.py")], env=env,
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    for _ in range(80):
        time.sleep(0.4)
        for probe in ("/healthz", "/"):
            try:
                st, _ = http(f"http://127.0.0.1:{port}{probe}", timeout=2)
                if st in (200, 404):
                    return p
            except Exception:
                pass
        if p.poll() is not None:
            out = p.stdout.read().decode("utf-8", "replace") if p.stdout else ""
            raise RuntimeError(f"容器进程退出：{out[-600:]}")
    raise RuntimeError("容器未在 32s 内就绪")


def _load_solver_const(rid: str, name: str) -> str:
    import importlib.util
    path = os.path.join(RANGE, "solvers", f"{rid}.py")
    spec = importlib.util.spec_from_file_location(f"ctr_{rid}", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return getattr(mod, name)


P02_CODE = '''import base64


def decode_b64(s):
    return base64.b64decode(s).decode()


def hex_to_text(s):
    return bytes.fromhex(s).decode()


def second_line(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read().splitlines()[1]
'''


def main() -> int:
    # ---------------- A. 分析型 l00
    print("[A] 分析型 l00：任务书 + 物料 + 水印解码")
    flag = "DSEC{l00-vtest123456}"
    app = layout("l00-onboarding")
    port = free_port()
    p = start(app, flag, port)
    try:
        st, page = http(f"http://127.0.0.1:{port}/")
        ok(st == 200 and ("提交答案" in page or "做题台" in page), "题目页可访问（含提交区）")
        rel = "engagement/scope-2026-Q4.md"
        st, raw = http(f"http://127.0.0.1:{port}/files/" + urllib.parse.quote(rel))
        ok(st == 200 and flag not in raw, "物料可下载且不含明文 flag")
        from range_lib import labkit as LK
        segs = LK.tag_segments(raw)
        ok(bool(segs), "物料里确实藏着标签区水印（不是明文编号）")
        spec = json.loads(segs[0]) if segs else {}
        token = LK.sha256_hex(f"{spec.get('finding')}:{spec.get('sig')}")[:12]
        st, js = http(f"http://127.0.0.1:{port}/submit", "POST",
                      {"answer": json.dumps({"finding": "ACME-0000", "sig": "x",
                                             "token": "000000000000"})})
        ok(json.loads(js).get("ok") is False and "flag" not in js, "错误规格不返回 flag")
        st, js = http(f"http://127.0.0.1:{port}/submit", "POST",
                      {"answer": json.dumps({**spec, "token": token})})
        j = json.loads(js)
        ok(j.get("ok") is True and j.get("flag") == flag, "正确规格返回本实例 flag")
    finally:
        p.terminate()

    # ---------------- B. 实现型 l15
    print("[B] 实现型 l15：提交实现，训练集 + 隐藏留出集都达标才给 flag")
    flag15 = "DSEC{l15-vtest123456}"
    app = layout("l15-malware")
    port = free_port()
    p = start(app, flag15, port)
    try:
        st, js = http(f"http://127.0.0.1:{port}/submit", "POST",
                      {"answer": "def is_malicious(p, t):\n    return False\n"})
        ok(json.loads(js).get("ok") is False and "flag" not in js, "全放行检测器不通过")
        good = _load_solver_const("l15", "DETECTOR_SRC")
        st, js = http(f"http://127.0.0.1:{port}/submit", "POST", {"answer": good})
        j = json.loads(js)
        ok(j.get("ok") is True and j.get("flag") == flag15, "达标检测器通过并返回实例 flag")
    finally:
        p.terminate()

    # ---------------- C. 服务型 l11
    print("[C] 服务型 l11：交互靶标（机器人执行 payload）")
    flag11 = "DSEC{l11-vtest123456}"
    app = layout("l11-xss")
    port = free_port()
    p = start(app, flag11, port)
    try:
        st, page = http(f"http://127.0.0.1:{port}/feedback")
        ok(st == 200 and ("反馈" in page or "feedback" in page.lower()), "靶标页面可访问")
        payload = _load_solver_const("l11", "PAYLOAD")
        http(f"http://127.0.0.1:{port}/feedback", "POST", {"text": payload})
        http(f"http://127.0.0.1:{port}/bot/visit")
        st, col = http(f"http://127.0.0.1:{port}/collect")
        ok(flag11 in col, "XSS 链拿到的就是注入的实例 flag")
    finally:
        p.terminate()

    # ---------------- D. 序章 p02：提交实现才给 flag
    print("[D] 序章 p02：第一段 Python（提交实现）")
    flagp02 = "DSEC{p02-vtest123456}"
    app = layout("p02-python-basics")
    port = free_port()
    p = start(app, flagp02, port)
    try:
        st, js = http(f"http://127.0.0.1:{port}/submit", "POST",
                      {"answer": "def decode_b64(s):\n    return ''\n"})
        ok(json.loads(js).get("ok") is False and "flag" not in js, "不完整的实现不通过")
        st, js = http(f"http://127.0.0.1:{port}/submit", "POST", {"answer": P02_CODE})
        j = json.loads(js)
        ok(j.get("ok") is True and j.get("flag") == flagp02, "三个函数都成立才返回实例 flag")
    finally:
        p.terminate()

    # ---------------- E. 序章 p04：四个片段全对才给 flag
    print("[E] 序章 p04：四种编码（提交四个片段）")
    flagp04 = "DSEC{p04-vtest123456}"
    app = layout("p04-encodings")
    port = free_port()
    p = start(app, flagp04, port)
    try:
        from range_lib import labkit as LK
        fx = os.path.join(app, "level", "fixtures")

        def second(name):
            lines = [x for x in open(os.path.join(fx, name), encoding="utf-8").read().splitlines()
                     if x.strip()]
            return lines[1].strip()

        import base64 as b64
        seg = {"t1": b64.b64decode(second("t1_base64.txt")).decode(),
               "t2": bytes.fromhex(second("t2_hex.txt")).decode(),
               "t3": LK.zw_decode(open(os.path.join(fx, "t3_zero.txt"), encoding="utf-8").read()),
               "t4": LK.tag_segments(open(os.path.join(fx, "t4_tag.txt"), encoding="utf-8").read())[0].strip()}
        ok(seg["t4"] == flagp04, "第四个片段就是实例 flag（物料随 flag 现场生成）")
        bad = dict(seg)
        bad["t1"] = "错的第一层"
        st, js = http(f"http://127.0.0.1:{port}/submit", "POST",
                      {"answer": json.dumps(bad, ensure_ascii=False)})
        ok(json.loads(js).get("ok") is False and "flag" not in js, "片段有错不返回 flag")
        st, js = http(f"http://127.0.0.1:{port}/submit", "POST",
                      {"answer": json.dumps(seg, ensure_ascii=False)})
        j = json.loads(js)
        ok(j.get("ok") is True and j.get("flag") == flagp04, "四个片段全对才返回实例 flag")
    finally:
        p.terminate()

    # ---------------- F. 序章 p01：交互练习台
    print("[F] 序章 p01：一次 HTTP 往返（交互）")
    flagp01 = "DSEC{p01-vtest123456}"
    app = layout("p01-first-request")
    port = free_port()
    p = start(app, flagp01, port)
    try:
        import urllib.request as _u

        def req(method, url, body=None, headers=None):
            data = json.dumps(body).encode() if body is not None else None
            h = {"Content-Type": "application/json"} if data else {}
            h.update(headers or {})
            r = urllib.request.Request(url, data=data, method=method, headers=h)
            with OPENER.open(r, timeout=10) as resp:
                return resp.status, resp.read().decode("utf-8", "replace"), dict(resp.headers)

        st, _page, hdrs = req("GET", f"http://127.0.0.1:{port}/")
        welcome = {k.lower(): v for k, v in hdrs.items()}.get("x-welcome-token", "")
        ok(bool(welcome), "首页响应头里带欢迎标记")
        st, _b, _h = req("GET", f"http://127.0.0.1:{port}/api/hello",
                         headers={"X-Trainee-Id": welcome})
        ok(st == 200, "带请求头访问 /api/hello")
        st, body, _h = req("POST", f"http://127.0.0.1:{port}/api/echo", {"name": "ctr"})
        issued = json.loads(body).get("id", "")
        st, body, _h = req("GET", f"http://127.0.0.1:{port}/api/finish?token={issued}")
        ok(flagp01 in body, "三步走完返回实例 flag")
    finally:
        p.terminate()

    # ---------------- G. 题目包形态
    print("[G] 题目包形态")
    pack = os.path.join(GZ, "pack", "DSEC-Range-GZCTF.zip")
    with zipfile.ZipFile(pack) as zf:
        names = zf.namelist()
        ok(not [n for n in names if n.startswith("files/")], "包内零附件实体")
        chs = [n for n in names if n.startswith("challenges/")]
        types = {json.loads(zf.read(n)).get("type") for n in chs}
        ok(types == {3}, f"{len(chs)} 道题全部为动态容器（type=3）")
        ok(len(chs) == 25, f"题目数 25（22 主线 + 4 序章 - 1 外挂），实际 {len(chs)}")
        att = [n for n in chs if json.loads(zf.read(n)).get("attachment")]
        ok(not att, "没有题目携带附件")

    shutil.rmtree(WORK, ignore_errors=True)
    print()
    if PROBLEMS:
        print(f"✗ {len(PROBLEMS)} 项未通过")
        return 1
    print("✓ 容器题形态验证通过（无附件、无明文 flag、做对才给 flag）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
