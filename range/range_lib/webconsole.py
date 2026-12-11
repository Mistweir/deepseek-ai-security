"""本地 Web 控制台：把靶场做成"打开浏览器就能打"的样子。

设计目标（针对"还要在文件夹里找文件"的反馈）：
  - 关卡列表 / 简报 / 目标服务 / 提示 / 提交 flag / 进度 / 计分 —— 全在网页里；
  - 静态关卡的 fixtures 直接在浏览器里浏览、预览、下载；
  - 服务型关卡一键启动，并可**在页面内构造 HTTP 请求**（不用 curl）；
  - 只监听 127.0.0.1，不做鉴权（本地教学环境）。
"""
from __future__ import annotations

import base64
import html
import importlib.util
import json
import os
import re
import threading
import traceback
import urllib.error
import urllib.parse
import urllib.request

from . import core
from . import httpkit as H
from .webpage import PAGE

_MD = {"fn": None}


def md_to_html(text: str) -> str:
    """复用项目自带的 Markdown 渲染器（meta/build_site.py），保持站点风格一致。"""
    if _MD["fn"] is None:
        path = os.path.join(core.PROJECT_DIR, "meta", "build_site.py")
        fn = None
        if os.path.exists(path):
            try:
                spec = importlib.util.spec_from_file_location("range_build_site", path)
                mod = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(mod)
                fn = getattr(mod, "md_to_html", None)
            except Exception:
                fn = None
        _MD["fn"] = fn or _fallback_md
    return _MD["fn"](text)


def _fallback_md(text: str) -> str:
    out = []
    for line in text.replace("\r\n", "\n").split("\n"):
        s = line.strip()
        if not s:
            continue
        m = re.match(r"^(#{1,6})\s+(.*)$", s)
        if m:
            n = len(m.group(1))
            out.append(f"<h{n}>{html.escape(m.group(2))}</h{n}>")
        elif s.startswith(("-", "*")):
            out.append("<p>• " + html.escape(s[1:].strip()) + "</p>")
        else:
            out.append("<p>" + html.escape(s) + "</p>")
    return "\n".join(out)


# ---------------------------------------------------------------- 数据层

def _levels() -> list:
    return core.discover_levels()


def _prologue() -> list:
    return core.prologue_levels()


def _level(rid: str):
    """主线与序章共用同一套控制台端点。"""
    return core.find_level(rid) or core.find_level(rid, core.PROLOGUE_DIR)


def _prereq(rid: str, lv, st: dict):
    lv_list = _prologue() if str(lv.rid).startswith("p") else _levels()
    return core.prerequisite_ok(lv_list, lv, st)


def _level_payload(lv, st: dict) -> dict:
    ls = core.level_state(st, lv.rid)
    ctx = core.Ctx(lv, st)
    services = []
    for name, port in list((ls.get("services") or {}).items()):
        if name in (lv.rid,):
            continue
        if core.port_open(int(port)):
            services.append({"name": name, "port": int(port), "url": f"http://127.0.0.1:{port}/"})
    solved = bool(ls.get("solved"))
    return {
        "id": lv.rid,
        "title": lv.title,
        "domain": lv.domain,
        "module": lv.module,
        "lab": lv.lab,
        "difficulty": lv.difficulty,
        "points": lv.points,
        "kind": lv.kind,
        "summary": lv.summary,
        "objective": lv.objective,
        "teach": lv.teach,
        "tools": lv.tools,
        "skills": lv.skills,
        "steps": ctx.stage_table(),
        "track": lv.track,
        "eta": lv.eta,
        "prereq": lv.prereq,
        "assist_total": len(lv.assist),
        "assist_used": int(ls.get("assist_used", 0)),
        "debrief": lv.debrief if solved else {},
        "solved": solved,
        "hints_used": int(ls.get("hints", 0)),
        "hints_total": len(lv.hints),
        "checks": int(ls.get("checks", 0)),
        "services": services,
        "unlocked": _prereq(lv.rid, lv, st)[0],
        "earned": max(0, lv.points - 5 * int(ls.get("hints", 0))) if solved else 0,
    }


def _fixture_entries(lv, rel: str) -> dict:
    root = os.path.join(lv.dir, "fixtures")
    if not os.path.isdir(root):
        return {"type": "none", "path": "", "entries": [],
                "note": "本关没有 fixtures 目录（服务型关卡的物料由 target.py 运行时生成）"}
    base = os.path.realpath(root)
    target = os.path.realpath(os.path.join(base, rel or ""))
    if not (target == base or target.startswith(base + os.sep)):
        return {"error": "path outside fixtures"}
    if not os.path.exists(target):
        return {"error": "not found"}
    if os.path.isdir(target):
        items = []
        for name in sorted(os.listdir(target)):
            p = os.path.join(target, name)
            items.append({
                "name": name,
                "dir": os.path.isdir(p),
                "size": 0 if os.path.isdir(p) else os.path.getsize(p),
                "rel": os.path.relpath(p, base).replace("\\", "/"),
            })
        return {"type": "dir", "path": rel, "entries": items}
    size = os.path.getsize(target)
    relpath = os.path.relpath(target, base).replace("\\", "/")
    name = os.path.basename(target).lower()
    raw_url = f"/raw/{lv.rid}/{urllib.parse.quote(relpath)}"
    dl_url = f"/files/{lv.rid}/{urllib.parse.quote(relpath)}"
    if size > 400_000:
        return {"type": "binary", "path": relpath, "size": size,
                "download": dl_url, "raw": raw_url}
    raw = open(target, "rb").read()
    try:
        text = raw.decode("utf-8")
        binary = False
    except UnicodeDecodeError:
        text = base64.b64encode(raw[:200_000]).decode()
        binary = True
    payload = {"type": "file", "path": relpath, "size": size, "binary": binary,
               "content": text, "download": dl_url, "raw": raw_url,
               "kind": "binary" if binary else "markdown" if name.endswith((".md", ".markdown"))
                       else "text"}
    if not binary and payload["kind"] == "markdown":
        payload["html"] = md_to_html(text)
    return payload


def _allowed_ports(lv, st: dict) -> set:
    ls = core.level_state(st, lv.rid)
    return {int(p) for p in (ls.get("services") or {}).values()}


# ---------------------------------------------------------------- 控制台应用

def build_app() -> H.App:
    app = H.App("console", "", "", "")
    st_holder: dict = {"st": None}

    def state():
        if st_holder["st"] is None:
            st_holder["st"] = core.load_state()
        return st_holder["st"]

    def refresh():
        st_holder["st"] = core.load_state()
        return st_holder["st"]

    # ---------------- 页面
    @app.get("/")
    def index(req, m):
        return H.html_resp(PAGE)

    @app.get("/favicon.ico")
    def favicon(req, m):
        return H.Resp(b"", 204, {"Content-Type": "image/x-icon"})

    # ---------------- 状态
    @app.get("/api/state")
    def api_state(req, m):
        st = refresh()
        levels = _levels()
        items = [_level_payload(lv, st) for lv in levels]
        pro = [_level_payload(lv, st) for lv in _prologue()]
        score, total = core.total_score(st, levels)
        return H.json_resp({
            "levels": items,
            "prologue": pro,
            "score": score, "total": total,
            "solved": core.solved_count(st),
            "count": len(levels),
            "current": next((i["id"] for i in items if not i["solved"]), None),
        })

    @app.get("/api/level/([a-z0-9]+)")
    def api_level(req, m):
        rid = m.group(1)
        lv = _level(rid)
        if not lv:
            return H.json_resp({"error": "no such level"}, 404)
        st = refresh()
        payload = _level_payload(lv, st)
        used = payload["hints_used"]
        payload["hints"] = [{"n": i + 1, "text": t if i < used else None}
                            for i, t in enumerate(lv.hints)]
        a_used = int(payload.get("assist_used", 0))
        payload["assist"] = [{"n": i + 1, "text": t if i < a_used else None}
                             for i, t in enumerate(lv.assist)]
        readme = os.path.join(lv.dir, "README.md")
        payload["readme"] = md_to_html(open(readme, encoding="utf-8").read()) if os.path.exists(readme) else ""
        payload["fixtures"] = _fixture_entries(lv, "")
        payload["flag_format"] = "DSEC{...}"
        return H.json_resp(payload)

    # ---------------- 生命周期
    @app.post("/api/start/([a-z0-9]+)")
    def api_start(req, m):
        rid = m.group(1)
        lv = _level(rid)
        if not lv:
            return H.json_resp({"error": "no such level"}, 404)
        st = refresh()
        body = req.json() or {}
        force = bool(body.get("force"))
        ok, why = _prereq(lv.rid, lv, st)
        if not ok and not force:
            return H.json_resp({"error": why, "locked": True, "can_force": True}, 409)
        ctx = core.Ctx(lv, st)
        try:
            core.truncate_events(lv.rid)
            ctx.stop_all()
            if hasattr(lv.mod, "prepare"):
                lv.prepare(ctx)
            services = lv.start(ctx) if lv.kind == "service" else []
            core.save_state(st)
            return H.json_resp({"ok": True,
                                "services": [{"name": s["name"], "port": s["port"],
                                              "url": f"http://127.0.0.1:{s['port']}{s.get('path', '/')}",
                                              "note": s.get("note", "")} for s in services],
                                "message": "已启动" if services else "静态关卡：物料已就绪"})
        except Exception as exc:  # noqa: BLE001
            return H.json_resp({"error": f"启动失败：{exc}",
                                "trace": traceback.format_exc(limit=3)}, 500)

    @app.post("/api/stop/([a-z0-9]+)")
    def api_stop(req, m):
        lv = _level(m.group(1))
        if not lv:
            return H.json_resp({"error": "no such level"}, 404)
        st = refresh()
        ctx = core.Ctx(lv, st)
        killed = ctx.stop_all()
        core.save_state(st)
        return H.json_resp({"ok": True, "killed": killed})

    @app.post("/api/reset/([a-z0-9]+)")
    def api_reset(req, m):
        lv = _level(m.group(1))
        if not lv:
            return H.json_resp({"error": "no such level"}, 404)
        st = refresh()
        ctx = core.Ctx(lv, st)
        ctx.stop_all()
        st["levels"].pop(lv.rid, None)
        core.truncate_events(lv.rid)
        core.save_state(st)
        st = refresh()
        ctx = core.Ctx(lv, st)
        if hasattr(lv.mod, "prepare"):
            lv.prepare(ctx)
        core.save_state(st)
        return H.json_resp({"ok": True})

    # ---------------- 提示 / 提交
    @app.post("/api/hint/([a-z0-9]+)")
    def api_hint(req, m):
        rid = m.group(1)
        lv = _level(rid)
        if not lv:
            return H.json_resp({"error": "no such level"}, 404)
        st = refresh()
        ctx = core.Ctx(lv, st)
        used = int(ctx.ls.get("hints", 0))
        if used >= len(lv.hints):
            return H.json_resp({"ok": False, "message": "提示已全部用完",
                                "hints": lv.hints, "hints_used": used}, 200)
        ctx.ls["hints"] = used + 1
        core.save_state(st)
        return H.json_resp({"ok": True, "hint": lv.hints[used], "n": used + 1,
                            "hints_used": used + 1, "hints_total": len(lv.hints),
                            "penalty": 5})

    @app.post("/api/assist/([a-z0-9]+)")
    def api_assist(req, m):
        """辅助模式：免费解锁下一条"操作建议"（不含答案）。"""
        rid = m.group(1)
        lv = _level(rid)
        if not lv:
            return H.json_resp({"error": "no such level"}, 404)
        st = refresh()
        ctx = core.Ctx(lv, st)
        used = int(ctx.ls.get("assist_used", 0))
        if used >= len(lv.assist):
            return H.json_resp({"ok": False, "message": "辅助提示已全部给出",
                                "assist_used": used, "assist_total": len(lv.assist)})
        ctx.ls["assist_used"] = used + 1
        core.save_state(st)
        return H.json_resp({"ok": True, "n": used + 1, "text": lv.assist[used],
                            "assist_used": used + 1, "assist_total": len(lv.assist),
                            "penalty": 0})

    @app.post("/api/check/([a-z0-9]+)")
    def api_check(req, m):
        rid = m.group(1)
        lv = _level(rid)
        if not lv:
            return H.json_resp({"error": "no such level"}, 404)
        body = req.json() or {}
        submission = str(body.get("submission", "")).strip()
        st = refresh()
        ctx = core.Ctx(lv, st)
        ctx.ls["checks"] = int(ctx.ls.get("checks", 0)) + 1
        try:
            passed, message = lv.verify(ctx, submission)
        except Exception as exc:  # noqa: BLE001
            return H.json_resp({"error": f"判分器异常：{exc}"}, 500)
        if passed and not ctx.ls.get("solved"):
            ctx.ls["solved"] = True
            ctx.ls["solved_at"] = core.now_iso()
            st["history"].append({"rid": rid, "action": "solve", "ts": core.now_iso(),
                                  "hints": int(ctx.ls.get("hints", 0))})
            ctx.stop_all()
        earned = max(0, lv.points - 5 * int(ctx.ls.get("hints", 0))) if passed else 0
        score, total = core.total_score(st, _levels())
        # 辅助模式：连续 3 次不通过，自动给一条更具体的操作建议（免费）
        assist_hint = ""
        if not passed and int(ctx.ls.get("checks", 0)) >= 3:
            used = int(ctx.ls.get("assist_used", 0))
            if used < len(lv.assist):
                ctx.ls["assist_used"] = used + 1
                assist_hint = lv.assist[used]
        core.save_state(st)
        return H.json_resp({"passed": passed, "message": message, "earned": earned,
                            "score": score, "total": total,
                            "assist_hint": assist_hint})

    # ---------------- 观测
    @app.get("/api/events/([a-z0-9]+)")
    def api_events(req, m):
        lv = _level(m.group(1))
        if not lv:
            return H.json_resp({"error": "no such level"}, 404)
        st = refresh()
        ctx = core.Ctx(lv, st)
        evs = ctx.events()[-200:]
        return H.json_resp({"count": len(evs), "events": evs})

    @app.get("/api/domains")
    def api_domains(req, m):
        levels = _levels()
        covered: dict = {}
        for lv in levels:
            for tag in re.findall(r"§2\.\d+", lv.domain):
                covered.setdefault(tag, []).append(lv.rid)
        return H.json_resp({"matrix": [{"tag": tag, "name": name,
                                        "levels": covered.get(tag, [])}
                                       for tag, name in DOMAIN_MAP]})

    @app.get("/api/score")
    def api_score(req, m):
        st = refresh()
        levels = _levels()
        score, total = core.total_score(st, levels)
        rows = []
        for lv in levels:
            ls = core.level_state(st, lv.rid)
            rows.append({"id": lv.rid, "title": lv.title, "points": lv.points,
                         "earned": max(0, lv.points - 5 * int(ls.get("hints", 0))) if ls.get("solved") else 0,
                         "hints": int(ls.get("hints", 0)), "solved": bool(ls.get("solved"))})
        return H.json_resp({"score": score, "total": total, "rows": rows})

    # ---------------- 文件
    @app.get("/api/files/([a-z0-9]+)")
    def api_files(req, m):
        lv = _level(m.group(1))
        if not lv:
            return H.json_resp({"error": "no such level"}, 404)
        return H.json_resp(_fixture_entries(lv, req.query.get("path", "")))

    @app.get("/files/([a-z0-9]+)/(.+)")
    def raw_file(req, m):
        lv = _level(m.group(1))
        if not lv:
            return H.json_resp({"error": "no such level"}, 404)
        rel = urllib.parse.unquote(m.group(2))
        base = os.path.realpath(os.path.join(lv.dir, "fixtures"))
        target = os.path.realpath(os.path.join(base, rel))
        if not target.startswith(base + os.sep) or not os.path.isfile(target):
            return H.json_resp({"error": "not found"}, 404)
        data = open(target, "rb").read()
        name = os.path.basename(target)
        return H.Resp(data, 200, {
            "Content-Type": "application/octet-stream",
            "Content-Disposition": f'attachment; filename="{urllib.parse.quote(name)}"',
        })

    @app.get("/raw/([a-z0-9]+)/(.+)")
    def raw_inline(req, m):
        """直接在浏览器里打开（Markdown 渲染 / 文本按 UTF-8 显示）。"""
        lv = _level(m.group(1))
        if not lv:
            return H.json_resp({"error": "no such level"}, 404)
        rel = urllib.parse.unquote(m.group(2))
        base = os.path.realpath(os.path.join(lv.dir, "fixtures"))
        target = os.path.realpath(os.path.join(base, rel))
        if not target.startswith(base + os.sep) or not os.path.isfile(target):
            return H.json_resp({"error": "not found"}, 404)
        name = os.path.basename(target).lower()
        data = open(target, "rb").read()
        if name.endswith((".md", ".markdown")):
            body = ("<!doctype html><html><head><meta charset='utf-8'>"
                    "<style>body{max-width:820px;margin:36px auto;padding:0 20px;"
                    "font:15px/1.75 'Microsoft YaHei',system-ui,sans-serif;color:#1c2533}"
                    "pre{background:#f4f6fa;padding:12px;border-radius:8px;overflow:auto}"
                    "table{border-collapse:collapse}th,td{border:1px solid #d7dee9;padding:6px 9px}"
                    "code{background:#f4f6fa;padding:1px 5px;border-radius:4px}"
                    "blockquote{border-left:3px solid #2dd4bf;margin:10px 0;padding:4px 12px;color:#5b6b82}"
                    "</style></head><body>" + md_to_html(data.decode("utf-8", "replace")) + "</body></html>")
            return H.Resp(body.encode("utf-8"), 200,
                          {"Content-Type": "text/html; charset=utf-8"})
        ctype = ("text/plain; charset=utf-8" if name.endswith((".txt", ".py", ".json", ".yaml", ".yml",
                                                             ".sh", ".ps1", ".csv", ".ini", ".toml",
                                                             ".service", ".preload"))
                 else "application/octet-stream")
        return H.Resp(data, 200, {"Content-Type": ctype})

    # ---------------- 代理（页面内直接打靶标）
    @app.post("/api/proxy")
    def api_proxy(req, m):
        body = req.json() or {}
        rid = str(body.get("level", ""))
        lv = _level(rid)
        if not lv:
            return H.json_resp({"error": "no such level"}, 404)
        st = refresh()
        try:
            port = int(body.get("port"))
        except Exception:
            return H.json_resp({"error": "bad port"}, 400)
        if port not in _allowed_ports(lv, st):
            return H.json_resp({"error": "该端口不属于本关已启动的服务", "allowed":
                                sorted(_allowed_ports(lv, st))}, 403)
        path = str(body.get("path") or "/")
        if not path.startswith("/"):
            path = "/" + path
        method = str(body.get("method") or "GET").upper()
        headers = body.get("headers") or {}
        raw = body.get("body") or ""
        data = raw.encode() if isinstance(raw, str) and raw else None
        url = f"http://127.0.0.1:{port}{path}"
        try:
            r = urllib.request.Request(url, data=data, method=method, headers=headers)
            with urllib.request.urlopen(r, timeout=10) as resp:
                text = resp.read(200_000).decode("utf-8", "replace")
                return H.json_resp({"status": resp.status, "body": text,
                                    "headers": dict(resp.headers)})
        except urllib.error.HTTPError as exc:
            return H.json_resp({"status": exc.code,
                                "body": exc.read(200_000).decode("utf-8", "replace"),
                                "headers": dict(exc.headers)})
        except Exception as exc:  # noqa: BLE001
            return H.json_resp({"error": f"请求失败：{exc}"}, 502)

    # ---------------- 教师自检（后台线程）
    selftest: dict = {"running": False, "done": False, "rows": [], "passed": 0}

    @app.post("/api/selftest")
    def api_selftest_start(req, m):
        if selftest["running"]:
            return H.json_resp({"running": True, "message": "已经在跑了"})
        import io
        import contextlib

        def worker():
            selftest.update(running=True, done=False, rows=[], passed=0)
            try:
                import selftest as st_mod
                levels = _levels()
                rows = []
                for lv in levels:
                    rid, status, msg = st_mod.run_one(lv, {"version": 1, "levels": {}, "history": []})
                    rows.append({"id": rid, "status": status, "message": msg})
                    selftest["rows"] = rows
                    selftest["passed"] = sum(1 for r in rows if r["status"] == "PASS")
            except Exception as exc:  # noqa: BLE001
                selftest["rows"].append({"id": "-", "status": "ERROR", "message": str(exc)})
            finally:
                selftest["running"] = False
                selftest["done"] = True

        core.QUIET_SAVE = True
        threading.Thread(target=worker, daemon=True).start()
        return H.json_resp({"running": True})

    @app.get("/api/selftest")
    def api_selftest_get(req, m):
        return H.json_resp({"running": selftest["running"], "done": selftest["done"],
                            "passed": selftest["passed"], "rows": selftest["rows"]})

    return app


DOMAIN_MAP = [
    ("§2.1", "网络与传输安全"), ("§2.2", "Web 应用安全"), ("§2.3", "主机、端点与运行时"),
    ("§2.4", "客户端与移动安全"), ("§2.5", "容器、编排与云原生"),
    ("§2.6", "分布式存储与高性能网络"), ("§2.7", "计算硬件、嵌入式与物理侧信道"),
    ("§2.8", "无线、近场与边缘"), ("§2.9", "身份、认证与授权"),
    ("§2.10", "密码学与密钥管理"), ("§2.11", "数据安全与隐私"),
    ("§2.12", "供应链与第三方风险"), ("§2.13", "安全开发与软件质量"),
    ("§2.14", "恶意代码与对抗工程"), ("§2.15", "逆向工程与漏洞研究"),
    ("§2.16", "红队、渗透与攻防演练"), ("§2.17", "检测、响应与取证"),
    ("§2.18", "威胁情报与攻击面管理"), ("§2.19", "可用性、滥用与业务风控"),
    ("§2.20", "社会工程与人因"), ("§2.21", "合规、审计与风险管理"),
]


def serve(port: int | None = None, open_browser: bool = True) -> None:
    port = int(port or 0) or core.free_port()
    app = build_app()
    if open_browser:
        url = f"http://127.0.0.1:{port}/"
        try:
            threading.Timer(0.8, lambda: os.startfile(url) if hasattr(os, "startfile")
                            else None).start()  # noqa: S606
        except Exception:
            pass
    print(f"[console] 靶场控制台：http://127.0.0.1:{port}/", flush=True)
    print("[console] Ctrl+C 停止（靶标服务不会自动停：python range.py stop all）", flush=True)
    H.serve(app, port)
