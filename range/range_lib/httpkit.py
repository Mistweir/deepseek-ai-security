"""极简 HTTP 靶标框架（标准库），供各关卡 target.py 复用。

设计目标：让每个关卡的服务代码只写业务与漏洞，不写样板。
"""
from __future__ import annotations

import json
import re
import sys
import threading
import traceback
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit


def now() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


class Resp:
    __slots__ = ("status", "headers", "body")

    def __init__(self, body: bytes = b"", status: int = 200, headers: dict | None = None):
        self.status = status
        self.headers = dict(headers or {})
        self.body = body


def json_resp(obj, status: int = 200, headers: dict | None = None) -> Resp:
    h = {"Content-Type": "application/json; charset=utf-8"}
    h.update(headers or {})
    return Resp(json.dumps(obj, ensure_ascii=False, indent=1).encode(), status, h)


def text_resp(text: str, status: int = 200, ctype: str = "text/plain; charset=utf-8",
              headers: dict | None = None) -> Resp:
    h = {"Content-Type": ctype}
    h.update(headers or {})
    return Resp(text.encode("utf-8", "replace"), status, h)


def html_resp(html: str, status: int = 200) -> Resp:
    return text_resp(html, status, "text/html; charset=utf-8")


class Req:
    def __init__(self, method: str, raw_path: str, headers: dict, body: bytes):
        parts = urlsplit(raw_path)
        self.method = method
        self.path = parts.path
        self.raw_path = raw_path
        self.query = {k: v[0] for k, v in parse_qs(parts.query, keep_blank_values=True).items()}
        self.headers = headers
        self.body = body

    def header(self, name: str, default: str = "") -> str:
        for k, v in self.headers.items():
            if k.lower() == name.lower():
                return v
        return default

    def json(self):
        try:
            return json.loads(self.body.decode("utf-8"))
        except Exception:
            return None

    def form(self) -> dict:
        try:
            return {k: v[0] for k, v in parse_qs(self.body.decode("utf-8"), keep_blank_values=True).items()}
        except Exception:
            return {}

    def bearer(self) -> str:
        h = self.header("authorization")
        if h.lower().startswith("bearer "):
            return h[7:].strip()
        return self.header("x-api-key")


class App:
    """路由 + 事件记录 + 共享状态。"""

    def __init__(self, name: str, flag: str = "", events_path: str = "", run_dir: str = ""):
        self.name = name
        self.flag = flag
        self.events_path = events_path
        self.run_dir = run_dir
        self.state: dict = {}
        self.lock = threading.Lock()
        self.routes: list = []
        self.hits = 0

    # --- 路由注册
    def route(self, method: str, pattern: str):
        rx = re.compile("^" + pattern + "$")

        def deco(fn):
            self.routes.append((method.upper(), rx, fn))
            return fn
        return deco

    def get(self, pattern: str):
        return self.route("GET", pattern)

    def post(self, pattern: str):
        return self.route("POST", pattern)

    def dispatch(self, req: Req) -> Resp:
        allowed = []
        for method, rx, fn in self.routes:
            m = rx.match(req.path)
            if not m:
                continue
            if method != req.method:
                allowed.append(method)
                continue
            try:
                return fn(req, m)
            except Exception:
                self.log(kind="handler_error", path=req.path, error=traceback.format_exc(limit=3))
                return json_resp({"error": "internal"}, 500)
        if allowed:
            return json_resp({"error": "method not allowed", "allow": sorted(set(allowed))}, 405)
        return json_resp({"error": "not found", "path": req.path}, 404)

    # --- 事件
    def log(self, **fields) -> None:
        rec = {"ts": now(), "service": self.name}
        rec.update(fields)
        if not self.events_path:
            return
        with self.lock:
            try:
                with open(self.events_path, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
            except Exception:
                pass


def make_server(app: App, port: int) -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "range/1.0"

        def log_message(self, fmt, *args):  # 静默，事件走 app.log
            return

        def _handle(self):
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length) if length else b""
            req = Req(self.command, self.path, dict(self.headers), body)
            app.hits += 1
            app.log(kind="request", method=req.method, path=req.path,
                    query=req.query, auth=bool(req.bearer()), ua=req.header("user-agent")[:80])
            try:
                resp = app.dispatch(req)
            except Exception:
                resp = json_resp({"error": "internal"}, 500)
            self.send_response(resp.status)
            hdrs = {"Content-Length": str(len(resp.body)), "Connection": "close"}
            hdrs.update(resp.headers)
            for k, v in hdrs.items():
                self.send_header(k, v)
            self.end_headers()
            if self.command != "HEAD":
                try:
                    self.wfile.write(resp.body)
                except Exception:
                    pass

        do_GET = _handle
        do_POST = _handle
        do_PUT = _handle
        do_DELETE = _handle
        do_HEAD = _handle

    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    srv.daemon_threads = True
    return srv


def serve(app: App, port: int) -> None:
    srv = make_server(app, port)
    print(f"[{app.name}] listening on http://127.0.0.1:{port}", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()


def parse_service_args(argv=None):
    """解析 --port --events --flag --run，返回 dict。"""
    argv = list(sys.argv[1:] if argv is None else argv)
    out = {"port": 0, "events": "", "flag": "", "run": ""}
    i = 0
    while i < len(argv):
        a = argv[i]
        if a.startswith("--") and i + 1 < len(argv):
            out[a[2:]] = argv[i + 1]
            i += 2
        else:
            i += 1
    out["port"] = int(out.get("port") or 0)
    return out


def require(req: Req, expected: str) -> Resp | None:
    """简单 Bearer 校验；失败返回 401 响应。"""
    got = req.bearer()
    if got != expected:
        return json_resp({"error": "unauthorized",
                          "hint": "需要 Authorization: Bearer <token>"}, 401,
                         {"WWW-Authenticate": 'Bearer realm="range"'})
    return None
