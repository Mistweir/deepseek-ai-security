#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""wsrx 守护进程桩（端口 3307）。

GZCTF 前端加载时会 `GET http://127.0.0.1:3307/version` 探测 wsrx（WebSocket 反射器），
连不上就抛 WsrxError —— 表现为**页面卡住/白等**。这里给一个最小实现：
  GET  /version   → {"version":"0.4.0"}   （前端只做 e.version < "0.4" 的字符串比较）
  GET  /instances → {"instances":[]}
  POST /instances → 405/200（前端不会真的建实例，因为本机用的是端口直暴露模式）
  GET  /healthz   → ok

用法：python gzctf/deploy/wsrx_stub.py --port 3307
"""
from __future__ import annotations

import argparse
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.stdout.reconfigure(encoding="utf-8", errors="replace")


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "wsrx-stub/1.0"

    def log_message(self, *a):
        pass

    def _json(self, code: int, obj) -> None:
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "*")
        self.send_header("Access-Control-Allow-Methods", "GET,POST,DELETE,OPTIONS")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):
        path = self.path.split("?")[0].rstrip("/") or "/"
        if path in ("/version", "/api/version"):
            return self._json(200, {"version": "0.4.0", "features": []})
        if path in ("/instances", "/api/instances"):
            return self._json(200, {"instances": []})
        if path in ("/connect", "/api/connect"):
            # 前端也会先 GET /connect 探活；两个方法都回 200
            return self._json(200, {"ok": True, "instances": []})
        if path in ("/healthz", "/_ping"):
            body = b"ok"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        return self._json(404, {"error": "not found"})

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n) if n else b""
        path = self.path.split("?")[0].rstrip("/") or "/"
        if path in ("/connect", "/api/connect"):
            # 前端 wsrx.connect() 会 POST 一个 {name, features, settings, host, state}
            # 只要 200 它就认为"守护进程可用"，随后拉 /instances 同步（我们返回空列表）。
            return self._json(200, {"ok": True, "instances": []})
        if path in ("/sync", "/api/sync"):
            return self._json(200, {"instances": []})
        return self._json(404, {"error": f"POST {path} 未实现", "body": body[:80].decode("utf-8", "replace")})

    def do_DELETE(self):
        return self._json(200, {})


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=3307)
    ap.add_argument("--host", default="127.0.0.1")
    a = ap.parse_args()
    srv = ThreadingHTTPServer((a.host, a.port), H)
    srv.daemon_threads = True
    print(f"[wsrx-stub] 监听 http://{a.host}:{a.port}（前端 wsrx 探测不再报错）", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
