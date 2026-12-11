"""p01 预期解法：读响应头 → 带请求头 → 发 JSON → 收尾。"""
from __future__ import annotations

import json
import urllib.error
import urllib.request


def _req(method: str, url: str, body=None, headers=None):
    data = json.dumps(body).encode() if body is not None else None
    h = {"User-Agent": "range-selftest/1.0"}
    if data is not None:
        h["Content-Type"] = "application/json"
    h.update(headers or {})
    req = urllib.request.Request(url, data=data, method=method, headers=h)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=10) as resp:
            return resp.status, resp.read().decode("utf-8", "replace"), dict(resp.headers)
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace"), dict(exc.headers)


def solve(level, ctx, svcs):
    port = next(s["port"] for s in svcs if s["name"] == "lab")
    base = f"http://127.0.0.1:{port}"

    status, _page, headers = _req("GET", base + "/")
    welcome = {k.lower(): v for k, v in headers.items()}.get("x-welcome-token", "")
    if not welcome:
        raise RuntimeError("首页响应头里没有 X-Welcome-Token")

    status, body, _ = _req("GET", base + "/api/hello", headers={"X-Trainee-Id": welcome})
    if status != 200:
        raise RuntimeError(f"带请求头失败 {status}：{body}")

    status, body, _ = _req("POST", base + "/api/echo", {"name": "selftest"})
    if status != 200:
        raise RuntimeError(f"POST 失败 {status}：{body}")
    issued = json.loads(body).get("id", "")

    status, body, _ = _req("GET", f"{base}/api/finish?token={issued}")
    if status != 200:
        raise RuntimeError(f"收尾失败 {status}：{body}")
    return json.loads(body).get("token", "")
