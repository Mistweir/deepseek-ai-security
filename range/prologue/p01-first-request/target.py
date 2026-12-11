#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""P01 练习台：一个极小的服务，只用来练"一次 HTTP 往返"。

三个任务严格串起来：
  1. GET /            → 响应头 X-Welcome-Token: <welcome>
  2. GET /api/hello   → 必须带 X-Trainee-Id: <welcome>，返回一句问候
  3. POST /api/echo   → JSON {"name": "..."}，返回 {"id": "<8hex>"}
  4. GET /api/finish?token=<id> → 返回最终编号
"""
from __future__ import annotations

import os
import secrets
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from range_lib import httpkit as H    # noqa: E402
from range_lib import uikit as UI     # noqa: E402

args = H.parse_service_args()
FLAG = args["flag"]
app = H.App("lab", FLAG, args["events"], args["run"])

WELCOME = "w-" + secrets.token_hex(3)
ISSUED = {"id": ""}


def page(body: str, who: str = "") -> str:
    return UI.app_page("请求练习台", body, product="Request Lab", tagline="HTTP 入门练习",
                       nav=[("任务", "/")], active="/", user=who, footer="request-lab 0.1")


@app.get("/")
def index(req, m):
    tok = req.header("x-welcome-token") or ""
    note = ""
    if tok:
        note = UI.note("你已经带上了欢迎标记，但这一步只需要<b>读</b>它。"
                       "把 `X-Trainee-Id` 带上，去访问文档里写的那个接口。", "info")
    body = f"""
<div class="pagehead"><div><h1>任务一：读响应头</h1>
<p>这个页面的<b>响应头</b>里有一个以 <code>X-</code> 开头的欢迎标记。网页正文看不到它。</p></div></div>
{note}
{UI.card("怎么做", UI.code(
    "# 在终端里（PowerShell / bash 都行）：\\n"
    "curl.exe -i http://127.0.0.1:<port>/\\n\\n"
    "# -i 的意思是：把响应头一起打印出来。\\n"
    "# 也可以在浏览器里按 F12 → Network → 刷新，点开第一个请求 → Headers。"), sub="curl -i")}
<div style="height:14px"></div>
{UI.card("然后", '<p style="margin:0;color:var(--fg-2)">把请求头 <code>X-Trainee-Id</code> '
         '设成你读到的那个值，访问 <code>/api/hello</code>。'
         '返回的 JSON 里会有一句问候。</p>', sub="任务二")}
"""
    return H.Resp(body.encode(), 200, {
        "Content-Type": "text/html; charset=utf-8",
        "X-Welcome-Token": WELCOME,
    })


@app.get("/api/hello")
def hello(req, m):
    who = req.header("x-trainee-id")
    if not who or who != WELCOME:
        return H.json_resp({"error": "缺少或在错误的 X-Trainee-Id",
                            "hint": "回任务一：用 curl -i 看响应头里的 X-Welcome-Token"}, 401)
    app.log(kind="checkpoint", stage="cp1", note="用请求头带回了欢迎标记")
    return H.json_resp({"greeting": "你好，你已经会带请求头了。",
                        "next": "任务三：POST /api/echo，JSON 体里放 {\"name\": \"你的名字\"}，"
                                "它会返回一个 8 位十六进制编号。"})


@app.post("/api/echo")
def echo(req, m):
    body = req.json() or {}
    name = str(body.get("name") or "").strip()
    if not name:
        return H.json_resp({"error": "请求体里要有 name 字段",
                            "hint": "curl -X POST -H \"Content-Type: application/json\" "
                                    "-d '{\"name\":\"你的名字\"}' <地址>"}, 400)
    ISSUED["id"] = secrets.token_hex(4)
    app.log(kind="checkpoint", stage="cp2", note="成功提交 JSON 请求体", name=name[:20])
    return H.json_resp({"id": ISSUED["id"], "name": name,
                        "next": "把这个 id 拼到 /api/finish?token=<id> 后面，访问它。"})


@app.get("/api/finish")
def finish(req, m):
    tok = str(req.query.get("token", ""))
    if not ISSUED["id"] or tok != ISSUED["id"]:
        return H.json_resp({"error": "token 不对", "hint": "先完成 /api/echo，拿它返回的 id"}, 400)
    app.log(kind="checkpoint", stage="cp3", note="把编号带到了收尾接口")
    return H.json_resp({"ok": True, "token": FLAG,
                        "message": "三个动作都完成了：读头 → 带头 → 发 JSON → 收尾。"})


if __name__ == "__main__":
    H.serve(app, args["port"])
