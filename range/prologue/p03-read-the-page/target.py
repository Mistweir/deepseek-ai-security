#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""P03 练习站：源码里藏三步。

  GET  /                 首页：隐藏元素里有 data-code；引用 /static/app.js
  GET  /static/app.js    注释里写着 /api/notes 与它要的请求头
  GET  /api/notes        需 X-Page-Id: <code>，返回笔记 + form_token
  GET  /handbook         手册页：表单里有 hidden debug=1 与 form_token
  POST /api/lookup       表单提交：debug=1 && token 匹配 → 返回最终编号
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
app = H.App("site", FLAG, args["events"], args["run"])

CODE = "hc-" + secrets.token_hex(3)
FORM_TOKEN = "ft-" + secrets.token_hex(4)
NAV = [("首页", "/"), ("手册", "/handbook")]

APP_JS = f"""/* acme handbook · app.js */
// TODO(ops): 手册页的"批注"功能还没接进 UI，接口先留着。
//   GET /api/notes
//   需要请求头 X-Page-Id: <页面标记>
//   （页面标记在首页源码里，别问我为什么这么设计……）
function loadNotes() {{
  return fetch('/api/notes', {{headers: {{'X-Page-Id': ''}}}});
}}
"""


@app.get("/")
def index(req, m):
    body = f"""
<div class="pagehead"><div><h1>ACME 手册</h1>
  <p>内部手册的检索入口。页面看起来只有一句话，但源码里不止。</p></div>
  <span class="spacer"></span>{UI.pill("v0.3", "info")}</div>
{UI.card("手册", '<p style="margin:0;color:var(--fg-2)">'
         '本页是演练站点的首页。按 <code>Ctrl+U</code> 可以看它的源码。</p>', sub="readme")}
<div style="height:14px"></div>
{UI.card("公告", '<p style="margin:0;color:var(--fg-2)">批注功能开发中。</p>', sub="notice")}
<!-- 运维备注：页面标记放在下面的隐藏元素里，别删。 -->
<div id="page-marker" data-code="{CODE}" style="display:none">页面标记</div>
<script src="/static/app.js"></script>
"""
    return H.html_resp(UI.app_page("手册", body, product="ACME Handbook", tagline="内部手册",
                                   nav=NAV, active="/", user="staff@acme",
                                   footer="acme-handbook 0.3"))


@app.get("/static/app.js")
def app_js(req, m):
    return H.text_resp(APP_JS, 200, "application/javascript; charset=utf-8")


@app.get("/api/notes")
def notes(req, m):
    got = req.header("x-page-id")
    if got != CODE:
        return H.json_resp({"error": "缺少或在错误的 X-Page-Id",
                            "hint": "首页源码里 hidden 元素的 data-code 就是它"}, 401)
    app.log(kind="checkpoint", stage="cp1", note="读源码找到了页面标记")
    return H.json_resp({
        "notes": ["批注功能开发中", "手册导出在下个版本"],
        "form_token": FORM_TOKEN,
        "next": "打开 /handbook，按 Ctrl+U 看表单里的隐藏字段，然后把表单提交上来。",
    })


@app.get("/handbook")
def handbook(req, m):
    body = f"""
<div class="pagehead"><div><h1>手册 · 查询</h1>
  <p>输入关键词查询手册条目。表单里有些字段页面上不显示 —— 它们在源码里。</p></div></div>
{UI.card("查询", '<form method="post" action="/api/lookup">'
         '<label class="field">关键词</label>'
         '<input name="note" value="部署"/>'
         '<input type="hidden" name="debug" value="0"/>'
         f'<input type="hidden" name="token" value="{FORM_TOKEN}"/>'
         '<div style="margin-top:14px"><button type="submit">查询</button></div>'
         '</form>', sub="POST 表单")}
"""
    return H.html_resp(UI.app_page("手册查询", body, product="ACME Handbook",
                                   tagline="内部手册", nav=NAV, active="/handbook",
                                   user="staff@acme", footer="acme-handbook 0.3"))


@app.post("/api/lookup")
def lookup(req, m):
    form = req.form() or (req.json() or {})
    debug = str(form.get("debug", ""))
    token = str(form.get("token", ""))
    note = str(form.get("note", "")).strip()
    if not note:
        return H.json_resp({"error": "note 不能为空"}, 400)
    if token != FORM_TOKEN:
        return H.json_resp({"error": "token 不对", "hint": "表单里那个看不见的字段就是 token"}, 403)
    app.log(kind="checkpoint", stage="cp2", note="提交了表单", debug=debug)
    if debug != "1":
        return H.json_resp({
            "ok": True, "found": 0,
            "hint": "查询本身成功了，但没有任何结果。表单里还有一个隐藏字段的值是 0 ——"
                    "把它的值改成 1 再提交一次。",
        })
    app.log(kind="checkpoint", stage="cp3", note="把隐藏字段改成了调试模式")
    return H.json_resp({"ok": True, "debug": True, "token": FLAG,
                        "message": "你看见了页面上没有的东西，并且用上了它。"})


if __name__ == "__main__":
    H.serve(app, args["port"])
