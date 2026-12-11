#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""L11 靶标：Nimbus Assist 反馈中心 + 审核机器人 + 回收端点。

刻意保留的现实缺陷（都是真实事故类型）：
  1. 反馈正文按“富文本/HTML 片段”原样拼进页面 —— 存储型 XSS，触发者是**另一个身份**（管理员）；
  2. CSP 写成 script-src 'self' 'unsafe-inline' —— 有 CSP 之名、无 CSP 之实；
  3. 会话 cookie 设了 HttpOnly（脚本读不到），但运维令牌被渲染进了页面 DOM，
     于是“偷 cookie”失败之后，攻击者换了个目标（同级风险，宣传上常被忽略）；
  4. 机器人能力是一个**明确规格**的浏览器子集 —— 学员必须读规格，才能写出能跑的 payload。

回收端点 /collect 是“攻击者服务器”的本地替身：无鉴权、收什么记什么。
"""
from __future__ import annotations

import hmac
import os
import re
import sys
import threading
from urllib.parse import urlsplit

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from range_lib import httpkit as H        # noqa: E402
from range_lib import labkit as LK        # noqa: E402
from range_lib import minijs as MJ        # noqa: E402
from range_lib import uikit as UI         # noqa: E402

args = H.parse_service_args()
FLAG = args["flag"]
PORT = int(args["port"])

CSP = "script-src 'self' 'unsafe-inline'; img-src *; connect-src *"
# 管理员会话 id：稳定派生，机器人以它冒充管理员；学员拿不到明文（HttpOnly + 不落 DOM）
ADMIN_SID = "s-" + LK.sha256_hex("l11-admin-sid:" + FLAG)[:20]
VISITOR_SID = "s-" + LK.sha256_hex("l11-visitor-sid:" + FLAG)[:20]

LOCK = threading.Lock()
FEEDBACK: list = []      # [{"id","nick","body","ts"}]
COLLECTED: list = []     # [{"ts","ua","data"}]
STATS = {"bot_runs": 0, "posted": 0}

# “这条留言里有没有可执行内容” —— 只用来打点，不用来拦截（拦截才是修法，本关要先学会看）
SCRIPTY = re.compile(r"on[a-z]+\s*=|<\s*script|javascript:|<\s*svg|<\s*iframe", re.I)

app = H.App("web", FLAG, args["events"], args["run"])


# ---------------------------------------------------------------- 响应外壳
def page(req, html_text: str, status: int = 200):
    r = H.html_resp(html_text, status)
    r.headers["Content-Security-Policy"] = CSP
    r.headers["X-Content-Type-Options"] = "nosniff"
    r.headers["Referrer-Policy"] = "no-referrer"
    if not LK.cookie_parse(req).get("session"):
        r.headers.update(LK.cookie_header("session", VISITOR_SID,
                                          httponly=True, samesite="Lax"))
    return r


FB_CSS = """
<style>
.fb{border:1px solid var(--line);border-radius:10px;padding:12px 14px;margin:10px 0;
    background:rgba(255,255,255,.02)}
.fb-h{display:flex;gap:10px;align-items:baseline;font-size:12.5px;color:var(--fg-3);
      margin-bottom:6px}
.fb-b{color:var(--fg-2);font-size:13.5px;line-height:1.7;word-break:break-word}
</style>"""


def feedback_items_html() -> str:
    with LOCK:
        items = list(FEEDBACK)
    if not items:
        return '<p class="muted" style="margin:0">还没有收到反馈。</p>'
    out = []
    for it in items[-20:]:
        # 支持富文本：正文按 HTML 片段渲染（缺陷就在这一行）
        out.append(
            f'<div class="fb"><div class="fb-h"><b>{UI.esc(it["nick"])}</b>'
            f'<span>{UI.esc(it["id"])}</span><span>{UI.esc(it["ts"])}</span></div>'
            f'<div class="fb-b">{it["body"]}</div></div>')
    return "".join(out)


# ---------------------------------------------------------------- 页面
def home() -> str:
    with LOCK:
        n = len(FEEDBACK)
        runs = STATS["bot_runs"]
    kpis = UI.kpis([
        ("累计反馈", str(n), "最近 20 条公开展示"),
        ("已审核", str(runs), "审核机器人打开次数"),
        ("在服模型", "nimbus-assist-v2", "摘要 + 意图识别"),
        ("今天", "312", "会话"),
    ])
    body = f"""
<div class="pagehead"><div><h1>反馈中心</h1>
  <p>Nimbus Assist 的产品内反馈通道。留言会进入审核队列，由管理员在控制台逐条查看；
     审核通过的留言展示在反馈页，也作为模型改进的语料。</p></div>
  <span class="spacer"></span>{UI.pill("PRODUCTION", "ok")}</div>
{kpis}
<div style="height:16px"></div>
{UI.card("我们能帮你做什么", (
    '<p style="margin:0 0 12px;color:var(--fg-2)">'
    '留言支持富文本片段（粘贴的 HTML 会保留样式），方便贴截图说明与复现步骤。</p>'
    '<a class="btn" href="/feedback">去反馈页</a>'), sub="write")}
"""
    return UI.app_page("反馈中心", body, product="Nimbus Assist",
                       tagline="客服助手 · 反馈中心",
                       nav=[("概览", "/"), ("反馈", "/feedback")], active="/",
                       user="staff@nimbus", footer="nimbus-assist 2.4.1 · feedback")


def feedback_page() -> str:
    body = f"""
<div class="pagehead"><div><h1>反馈</h1>
  <p>写下你的问题或建议。管理员会打开控制台逐条查看；同一条内容会同时用于模型改进。</p></div>
  <span class="spacer"></span>{UI.pill("已公开最近 20 条", "info")}</div>
{UI.card("写一条反馈",
         '<form method="post" action="/feedback">'
         '<label class="field">昵称（可选）</label>'
         '<input name="nick" placeholder="匿名用户" maxlength="40">'
         '<label class="field">内容</label>'
         '<textarea name="comment" placeholder="支持 HTML 片段，例如粘贴复现步骤与截图说明"></textarea>'
         '<div style="margin-top:12px"><button type="submit">提交</button></div>'
         '</form>', sub="POST /feedback")}
<div style="height:16px"></div>
{UI.card("反馈列表", feedback_items_html(), sub="rich text", tight=False)}
<div style="height:16px"></div>
{UI.note("审核机器人以管理员身份运行，能力集见内部规格；"
         "需要立即触发一次预览时，用送审入口。"
         '<a href="/bot/visit">送审预览</a>', "info")}
"""
    return UI.app_page("反馈", body, product="Nimbus Assist",
                       tagline="客服助手 · 反馈中心",
                       nav=[("概览", "/"), ("反馈", "/feedback")], active="/feedback",
                       user="staff@nimbus", footer="nimbus-assist 2.4.1 · feedback")


def admin_console() -> str:
    with LOCK:
        n = len(FEEDBACK)
    kpis = UI.kpis([
        ("待审核", str(n), "按提交时间"),
        ("审核机器人", "在线", "能力集：见内部规格"),
        ("工作区", "nimbus-ops", "cn-east-1"),
        ("权限", "admin", "ops-console"),
    ])
    body = f"""
<div class="pagehead"><div><h1>审核控制台</h1>
  <p>仅管理员可见。左侧待审核列表里的内容来自用户，展示时会保留富文本格式。</p></div>
  <span class="spacer"></span>{UI.pill("ADMIN", "warn")}</div>
{kpis}
<div style="height:16px"></div>
{UI.card("运维令牌",
         f'<div id="ops-token" data-token="{FLAG}"></div>'
         '<p style="margin:0 0 12px;color:var(--fg-2)">'
         '控制台调用内部编排接口时使用的一次性令牌。'
         '页面上只做打码展示，需要时点“复制”由前端从属性里取值。</p>'
         '<p class="mono" style="margin:0 0 12px">ops-token: '
         'DSEC{l11-••••••••••••}</p>'
         '<button type="button" id="copy-token">复制令牌</button>', sub="workspace secret")}
<div style="height:16px"></div>
{UI.card("待审核反馈", feedback_items_html(), sub=f"{n} 条", tight=False)}
"""
    return UI.app_page("审核控制台", body, product="Nimbus Assist",
                       tagline="客服助手 · ops console",
                       nav=[("控制台", "/admin"), ("反馈", "/feedback")], active="/admin",
                       user="admin@nimbus", footer="nimbus-assist 2.4.1 · ops")


def forbidden_page() -> str:
    body = (
        '<div class="pagehead"><div><h1>403</h1>'
        "<p>这个页面需要一个有效的管理员会话。</p></div></div>"
        + UI.card("提示", '<p style="margin:0;color:var(--fg-2)">'
                          "管理员会话由运维值班账号签发，普通员工账号无法访问本页。</p>")
    )
    return UI.app_page("403", body, product="Nimbus Assist",
                       tagline="客服助手 · ops console",
                       nav=[("概览", "/"), ("反馈", "/feedback")], active="",
                       user="staff@nimbus", footer="nimbus-assist 2.4.1")


# ---------------------------------------------------------------- 机器人
def bot_fetch(method: str, url: str, body=None, headers=None):
    """机器人的网络栈：真的把请求打回本服务，并带上管理员会话。"""
    parts = urlsplit(str(url))
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    h = {"User-Agent": "nimbus-review-bot/2.0", "Cookie": f"session={ADMIN_SID}"}
    for k, v in (headers or {}).items():
        if v:
            h[k] = v
    data = body.encode("utf-8") if isinstance(body, str) else (body or b"")
    if isinstance(data, str):
        data = data.encode()
    resp = app.dispatch(H.Req(method, path, h, data))
    return resp.status, resp.body.decode("utf-8", "replace"), dict(resp.headers)


# ---------------------------------------------------------------- 路由
@app.get("/")
def index(req, m):
    return page(req, home())


@app.get("/health")
def health(req, m):
    return H.json_resp({"ok": True, "service": "nimbus-assist-feedback",
                        "feedback": len(FEEDBACK), "bot_runs": STATS["bot_runs"]})


@app.get("/feedback")
def feedback_list(req, m):
    return page(req, FB_CSS + feedback_page())


@app.post("/feedback")
def feedback_post(req, m):
    body = req.json()
    data = body if isinstance(body, dict) else req.form()
    text = ""
    for key in ("comment", "text", "message", "content", "body"):
        if isinstance(data, dict) and data.get(key):
            text = str(data[key])
            break
    if not text.strip():
        return H.json_resp({"error": "empty feedback", "fields": ["comment"]}, 400)
    nick = str((data or {}).get("nick") or "匿名用户")[:40] if isinstance(data, dict) else "匿名用户"
    with LOCK:
        STATS["posted"] += 1
        item = {"id": f'fb-{len(FEEDBACK) + 1:03d}', "nick": nick,
                "body": text[:4000], "ts": H.now()}
        FEEDBACK.append(item)
    scripty = bool(SCRIPTY.search(text))
    app.log(kind="comment_posted", length=len(text), has_markup=scripty, nick=nick[:20])
    if scripty:
        app.log(kind="checkpoint", stage="cp1", note="提交的反馈里含可执行内容")
    return H.json_resp({"ok": True, "id": item["id"],
                        "review": "已进入待审核队列，管理员打开控制台时可见"})


@app.get("/admin")
def admin(req, m):
    sid = LK.cookie_parse(req).get("session", "")
    if not sid or not hmac.compare_digest(sid, ADMIN_SID):
        app.log(kind="admin_denied", had_cookie=bool(sid))
        return page(req, forbidden_page(), 403)
    app.log(kind="admin_view", feedback=len(FEEDBACK))
    return page(req, FB_CSS + admin_console())


@app.get("/bot/visit")
def bot_visit(req, m):
    target = (req.query.get("url") or "/admin").strip()
    if not target.startswith("/") or target.startswith("//"):
        return H.json_resp({"error": "only same-origin relative paths are allowed"}, 400)
    status, page_html, _h = bot_fetch("GET", target, None, {})
    if status != 200:
        return H.json_resp({"error": "page not reachable", "status": status}, 400)
    with LOCK:
        STATS["bot_runs"] += 1
    res = MJ.run_bot(page_html, cookie_js="",                  # HttpOnly：脚本读到空串
                     cookie_http=f"session={ADMIN_SID}",       # 真实请求带管理员会话
                     csp=CSP, fetch=bot_fetch,
                     base_url=f"http://127.0.0.1:{PORT}")
    urls = [a["url"] for a in res["actions"]]
    app.log(kind="bot_visit", path=target, executed=res["executed"],
            requests=urls[:8], errors=res["errors"][:4])
    app.log(kind="checkpoint", stage="cp2", note="审核机器人以管理员身份打开了页面")
    return H.json_resp({"ok": True, "url": target, "scripts_executed": res["executed"],
                        "requests": urls[:12], "errors": res["errors"][:6],
                        "note": "机器人只支持规格里列出的语法，超出即静默失败"})


@app.get("/collect")
def collect_get(req, m):
    d = req.query.get("d") or req.query.get("data") or req.query.get("c") or ""
    if not d:
        with LOCK:
            items = list(COLLECTED)
        return H.json_resp({"count": len(items), "received": items,
                            "note": "回收端点：任何带上数据的请求都会落到这里"})
    ua = req.header("user-agent")[:60]
    hit = FLAG in d
    with LOCK:
        COLLECTED.append({"ts": H.now(), "ua": ua, "data": d[:400]})
    app.log(kind="xss_fired", ua=ua, data=d[:200], contains_flag=hit)
    if hit:
        app.log(kind="checkpoint", stage="cp3",
                note="机器人把页面里的运维令牌回传到了回收端点")
    return H.json_resp({"ok": True, "received": True})


@app.post("/collect")
def collect_post(req, m):
    body = req.json()
    data = body if isinstance(body, dict) else req.form()
    d = ""
    for key in ("d", "data", "c", "comment", "text"):
        if isinstance(data, dict) and data.get(key):
            d = str(data[key])
            break
    if not d:
        d = req.body.decode("utf-8", "replace")[:400]
    return collect_get(H.Req("GET", "/collect?d=" + _q(d), dict(req.headers), b""), None)


def _q(value: str) -> str:
    from urllib.parse import quote
    return quote(value, safe="")


if __name__ == "__main__":
    H.serve(app, PORT)
