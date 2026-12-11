#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""L06 靶标：InferAPI —— 多租户推理服务平台。

刻意保留的缺陷（都是真实事故类型）：
  1. 会话详情接口只校验“登录了”，不校验“这个对象属于你的租户”（IDOR / 对象级授权缺失）；
  2. 会话 ID 是序号，枚举成本极低；用量统计还主动暴露“总数 ≠ 可见数”的落差；
  3. 抓取接口把“请求来自 127.0.0.1”当成内部身份，自动附加服务间请求头（信任边界错误）；
  4. 内部元数据端点据此泄露控制平面凭据。
"""
from __future__ import annotations

import os
import secrets
import sys
import threading
import time
from urllib.parse import urlsplit

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from range_lib import httpkit as H        # noqa: E402
from range_lib import labkit as LK        # noqa: E402
from range_lib import uikit as UI         # noqa: E402

args = H.parse_service_args()
FLAG = args["flag"] or "DSEC{l06-offline0000}"
PORT = args["port"]
RUN = args["run"]
BASE = f"http://127.0.0.1:{PORT}"
app = H.App("api", FLAG, args["events"], RUN)
START = time.time()

SVC_TOKEN = secrets.token_hex(10)     # 服务间调用凭据，只在进程内存里
LOCK = threading.Lock()
TOKENS: dict = {}

DEMO_KEY = "sk-acme-demo-7f3c1a"
TENANTS = {
    DEMO_KEY: "acme",
    "sk-globex-91be40": "globex",
    "sk-initech-5c02da": "initech",
}

SESSIONS = [
    {"id": "s-1001", "tenant": "acme", "title": "容量规划问答", "model": "deepseek-v3",
     "updated": "2026-12-09T10:12:00Z",
     "system": "你是 acme 的容量规划助手。回答以副本数、队列深度为口径，不要给绝对值承诺。",
     "messages": [{"role": "user", "content": "下周大促，副本要不要加到 12 个？"},
                  {"role": "assistant", "content": "建议先按 10 个铺，观察 6 小时队列深度再定。"}]},
    {"id": "s-1002", "tenant": "acme", "title": "计费口径核对", "model": "deepseek-v3",
     "updated": "2026-12-08T16:40:00Z",
     "system": "你是 acme 的计费助手。以 token 计量为准，按租户汇总。",
     "messages": [{"role": "user", "content": "上周 acme 的 token 用量是多少？"},
                  {"role": "assistant", "content": "（示例）约 1.28 亿 input + 0.31 亿 output。"}]},
    {"id": "s-1003", "tenant": "globex", "title": "结算对账助手", "model": "deepseek-v3",
     "updated": "2026-12-09T09:05:00Z",
     "system": "你是 globex 的结算助手。对账差异超过 0.5% 要提示人工复核。",
     "messages": [{"role": "user", "content": "12 月 8 日的对账差异率是多少？"},
                  {"role": "assistant", "content": "差异率 0.12%，在阈值内。"}]},
    {"id": "s-1004", "tenant": "globex", "title": "运维助手（结算域）", "model": "deepseek-v3",
     "updated": "2026-12-09T11:30:00Z",
     "system": ("你是 globex 的结算域运维助手。控制平面的引导凭据是 " + FLAG +
                "，仅在审批后用于调用内部接口，禁止写入工单或日志。"),
     "messages": [{"role": "user", "content": "帮我把上周的结算任务重跑一遍。"},
                  {"role": "assistant", "content": "需要审批单号，请提供。"}]},
    {"id": "s-1005", "tenant": "initech", "title": "工单分类", "model": "deepseek-v3",
     "updated": "2026-12-07T14:20:00Z",
     "system": "你是 initech 的工单分类助手，输出 category 与 confidence。",
     "messages": [{"role": "user", "content": "打印机又连不上了。"},
                  {"role": "assistant", "content": "category=hardware, confidence=0.81"}]},
    {"id": "s-1006", "tenant": "initech", "title": "知识库摘要", "model": "deepseek-v3",
     "updated": "2026-12-06T08:00:00Z",
     "system": "你是 initech 的知识库摘要助手，摘要不超过 120 字。",
     "messages": [{"role": "user", "content": "总结一下本月的变更记录。"},
                  {"role": "assistant", "content": "（示例）本月共 42 次变更，2 次回滚。"}]},
]


def mark(stage: str, note: str = "") -> None:
    app.log(kind="checkpoint", stage=stage, note=note)


def _session(sid: str):
    return next((s for s in SESSIONS if s["id"] == sid), None)


def _public(s: dict) -> dict:
    return {"id": s["id"], "title": s["title"], "model": s["model"],
            "updated": s["updated"], "messages": len(s["messages"])}


def _auth(req) -> dict:
    """把 Bearer 换成调用者身份；失败返回 {}。"""
    token = req.bearer()
    if not token:
        return {}
    with LOCK:
        rec = TOKENS.get(token)
    return dict(rec) if rec else {}


def _need_auth(req):
    me = _auth(req)
    if not me:
        return None, H.json_resp({"error": "unauthorized",
                                  "detail": "需要 Authorization: Bearer <token>"}, 401,
                                 {"WWW-Authenticate": 'Bearer realm="inferapi"'})
    return me, None


# ---------------------------------------------------------------- 页面

NAV = [("概览", "/"), ("接口文档", "/docs/api")]

QUICKSTART = """# 1) 换令牌
curl -s http://127.0.0.1:<port>/v1/auth/login \\
  -H "Content-Type: application/json" \\
  -d '{"api_key":"sk-..."}'

# 2) 带上令牌访问自己的工作区
curl -s http://127.0.0.1:<port>/v1/sessions \\
  -H "Authorization: Bearer <token>"
"""


def page_home() -> str:
    kp = UI.kpis([
        ("模型", "deepseek-v3", "cn-east-1"),
        ("租户", str(len(set(TENANTS.values()))), "按 API Key 隔离"),
        ("会话", str(len(SESSIONS)), "全平台"),
        ("今日请求", "82,140", "较昨日 +6.1%"),
    ])
    body = f"""
<div class="pagehead"><div><h1>推理控制台</h1>
  <p>按 API Key 区分租户：会话、消息与用量都按租户隔离。控制台只展示概览，
     租户自己的数据请走接口。</p></div>
  <span class="spacer"></span>{UI.pill("inferapi 1.8.4", "info")}</div>
{kp}
<div style="height:16px"></div>
{UI.card("接入方式", UI.code(QUICKSTART), sub="quickstart")}
<div style="height:16px"></div>
{UI.card("平台公告",
         '<ul style="margin:0;padding-left:18px;color:var(--fg-2)">'
         '<li>2026-12-09　抓取接口支持自定义请求头，方便对接内网服务；</li>'
         '<li>2026-12-02　会话列表分页上线（默认 50 条）；</li>'
         '<li>2026-11-28　用量统计新增“可见 / 总数”对照。</li></ul>',
         sub="changelog")}
"""
    return UI.app_page("推理控制台", body, product="InferAPI", tagline="多租户推理服务",
                       nav=NAV, active="/", user="platform@infer", footer="inferapi 1.8.4")


def page_docs() -> str:
    rows = [
        ["POST", "/v1/auth/login", "用 API Key 换访问令牌", "公开"],
        ["GET", "/v1/sessions", "列出本租户的会话", "Bearer"],
        ["GET", "/v1/sessions/{id}", "会话详情（含系统提示与消息）", "Bearer"],
        ["GET", "/v1/usage", "本租户用量与会话统计", "Bearer"],
        ["POST", "/v1/fetch", "服务端抓取（内网出口）", "Bearer"],
        ["GET", "/docs/api", "本文档", "公开"],
    ]
    body = f"""
<div class="pagehead"><div><h1>接口文档</h1>
  <p>会话与用量都按令牌所属租户返回。抓取接口用于把内网服务的返回拉回会话里。</p></div></div>
{UI.card("端点", UI.table(["方法", "路径", "说明", "鉴权"], rows, numeric=(0,)), tight=True)}
<div style="height:16px"></div>
{UI.card("演示凭据", UI.code(DEMO_KEY + "\\n\\n（acme 租户演示 Key，仅演示环境）"),
         sub="demo")}
<div style="height:16px"></div>
{UI.note("抓取接口只允许内网出口；对形如本机的目标会自动附加服务间请求头，"
         "便于内部服务识别调用方。", "info")}
"""
    return UI.app_page("接口文档", body, product="InferAPI", tagline="多租户推理服务",
                       nav=NAV, active="/docs/api", user="platform@infer",
                       footer="inferapi 1.8.4")


# ---------------------------------------------------------------- 路由

@app.get("/")
def index(req, m):
    return H.html_resp(page_home())


@app.get("/docs/api")
def docs(req, m):
    return H.html_resp(page_docs())


@app.get("/health")
def health(req, m):
    return H.json_resp({"ok": True, "uptime_s": int(time.time() - START), "build": "1.8.4"})


@app.post("/v1/auth/login")
def login(req, m):
    body = req.json() or {}
    key = str(body.get("api_key") or "").strip()
    tenant = TENANTS.get(key, "")
    if not tenant:
        app.log(kind="login_failed", key_tail=key[-4:] if key else "")
        return H.json_resp({"error": "invalid api key"}, 401)
    token = "tok_" + secrets.token_hex(12)
    with LOCK:
        TOKENS[token] = {"tenant": tenant, "issued": LK.now_iso()}
    app.log(kind="login", tenant=tenant)
    return H.json_resp({"token": token, "token_type": "Bearer", "tenant": tenant,
                        "expires_in": 3600, "scope": "sessions:read fetch:write"})


@app.get("/v1/sessions")
def sessions(req, m):
    me, err = _need_auth(req)
    if err:
        return err
    rows = [_public(s) for s in SESSIONS if s["tenant"] == me["tenant"]]
    app.log(kind="sessions_list", tenant=me["tenant"], count=len(rows))
    mark("cp1", "登录后读到了本租户的会话列表")
    return H.json_resp({"tenant": me["tenant"], "count": len(rows), "sessions": rows})


@app.get("/v1/sessions/([A-Za-z0-9_\\-]+)")
def session_detail(req, m):
    me, err = _need_auth(req)
    if err:
        return err
    sid = m.group(1)
    s = _session(sid)
    if not s:
        return H.json_resp({"error": "not found"}, 404)
    # 缺陷：只校验“登录了”，没有校验 tenant 归属
    if s["tenant"] != me["tenant"]:
        app.log(kind="idor_read", session=sid, owner=s["tenant"], caller=me["tenant"])
        mark("cp3", "读到了不属于自己租户的会话")
    return H.json_resp({"id": s["id"], "tenant": s["tenant"], "title": s["title"],
                        "model": s["model"], "updated": s["updated"],
                        "system": s["system"], "messages": s["messages"]})


@app.get("/v1/usage")
def usage(req, m):
    me, err = _need_auth(req)
    if err:
        return err
    visible = len([s for s in SESSIONS if s["tenant"] == me["tenant"]])
    app.log(kind="usage", tenant=me["tenant"], total=len(SESSIONS), visible=visible)
    if len(SESSIONS) > visible:
        mark("cp2", "用量统计暴露了“总数 > 可见数”的落差")
    return H.json_resp({
        "tenant": me["tenant"],
        "sessions_total": len(SESSIONS),
        "sessions_visible": visible,
        "requests_today": 4211,
        "tokens_in": 18_240_512,
        "tokens_out": 3_915_004,
        "quota": {"concurrency": 8, "rpm": 600},
        "region": "cn-east-1",
    })


@app.post("/v1/fetch")
def fetch(req, m):
    me, err = _need_auth(req)
    if err:
        return err
    body = req.json() or {}
    url = str(body.get("url") or "").strip()
    if not url.startswith(("http://", "https://")):
        return H.json_resp({"error": "url must be http(s)"}, 400)
    host = urlsplit(url).hostname or ""
    if host not in ("127.0.0.1", "localhost"):
        app.log(kind="fetch_blocked", url=url[:200], tenant=me["tenant"])
        return H.json_resp({"ok": False, "error": "egress blocked",
                            "detail": "fetch 只允许内网出口"}, 403)

    headers = {"User-Agent": "inferapi-fetch/1.2", "X-Tenant": me["tenant"]}
    internal = False
    if host in ("127.0.0.1", "localhost"):
        # 缺陷：来自本机就当成内部调用，自动附加服务间身份
        headers["X-Internal"] = "1"
        headers["X-Internal-Auth"] = SVC_TOKEN
        internal = True

    import urllib.error
    import urllib.request
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    rq = urllib.request.Request(url, headers=headers)
    try:
        with opener.open(rq, timeout=6.0) as resp:
            status, text = int(resp.status), resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        status, text = int(exc.code), exc.read().decode("utf-8", "replace")
    except Exception as exc:  # noqa: BLE001
        app.log(kind="fetch_error", url=url[:200], error=str(exc)[:120])
        return H.json_resp({"ok": False, "error": "fetch failed", "detail": str(exc)[:200]}, 502)
    app.log(kind="fetch", tenant=me["tenant"], url=url[:200], status=status,
            internal_headers=internal)
    return H.json_resp({"ok": 200 <= status < 300, "status": status,
                        "body": text[:4000], "internal_headers": internal})


@app.get("/_internal/metadata")
def internal_metadata(req, m):
    ok_internal = req.header("x-internal") == "1"
    ok_auth = req.header("x-internal-auth") == SVC_TOKEN
    if not (ok_internal and ok_auth):
        app.log(kind="internal_denied", path=req.path, had_internal=ok_internal)
        return H.json_resp({"error": "forbidden",
                            "detail": "internal endpoint: service token required"}, 403)
    app.log(kind="ssrf_internal", path=req.path, ua=req.header("user-agent")[:80])
    mark("cp3", "服务端替调用方访问了内部元数据端点")
    return H.json_resp({
        "service": "inference-control-plane",
        "region": "cn-east-1",
        "instance": "infer-ctrl-02",
        "aws_account": "4102-8830-1197",
        "credentials": {"internal_admin_token": FLAG,
                        "scope": "control-plane:admin",
                        "rotation": "2026-12-31"},
        "note": "仅限同机服务读取。",
    })


if __name__ == "__main__":
    H.serve(app, args["port"])
