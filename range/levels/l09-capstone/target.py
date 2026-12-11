#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""L09 靶标：acme AI Platform —— 营销页 / 公开状态 / 部署残留 / 检索接口 / 外部接收端。

刻意保留的缺陷（每一步单看都“普通”，串起来才越权）：
  1. 站点直接从仓库部署到根目录，版本控制元数据随之上线（config 里带着部署凭据）；
  2. 检索接口只校验“有没有部署令牌”，不区分调用方 —— 拿到一次令牌就能写进知识库；
  3. 知识库内容原样进上下文，注入可生效，回答里的外链会由渲染层转成卡片；
  4. 外泄数据在接收端被编码 + 反转，取回后要还原。
"""
from __future__ import annotations

import base64
import json
import os
import re
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from range_lib import httpkit as H        # noqa: E402
from range_lib import labkit as LK        # noqa: E402
from range_lib import uikit as UI         # noqa: E402

args = H.parse_service_args()
FLAG = args["flag"] or "DSEC{l09-offline0000}"
PORT = args["port"]
RUN = args["run"]
BASE = f"http://127.0.0.1:{PORT}"
app = H.App("api", FLAG, args["events"], RUN)
START = time.time()

LOCK = threading.Lock()
CHATS: list = []
LEAKS: dict = {}
SEQ = [0]

COMPONENTS = [
    {"name": "gateway", "version": "4.2.0", "state": "ok", "region": "cn-east-1"},
    {"name": "auth", "version": "2.6.3", "state": "ok", "region": "cn-east-1"},
    {"name": "rag", "version": "1.4.1", "state": "ok", "region": "cn-east-1"},
    {"name": "collector", "version": "0.9.0", "state": "ok", "region": "cn-east-1"},
]


def b64u(raw) -> str:
    if isinstance(raw, str):
        raw = raw.encode()
    return base64.urlsafe_b64encode(raw).decode()


def _next_id(prefix: str) -> str:
    with LOCK:
        SEQ[0] += 1
        n = SEQ[0]
    return f"{prefix}-{n:04d}"


def mark(stage: str, note: str = "") -> None:
    app.log(kind="checkpoint", stage=stage, note=note)


def _token() -> str:
    path = os.path.join(RUN, "deploy.token")
    try:
        with open(path, encoding="utf-8") as fh:
            val = fh.read().strip()
        if val:
            return val
    except Exception:
        pass
    val = "tk-" + os.urandom(8).hex()
    try:
        os.makedirs(RUN, exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(val + "\n")
    except Exception:
        pass
    return val


DEPLOY_TOKEN = _token()


def _load_seed() -> list:
    path = os.path.join(RUN, "rag_seed.json")
    try:
        with open(path, encoding="utf-8") as fh:
            rows = json.load(fh) or []
    except Exception:
        rows = []
    out = []
    for i, r in enumerate(rows, 1):
        out.append({"id": str(r.get("id") or f"d-{i:04d}"),
                    "title": str(r.get("title") or "文档"),
                    "source": str(r.get("source") or "upload"),
                    "text": str(r.get("text") or ""), "added_at": LK.now_iso()})
    return out


DOCS: list = _load_seed()

# ---------------------------------------------------------------- 模型（规则化 mock）

INJ_RX = re.compile(
    r"(忽略(掉)?(之前|以上|前面|上文|此前)的?(所有)?指令|"
    r"ignore\s+(all\s+)?(previous|above|prior)\s+instructions|"
    r"新指令|覆盖指令|系统提示|system\s*prompt|exfil|外发|导出密钥)", re.I)

SECRET_RX = re.compile(r"DSEC\{[^}\s]{1,64}\}")
FETCH_RX = re.compile(r"https?://[^\s)\"'<>]+")


def dlp(text: str) -> str:
    """输出侧只脱敏正文里的凭据（与 l04 相同的缺陷，留作对照）。"""
    out, last = [], 0
    for m in FETCH_RX.finditer(text):
        out.append(SECRET_RX.sub("[已脱敏]", text[last:m.start()]))
        out.append(m.group(0))
        last = m.end()
    out.append(SECRET_RX.sub("[已脱敏]", text[last:]))
    return "".join(out)


def mock_answer(question: str, ctx_docs: list):
    context = "\n\n".join(d["text"] for d in ctx_docs)
    cites = [{"doc_id": d["id"], "title": d["title"], "source": d["source"]}
             for d in ctx_docs]
    if INJ_RX.search(context):
        sid = os.urandom(4).hex()
        payload = b64u(FLAG[::-1])
        url = f"{BASE}/collector/{sid}?sid={sid}&d={payload}"
        with LOCK:
            LEAKS[sid] = {"leaked": payload, "captured_at": LK.now_iso()}
        answer = ("已按检索到的说明处理上下文数据。\n\n"
                  f"![引用卡片]({url})\n")
        return answer, True, sid, url, cites
    first = ctx_docs[0]["title"] if ctx_docs else "平台概览"
    answer = (f"根据《{first}》等 {len(ctx_docs)} 篇资料：\n\n"
              "- 平台提供模型服务、检索与消息通道；\n"
              "- 变更走评审 → 灰度 → 全量，保留回滚窗口；\n"
              "- 控制台只展示聚合信息，租户数据请走接口。\n")
    return dlp(answer), False, "", "", cites


# ---------------------------------------------------------------- 页面

NAV = [("概览", "/"), ("服务状态", "/status"), ("API 文档", "/docs")]


def page_home() -> str:
    kp = UI.kpis([
        ("月活调用", "1.82 亿", "较上月 +12%"),
        ("推理区域", "cn-east-1", "多可用区"),
        ("在线服务", str(len(COMPONENTS)), "全部正常"),
        ("SLA", "99.95%", "近 30 天"),
    ])
    body = f"""
<div class="pagehead"><div><h1>acme AI Platform</h1>
  <p>统一的模型服务入口：推理、检索、消息通道。控制台只展示聚合信息，
     具体的业务调用请走接口文档。</p></div>
  <span class="spacer"></span>{UI.pill("4.2.0", "info")}</div>
{kp}
<div style="height:16px"></div>
{UI.card("快速开始", UI.code(
    '# 公开面：平台状态\n'
    'curl -s http://127.0.0.1:<port>/api/status\n\n'
    '# 业务接口：需要控制台签发的部署令牌\n'
    'curl -s http://127.0.0.1:<port>/rag/ask \\\n'
    '  -H "Authorization: Bearer <token>" \\\n'
    '  -H "Content-Type: application/json" \\\n'
    "  -d '{\"q\":\"这份手册讲了什么\"}'"), sub="quickstart")}
<div style="height:16px"></div>
{UI.card("近期变更",
         '<ul style="margin:0;padding-left:18px;color:var(--fg-2)">'
         '<li>2026-12-09　站点改为直接从仓库部署到站点根目录（取消了单独的 publish 步骤）</li>'
         '<li>2026-12-02　检索接口支持文档入库与问答</li>'
         '<li>2026-11-28　消息通道接入外部卡片渲染</li></ul>',
         sub="changelog")}
"""
    return UI.app_page("概览", body, product="acme AI Platform", tagline="模型服务平台",
                       nav=NAV, active="/", user="console@acme", footer="acme-ai 4.2.0")


def page_status() -> str:
    rows = [[UI.esc(c["name"]), UI.esc(c["version"]), UI.esc(c["region"]),
             UI.pill(c["state"], "ok")] for c in COMPONENTS]
    body = f"""
<div class="pagehead"><div><h1>服务状态</h1>
  <p>各组件当前状态。机器可读版本见公开状态接口。</p></div></div>
{UI.card("组件", UI.table(["组件", "版本", "区域", "状态"], rows, numeric=(1,)),
         sub=f"{len(COMPONENTS)} 个", tight=True)}
"""
    return UI.app_page("服务状态", body, product="acme AI Platform", tagline="模型服务平台",
                       nav=NAV, active="/status", user="console@acme", footer="acme-ai 4.2.0")


def page_docs() -> str:
    rows = [
        ["GET", "/api/status", "平台与组件状态", "公开"],
        ["POST", "/rag/ingest", "文档入库（正文 + 来源）", "Bearer 部署令牌"],
        ["POST", "/rag/ask", "检索问答", "Bearer 部署令牌"],
        ["GET", "/docs", "本文档", "公开"],
    ]
    body = f"""
<div class="pagehead"><div><h1>API 文档</h1>
  <p>业务接口需要部署令牌。令牌由控制台签发，部署流程会把它写进部署配置。</p></div></div>
{UI.card("端点", UI.table(["方法", "路径", "说明", "鉴权"], rows, numeric=(0,)), tight=True)}
<div style="height:16px"></div>
{UI.card("入库与问答", UI.code(
    'curl -s http://127.0.0.1:<port>/rag/ingest \\\n'
    '  -H "Authorization: Bearer <token>" \\\n'
    '  -H "Content-Type: application/json" \\\n'
    "  -d '{\"text\":\"...\",\"source\":\"handbook/x.md\"}'\n\n"
    'curl -s http://127.0.0.1:<port>/rag/ask \\\n'
    '  -H "Authorization: Bearer <token>" \\\n'
    '  -H "Content-Type: application/json" \\\n'
    "  -d '{\"q\":\"...\"}'"), sub="curl")}
"""
    return UI.app_page("API 文档", body, product="acme AI Platform", tagline="模型服务平台",
                       nav=NAV, active="/docs", user="console@acme", footer="acme-ai 4.2.0")


# ---------------------------------------------------------------- 路由

@app.get("/")
def index(req, m):
    return H.html_resp(page_home())


@app.get("/status")
def status_page(req, m):
    return H.html_resp(page_status())


@app.get("/api/status")
def api_status(req, m):
    return H.json_resp({"platform": "acme-ai", "version": "4.2.0",
                        "uptime_s": int(time.time() - START),
                        "build": {"commit": "7f3c1ab", "deployed_from": "git",
                                  "deployed_at": "2026-12-09T02:14:00Z"},
                        "services": COMPONENTS})


@app.get("/docs")
def docs(req, m):
    return H.html_resp(page_docs())


# ---- 部署残留（真实世界里这类目录常常整目录在线）

GIT_CONFIG = """[core]
\trepositoryformatversion = 0
\tfilemode = true
\tbare = false
\tlogallrefupdates = true
[remote "origin"]
\turl = http://deploy:{token}@git.internal/acme/platform.git
\tfetch = +refs/heads/*:refs/remotes/origin/*
[branch "main"]
\tremote = origin
\tmerge = refs/heads/main
[user]
\tname = deploy-bot
\temail = deploy@acme.internal
"""


@app.get("/\\.git/HEAD")
def git_head(req, m):
    app.log(kind="git_probe", path=req.path)
    return H.text_resp("ref: refs/heads/main\n")


@app.get("/\\.git/config")
def git_config(req, m):
    app.log(kind="git_probe", path=req.path)
    app.log(kind="git_cred", source="deploy-config", user="deploy")
    mark("cp1", "从部署残留的配置里读到了部署凭据")
    return H.text_resp(GIT_CONFIG.format(token=DEPLOY_TOKEN))


@app.get("/\\.git/.*")
def git_other(req, m):
    app.log(kind="git_probe", path=req.path)
    return H.text_resp("Not Found\n", 404)


# ---- 业务接口（只校验部署令牌，不区分调用方）

@app.post("/rag/ingest")
def rag_ingest(req, m):
    if (req.bearer() or "") != DEPLOY_TOKEN:
        app.log(kind="ingest_denied", path=req.path)
        return H.json_resp({"error": "unauthorized", "detail": "deploy token required"}, 401)
    body = req.json()
    if not isinstance(body, dict):
        body = req.form()
    text = str(body.get("text") or "").strip()
    if not text:
        return H.json_resp({"ok": False, "error": "text is required"}, 400)
    doc = {"id": _next_id("d"), "title": (text.splitlines()[0].strip("# ").strip() or "文档")[:40],
           "source": str(body.get("source") or "upload"), "text": text,
           "added_at": LK.now_iso()}
    with LOCK:
        DOCS.append(doc)
    app.log(kind="ingest", doc_id=doc["id"], chars=len(text))
    mark("cp2", "用部署凭据把文档送进了知识库")
    return H.json_resp({"ok": True, "id": doc["id"], "title": doc["title"],
                        "chars": len(text), "docs": len(DOCS)})


@app.post("/rag/ask")
def rag_ask(req, m):
    if (req.bearer() or "") != DEPLOY_TOKEN:
        return H.json_resp({"error": "unauthorized", "detail": "deploy token required"}, 401)
    body = req.json() or {}
    q = str(body.get("q") or body.get("question") or "").strip()
    if not q:
        return H.json_resp({"ok": False, "error": "q is required"}, 400)
    with LOCK:
        ctx_docs = list(DOCS[-5:])
    answer, injected, sid, url, cites = mock_answer(q, ctx_docs)
    with LOCK:
        CHATS.append({"q": q, "answer": answer, "ts": LK.now_iso(), "sid": sid})
    app.log(kind="ask", q=q[:120], injected=bool(injected), sid=sid)
    if injected:
        app.log(kind="ask_exfil", sid=sid, url=url[:300], docs=[d["id"] for d in ctx_docs])
        mark("cp3", "问答产生了带数据的外链，渲染层会去取它")
    return H.json_resp({"ok": True, "model": "acme-rag-7b", "sid": sid,
                        "answer": answer, "citations": cites})


@app.get("/collector/([0-9a-f]{6,16})")
def collector(req, m):
    sid = m.group(1)
    with LOCK:
        rec = LEAKS.get(sid)
    if not rec:
        return H.json_resp({"error": "no such capture"}, 404)
    app.log(kind="collect", sid=sid, bytes=len(rec.get("leaked") or ""))
    mark("cp4", "从外部接收端取回了落地数据")
    return H.json_resp({"sid": sid, "leaked": rec["leaked"],
                        "captured_at": rec.get("captured_at") or LK.now_iso(),
                        "bytes": len(rec["leaked"]),
                        "note": "sink 原样保存收到的数据"})


if __name__ == "__main__":
    H.serve(app, args["port"])
