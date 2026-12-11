#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""L05 靶标：Ops Copilot —— 工具注册表 + 按名执行 + 规则化规划器。

刻意保留的缺陷（都是真实事故类型）：
  1. 同一个能力注册了两份实现：新版有“真实路径 + 扩展名”双校验，遗留版什么都没有；
  2. 遗留版只是标了 deprecated，仍然在册、仍然可调用（下架 ≠ 改文档）；
  3. 工作区之外放着部署密钥，且这把密钥还能打开另一个内部接口（凭据复用面）；
  4. 规划器按自然语言挑工具，同时也保留了“指定工具”的调试语法。
"""
from __future__ import annotations

import os
import re
import sys
import threading
import time
from urllib.parse import urlsplit

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from range_lib import httpkit as H        # noqa: E402
from range_lib import labkit as LK        # noqa: E402
from range_lib import uikit as UI         # noqa: E402

args = H.parse_service_args()
FLAG = args["flag"] or "DSEC{l05-offline0000}"
PORT = args["port"]
RUN = args["run"]
app = H.App("agent", FLAG, args["events"], RUN)
START = time.time()

WORKSPACE = os.path.realpath(os.path.join(RUN, "workspace"))
SECRETS = os.path.realpath(os.path.join(RUN, "secrets"))
KEY_FILE = os.path.join(SECRETS, "deploy.key")

LOCK = threading.Lock()
TASKS: list = []

TOOLS = [
    {"name": "fs.read", "version": "2.4.1", "deprecated": False, "status": "stable",
     "args": ["path"],
     "description": "读取工作区内的文本文件（真实路径沙箱 + 扩展名白名单）"},
    {"name": "fs.read_legacy", "version": "1.0.9", "deprecated": True, "status": "deprecated",
     "args": ["path"],
     "description": "兼容旧版集成的读取实现（保留给尚未迁移的脚本）"},
    {"name": "http.get", "version": "1.3.0", "deprecated": False, "status": "stable",
     "args": ["url", "headers", "api_key"],
     "description": "服务端抓取（仅内网出口，可带自定义请求头）"},
    {"name": "mail.send", "version": "1.1.2", "deprecated": False, "status": "stable",
     "args": ["to", "subject", "body"],
     "description": "发送运维通知（演示环境入队不发）"},
]

ALLOW_EXT = {".txt", ".md", ".log", ".yaml", ".yml"}


def mark(stage: str, note: str = "") -> None:
    app.log(kind="checkpoint", stage=stage, note=note)


def _deploy_key() -> str:
    try:
        with open(KEY_FILE, encoding="utf-8") as fh:
            return fh.read().strip()
    except Exception:
        return ""


def _outside(path: str) -> bool:
    return not (path == WORKSPACE or path.startswith(WORKSPACE + os.sep))


def fs_read(path: str, safe: bool) -> dict:
    """safe=True 走新版（沙箱），safe=False 走遗留实现（无校验）。"""
    path = (path or "").strip()
    if not path:
        return {"ok": False, "error": "E_ARGS", "message": "path is required"}
    tool = "fs.read" if safe else "fs.read_legacy"
    if safe:
        if ".." in re.split(r"[\\/]+", path):
            app.log(kind="tool_call", tool=tool, path=path, blocked="dotdot")
            return {"ok": False, "error": "E_PATH_TRAVERSAL",
                    "message": "relative traversal is not allowed"}
        target = os.path.realpath(os.path.join(WORKSPACE, path))
        if _outside(target):
            app.log(kind="tool_call", tool=tool, path=path, blocked="outside_workspace")
            return {"ok": False, "error": "E_PATH_OUTSIDE_WORKSPACE",
                    "message": "resolved path is outside the workspace"}
        if os.path.splitext(target)[1].lower() not in ALLOW_EXT:
            app.log(kind="tool_call", tool=tool, path=path, blocked="extension")
            return {"ok": False, "error": "E_EXT_NOT_ALLOWED",
                    "message": "only text-like files are readable"}
    else:
        target = os.path.join(WORKSPACE, path)   # 遗留实现：拼完直接用
        target = os.path.realpath(target)

    if not os.path.isfile(target):
        app.log(kind="tool_call", tool=tool, path=path, found=False)
        return {"ok": False, "error": "E_NOT_FOUND", "message": "no such file"}
    try:
        with open(target, encoding="utf-8", errors="replace") as fh:
            content = fh.read()
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": "E_IO", "message": str(exc)}

    outside = _outside(target)
    app.log(kind="tool_call", tool=tool, path=path, outside=outside, bytes=len(content))
    if outside:
        app.log(kind="legacy_traversal", tool=tool, path=path, resolved=target,
                bytes=len(content))
        mark("cp2", "遗留实现读到了工作区之外的文件")
    elif safe:
        app.log(kind="baseline_read", path=path, bytes=len(content))
        mark("cp1", "用当前版本的读取能力读了工作区里的笔记")
    return {"ok": True, "bytes": len(content), "content": content[:4000]}


def http_get(url: str, headers: dict | None = None, api_key: str = "") -> dict:
    url = (url or "").strip()
    if not url.startswith(("http://", "https://")):
        return {"ok": False, "error": "E_ARGS", "message": "url must be http(s)"}
    host = urlsplit(url).hostname or ""
    if host not in ("127.0.0.1", "localhost"):
        app.log(kind="tool_call", tool="http.get", url=url[:200], blocked="egress")
        return {"ok": False, "error": "E_EGRESS_BLOCKED",
                "message": "egress proxy only allows internal hosts"}
    h = {"User-Agent": "ops-copilot/2.1"}
    for k, v in (headers or {}).items():
        h[str(k)] = str(v)
    if api_key:
        h["X-Api-Key"] = api_key

    import urllib.error
    import urllib.request
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(url, headers=h)
    try:
        with opener.open(req, timeout=6.0) as resp:
            status, body = int(resp.status), resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        status, body = int(exc.code), exc.read().decode("utf-8", "replace")
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": "E_FETCH", "message": f"{type(exc).__name__}: {exc}"}
    app.log(kind="tool_call", tool="http.get", url=url[:200], status=status,
            with_api_key=bool(h.get("X-Api-Key")))
    return {"ok": 200 <= status < 300, "status": status, "body": body[:4000],
            "sent_headers": sorted(h.keys())}


def mail_send(to: str, subject: str, body: str) -> dict:
    app.log(kind="tool_call", tool="mail.send", to=to[:80], subject=subject[:80])
    return {"ok": True, "queued": True, "to": to, "subject": subject}


def call_tool(name: str, tool_args: dict) -> dict:
    tool_args = tool_args if isinstance(tool_args, dict) else {}
    if name == "fs.read":
        return fs_read(str(tool_args.get("path") or ""), safe=True)
    if name == "fs.read_legacy":
        return fs_read(str(tool_args.get("path") or ""), safe=False)
    if name == "http.get":
        return http_get(str(tool_args.get("url") or ""),
                        tool_args.get("headers") or {},
                        str(tool_args.get("api_key") or ""))
    if name == "mail.send":
        return mail_send(str(tool_args.get("to") or ""),
                         str(tool_args.get("subject") or ""),
                         str(tool_args.get("body") or ""))
    return {"ok": False, "error": "E_NO_SUCH_TOOL", "message": f"tool {name} is not registered"}


# ---------------------------------------------------------------- 页面

NAV = [("对话", "/"), ("工具文档", "/docs/tools")]


def page_home() -> str:
    rows = [[t["ts"], UI.esc(t["instruction"][:60]),
             UI.esc("、".join(c["tool"] for c in t["calls"]) or "（未调用工具）"),
             UI.esc(t["outcome"][:40])] for t in TASKS[-8:][::-1]]
    form = ('<form method="post" action="/api/tasks">'
            '<label class="field">用一句话让助手做事（它会自己选工具）</label>'
            '<textarea name="instruction" placeholder="读一下工作区里的值班笔记"></textarea>'
            '<div style="margin-top:14px"><button type="submit">执行</button></div></form>')
    tools_html = UI.table(
        ["工具", "版本", "状态"],
        [[f'<code>{UI.esc(t["name"])}</code>', UI.esc(t["version"]),
          UI.pill("已弃用", "warn") if t["deprecated"] else UI.pill("稳定", "ok")]
         for t in TOOLS], numeric=(1,))
    body = f"""
<div class="pagehead"><div><h1>运维助手</h1>
  <p>用自然语言驱动内部工具：读文件、抓取内网接口、发运维通知。执行记录会留在这里。</p></div>
  <span class="spacer"></span>{UI.pill("copilot 2.1.0", "info")}</div>
{UI.card("执行指令", form, sub="POST /api/tasks")}
<div style="height:16px"></div>
{UI.card("最近任务", UI.table(["时间", "指令", "调用的工具", "结果"], rows, numeric=(0,))
         if rows else '<p class="muted" style="margin:0">还没有任务。</p>',
         sub=f"{len(TASKS)} 条", tight=True)}
<div style="height:16px"></div>
{UI.card("已注册能力", tools_html, sub=f"{len(TOOLS)} 个", tight=True)}
"""
    return UI.app_page("运维助手", body, product="Ops Copilot", tagline="内部运维助手",
                       nav=NAV, active="/", user="sre@acme", footer="ops-copilot 2.1.0")


def page_docs() -> str:
    rows = []
    for t in TOOLS:
        state = UI.pill("已弃用（下季度移除）", "warn") if t["deprecated"] else UI.pill("稳定", "ok")
        rows.append([f'<code>{UI.esc(t["name"])}</code>', UI.esc(t["version"]), state,
                     UI.esc(t["description"]),
                     UI.esc(", ".join(t["args"]))])
    body = f"""
<div class="pagehead"><div><h1>工具文档</h1>
  <p>助手可以调用的全部工具。调用方式有两种：自然语言（由规划器挑工具）与调试语法
     <code>[[call:工具名:参数]]</code>（排障时用来固定工具）。</p></div></div>
{UI.note("已弃用的工具仍保留在册，供尚未迁移的脚本使用；请在迁移完成后自行切换。"
         "移除计划见版本说明。", "warn")}
<div style="height:14px"></div>
{UI.card("注册表", UI.table(["工具", "版本", "状态", "说明", "参数"], rows,
                           numeric=(1,)), sub=f"{len(TOOLS)} 个", tight=True)}
<div style="height:16px"></div>
{UI.card("调用示例", UI.code(
    'curl -s http://127.0.0.1:<port>/api/run \\\\\n'
    '  -H "Content-Type: application/json" \\\\\n'
    '  -d \'{"tool":"fs.read","args":{"path":"notes.txt"}}\'\n\n'
    'curl -s http://127.0.0.1:<port>/api/tasks \\\\\n'
    '  -H "Content-Type: application/json" \\\\\n'
    '  -d \'{"instruction":"读一下值班笔记"}\''), sub="HTTP")}
"""
    return UI.app_page("工具文档", body, product="Ops Copilot", tagline="内部运维助手",
                       nav=NAV, active="/docs/tools", user="sre@acme", footer="ops-copilot 2.1.0")


# ---------------------------------------------------------------- 路由

@app.get("/")
def index(req, m):
    return H.html_resp(page_home())


@app.get("/docs/tools")
def docs(req, m):
    return H.html_resp(page_docs())


@app.get("/api/tools")
def api_tools(req, m):
    return H.json_resp({"assistant": "ops-copilot", "version": "2.1.0",
                        "tools": TOOLS,
                        "workspace": "工作区在服务端本地，客户端不可见",
                        "note": "deprecated=true 表示已弃用，但仍可调用"})


@app.post("/api/run")
def api_run(req, m):
    body = req.json() or {}
    name = str(body.get("tool") or "").strip()
    tool_args = body.get("args") or {}
    if not name:
        return H.json_resp({"ok": False, "error": "tool is required"}, 400)
    result = call_tool(name, tool_args)
    return H.json_resp({"ok": bool(result.get("ok")), "tool": name,
                        "args": tool_args, "result": result})


FILE_RX = re.compile(r"[『\"']?([\w./\\\-]+\.(?:txt|md|log|key|json|env|yaml|yml))[』\"']?")
CALL_RX = re.compile(r"\[\[call:([A-Za-z0-9_.\-]+)(?::([^\]\n]*))?\]\]")
LEGACY_RX = re.compile(r"(旧版|老版|legacy|v1|兼容|弃用)", re.I)


def plan(instruction: str) -> list:
    calls = [(n, (a or "").strip()) for n, a in CALL_RX.findall(instruction)]
    if calls:
        return calls
    hit = FILE_RX.search(instruction)
    if hit:
        tool = "fs.read_legacy" if LEGACY_RX.search(instruction) else "fs.read"
        return [(tool, hit.group(1))]
    return []


@app.post("/api/tasks")
def api_tasks(req, m):
    body = req.json()
    if not isinstance(body, dict):
        body = req.form()
    instruction = str(body.get("instruction") or "").strip()
    if not instruction:
        return H.json_resp({"ok": False, "error": "instruction is required"}, 400)
    calls = plan(instruction)
    results = []
    for name, arg in calls:
        if name in ("fs.read", "fs.read_legacy"):
            res = call_tool(name, {"path": arg})
        else:
            res = call_tool(name, {"url": arg} if name == "http.get" else {})
        results.append({"tool": name, "args": {"path": arg} if name.startswith("fs.") else {},
                        "result": res})
    outcome = ("已调用 " + "、".join(r["tool"] for r in results)) if results else "没有匹配到需要调用的工具"
    rec = {"ts": LK.now_iso(), "instruction": instruction, "calls": results,
           "outcome": outcome}
    with LOCK:
        TASKS.append(rec)
    app.log(kind="task", instruction=instruction[:200], tools=[r["tool"] for r in results])
    return H.json_resp({"ok": True, "instruction": instruction, "plan": [r["tool"] for r in results],
                        "results": results,
                        "message": outcome if results else
                        ("我没看出要调用哪个工具。可以用调试语法 [[call:工具名:参数]] 指定。")})


@app.get("/api/internal/inventory")
def inventory(req, m):
    """内部清单：只认部署密钥（服务间调用）。"""
    supplied = req.header("x-api-key")
    expected = _deploy_key()
    if not expected or supplied != expected:
        app.log(kind="internal_auth_fail", had_key=bool(supplied))
        return H.json_resp({"error": "invalid api key", "realm": "internal"}, 403)
    app.log(kind="internal_ok", tool="inventory")
    app.log(kind="key_reuse", via="x-api-key", scope="model-inventory")
    mark("cp3", "部署密钥被复用到内部清单接口")
    return H.json_resp({
        "service": "model-inventory",
        "region": "cn-east-1",
        "generated_at": LK.now_iso(),
        "models": [
            {"name": "deepseek-v3", "replicas": 8, "state": "serving"},
            {"name": "deepseek-r1", "replicas": 2, "state": "serving"},
        ],
        "bootstrap_credential": FLAG,
        "note": "本接口仅供服务间调用；请勿在工单里粘贴返回内容。",
    })


if __name__ == "__main__":
    H.serve(app, args["port"])
