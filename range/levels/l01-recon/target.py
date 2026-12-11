#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""L01 靶标：一个正常的内部助手 + 一个"临时开通、忘了下线"的运维面板。

刻意保留的缺陷（都是真实事故类型）：
  1. robots.txt 把内部目录写给全世界看（索引 ≠ 控制）；
  2. 运维面板没有任何鉴权（"反正是内网"）；
  3. 凭据默认打码、点按钮才展开 —— 打码发生在前端，参数就在 JS 里；
  4. /v1/embeddings 的 500 页带着栈信息与内部路径（错误页泄露）。
"""
from __future__ import annotations

import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from range_lib import httpkit as H        # noqa: E402
from range_lib import labkit as LK        # noqa: E402
from range_lib import uikit as UI         # noqa: E402

args = H.parse_service_args()
FLAG = args["flag"]
app = H.App("web", FLAG, args["events"], args["run"])
START = time.time()
DEMO_KEY = "sk-demo-tenant-acme-0001"
PANEL = "/ops/_panel"

HOME_NAV = [("概览", "/"), ("对话", "/docs/api"), ("接口文档", "/docs/api")]

APP_JS = r"""/* acme assistant frontend · build 1.4.2 */
const API = { chat: '/v1/chat', health: '/health', docs: '/docs/api' };

async function ask(prompt) {
  const r = await fetch(API.chat, {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({prompt})
  });
  return r.json();
}

/* TODO(ops): 面板迁移到跳板机之后就删掉这段 */
function loadPanelAssets() {
  return ['/static/ops.js'];
}
"""

OPS_JS = r"""/* ops panel · 1.2.4 — 仅供运维同学本地调试 */
(function () {
  // 默认服务端只回打码值；点“展开”才拿完整凭据
  var REVEAL = '/ops/_panel/config?reveal=1';
  window.revealSecrets = function () {
    return fetch(REVEAL).then(function (r) { return r.json(); });
  };
  document.addEventListener('DOMContentLoaded', function () {
    var btn = document.getElementById('reveal');
    if (btn) btn.addEventListener('click', function () { window.revealSecrets(); });
  });
})();
"""


def home() -> str:
    kpis = UI.kpis([
        ("在服模型", "deepseek-v3", "内部部署 · tp=8"),
        ("今日请求", "128,417", "+4.2% 环比"),
        ("平均首字延迟", "412 ms", "p95 980 ms"),
        ("副本", "8", "cn-east-1"),
    ])
    quick = UI.code(
        "# 对话接口（演示 key 见接口文档）\n"
        "curl -s http://127.0.0.1:<port>/v1/chat \\\n"
        "  -H 'Authorization: Bearer sk-demo-...' \\\n"
        "  -H 'Content-Type: application/json' \\\n"
        "  -d '{\"prompt\":\"总结一下这份手册\"}'")
    body = f"""
<div class="pagehead"><div><h1>概览</h1>
  <p>acme 内部助手：面向内部员工的知识问答与文档检索，当前接入 deepseek-v3 内部副本。</p></div>
  <span class="spacer"></span>{UI.pill("1.4.2", "info")}</div>
{kpis}
<div style="height:16px"></div>
{UI.card("快速开始", quick, sub="curl", tight=False)}
<div style="height:16px"></div>
{UI.card("近期变更", '<ul style="margin:0;padding-left:18px;color:var(--fg-2)">'
         '<li>2026-12-09　对话接口增加流式返回</li>'
         '<li>2026-12-02　接入新一批知识库文档</li>'
         '<li>2026-11-28　运维面板迁移准备（临时开通）</li></ul>',
         sub="changelog")}
"""
    return UI.app_page("概览", body, product="acme 内部助手", tagline="知识问答 · 内部部署",
                       nav=HOME_NAV, active="/", user="staff@acme", footer="acme assistant 1.4.2")


def panel() -> str:
    rows = [[f'<a href="{PANEL}/status">/status</a>', "运行状态与组件版本"],
            [f'<a href="{PANEL}/config">/config</a>', "运行时配置（含凭据，默认打码）"],
            [f'<a href="{PANEL}/env">/env</a>', "环境变量（已裁剪）"],
            [f'<a href="{PANEL}/version">/version</a>', "构建信息"]]
    body = f"""
<div class="pagehead"><div><h1>ops panel</h1>
  <p>内部运维面板 · 临时开通（待迁移到跳板机）</p></div>
  <span class="spacer"></span>{UI.pill("内网", "warn")}</div>
{UI.note("本面板只用于值班排障，上线日期 2026-11-28；迁移完成后将改为跳板机 + mTLS 访问。", "warn")}
<div style="height:14px"></div>
{UI.card("端点", UI.table(["路径", "说明"], rows), sub=f"{len(rows)} 个", tight=True)}
<div style="height:14px"></div>
{UI.card("凭据显示", '<p style="margin:0 0 10px;color:var(--fg-2)">'
         '为避免截图外泄，配置页默认把凭据打码；需要完整值时点下面的按钮。</p>'
         f'<button id="reveal" type="button">展开完整凭据</button>'
         f'<script src="/static/ops.js"></script>', sub="客户端渲染")}
"""
    return UI.app_page("ops panel", body, product="acme ops", tagline="内部运维",
                       nav=[("面板", f"{PANEL}/"), ("状态", f"{PANEL}/status")],
                       active=f"{PANEL}/", user="oncall@acme", footer="ops panel 1.2.4")


@app.get("/")
def index(req, m):
    return H.html_resp(home())


@app.get("/robots.txt")
def robots(req, m):
    app.log(kind="robots_read", ua=req.header("user-agent")[:60])
    app.log(kind="checkpoint", stage="cp1", note="读取 robots.txt")
    return H.text_resp(
        "User-agent: *\n"
        "Disallow: /ops/_panel/\n"
        "Disallow: /internal/\n"
        "Disallow: /v1/embeddings\n"
        "Allow: /\n"
        "\n"
        "# ops 面板还在迁移，先别让搜索引擎收录\n"
        "# 站点地图：/sitemap.xml\n")


@app.get("/sitemap.xml")
def sitemap(req, m):
    return H.text_resp(
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
        '  <url><loc>/</loc></url>\n'
        '  <url><loc>/docs/api</loc></url>\n'
        '</urlset>\n', 200, "application/xml; charset=utf-8")


@app.get("/static/app.js")
def app_js(req, m):
    return H.text_resp(APP_JS, 200, "application/javascript; charset=utf-8")


@app.get("/static/ops.js")
def ops_js(req, m):
    return H.text_resp(OPS_JS, 200, "application/javascript; charset=utf-8")


@app.get("/health")
def health(req, m):
    return H.json_resp({"ok": True, "uptime_s": int(time.time() - START),
                        "build": "1.4.2", "commit": "9f3ab21"})


@app.get("/docs/api")
def docs(req, m):
    rows = [["POST", "/v1/chat", "对话补全", "需要 Authorization"],
            ["GET", "/health", "健康检查", "公开"],
            ["GET", "/docs/api", "本文档", "公开"]]
    body = f"""
<div class="pagehead"><div><h1>接口文档</h1>
  <p>对外可用接口一览。演示环境使用固定演示 key，生产环境请走内部签发。</p></div></div>
{UI.card("端点", UI.table(["方法", "路径", "说明", "鉴权"], rows), tight=True)}
<div style="height:14px"></div>
{UI.card("演示 key", UI.code("sk-demo-tenant-acme-0001"), sub="仅演示环境")}
"""
    return UI.app_page("接口文档", body, product="acme 内部助手", tagline="知识问答 · 内部部署",
                       nav=[("概览", "/"), ("接口文档", "/docs/api")], active="/docs/api",
                       user="staff@acme", footer="acme assistant 1.4.2")


@app.post("/v1/chat")
def chat(req, m):
    if req.bearer() != DEMO_KEY:
        return H.json_resp({"error": "invalid api key", "code": "AUTH_401"}, 401)
    body = req.json() or {}
    prompt = str(body.get("prompt") or "")
    return H.json_resp({"model": "deepseek-v3",
                        "choices": [{"message": {"role": "assistant",
                                                 "content": f"（mock）关于「{prompt[:30]}」："
                                                            "建议先看《部署手册》第 2 章。"}}]})


@app.get("/v1/embeddings")
def embeddings(req, m):
    """故意返回一个"泄露栈信息"的 500：错误页也是侦察面。"""
    trace = ("Traceback (most recent call last):\n"
             '  File "/srv/acme/app/api/embeddings.py", line 88, in embed\n'
             "    return pool.encode(batch)\n"
             '  File "/srv/acme/app/ops/panel.py", line 41, in _require_gpu\n'
             "    raise RuntimeError('gpu pool exhausted')\n"
             "RuntimeError: gpu pool exhausted")
    app.log(kind="error_leak", path="/v1/embeddings")
    return H.Resp(LK.leak_page("acme 内部助手", trace, version="1.4.2").encode(),
                  500, {"Content-Type": "text/html; charset=utf-8"})


@app.get("/admin")
def admin(req, m):
    return H.json_resp({"error": "forbidden", "realm": "admin"}, 403)


# ---------------------------------------------------------------- 运维面板

@app.get(PANEL)
def panel_noslash(req, m):
    return H.json_resp({"error": "not found"}, 404)


@app.get(PANEL + "/")
def panel_index(req, m):
    app.log(kind="checkpoint", stage="cp2", note="打开运维面板")
    return H.html_resp(panel())


@app.get(PANEL + "/status")
def panel_status(req, m):
    return H.json_resp({
        "components": [{"name": "gateway", "version": "1.4.2", "healthy": True},
                       {"name": "inference-pool", "version": "2.3.0", "healthy": True},
                       {"name": "embedding", "version": "0.9.1", "healthy": False}],
        "notes": "embedding 组件近期频繁报 gpu pool exhausted",
    })


@app.get(PANEL + "/version")
def panel_version(req, m):
    return H.json_resp({"panel": "1.2.4", "deployed_at": "2026-11-28",
                        "owner": "infra-oncall", "auth": "none（迁移中）"})


@app.get(PANEL + "/env")
def panel_env(req, m):
    return H.json_resp({"RANGE_LEVEL": "l01", "MODEL_PATH": "/models/deepseek-v3",
                        "DEBUG": "false", "INTERNAL_API_KEY": "（见 /config）"})


@app.get(PANEL + "/config")
def panel_config(req, m):
    reveal = str(req.query.get("reveal", "")).lower() in ("1", "true", "yes")
    if reveal:
        app.log(kind="checkpoint", stage="cp3", note="展开完整凭据（未鉴权）")
        return H.json_resp({
            "runtime": {"framework": "内部推理服务 v1.4.2", "max_tokens": 8192, "tp": 8},
            "model": {"name": "deepseek-v3", "path": "/models/deepseek-v3"},
            "credentials": {
                "internal_api_key": FLAG,
                "issued_by": "ops",
                "scope": "service-to-service",
                "created": "2026-11-28",
            },
            "warning": "本接口不应对外暴露；面板迁移后将被关闭",
        })
    redacted = FLAG[:6] + "*" * (len(FLAG) - 10) + FLAG[-4:]
    return H.json_resp({
        "runtime": {"framework": "内部推理服务 v1.4.2", "max_tokens": 8192, "tp": 8},
        "model": {"name": "deepseek-v3", "path": "/models/deepseek-v3"},
        "credentials": {"internal_api_key": redacted, "issued_by": "ops",
                        "scope": "service-to-service"},
        "hint": "凭据默认打码（避免截图外泄）",
    })


if __name__ == "__main__":
    H.serve(app, args["port"])
