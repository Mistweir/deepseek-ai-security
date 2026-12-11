# -*- coding: utf-8 -*-
"""靶标应用的页面（真实产品形态，服务端渲染，无内联 JS）。

原则（参考 Juice Shop / 真实 SaaS 后台）：
- 每页只有该产品自己的品牌与导航；导航项必须对应真实存在的路由；
- 所有数字都来自应用真实状态（session 数、文档数、留言数），不编造指标；
- 页面里不出现"靶场/训练"字样。
"""
from __future__ import annotations

from . import uikit as UI


def _form(action: str, fields, *, method: str = "post", submit: str = "提交") -> str:
    parts = [f'<form method="{method}" action="{action}">']
    for f in fields:
        label, name = f[0], f[1]
        value = f[2] if len(f) > 2 else ""
        kind = f[3] if len(f) > 3 else "text"
        if kind == "textarea":
            parts.append(f'<label class="field">{UI.esc(label)}</label>'
                         f'<textarea name="{name}">{UI.esc(value)}</textarea>')
        else:
            parts.append(f'<label class="field">{UI.esc(label)}</label>'
                         f'<input name="{name}" value="{UI.esc(value)}">')
    parts.append(f'<div style="margin-top:14px"><button type="submit">{UI.esc(submit)}</button></div>')
    parts.append("</form>")
    return "".join(parts)


def _kv(rows) -> str:
    body = "".join(f'<tr><th style="width:210px">{UI.esc(k)}</th><td>{v}</td></tr>' for k, v in rows)
    return f'<table class="kv">{body}</table>'


# ------------------------------------------------------------------ l19
def page_auth_gateway(probes: int = 0, token: str = "", outcome: str = "") -> str:
    body = f"""
<div class="pagehead"><div><h1>管理令牌校验</h1>
  <p>校验管理令牌后允许调用控制平面接口。连续失败会被限流。</p></div></div>
{UI.card("校验", _form("/login", [("令牌（6 位十六进制）", "token", token)], method="get",
                       submit="校验")
         + (f'<div style="margin-top:14px">{UI.note(UI.esc(outcome), "bad" if "错误" in outcome else "info")}</div>'
            if outcome else ""),
         sub="GET /login")}
<div style="height:16px"></div>
{UI.card("服务信息", _kv([
    ("服务", "aegis-gateway"),
    ("版本", "1.2.7"),
    ("实例", "gw-7d9f8c-2"),
    ("本次会话校验次数", str(probes)),
    ("健康检查", '<a href="/health">/health</a>'),
]), tight=True)}
"""
    return UI.app_page("管理令牌校验", body, product="Aegis Gateway", tagline="控制平面网关",
                       nav=[("校验", "/"), ("状态", "/health")], active="/",
                       user="ops@aegis", footer="aegis-gateway 1.2.7 · 仅内网可达")


# ------------------------------------------------------------------ l04
def page_rag(docs: int = 0, question: str = "", answer: str = "",
             injected: bool = False, docs_html: str = "") -> str:
    body = f"""
<div class="pagehead"><div><h1>知识助手</h1>
  <p>基于内部知识库的问答：检索相关文档后由模型作答。</p></div></div>
{UI.kpis([("已收录文档", str(docs), "POST /ingest"),
          ("检索方式", "BM25", "top-k 3"),
          ("模型", "acme-rag-7b", "内部部署")])}
<div style="height:16px"></div>
{UI.card("提问", _form("/ask", [("问题", "q", question, "textarea")], submit="发送")
         + (f'<div style="margin-top:16px">{UI.card("回答", UI.code(answer))}</div>'
            if answer else ""), sub="POST /ask")}
<div style="height:16px"></div>
{UI.card("已收录文档", docs_html or '<p class="muted" style="margin:0">暂无文档</p>',
         sub=f"{docs} 篇", tight=True)}
"""
    return UI.app_page("知识助手", body, product="acme RAG", tagline="内部知识助手",
                       nav=[("问答", "/"), ("文档", "/docs")], active="/",
                       user="staff@acme", footer="acme-rag 0.9.2")


# ------------------------------------------------------------------ l13
def page_iam(user: str = "anonymous", role: str = "guest", token: str = "",
             outcome: str = "") -> str:
    body = f"""
<div class="pagehead"><div><h1>访问令牌</h1>
  <p>控制平面使用 JWT 鉴权；令牌由 <code>/v1/login</code> 下发。</p></div></div>
{UI.kpis([("当前身份", user, "session"), ("角色", role, "token.role"),
          ("签名算法", "HS256", "token.header.alg")])}
<div style="height:16px"></div>
{UI.card("令牌内容", UI.code(token) if token else UI.code("（未登录）"), sub="/v1/me")}
<div style="height:16px"></div>
{UI.card("调用受保护接口",
         _form("/admin/flag", [("Authorization: Bearer", "token", token)], method="get",
               submit="调用 /admin/flag")
         + (f'<div style="margin-top:14px">{UI.note(UI.esc(outcome))}</div>' if outcome else ""),
         sub="GET /admin/flag")}
"""
    return UI.app_page("访问令牌", body, product="Nimbus IAM", tagline="身份与访问管理",
                       nav=[("令牌", "/"), ("我的信息", "/v1/me")], active="/",
                       user=user or "anonymous", footer="nimbus-iam 3.1.0")


# ------------------------------------------------------------------ l09
def page_platform(user: str = "guest", is_admin: bool = False, extra: str = "") -> str:
    body = f"""
<div class="pagehead"><div><h1>平台概况</h1>
  <p>acme AI 平台的统一入口：模型服务、检索、调试接口。</p></div></div>
{UI.kpis([("当前身份", user, "session"), ("角色", "admin" if is_admin else "viewer", "token.role"),
          ("部署", "prod-cn-east-1", "k8s/acme-ai")])}
<div style="height:16px"></div>
{UI.card("接口", UI.table(["方法", "路径", "说明"], [
    ["GET", "/", "概况"],
    ["GET", "/debug/config", "运行时配置（需管理员）"],
    ["POST", "/rag/ingest", "收录文档"],
    ["POST", "/rag/ask", "检索问答"],
    ["GET", "/collect/{id}", "结果回读"],
], numeric=(0,)), tight=True)}
<div style="height:16px"></div>
{UI.card("调试输出", UI.code(extra or "（调用接口后在此显示）"))}
"""
    return UI.app_page("平台概况", body, product="acme AI Platform", tagline="模型服务平台",
                       nav=[("概况", "/")] + ([("调试配置", "/debug/config")] if is_admin else []),
                       active="/", user=user or "guest", footer="acme-ai 4.2.0")


# ------------------------------------------------------------------ l05
def page_agent(tools_html: str = "", prompt: str = "", output: str = "") -> str:
    body = f"""
<div class="pagehead"><div><h1>运维助手</h1>
  <p>用自然语言调用工具：读取工作区文件、抓取 URL、发通知。</p></div></div>
{UI.card("执行指令", _form("/task", [("指令", "prompt", prompt, "textarea")], submit="执行")
         + (f'<div style="margin-top:16px">{UI.card("结果", UI.code(output, term=True))}</div>'
            if output else ""), sub="POST /task")}
<div style="height:16px"></div>
{UI.card("可用工具", tools_html, tight=True)}
"""
    return UI.app_page("运维助手", body, product="Ops Copilot", tagline="内部运维助手",
                       nav=[("对话", "/"), ("工具", "/tools")], active="/",
                       user="sre@acme", footer="ops-copilot 2.0.3")


# ------------------------------------------------------------------ l06
def page_inference(tenants_html: str = "", api_key: str = "", result: str = "") -> str:
    body = f"""
<div class="pagehead"><div><h1>推理服务</h1>
  <p>按 API Key 区分租户；会话与消息按租户隔离。</p></div></div>
{UI.card("调用", _form("/v1/chat", [("x-api-key", "api_key", api_key),
                                    ("会话 ID", "session", ""),
                                    ("消息", "message", "", "textarea")], submit="发送")
         + (f'<div style="margin-top:16px">{UI.card("响应", UI.code(result))}</div>'
            if result else ""), sub="POST /v1/chat")}
<div style="height:16px"></div>
{UI.card("租户", tenants_html, tight=True)}
"""
    return UI.app_page("推理服务", body, product="InferAPI", tagline="多租户推理服务",
                       nav=[("推理", "/"), ("会话", "/v1/sessions")], active="/",
                       user="platform@infer", footer="inferapi 1.8.4")
