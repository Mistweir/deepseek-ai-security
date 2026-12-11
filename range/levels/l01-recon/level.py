"""L01 · 暴露面：一个"忘了下线"的运维面板。

发现路径：robots.txt → 运维面板 → 前端脚本里的隐藏参数（DevTools Network 能看到）。
教学点：robots.txt 是索引不是控制；客户端"隐藏"不是鉴权；错误页会泄露内部信息。
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

META = {
    "id": "l01",
    "domain": "网络与暴露面（§2.1 + §2.18）",
    "title": "暴露面：从 robots.txt 到运维面板",
    "module": "M07 / M11",
    "lab": "Lab07 延伸",
    "difficulty": 2,
    "points": 100,
    "kind": "service",
    "summary": "一个正常的内部助手，页面上没有任何运维入口。入口藏在“给爬虫看”的文件里。",
    "objective": "从对外服务的公开信息里找到不该暴露的运维面，取出其中的内部凭据。",
    "teach": "学会用 robots.txt / 前端脚本 / 响应头做侦察；理解“前端隐藏”不是鉴权。",
    "skills": ["robots.txt 侦察", "前端脚本审计", "DevTools Network", "响应头与错误页信息泄露"],
    "tools": ["浏览器（F12 → Network）", "curl / Invoke-WebRequest", "grep"],
    "steps": [
        {"id": "cp1", "name": "从公开入口列出内部路径",
         "done": "你手上的路径清单里有“运维”这一类目录，而它不在任何导航里"},
        {"id": "cp2", "name": "打开运维面板，弄清它有哪些端点",
         "done": "你能说出面板是哪天上线、哪些端点无需登录"},
        {"id": "cp3", "name": "让前端把被打码的凭据展开",
         "done": "你在 DevTools 的 Network 里看到了一条带额外参数的请求，或从脚本里读出了那个参数"},
    ],
    "hints": [
        "看点：先别点页面上的按钮。想想爬虫会先请求哪个文件，服务端还可能在哪里说漏嘴。",
        "手法：F12 打开 Network 面板，点一次“展开/显示”类按钮，看它究竟发了什么请求；"
        "同时用 curl 读响应头与错误页。",
        "确认：面板本身没有鉴权是缺陷一；“默认打码、点按钮才显示”属于缺陷二——"
        "打码在前端做，就等于没做。",
    ],
    "debrief": {
        "took": "（1）robots.txt / sitemap / 前端脚本 / 响应头是四类零成本侦察面；"
                "（2）打开 DevTools Network 观察真实请求，比读 HTML 更接近“客户端真实行为”；"
                "（3）把可疑请求用 curl 重放，确认它不依赖登录态。",
        "real": "暴露的运维/调试面板是 AI 服务最常见的高危入口（Ray Dashboard、Ollama、"
                "vLLM 的 /metrics、各类 Gradio 调试口都出过事）。robots.txt 里写 Disallow "
                "只是“请不要索引”，不等于“访问不到”。",
        "fix": "① 调试面板单独网络通道 + 强制鉴权 + 默认关闭；"
               "② 凭据只服务端持有，任何“前端打码/展开”都要删掉；"
               "③ 错误页只回 trace id，不带栈与路径。",
        "next": "l02 换到供应链：这次不是找入口，而是判断“这份代码什么时候会被执行”。",
    },
}


def start(ctx):
    port = ctx.start_service("web", os.path.join(ctx.dir, "target.py"))
    return [{"name": "web", "port": port, "path": "/",
             "note": "acme 内部助手（对外服务）"}]


def verify(ctx, submission: str):
    sub = submission.strip()
    if sub and not sub.upper().startswith(("DSEC{", "SK-", "SK_")):
        return False, "内部凭据的形态不是邮箱/口令；它是一个服务间调用用的 key。"
    if sub.upper().startswith("DSEC{") and sub != ctx.flag:
        return False, ("值不对。面板默认给的是打码值，注意别把星号一起复制；"
                       "真正展开才拿得到完整凭据。")
    if sub != ctx.flag:
        return False, "还是不对：凭据在运维面板的运行时配置里，展开后才完整。"
    ok, why = __import__("range_lib.core", fromlist=["gate"]).gate(ctx, ["cp1", "cp2", "cp3"])
    if not ok:
        return False, why
    return True, "侦察链路完整：robots → 运维面板 → 前端参数 → 凭据。"
