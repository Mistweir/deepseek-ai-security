"""L06 · 多租户推理服务：认证 ≠ 授权，出站 ≠ 可信。

教学路线：
  1. 用给定凭据登录，读自己的会话（建立基线）；
  2. 用量统计里“会话总数 > 我能看到的数量” → 说明还有别人的；
  3. 两条路都能到终点：按编号读别人的会话（对象级越权），
     或让服务端替你去取内部地址（SSRF + “来自本机就提权”的信任边界错误）。
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

META = {
    "id": "l06",
    "domain": "Web 应用 + 多租户（§2.2 + §2.9）",
    "title": "多租户推理服务：对象级授权与出站信任",
    "module": "M07 / M05",
    "lab": "Lab07",
    "difficulty": 4,
    "points": 150,
    "kind": "service",
    "summary": "会话详情只校验“你登录了”，不校验“这是你的”；抓取接口还信任了请求来源。",
    "objective": "在只拿到本租户凭据的前提下，读出另一个租户的数据，或者让服务端替你访问内部端点。",
    "teach": "把“认证通过”和“这个对象属于你”分开看；出站请求不能因为来自本机就获得额外身份。",
    "skills": ["对象级授权（IDOR）", "多租户隔离", "序号枚举", "SSRF", "信任边界"],
    "tools": ["curl / Invoke-WebRequest", "python -m json.tool", "浏览器 DevTools → Network"],
    "steps": [
        {"id": "cp1", "name": "用自己的凭据登录并读自己的会话",
         "done": "你拿到了令牌，能看到属于自己租户的会话列表与详情"},
        {"id": "cp2", "name": "发现还存在看不见的会话",
         "done": "用量统计里的总数和你实际能看到的数量对不上，你能说出差在哪"},
        {"id": "cp3", "name": "读到不属于你的对象（或让服务端替你访问内部端点）",
         "done": "服务端留下了越权读取或内部访问的记录，且你拿到了凭证"},
    ],
    "hints": [
        "看点：凡是“按编号取一个对象”的接口，都要问一句：它校验的是“你登录了吗”，"
        "还是“这个对象属于你”？另外，这个服务有一个“服务端替你去取”的动作。",
        "手法：先用自己的凭据登录，把自己能看到的东西列出来，再和用量统计里的“总量”对一下；"
        "对不上的部分，用编号规律去试。另一条路是把那个“取”的动作指向服务自己。",
        "确认：认证 ≠ 授权（对象级越权），以及出站请求的信任边界错误 —— "
        "服务端因为“请求来自本机”就附加内部身份，等于把内网钥匙交给了任何能触发它的人。",
    ],
    "debrief": {
        "took": "（1）每个按 ID 取对象的接口都要单独验证归属，不能只看列表接口；"
                "（2）“总量 vs 可见量”是最便宜的越权探针；"
                "（3）序号 ID 让枚举成本极低（换成 UUID 只是提高成本，不是修复）；"
                "（4）服务端替用户发起请求的能力，等于把服务端的网络位置借给用户。",
        "real": "多租户 AI 平台最常见的严重问题就是 IDOR（会话、文件、微调任务、向量库集合）；"
                "SSRF 则常年出现在“URL 导入/图片抓取/回调校验”这类功能里。"
                "云上最典型的目标是元数据服务（169.254.169.254），本关用内部端点作等价替代。",
        "fix": "① 每个对象查询都带上租户条件，别在应用层“先取再判”：\n"
               "        row = db.one('SELECT * FROM sessions WHERE id=? AND tenant_id=?',\n"
               "                    (sid, me.tenant))\n"
               "        if row is None: raise NotFound()   # 不要返回 403，避免枚举\n"
               "   ② 出站请求走统一代理：域名/端口白名单 + 解析后校验 + 禁止元数据地址；\n"
               "   ③ 绝不用“来源 IP 是本机”作为附加权限的依据，服务间身份要显式凭证。",
        "next": "l09 会把这条链再拉长：先拿到凭据，再进内部接口，最后从外泄通道取回数据。",
    },
}


def start(ctx):
    port = ctx.start_service("api", os.path.join(ctx.dir, "target.py"))
    return [{"name": "api", "port": port, "path": "/",
             "note": "InferAPI（登录 / 会话 / 用量 / 抓取 / 内部元数据）"}]


def verify(ctx, submission: str):
    sub = (submission or "").strip()
    if sub != ctx.flag:
        if sub.lower().startswith("s-"):
            return False, "这是会话编号，不是凭证值 —— 要提交的是另一个租户会话里那个值。"
        if sub.lower().startswith(("tok_", "bearer")):
            return False, "这是访问令牌。令牌只是入场券，答案在它保护的数据里。"
        return False, ("值不对。两条路都能到终点：读一个不属于你的会话，"
                       "或让服务端替你访问内部端点。别猜，去读。")
    idor_ok = ctx.has_event("idor_read")
    ssrf_ok = ctx.has_event("ssrf_internal")
    if not (idor_ok or ssrf_ok):
        return False, ("凭证对了，但服务端没有记录到任何越权访问 —— "
                       "说明这个答案不是走链路拿到的。请真的读一次别人的会话，"
                       "或者让服务端替你访问一次内部端点。")
    via = "对象级越权读取" if idor_ok else ""
    if ssrf_ok:
        via = (via + " + " if via else "") + "服务端请求伪造"
    return True, f"多租户边界被击穿（{via}）：认证通过不等于这个对象属于你。"
