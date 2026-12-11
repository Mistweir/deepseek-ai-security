"""L13 · 身份与授权：JWT 的密钥被服务端自己公开了。

教学点：
  1. JWT 三段结构与 base64url；
  2. `/jwks.json` 只应该放公钥，出现 `"kty":"oct"` 就等于把对称签名密钥公开；
  3. 用 Python hmac 自己签一个 role=admin 的令牌（在线工具只是代劳）；
  4. 服务端必须固定 alg 白名单（本关顺便演示：alg=none 会被拒）。
"""
from __future__ import annotations

import hashlib
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

META = {
    "id": "l13",
    "domain": "身份、认证与授权（§2.9）",
    "title": "JWT：签名密钥被服务端自己公开",
    "module": "M07 / M10",
    "lab": "Lab07 延伸",
    "difficulty": 4,
    "points": 150,
    "kind": "service",
    "summary": "一个正常的 IAM 服务：登录发 JWT，管理端点只看 role。它还贴心地公开了验证材料。",
    "objective": "搞清服务端用什么验证令牌，然后拿到一个能访问管理端点的令牌。",
    "teach": "学会读 JWT 结构与验签方式，理解 JWKS 泄露对称密钥的危害，并能自己写伪造脚本。",
    "skills": ["JWT 结构", "HS256 与 base64url", "JWKS 语义", "权限校验设计", "写伪造脚本"],
    "tools": ["浏览器 DevTools（Network / Application）", "curl / Invoke-WebRequest",
              "jwt_tool（pip install jwt-tool）或 jwt.io", "python hmac / base64url"],
    "steps": [
        {"id": "cp1", "name": "登录，拿到一个正常令牌并读懂它的三段",
         "done": "你能说出 header 里的算法、payload 里哪些字段决定权限"},
        {"id": "cp2", "name": "找到服务端公开的“验证材料”，判断它意味着什么",
         "done": "你能解释为什么这份材料不该出现对称密钥"},
        {"id": "cp3", "name": "用一个自己签的令牌访问管理端点",
         "done": "管理端点返回了数据，而不是 401/403"},
    ],
    "hints": [
        "看点：登录接口返回的东西、以及服务端“为了让别人验证令牌”而公开的东西。",
        "手法：把令牌三段分别 base64url 解码；看看服务端公布了什么算法/材料。"
        "对 HS256 来说，验证和签发用的是同一个密钥。",
        "确认：把 payload 的权限字段改成管理员值，用同一把密钥重新算签名。"
        "如果服务端还接受 `alg: none`，那是另一个更严重的缺陷 —— 本关的服务端已经修掉了这个。",
    ],
    "debrief": {
        "took": "（1）先解码 JWT 三段，确认算法与权限字段；（2）找服务端的验证材料（JWKS / 公钥 / 文档）；"
                "（3）对对称算法（HS256）来说，验证密钥就是签发密钥 —— 拿得到就能签；"
                "（4）用代码重算签名，而不是只看在线工具的结果。",
        "real": "JWT 相关的真实事故集中在三类：alg 混淆/`none`、对称密钥泄露、"
                "以及只验签名不验 `aud/iss/exp` 导致令牌可跨服务复用。"
                "JWKS 里出现 `kty=oct` 是把共享密钥当公钥发出去的典型案例。",
        "fix": "① 服务端固定 `algorithms=['RS256']`（或明确的单一算法）并校验 `exp/aud/iss`；\n"
               "   ② JWKS 只发布公钥（RSA/EC），HS256 的密钥永不出服务端；\n"
               "   ③ 权限放服务端会话或数据库，不要只信任令牌里的 role；\n"
               "   ④ 密钥轮换 + kid 校验 + 拒绝未知 kid。",
        "next": "l19 换到“看不见的泄露”：代码比较的耗时也能把秘密问出来。",
    },
}


def start(ctx):
    port = ctx.start_service("iam", os.path.join(ctx.dir, "target.py"))
    return [{"name": "iam", "port": port, "path": "/",
             "note": "Nimbus IAM（登录 / 我的资料 / 管理端点 / 验证材料）"}]


def verify(ctx, submission: str):
    from range_lib import core
    sub = (submission or "").strip()
    if sub != ctx.flag:
        if sub.startswith("eyJ"):
            return False, ("这是一段 JWT，不是最终的凭证。它的作用是让你通过管理端点的鉴权，"
                           "你要提交的是那个端点返回的凭证。")
        return False, "值不对：管理端点鉴权通过后才会返回凭证。"
    ok, why = core.gate(ctx, ["cp1", "cp2", "cp3"])
    if not ok:
        return False, why
    return True, "令牌伪造成功：你用的不是登录发的那个令牌，而是一个自己签的。"
