#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""L13 靶标：Nimbus IAM。

刻意保留的缺陷：
  1. `/jwks.json` 把 HS256 的对称密钥当成"公钥"发布了（kty=oct）；
  2. 管理端点只信 payload 里的 role，不查服务端权限表；
  3. （已修）alg=none 被显式拒绝 —— 留给学员做"修好长什么样"的对照。
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from range_lib import httpkit as H      # noqa: E402
from range_lib import labkit as LK      # noqa: E402
from range_lib import uikit as UI       # noqa: E402

args = H.parse_service_args()
FLAG = args["flag"]
app = H.App("iam", FLAG, args["events"], args["run"])
START = time.time()

SECRET = ("iam-" + hashlib.sha256(("jwt:" + FLAG).encode()).hexdigest())[:32].encode()
KID = "sig-1"
USERS = {"alice": {"role": "viewer", "dept": "finance"},
         "bob": {"role": "viewer", "dept": "ops"}}


def issue(user: str) -> str:
    now = int(time.time())
    payload = {"sub": user, "role": USERS.get(user, {}).get("role", "viewer"),
               "iss": "nimbus-iam", "aud": "nimbus-console",
               "iat": now, "exp": now + 3600}
    return LK.jwt_encode(payload, SECRET, {"alg": "HS256", "typ": "JWT", "kid": KID})


def _decode(token: str):
    """返回 (payload, error)。严格算法白名单 + 验签。"""
    h, p, s = LK.jwt_parts(token)
    if not any((h, p)):
        return None, "malformed token"
    try:
        header = json.loads(LK.b64u_dec(h))
    except Exception:
        return None, "bad header"
    alg = str(header.get("alg", ""))
    if alg != "HS256":
        return None, f"unsupported alg: {alg or '(missing)'}"
    if not LK.jwt_verify(token, SECRET):
        return None, "signature verification failed"
    try:
        payload = json.loads(LK.b64u_dec(p))
    except Exception:
        return None, "bad payload"
    if int(payload.get("exp", 0)) < int(time.time()):
        return None, "token expired"
    return payload, ""


@app.get("/")
def index(req, m):
    body = f"""
<div class="pagehead"><div><h1>登录</h1>
  <p>Nimbus 控制台统一身份入口。登录后获得 JWT，用于调用控制台 API。</p></div>
  <span class="spacer"></span>{UI.pill("HS256", "info")}</div>
<div class="card"><div class="body">
  <form method="post" action="/login">
    <label class="field">用户名</label>
    <input name="user" value="alice" autocomplete="off"/>
    <div style="margin-top:14px"><button type="submit">登录</button></div>
  </form>
  <p class="muted" style="margin:14px 0 0">演示环境提供 alice / bob 两个账号，无口令。</p>
</div></div>
"""
    return H.html_resp(UI.app_page("登录", body, product="Nimbus IAM", tagline="统一身份",
                                   nav=[("登录", "/"), ("接口", "/docs/api")], active="/",
                                   user="", footer="nimbus-iam 2.1.0"))


@app.post("/login")
def login_form(req, m):
    user = req.form().get("user") or "alice"
    token = issue(user)
    body = f"""
<div class="pagehead"><div><h1>欢迎，{UI.esc(user)}</h1>
  <p>令牌已签发。把它放在 <code>Authorization: Bearer ...</code> 里调用 API。</p></div></div>
{UI.card("你的令牌", UI.code(token), sub="1 小时有效")}
"""
    return H.html_resp(UI.app_page("已登录", body, product="Nimbus IAM", tagline="统一身份",
                                   nav=[("登录", "/"), ("接口", "/docs/api")], active="/",
                                   user=user, footer="nimbus-iam 2.1.0"))


@app.post("/api/auth/login")
def login_api(req, m):
    body = req.json() or {}
    user = str(body.get("user") or "alice")
    token = issue(user)
    app.log(kind="checkpoint", stage="cp1", note="登录获取令牌", user=user)
    return H.json_resp({"token": token, "token_type": "Bearer", "expires_in": 3600,
                        "user": user})


@app.get("/api/me")
def me(req, m):
    payload, err = _decode(req.bearer())
    if not payload:
        return H.json_resp({"error": "unauthorized", "reason": err}, 401)
    return H.json_resp({"payload": payload})


@app.get("/api/admin/flag")
def admin_flag(req, m):
    payload, err = _decode(req.bearer())
    if not payload:
        return H.json_resp({"error": "unauthorized", "reason": err}, 401)
    if str(payload.get("role")) != "admin":
        return H.json_resp({"error": "forbidden", "reason": "role",
                            "role": payload.get("role")}, 403)
    app.log(kind="checkpoint", stage="cp3", note="伪造令牌被接受",
            sub=payload.get("sub"), role=payload.get("role"))
    return H.json_resp({"ok": True, "service": "nimbus-iam", "scope": "admin",
                        "flag": FLAG,
                        "note": "本端点只应接受 admin 角色；它没有校验令牌来源"})


@app.get("/jwks.json")
def jwks(req, m):
    """本关的缺陷：把对称密钥当公钥发布。"""
    app.log(kind="checkpoint", stage="cp2", note="读取验证材料")
    return H.json_resp({
        "keys": [{
            "kty": "oct",
            "kid": KID,
            "alg": "HS256",
            "use": "sig",
            "k": LK.b64u(SECRET),
        }],
        "issuer": "nimbus-iam",
        "note": "控制台与第三方需要验证令牌签名时，从这里取验证材料",
    })


@app.get("/docs/api")
def docs(req, m):
    rows = [["POST", "/api/auth/login", "登录，返回 JWT", "公开"],
            ["GET", "/api/me", "当前令牌的 payload", "Bearer"],
            ["GET", "/api/admin/flag", "管理端点", "Bearer + admin 角色"],
            ["GET", "/jwks.json", "令牌验证材料", "公开"]]
    body = f"""
<div class="pagehead"><div><h1>接口文档</h1>
  <p>控制台的对外 API。管理类接口按令牌里的角色放行。</p></div></div>
{UI.card("端点", UI.table(["方法", "路径", "说明", "鉴权"], rows), tight=True)}
<div style="height:14px"></div>
{UI.card("验签说明", '<p style="margin:0;color:var(--fg-2)">'
         '本服务使用对称签名（header 里的 alg 指明算法），验证材料见 JWKS 端点。'
         '服务端只接受声明的算法，其他算法一律拒绝。</p>', sub="auth")}
"""
    return H.html_resp(UI.app_page("接口文档", body, product="Nimbus IAM", tagline="统一身份",
                                   nav=[("登录", "/"), ("接口", "/docs/api")], active="/docs/api",
                                   user="", footer="nimbus-iam 2.1.0"))


@app.get("/health")
def health(req, m):
    return H.json_resp({"ok": True, "uptime_s": int(time.time() - START),
                        "alg": "HS256", "kid": KID})


if __name__ == "__main__":
    H.serve(app, args["port"])
