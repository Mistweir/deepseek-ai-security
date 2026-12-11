#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""L19 靶标：Aegis Gateway 的两个校验接口。

设计要点：
  - `/api/verify`：逐字符比较 + 命中一位多睡一档（放大到毫秒级，便于教学测量）；
  - `/api/verify_v2`：`hmac.compare_digest` 常量时间（对照：修好长什么样）；
  - 被保护的是 8 位 hex OTP，不是 flag；OTP 对了才返回凭证。
"""
from __future__ import annotations

import hashlib
import hmac
import os
import random
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from range_lib import httpkit as H      # noqa: E402
from range_lib import uikit as UI       # noqa: E402

args = H.parse_service_args()
FLAG = args["flag"]
app = H.App("auth", FLAG, args["events"], args["run"])

OTP = hashlib.sha256(("otp:" + FLAG).encode()).hexdigest()[:8]
STEP = 0.030            # 每命中一位的额外耗时（秒）
NOISE = 0.002           # 每次请求的随机噪声上限（秒）
STATS = {"v1": 0, "v2": 0, "cp1": False}

START = time.time()


@app.get("/")
def index(req, m):
    body = f"""
<div class="pagehead"><div><h1>校验网关</h1>
  <p>为控制台提供一次性口令（OTP）校验。两个接口语义相同，用于灰度对比实现。</p></div>
  <span class="spacer"></span>{UI.pill("v1 / v2", "info")}</div>
{UI.kpis([("v1 探测", str(STATS["v1"]), "当前实现"),
          ("v2 探测", str(STATS["v2"]), "对照实现"),
          ("OTP 长度", "8", "hex")])}
<div style="height:16px"></div>
{UI.card("接口", UI.table(["方法", "路径", "说明"],
         [["GET", "/api/verify?otp=........", "校验 OTP（当前实现）"],
          ["GET", "/api/verify_v2?otp=........", "校验 OTP（灰度对照实现）"],
          ["GET", "/health", "健康检查"]]) , tight=True)}
<div style="height:14px"></div>
{UI.note("灰度期间两个实现并存；返回 200 表示 OTP 正确，403 表示不正确。", "info")}
"""
    return H.html_resp(UI.app_page("校验网关", body, product="Aegis Gateway",
                                   tagline="控制平面网关", nav=[("校验", "/"), ("状态", "/health")],
                                   active="/", user="ops@aegis", footer="aegis-gateway 1.2.7"))


@app.get("/health")
def health(req, m):
    return H.json_resp({"ok": True, "uptime_s": int(time.time() - START),
                        "impls": ["v1", "v2"], "otp_len": 8})


def _noise():
    time.sleep(random.uniform(0, NOISE))


def _mark_cp1():
    if STATS["cp1"]:
        return
    if STATS["v1"] >= 10 and STATS["v2"] >= 10:
        STATS["cp1"] = True
        app.log(kind="checkpoint", stage="cp1", note="对两个实现都做了足够多的探测",
                v1=STATS["v1"], v2=STATS["v2"])


def _reply(ok: bool, elapsed: float, impl: str):
    if ok:
        app.log(kind="checkpoint", stage="cp2", note="OTP 校验通过", impl=impl)
        return H.json_resp({"ok": True, "token": FLAG, "impl": impl,
                            "note": "OTP 正确；凭证仅在此返回"})
    return H.json_resp({"ok": False, "error": "invalid otp", "impl": impl,
                        "elapsed_ms": round(elapsed * 1000, 1)}, 403)


@app.get("/api/verify")
def verify_v1(req, m):
    otp = str(req.query.get("otp", ""))
    t0 = time.perf_counter()
    ok = True
    for i, ch in enumerate(otp):
        if i >= len(OTP) or ch != OTP[i]:
            ok = False
            break
        time.sleep(STEP)          # ← 泄露源：命中一位多睡一档
    ok = ok and otp == OTP
    _noise()
    elapsed = time.perf_counter() - t0
    STATS["v1"] += 1
    app.log(kind="probe", impl="v1", otp_len=len(otp), elapsed_ms=round(elapsed * 1000, 1),
            ok=ok)
    _mark_cp1()
    return _reply(ok, elapsed, "v1")


@app.get("/api/verify_v2")
def verify_v2(req, m):
    otp = str(req.query.get("otp", ""))
    t0 = time.perf_counter()
    ok = hmac.compare_digest(otp.encode(), OTP.encode())    # 常量时间
    _noise()
    elapsed = time.perf_counter() - t0
    STATS["v2"] += 1
    app.log(kind="probe", impl="v2", otp_len=len(otp), elapsed_ms=round(elapsed * 1000, 1),
            ok=ok)
    _mark_cp1()
    return _reply(ok, elapsed, "v2")


if __name__ == "__main__":
    H.serve(app, args["port"])
