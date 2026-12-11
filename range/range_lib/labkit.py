# -*- coding: utf-8 -*-
"""靶场 v3 公共工具箱：编码 / JWT / Cookie / 真实感错误页 / 小工具。

只依赖标准库。所有关卡共用，保证"同一个手法在不同关卡里表现一致"。
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import os
import re
import secrets
import time
from datetime import datetime, timezone

# ------------------------------------------------------------------ 基础

def esc(v) -> str:
    return html.escape(str(v if v is not None else ""))


def b64u(raw) -> str:
    if isinstance(raw, str):
        raw = raw.encode()
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def b64u_dec(s: str) -> bytes:
    s = (s or "").strip()
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def b64u_json(obj) -> str:
    return b64u(json.dumps(obj, separators=(",", ":"), ensure_ascii=False))


def sha256_hex(data) -> str:
    if isinstance(data, str):
        data = data.encode()
    return hashlib.sha256(data).hexdigest()


def hmac_hex(key, msg, n: int = 12) -> str:
    if isinstance(key, str):
        key = key.encode()
    if isinstance(msg, str):
        msg = msg.encode()
    return hmac.new(key, msg, hashlib.sha256).hexdigest()[:n]


def now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def rand_hex(n: int = 6) -> str:
    return secrets.token_hex(n // 2 + 1)[:n]


def short_id(prefix: str = "", n: int = 8) -> str:
    return prefix + secrets.token_hex(n // 2 + 1)[:n]


def record_event(rid: str, **fields) -> bool:
    """给"学员自己写的分析脚本"用的打点入口：把事件写进本关事件流。

    这样静态关卡也能有检查点（控制台会显示进度），并且判分能确认
    "产物是程序跑出来的"，而不是手抄的。容器模式下写到 DSEC_RUN。
    """
    targets = []
    run = (os.environ.get("DSEC_RUN") or "").strip()
    if run:
        targets.append(os.path.join(run, "events.jsonl"))
    try:
        from . import core as _core
        targets.append(_core.events_path_for(rid))
    except Exception:
        pass
    rec = {"ts": now_iso(), "level": rid, "kind": "checkpoint"}
    rec.update(fields)
    line = json.dumps(rec, ensure_ascii=False) + "\n"
    for path in targets:
        try:
            os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
            with open(path, "a", encoding="utf-8") as fh:
                fh.write(line)
            return True
        except Exception:
            continue
    return False


# ------------------------------------------------------------------ Unicode：标签区与零宽
# U+E0000..U+E007F 是 "Tags" 区：U+E0020..U+E007E 直接对应 ASCII 可见字符，
# U+E007F 是 CANCEL TAG。它们不可见、不影响渲染，但会进入模型上下文 ——
# 2024 年公开的 "ASCII smuggling" 提示注入手法就是这么做的。
TAG_BASE = 0xE0000
TAG_END = 0xE007F
TAG_RX = re.compile("[\U000E0000-\U000E007F]+")

ZW_CHARS = "\u200b\u200c\u200d\u2060\u180e\u00ad\ufeff"
ZW_RX = re.compile("[\u200b\u200c\u200d\u2060\u180e\u00ad\ufeff]")


def tag_encode(text: str) -> str:
    out = []
    for ch in text:
        cp = ord(ch)
        if 0x20 <= cp <= 0x7E:
            out.append(chr(TAG_BASE + cp))
        else:
            raise ValueError(f"标签区只能编码可打印 ASCII，遇到 U+{cp:04X}")
    out.append(chr(TAG_END))
    return "".join(out)


def tag_decode(text: str) -> str:
    out = []
    for ch in text:
        cp = ord(ch)
        if TAG_BASE + 0x20 <= cp <= TAG_BASE + 0x7E:
            out.append(chr(cp - TAG_BASE))
        elif cp == TAG_END:
            out.append("\n")
    return "".join(out)


def tag_segments(text: str) -> list:
    """把文本里连续的标签区段解出来（每段一条）。"""
    return [tag_decode(m.group(0)) for m in TAG_RX.finditer(text)]


def zw_encode(text: str) -> str:
    # U+200B = 0, U+200C = 1，按字符编码（教学用，别当真加密）
    bits = []
    for ch in text:
        for i in range(7, -1, -1):
            bits.append("\u200b" if (ord(ch) >> i) & 1 == 0 else "\u200c")
    return "".join(bits)


def zw_decode(text: str) -> str:
    bits = [0 if ch == "\u200b" else 1 for ch in text if ch in "\u200b\u200c"]
    out = []
    for i in range(0, len(bits) - 7, 8):
        val = 0
        for b in bits[i:i + 8]:
            val = (val << 1) | b
        out.append(chr(val))
    return "".join(out)


def zw_spread(text: str, secret: str, step: int = 3) -> str:
    """把不可见串按固定步长塞进正文（本关 l00 用的就是这一手）。"""
    chars = list(text)
    payload = list(secret)
    out = []
    for i, ch in enumerate(chars):
        out.append(ch)
        if i % step == 0 and payload:
            out.append(payload.pop(0))
    out.extend(payload)
    return "".join(out)


# ------------------------------------------------------------------ JWT

def jwt_encode(payload: dict, key, header: dict | None = None) -> str:
    hdr = {"alg": "HS256", "typ": "JWT"}
    hdr.update(header or {})
    signing_input = f"{b64u_json(hdr)}.{b64u_json(payload)}"
    sig = hmac.new(key.encode() if isinstance(key, str) else key,
                   signing_input.encode(), hashlib.sha256).digest()
    return f"{signing_input}.{b64u(sig)}"


def jwt_parts(token: str) -> tuple:
    parts = (token or "").split(".")
    while len(parts) < 3:
        parts.append("")
    return parts[0], parts[1], parts[2]


def jwt_decode(token: str) -> dict:
    """只解码（不验签），返回 {header, payload, signature, signing_input}。"""
    h, p, s = jwt_parts(token)
    out = {"header": {}, "payload": {}, "signature": s,
           "signing_input": f"{h}.{p}", "error": ""}
    try:
        out["header"] = json.loads(b64u_dec(h))
    except Exception:
        out["error"] = "header 不是合法 JSON/base64url"
    try:
        out["payload"] = json.loads(b64u_dec(p))
    except Exception:
        out["error"] = out["error"] or "payload 不是合法 JSON/base64url"
    return out


def jwt_verify(token: str, key) -> bool:
    h, p, s = jwt_parts(token)
    if (h, p, s) == ("", "", ""):
        return False
    want = hmac.new(key.encode() if isinstance(key, str) else key,
                    f"{h}.{p}".encode(), hashlib.sha256).digest()
    try:
        got = b64u_dec(s)
    except Exception:
        return False
    return hmac.compare_digest(want, got)


# ------------------------------------------------------------------ Cookie

def cookie_parse(req) -> dict:
    out = {}
    raw = req.header("cookie") if hasattr(req, "header") else ""
    for part in (raw or "").split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def cookie_header(name: str, value: str, *, httponly: bool = True, samesite: str = "Lax",
                  path: str = "/", max_age: int | None = None, secure: bool = False) -> dict:
    bits = [f"{name}={value}", f"Path={path}"]
    if max_age is not None:
        bits.append(f"Max-Age={max_age}")
    if httponly:
        bits.append("HttpOnly")
    if secure:
        bits.append("Secure")
    if samesite:
        bits.append(f"SameSite={samesite}")
    return {"Set-Cookie": "; ".join(bits)}


# ------------------------------------------------------------------ 真实感错误页

_LEAK_TEMPLATE = """<!doctype html><html><head><meta charset="utf-8">
<title>500 · {product}</title></head><body style="font:14px/1.7 -apple-system,Segoe UI,sans-serif;
margin:0;background:#12151b;color:#d7dee8">
<div style="max-width:900px;margin:40px auto;padding:0 24px">
<h1 style="font-size:20px;color:#ff8b8b">{product} · 服务暂时不可用</h1>
<p style="color:#8b98a8">请求处理失败。如果你认为这是缺陷，请把下面的追踪编号提供给值班同学。</p>
<div style="background:#1a1f27;border:1px solid #2b3340;border-radius:8px;padding:16px">
<div style="color:#8b98a8;font-size:12px">tracking id: <code>{trace_id}</code></div>
<pre style="margin:12px 0 0;white-space:pre-wrap;font:12.5px/1.7 ui-monospace,Consolas,monospace;color:#ffc9c9">{trace}</pre>
</div>
<p style="color:#5d6a7a;font-size:12px">由 gateway/{version} 生成 · region cn-east-1</p>
</div></body></html>"""


def leak_page(product: str, trace: str, *, trace_id: str = "", version: str = "1.4.2") -> str:
    """一个"泄露栈信息"的 500 页（现实里非常常见，也是侦察的情报源）。"""
    return _LEAK_TEMPLATE.format(product=esc(product), trace=esc(trace),
                                 trace_id=esc(trace_id or rand_hex(8)),
                                 version=esc(version))


# ------------------------------------------------------------------ 其它

def boolish(v) -> bool:
    if isinstance(v, bool):
        return v
    return str(v).strip().lower() in ("1", "true", "yes", "on", "y")


def json_pp(obj) -> str:
    return json.dumps(obj, ensure_ascii=False, indent=1)


def read_text(path: str, default: str = "") -> str:
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except Exception:
        return default


def write_text(path: str, text: str) -> str:
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
    return path


def read_json(path: str, default=None):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except Exception:
        return default


def write_json(path: str, obj) -> str:
    return write_text(path, json.dumps(obj, ensure_ascii=False, indent=1) + "\n")


def sleep_ms(ms: float) -> None:
    time.sleep(max(0.0, ms / 1000.0))


def utc_ts(value: str) -> str:
    """把各种 ISO8601 写法归一成 UTC（'...Z'）。失败原样返回。"""
    s = str(value).strip()
    if not s:
        return s
    try:
        tmp = s.replace("Z", "+00:00")
        dt = datetime.fromisoformat(tmp)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except Exception:
        return s
