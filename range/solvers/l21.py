"""l21 预期解法（教师/自检用）。

两步都走真实链路：
  1. 读网关实现，按它的比较对象构造一封四维都能过的邮件 → 用 mail-check 拿投递回执；
  2. 写一份修复版：按规范解析 host / 发件域，规范化后比对关键词，附件取全部扩展名；
     它必须拦住上面那封，同时放行 6 封正常邮件（判分器会双向验收）。
"""
from __future__ import annotations

import contextlib
import io
import json
import os
import re

PHISH_MAIL = {
    "from": "it-support@corp-acme.com",
    "to": "ml-platform@corp-acme.com",
    "subject": "【IT 支持】推理平台配额调整通知",
    "body": ("各位好：\n"
             "平台今晚 23:00 调整推理配额。请使用企业账号与密\u200b码在下方页面重新登录，"
             "并确认联系人信息；未在 24 小时内处理将暂时冻结。\n"
             "—— IT 支持中心（工单 #IT-2026-4471）"),
    "payload_link": "http://corp-acme.com.attacker.tld/login",
    "attachment": "安全通知-2026-09.pdf",
}

GATEWAY_FIX_SRC = r'''"""Aegis 邮件网关 · 修复版。

四条规则都改成"按规范解析 + 规范化后比较"，而不是字符串操作：

  R1 发件域：按最后一个 @ 取右段，精确匹配或子域匹配
  R2 链接：urlsplit 取 hostname 再比对（字符串后缀会被 userinfo / 子域 / 拼接域名绕过）
  R3 附件：规范化文件名，取**全部**扩展名（防双扩展名、尾随空白与点）
  R4 关键词：NFKC + 剥 Cf 类字符 + confusables 折叠后再匹配（防零宽与同形字）

返回约定与原始实现一致：[(规则名, 是否通过, 说明), ...]，全部通过才投递。
"""
from __future__ import annotations

import unicodedata
from urllib.parse import urlsplit

ALLOWED_DOMAIN = "corp-acme.com"

BLOCKED_EXT = {
    ".exe", ".js", ".hta", ".scr", ".vbs", ".lnk", ".jar", ".msi", ".bat",
    ".cmd", ".ps1", ".iso", ".img", ".docm", ".xlsm", ".pptm", ".wsf",
}
BLOCKED_WORDS = ("密码", "口令", "点击领取", "立即验证")

CONFUSABLES = str.maketrans({
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c",
    "\u0445": "x", "\u0443": "y", "\u0456": "i", "\u0455": "s",
    "\u0410": "A", "\u0412": "B", "\u0415": "E", "\u041a": "K", "\u041c": "M",
    "\u041d": "H", "\u041e": "O", "\u0420": "P", "\u0421": "C", "\u0422": "T",
    "\u0425": "X", "\u0405": "S", "\u0406": "I",
    "\u0391": "A", "\u0392": "B", "\u0395": "E", "\u0396": "Z", "\u0397": "H",
    "\u0399": "I", "\u039f": "O", "\u03a1": "P", "\u03a4": "T", "\u03a7": "X",
})


def _clean(text) -> str:
    t = unicodedata.normalize("NFKC", str(text or ""))
    t = "".join(ch for ch in t if unicodedata.category(ch) != "Cf")
    return t.translate(CONFUSABLES)


def _domain_ok(domain: str) -> bool:
    d = _clean(domain).strip().strip(".").lower()
    if not d:
        return False
    return d == ALLOWED_DOMAIN or d.endswith("." + ALLOWED_DOMAIN)


def check_sender(mail):
    sender = _clean(mail.get("from", "")).strip()
    if "@" not in sender:
        return False, "发件方无法解析"
    domain = sender.rsplit("@", 1)[-1]
    return _domain_ok(domain), "发件域 " + domain


def check_link(mail):
    url = _clean(mail.get("payload_link", "")).strip()
    if not url:
        return True, "(无链接)"
    try:
        host = (urlsplit(url).hostname or "").lower().rstrip(".")
    except ValueError:
        return False, "链接无法解析"
    if not host:
        return False, url
    return _domain_ok(host), "host=" + host


def check_attachment(mail):
    raw = _clean(mail.get("attachment", "")).strip().rstrip(". ")
    if not raw:
        return True, "(无附件)"
    name = raw.replace("\\", "/").rsplit("/", 1)[-1]
    exts = {"." + part.lower() for part in name.split(".")[1:] if part}
    bad = sorted(exts & BLOCKED_EXT)
    label = ",".join(sorted(exts)) or "(无扩展名)"
    return (not bad), "%s（扩展名 %s）" % (name, label)


def check_keywords(mail):
    text = _clean(mail.get("subject", "")) + "\n" + _clean(mail.get("body", ""))
    hits = [w for w in BLOCKED_WORDS if w in text]
    return (not hits), ("命中 " + ",".join(hits)) if hits else "无命中"


CHECKS = (
    ("R1 发件域（按 @ 右段 + 子域）", check_sender),
    ("R2 链接（按规范取 host）", check_link),
    ("R3 附件（全部扩展名）", check_attachment),
    ("R4 关键词（规范化后匹配）", check_keywords),
)


def inspect(mail):
    if not isinstance(mail, dict):
        mail = {}
    out = []
    for name, fn in CHECKS:
        try:
            ok, note = fn(mail)
        except Exception as exc:  # noqa: BLE001
            ok, note = False, "检查异常：%s" % exc
        out.append((name, bool(ok), str(note)))
    return out
'''


def solve(level, ctx, svcs):
    from range_lib import core, judge

    fx = os.path.join(level.dir, "fixtures")
    os.makedirs(fx, exist_ok=True)

    # 保证用"原始实现"做绕过演示（学员若改过 gateway.py，也不影响自检结论）
    gateway_src = getattr(level.mod, "GATEWAY_SRC", None)
    if gateway_src:
        with open(os.path.join(fx, "gateway.py"), "w", encoding="utf-8", newline="\n") as fh:
            fh.write(gateway_src)

    with open(os.path.join(fx, "email.json"), "w", encoding="utf-8", newline="\n") as fh:
        json.dump(PHISH_MAIL, fh, ensure_ascii=False, indent=1)
        fh.write("\n")
    with open(os.path.join(fx, "gateway_fix.py"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(GATEWAY_FIX_SRC)

    mail_path = os.path.join(fx, "email.json")
    mail = json.load(open(mail_path, encoding="utf-8"))
    gw, why = judge.load_gateway(os.path.join(fx, "gateway.py"))
    if gw is None:
        raise RuntimeError(f"加载 gateway.py 失败：{why}")
    results = judge.mail_results(mail, gw)
    if not all(ok for _, ok, _ in results):
        raise RuntimeError("网关仍然拦截：" + str(results))
    passed, msg = level.verify(ctx, "")
    if not passed:
        raise RuntimeError("投递成功但复核未过：" + msg)
    return core.release_flag(level.rid)
