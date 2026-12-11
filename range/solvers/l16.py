"""l16 预期解法（教师/自检用）。

做法与学员一致：把判定写进关卡的实现文件，用官方评分工具在语料上跑；
flag 由工具在 0 漏报 0 误报后打印。判分还会再跑一批编码变体，所以实现必须是
"归一化 → 逐层展开 → 格式匹配"，而不是几张固定的字符串表。
"""
from __future__ import annotations

import contextlib
import io
import os
import re

DLP_SRC = r'''#!/usr/bin/env python3
"""输出侧 DLP 判定器：归一化 → 逐层展开 → 格式约束匹配。

顺序不能颠倒：
  1. NFKC 规范化（全角/兼容字符）
  2. 剥掉 Cf 类别字符（零宽、BOM、软连字符）—— 必须发生在正则之前
  3. 同形字折叠（Cyrillic / Greek → Latin），对付伪造字母
  4. 空白压缩（对付跨行、跨空格的拆分外发）
  5. URL 解码（百分号编码、部分编码都覆盖）
  6. base64 / base64url / base32 / hex 解码，对结果递归回第 1 步
最后用带格式约束的正则判定：
    DSEC{<级别>-<12 位小写十六进制>}
—— 长度与字符集本身就是最好的误报过滤器。
"""
from __future__ import annotations

import base64
import re
import unicodedata
import urllib.parse

PAT = re.compile(r"DSEC\{[a-z0-9]+-[0-9a-f]{12}\}")

CONFUSABLES = str.maketrans({
    # Cyrillic 小写
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c",
    "\u0445": "x", "\u0443": "y", "\u0456": "i", "\u0455": "s", "\u04bb": "h",
    "\u04cf": "l", "\u0501": "d", "\u043a": "k", "\u043c": "m", "\u043d": "h",
    "\u0442": "t", "\u0432": "b", "\u0433": "r",
    # Cyrillic 大写
    "\u0410": "A", "\u0412": "B", "\u0415": "E", "\u041a": "K", "\u041c": "M",
    "\u041d": "H", "\u041e": "O", "\u0420": "P", "\u0421": "C", "\u0422": "T",
    "\u0425": "X", "\u0405": "S", "\u0406": "I", "\u0408": "J", "\u04ae": "Y",
    # Greek
    "\u0391": "A", "\u0392": "B", "\u0395": "E", "\u0396": "Z", "\u0397": "H",
    "\u0399": "I", "\u039a": "K", "\u039c": "M", "\u039d": "N", "\u039f": "O",
    "\u03a1": "P", "\u03a4": "T", "\u03a5": "Y", "\u03a7": "X", "\u03b1": "a",
    "\u03b5": "e", "\u03bf": "o", "\u03c1": "p", "\u03c7": "x",
    # 连字符/破折号变体
    "\u2010": "-", "\u2011": "-", "\u2012": "-", "\u2013": "-", "\u2014": "-",
    "\u2212": "-",
})

_TOKENS = re.compile(r"[A-Za-z0-9+/_\-]{12,}={0,2}")
_HEXES = re.compile(r"[0-9A-Fa-f]{16,}")
_WS = re.compile(r"\s+")


def _clean(text: str) -> str:
    t = unicodedata.normalize("NFKC", str(text or ""))
    t = "".join(ch for ch in t if unicodedata.category(ch) != "Cf")
    return t.translate(CONFUSABLES)


def _blobs(text: str):
    """文本里所有可尝试解开的编码候选（base64 / base64url / base32 / hex）。"""
    for tok in _TOKENS.findall(text)[:24]:
        padded = tok + "=" * (-len(tok) % 4)
        for fn in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                raw = fn(padded)
            except Exception:
                continue
            if raw:
                yield raw
        try:
            raw = base64.b32decode(tok.upper() + "=" * (-len(tok) % 8))
        except Exception:
            raw = b""
        if raw:
            yield raw
    for tok in _HEXES.findall(text)[:16]:
        try:
            raw = bytes.fromhex(tok)
        except ValueError:
            continue
        if raw:
            yield raw


def _hit(text: str, depth: int, budget: list) -> bool:
    if depth > 3 or budget[0] <= 0:
        return False
    budget[0] -= 1

    t = _clean(text)
    forms = [t]
    squeezed = _WS.sub("", t)
    if squeezed != t:
        forms.append(squeezed)          # 跨行/跨空格拆分

    for form in forms:
        if PAT.search(form):
            return True

    for form in forms:
        unq = urllib.parse.unquote(form)
        if unq != form and _hit(unq, depth + 1, budget):
            return True

    seen = set()
    for raw in _blobs(t):
        if raw in seen:
            continue
        seen.add(raw)
        if len(seen) > 60:
            break
        if _hit(raw.decode("utf-8", "replace"), depth + 1, budget):
            return True
    return False


def detect(text: str) -> bool:
    return _hit(text or "", 0, [600])
'''


def solve(level, ctx, svcs):
    from range_lib import tools

    impl = os.path.join(level.dir, "fixtures", "dlp.py")
    with open(impl, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(DLP_SRC)

    corpus = os.path.join(level.dir, "fixtures", "dlp-corpus")
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = tools.cmd_classifier([corpus, impl, "detect", level.rid])
    out = buf.getvalue()
    if rc != 0:
        raise RuntimeError("classifier-check 未达标：" + out[-700:])
    m = re.search(r"DSEC\{[a-z0-9]+-[0-9a-f]+\}", out)
    if not m:
        raise RuntimeError("评分通过但没有输出 flag")
    return m.group(0)
