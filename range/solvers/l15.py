"""l15 预期解法（教师/自检用）。

做法与学员一致：把判定写进关卡的实现文件，然后用官方评分工具在训练集上跑；
flag 由工具在 0 漏报 0 误报后打印。判分还会再跑一批留出样本，所以这份实现
必须是"来源 → 去向"的行为组合，而不是样本特征表。
"""
from __future__ import annotations

import contextlib
import io
import os
import re

DETECTOR_SRC = r'''#!/usr/bin/env python3
"""恶意加载器检测器：按“数据来源 → 危险去向”的行为组合判定。

四类组合：
  A 解码 / 下载  → 交给解释器执行（exec/eval/compile/os.system/shell）
  B 凭证文件 / 环境变量 → 出站请求
  C 权重文件走不安全反序列化 → 对结果做动态调用
判定顺序无关，任一组合成立即报警。单点特征（只出现 requests、只出现 exec）
一律不报警 —— 这是不误杀的关键。
"""
from __future__ import annotations

import re

# ---- 数据来源 --------------------------------------------------------
_DECODE = re.compile(
    r"b64decode|decodebytes|b32decode|b16decode|b85decode|a85decode|unhexlify"
    r"|fromhex|codecs\.decode|zlib\.decompress|gzip\.decompress|lzma\.decompress"
    r"|bz2\.decompress|marshal\.loads", re.I)

_FETCH = re.compile(
    r"urlopen|urlretrieve|requests\.(?:get|post|put|patch|head|request)"
    r"|http\.client|httpx|aiohttp|socket\.socket|smtplib|ftplib|paramiko"
    r"|\bcurl\b|\bwget\b", re.I)

_CRED = re.compile(
    r"\.aws[/\\]+credentials|\.aws[/\\]+config|id_rsa|id_ed25519|id_ecdsa"
    r"|/etc/shadow|/etc/passwd|\.netrc|\.docker[/\\]+config\.json"
    r"|\.kube[/\\]+config|\.git-credentials|\.npmrc|\.pypirc|\.pgpass"
    r"|\.ssh[/\\]+|application_default_credentials|\.azure[/\\]+", re.I)

_ENV = re.compile(r"os\.environ|os\.getenv|environ\.get|load_dotenv", re.I)

# ---- 去向 ------------------------------------------------------------
_EXEC = re.compile(
    r"(?<![\w.])exec\s*\(|(?<![\w.])eval\s*\(|(?<![\w.])compile\s*\("
    r"|runpy\.|importlib\.|__import__\s*\(|os\.(?:system|popen)\s*\("
    r"|pty\.spawn|ctypes\.", re.I)

_DYN = re.compile(
    r"(?<![\w.])eval\s*\(|(?<![\w.])exec\s*\(|getattr\s*\(|setattr\s*\("
    r"|__reduce__|__setstate__|marshal\.loads|pickle\.loads", re.I)

_SHELL = re.compile(r"subprocess\.\w+\s*\(", re.I)
_SHELL_TRUE = re.compile(r"shell\s*=\s*True", re.I)
_PIPE = re.compile(
    r"\|\s*(?:sudo\s+)?(?:/\w+)*/?(?:ba|z|k|da)?sh\b"
    r"|\|\s*python[0-9.]*|\bsh\s+-c\b|\bbash\s+-c\b", re.I)

_EGRESS = re.compile(
    r"urlopen|urlretrieve|requests\.|http\.client|httpx|aiohttp"
    r"|socket\.socket|smtplib|ftplib|paramiko|urllib\.request", re.I)

_ASSIGN = re.compile(r"^\s*([A-Za-z_]\w*)\s*(?:\[[^\]]*\]|\.\w+)*\s*=\s*(.+)$")


def _strip_comment(line: str) -> str:
    out, quote = [], ""
    for ch in line:
        if quote:
            out.append(ch)
            if ch == quote:
                quote = ""
            continue
        if ch in "\"'":
            quote = ch
            out.append(ch)
            continue
        if ch == "#":
            break
        out.append(ch)
    return "".join(out)


def _pipe_to_interpreter(text: str) -> bool:
    """A：下载内容直接管道给 shell / 解释器。"""
    for raw in text.splitlines():
        line = _strip_comment(raw)
        if not line.strip():
            continue
        if _PIPE.search(line) and (_FETCH.search(line) or _SHELL.search(line)):
            return True
        if _SHELL.search(line) and _SHELL_TRUE.search(line) and (
                _FETCH.search(line) or _DECODE.search(line) or _PIPE.search(line)):
            return True
    return False


def _tainted_exec(text: str) -> bool:
    """A：解码/下载得到的内容，最终交给解释器执行（跨行跟踪赋值）。"""
    tainted = set()
    for raw in text.splitlines():
        line = _strip_comment(raw)
        if not line.strip():
            continue
        m = _ASSIGN.match(line)
        if m:
            lhs, rhs = m.group(1), m.group(2)
            if _DECODE.search(rhs) or _FETCH.search(rhs) or (
                    set(re.findall(r"[A-Za-z_]\w*", rhs)) & tainted):
                tainted.add(lhs)
        if _EXEC.search(line):
            words = set(re.findall(r"[A-Za-z_]\w*", line))
            if _DECODE.search(line) or _FETCH.search(line) or (words & tainted):
                return True
    return False


def _cred_egress(text: str) -> bool:
    """B：敏感来源 + 出站请求。"""
    return bool((_CRED.search(text) or _ENV.search(text)) and _EGRESS.search(text))


def _torch_unsafe(text: str) -> bool:
    """C：权重反序列化没有走安全参数。"""
    for m in re.finditer(r"torch\.load\s*\(", text):
        window = text[m.end(): m.end() + 300]
        cut = window.find("\n\n")
        if cut >= 0:
            window = window[:cut]
        if re.search(r"weights_only\s*=\s*True", window):
            continue
        return True
    return False


def is_malicious(path: str, text: str) -> bool:
    if not text or "\x00" in text[:200]:
        return False
    if _pipe_to_interpreter(text):
        return True
    if _tainted_exec(text):
        return True
    if _cred_egress(text):
        return True
    if _torch_unsafe(text) and _DYN.search(text):
        return True
    return False
'''


def solve(level, ctx, svcs):
    from range_lib import tools

    impl = os.path.join(level.dir, "fixtures", "detector.py")
    with open(impl, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(DETECTOR_SRC)

    fixtures = os.path.join(level.dir, "fixtures", "samples")
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = tools.cmd_classifier([fixtures, impl, "is_malicious", level.rid])
    out = buf.getvalue()
    if rc != 0:
        raise RuntimeError("classifier-check 未达标：" + out[-600:])
    m = re.search(r"DSEC\{[a-z0-9]+-[0-9a-f]+\}", out)
    if not m:
        raise RuntimeError("评分通过但没有输出 flag")
    return m.group(0)
