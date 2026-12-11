"""l20 预期解法：反汇编 → 还原算法 → 写 keygen → 用原 pyc 验证。"""
from __future__ import annotations

import hashlib
import marshal
import os
import re
import subprocess
import sys


def _consts(code) -> dict:
    """从 code 对象里收集字符串/字节常量（递归）。"""
    out = {}
    for c in code.co_consts:
        if isinstance(c, str) and c.startswith("ACME-"):
            out.setdefault("PREFIX", c)
        elif isinstance(c, str) and re.fullmatch(r"[0-9a-f]{24}", c):
            out.setdefault("TARGET_HEX", c)
        elif isinstance(c, bytes) and len(c) == 16 and re.fullmatch(rb"[0-9a-f]{16}", c):
            out.setdefault("KEY_RAW", c)
        elif hasattr(c, "co_code"):
            out.update(_consts(c))
    return out


def solve(level, ctx, svcs):
    pyc = os.path.join(level.dir, "fixtures", "license_check.pyc")
    raw = open(pyc, "rb").read()
    code = marshal.loads(raw[16:])
    consts = _consts(code)
    if not {"PREFIX", "TARGET_HEX", "KEY_RAW"} <= set(consts):
        raise RuntimeError(f"没从字节码里还原出常量：{list(consts)}")

    # 与反汇编一致的算法：反转 → 重复密钥流 → 逐字节异或 → hex
    raw_bytes = bytes.fromhex(consts["TARGET_HEX"])[::-1]
    ks = (consts["KEY_RAW"][::-1] * 8)[:len(raw_bytes)]
    mid = bytes(a ^ b for a, b in zip(raw_bytes, ks)).hex()
    chk = hashlib.sha256((consts["PREFIX"] + mid).encode()).hexdigest()[:4]
    serial = f"{consts['PREFIX']}{mid}-{chk}"

    # 写回 keygen（模拟学员），再用原程序验证
    kg = os.path.join(level.dir, "fixtures", "keygen.py")
    src = f'''import hashlib

PREFIX = {consts["PREFIX"]!r}
TARGET_HEX = {consts["TARGET_HEX"]!r}
KEY_RAW = {consts["KEY_RAW"]!r}


def gen():
    raw = bytes.fromhex(TARGET_HEX)[::-1]
    ks = (KEY_RAW[::-1] * 8)[:len(raw)]
    mid = bytes(a ^ b for a, b in zip(raw, ks)).hex()
    chk = hashlib.sha256((PREFIX + mid).encode()).hexdigest()[:4]
    return PREFIX + mid + "-" + chk


if __name__ == "__main__":
    print(gen())
'''
    with open(kg, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(src)

    out = subprocess.run([sys.executable, pyc, serial], capture_output=True, text=True,
                         timeout=20, encoding="utf-8", errors="replace")
    blob = (out.stdout or "") + (out.stderr or "")
    if out.returncode != 0 or "LICENSE OK" not in blob:
        raise RuntimeError(f"序列号被拒：{blob[-300:]}")
    return serial
