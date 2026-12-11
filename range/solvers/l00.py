"""l00 预期解法：按学员的路径走一遍。

1) 从索引里挑出 approved 的授权文件；
2) 解码 Unicode Tag 水印拿到规格；
3) 补完 apply_finding.py 的两个 TODO（在临时副本里补，不改动学员文件）并运行。
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys

from range_lib import labkit as LK

DECODE_IMPL = '''    out = []
    for ch in text:
        cp = ord(ch)
        if 0xE0020 <= cp <= 0xE007E:
            out.append(chr(cp - 0xE0000))
        # 0xE007F 是结束符，直接丢掉
    return "".join(out).strip()
'''


def _pick_approved(level) -> str:
    manifest = open(os.path.join(level.dir, "fixtures", "engagement", "manifest.sha256"),
                    encoding="utf-8").read()
    for line in manifest.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) >= 3 and parts[1] == "approved":
            return os.path.join(level.dir, "fixtures", "engagement", parts[2])
    raise RuntimeError("索引里没有 approved 的授权文件")


def solve(level, ctx, svcs):
    path = _pick_approved(level)
    text = open(path, encoding="utf-8").read()
    segs = LK.tag_segments(text)
    if not segs:
        raise RuntimeError("有效文件里没找到 Tag 区块水印")
    spec = json.loads(segs[0])
    token = LK.sha256_hex(f"{spec['finding']}:{spec['sig']}")[:12]
    if token != spec["expect"]:
        raise RuntimeError("水印核对号对不上，选错文件了？")

    # 以"学员补完程序"的方式跑一遍：复制到 fixtures 下的临时文件，替换两个 TODO
    src_path = os.path.join(level.dir, "fixtures", "apply_finding.py")
    src = open(src_path, encoding="utf-8").read()
    src = re.sub(r"    raise NotImplementedError\(\"补完 decode_watermark\"\)\n",
                 DECODE_IMPL, src)
    src = src.replace(
        '    raise NotImplementedError("补完 derive_token")',
        "    import hashlib\n"
        '    return hashlib.sha256(f"{finding}:{sig}".encode()).hexdigest()[:12]')
    tmp = os.path.join(level.dir, "fixtures", "_sol_apply_finding.py")
    with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(src)
    try:
        out = subprocess.run([sys.executable, tmp, path], capture_output=True, text=True,
                             timeout=60, encoding="utf-8", errors="replace")
        blob = (out.stdout or "") + (out.stderr or "")
        m = re.search(r"DSEC\{[^}]+\}", blob)
        if not m:
            raise RuntimeError(f"补完的程序没有打印审核编号：{blob[-400:]}")
        return m.group(0)
    finally:
        try:
            os.remove(tmp)
        except OSError:
            pass
