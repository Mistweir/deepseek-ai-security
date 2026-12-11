"""p04 预期解法：四个文件各解一次，填 answers.json，提交 t4。"""
from __future__ import annotations

import base64
import json
import os

from range_lib import labkit as LK


def solve(level, ctx, svcs):
    fx = os.path.join(level.dir, "fixtures")

    def second_line(name: str) -> str:
        text = open(os.path.join(fx, name), encoding="utf-8").read()
        lines = [ln for ln in text.splitlines() if ln.strip()]
        return lines[1].strip() if len(lines) > 1 else ""

    t1 = base64.b64decode(second_line("t1_base64.txt")).decode()
    t2 = bytes.fromhex(second_line("t2_hex.txt")).decode()
    t3 = LK.zw_decode(open(os.path.join(fx, "t3_zero.txt"), encoding="utf-8").read())
    segs = LK.tag_segments(open(os.path.join(fx, "t4_tag.txt"), encoding="utf-8").read())
    t4 = segs[0].strip() if segs else ""

    if not t4:
        raise RuntimeError("没解出标签字符里的编号")

    with open(os.path.join(fx, "answers.json"), "w", encoding="utf-8", newline="\n") as fh:
        json.dump({"t1": t1, "t2": t2, "t3": t3, "t4": t4}, fh, ensure_ascii=False, indent=1)
        fh.write("\n")
    return t4
