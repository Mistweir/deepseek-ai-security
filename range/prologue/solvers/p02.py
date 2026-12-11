"""p02 预期解法：像学员一样补完三个函数并运行。"""
from __future__ import annotations

import os
import re
import subprocess
import sys

IMPL = {
    '    raise NotImplementedError("补完 decode_b64")':
        "    return base64.b64decode(s).decode()",
    '    raise NotImplementedError("补完 hex_to_text")':
        "    return bytes.fromhex(s).decode()",
    '    raise NotImplementedError("补完 second_line")':
        "    with open(path, encoding=\"utf-8\") as fh:\n"
        "        return fh.read().splitlines()[1]",
}


def solve(level, ctx, svcs):
    path = os.path.join(level.dir, "fixtures", "lesson.py")
    src = open(path, encoding="utf-8").read()
    if 'raise NotImplementedError' in src:
        for old, new in IMPL.items():
            src = src.replace(old, new)
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(src)

    out = subprocess.run([sys.executable, path], capture_output=True, text=True,
                         timeout=60, encoding="utf-8", errors="replace")
    blob = (out.stdout or "") + (out.stderr or "")
    m = re.search(r"DSEC\{[^}]+\}", blob)
    if not m:
        raise RuntimeError(f"lesson.py 自检没有通过：{blob[-500:]}")
    return m.group(0)
