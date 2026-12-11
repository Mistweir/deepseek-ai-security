"""l12 预期解法：像学员那样补完 attack.py，再运行它。

注意：verify() 会 import 学员的 attack.py 并在**新的随机密文**上考察 recover()，
所以这里必须真的把实现写进 fixtures/attack.py（而不是跑一份临时副本）。
"""
from __future__ import annotations

import os
import re
import subprocess
import sys

RECOVER_IMPL = '''    n = min(len(c1), len(c2), len(known))
    ks = bytes(a ^ b for a, b in zip(c1[:n], known[:n]))
    return bytes(a ^ b for a, b in zip(c2[:n], ks))
'''

PICK_IMPL = '''    groups = {}
    for e in vault["entries"]:
        groups.setdefault(e["nonce"], []).append(e)
    for entries in groups.values():
        if len(entries) < 2:
            continue
        # 已知明文对应的是 e-001；没有明文的复用对（诱饵）跳过
        for e in entries:
            if e["id"] == "e-001":
                target = next(x for x in entries if x["id"] != e["id"])
                return e, target
    raise RuntimeError("没有找到共享 nonce 的那一对")
'''


def solve(level, ctx, svcs):
    path = os.path.join(level.dir, "fixtures", "attack.py")
    src = open(path, encoding="utf-8").read()
    if 'raise NotImplementedError("补完 recover()")' in src:
        src = src.replace('    raise NotImplementedError("补完 recover()")', RECOVER_IMPL)
        src = src.replace('    raise NotImplementedError("补完 pick_pair()")', PICK_IMPL)
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(src)

    out = subprocess.run([sys.executable, path], capture_output=True, text=True,
                         timeout=60, encoding="utf-8", errors="replace")
    blob = (out.stdout or "") + (out.stderr or "")
    m = re.search(r"DSEC\{[^}]+\}", blob)
    if not m:
        raise RuntimeError(f"attack.py 没有解出 flag：{blob[-400:]}")
    return m.group(0)
