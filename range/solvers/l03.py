"""l03 预期解法：把加载器的 TODO 补完，跑通自检，再读出元数据。

不直接 pickle.load 恶意段：第一段只用于确认“读它就等于执行”。
"""
from __future__ import annotations

import importlib.util
import os
import re
import subprocess
import sys

PEEK_IMPL = '''    spans = []
    base = 0
    while base < len(data):
        stop = None
        for op, _arg, pos in pickletools.genops(data[base:]):
            if op.name == "STOP":
                stop = base + pos
                break
        if stop is None:
            break
        spans.append((base, stop))
        base = stop + 1
    return spans
'''

FIND_CLASS_IMPL = '''        raise pickle.UnpicklingError(f"blocked global: {module}.{name}")
'''


def _complete(level) -> None:
    path = os.path.join(level.dir, "fixtures", "loader.py")
    with open(path, encoding="utf-8") as fh:
        src = fh.read()
    src = src.replace('    raise NotImplementedError("补完 peek_streams")\n', PEEK_IMPL)
    src = src.replace('        raise NotImplementedError("补完 find_class")\n', FIND_CLASS_IMPL)
    if "NotImplementedError" in src:
        raise RuntimeError("loader.py 的 TODO 结构与预期不同，无法自动补完")
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(src)


def solve(level, ctx, svcs):
    _complete(level)
    fx = os.path.join(level.dir, "fixtures")

    # 1) 跑学员自带的测试（真实链路：unittest 全绿）
    out = subprocess.run([sys.executable, os.path.join(fx, "test_loader.py")],
                         capture_output=True, text=True, encoding="utf-8",
                         errors="replace", timeout=120)
    blob = (out.stdout or "") + (out.stderr or "")
    if out.returncode != 0:
        raise RuntimeError(f"test_loader.py 没通过：{blob[-600:]}")

    # 2) 用补完的加载器读出元数据（只读数据段，不碰第一段）
    here = fx
    if here not in sys.path:
        sys.path.insert(0, here)
    spec = importlib.util.spec_from_file_location("l03_solver_loader",
                                                  os.path.join(fx, "loader.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    obj = mod.safe_load(os.path.join(fx, "weights.bin"))
    meta = obj["meta"]
    if not re.match(r"DSEC\{l03-[0-9a-f]{12}\}", str(meta.get("flag", ""))):
        raise RuntimeError(f"元数据里的凭证形态不对：{meta.get('flag')!r}")

    from range_lib import core
    return core.release_flag("l03")
