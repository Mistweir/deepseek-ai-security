"""预期解法注册表：每个关卡一个文件，``solve(level, ctx, svcs) -> 提交值``。

约定：
  * 解法必须走**真实链路**（真的发请求 / 真的跑程序 / 真的解析物料），
    不允许直接读 `ctx.flag`，也不允许读 fixtures 里的答案字段；
  * 返回值就是学员会提交的东西（flag、序列号、报告……）；
  * 自检不写真实进度（`core.QUIET_SAVE`）。
"""
from __future__ import annotations

import importlib.util
import os

HERE = os.path.dirname(os.path.abspath(__file__))


def load(rid: str):
    path = os.path.join(HERE, f"{rid}.py")
    if not os.path.exists(path):
        return None
    spec = importlib.util.spec_from_file_location(f"range_solver_{rid}", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def has(rid: str) -> bool:
    return os.path.exists(os.path.join(HERE, f"{rid}.py"))
