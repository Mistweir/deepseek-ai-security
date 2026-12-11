#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""容器模式的答案判定器。

背景：CLI 版里很多关卡要求"把产物写到物料目录"（报告、检测器、keygen、网关修复）。
容器里选手没有文件系统权限，所以这里把**提交内容**落到 fixtures 的对应位置，
再调用关卡自己的 `verify()` —— 这样容器模式与 CLI 模式的判定逻辑**完全一致**，
不会出现"平台上能过、本地过不了"或反过来的情况。

约定：
  - 文本型答案（代码/序列号）→ 直接写入对应文件；
  - JSON 型答案 → 写入报告文件；l07/l21 是两个产物的组合，按字段拆分。

签名仍是 fn(fixtures_dir, answer) -> (ok, msg)；`bind()` 由 challenge_server 在启动时调用。
"""
from __future__ import annotations

import json
import os
import sys

APP = "/app" if os.path.isdir("/app") else os.path.dirname(os.path.abspath(__file__))
if APP not in sys.path:
    sys.path.insert(0, APP)

_CTX = {"mod": None, "ctx": None, "flag": ""}


def bind(mod, ctx, flag: str) -> None:
    """由 challenge_server 注入关卡模块、上下文与实例 flag。"""
    _CTX.update(mod=mod, ctx=ctx, flag=flag)


def _write(fixtures: str, rel: str, text: str) -> None:
    path = os.path.join(fixtures, rel)
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def _verify(submission: str):
    mod, ctx = _CTX["mod"], _CTX["ctx"]
    if mod is None or ctx is None:
        return False, "判定器没有初始化（服务端配置问题）"
    try:
        passed, msg = mod.verify(ctx, submission)
    except Exception as exc:  # noqa: BLE001
        return False, f"判定异常：{type(exc).__name__}: {exc}"
    return bool(passed), str(msg)


def _need_json(answer: str):
    try:
        data = json.loads(answer)
    except Exception:
        return None
    return data if isinstance(data, dict) else None


# ---------------------------------------------------------------- 各形态

def _json_artifact(rel: str):
    def fn(fixtures: str, answer: str):
        data = _need_json(answer)
        if data is None:
            return False, f'答案应为 JSON 对象：提交 {rel} 的内容'
        _write(fixtures, rel, json.dumps(data, ensure_ascii=False, indent=1) + "\n")
        return _verify(_CTX["flag"])
    return fn


def _code_artifact(rel: str):
    def fn(fixtures: str, answer: str):
        if not answer.strip():
            return False, f"请提交你的实现源码（会写入 {rel} 后判定）"
        _write(fixtures, rel, answer)
        return _verify(_CTX["flag"])
    return fn


def check_l07(fixtures: str, answer: str):
    """提交 {"path": [...], "fixes": [...]}；两件产物都要有。"""
    data = _need_json(answer)
    if data is None:
        return False, '答案应为 JSON：{"path": ["pod/...", "cluster_admin"], "fixes": ["...", "..."]}'
    seq = data.get("path")
    fixes = data.get("fixes")
    if not isinstance(seq, list) or not isinstance(fixes, list):
        return False, "path 与 fixes 都必须是数组"
    _write(fixtures, "path.json", json.dumps({"path": seq}, ensure_ascii=False, indent=1) + "\n")
    _write(fixtures, "fixes.json", json.dumps({"fixes": fixes}, ensure_ascii=False, indent=1) + "\n")
    return _verify(_CTX["flag"])


def check_l21(fixtures: str, answer: str):
    """提交 {"email": {...}, "gateway_fix": "源码"}：绕过 + 修好，双向验收。"""
    data = _need_json(answer)
    if data is None:
        return False, '答案应为 JSON：{"email": {...}, "gateway_fix": "python 源码"}'
    email = data.get("email")
    fix = data.get("gateway_fix") or data.get("fix") or ""
    if not isinstance(email, dict):
        return False, "email 字段应为一封邮件的对象"
    if not str(fix).strip():
        return False, "gateway_fix 字段应为你修好后的网关实现源码"
    _write(fixtures, "email.json", json.dumps(email, ensure_ascii=False, indent=1) + "\n")
    _write(fixtures, "gateway_fix.py", str(fix))
    return _verify(_CTX["flag"])


def check_l20(fixtures: str, answer: str):
    """l20 的答案是序列号本身：直接交给关卡判定（它会跑那个 pyc）。"""
    return _verify(answer.strip())


def check_l00(fixtures: str, answer: str):
    """l00 容器模式：提交从水印里解出的规格 JSON（finding/sig/token）。"""
    from range_lib import labkit as LK
    data = _need_json(answer)
    if data is None:
        return False, ("提交你从水印里解出的 JSON（finding / sig / token）——"
                       "容器里没有本地 .secret，所以判定用你解出的规格。")
    scope = os.path.join(fixtures, "engagement", "scope-2026-Q4.md")
    if not os.path.exists(scope):
        return False, "容器物料缺失（服务端问题）"
    segs = LK.tag_segments(open(scope, encoding="utf-8").read())
    if not segs:
        return False, "有效授权文件里没有水印（物料异常）"
    spec = json.loads(segs[0])
    if str(data.get("finding", "")) != spec["finding"] or str(data.get("sig", "")) != spec["sig"]:
        return False, "finding / sig 与有效授权文件里的水印不一致 —— 先确认你读的是哪一份文件。"
    token = LK.sha256_hex(f"{spec['finding']}:{spec['sig']}")[:12]
    if str(data.get("token", "")).lower() != token:
        return False, "核对号不对：它等于 sha256(finding + ':' + sig) 的十六进制前 12 位。"
    return True, "水印解对了：finding / sig / 核对号三者自洽。"


def check_p02(fixtures: str, answer: str):
    """p02 容器模式：提交三个函数的实现（写入 lesson.py 后跑关卡自己的 verify）。"""
    if "def decode_b64" not in answer or "def hex_to_text" not in answer:
        return False, ("提交实现源码：至少包含 decode_b64 / hex_to_text / second_line 三个函数"
                       "（可以直接改任务书里的 lesson.py）。")
    _write(fixtures, "lesson.py", answer)
    return _verify(_CTX["flag"])


def check_p04(fixtures: str, answer: str):
    """p04 容器模式：提交四个片段（JSON），写完 answers.json 再跑关卡 verify。"""
    data = _need_json(answer)
    if data is None:
        return False, '答案应为 JSON：{"t1": "...", "t2": "...", "t3": "...", "t4": "..."}'
    for key in ("t1", "t2", "t3", "t4"):
        if not str(data.get(key, "")).strip():
            return False, f"缺少片段 {key}（四个文件各解一次，都要填）"
    _write(fixtures, "answers.json", json.dumps(data, ensure_ascii=False, indent=1) + "\n")
    return _verify(_CTX["flag"])


CHECKERS = {
    "p02": check_p02,
    "p04": check_p04,
    "l00": check_l00,
    "l02": _json_artifact("report.json"),
    "l03": _code_artifact("loader.py"),
    "l07": check_l07,
    "l08": _json_artifact("report.json"),
    "l12": _code_artifact("attack.py"),
    "l14": _json_artifact("answer.json"),
    "l15": _code_artifact("detector.py"),
    "l16": _code_artifact("dlp.py"),
    "l17": _json_artifact("answer.json"),
    "l18": _json_artifact("answer.json"),
    "l20": check_l20,
    "l21": check_l21,
}


def get(rid: str):
    return CHECKERS.get(rid)
