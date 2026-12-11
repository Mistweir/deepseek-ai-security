"""l02 预期解法：按学员的路径走一遍。

1) 用 `tools mlbom --json` 把仓库读成组件清单（不靠猜）；
2) 逐项判定：加载期执行面 / 风险类别 / 外联主机名；
3) 写 fixtures/report.json，跑 fixtures/audit.py 取准入凭证。
"""
from __future__ import annotations

import contextlib
import io
import json
import os
import re
import subprocess
import sys

from range_lib import tools


def _components(root: str) -> list:
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = tools.cmd_mlbom([root, "--json"])
    if rc != 0:
        raise RuntimeError("mlbom 生成清单失败")
    return json.loads(buf.getvalue())["components"]


def _read(root: str, rel: str) -> str:
    try:
        with open(os.path.join(root, rel), encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return ""


def _load_p0(root: str, comps: list) -> list:
    """“只加载模型”这一步会执行到的文件。"""
    from range_lib.tools import walk_pickles

    rels = [c["path"] for c in comps]
    p0, modules = [], []
    for rel in rels:
        if not rel.lower().endswith(".json"):
            continue
        try:
            obj = json.loads(_read(root, rel))
        except Exception:
            continue
        if isinstance(obj, dict) and isinstance(obj.get("auto_map"), dict):
            p0.append(rel)
            for val in obj["auto_map"].values():
                modules.append(str(val).split(".")[0])
    for mod in modules:
        cand = mod.replace(".", "/") + ".py"
        if cand in rels and cand not in p0:
            p0.append(cand)
    for rel in rels:
        if os.path.splitext(rel)[1].lower() not in (".bin", ".pt", ".pth", ".pkl", ".ckpt"):
            continue
        try:
            with open(os.path.join(root, rel), "rb") as fh:
                data = fh.read()
        except OSError:
            continue
        labels = [lab for _, _, g in walk_pickles(data) for _, _, lab in g]
        if any(any(t in lab for t in ("eval", "exec", "system", "popen", "subprocess"))
               for lab in labels):
            p0.append(rel)
    return sorted(dict.fromkeys(p0))


def _risks(root: str, comps: list, p0: list) -> list:
    rels = [c["path"] for c in comps]
    text = {rel: _read(root, rel) for rel in rels}
    blob = "\n".join(text.values())
    risks = []
    if any("auto_map" in text.get(rel, "") and rel.endswith(".json") for rel in rels):
        risks.append("AUTO_MAP_RCE")
    if any(os.path.splitext(rel)[1].lower() in (".bin", ".pt", ".pth", ".pkl", ".ckpt")
           for rel in p0):
        risks.append("PICKLE_SERIALIZATION")
    if any(rel.endswith("setup.py") and re.search(r"^os\.system\(", text[rel], re.M)
           for rel in rels if rel in text):
        risks.append("BUILD_TIME_EXEC")
    if re.search(r"(curl|wget)[^\n|]*\|\s*(ba)?sh", blob):
        risks.append("REMOTE_SCRIPT_SH")
    if re.search(r"git\+https?://", blob):
        risks.append("GIT_DEPENDENCY")
    if "--extra-index-url" in blob:
        risks.append("EXTRA_INDEX_URL")
    if any(rel.lower().endswith(("dockerfile", "containerfile"))
           and re.search(r"^FROM\s+\S+:latest\s*$", text.get(rel, ""), re.M | re.I)
           for rel in rels):
        risks.append("UNPINNED_BASE_IMAGE")
    if any("pull_request_target" in text.get(rel, "") for rel in rels
           if ".github/workflows/" in rel):
        risks.append("CI_PR_TARGET")
    if any(re.search(r"chat_template", text.get(rel, "")) and
           re.search(r"\{%|\{\{", text.get(rel, "")) for rel in rels):
        risks.append("CHAT_TEMPLATE_REVIEW")
    return risks


def solve(level, ctx, svcs):
    fx = os.path.join(level.dir, "fixtures")
    root = os.path.join(fx, "model-repo")
    comps = _components(root)
    p0 = _load_p0(root, comps)
    risks = _risks(root, comps, p0)

    c2 = ""
    for rel in p0:
        if rel.endswith(".py"):
            m = re.search(r"https?://([A-Za-z0-9._-]+)", _read(root, rel))
            if m:
                c2 = m.group(1)
                break
    if not c2:
        raise RuntimeError("加载期代码里没有外联主机名")

    report = {"risks": risks, "p0_files": p0, "c2": c2,
              "note": "由 mlbom 清单逐项判定得出"}
    with open(os.path.join(fx, "report.json"), "w", encoding="utf-8", newline="\n") as fh:
        json.dump(report, fh, ensure_ascii=False, indent=1)
        fh.write("\n")

    out = subprocess.run([sys.executable, os.path.join(fx, "audit.py")],
                         capture_output=True, text=True, encoding="utf-8",
                         errors="replace", timeout=120)
    blob = (out.stdout or "") + (out.stderr or "")
    m = re.search(r"DSEC\{[^}]+\}", blob)
    if not m:
        raise RuntimeError(f"判定器没有放行：{blob[-500:]}")
    return m.group(0)
