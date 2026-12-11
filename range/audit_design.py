"""关卡设计审计：提示不泄题 / 契约完整 / 物料不含明文 flag。

用法：
    python audit_design.py            # 主线 22 关 + 序章 4 关
    python audit_design.py l04 l09    # 只看指定关卡
    python audit_design.py --prologue # 只看序章

主线检查项：
  1. META：teach / tools / steps(>=2) / debrief 四段 / hints 恰好 3 条且带三级前缀；
     新手辅助层：prereq(>=2) / assist(>=2) / track / eta
  2. hints 里不得出现：URL 路径、带扩展名的文件名、常见参数名、flag 值、检查点 id
  3. README（任务书）里不得出现：flag 值、检查点 id
  4. fixtures 里不得能 grep 到明文 flag（除白名单关卡）
  5. 序章另有口径：允许 5 条提示、允许写命令与路径（它就是教学文档），但仍不得泄题
"""
from __future__ import annotations

import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from range_lib import core  # noqa: E402

BAD_HINT = [
    (r"/(?:[A-Za-z][\w.-]*/)+[\w.-]+", "URL 路径"),
    (r"\b[a-z0-9_\-]+\.(?:py|json|ya?ml|txt|md|service|tar|pyc|env|sh|log|jsonl)\b", "文件名"),
    (r"\?[a-z]+=", "查询参数"),
    (r"\b(?:reveal|token|secret|password|admin|jwks|cookie)\b", "敏感标识符"),
    (r"\bcp[0-9]\b", "检查点 id"),
    (r"DSEC\{l\d\d-[0-9a-f]{6,}\}", "flag 值"),
]
BAD_README = [
    (r"DSEC\{l\d\d-[0-9a-f]{6,}\}", "flag 值"),
    (r"\bcp[0-9]\b", "检查点 id"),
]

# 设计上允许物料里出现明文凭证的关卡（并在报告里说明原因）
ALLOW_PLAINTEXT = {
    "l03": "凭据就是权重文件里的元数据；判分要求同时写出能拒绝 GLOBAL 的加载器",
    "l18": "被删的 secret 仍在镜像层里，找到它本身就是任务",
}
# 学员产物（不是关卡发出的答案）：填完自然会包含 flag
ALLOW_FILES = {
    ("p04", "answers.json"),
    ("l00", "finding.json"),
}


def _check_meta(lv, prologue: bool) -> list:
    issues = []
    problems = []
    if not lv.teach:
        problems.append("缺 teach")
    if not lv.tools:
        problems.append("缺 tools")
    for t in lv.tools:
        if "range.py tools" in t:
            problems.append(f"tools 仍指向内置工具：{t}")
    if len(lv.steps) < 2:
        problems.append(f"检查点只有 {len(lv.steps)} 个（应 >=2）")
    for key in ("took", "real", "fix", "next"):
        if not (lv.debrief or {}).get(key):
            problems.append(f"debrief 缺 {key}")
    if prologue:
        if not (3 <= len(lv.hints) <= 5):
            problems.append(f"序章提示 {len(lv.hints)} 条（应 3–5 条）")
        if not lv.eta:
            problems.append("缺 eta（序章要告诉小白大概多久）")
    else:
        if len(lv.hints) != 3:
            problems.append(f"提示 {len(lv.hints)} 条（应恰好 3 条）")
        if len(lv.prereq) < 2:
            problems.append(f"预备知识卡只有 {len(lv.prereq)} 张（应 >=2）")
        if len(lv.assist) < 2:
            problems.append(f"辅助提示只有 {len(lv.assist)} 条（应 >=2）")
        if lv.track not in ("beginner", "advanced"):
            problems.append(f"track 非法：{lv.track!r}")
        if not lv.eta:
            problems.append("缺 eta")
    if problems:
        issues.append("META：" + "；".join(problems))

    for i, hint in enumerate(lv.hints, 1):
        if "range.py tools" in hint:
            issues.append(f"提示 {i} 仍指向内置工具（v4 起不提供工具）")
        if not re.match(r"^(看点|手法|确认)：", hint):
            issues.append(f"提示 {i} 缺分级前缀（看点/手法/确认）")
        if prologue:
            # 序章允许命令与路径（它就是教学文档），但仍不得出现真实 flag
            if re.search(r"DSEC\{[a-z0-9]+-[0-9a-f]{6,}\}", hint):
                issues.append(f"序章提示 {i} 含真实 flag")
            continue
        for pat, why in BAD_HINT:
            m = re.search(pat, hint)
            if m:
                issues.append(f"提示 {i} 含{why}：{m.group(0)!r}")

    readme = os.path.join(lv.dir, "README.md")
    if not os.path.exists(readme):
        issues.append("缺 README.md")
    else:
        text = open(readme, encoding="utf-8").read()
        for pat, why in BAD_README:
            if re.search(pat, text):
                issues.append(f"README 含{why}")
        if "range.py tools" in text:
            issues.append("README 仍指向内置工具（v4 起不提供工具）")
    return issues


def _check_fixtures(lv) -> list:
    fx = os.path.join(lv.dir, "fixtures")
    if not os.path.isdir(fx):
        return []
    flag = core.flag_for(lv.rid)
    leaked = []
    for base, _d, files in os.walk(fx):
        for name in files:
            p = os.path.join(base, name)
            try:
                raw = open(p, "rb").read()
            except OSError:
                continue
            if flag.encode() in raw:
                rel = os.path.relpath(p, fx).replace("\\", "/")
                if (lv.rid, rel) in ALLOW_FILES:
                    continue
                leaked.append(rel)
    if leaked and lv.rid not in ALLOW_PLAINTEXT:
        return ["fixtures 明文含 flag：" + ", ".join(leaked[:4])]
    return []


def main(argv):
    only = [a.lower() for a in argv if not a.startswith("-")]
    pro_only = "--prologue" in argv
    pro = core.prologue_levels() if (pro_only or not only) else []
    main_levels = [] if pro_only else core.discover_levels()
    if only:
        pro = [lv for lv in core.prologue_levels() if lv.rid in only]
        main_levels = [lv for lv in core.discover_levels() if lv.rid in only]
    core.banner("关卡设计审计",
                f"主线 {len(main_levels)} 关 + 序章 {len(pro)} 关｜契约 / 提示不泄题 / 物料不含明文 flag")
    bad = 0
    for lv in main_levels:
        issues = _check_meta(lv, prologue=False) + _check_fixtures(lv)
        if issues:
            bad += 1
            print(core.c(f"  ✗ {lv.rid} {lv.title}", "red", "bold"))
            for it in issues:
                print("      - " + it)
        else:
            print(core.c(f"  ✓ {lv.rid}", "green") + f" {lv.title}")
    if pro:
        print()
        print(core.c("  序章", "bold"))
        for lv in pro:
            issues = _check_meta(lv, prologue=True) + _check_fixtures(lv)
            if issues:
                bad += 1
                print(core.c(f"  ✗ {lv.rid} {lv.title}", "red", "bold"))
                for it in issues:
                    print("      - " + it)
            else:
                print(core.c(f"  ✓ {lv.rid}", "green") + f" {lv.title}")
    print()
    if bad:
        core.warn(f"{bad} 关需要处理")
        return 1
    core.ok("全部通过：契约完整、提示不泄题、物料不含明文 flag")
    return 0


if __name__ == "__main__":
    sys.exit(main([a.lower() for a in sys.argv[1:] if not a.startswith("-")]
                  if "--prologue" not in sys.argv else ["--prologue"]))
