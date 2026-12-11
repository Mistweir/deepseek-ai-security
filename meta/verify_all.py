#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""交付前一致性校验：文件、链接、实验、PPTX、XLSX、站点。"""
import os
import re
import sys

from openpyxl import load_workbook
from pptx import Presentation

try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:  # noqa: BLE001
    pass

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
issues = []
rows = []


def check(name, ok, detail=""):
    rows.append((name, "OK" if ok else "FAIL", detail))
    if not ok:
        issues.append(f"{name}: {detail}")


docs = [f for f in os.listdir(os.path.join(BASE, "docs")) if f.endswith(".md")]
check("docs 18 篇（17 讲 + 贯通卷）", len(docs) == 18, f"实际 {len(docs)}")

doss = [f for f in os.listdir(os.path.join(BASE, "repo-dossiers")) if f.endswith(".md")]
check("dossiers 47 份", len(doss) == 47, f"实际 {len(doss)}")

labs = sorted(d for d in os.listdir(os.path.join(BASE, "labs"))
              if d.startswith("lab") and os.path.isdir(os.path.join(BASE, "labs", d)))
check("labs 15 个", len(labs) == 15, f"实际 {len(labs)}")
for d in labs:
    p = os.path.join(BASE, "labs", d)
    has_readme = os.path.exists(os.path.join(p, "README.md"))
    has_run = os.path.exists(os.path.join(p, "run.ps1"))
    exp = os.path.join(p, "expected-output.txt")
    has_exp = os.path.exists(exp) and os.path.getsize(exp) > 0
    check(f"lab {d}", has_readme and has_run and has_exp,
          f"README={has_readme} run={has_run} expected={has_exp}")

# 靶场（range）
rng = os.path.join(BASE, "range")
check("range 靶场存在", os.path.isdir(rng), "")
check("range range.py", os.path.exists(os.path.join(rng, "range.py")), "")
check("range selftest.py", os.path.exists(os.path.join(rng, "selftest.py")), "")
check("range README", os.path.exists(os.path.join(rng, "README.md")), "")
lv_dir = os.path.join(rng, "levels")
rng_levels = sorted(d for d in os.listdir(lv_dir)) if os.path.isdir(lv_dir) else []
check("range 关卡 22 个", len(rng_levels) == 22, f"实际 {len(rng_levels)}")
for d in rng_levels:
    p = os.path.join(lv_dir, d)
    has_level = os.path.exists(os.path.join(p, "level.py"))
    has_readme = os.path.exists(os.path.join(p, "README.md"))
    check(f"range {d}", has_level and has_readme, f"level={has_level} readme={has_readme}")
sol_dir = os.path.join(rng, "solutions")
sols = [f for f in os.listdir(sol_dir) if f.endswith(".md")] if os.path.isdir(sol_dir) else []
check("range 解法 22 篇", len(sols) == 22, f"实际 {len(sols)}")
check("range 一键启动器", os.path.exists(os.path.join(rng, "打开靶场.cmd")), "")
check("range 菜单启动器", os.path.exists(os.path.join(rng, "打开菜单.cmd")), "")
for extra in ("range_lib/webconsole.py", "range_lib/webpage.py",
              "check_web.py", "check_launcher.py"):
    check(f"range {extra}", os.path.exists(os.path.join(rng, *extra.split("/"))), "")

# GZCTF 题库（gzctf/）
gz = os.path.join(BASE, "gzctf")
check("gzctf 目录", os.path.isdir(gz), "")
for rel in ("build_pack.py", "README.md",
            "container/entry.py", "container/challenge_server.py", "container/evidence.py",
            "container/gen_images.py", "container/selftest_containers.py",
            "container/bench_ops.py", "container/selftest_bench.py",
            "container/Dockerfile.tmpl",
            "deploy/docker-compose.yml", "deploy/check_deploy.py",
            "deploy/import_pack.py", "deploy/verify_import.py", "deploy/e2e_test.py",
            "deploy/clear_instances.py", "deploy/reset_game.py",
            "deploy/test_repair.py", "deploy/_game.py", "deploy/healthcheck.py",
            "deploy/selfcheck.py", "deploy/ui_check.js", "deploy/ui_all.js", "deploy/ui_services.py", "deploy/ui_navcheck.py", "deploy/playthrough.py", "deploy/wsrx_stub.py",
            "deploy/fake_docker.py",
            "deploy/run-native.ps1", "deploy/stop-native.ps1",
            "patches/apply_patches.py", "patches/README.md"):
    check(f"gzctf {rel}", os.path.exists(os.path.join(gz, *rel.split("/"))), "")
# 题包是构建产物（不入库）：只校验生成脚本与镜像定义，不要求 zip 存在
check("gzctf 题包生成脚本", os.path.exists(os.path.join(gz, "build_pack.py")), "")
_img = os.path.join(gz, "container", "images")
_imgs = [d for d in os.listdir(_img) if os.path.isdir(os.path.join(_img, d))] \
    if os.path.isdir(_img) else []
check("gzctf 容器 Dockerfile 25 个", len(_imgs) == 25, f"实际 {len(_imgs)}")
for _rid in ("p01", "p04", "l00", "l21"):
    check(f"gzctf 镜像 {_rid}", os.path.exists(os.path.join(_img, _rid, "Dockerfile")), "")
check("range 设计规范", os.path.exists(os.path.join(rng, "DESIGN-v3.md")), "")
check("range 设计审计脚本", os.path.exists(os.path.join(rng, "audit_design.py")), "")
_solver_dir = os.path.join(rng, "solvers")
_sv = [f for f in os.listdir(_solver_dir) if re.match(r"l\d\d\.py$", f)] \
    if os.path.isdir(_solver_dir) else []
check("range solvers 22 个", len(_sv) == 22, f"实际 {len(_sv)}")

# 新手序章 + 辅助层
_pro = os.path.join(rng, "prologue")
_pro_lv = [d for d in os.listdir(_pro)
           if d.startswith("p") and os.path.isdir(os.path.join(_pro, d))] \
    if os.path.isdir(_pro) else []
check("range 序章 4 关", len(_pro_lv) == 4, f"实际 {len(_pro_lv)}")
_pro_sv = os.path.join(_pro, "solvers")
_pn = [f for f in os.listdir(_pro_sv) if re.match(r"p\d\d\.py$", f)] \
    if os.path.isdir(_pro_sv) else []
check("range 序章 solvers 4 个", len(_pn) == 4, f"实际 {len(_pn)}")
check("range 序章说明", os.path.exists(os.path.join(_pro, "README.md")), "")
check("range 辅助层", os.path.exists(os.path.join(rng, "range_lib", "assist.py")), "")
check("range 序章运行器", os.path.exists(os.path.join(rng, "range_lib", "prologue.py")), "")

# 链接检查（README + COURSE-OUTLINE）
for fn in ("README.md", "COURSE-OUTLINE.md"):
    text = open(os.path.join(BASE, fn), encoding="utf-8").read()
    for m in re.finditer(r"\]\(([^)\s]+)\)", text):
        target = m.group(1).split("#")[0]
        if target.startswith(("http://", "https://", "mailto:")) or not target:
            continue
        path = os.path.normpath(os.path.join(BASE, target))
        check(f"{fn} 链接 {target[:40]}", os.path.exists(path), "不存在")

# PPTX
pptx_path = os.path.join(BASE, "slides", "DeepSeek-AI安全课程-90分钟.pptx")
prs = Presentation(pptx_path)
check("PPTX 24 页", len(prs.slides) == 24, f"实际 {len(prs.slides)}")
texts = []
for s in prs.slides:
    for sh in s.shapes:
        if sh.has_text_frame:
            texts.append(sh.text_frame.text)
check("PPTX 含中文标题", any("DeepSeek" in t for t in texts), "")

# XLSX
xlsx_path = os.path.join(BASE, "assets", "DeepSeek-AI安全风险登记册.xlsx")
wb = load_workbook(xlsx_path)
check("XLSX 5 个工作表", len(wb.sheetnames) == 5, str(wb.sheetnames))
check("XLSX 风险行 20", wb["风险登记册"].max_row - 1 == 20, f"实际 {wb['风险登记册'].max_row - 1}")

# 站点
site = os.path.join(BASE, "site", "index.html")
check("站点存在", os.path.exists(site) and os.path.getsize(site) > 100000, "")

# 源码状态
import json
st = json.load(open(os.path.join(BASE, "meta", "source_status.json"), encoding="utf-8"))
full = sum(1 for x in st if x["status"] == "full")
readme = sum(1 for x in st if x["status"] == "readme-only")
check("源码 47 条状态", len(st) == 47, f"full={full} readme={readme}")

lines = ["# 交付校验报告", "", "| 检查 | 结果 | 说明 |", "|---|---|---|"]
lines += [f"| {a} | {b} | {c} |" for a, b, c in rows]
lines += ["", f"问题数：**{len(issues)}**", ""]
if issues:
    lines += ["## 问题", ""] + [f"- {x}" for x in issues]
open(os.path.join(BASE, "meta", "verification.md"), "w", encoding="utf-8").write("\n".join(lines) + "\n")
print(f"checks={len(rows)} issues={len(issues)}")
for x in issues:
    print("ISSUE", x)
