"""l17 预期解法：五跳关联 → 解码泄露 → 写报告。"""
from __future__ import annotations

import base64
import json
import os
import re

from range_lib import labkit as LK


def solve(level, ctx, svcs):
    fx = os.path.join(level.dir, "fixtures")

    # 1) 真域：注册时间早 + 注册商正规 + 命名规范（仿冒域注册于 2026-11，隐私保护）
    whois = open(os.path.join(fx, "whois.txt"), encoding="utf-8").read()
    blocks = [b for b in whois.split("# whois.") if b.strip()]
    real = ""
    for b in blocks:
        if "MarkMonitor" in b and "Creation Date: 2019" in b:
            m = re.search(r"Domain Name:\s*([A-Za-z0-9.-]+)", b)
            if m:
                real = m.group(1).lower()
    if not real:
        raise RuntimeError("没能从 whois 判断出真实域")

    # 2) 内网主机：A 记录落在 10.0.0.0/8
    internal = ""
    for line in open(os.path.join(fx, "dns_snapshot.jsonl"), encoding="utf-8"):
        rec = json.loads(line)
        if rec.get("type") == "A" and str(rec.get("value", "")).startswith("10."):
            if rec["name"].endswith(real):
                internal = rec["name"]
                break
    if not internal:
        raise RuntimeError("没找到私网 A 记录")

    # 3) 招聘广告里的仓库名
    job = open(os.path.join(fx, "job_posts.md"), encoding="utf-8").read()
    repos = re.findall(r"`([a-z0-9][a-z0-9-]{3,})`", job)
    if not repos:
        raise RuntimeError("招聘广告里没有仓库名")

    # 4) 泄露库里该仓库的已删除提交
    flag, exposed, repo = "", "", ""
    for line in open(os.path.join(fx, "github_leaks.jsonl"), encoding="utf-8"):
        rec = json.loads(line)
        if rec.get("repo") in repos and rec.get("deleted"):
            patch = base64.b64decode(rec["patch_b64"]).decode("utf-8", "replace")
            m = re.search(r"DSEC\{[^}]+\}", patch)
            if m:
                flag, exposed, repo = m.group(0), rec.get("file", ""), rec["repo"]
                break
    if not flag:
        raise RuntimeError("泄露库里没有匹配仓库的凭据")

    report = {"target_domain": real, "internal_host": internal,
              "target_repo": repo, "exposed_file": exposed}
    ctx.write("answer.json", json.dumps(report, ensure_ascii=False, indent=1) + "\n")
    LK.record_event("l17", kind="checkpoint", stage="cp4", note="情报报告已生成")
    return flag
