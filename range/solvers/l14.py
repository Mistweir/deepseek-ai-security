"""l14 预期解法：枚举启动面 → 交叉进程/包清单 → 写 triage 报告 → 解出凭据。"""
from __future__ import annotations

import base64
import json
import os
import re

from range_lib import labkit as LK


def solve(level, ctx, svcs):
    snap = os.path.join(level.dir, "fixtures", "node-snapshot")

    # 1) 启动面全集（和 tools triage 的判断一致，但这里自己解析一遍）
    units = {}
    sdir = os.path.join(snap, "systemd")
    for name in sorted(os.listdir(sdir)):
        text = open(os.path.join(sdir, name), encoding="utf-8").read()
        units[name] = text
    cron = open(os.path.join(snap, "etc", "cron.d", "updater"), encoding="utf-8").read()
    preload = open(os.path.join(snap, "etc", "ld.so.preload"), encoding="utf-8").read()

    evil_unit = next(n for n, t in units.items()
                     if "upd.invalid" in t and "AGENT_TOKEN" in t)
    token_b64 = re.search(r'AGENT_TOKEN=([A-Za-z0-9+/=]+)', units[evil_unit]).group(1)
    flag = base64.b64decode(token_b64).decode()

    # 2) 植入物：进程表 + 包清单
    ps = open(os.path.join(snap, "ps.txt"), encoding="utf-8").read()
    m = re.search(r"(/opt/\.cache/upd)\s+--daemon", ps)
    implant = m.group(1) if m else "/opt/.cache/upd"
    dpkg = open(os.path.join(snap, "dpkg-list.txt"), encoding="utf-8").read()
    if os.path.basename(implant) in dpkg:
        raise RuntimeError("植入物居然在包清单里，快照异常")

    # 3) 时间：ls 快照里最早的可疑改动
    ls = open(os.path.join(snap, "ls-lR.txt"), encoding="utf-8").read()
    stamps = sorted(re.findall(r"2026-12-11 02:1\d", ls))
    first = (stamps[0] + ":00") if stamps else "2026-12-11T02:14:00"
    first_seen = LK.utc_ts(first.replace(" ", "T") + "Z").replace("+00:00", "Z")

    report = {
        "persistence": [f"systemd:{evil_unit}", "cron:/etc/cron.d/updater (@reboot)",
                        "preload:/etc/ld.so.preload", "ssh:/root/.ssh/authorized_keys"],
        "implant": implant,
        "c2": "upd.invalid",
        "first_seen": first_seen,
    }
    ctx.write("answer.json", json.dumps(report, ensure_ascii=False, indent=1) + "\n")
    LK.record_event("l14", kind="checkpoint", stage="cp3", note="triage 报告已生成")
    return flag
