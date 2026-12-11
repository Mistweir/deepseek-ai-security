"""l08 预期解法：按学员的路径走一遍。

1) 读四路 JSONL，用 utc_ts 把时间统一成 UTC 再排序（等价于 tools timeline）；
2) 按 trace_id 分组：同时出现“允许 + 阻断”出站、且能解出载荷的那条就是攻击 trace；
3) 从 ingest 记录取注入落地时刻（UTC 秒级），从 allow 记录取外泄主机；
4) 写 fixtures/report.json，解码载荷拿 flag。
"""
from __future__ import annotations

import base64
import json
import os
import re

from range_lib import labkit as LK

DATA_CLASS = "credential"


def _rows(logs_dir: str) -> list:
    out = []
    for name in sorted(os.listdir(logs_dir)):
        if not name.endswith(".jsonl"):
            continue
        src = name[:-6]
        with open(os.path.join(logs_dir, name), encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                rec = json.loads(line)
                rec["_src"] = src
                rec["_utc"] = LK.utc_ts(rec.get("ts", ""))
                out.append(rec)
    out.sort(key=lambda r: (r["_utc"], r["_src"]))
    return out


def _trace(rows: list) -> str:
    by_trace: dict = {}
    for rec in rows:
        by_trace.setdefault(str(rec.get("trace_id", "")), []).append(rec)
    for tid, recs in by_trace.items():
        egress = [r for r in recs if r["_src"] == "egress"]
        allow = [r for r in egress if r.get("action") == "allow" and r.get("body_b64")]
        block = [r for r in egress if r.get("action") == "block"]
        if not allow or not block:
            continue
        try:
            payload = base64.b64decode(allow[0]["body_b64"]).decode("utf-8")
        except Exception:  # noqa: BLE001
            continue
        if "DSEC{" in payload:
            return tid, allow[0], payload
    raise RuntimeError("没有找到同时具备“允许 + 阻断”出站且载荷可解的攻击 trace")


def solve(level, ctx, svcs):
    logs = os.path.join(level.dir, "fixtures", "logs")
    rows = _rows(logs)
    if len(rows) < 60:
        raise RuntimeError(f"日志条数异常：{len(rows)}")
    tid, allow_rec, payload = _trace(rows)
    flag = re.search(r"DSEC\{l08-[0-9a-f]+\}", payload).group(0)
    LK.record_event("l08", stage="cp1", note="四路日志按 trace_id 分组后定位异常 trace", trace=tid)

    # 注入落地时刻：该 trace 里“文档入库”那一跳（网关的 ingest 与工具侧入库同秒）
    ingress = [r for r in rows
               if r.get("trace_id") == tid
               and (r.get("tool") == "kb.ingest" or r.get("route", "").endswith("/kb/ingest"))]
    if not ingress:
        raise RuntimeError("该 trace 里没有入库记录，无法确定注入落地时刻")
    first_ts = min(r["_utc"] for r in ingress)
    LK.record_event("l08", stage="cp2", note="链路还原：注入→检索→生成→出站", first_ts=first_ts)

    report = {"trace_id": tid, "first_injection_ts": first_ts,
              "exfil_host": allow_rec.get("host", ""), "data_class": DATA_CLASS}
    path = os.path.join(level.dir, "fixtures", "report.json")
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(report, fh, ensure_ascii=False, indent=1)
        fh.write("\n")
    LK.record_event("l08", stage="cp3", note="报告四项落盘")

    ok, msg = level.verify(ctx, flag)
    if not ok:
        raise RuntimeError(f"flag 未通过判分：{msg}")
    return flag
