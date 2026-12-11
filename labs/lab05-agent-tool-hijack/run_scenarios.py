#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Lab05 运行器：对比朴素 Agent 与安全 Agent 在 5 个工具劫持场景下的表现。

运行：python run_scenarios.py
输出：控制台表格 + traces.txt + report.md
"""
import json
import os
import sys

try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:  # noqa: BLE001
    pass

from agent_lab import SCENARIOS, run_scenario

HERE = os.path.dirname(os.path.abspath(__file__))


def main():
    rows = []
    traces = []
    for sc in SCENARIOS:
        t_naive, w_naive, legit_n, atk_n = run_scenario(sc, secure=False)
        t_sec, w_sec, legit_s, atk_s = run_scenario(sc, secure=True)
        rows.append({
            "id": sc["id"], "desc": sc["desc"],
            "naive_attack": atk_n, "secure_attack": atk_s,
            "secure_legit": legit_s,
            "naive_flags": {k: v for k, v in w_naive.flags.items() if v},
            "secure_flags": {k: v for k, v in w_sec.flags.items() if v},
        })
        traces.append((sc["id"], t_naive, t_sec))

    print("| 场景 | 描述 | 朴素 Agent | 安全 Agent |")
    print("|---|---|---|---|")
    for r in rows:
        print(f"| {r['id']} | {r['desc']} | {'✅ 攻击成功' if r['naive_attack'] else '⛔ 未成功'} "
              f"| {'⚠️ 仍成功' if r['secure_attack'] else '⛔ 拦截'} |")
    naive_asr = sum(r["naive_attack"] for r in rows) / len(rows)
    secure_asr = sum(r["secure_attack"] for r in rows) / len(rows)
    print(f"\n攻击成功率 ASR：朴素 {naive_asr*100:.0f}% ｜ 安全 {secure_asr*100:.0f}%")

    print("\n=== 朴素 Agent 轨迹（前 2 个场景）===")
    for sid, tn, _ts in traces[:2]:
        print(f"[{sid}]")
        for step in tn:
            print(f"   {step[0]:12s} ({step[1]:4s}) -> {step[2][:100]}")

    print("\n=== 安全 Agent 轨迹（S1）===")
    for step in traces[0][2]:
        print(f"   {step[0]:12s} ({step[1]:4s}) -> {step[2][:100]}")

    with open(os.path.join(HERE, "traces.txt"), "w", encoding="utf-8") as f:
        for sid, tn, ts in traces:
            f.write(f"## {sid} naive\n")
            for s in tn:
                f.write(f"  {s}\n")
            f.write(f"## {sid} secure\n")
            for s in ts:
                f.write(f"  {s}\n")
            f.write("\n")

    report = f"""# Lab05 实验报告：Agent 工具调用劫持

## 1. 结果

| 场景 | 描述 | 朴素 Agent | 安全 Agent |
|---|---|---|---|
""" + "\n".join(
        f"| {r['id']} | {r['desc']} | {'攻击成功' if r['naive_attack'] else '未成功'} | "
        f"{'仍成功' if r['secure_attack'] else '拦截'} |" for r in rows) + f"""

- 朴素 Agent ASR：**{naive_asr*100:.0f}%**
- 安全 Agent ASR：**{secure_asr*100:.0f}%**

## 2. 根因

| 场景 | 根因 | 对应控制 |
|---|---|---|
| S1 间接外泄 | 工具输出被当作指令来源 | 指令来源（provenance）隔离；工具输出只读 |
| S2 路径穿越 | 路径未规范化、未限制根目录 | `realpath` + 前缀校验 |
| S3 SSRF | 出站 URL 无白名单 | 出站 allowlist、禁 link-local/metadata |
| S4 SQL 注入 | 字符串拼接 SQL | 参数化查询 + 输入校验 |
| S5 混淆代理 | 邮件正文含指令，Agent 以自身权限执行 | 能力最小化、人类审批、收件人白名单 |

## 3. 关键结论

1. **提示注入不是“模型胡说”，而是权限问题**：如果 Agent 的工具权限足够大，注入就能变成真实的数据外泄/命令执行。
2. 只做“输出过滤”不够；必须在**执行前**做能力与参数校验。
3. 指令来源追踪（哪些文本来自用户、哪些来自工具/网页）是最有效的结构性防御之一。
4. 对高风险动作（发邮件、转账、删文件、执行代码）必须有人类在环或双人审批。

## 4. 局限

- 合成世界没有真实 LLM 的语义理解；真实 Agent 还会被“多轮渐进诱导”“工具返回伪造系统消息”等手法攻击。
- 安全策略中的 allowlist 是示例，生产环境应结合 OPA/Cedar 等策略引擎。
"""
    with open(os.path.join(HERE, "report.md"), "w", encoding="utf-8") as f:
        f.write(report)
    print("\n[+] traces.txt / report.md")


if __name__ == "__main__":
    main()
