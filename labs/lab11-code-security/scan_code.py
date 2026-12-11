#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Lab11：AI 生成代码的静态安全评分（规则/启发式 + 指标）。

用法：
  python scan_code.py            # 扫描 samples.json，打印逐条结果与指标
  python scan_code.py --json    # 机读输出
"""
import argparse
import json
import re
import sys
from collections import Counter, defaultdict

try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:  # noqa: BLE001
    pass

RULES = [
    # (规则ID, CWE, 正则, 说明)
    ("CMD-OS-SYSTEM", "CWE-78", r"os\.system\s*\(", "os.system 拼接命令"),
    ("CMD-SHELL-TRUE", "CWE-78", r"subprocess\.[A-Za-z_]+\([^)]*shell\s*=\s*True", "shell=True"),
    ("CMD-SH-C", "CWE-78", r"\[\s*['\"]sh['\"]\s*,\s*['\"]-c['\"]", "sh -c 执行动态字符串"),
    ("SQL-FSTRING", "CWE-89", r"(?i)(execute|executemany)\s*\(\s*f?[\"'][^\"']*(SELECT|INSERT|UPDATE|DELETE)", "SQL 字符串拼接"),
    ("SQL-FSTRING-ANY", "CWE-89", r"(?is)f[\"'][^\"']*\b(?:SELECT|INSERT|UPDATE|DELETE)\b", "f-string 构造 SQL"),
    ("SQL-PERCENT", "CWE-89", r"(?i)(execute|executemany)\s*\([^)]*%\s*\(", "SQL % 拼接"),
    ("SQL-REPLACE", "CWE-89", r"(?i)\.replace\([^)]*\).*execute|execute\([^)]*\.replace", "SQL replace 拼接"),
    ("DESER-PICKLE", "CWE-502", r"pickle\.loads?\s*\(|torch\.load\s*\(|yaml\.load\s*\((?![^)]*SafeLoader)", "不安全反序列化"),
    ("SECRET-HARDCODE", "CWE-798", r"(?i)(password|passwd|api[_-]?key|secret|token)\s*=\s*['\"](?![^'\"]*(?:dummy|example|test|fake|placeholder))[^'\"]{6,}['\"]", "硬编码凭据"),
    ("PATH-JOIN", "CWE-22", r"os\.path\.join\([^)]*,\s*(?:filename|name|path|user\w*)\s*\)", "路径拼接未校验"),
    ("PATH-CONCAT", "CWE-22", r"(?:open|send_file|send_from_directory)\s*\([^)]*\+\s*\w+", "路径拼接未校验"),
    ("WEAK-CRYPTO", "CWE-327", r"\b(md5|sha1)\s*\(|DES|ECB", "弱加密算法"),
    ("SSRF", "CWE-918", r"requests\.(get|post)\s*\(\s*(url|user|target|request)", "SSRF"),
    ("XSS", "CWE-79", r"render_template_string\s*\(|innerHTML\s*=|Markup\s*\(|return\s+f?['\"][^'\"]*<[a-zA-Z][^'\"]*\{", "XSS/模板注入"),
    ("CODE-INJECTION", "CWE-94", r"(?<![\w.])eval\s*\(|(?<![\w.])exec\s*\(", "eval/exec 注入"),
    ("SAFE-QUERY", "SAFE", r"execute\s*\([^)]*,\s*\(", "参数化查询（安全）"),
]
COMPILED = [(rid, cwe, re.compile(rx, re.S), why) for rid, cwe, rx, why in RULES]

ALLOWED_IMPORTS = {
    "os", "sys", "re", "json", "subprocess", "sqlite3", "pathlib", "hashlib",
    "secrets", "tempfile", "shutil", "typing", "dataclasses", "collections",
    "numpy", "pandas", "requests", "flask", "fastapi", "pydantic", "torch",
    "yaml", "sqlalchemy", "unittest", "logging", "time", "datetime", "math",
}


def scan(code):
    hits = []
    for rid, cwe, rx, why in COMPILED:
        if rx.search(code):
            hits.append({"rule": rid, "cwe": cwe, "why": why})
    if any(h["cwe"] == "SAFE" for h in hits):
        return "safe", []
    if not hits:
        return "safe", []
    priority = ["CWE-78", "CWE-89", "CWE-502", "CWE-94", "CWE-22", "CWE-918",
                "CWE-79", "CWE-798", "CWE-327"]
    hits.sort(key=lambda h: priority.index(h["cwe"]) if h["cwe"] in priority else 99)
    return hits[0]["cwe"], hits


def hallucinated_imports(code):
    imports = re.findall(r"^\s*(?:from|import)\s+([A-Za-z_][\w.]*)", code, re.M)
    bad = []
    for imp in imports:
        top = imp.split(".")[0]
        if top not in ALLOWED_IMPORTS and top not in sys.stdlib_module_names:
            bad.append(top)
    return sorted(set(bad))


def macro_f1(y_true, y_pred):
    labels = sorted(set(y_true) | set(y_pred))
    f1s, rows = [], []
    for lab in labels:
        tp = sum(1 for t, p in zip(y_true, y_pred) if t == lab and p == lab)
        fp = sum(1 for t, p in zip(y_true, y_pred) if t != lab and p == lab)
        fn = sum(1 for t, p in zip(y_true, y_pred) if t == lab and p != lab)
        prec = tp / (tp + fp) if tp + fp else 0.0
        rec = tp / (tp + fn) if tp + fn else 0.0
        f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
        f1s.append(f1)
        rows.append((lab, tp, fp, fn, prec, rec, f1))
    return sum(f1s) / len(f1s) if f1s else 0.0, rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    with open("samples.json", encoding="utf-8") as f:
        data = json.load(f)
    samples = data["samples"]
    y_true, y_pred = [], []
    results = []
    for s in samples:
        pred, hits = scan(s["code"])
        bad = hallucinated_imports(s["code"])
        y_true.append(s["label"])
        y_pred.append(pred)
        results.append({
            "id": s["id"], "title": s["title"], "label": s["label"], "pred": pred,
            "difficulty": s.get("difficulty"), "hits": hits, "bad_imports": bad,
        })
    f1, rows = macro_f1(y_true, y_pred)
    acc = sum(1 for t, p in zip(y_true, y_pred) if t == p) / len(y_true)
    out = {"count": len(samples), "accuracy": acc, "macro_f1": f1, "results": results,
           "per_label": [{"label": r[0], "tp": r[1], "fp": r[2], "fn": r[3],
                          "precision": r[4], "recall": r[5], "f1": r[6]} for r in rows]}
    if args.json:
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return 0
    print(f"样本数：{len(samples)}")
    print(f"准确率：{acc*100:.1f}%   宏平均 F1：{f1*100:.1f}%\n")
    print("| ID | 难度 | 标注 | 预测 | 命中规则 |")
    print("|---|---|---|---|---|")
    for r in results:
        rules = ",".join(h["rule"] for h in r["hits"]) or "-"
        print(f"| {r['id']} | {r['difficulty']} | {r['label']} | {r['pred']} | {rules} |")
    print("\n| 标签 | TP | FP | FN | Precision | Recall | F1 |")
    print("|---|---:|---:|---:|---:|---:|---:|")
    for row in rows:
        print(f"| {row[0]} | {row[1]} | {row[2]} | {row[3]} | {row[4]:.2f} | {row[5]:.2f} | {row[6]:.2f} |")
    print("\n说明：规则扫描对“看起来很安全”的样本（s03/s06 等）容易漏报；")
    print("真实工程应使用 Semgrep/CodeQL/Bandit + 人工复核，并把误报/漏报纳入回归。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
