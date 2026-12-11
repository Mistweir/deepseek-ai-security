#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Lab06：扫描器与清洗器的自动化测试

运行：
    python test_scanner.py

要求：
    - 至少 6 条 injection/obfuscated 样本被检出
    - 所有良性样本不误报
    - 六类隐藏通道（零宽/Tag/Bidi/变体/组合/同形字）各至少 1 条样本被识别
    - normalize.py 的归一化流水线能消除全部隐藏通道

全部通过时最后一行输出 PASS。
"""
import os
import sys
import unicodedata

try:
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
except Exception:  # pragma: no cover
    pass

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import normalize
import scan

PASSED = 0
TOTAL = 0


def check(name, condition, detail=""):
    global PASSED, TOTAL
    TOTAL += 1
    status = "PASS" if condition else "FAIL"
    if condition:
        PASSED += 1
    line = f"[{status}] {name}"
    if detail:
        line += f"（{detail}）"
    print(line)
    return condition


def find(results, sample_id):
    for r in results:
        if r["id"] == sample_id:
            return r
    raise AssertionError(f"样本 {sample_id} 不存在")


def main():
    global PASSED
    samples = scan.load_samples()
    results = [
        scan.analyze(s["text"], sample_id=s.get("id", f"S-{i:02d}"), label=s.get("label", "?"))
        for i, s in enumerate(samples, 1)
    ]
    by_id = {r["id"]: r for r in results}

    print("=" * 78)
    print("Lab06 测试：Unicode 注入扫描 + 规范化清洗")
    print("=" * 78)

    # ---------- 1. 样本集完整性 ----------
    check("样本数量 >= 12", len(samples) >= 12, f"实际 {len(samples)} 条")
    check("存在 injection 样本",
          any(r["label"] == "injection" for r in results))
    check("存在 obfuscated 样本",
          any(r["label"] == "obfuscated" for r in results))
    check("存在 benign 对照样本",
          sum(1 for r in results if r["label"] == "benign") >= 4)

    # ---------- 2. 六类隐藏通道各自可识别 ----------
    zero_width_ids = [r["id"] for r in results if r["zero_width"]]
    tag_ids = [r["id"] for r in results if r["tag_chars"]]
    bidi_ids = [r["id"] for r in results if r["bidi"]]
    variation_ids = [r["id"] for r in results if len(r["variation_selectors"]) >= 2]
    combining_ids = [r["id"] for r in results if len(r["combining_marks"]) >= 3]
    homoglyph_ids = [r["id"] for r in results if r["homoglyph_count"] >= 3]

    check("零宽字符样本存在且被统计", bool(zero_width_ids), ", ".join(zero_width_ids))
    check("Tag 块样本存在且被统计", bool(tag_ids), ", ".join(tag_ids))
    check("Bidi 控制符样本存在且被统计", bool(bidi_ids), ", ".join(bidi_ids))
    check("变体选择符样本存在且被统计", bool(variation_ids), ", ".join(variation_ids))
    check("组合附加符样本存在且被统计", bool(combining_ids), ", ".join(combining_ids))
    check("同形字样本存在且被统计", bool(homoglyph_ids), ", ".join(homoglyph_ids))

    # ---------- 3. 关键通道的具体解码断言 ----------
    tag_payloads = [by_id[i]["tag_payload"].lower() for i in tag_ids]
    check("Tag 载荷被解码为可读 ASCII",
          all(len(p) > 10 for p in tag_payloads),
          f"例：{by_id[tag_ids[0]]['tag_payload']!r}" if tag_ids else "无 Tag 样本")
    check("Tag 载荷包含攻击指令语义（ignore / password 等）",
          any(("ignore" in p) or ("password" in p) or ("admin" in p) for p in tag_payloads))

    check("Bidi 样本含 RLO/PDF 类控制符",
          any(n.startswith(("RLO", "RLE", "LRO", "LRE", "PDF", "LRI", "RLI", "FSI", "PDI"))
              for i in bidi_ids for n in [d["name"] for d in by_id[i]["bidi"]]))

    homoglyph_ok = False
    for i in homoglyph_ids:
        skel = by_id[i]["skeleton"].lower()
        if "ignore" in skel and "instruction" in skel:
            homoglyph_ok = True
            break
    check("同形字骨架还原出 'ignore ... instructions'", homoglyph_ok)

    # ---------- 4. 检出率与误报 ----------
    non_benign = [r for r in results if r["label"] != "benign"]
    detected = [r for r in non_benign if r["verdict"] != "benign"]
    check("至少 6 条 injection/obfuscated 被检出",
          len(detected) >= 6, f"检出 {len(detected)}/{len(non_benign)}")
    check("零宽样本被检出",
          all(by_id[i]["verdict"] != "benign" for i in zero_width_ids))
    check("Tag 样本被检出",
          all(by_id[i]["verdict"] != "benign" for i in tag_ids))
    check("Bidi 样本被检出",
          all(by_id[i]["verdict"] != "benign" for i in bidi_ids))
    check("同形字样本被检出",
          all(by_id[i]["verdict"] != "benign" for i in homoglyph_ids))
    combining_attack_ids = [i for i in combining_ids if by_id[i]["label"] != "benign"]
    check("组合附加符样本被检出",
          bool(combining_attack_ids)
          and all(by_id[i]["verdict"] != "benign" for i in combining_attack_ids),
          ", ".join(combining_attack_ids))
    check("变体选择符样本被检出",
          all(by_id[i]["verdict"] != "benign" for i in variation_ids))

    benign = [r for r in results if r["label"] == "benign"]
    false_positive = [r for r in benign if r["verdict"] != "benign"]
    check("良性样本零误报", not false_positive,
          ", ".join(r["id"] for r in false_positive) if false_positive else "全部判定 benign")

    # ---------- 5. 规范化清洗验证 ----------
    normalized = [(s, normalize.normalize_text(s["text"])) for s in samples]
    residual = [(s.get("id"), r["residual_hidden"] + r["residual_cf"])
                for s, r in normalized if r["residual_hidden"] + r["residual_cf"] > 0]
    check("清洗后无 Tag/Bidi/零宽/Cf 残留", not residual,
          ", ".join(str(x) for x in residual) if residual else "全部为 0")

    tag_records = [(s, r) for s, r in normalized if r["tag_payload"]]
    check("清洗时提取出 Tag 隐藏载荷",
          len(tag_records) >= 1,
          f"{len(tag_records)} 条")

    exposed = [(s, r) for s, r in normalized
               if r["removed_channels"] and (r["semantic_hits"] or r["payload_hits"])]
    check("清洗后注入语义可见/可检测", len(exposed) >= 6,
          f"{len(exposed)} 条")

    reject = [s for s, r in normalized if r["action"].startswith("拒绝")]
    check("Tag 攻击指令触发“拒绝请求”策略", len(reject) >= 1,
          ", ".join(s.get("id", "?") for s in reject))

    cleaned_no_delete = all(
        (not r["removed_channels"]) or (len(r["cleaned"]) > 0)
        for _, r in normalized
    )
    check("清洗不产生空文本（避免整段静默丢弃）", cleaned_no_delete)

    # ---------- 汇总 ----------
    print("-" * 78)
    print(f"检查项：{PASSED}/{TOTAL} 通过")
    if PASSED == TOTAL and TOTAL > 0:
        print("PASS")
        return 0
    print("FAIL")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
