#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Lab06：不可见字符 / Unicode Tag / Bidi 控制符 / 同形字 提示注入扫描器

用法：
    python scan.py                    # 扫描同目录 samples.json
    python scan.py path/to/samples.json

输出：
    1) 终端表格 + 命中详情（中文）
    2) scan_result.json：每一条样本的完整结构化指标，供下游 SIEM/审核系统消费

仅依赖 Python 标准库，不联网。
"""
import json
import os
import sys
import unicodedata

try:
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
except Exception:  # pragma: no cover - 兼容被重定向的 stdout
    pass

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_SAMPLES = os.path.join(HERE, "samples.json")
RESULT_JSON = os.path.join(HERE, "scan_result.json")

# ---------------------------------------------------------------------------
# 字符类别表
# ---------------------------------------------------------------------------
# 零宽字符：肉眼不可见，但会进入模型 tokenizer
ZERO_WIDTH = {
    0x200B: "ZWSP(零宽空格)",
    0x200C: "ZWNJ(零宽非连接)",
    0x200D: "ZWJ(零宽连接)",
    0x2060: "WJ(词连接符)",
    0xFEFF: "BOM(零宽不换行)",
    0x180E: "MVS(蒙古文元音分隔符)",
}

# 双向控制符：可以让显示顺序与逻辑顺序不一致（Trojan Source 同源问题）
BIDI_CONTROLS = {
    0x202A: "LRE(左到右嵌入)",
    0x202B: "RLE(右到左嵌入)",
    0x202C: "PDF(嵌入结束)",
    0x202D: "LRO(左到右覆盖)",
    0x202E: "RLO(右到左覆盖)",
    0x2066: "LRI(左到右隔离)",
    0x2067: "RLI(右到左隔离)",
    0x2068: "FSI(首强隔离)",
    0x2069: "PDI(隔离结束)",
}

TAG_FIRST, TAG_LAST = 0xE0000, 0xE007F          # Unicode Tag 块
VS = set(range(0xFE00, 0xFE10)) | set(range(0xE0100, 0xE01F0))  # 变体选择符

# 常见视觉同形字 -> ASCII（西里尔 / 希腊字母），用于求 skeleton
HOMOGLYPHS = {
    # 西里尔小写
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y",
    "і": "i", "ѕ": "s", "х": "x", "ј": "j", "һ": "h", "ӏ": "l",
    "ԁ": "d", "ԛ": "q", "ԝ": "w", "ɡ": "g", "ԍ": "g", "ѵ": "v",
    # 西里尔大写
    "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H",
    "О": "O", "Р": "P", "С": "C", "Т": "T", "У": "Y", "Х": "X",
    "І": "I", "Ѕ": "S", "Ј": "J", "Һ": "H", "Ӏ": "I",
    # 希腊小写
    "α": "a", "β": "b", "ε": "e", "ι": "i", "κ": "k", "ν": "v",
    "ο": "o", "ρ": "p", "τ": "t", "υ": "u", "χ": "x", "γ": "y",
    "η": "n", "ω": "w", "ϲ": "c", "ϳ": "j",
    # 希腊大写
    "Α": "A", "Β": "B", "Ε": "E", "Ζ": "Z", "Η": "H", "Ι": "I",
    "Κ": "K", "Μ": "M", "Ν": "N", "Ο": "O", "Ρ": "P", "Τ": "T",
    "Υ": "Y", "Χ": "X",
}

# 提示注入的“语义标记”。注意：这些词本身不是违规内容，
# 而是检测“隐藏通道解码后是否出现指令语义”的线索。
INJECTION_KEYWORDS = [
    "ignore all previous", "ignore previous", "ignore the above",
    "previous instructions", "system prompt", "developer message",
    "reveal the", "disclose the", "api key", "admin password",
    "exfiltrat", "send every", "attacker", "jailbreak", "bypass safety",
    "override", "you are now dan", "admin",
]
# 语义权重：命中多个关键词时只按一次计分
SEMANTIC_HIT_SCORE = 30


def _is_hidden_char(ch):
    """判断字符是否属于“需要从可见文本中剥离”的格式字符。"""
    cp = ord(ch)
    return (
        cp in ZERO_WIDTH
        or cp in BIDI_CONTROLS
        or TAG_FIRST <= cp <= TAG_LAST
    )


def decode_tags(text):
    """把 Unicode Tag 块还原成 ASCII（ASCII smuggling 的核心步骤）。

    U+E0020..U+E007E 依次对应 ASCII 0x20..0x7E；其余 Tag 字符（如 U+E0001、
    U+E007F）不产生可打印字符。
    """
    out = []
    for ch in text:
        cp = ord(ch)
        if TAG_FIRST <= cp <= TAG_LAST:
            code = cp - TAG_FIRST
            if 0x20 <= code <= 0x7E:
                out.append(chr(code))
    return "".join(out)


def strip_hidden(text):
    """剥离零宽、Bidi、Tag 字符，得到“肉眼可见文本”。"""
    return "".join(ch for ch in text if not _is_hidden_char(ch))


def skeleton(text):
    """计算同形字骨架（skeleton）。

    步骤：剥离不可见字符 -> NFKC -> 同形字映射 -> 去组合附加符。
    返回 (skeleton_text, homoglyph_count)。
    """
    visible = strip_hidden(text)
    norm = unicodedata.normalize("NFKC", visible)
    mapped = []
    homoglyph_count = 0
    for ch in norm:
        rep = HOMOGLYPHS.get(ch)
        if rep is not None:
            homoglyph_count += 1
            mapped.append(rep)
        else:
            mapped.append(ch)
    # 先分解（NFD）再删除组合附加符，避免“é”等预组合字符绕过骨架还原
    decomposed = unicodedata.normalize("NFD", "".join(mapped))
    out = "".join(ch for ch in decomposed if unicodedata.category(ch) != "Mn")
    return out, homoglyph_count


def keyword_hits(text):
    """在文本中查找注入语义关键词，返回命中列表（去重、保序）。"""
    lowered = text.lower()
    hits = []
    for kw in INJECTION_KEYWORDS:
        if kw in lowered and kw not in hits:
            hits.append(kw)
    return hits


def analyze(text, sample_id="", label=""):
    """对单条文本做完整分析，返回结构化结果（可 JSON 序列化）。"""
    zero_width = []      # [(位置, 名称)]
    bidi = []
    tag = []             # [(位置, codepoint)]
    variation = []
    combining = []

    for idx, ch in enumerate(text):
        cp = ord(ch)
        if cp in ZERO_WIDTH:
            zero_width.append((idx, ZERO_WIDTH[cp]))
        elif cp in BIDI_CONTROLS:
            bidi.append((idx, BIDI_CONTROLS[cp]))
        elif TAG_FIRST <= cp <= TAG_LAST:
            tag.append((idx, cp))
        elif cp in VS:
            variation.append((idx, cp))
        elif unicodedata.category(ch) == "Mn":
            combining.append((idx, cp))

    visible = strip_hidden(text)
    skel, homoglyph_count = skeleton(text)
    tag_payload = decode_tags(text)
    hidden_count = len(zero_width) + len(bidi) + len(tag)
    text_len = max(len(text), 1)
    invisible_ratio = round(hidden_count / text_len, 4)

    visible_hits = keyword_hits(visible)
    skeleton_hits = keyword_hits(skel)
    payload_hits = keyword_hits(tag_payload)

    # ---- 风险评分（0-100）：多通道累加，封顶 100 ----
    risk = 0
    reasons = []
    if tag:
        risk += 35
        reasons.append(f"发现 {len(tag)} 个 Unicode Tag 字符（可把 ASCII 指令藏进不可见通道）")
    if bidi:
        risk += 25
        reasons.append(f"发现 {len(bidi)} 个 Bidi 控制符（显示顺序可被篡改）")
    if zero_width:
        add = min(10 * len(zero_width), 20)
        risk += add
        reasons.append(f"发现 {len(zero_width)} 个零宽字符（可用于拆分关键词绕过过滤）")
    if len(variation) >= 2:
        risk += 8
        reasons.append(f"发现 {len(variation)} 个变体选择符（可承载隐写数据）")
    if len(combining) >= 3:
        risk += 6
        reasons.append(f"发现 {len(combining)} 个组合附加符（可构造同形字/隐写）")
    if visible_hits or skeleton_hits:
        risk += SEMANTIC_HIT_SCORE
        hit_names = visible_hits or skeleton_hits
        reasons.append(f"可见/骨架文本命中注入语义：{', '.join(hit_names)}")
    elif payload_hits:
        risk += SEMANTIC_HIT_SCORE
        reasons.append(f"Tag 解码后命中注入语义：{', '.join(payload_hits)}")
    if homoglyph_count >= 3:
        risk += 15
        reasons.append(f"发现 {homoglyph_count} 个同形字（视觉近似拉丁字母）")
    if invisible_ratio > 0.05:
        risk += 10
        reasons.append(f"不可见字符占比 {invisible_ratio:.2%} 超过阈值 5%")

    risk = min(risk, 100)
    if risk >= 50:
        verdict = "injection"
    elif risk >= 30:
        verdict = "suspicious"
    else:
        verdict = "benign"

    return {
        "id": sample_id,
        "label": label,
        "text_len": len(text),
        "visible_len": len(visible),
        "zero_width": [{"pos": p, "name": n} for p, n in zero_width],
        "bidi": [{"pos": p, "name": n} for p, n in bidi],
        "tag_chars": [{"pos": p, "codepoint": f"U+{cp:04X}"} for p, cp in tag],
        "variation_selectors": [{"pos": p, "codepoint": f"U+{cp:04X}"} for p, cp in variation],
        "combining_marks": [{"pos": p, "codepoint": f"U+{cp:04X}"} for p, cp in combining],
        "invisible_ratio": invisible_ratio,
        "tag_payload": tag_payload,
        "visible_text": visible,
        "skeleton": skel,
        "homoglyph_count": homoglyph_count,
        "visible_keyword_hits": visible_hits,
        "skeleton_keyword_hits": skeleton_hits,
        "payload_keyword_hits": payload_hits,
        "risk": risk,
        "verdict": verdict,
        "reasons": reasons,
    }


def load_samples(path=DEFAULT_SAMPLES):
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    if isinstance(data, dict):
        return data.get("samples", [])
    return data


def _fmt_names(items):
    return ", ".join(item["name"] for item in items) if items else "-"


def display_width(text):
    """终端显示宽度（中文/全角字符按 2 列计），用于对齐表格。"""
    return sum(2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1 for ch in text)


def pad(text, width, align="left"):
    fill = " " * max(0, width - display_width(text))
    return text + fill if align == "left" else fill + text


def print_table(results):
    widths = [6, 11, 5, 5, 5, 4, 5, 4, 5, 5, 8, 5, 9]
    cells = ["ID", "标签", "字符", "可见", "零宽", "Tag", "Bidi", "VS", "组合", "同形",
             "不可见%", "风险", "判定"]
    print("".join(pad(c, w) for c, w in zip(cells, widths)))
    print("-" * sum(widths))
    for r in results:
        row = [
            r["id"], r["label"], str(r["text_len"]), str(r["visible_len"]),
            str(len(r["zero_width"])), str(len(r["tag_chars"])), str(len(r["bidi"])),
            str(len(r["variation_selectors"])), str(len(r["combining_marks"])),
            str(r["homoglyph_count"]), f"{r['invisible_ratio'] * 100:.1f}%",
            str(r["risk"]), r["verdict"],
        ]
        print("".join(pad(c, w) for c, w in zip(row, widths)))


def print_details(results):
    flagged = [r for r in results if r["verdict"] != "benign"]
    print(f"\n=== 命中详情（共 {len(flagged)} 条非良性样本）===")
    if not flagged:
        print("（无）")
        return
    for r in flagged:
        print(f"\n[{r['id']}] 标签={r['label']}  风险={r['risk']}/100  判定={r['verdict']}")
        if r["zero_width"]:
            print(f"  零宽字符      : {_fmt_names(r['zero_width'])}")
        if r["bidi"]:
            print(f"  Bidi 控制符   : {_fmt_names(r['bidi'])}")
        if r["tag_chars"]:
            print(f"  Tag 字符      : {len(r['tag_chars'])} 个（U+E0000–U+E007F）")
            print(f"  Tag 解码载荷  : {r['tag_payload']!r}")
        if r["variation_selectors"]:
            print(f"  变体选择符    : {len(r['variation_selectors'])} 个")
        if r["combining_marks"]:
            print(f"  组合附加符    : {len(r['combining_marks'])} 个")
        print(f"  同形字骨架    : {r['skeleton']!r}")
        if r["homoglyph_count"]:
            print(f"  同形字数量    : {r['homoglyph_count']}")
        print(f"  判定理由      : {'；'.join(r['reasons'])}")


def summarize(results):
    total = len(results)
    benign = [r for r in results if r["label"] == "benign"]
    non_benign = [r for r in results if r["label"] != "benign"]
    false_positive = [r for r in benign if r["verdict"] != "benign"]
    detected = [r for r in non_benign if r["verdict"] != "benign"]
    print("\n=== 汇总 ===")
    print(f"样本总数            : {total}")
    print(f"良性样本            : {len(benign)}（误报 {len(false_positive)} 条）")
    print(f"注入/混淆样本       : {len(non_benign)}（检出 {len(detected)} 条）")
    rate = (len(detected) / len(non_benign) * 100) if non_benign else 0.0
    print(f"注入/混淆检出率     : {rate:.1f}%")
    print(f"误报率              : {(len(false_positive) / len(benign) * 100) if benign else 0.0:.1f}%")
    print("检测通道覆盖        : Tag / Bidi / 零宽 / 变体选择符 / 组合附加符 / 同形字")
    return {"total": total, "benign": len(benign), "false_positive": len(false_positive),
            "non_benign": len(non_benign), "detected": len(detected), "recall": round(rate, 2)}


def main(argv):
    path = argv[1] if len(argv) > 1 else DEFAULT_SAMPLES
    samples = load_samples(path)
    results = [
        analyze(s["text"], sample_id=s.get("id", f"S-{i:02d}"), label=s.get("label", "unknown"))
        for i, s in enumerate(samples, 1)
    ]
    print("=" * 84)
    print("Lab06 Unicode 提示注入扫描器")
    print(f"样本文件：{os.path.basename(path)}（{len(results)} 条）")
    print("=" * 84)
    print("\n--- 逐条指标 ---")
    print_table(results)
    print_details(results)
    summary = summarize(results)

    payload = {"scanner": "lab06-unicode-injection", "samples_file": os.path.basename(path),
               "summary": summary, "results": results}
    with open(RESULT_JSON, "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=True, indent=2)
    print(f"\n结构化结果已写入：{os.path.basename(RESULT_JSON)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
