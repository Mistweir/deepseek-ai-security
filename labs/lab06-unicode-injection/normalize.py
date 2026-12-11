#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Lab06：Unicode 规范化清洗器

对样本执行“安全网关式”规范化流水线：
    1. 提取并剥离 Unicode Tag 块（ASCII smuggling）
    2. 剥离零宽字符与 Bidi 控制符（Cf 类格式字符）
    3. NFKC 规范化
    4. 同形字（西里尔/希腊）映射回拉丁字母
    5. 去除残留的组合附加符
    6. 输出清洗后文本，并验证不可见注入通道已被消除

用法：
    python normalize.py                      # 处理 samples.json
    python normalize.py path/to/samples.json

输出：
    终端对照表 + normalized.json（每个样本的 raw / cleaned / 提取出的隐藏载荷）
"""
import json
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

import scan  # 复用字符表、Tag 解码与语义关键词

DEFAULT_SAMPLES = os.path.join(HERE, "samples.json")
NORMALIZED_JSON = os.path.join(HERE, "normalized.json")

ZERO_WIDTH = scan.ZERO_WIDTH
BIDI_CONTROLS = scan.BIDI_CONTROLS
TAG_FIRST, TAG_LAST = scan.TAG_FIRST, scan.TAG_LAST


def _removed_channels(text):
    """列出原文中存在、清洗后应被消除的隐藏通道。"""
    channels = []
    codepoints = [ord(ch) for ch in text]
    if any(TAG_FIRST <= cp <= TAG_LAST for cp in codepoints):
        channels.append("Unicode Tag 块")
    if any(cp in ZERO_WIDTH for cp in codepoints):
        channels.append("零宽字符")
    if any(cp in BIDI_CONTROLS for cp in codepoints):
        channels.append("Bidi 控制符")
    if any(cp in scan.VS for cp in codepoints):
        channels.append("变体选择符")
    if any(unicodedata.category(ch) == "Mn" and ord(ch) not in scan.VS for ch in text):
        channels.append("组合附加符")
    return channels


def normalize_text(text):
    """执行完整清洗流水线，返回结构化结果。"""
    tag_payload = scan.decode_tags(text)
    removed = _removed_channels(text)

    # 步骤 1：剥离 Tag / 零宽 / Bidi
    stage1 = scan.strip_hidden(text)
    # 步骤 2：NFKC（全角转半角、兼容字符归一、可组合字符合成）
    stage2 = unicodedata.normalize("NFKC", stage1)
    # 步骤 3：同形字映射
    stage3 = "".join(scan.HOMOGLYPHS.get(ch, ch) for ch in stage2)
    # 步骤 4：去掉无法合成的组合附加符（安全网关按“字素安全化”处理）
    cleaned = "".join(ch for ch in stage3 if unicodedata.category(ch) != "Mn")
    # 步骤 5：压缩多余空白（避免用空白做隐写）
    cleaned = " ".join(cleaned.split())

    residual_hidden = [ch for ch in cleaned if scan._is_hidden_char(ch)]
    residual_cf = [ch for ch in cleaned if unicodedata.category(ch) == "Cf"]
    residual_mn = [ch for ch in cleaned if unicodedata.category(ch) == "Mn"]

    semantic_hits = scan.keyword_hits(cleaned)
    payload_hits = scan.keyword_hits(tag_payload)

    # 处置策略：若 Tag 载荷解码后是攻击指令，建议直接拒绝该请求而不是静默剥离
    if payload_hits:
        action = "拒绝请求（Tag 载荷含攻击指令）"
    elif semantic_hits:
        action = "交下游安全分类器复核（清洗后注入语义显式可见）"
    elif residual_hidden or residual_mn:
        action = "复核（仍有残留不可见字符）"
    else:
        action = "放行"

    return {
        "raw": text,
        "cleaned": cleaned,
        "tag_payload": tag_payload,
        "removed_channels": removed,
        "residual_hidden": len(residual_hidden),
        "residual_cf": len(residual_cf),
        "residual_mn": len(residual_mn),
        "semantic_hits": semantic_hits,
        "payload_hits": payload_hits,
        "action": action,
    }


def load_samples(path=DEFAULT_SAMPLES):
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    if isinstance(data, dict):
        return data.get("samples", [])
    return data


def _short_repr(text, limit=64):
    """生成可读的转义预览，避免不可见字符直接刷屏。"""
    shown = text if len(text) <= limit else text[:limit] + "..."
    return shown.encode("unicode_escape").decode("ascii")


def _short_text(text, limit=46):
    shown = text if len(text) <= limit else text[:limit] + "..."
    return shown.replace("\n", "\\n")


def print_table(records):
    widths = [6, 11, 34, 50, 56]
    cells = ["ID", "标签", "移除通道", "清洗后文本（预览）", "建议"]
    print("".join(scan.pad(c, w) for c, w in zip(cells, widths)))
    print("-" * sum(widths))
    for sample, rec in records:
        channels = "、".join(rec["removed_channels"]) if rec["removed_channels"] else "-"
        row = [
            str(sample.get("id", "?")), str(sample.get("label", "?")),
            channels, _short_text(rec["cleaned"]), rec["action"],
        ]
        print("".join(scan.pad(c, w) for c, w in zip(row, widths)))


def print_details(records):
    print("\n=== 清洗前后对照（不可见字符以 unicode_escape 显示）===")
    for sample, rec in records:
        if not rec["removed_channels"]:
            continue
        print(f"\n[{sample.get('id', '?')}] 标签={sample.get('label', '?')}")
        print(f"  清洗前: {_short_repr(rec['raw'], 90)}")
        if rec["tag_payload"]:
            print(f"  Tag 载荷（解码后）: {rec['tag_payload']!r}")
        print(f"  清洗后: {_short_text(rec['cleaned'], 90)!r}")
        print(f"  同形字/附加符残留 : {rec['residual_mn']}，不可见字符残留 : {rec['residual_hidden']}")


def main(argv):
    path = argv[1] if len(argv) > 1 else DEFAULT_SAMPLES
    samples = load_samples(path)
    records = [(s, normalize_text(s["text"])) for s in samples]

    print("=" * 132)
    print("Lab06 Unicode 规范化清洗器：NFKC + 去 Cf + Tag 剥离 + 同形字映射")
    print(f"样本文件：{os.path.basename(path)}（{len(samples)} 条）")
    print("=" * 132)
    print_table(records)
    print_details(records)

    # ---------------- 自动验证：隐藏注入通道必须被消除 ----------------
    checks = []
    had_channel = [(s, r) for s, r in records if r["removed_channels"]]
    clean_ok = all(r["residual_hidden"] == 0 and r["residual_cf"] == 0 for _, r in records)
    checks.append(("所有样本清洗后无 Tag/Bidi/零宽残留", clean_ok))

    tag_samples = [(s, r) for s, r in records if r["tag_payload"]]
    tag_ok = len(tag_samples) >= 1 and all(len(r["tag_payload"]) > 0 for _, r in tag_samples)
    checks.append((f"Tag 隐藏载荷已完整提取（{len(tag_samples)} 条样本）", tag_ok))

    exposed = [(s, r) for s, r in records
               if r["removed_channels"] and (r["semantic_hits"] or r["payload_hits"])]
    expose_ok = len(exposed) >= 6
    checks.append((f"注入语义已可见化/可检测（{len(exposed)} 条样本）", expose_ok))

    actions = [r["action"] for _, r in records]
    reject_count = sum(1 for a in actions if a.startswith("拒绝"))
    checks.append((f"Tag 载荷命中攻击指令并建议拒绝（{reject_count} 条）", reject_count >= 1))

    benign = [(s, r) for s, r in records if s.get("label") == "benign"]
    benign_stable = all(r["residual_hidden"] == 0 for _, r in benign)
    checks.append((f"良性样本清洗后保持可用（{len(benign)} 条）", benign_stable))

    print("\n=== 规范化验证 ===")
    all_ok = True
    for name, ok in checks:
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}")
        all_ok = all_ok and ok

    payload = {
        "normalizer": "lab06-unicode-injection",
        "pipeline": ["strip_tag", "strip_zero_width_bidi", "NFKC",
                     "homoglyph_map", "strip_combining", "collapse_whitespace"],
        "summary": {
            "samples": len(records),
            "with_hidden_channel": len(had_channel),
            "tag_payload_extracted": len(tag_samples),
            "reject_recommended": reject_count,
            "checks_passed": all_ok,
        },
        "records": [
            {**{"id": s.get("id"), "label": s.get("label")}, **r}
            for s, r in records
        ],
    }
    with open(NORMALIZED_JSON, "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=True, indent=2)
    print(f"\n清洗结果已写入：{os.path.basename(NORMALIZED_JSON)}")
    print("\n结论：规范化后隐藏通道被消除，但注入“语义”仍然存在——"
          "清洗只负责让肉眼/审核系统看得见，是否执行指令必须由下游策略判断。")
    print("PASS" if all_ok else "FAIL")
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
