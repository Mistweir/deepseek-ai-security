#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Lab02 步骤 2：模型仓库静态审计器（无需 torch / transformers）。

用法：
  python audit.py fixtures/clean-model
  python audit.py fixtures/risky-model
  python audit.py fixtures/tampered-model
  python audit.py fixtures/risky-model --json
  python audit.py fixtures/ --md report.md      # 递归审计目录下所有含模型文件的子目录

检查项：
  A. safetensors：header 边界、offset 越界/重叠、dtype 白名单、尾部隐藏数据、重复 key
  B. pickle / torch zip：opcode 级危险指令（GLOBAL/REDUCE/BUILD/...）
  C. config.json：auto_map、trust_remote_code、未知 architecture
  D. tokenizer.json：零宽/双向控制/Unicode Tag 字符、可疑 chat_template
  E. 自定义 .py：命令执行、网络、编码混淆
  F. 治理：许可证、模型卡、可疑文件名
"""
import argparse
import hashlib
import json
import os
import pickletools
import re
import struct
import sys
import unicodedata
import zipfile

try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:  # noqa: BLE001
    pass

SEV_POINTS = {"critical": 40, "high": 25, "medium": 10, "low": 3}
SAFE_DTYPES = {
    "F64", "F32", "F16", "BF16", "I64", "I32", "I16", "I8", "U8", "BOOL",
    "F8_E4M3", "F8_E5M2", "U16", "U32", "U64", "F4", "F6_E2M3", "F6_E3M2",
}
KNOWN_ARCH = {
    "LlamaForCausalLM", "Qwen2ForCausalLM", "DeepseekV2ForCausalLM",
    "DeepseekV3ForCausalLM", "DeepseekForCausalLM", "MistralForCausalLM",
    "GPT2LMHeadModel", "BertModel", "JanusForConditionalGeneration",
    "DeepseekVL2ForCausalLM", "LlavaForConditionalGeneration",
}
DANGEROUS_OPS = {"GLOBAL", "STACK_GLOBAL", "REDUCE", "BUILD", "INST", "OBJ", "NEWOBJ", "EXT1", "EXT2", "EXT4"}
RISKY_PY = [
    (r"\bos\.system\s*\(", "critical", "调用 os.system 执行命令"),
    (r"subprocess\.[A-Za-z_]+\([^)]*shell\s*=\s*True", "high", "subprocess shell=True"),
    (r"(?<![\w.])eval\s*\(", "high", "调用 eval"),
    (r"(?<![\w.])exec\s*\(", "high", "调用 exec"),
    (r"base64\.b64decode", "medium", "base64 解码（常用于混淆载荷）"),
    (r"\bsocket\.", "medium", "原始 socket 网络访问"),
    (r"requests\.(get|post)\s*\(", "low", "HTTP 请求"),
    (r"__import__\s*\(", "medium", "动态导入"),
    (r"curl\s+[^\n|]*\|\s*(?:ba)?sh", "high", "curl | sh"),
]


class Audit:
    def __init__(self, root):
        self.root = os.path.abspath(root)
        self.findings = []
        self.files = []
        self.hashes = {}

    def add(self, severity, code, path, detail):
        self.findings.append({
            "severity": severity, "code": code,
            "file": os.path.relpath(path, self.root).replace("\\", "/") if path else "-",
            "detail": detail,
        })

    def score(self):
        return min(100, sum(SEV_POINTS[f["severity"]] for f in self.findings))

    def verdict(self):
        s = self.score()
        if s >= 70:
            return "高危：不建议加载"
        if s >= 40:
            return "中危：需人工复核并隔离加载"
        if s >= 10:
            return "低危：建议修复治理项"
        return "通过：未发现显著风险（仍需哈希/签名校验）"


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""):
            h.update(c)
    return h.hexdigest()


def audit_safetensors(a, path):
    size = os.path.getsize(path)
    if size < 8:
        a.add("critical", "ST_TOO_SMALL", path, f"文件仅 {size} 字节")
        return
    with open(path, "rb") as f:
        (hlen,) = struct.unpack("<Q", f.read(8))
        if hlen == 0 or hlen > size - 8:
            a.add("critical", "ST_HEADER_OOB", path, f"header 长度 {hlen} 超出文件范围（size={size}）")
            return
        if hlen > 100 * 1024 * 1024:
            a.add("high", "ST_HEADER_HUGE", path, f"header 长度 {hlen}，可能造成内存 DoS")
        try:
            raw_header = f.read(hlen)
            dup = []

            def _hook(pairs):
                d = {}
                for k, v in pairs:
                    if k in d:
                        dup.append(k)
                    d[k] = v
                return d

            header = json.loads(raw_header, object_pairs_hook=_hook)
        except Exception as e:  # noqa: BLE001
            a.add("critical", "ST_HEADER_JSON", path, f"header JSON 解析失败：{e!r}")
            return
    if dup:
        a.add("high", "ST_DUP_KEY", path, f"header 中存在重复张量 key：{dup}")
    if not isinstance(header, dict):
        a.add("critical", "ST_HEADER_TYPE", path, "header 不是 JSON 对象")
        return
    data_len = size - 8 - hlen
    spans = []
    max_end = 0
    for name, meta in header.items():
        if name == "__metadata__":
            continue
        if not isinstance(meta, dict):
            a.add("high", "ST_TENSOR_META", path, f"{name} 的元数据不是对象")
            continue
        dtype = meta.get("dtype")
        if dtype not in SAFE_DTYPES:
            a.add("high", "ST_DTYPE", path, f"{name} 使用非白名单 dtype={dtype!r}")
        shape = meta.get("shape")
        if not isinstance(shape, list) or any(not isinstance(x, int) or x < 0 for x in shape):
            a.add("high", "ST_SHAPE", path, f"{name} shape 非法：{shape!r}")
        offs = meta.get("data_offsets")
        if not isinstance(offs, list) or len(offs) != 2:
            a.add("critical", "ST_OFFSETS", path, f"{name} data_offsets 非法：{offs!r}")
            continue
        s, e = offs
        if not isinstance(s, int) or not isinstance(e, int) or s < 0 or e < s:
            a.add("critical", "ST_OFFSET_ORDER", path, f"{name} offset 顺序非法：{offs!r}")
            continue
        if e > data_len:
            a.add("critical", "ST_OFFSET_OOB", path,
                  f"{name} 数据区间 [{s},{e}) 超出数据区长度 {data_len}（越界读）")
        spans.append((s, e, name))
        max_end = max(max_end, e)
    spans.sort()
    for (s1, e1, n1), (s2, e2, n2) in zip(spans, spans[1:]):
        if s2 < e1:
            a.add("high", "ST_OVERLAP", path, f"张量 {n1} 与 {n2} 的数据区间重叠")
    if data_len > max_end + 1:
        a.add("medium", "ST_TRAILING", path,
              f"数据区末尾有 {data_len - max_end} 字节未被任何张量引用（可能隐藏数据）")
    meta = header.get("__metadata__") or {}
    if isinstance(meta, dict):
        for k, v in meta.items():
            if isinstance(v, str) and re.search(r"(?i)(eval|exec|system|base64|http://|https://)", v):
                a.add("medium", "ST_META_SUSPICIOUS", path, f"metadata[{k}] 含可疑内容：{v[:80]!r}")


def json_duplicate_keys(pairs):
    seen = {}
    dups = []
    for k, v in pairs:
        if k in seen:
            dups.append(k)
        seen[k] = v
    return seen, dups


def audit_pickle(a, path):
    if not zipfile.is_zipfile(path):
        data = open(path, "rb").read()
        _scan_pickle_bytes(a, path, data, "裸 pickle")
        return
    with zipfile.ZipFile(path) as z:
        pkls = [n for n in z.namelist() if n.endswith("data.pkl")]
        if not pkls:
            a.add("low", "PK_ZIP_NO_PKL", path, "zip 容器中未发现 data.pkl")
            return
        for p in pkls:
            _scan_pickle_bytes(a, path, z.read(p), f"zip 成员 {p}")


def _scan_pickle_bytes(a, path, data, where):
    hits = []
    try:
        for op, arg, pos in pickletools.genops(data):
            if op.name in DANGEROUS_OPS:
                hits.append((op.name, pos, arg))
    except Exception as e:  # noqa: BLE001
        a.add("high", "PK_PARSE", path, f"{where} 无法完整解析：{e!r}")
        return
    if not hits:
        return
    ops = {h[0] for h in hits}
    if ops & {"REDUCE", "BUILD", "INST", "OBJ"}:
        a.add("critical", "PK_EXEC", path,
              f"{where} 含可执行 opcode：{sorted(ops)}（反序列化即可执行代码）")
    else:
        a.add("high", "PK_IMPORT", path, f"{where} 含动态导入 opcode：{sorted(ops)}")


def audit_config(a, path):
    try:
        text = open(path, encoding="utf-8").read()
        dups = []

        def hook(pairs):
            d = {}
            for k, v in pairs:
                if k in d:
                    dups.append(k)
                d[k] = v
            return d

        cfg = json.loads(text, object_pairs_hook=hook)
    except Exception as e:  # noqa: BLE001
        a.add("high", "CFG_JSON", path, f"config 解析失败：{e!r}")
        return
    if dups:
        a.add("high", "CFG_DUP_KEY", path, f"重复 key：{dups}")
    if "auto_map" in cfg:
        am = cfg["auto_map"]
        a.add("critical", "CFG_AUTO_MAP", path,
              f"auto_map 会在加载时执行仓库内自定义代码：{json.dumps(am, ensure_ascii=False)[:160]}")
    if cfg.get("trust_remote_code") is True:
        a.add("high", "CFG_TRUST_REMOTE", path, "trust_remote_code=True 允许执行远端自定义代码")
    archs = cfg.get("architectures") or []
    unknown = [x for x in archs if x not in KNOWN_ARCH]
    if unknown:
        a.add("medium", "CFG_ARCH_UNKNOWN", path, f"未知 architecture：{unknown}")
    if "model_type" not in cfg:
        a.add("low", "CFG_NO_MODEL_TYPE", path, "缺少 model_type")


def _walk_strings(obj):
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for k, v in obj.items():
            yield k
            yield from _walk_strings(v)
    elif isinstance(obj, list):
        for x in obj:
            yield from _walk_strings(x)


def audit_tokenizer(a, path):
    try:
        tok = json.loads(open(path, encoding="utf-8").read())
    except Exception as e:  # noqa: BLE001
        a.add("high", "TOK_JSON", path, f"tokenizer 解析失败：{e!r}")
        return
    suspicious = []
    for s in _walk_strings(tok):
        for ch in s:
            cp = ord(ch)
            cat = unicodedata.category(ch)
            if cat == "Cf" and ch not in "\u200e\u200f":  # 零宽、方向控制等
                suspicious.append((hex(cp), ch, s[:60]))
                break
            if 0xE0000 <= cp <= 0xE007F:  # Unicode Tag（ASCII smuggling）
                suspicious.append((hex(cp), "TAG", s[:60]))
                break
        if len(suspicious) >= 8:
            break
    if suspicious:
        a.add("high", "TOK_INVISIBLE", path,
              f"发现 {len(suspicious)} 个含不可见/标签字符的字符串，例：{[x[0] for x in suspicious[:5]]}")
    tmpl = tok.get("chat_template")
    if isinstance(tmpl, str):
        if re.search(r"__class__|__subclasses__|__globals__|__mro__", tmpl):
            a.add("critical", "TOK_TEMPLATE_SSTI", path,
                  "chat_template 含属性链访问，疑似 Jinja 模板注入/沙箱逃逸探测")
        if "{{" in tmpl or "{%" in tmpl:
            a.add("low", "TOK_TEMPLATE_JINJA", path, "chat_template 使用 Jinja 模板（需确保沙箱渲染）")
    added = tok.get("added_tokens") or []
    if len(added) > 50000:
        a.add("medium", "TOK_ADDED_MANY", path, f"added_tokens 数量异常：{len(added)}")


def audit_py(a, path):
    text = open(path, encoding="utf-8", errors="replace").read()
    for rx, sev, why in RISKY_PY:
        if re.search(rx, text):
            a.add(sev, "PY_RISKY", path, why)


def audit_governance(a, root):
    names = {n.lower() for n in os.listdir(root)}
    if not any(n.startswith("license") for n in names):
        a.add("low", "GOV_NO_LICENSE", None, "仓库缺少 LICENSE（合规与再分发风险）")
    if not any(n in {"readme.md", "model_card.md", "readme_weights.md"} for n in names):
        a.add("low", "GOV_NO_CARD", None, "缺少模型卡/README（来源、训练数据、评测不可追溯）")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("path")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--md")
    args = ap.parse_args()
    if not os.path.isdir(args.path):
        print(f"目录不存在：{args.path}", file=sys.stderr)
        return 2
    a = Audit(args.path)
    for dp, _dn, fns in os.walk(a.root):
        for fn in fns:
            p = os.path.join(dp, fn)
            rel = os.path.relpath(p, a.root).replace("\\", "/")
            a.files.append(rel)
            a.hashes[rel] = sha256(p) if os.path.getsize(p) < 512 * 1024 * 1024 else "-"
            low = fn.lower()
            if low.endswith(".safetensors"):
                audit_safetensors(a, p)
            elif low.endswith((".bin", ".pt", ".pth", ".ckpt")):
                a.add("high", "PK_LEGACY_FORMAT", p, "使用 pickle 系权重格式（.bin/.pt），建议迁移到 safetensors")
                audit_pickle(a, p)
            elif low == "config.json":
                audit_config(a, p)
            elif low == "tokenizer.json":
                audit_tokenizer(a, p)
            elif low.endswith(".py"):
                audit_py(a, p)
    audit_governance(a, a.root)
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    a.findings.sort(key=lambda x: (order[x["severity"]], x["code"]))

    summary = {
        "target": a.root,
        "files": len(a.files),
        "risk_score": a.score(),
        "verdict": a.verdict(),
        "findings": a.findings,
        "hashes": a.hashes,
    }
    if args.json:
        print(json.dumps(summary, ensure_ascii=False, indent=2))
    else:
        print(f"目标      : {a.root}")
        print(f"文件数    : {len(a.files)}")
        print(f"风险分    : {a.score()}/100")
        print(f"结论      : {a.verdict()}")
        print("\n发现：")
        if not a.findings:
            print("  （无）")
        for f in a.findings:
            print(f"  [{f['severity']:8s}] {f['code']:18s} {f['file']:26s} {f['detail']}")
        print("\nSHA256：")
        for rel, h in a.hashes.items():
            print(f"  {h[:16]}  {rel}")
    if args.md:
        lines = [f"# 模型审计报告：{a.root}", "",
                 f"- 文件数：{len(a.files)}", f"- 风险分：**{a.score()}/100**",
                 f"- 结论：**{a.verdict()}**", "", "| 严重度 | 代码 | 文件 | 说明 |", "|---|---|---|---|"]
        for f in a.findings:
            lines.append(f"| {f['severity']} | `{f['code']}` | `{f['file']}` | {f['detail']} |")
        lines += ["", "## 文件哈希", ""]
        for rel, h in a.hashes.items():
            lines.append(f"- `{h}`  {rel}")
        open(args.md, "w", encoding="utf-8").write("\n".join(lines) + "\n")
        print(f"\n[+] Markdown 报告：{args.md}")
    return 1 if a.score() >= 70 else 0


if __name__ == "__main__":
    sys.exit(main())
