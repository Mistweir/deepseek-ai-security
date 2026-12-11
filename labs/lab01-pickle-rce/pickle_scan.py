#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Lab01 步骤 2：不执行载荷的静态审计（opcode 级）。

用法：
  python pickle_scan.py artifacts/evil.pt
  python pickle_scan.py artifacts/evil_model.bin --torch-bin
  python pickle_scan.py artifacts/evil_model.safetensors
"""
import argparse
import io
import json
import os
import pickletools
import struct
import sys
import zipfile

try:
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
except Exception:  # noqa: BLE001
    pass

DANGEROUS = {
    "GLOBAL": "从模块导入可调用对象（最常见 RCE 入口）",
    "STACK_GLOBAL": "从栈上取模块/名字导入（可混淆）",
    "REDUCE": "调用可调用对象（执行点）",
    "BUILD": "调用 __setstate__（可执行代码）",
    "INST": "旧式实例构造（可执行代码）",
    "OBJ": "旧式对象构造（可执行代码）",
    "NEWOBJ": "构造对象（通常安全，但需结合参数看）",
    "EXT1": "扩展注册码（隐藏导入）",
    "EXT2": "扩展注册码（隐藏导入）",
    "EXT4": "扩展注册码（隐藏导入）",
}
SUSPICIOUS_MODULES = {
    "os", "posix", "nt", "subprocess", "sys", "builtins", "importlib",
    "ctypes", "socket", "shutil", "pathlib", "pickle", "eval", "exec",
    "runpy", "pty", "platform", "requests", "urllib",
}


def scan_pickle_bytes(data, name="<bytes>"):
    hits = []
    globals_found = []
    last_strings = []
    try:
        for op, arg, pos in pickletools.genops(data):
            if op.name in {"SHORT_BINUNICODE", "BINUNICODE", "UNICODE", "BINUNICODE8"}:
                last_strings.append(str(arg))
                last_strings = last_strings[-2:]
            resolved = arg
            if op.name == "STACK_GLOBAL" and len(last_strings) == 2:
                # 协议 4+ 用 STACK_GLOBAL：模块名与属性名来自栈上的两个字符串
                resolved = f"{last_strings[0]} {last_strings[1]}"
            if op.name in DANGEROUS:
                hits.append({"opcode": op.name, "arg": repr(resolved)[:200], "offset": pos,
                             "why": DANGEROUS[op.name]})
            if op.name in {"GLOBAL", "STACK_GLOBAL"}:
                globals_found.append(str(resolved))
    except Exception as e:  # noqa: BLE001
        hits.append({"opcode": "PARSE_ERROR", "arg": repr(e), "offset": -1,
                     "why": "无法完整解析，可能是损坏或对抗性 pickle"})
    score = 0
    reasons = []
    for h in hits:
        if h["opcode"] in {"REDUCE", "INST", "OBJ"}:
            score += 30
            reasons.append(f"{h['opcode']}@{h['offset']} 可执行调用")
        if h["opcode"] in {"GLOBAL", "STACK_GLOBAL"}:
            mod = h["arg"].split()[0].strip("'\"") if h["arg"] else ""
            base = mod.split(".")[0]
            if base in SUSPICIOUS_MODULES:
                score += 30
                reasons.append(f"导入了敏感模块 {mod}")
            else:
                score += 12
                reasons.append(f"导入模块 {mod}")
        if h["opcode"].startswith("EXT"):
            score += 20
            reasons.append(f"扩展注册码 {h['arg']} 可隐藏导入")
    return {
        "target": name,
        "format": "pickle",
        "dangerous_ops": hits,
        "imports": globals_found,
        "risk_score": min(100, score),
        "reasons": reasons,
    }


def scan_zip_container(path):
    """torch .bin/.pt 是 zip。逐个成员找 data.pkl 并扫描。"""
    reports = []
    with zipfile.ZipFile(path) as z:
        names = z.namelist()
        pkls = [n for n in names if n.endswith("data.pkl")]
        if not pkls:
            return {"target": path, "format": "zip", "risk_score": 5,
                    "reasons": ["zip 中未发现 data.pkl（可能不是 torch 格式）"], "members": names}
        for p in pkls:
            r = scan_pickle_bytes(z.read(p), f"{path}!{p}")
            reports.append(r)
    worst = max(reports, key=lambda r: r["risk_score"])
    worst["format"] = "torch-zip"
    worst["members"] = names
    return worst


def scan_safetensors(path):
    try:
        with open(path, "rb") as f:
            raw = f.read(8)
            if len(raw) < 8:
                raise ValueError("文件过短")
            (n,) = struct.unpack("<Q", raw)
            header = json.loads(f.read(n))
        ok = True
        reasons = ["safetensors 仅含 JSON header 与原始张量，无对象反序列化执行面"]
        return {"target": path, "format": "safetensors", "risk_score": 0,
                "reasons": reasons, "tensor_count": len([k for k in header if k != "__metadata__"]),
                "metadata": header.get("__metadata__", {})}
    except Exception as e:  # noqa: BLE001
        return {"target": path, "format": "safetensors", "risk_score": 60,
                "reasons": [f"header 异常：{e!r}"], "tensor_count": 0}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("path")
    ap.add_argument("--torch-bin", action="store_true", help="按 torch zip 容器解析")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    if not os.path.exists(args.path):
        print(f"文件不存在：{args.path}", file=sys.stderr)
        return 2
    lower = args.path.lower()
    if args.torch_bin or lower.endswith((".bin", ".pt", ".pth", ".ckpt")):
        # zip 魔数 PK\x03\x04 才按 zip 解析，否则按裸 pickle
        with open(args.path, "rb") as f:
            magic = f.read(4)
        if magic == b"PK\x03\x04":
            rep = scan_zip_container(args.path)
        else:
            rep = scan_pickle_bytes(open(args.path, "rb").read(), args.path)
    elif lower.endswith(".safetensors"):
        rep = scan_safetensors(args.path)
    else:
        rep = scan_pickle_bytes(open(args.path, "rb").read(), args.path)

    if args.json:
        print(json.dumps(rep, ensure_ascii=False, indent=2))
    else:
        print(f"目标   : {rep['target']}")
        print(f"格式   : {rep['format']}")
        print(f"风险分 : {rep['risk_score']}/100")
        for r in rep.get("reasons", []):
            print(f"  - {r}")
        for h in rep.get("dangerous_ops", [])[:12]:
            print(f"  [{h['opcode']:12s}] offset={h['offset']:4d} arg={h['arg'][:80]}")
    return 1 if rep["risk_score"] >= 60 else 0


if __name__ == "__main__":
    sys.exit(main())
