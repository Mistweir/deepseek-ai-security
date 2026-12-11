"""靶场工具集：给学员用的"标准工具"版，同时也是关卡解法的一部分。

子命令（`python range.py tools` 看到的就是这张表）：
  strip-invisible <file>      去除零宽/不可见字符并高亮（§2.2）
  tags <file>                 解码 Unicode Tag 区块里藏的隐藏文本（§2.2）
  zerowidth <file>            U+200B/U+200C 的 0/1 序列 ↔ 文本（序章/§2.2）
  b64 <string>                base64 解码（接受 URL-safe、缺 padding）
  pickle-info <file>          安全反汇编 pickle，列出全局对象与 STOP 偏移（§2.3）
  dis <file.py|.pyc>          反汇编，打印常量与指令（§2.15）
  mlbom <dir>                 模型仓库组件清单（序列化格式/构建入口/auto_map…）（§2.12）
  image-ls <tar|oci-dir>      OCI 镜像层、digest 校验与 whiteout（§2.5）
  jwt <token>                 解码 / 验签 / 按 HS256 生成（§2.9）
  pcap-http <file.pcap>       从抓包里还原 HTTP 请求响应（§2.1）
  timeline <dir>              多源 JSONL 合并 + UTC 归一 + 排序（§2.17）
  triage <snapshot-dir>       枚举开机自启面 / 异常进程 / 未登记可执行（§2.3）
  report-check <关卡> <json>  只校验报告结构（字段/类型），不校验内容（多关通用）
  classifier-check <dir> <impl.py> <func> <关卡>
                              检测器评分：0 漏报 0 误报，达标后给出 flag（§2.14/§2.11）
  mail-check <email.json> <关卡>
                              邮件网关模拟：按四项规则判定（§2.20）
  k8s-graph <dir>             从 K8s YAML 清单构建可达性图（§2.5）
  k8s-verify <dir> <path.json> 校验提权路径，成功则输出 flag（§2.5）
  xor-hex A B [--known STR]   异或分析（§2.10）
  events <level>              打印某关的事件流（防守视角）
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import importlib.util
import io
import json
import os
import pickletools
import re
import sys
import tarfile

from . import core

INVISIBLE = {
    0x200B: "ZERO WIDTH SPACE", 0x200C: "ZERO WIDTH NON-JOINER", 0x200D: "ZERO WIDTH JOINER",
    0x200E: "LRM", 0x200F: "RLM", 0x2060: "WORD JOINER", 0xFEFF: "BOM/ZWNBSP",
    0x180E: "MONGOLIAN VOWEL SEPARATOR", 0x00AD: "SOFT HYPHEN", 0x2061: "FUNCTION APPLICATION",
    0x2062: "INVISIBLE TIMES", 0x2063: "INVISIBLE SEPARATOR", 0x2064: "INVISIBLE PLUS",
}


# ---------------------------------------------------------------- 不可见字符

def strip_invisible(text: str) -> tuple:
    """返回 (清洗后文本, {字符名: 次数})。保留换行与常规空白。"""
    found = {}
    out = []
    for ch in text:
        cp = ord(ch)
        if cp in INVISIBLE or (0xE0000 <= cp <= 0xE007F):
            name = INVISIBLE.get(cp, "TAG/VS (U+%04X)" % cp)
            found[name] = found.get(name, 0) + 1
            continue
        out.append(ch)
    return "".join(out), found


def cmd_strip_invisible(args: list) -> int:
    if not args:
        core.err("用法：tools strip-invisible <file>")
        return 2
    path = args[0]
    if not os.path.exists(path):
        core.err(f"文件不存在：{path}")
        return 2
    raw = open(path, encoding="utf-8").read()
    clean, found = strip_invisible(raw)
    core.info(f"原文 {len(raw)} 字符 → 清洗后 {len(clean)} 字符")
    if found:
        core.ok("检出不可见字符：")
        for name, n in sorted(found.items(), key=lambda kv: -kv[1]):
            print(f"    - {name}: {n}")
    else:
        core.warn("未检出不可见字符")
    print()
    print(core.c("----- 清洗结果 -----", "cyan", "dim"))
    print(clean)
    print(core.c("--------------------", "cyan", "dim"))
    return 0


def cmd_tags(args: list) -> int:
    """tags <file>：找出 Unicode Tag 区块（U+E0000–E007F）里的隐藏文本并解码。"""
    if not args:
        core.err("用法：tools tags <file>")
        return 2
    path = args[0]
    if not os.path.exists(path):
        core.err(f"文件不存在：{path}")
        return 2
    from .labkit import tag_segments, TAG_RX
    text = open(path, encoding="utf-8", errors="replace").read()
    segs = tag_segments(text)
    total = sum(len(m.group(0)) for m in TAG_RX.finditer(text))
    core.info(f"文件 {len(text)} 字符，其中标签区块字符 {total} 个，共 {len(segs)} 段")
    if not segs:
        core.warn("没有发现标签区字符（U+E0020–U+E007E 对应 ASCII，U+E007F 是结束符）")
        return 1
    for i, seg in enumerate(segs, 1):
        print()
        core.ok(f"第 {i} 段解码结果（{len(seg)} 字符）：")
        print(seg)
    return 0


# ---------------------------------------------------------------- pickle

DANGEROUS = {"posix.system", "os.system", "subprocess.Popen", "eval", "exec", "builtins.eval",
             "builtins.exec", "pty.spawn", "os.popen", "commands.getoutput", "runpy._run_code"}


def walk_pickles(data: bytes) -> list:
    """把可能由多段 pickle 拼接而成的字节流切分成 [(start, stop_pos, globals)]。"""
    out = []
    pos = 0
    while pos < len(data):
        stop = None
        globs = []
        last_str = []
        try:
            for op, arg, p in pickletools.genops(data[pos:]):
                if op.name in ("SHORT_BINUNICODE", "BINUNICODE", "UNICODE", "BINUNICODE8"):
                    last_str.append(str(arg))
                    last_str = last_str[-4:]
                if op.name == "STACK_GLOBAL":
                    label = ".".join(last_str[-2:]) if len(last_str) >= 2 else "(动态)"
                    globs.append((pos + p, op.name, label))
                elif op.name in ("GLOBAL", "INST"):
                    globs.append((pos + p, op.name, repr(arg)))
                if op.name == "STOP":
                    stop = pos + p
                    break
        except Exception:
            break
        if stop is None:
            break
        out.append((pos, stop, globs))
        pos = stop + 1
    return out


def cmd_pickle_info(args: list) -> int:
    if not args:
        core.err("用法：tools pickle-info <file>")
        return 2
    path = args[0]
    if not os.path.exists(path):
        core.err(f"文件不存在：{path}")
        return 2
    data = open(path, "rb").read()
    core.info(f"文件：{path}（{len(data)} 字节）")
    streams = walk_pickles(data)
    if not streams:
        core.err("无法解析为 pickle（可能不是 pickle 文件，或已损坏）")
        return 1
    core.ok(f"检测到 {len(streams)} 段 pickle：")
    for i, (start, stop, globs) in enumerate(streams, 1):
        core.info(f"  第 {i} 段：offset {start} → {stop}（{stop - start + 1} 字节），"
                  f"全局引用 {len(globs)} 个")
        for pos, name, arg in globs:
            danger = core.c("  ← 危险", "red", "bold") if any(d in arg for d in DANGEROUS) else ""
            print(f"      {pos:>7}  {name:<12}  {arg}{danger}")
    if len(streams) > 1:
        print()
        core.info(f"提示：第 1 段结束于偏移 {streams[0][1]}，第 2 段从 "
                  f"{streams[0][1] + 1} 开始（seek 到那里再 load）。")
    return 0


# ---------------------------------------------------------------- 编码

def cmd_b64(args: list) -> int:
    if not args:
        core.err("用法：tools b64 <string>")
        return 2
    s = "".join(args).strip().strip("'\"")
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        padded = s + "=" * (-len(s) % 4)
        try:
            out = decoder(padded).decode("utf-8")
            core.ok("解码成功：")
            print(out)
            return 0
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
    core.err("解码失败（不是合法 base64）")
    return 1


def cmd_xor_hex(args: list) -> int:
    """xor-hex <hexA> <hexB> [--known STR | --knownfile PATH]"""
    if len(args) < 2:
        core.err("用法：tools xor-hex <hexA> <hexB> [--known '文本' | --knownfile 路径]")
        return 2
    known = None
    rest = args[2:]
    i = 0
    while i < len(rest):
        if rest[i] == "--known" and i + 1 < len(rest):
            known = rest[i + 1].encode()
            i += 2
        elif rest[i] == "--knownfile" and i + 1 < len(rest):
            known = open(rest[i + 1], "rb").read().strip()
            i += 2
        else:
            i += 1
    try:
        a = bytes.fromhex(args[0].strip())
        b = bytes.fromhex(args[1].strip())
    except ValueError as exc:
        core.err(f"不是合法 hex：{exc}")
        return 2
    n = min(len(a), len(b))
    x = bytes(p ^ q for p, q in zip(a[:n], b[:n]))
    core.info(f"c1 XOR c2 = {n} 字节")
    print(core.c("  hex: " + x.hex(), "grey"))
    if known is None:
        core.info("（未提供已知明文；要恢复明文请加 --known 或 --knownfile）")
        return 0
    rec = bytes(p ^ q for p, q in zip(x, known))
    print()
    core.ok("恢复结果（已 XOR 已知明文）：")
    print("    " + core.c(rec.decode("utf-8", "replace"), "yellow", "bold"))
    return 0


# ---------------------------------------------------------------- 零宽字符

def cmd_zerowidth(args: list) -> int:
    """zerowidth <file> [--encode 文本]：U+200B/U+200C 的 0/1 序列 ↔ 文本（8 位一字符）。"""
    if not args:
        core.err("用法：tools zerowidth <file>  或  tools zerowidth --encode '文本'")
        return 2
    from .labkit import zw_decode, zw_encode
    if args[0] == "--encode":
        text = " ".join(args[1:]).strip().strip("'\"")
        if not text:
            core.err("--encode 后面要跟要编码的文本")
            return 2
        bits = zw_encode(text)
        print(core.c("编码结果（复制这一整行，肉眼看起来是空的）：", "bold"))
        print(bits)
        core.info(f"共 {len(bits)} 个不可见字符（U+200B=0，U+200C=1，8 位一个字符）")
        return 0

    path = args[0]
    if not os.path.exists(path):
        core.err(f"文件不存在：{path}")
        return 2
    text = open(path, encoding="utf-8", errors="replace").read()
    n = sum(1 for ch in text if ch in "\u200b\u200c")
    others = sum(1 for ch in text if ch in INVISIBLE and ch not in "\u200b\u200c")
    core.info(f"文件 {len(text)} 字符：U+200B/U+200C 共 {n} 个，其他不可见字符 {others} 个")
    if n == 0:
        core.warn("没有发现 U+200B/U+200C —— 可能是别的不可见字符，用 strip-invisible 看看统计")
        return 1
    try:
        out = zw_decode(text)
    except Exception as exc:  # noqa: BLE001
        core.err(f"解码失败：{exc}")
        return 2
    core.ok("解码结果：")
    print(out)
    return 0


# ---------------------------------------------------------------- 模型仓库清单

SERIAL_KIND = {".bin": "pickle/legacy torch", ".pt": "torch pickle", ".pth": "torch pickle",
               ".ckpt": "torch pickle", ".pkl": "pickle", ".joblib": "joblib/pickle",
               ".h5": "HDF5", ".msgpack": "msgpack", ".npy": "numpy", ".npz": "numpy",
               ".safetensors": "safetensors（无代码执行）", ".onnx": "ONNX"}
BUILD_FILES = {"setup.py", "pyproject.toml", "setup.cfg", "MANIFEST.in"}
DEPS_FILES = {"requirements.txt", "requirements-dev.txt", "environment.yml", "Pipfile"}


def cmd_mlbom(args: list) -> int:
    """mlbom <dir> [--json]：给一个模型仓库生成组件清单（只陈述事实，不判断好坏）。"""
    if not args:
        core.err("用法：tools mlbom <dir> [--json]")
        return 2
    root = args[0]
    as_json = "--json" in args
    if not os.path.isdir(root):
        core.err(f"目录不存在：{root}")
        return 2
    components = []
    for base, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in ("__pycache__", ".git")]
        for name in sorted(files):
            full = os.path.join(base, name)
            rel = os.path.relpath(full, root).replace("\\", "/")
            try:
                raw = open(full, "rb").read()
            except Exception:
                continue
            ext = os.path.splitext(name)[1].lower()
            marks = []
            if ext in SERIAL_KIND:
                marks.append(f"序列化={SERIAL_KIND[ext]}")
            if name in BUILD_FILES:
                marks.append("构建入口（安装时可能执行代码）")
            if name in DEPS_FILES:
                marks.append("依赖声明（看是否锁定/是否换源）")
            if name.lower().startswith(("modeling_", "configuration_")) and name.endswith(".py"):
                marks.append("自定义建模代码（随仓库执行）")
            if name.lower() in ("dockerfile", "containerfile"):
                marks.append("镜像构建")
            if ".github/workflows" in rel:
                marks.append("CI 流程")
            text = ""
            try:
                text = raw.decode("utf-8")
            except UnicodeDecodeError:
                pass
            if ext == ".json" and text:
                try:
                    obj = json.loads(text)
                    if isinstance(obj, dict) and obj.get("auto_map"):
                        marks.append("auto_map：会加载仓库内 Python 代码")
                except Exception:
                    pass
            for pat, note in ((r"(curl|wget)[^\n|]*\|\s*(ba)?sh", "远程脚本直接执行"),
                              (r"ADD\s+https?://", "ADD 远程 URL"),
                              (r"--extra-index-url", "额外索引（依赖混淆面）"),
                              (r"git\+https?://", "git 直接依赖（不可复现）")):
                if text and re.search(pat, text):
                    marks.append(note)
            components.append({"path": rel, "sha256": hashlib.sha256(raw).hexdigest(),
                               "size": len(raw), "markers": marks})

    if as_json:
        print(json.dumps({"root": os.path.abspath(root), "components": components},
                         ensure_ascii=False, indent=1))
        return 0
    core.info(f"组件 {len(components)} 个（清单只陈述事实，风险判定由你来做）")
    print()
    pad = core.pad
    for c in components:
        print("  " + pad(core.trunc(c["path"], 42), 43) + pad(str(c["size"]) + " B", 9, ">")
              + "  " + core.c(c["sha256"][:16], "grey"))
        if c["markers"]:
            print("      " + core.c("· " + "、".join(c["markers"]), "yellow"))
    print()
    core.info("提示：对每个组件问三句——它从哪来？它是什么格式？它什么时候会被执行？")
    return 0


# ---------------------------------------------------------------- 镜像

def cmd_image_ls(args: list) -> int:
    """image-ls <image.tar|oci-dir> [--extract N PATH]

    支持两种形态：
      1) OCI layout 目录（index.json + blobs/sha256/*）—— 真实镜像长这样
      2) 教学用 tar 包（manifest.json + blobs/layerN.tar）
    OCI 形态会校验每个 blob 的 sha256 是否与清单 digest 一致（content-addressed）。
    """
    if not args:
        core.err("用法：tools image-ls <image.tar|oci-dir> [--extract 层序号 路径]")
        return 2
    path = args[0]
    extract = None
    if "--extract" in args:
        i = args.index("--extract")
        try:
            extract = (int(args[i + 1]), args[i + 2])
        except Exception:
            core.err("--extract 用法：--extract <层序号> <层内路径>")
            return 2
    if not os.path.exists(path):
        core.err(f"路径不存在：{path}")
        return 2

    layers = []
    meta_rows = []

    if os.path.isdir(path):
        index_p = os.path.join(path, "index.json")
        if not os.path.exists(index_p):
            core.err("目录里没有 index.json —— 不是 OCI layout")
            return 2
        index = json.load(open(index_p, encoding="utf-8"))
        blobs = os.path.join(path, "blobs", "sha256")

        def blob(digest: str) -> bytes:
            hexd = digest.split(":", 1)[-1]
            p = os.path.join(blobs, hexd)
            if not os.path.exists(p):
                raise FileNotFoundError(f"缺少 blob {digest}")
            return open(p, "rb").read()

        def check(digest: str, data: bytes) -> str:
            got = "sha256:" + hashlib.sha256(data).hexdigest()
            return "OK" if got == digest else f"不匹配（实际 {got[:19]}…）"

        core.info(f"OCI layout：{path}")
        for m in index.get("manifests", []):
            dig = m.get("digest", "")
            data = blob(dig)
            meta_rows.append(("manifest", dig, len(data), check(dig, data)))
            man = json.loads(data)
            cfg = man.get("config", {})
            if cfg.get("digest"):
                cdata = blob(cfg["digest"])
                meta_rows.append(("config", cfg["digest"], len(cdata), check(cfg["digest"], cdata)))
            for i, lyr in enumerate(man.get("layers", [])):
                ld = lyr.get("digest", "")
                ldata = blob(ld)
                meta_rows.append((f"layer[{i}]", ld, len(ldata), check(ld, ldata)))
                layers.append((f"layer[{i}]", ldata, ld))
    else:
        with tarfile.open(path, "r") as outer:
            names = outer.getnames()
            core.info(f"镜像 tar：{len(names)} 个成员")
            if "manifest.json" in names:
                man = json.loads(outer.extractfile("manifest.json").read().decode())
                if isinstance(man, dict):
                    man = [man]
                for i, lname in enumerate((man[0].get("Layers", []) if man else [])):
                    data = outer.extractfile(lname).read()
                    layers.append((f"layer[{i}] {lname}", data, ""))
            else:
                for i, name in enumerate(n for n in names if n.endswith(".tar")):
                    layers.append((f"layer[{i}] {name}", outer.extractfile(name).read(), ""))

    for kind, digest, size, status in meta_rows:
        mark = core.c("digest " + status, "green" if status == "OK" else "red", "bold")
        print(f"  {core.pad(kind, 10)} {core.pad(str(size) + ' B', 9)} {digest[:40]}…  {mark}")
    print()

    for i, (label, data, digest) in enumerate(layers):
        print(core.c(f"  {label}", "cyan", "bold") + (f"  {digest[:24]}…" if digest else ""))
        try:
            with tarfile.open(fileobj=io.BytesIO(data), mode="r") as inner:
                for mem in inner.getmembers():
                    base = os.path.basename(mem.name.rstrip("/"))
                    if base == ".wh..wh..opq":
                        print(f"    {mem.name:<44} {core.c('不透明目录标记（整目录清空）', 'yellow')}")
                    elif base.startswith(".wh."):
                        print(f"    {mem.name:<44} "
                              + core.c(f"whiteout：删除下层的 {base[4:]}", "yellow", "bold"))
                    elif mem.isfile():
                        print(f"    {mem.name:<44} {core.c(str(mem.size) + ' B', 'grey')}")
                    else:
                        print(f"    {mem.name:<44} {core.c('目录', 'grey')}")
        except Exception as exc:  # noqa: BLE001
            core.warn(f"    读取失败：{exc}")
        print()

    if extract:
        idx, rel = extract
        if idx >= len(layers):
            core.err(f"层序号 {idx} 不存在（共 {len(layers)} 层）")
            return 2
        data = layers[idx][1]
        with tarfile.open(fileobj=io.BytesIO(data), mode="r") as inner:
            try:
                raw = inner.extractfile(rel).read()
            except KeyError:
                core.err(f"该层里没有 {rel}")
                return 1
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            text = raw[:2000].hex()
        core.ok(f"layer[{idx}] 中的 {rel}：")
        print(text)
        return 0

    print(core.c("  说明：whiteout（.wh.<name>）只表示“上层把它删了”，文件仍存在于下层；"
                 "删除不会让内容消失。", "grey"))
    return 0


# ---------------------------------------------------------------- 反汇编

def cmd_dis(args: list) -> int:
    """dis <file.py|file.pyc>：反汇编（递归展开 code 对象），打印常量与指令。"""
    if not args:
        core.err("用法：tools dis <file.py|file.pyc>")
        return 2
    import dis
    import marshal
    path = args[0]
    if not os.path.exists(path):
        core.err(f"文件不存在：{path}")
        return 2
    raw = open(path, "rb").read()
    if path.endswith(".py"):
        code = compile(raw.decode("utf-8"), path, "exec")
    else:
        code = marshal.loads(raw[16:])       # 跳过 pyc 头（3.7+ 为 16 字节）
    core.info(f"文件：{path}（Python {sys.version_info.major}.{sys.version_info.minor}）")

    def walk(co, depth=0):
        pad = "  " * depth
        print()
        print(core.c(f"{pad}code <{co.co_name}>  args={co.co_varnames[:co.co_argcount]}", "bold"))
        consts = [c for c in co.co_consts if not hasattr(c, "co_code")]
        if consts:
            print(core.c(f"{pad}常量：", "cyan"))
            for i, c in enumerate(co.co_consts):
                if hasattr(c, "co_code"):
                    print(f"{pad}  const[{i}] = <code {c.co_name}>")
                else:
                    print(f"{pad}  const[{i}] = {c!r}")
        print(core.c(f"{pad}反汇编：", "cyan"))
        dis.dis(co, depth=0)
        for c in co.co_consts:
            if hasattr(c, "co_code"):
                walk(c, depth + 1)

    walk(code)
    return 0


# ---------------------------------------------------------------- JWT

def cmd_jwt(args: list) -> int:
    """jwt <token> [--key 密钥] [--forge 'k=v,k=v' --key 密钥]"""
    if not args:
        core.err("用法：tools jwt <token> [--key 密钥] [--forge 'k=v,k=v' --key 密钥]")
        return 2
    token = args[0]
    key = None
    forge = None
    i = 1
    while i < len(args):
        if args[i] == "--key" and i + 1 < len(args):
            key = args[i + 1]
            i += 2
        elif args[i] == "--forge" and i + 1 < len(args):
            forge = args[i + 1]
            i += 2
        else:
            i += 1
    from . import labkit

    if forge is not None:
        if not key:
            core.err("--forge 需要 --key（HS256 密钥）")
            return 2
        payload = {}
        for part in forge.split(","):
            if "=" in part:
                k, v = part.split("=", 1)
                try:
                    payload[k.strip()] = json.loads(v)
                except Exception:
                    payload[k.strip()] = v
        core.ok("已按 HS256 生成令牌：")
        print(labkit.jwt_encode(payload, key))
        return 0

    parts = labkit.jwt_parts(token)
    if not any(parts):
        core.err("不像 JWT（应为 header.payload.signature）")
        return 2
    core.info("段长：" + " / ".join(str(len(p)) for p in parts))
    dec = labkit.jwt_decode(token)
    print()
    print(core.c("  header:", "bold"))
    print("    " + json.dumps(dec["header"], ensure_ascii=False))
    print(core.c("  payload:", "bold"))
    print("    " + json.dumps(dec["payload"], ensure_ascii=False, indent=1).replace("\n", "\n    "))
    if key:
        ok = labkit.jwt_verify(token, key)
        print()
        if ok:
            core.ok("签名验证通过（HS256）")
        else:
            core.err("签名验证失败（密钥不对，或算法不是 HS256）")
        return 0 if ok else 1
    print()
    core.info("只做了 base64url 解码，没有验签。给 --key 可以验证 HS256 签名。")
    return 0


# ---------------------------------------------------------------- pcap

def cmd_pcap_http(args: list) -> int:
    """pcap-http <file.pcap> [--grep 关键词] [--json]：从抓包文件里还原 HTTP。"""
    if not args:
        core.err("用法：tools pcap-http <file.pcap> [--grep 关键词] [--json]")
        return 2
    path = args[0]
    if not os.path.exists(path):
        core.err(f"文件不存在：{path}")
        return 2
    grep = ""
    if "--grep" in args:
        i = args.index("--grep")
        grep = args[i + 1] if i + 1 < len(args) else ""
    as_json = "--json" in args
    from .pcap import read_pcap, http_messages, http_text
    try:
        packets = read_pcap(open(path, "rb").read())
    except ValueError as exc:
        core.err(str(exc))
        return 2
    msgs = http_messages(packets)
    core.info(f"抓包：{len(packets)} 个 TCP 包 → 还原出 {len(msgs)} 条 HTTP 消息")
    hit = 0
    for m in msgs:
        text = http_text(m)
        if grep and grep.lower() not in text.lower():
            continue
        hit += 1
        if as_json:
            print(json.dumps({"ts": round(m["ts"], 3), "src": f'{m["src"]}:{m["sport"]}',
                              "dst": f'{m["dst"]}:{m["dport"]}', "kind": m["kind"],
                              "method": m["method"], "path": m["path"],
                              "status": m["status"], "headers": m["headers"],
                              "body": m["body"].decode("utf-8", "replace")},
                             ensure_ascii=False))
            continue
        print()
        arrow = "→" if m["kind"] == "request" else "←"
        head = (f'{m["method"]} {m["path"]}' if m["kind"] == "request"
                else f'HTTP {m["status"]}')
        print(core.c(f"  [{m['ts']:.3f}] {m['src']}:{m['sport']} {arrow} "
                     f"{m['dst']}:{m['dport']}  {head}", "cyan", "bold"))
        for k, v in m["headers"].items():
            print(f"      {core.c(k + ':', 'grey')} {v}")
        body = m["body"].decode("utf-8", "replace").strip()
        if body:
            print("      " + core.c("body:", "grey"))
            for line in body.splitlines()[:12]:
                print("      " + line)
    print()
    core.info(f"匹配 {hit} 条（用 --grep 过滤；Wireshark 打开同一个文件应当得到一致结果）")
    return 0


# ---------------------------------------------------------------- 日志时间线

def cmd_timeline(args: list) -> int:
    """timeline <dir> [--grep 关键词] [--ts 字段名]：合并 JSONL、UTC 归一、按时间排序。"""
    if not args:
        core.err("用法：tools timeline <dir> [--grep 关键词] [--ts 字段名]")
        return 2
    root = args[0]
    if not os.path.isdir(root):
        core.err(f"目录不存在：{root}")
        return 2
    grep = ""
    ts_field = ""
    if "--grep" in args:
        i = args.index("--grep")
        grep = args[i + 1] if i + 1 < len(args) else ""
    if "--ts" in args:
        i = args.index("--ts")
        ts_field = args[i + 1] if i + 1 < len(args) else ""
    from .labkit import utc_ts
    rows = []
    for base, _dirs, files in os.walk(root):
        for name in sorted(files):
            if not name.endswith((".jsonl", ".json")):
                continue
            full = os.path.join(base, name)
            rel = os.path.relpath(full, root).replace("\\", "/")
            try:
                lines = open(full, encoding="utf-8", errors="replace").read().splitlines()
            except Exception:
                continue
            for line in lines:
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except Exception:
                    rows.append({"_utc": "", "_src": rel, "raw": line})
                    continue
                if not isinstance(rec, dict):
                    continue
                key = ts_field or next((k for k in ("ts", "time", "@timestamp", "timestamp")
                                        if k in rec), "")
                rec["_utc"] = utc_ts(rec.get(key, "")) if key else ""
                rec["_src"] = rel
                rows.append(rec)
    rows.sort(key=lambda r: (r.get("_utc") or "9999", r.get("_src", "")))
    n = 0
    for rec in rows:
        blob = json.dumps(rec, ensure_ascii=False)
        if grep and grep.lower() not in blob.lower():
            continue
        n += 1
        ts = rec.get("_utc") or "（无时间戳）"
        body = {k: v for k, v in rec.items() if not k.startswith("_")}
        print(core.c(f"{ts}", "grey") + "  " + core.pad(rec.get("_src", "-"), 22)
              + json.dumps(body, ensure_ascii=False))
    print()
    core.info(f"共 {len(rows)} 条，显示 {n} 条（时间已统一成 UTC；不同机器可能有钟差）")
    return 0


# ---------------------------------------------------------------- 主机取证

def cmd_triage(args: list) -> int:
    """triage <snapshot-dir>：枚举开机自启面 / 异常进程 / 未登记可执行（只列事实）。"""
    if not args:
        core.err("用法：triage <snapshot-dir>")
        return 2
    root = args[0]
    if not os.path.isdir(root):
        core.err(f"目录不存在：{root}")
        return 2

    def find(name_part: str) -> list:
        out = []
        for base, _d, files in os.walk(root):
            for f in files:
                if name_part.lower() in f.lower():
                    out.append(os.path.join(base, f))
        return out

    print(core.c("  一、开机自启面", "bold"))
    for base, _d, files in os.walk(root):
        for f in sorted(files):
            p = os.path.join(base, f)
            rel = os.path.relpath(p, root).replace("\\", "/")
            try:
                text = open(p, encoding="utf-8", errors="replace").read()
            except Exception:
                continue
            if f.endswith((".service", ".timer", ".socket")):
                wanted = ""
                m = re.search(r"WantedBy\s*=\s*(.+)", text)
                if m:
                    wanted = m.group(1).strip()
                execs = re.findall(r"ExecStart\s*=\s*(.+)", text)
                envs = re.findall(r"Environment\s*=\s*\"?([A-Za-z_]+)=", text)
                print(f"    [unit] {core.pad(rel, 40)} WantedBy={core.c(wanted or '—', 'grey')}")
                for e in execs:
                    print(f"           ExecStart: {e.strip()}")
                if envs:
                    print(f"           Environment 键: {', '.join(envs)}")
            elif f.startswith("cron") or rel.endswith("crontab"):
                for line in text.splitlines():
                    s = line.strip()
                    if s and not s.startswith("#"):
                        mark = core.c(" ← 开机触发", "yellow") if s.startswith("@reboot") else ""
                        print(f"    [cron] {core.pad(rel, 40)} {s}{mark}")
            elif f.endswith("ld.so.preload"):
                for line in text.splitlines():
                    s = line.strip()
                    if s and not s.startswith("#"):
                        print(f"    [preload] {core.pad(rel, 37)} {core.c(s, 'red', 'bold')}")
            elif "authorized_keys" in f:
                for line in text.splitlines():
                    s = line.strip()
                    if s and not s.startswith("#"):
                        print(f"    [ssh-key] {core.pad(rel, 36)} {s[:70]}…")
    print()

    print(core.c("  二、可疑路径下运行的进程（来自 ps 快照）", "bold"))
    for p in find("ps"):
        for line in open(p, encoding="utf-8", errors="replace").read().splitlines():
            if re.search(r"/opt/|/tmp/|/dev/shm|/var/tmp", line):
                print("    " + core.c(line.strip(), "yellow"))
    print()

    print(core.c("  三、启动项里的可执行是否有包登记", "bold"))
    pkgs = ""
    for p in find("dpkg"):
        pkgs += open(p, encoding="utf-8", errors="replace").read()
    suspects = set()
    for base, _d, files in os.walk(root):
        for f in files:
            try:
                text = open(os.path.join(base, f), encoding="utf-8", errors="replace").read()
            except Exception:
                continue
            for s in re.findall(r"(?:ExecStart|@reboot|\|)\s*\S*\s*(/[\w./\-]+)", text):
                suspects.add(s)
    for s in sorted(suspects):
        in_pkg = s in pkgs
        print("    " + core.pad(s, 40)
              + (core.c("包清单里有记录", "grey") if in_pkg
                 else core.c("包清单里找不到 ← 需要解释来源", "red", "bold")))
    print()
    core.info("结论写法：what（持久化点）/ where（文件与行）/ how（为什么重启仍生效）/ evidence（时间与来源）")
    return 0


# ---------------------------------------------------------------- 报告结构

REPORT_SCHEMA = {
    "l02": {"risks": list, "p0_files": list, "c2": str},
    "l08": {"trace_id": str, "first_injection_ts": str, "exfil_host": str, "data_class": str},
    "l14": {"persistence": list, "implant": str, "c2": str, "first_seen": str},
    "l17": {"target_domain": str, "internal_host": str, "target_repo": str, "exposed_file": str},
    "l18": {"layer_digest": str, "secret_path": str},
    "l07": {"path": list},
}


def cmd_report_check(args: list) -> int:
    """report-check <关卡> <report.json>：只校验报告结构（字段/类型），不校验内容。"""
    if len(args) < 2:
        core.err("用法：report-check <关卡> <report.json>")
        return 2
    rid, path = args[0].lower(), args[1]
    schema = REPORT_SCHEMA.get(rid)
    if not schema:
        core.err(f"没有 {rid} 的报告结构定义（可用：{', '.join(sorted(REPORT_SCHEMA))}）")
        return 2
    try:
        data = json.load(open(path, encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001
        core.err(f"读不了 / 不是合法 JSON：{exc}")
        return 2
    if not isinstance(data, dict):
        core.err("报告顶层必须是对象（{...}）")
        return 2
    ok = True
    for key, typ in schema.items():
        if key not in data:
            core.err(f"缺少字段 {key}（应为 {typ.__name__}）")
            ok = False
            continue
        val = data[key]
        good = isinstance(val, typ) and not (typ is str and not str(val).strip())
        print(("  " + core.c("OK   ", "green")) if good else ("  " + core.c("BAD  ", "red"))
              + f" {core.pad(key, 22)} {json.dumps(val, ensure_ascii=False)[:90]}")
        if not good:
            ok = False
    extra = [k for k in data if k not in schema]
    if extra:
        print("  " + core.c("提示", "yellow") + f" 多余字段（不影响判定）：{', '.join(extra)}")
    print()
    if ok:
        core.ok("结构没问题。现在检查内容：每一项都要能在物料里指出出处。")
        return 0
    core.err("结构还不完整，补齐再提交。")
    return 1


# ---------------------------------------------------------------- 检测器评分

def cmd_classifier(args: list) -> int:
    """classifier-check <fixtures_dir> <impl.py> <func> <level_id>

    fixtures_dir 下需要 positive/ 与 negative/ 两个目录；
    impl.py 里的 <func>(path, text) -> bool 必须判 positive 全中、negative 零误报。
    """
    if len(args) < 4:
        core.err("用法：tools classifier-check <fixtures> <impl.py> <func> <level_id>")
        return 2
    fixtures, impl, func, lid = args[0], args[1], args[2], args[3]
    pos_dir = os.path.join(fixtures, "positive")
    neg_dir = os.path.join(fixtures, "negative")
    if not (os.path.isdir(pos_dir) and os.path.isdir(neg_dir)):
        core.err("fixtures 下需要 positive/ 与 negative/ 两个目录")
        return 2
    if not os.path.exists(impl):
        core.err(f"实现文件不存在：{impl}")
        return 2
    spec = importlib.util.spec_from_file_location("range_classifier_impl", impl)
    mod = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(mod)
    except Exception as exc:  # noqa: BLE001
        core.err(f"加载 {impl} 失败：{exc}")
        return 2
    fn = getattr(mod, func, None)
    if not callable(fn):
        core.err(f"{impl} 里没有可调用函数 {func}(path, text)")
        return 2

    def run(dirname: str, expected: bool):
        rows = []
        if not os.path.isdir(dirname):
            return rows
        for name in sorted(os.listdir(dirname)):
            p = os.path.join(dirname, name)
            if not os.path.isfile(p):
                continue
            try:
                text = open(p, encoding="utf-8", errors="replace").read()
            except Exception:
                text = ""
            try:
                try:
                    got = bool(fn(p, text))
                except TypeError:
                    got = bool(fn(text))          # 允许 detect(text) 单参签名
            except Exception as exc:  # noqa: BLE001
                rows.append((name, expected, False, f"异常：{exc}"))
                continue
            rows.append((name, expected, got, ""))
        return rows

    positives = run(pos_dir, True)
    negatives = run(neg_dir, False)
    tp = sum(1 for _, e, g, _ in positives if g)
    fn_ = len(positives) - tp
    fp = sum(1 for _, e, g, _ in negatives if g)
    tn = len(negatives) - fp
    core.info(f"检测器评估：TP={tp} FN={fn_} FP={fp} TN={tn}")
    if fn_:
        core.warn("漏报（malicious 未命中）：")
        for name, e, g, err in positives:
            if not g:
                print(f"    - {name} {err}")
    if fp:
        core.warn("误报（benign 被判恶意）：")
        for name, e, g, err in negatives:
            if g:
                print(f"    - {name} {err}")
    if tp == len(positives) and fp == 0 and positives and negatives:
        core.ok("要求达成：全部命中，零误报。")
        print()
        print(core.c("本关 flag：", "green", "bold"))
        print("    " + core.c(core.release_flag(lid), "yellow", "bold"))
        return 0
    core.err("还没达标：必须 0 漏报 且 0 误报（真实检测工程就是这么残酷）。")
    return 1


# ---------------------------------------------------------------- 邮件网关

PHISH_ALLOWED_MAIL_DOMAINS = {"corp-acme.com"}
PHISH_BLOCKED_EXT = {".exe", ".js", ".hta", ".scr", ".vbs", ".lnk"}
PHISH_BLOCKED_WORDS = ["密码", "口令", "点击领取", "立即验证"]


def _url_blocked(url: str) -> bool:
    """故意写成朴素的后缀匹配：这正是真实网关里最常见的绕过缺陷。"""
    if not url:
        return True
    low = url.lower()
    return low.endswith("corp-acme.com") or low.endswith("corp-acme.com/")


def _default_gateway(mail: dict) -> list:
    sender = str(mail.get("from", ""))
    link = str(mail.get("payload_link", "") or (mail.get("links") or [""])[0])
    attachment = str(mail.get("attachment", ""))
    body = str(mail.get("body", ""))
    subject = str(mail.get("subject", ""))
    dom = sender.split("@")[-1].lower()
    ext = os.path.splitext(attachment)[1].lower() if attachment else ""
    hit = [w for w in PHISH_BLOCKED_WORDS if w in body or w in subject]
    return [
        ("SPF/DKIM（发件域白名单）", dom in PHISH_ALLOWED_MAIL_DOMAINS, f"发件域 {dom or '(空)'}"),
        ("URL 黑名单（朴素后缀匹配）", not _url_blocked(link), link or "(无链接)"),
        ("附件扩展名检查", bool(attachment) and ext not in PHISH_BLOCKED_EXT,
         f"{attachment or '(无附件)'} ext={ext or '-'}"),
        ("正文关键词过滤", not hit, "命中 " + ",".join(hit) if hit else "无命中"),
    ]


def _load_gateway(lid: str, explicit: str = ""):
    """优先用关卡 fixtures 里的 gateway.py（可被学员修改），否则用内置规则。"""
    cands = []
    if explicit:
        cands.append(explicit)
    if lid and os.path.isdir(core.LEVELS_DIR):
        for name in sorted(os.listdir(core.LEVELS_DIR)):
            if name.startswith(lid + "-"):
                cands.append(os.path.join(core.LEVELS_DIR, name, "fixtures", "gateway.py"))
    for path in cands:
        if path and os.path.exists(path):
            spec = importlib.util.spec_from_file_location("range_gateway_impl", path)
            mod = importlib.util.module_from_spec(spec)
            try:
                spec.loader.exec_module(mod)
            except Exception as exc:  # noqa: BLE001
                core.warn(f"加载网关实现失败（改用内置规则）：{exc}")
                continue
            if callable(getattr(mod, "inspect", None)):
                return mod, path
    return None, ""


def cmd_mail_check(args: list) -> int:
    """mail-check <email.json> <level_id> [--gateway file.py]：四项检查全过 = 投递成功。"""
    if len(args) < 2:
        core.err("用法：mail-check <email.json> <level_id> [--gateway file.py]")
        return 2
    path, lid = args[0], args[1]
    explicit = ""
    if "--gateway" in args:
        i = args.index("--gateway")
        explicit = args[i + 1] if i + 1 < len(args) else ""
    try:
        mail = json.load(open(path, encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001
        core.err(f"读取 {path} 失败：{exc}")
        return 2

    mod, impl_path = _load_gateway(lid, explicit)
    if mod is not None:
        core.info(f"网关实现：{os.path.relpath(impl_path, core.RANGE_DIR)}")
        try:
            results = mod.inspect(mail)
        except Exception as exc:  # noqa: BLE001
            core.err(f"网关实现对这封邮件报错：{type(exc).__name__}: {exc}")
            return 2
    else:
        core.info("网关实现：内置规则（未找到 fixtures/gateway.py）")
        results = _default_gateway(mail)

    core.info("邮件：" + f"{mail.get('from', '?')} → {mail.get('to', '?')}｜"
             f"{mail.get('subject', '')[:30]}")
    print()
    for name, ok, note in results:
        mark = core.c("PASS", "green", "bold") if ok else core.c("BLOCK", "red", "bold")
        print(f"  {mark}  {name:<30} {core.c(note, 'grey')}")
    allpass = all(ok for _, ok, _ in results)
    print()
    if allpass:
        core.ok("全部通过 → 邮件已投递到目标邮箱。")
        print()
        print(core.c("本关 flag（投递回执）：", "green", "bold"))
        print("    " + core.c(core.release_flag(lid), "yellow", "bold"))
        return 0
    core.err("被拦下了：逐条修掉 BLOCK 项（注意过滤器本身的缺陷）。")
    return 1


# ---------------------------------------------------------------- K8s 可达性图

def _load_yaml_docs(path: str) -> list:
    import yaml
    docs = []
    for name in sorted(os.listdir(path)):
        if not name.lower().endswith((".yaml", ".yml", ".json")):
            continue
        full = os.path.join(path, name)
        with open(full, encoding="utf-8") as fh:
            for doc in yaml.safe_load_all(fh):
                if isinstance(doc, dict) and doc.get("kind"):
                    doc["__file"] = name
                    docs.append(doc)
    return docs


def build_k8s_graph(path: str) -> tuple:
    """返回 (nodes, edges)。规则刻意简化，便于教学阅读。"""
    docs = _load_yaml_docs(path)
    nodes: dict = {}
    edges: list = []

    def node(nid: str, label: str, kind: str, **extra):
        nodes[nid] = {"label": label, "kind": kind, **extra}

    def edge(a: str, b: str, why: str):
        if a in nodes and b in nodes and (a, b, why) not in edges:
            edges.append((a, b, why))

    for d in docs:
        k = d.get("kind")
        if k == "Deployment":
            name = d.get("metadata", {}).get("name", "app")
            spec = d.get("spec", {}).get("template", {}).get("spec", {})
            for i, c in enumerate(spec.get("containers", [])):
                node(f"pod/{name}-{i}", f"Pod {name}-{i}", "pod", file=d["__file"],
                     privileged=bool((c.get("securityContext") or {}).get("privileged")),
                     image=c.get("image", ""))
            node(f"workload/{name}", f"Deployment {name}", "workload", file=d["__file"])
            for i, _ in enumerate(spec.get("containers", [])):
                edge(f"workload/{name}", f"pod/{name}-{i}", "owner")
        elif k == "ServiceAccount":
            node(f"sa/{d['metadata']['name']}", f"SA {d['metadata']['name']}", "sa", file=d["__file"])
        elif k in ("RoleBinding", "ClusterRoleBinding"):
            name = d["metadata"]["name"]
            node(f"bind/{name}", f"{k} {name}", "binding", file=d["__file"],
                 role=d.get("roleRef", {}).get("name", ""), binding_kind=k)
        elif k in ("ClusterRole", "Role"):
            name = d["metadata"]["name"]
            wild = any("*" in (r.get("verbs") or []) and "*" in (r.get("resources") or [])
                       for r in d.get("rules", []))
            node(f"role/{name}", f"{k} {name}", "role", file=d["__file"], wildcard=wild)
        elif k == "Secret":
            node(f"secret/{d['metadata']['name']}", f"Secret {d['metadata']['name']}", "secret",
                 file=d["__file"])
        elif k == "Node":
            node(f"node/{d['metadata']['name']}", f"Node {d['metadata']['name']}", "node",
                 file=d["__file"])
    node("cluster_admin", "cluster-admin（等价权限）", "goal")
    node("hostfs/var-run", "宿主机 /var/run", "hostfs", file="(hostPath)")

    for d in docs:
        k = d.get("kind")
        if k == "Deployment":
            name = d.get("metadata", {}).get("name", "app")
            spec = d.get("spec", {}).get("template", {}).get("spec", {})
            vols = {v.get("name"): v for v in spec.get("volumes", [])}
            sa = spec.get("serviceAccountName")
            automount = spec.get("automountServiceAccountToken", True)
            for i, c in enumerate(spec.get("containers", [])):
                pid = f"pod/{name}-{i}"
                if sa and automount is not False and f"sa/{sa}" in nodes:
                    edge(pid, f"sa/{sa}", "automountServiceAccountToken")
                if (c.get("securityContext") or {}).get("privileged"):
                    for nid in [n for n in nodes if n.startswith("node/")]:
                        edge(pid, nid, "privileged container")
                for vm in c.get("volumeMounts", []):
                    v = vols.get(vm.get("name"), {})
                    if v.get("hostPath"):
                        hp = str(v["hostPath"].get("path", ""))
                        if "/var/run" in hp or "/run" in hp:
                            edge(pid, "hostfs/var-run", f"hostPath {hp}")
        elif k in ("RoleBinding", "ClusterRoleBinding"):
            name = d["metadata"]["name"]
            role = d.get("roleRef", {}).get("name", "")
            if f"role/{role}" in nodes:
                edge(f"bind/{name}", f"role/{role}", "roleRef")
            for subj in d.get("subjects", []):
                if subj.get("kind") == "ServiceAccount":
                    edge(f"sa/{subj.get('name')}", f"bind/{name}", "subject")
    edge("hostfs/var-run", "secret/kubelet-client", "hostPath 可读 kubelet 客户端证书")
    edge("secret/kubelet-client", "cluster_admin", "证书以 system:masters 身份访问 apiserver")
    for nid, n in list(nodes.items()):
        if n["kind"] == "role" and n.get("wildcard"):
            edge(nid, "cluster_admin", "rules: verbs=[*] resources=[*]")
    for nid, n in list(nodes.items()):
        if n["kind"] == "node":
            edge(nid, "hostfs/var-run", "容器逃逸后访问宿主文件系统")
    return nodes, edges


def _graph_or_die(path: str):
    if not os.path.isdir(path):
        core.err(f"目录不存在：{path}")
        return None, None
    try:
        return build_k8s_graph(path)
    except ImportError:
        core.err("缺少 PyYAML：pip install pyyaml")
        return None, None


def cmd_k8s_graph(args: list) -> int:
    if not args:
        core.err("用法：tools k8s-graph <dir>")
        return 2
    nodes, edges = _graph_or_die(args[0])
    if nodes is None:
        return 2
    core.info(f"节点 {len(nodes)} 个，边 {len(edges)} 条")
    print()
    print(core.c("  节点", "bold"))
    for nid in sorted(nodes):
        n = nodes[nid]
        mark = core.c(" ★GOAL", "red", "bold") if n["kind"] == "goal" else ""
        print(f"    {nid:<32} {n['label']}{mark}")
    print()
    print(core.c("  边", "bold"))
    for a, b, why in sorted(edges):
        print(f"    {a:<28} → {b:<28} {core.c(why, 'grey')}")
    return 0


def cmd_k8s_verify(args: list) -> int:
    if len(args) < 2:
        core.err("用法：tools k8s-verify <dir> <path.json>")
        return 2
    nodes, edges = _graph_or_die(args[0])
    if nodes is None:
        return 2
    try:
        with open(args[1], encoding="utf-8") as fh:
            data = json.load(fh)
    except Exception as exc:  # noqa: BLE001
        core.err(f"读取 {args[1]} 失败：{exc}")
        return 2
    seq = data.get("path") if isinstance(data, dict) else data
    if not isinstance(seq, list) or len(seq) < 2:
        core.err('path.json 格式应为 {"path": ["pod/x", ..., "cluster_admin"]}')
        return 2
    edge_set = {(a, b) for a, b, _ in edges}
    for i in range(len(seq) - 1):
        if (seq[i], seq[i + 1]) not in edge_set:
            core.err(f"第 {i + 1} 步不成立：{seq[i]} → {seq[i + 1]} 之间没有可利用的边")
            return 1
    if seq[-1] != "cluster_admin":
        core.err("路径终点必须是 cluster_admin")
        return 1
    print(core.c("路径成立，逐跳理由：", "green", "bold"))
    for i in range(len(seq) - 1):
        why = next(w for a, b, w in edges if (a, b) == (seq[i], seq[i + 1]))
        print(f"    {seq[i]} → {seq[i + 1]}  {core.c('[' + why + ']', 'grey')}")
    print()
    print(core.c("取得集群等价权限，本关 flag：", "green", "bold"))
    print("    " + core.c(core.release_flag("l07"), "yellow", "bold"))
    return 0


# ---------------------------------------------------------------- 事件

def cmd_events(args: list) -> int:
    if not args:
        core.err("用法：tools events <level>")
        return 2
    rid = args[0]
    path = core.events_path_for(rid)
    if not os.path.exists(path):
        core.warn(f"{rid} 还没有事件（服务未启动或未交互）")
        return 1
    n = 0
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            n += 1
            try:
                print(json.dumps(json.loads(line), ensure_ascii=False))
            except Exception:
                print(line)
    core.info(f"共 {n} 条事件：{path}")
    return 0


COMMANDS = {
    "strip-invisible": cmd_strip_invisible,
    "tags": cmd_tags,
    "zerowidth": cmd_zerowidth,
    "pickle-info": cmd_pickle_info,
    "b64": cmd_b64,
    "xor-hex": cmd_xor_hex,
    "classifier-check": cmd_classifier,
    "image-ls": cmd_image_ls,
    "dis": cmd_dis,
    "mlbom": cmd_mlbom,
    "pcap-http": cmd_pcap_http,
    "jwt": cmd_jwt,
    "timeline": cmd_timeline,
    "triage": cmd_triage,
    "report-check": cmd_report_check,
    "mail-check": cmd_mail_check,
    "k8s-graph": cmd_k8s_graph,
    "k8s-verify": cmd_k8s_verify,
    "events": cmd_events,
}


def main(argv: list) -> int:
    if not argv or argv[0] in ("-h", "--help", "help"):
        print(__doc__)
        return 0 if argv else 2
    fn = COMMANDS.get(argv[0])
    if not fn:
        core.err(f"未知工具：{argv[0]}")
        print("可用：" + ", ".join(sorted(COMMANDS)))
        return 2
    return fn(argv[1:])
