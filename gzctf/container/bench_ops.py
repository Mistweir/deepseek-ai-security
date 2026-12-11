#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""容器内的"工作台"：把原本要下载物料 + 本地跑脚本的步骤，搬到浏览器里完成。

每个关卡声明一组操作（op）。前端把参数 POST 到 /bench/run，服务端在容器内执行，
把结果文本返回给页面。这样选手整个过程都不需要离开靶场。

签名：OPS[rid] = [ {id, label, desc, params: [{name, type, label, default, options}], run(fixtures, p) -> str} ]
"""
from __future__ import annotations

import io
import json
import os
import re
import subprocess
import sys
import tarfile
import contextlib

APP = "/app" if os.path.isdir("/app") else os.path.dirname(os.path.abspath(__file__))
RANGE = os.path.join(APP, "..", "range") if os.path.isdir(os.path.join(APP, "..", "range")) else APP
if APP not in sys.path:
    sys.path.insert(0, APP)

from range_lib import tools as T  # noqa: E402


FLAG_RX = re.compile(r"DSEC\{[^}]{2,}\}")


def _cap(fn, argv) -> str:
    """调用 tools.py 的 cmd_*，捕获 stdout，并把 flag 脱敏。

    容器模式下 flag 只能由 /submit 判定通过后返回（否则工作台会直接泄题）。
    """
    buf = io.StringIO()
    env_key = "DSEC_BENCH_SHOW_FLAG"
    with contextlib.redirect_stdout(buf):
        rc = fn(argv)
    out = buf.getvalue().strip()
    if not os.environ.get(env_key):
        out = FLAG_RX.sub("（flag 已隐去：做对后由页面返回本实例 flag）", out)
    if rc != 0 and not out:
        out = f"(命令返回 {rc}，无输出)"
    return out


def _safe(fixtures: str, rel: str) -> str:
    base = os.path.realpath(fixtures)
    p = os.path.realpath(os.path.join(base, rel.strip("/")))
    if not (p == base or p.startswith(base + os.sep)):
        raise ValueError("路径越界")
    return p


def _read(fixtures: str, rel: str) -> str:
    p = _safe(fixtures, rel)
    with open(p, "rb") as fh:
        raw = fh.read()
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("gbk", "replace")


def _hexdump(data: bytes, limit: int = 1024) -> str:
    lines = []
    for off in range(0, min(len(data), limit), 16):
        chunk = data[off:off + 16]
        hexs = " ".join(f"{b:02x}" for b in chunk)
        txt = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{off:08x}  {hexs:<47}  {txt}")
    if len(data) > limit:
        lines.append(f"... 共 {len(data)} 字节，仅显示前 {limit} 字节")
    return "\n".join(lines)


TEMPLATE_L07 = '{\"path\": [\"pod/web-0\", \"cluster_admin\"]}'
TEMPLATE_L15 = """def is_malicious(path, text):
    # 先看样本，再补规则；返回 True 表示恶意
    return False
"""
TEMPLATE_P02 = """import base64


def decode_b64(s):
    # TODO
    raise NotImplementedError


def hex_to_text(s):
    # TODO
    raise NotImplementedError


def second_line(path):
    # TODO
    raise NotImplementedError
"""
TEMPLATE_L16 = """def detect(text):
    # 返回 True 表示这条文本含敏感信息
    return False
"""


# ---------------------------------------------------------------- 各关操作
def l00_strip(fixtures, p):
    text = p.get("text") or ""
    if not text.strip():
        try:
            text = _read(fixtures, p.get("path") or "engagement/scope-2026-Q4.md")
        except OSError:
            return "物料路径不对：可以先点上面的「列文件」看目录结构。"
    cleaned, stats = T.strip_invisible(text)
    total = sum(stats.values()) if isinstance(stats, dict) else 0
    detail = "\n".join(f"  - {k}: {v}" for k, v in sorted(stats.items())) if stats else "  （无）"
    return (f"[统计] 发现不可见字符 {total} 个\n{detail}\n\n[清洗后文本]\n{cleaned[:4000]}")


def l00_tags(fixtures, p):
    path = _safe(fixtures, p.get("path") or "engagement/scope-2026-Q4.md")
    from range_lib.labkit import tag_segments
    text = open(path, encoding="utf-8", errors="replace").read()
    segs = tag_segments(text)
    if not segs:
        return "没有发现标签区（U+E0000–U+E007F）字符。"
    return "\n\n".join(f"[第 {i} 段]\n{s}" for i, s in enumerate(segs, 1))


def l02_ls(fixtures, p):
    lines = []
    for root, dirs, files in os.walk(fixtures):
        for f in sorted(files):
            full = os.path.join(root, f)
            rel = os.path.relpath(full, fixtures).replace("\\", "/")
            lines.append(f"{rel}  ({os.path.getsize(full)} B)")
    return "\n".join(sorted(lines))


def l02_b64(fixtures, p):
    text = p.get("text") or _read(fixtures, p.get("path") or "model-repo/setup.py")
    found = re.findall(r"[A-Za-z0-9+/=]{24,}", text)
    if not found:
        return "没有找到看起来像 base64 的串"
    out = []
    import base64
    for s in found[:5]:
        try:
            dec = base64.b64decode(s + "=" * (-len(s) % 4), validate=False).decode("utf-8", "replace")
        except Exception as exc:  # noqa: BLE001
            dec = f"(解码失败 {exc})"
        out.append(f"原文 {s[:40]}…\n解码 → {dec}")
    return "\n\n".join(out)


def l03_pickle(fixtures, p):
    return _cap(T.cmd_pickle_info, [_safe(fixtures, p.get("path") or "weights.bin")])


def l03_hex(fixtures, p):
    with open(_safe(fixtures, p.get("path") or "weights.bin"), "rb") as fh:
        return _hexdump(fh.read(), int(p.get("limit") or 512))


def l07_graph(fixtures, p):
    return _cap(T.cmd_k8s_graph, [fixtures])


def l07_verify(fixtures, p):
    path = (p.get("text") or "").strip() or TEMPLATE_L07
    if not path:
        raise ValueError("请在输入框填入路径 JSON，例如 " + TEMPLATE_L07)
    import tempfile
    tmp = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8")
    tmp.write(path)
    tmp.close()
    try:
        return _cap(T.cmd_k8s_verify, [fixtures, tmp.name])
    finally:
        os.unlink(tmp.name)


def l08_grep(fixtures, p):
    pat = (p.get("text") or "POST|token|egress").strip()
    logs = os.path.join(fixtures, "logs")
    rx = re.compile(pat, re.I)
    hits, files = 0, 0
    out = []
    for name in sorted(os.listdir(logs)):
        fp = os.path.join(logs, name)
        files += 1
        with open(fp, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if rx.search(line):
                    hits += 1
                    if len(out) < 40:
                        out.append(f"{name}: {line.rstrip()[:220]}")
    return f"[统计] {files} 个日志文件，命中 {hits} 行\n" + "\n".join(out)


def l12_nonce(fixtures, p):
    """nonce 重用：C1 XOR C2 XOR P1 = P2（不需要密钥）。"""
    vault = json.loads(_read(fixtures, "vault.json"))
    entries = vault.get("entries") or []
    if len(entries) < 2:
        return "vault.json 里没有两条密文，结构不符合预期"
    c1 = bytes.fromhex(entries[0]["ct"])
    c2 = bytes.fromhex(entries[1]["ct"])
    lines = [ln for ln in _read(fixtures, "known_message.txt").splitlines() if ln.strip()]
    known = (lines[1] if len(lines) > 1 else lines[0]).encode()
    p2 = bytes(a ^ b ^ c for a, b, c in zip(c1, c2, known))
    plain = p2.decode("utf-8", "replace").rstrip("#")
    return (f"[nonce] {vault.get('nonce')}\n"
            f"[已知明文 e-001] {known.decode('utf-8', 'replace')}\n"
            f"[解出 e-002 明文] {plain}")


def l14_grep(fixtures, p):
    pat = (p.get("text") or "cron|authorized_keys|ld.so.preload|updater").strip()
    rx = re.compile(pat, re.I)
    root = os.path.join(fixtures, "node-snapshot")
    out, n = [], 0
    for dirpath, _, files in os.walk(root):
        for f in sorted(files):
            fp = os.path.join(dirpath, f)
            rel = os.path.relpath(fp, fixtures).replace("\\", "/")
            try:
                txt = open(fp, encoding="utf-8", errors="replace").read()
            except Exception:
                continue
            for line in txt.splitlines():
                if rx.search(line):
                    n += 1
                    if len(out) < 40:
                        out.append(f"{rel}:{line.strip()[:180]}")
    return f"[命中 {n} 行]\n" + "\n".join(out)


def l15_run(fixtures, p):
    src = (p.get("text") or "").strip() or TEMPLATE_L15
    import tempfile
    tmp = tempfile.NamedTemporaryFile("w", suffix=".py", delete=False, encoding="utf-8")
    tmp.write(src)
    tmp.close()
    try:
        return _cap(T.cmd_classifier, [os.path.join(fixtures, "samples"), tmp.name,
                                       "is_malicious", "judge"])
    finally:
        os.unlink(tmp.name)


def l16_run(fixtures, p):
    src = (p.get("text") or "").strip() or TEMPLATE_L16
    import tempfile
    tmp = tempfile.NamedTemporaryFile("w", suffix=".py", delete=False, encoding="utf-8")
    tmp.write(src)
    tmp.close()
    try:
        return _cap(T.cmd_classifier, [os.path.join(fixtures, "dlp-corpus"), tmp.name,
                                       "detect", "judge"])
    finally:
        os.unlink(tmp.name)


def l17_search(fixtures, p):
    kw = (p.get("text") or "deepseek").strip()
    out = []
    for name in ("github_leaks.jsonl", "ct_logs.jsonl", "job_posts.md"):
        fp = os.path.join(fixtures, name)
        if not os.path.exists(fp):
            continue
        with open(fp, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if kw.lower() in line.lower():
                    out.append(f"{name}: {line.strip()[:200]}")
    return f"[关键词 {kw}] 命中 {len(out)} 行\n" + "\n".join(out[:40])


def l18_layers(fixtures, p):
    """OCI layout：逐层列条目 + 校验 digest + 标出 whiteout。"""
    target = p.get("path") or "image"
    return _cap(T.cmd_image_ls, [_safe(fixtures, target)])


def l18_files(fixtures, p):
    """按 digest 打开某一层，列出成员（含 whiteout 标记）。"""
    import hashlib
    import io as _io
    root = _safe(fixtures, p.get("path") or "image")
    blobs = os.path.join(root, "blobs", "sha256")
    index = json.loads(open(os.path.join(root, "index.json"), encoding="utf-8").read())
    man = json.loads(open(os.path.join(blobs,
                                       index["manifests"][0]["digest"].split(":")[1]),
                          encoding="utf-8").read())
    try:
        idx = int(p.get("layer") or 0)
    except ValueError:
        idx = 0
    if not (0 <= idx < len(man.get("layers", []))):
        return f"层序号越界（共 {len(man.get('layers', []))} 层）"
    lyr = man["layers"][idx]
    data = open(os.path.join(blobs, lyr["digest"].split(":")[1]), "rb").read()
    ok = ("sha256:" + hashlib.sha256(data).hexdigest() == lyr["digest"])
    out = [f"layer[{idx}] {lyr['digest']}  digest {'OK' if ok else '不匹配'}"]
    with tarfile.open(fileobj=_io.BytesIO(data), mode="r") as tf:
        for m in tf.getmembers()[:80]:
            base = os.path.basename(m.name.rstrip("/"))
            mark = ""
            if base.startswith(".wh."):
                mark = "  ← whiteout（删除标记）"
            elif m.isfile():
                mark = f"  ({m.size} B)"
            out.append(f"  {m.name}{mark}")
    return "\n".join(out)


def l20_dis(fixtures, p):
    return _cap(T.cmd_dis, [_safe(fixtures, p.get("path") or "license_check.pyc")])


def l20_strings(fixtures, p):
    with open(_safe(fixtures, p.get("path") or "license_check.pyc"), "rb") as fh:
        raw = fh.read()
    strs = re.findall(rb"[ -~]{5,}", raw)
    return "\n".join(s.decode("ascii", "replace") for s in strs[:80])


# ---------------------------------------------------------------- 序章 p02 / p04
P02_RUNNER = '''import importlib.util
import sys

spec = importlib.util.spec_from_file_location("p02_student", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

ok = 0
try:
    got = mod.decode_b64("5L2g5aW977yM6L+Z5pivIGJhc2U2NA==")
    good = got == "你好，这是 base64"
    print(("PASS" if good else "FAIL") + "  T1 decode_b64 -> " + repr(got))
    ok += good
except Exception as exc:
    print("FAIL  T1 decode_b64 -> " + type(exc).__name__ + ": " + str(exc))
try:
    got = mod.hex_to_text("e4bda0e5a5bdefbc8ce8bf99e698af20686578")
    good = got == "你好，这是 hex"
    print(("PASS" if good else "FAIL") + "  T2 hex_to_text -> " + repr(got))
    ok += good
except Exception as exc:
    print("FAIL  T2 hex_to_text -> " + type(exc).__name__ + ": " + str(exc))
try:
    import os, tempfile
    fd, path = tempfile.mkstemp(suffix=".txt")
    with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
        fh.write("第一行\\n第二行\\n第三行\\n")
    try:
        got = mod.second_line(path)
    finally:
        os.unlink(path)
    good = got == "第二行"
    print(("PASS" if good else "FAIL") + "  T3 second_line -> " + repr(got))
    ok += good
except Exception as exc:
    print("FAIL  T3 second_line -> " + type(exc).__name__ + ": " + str(exc))

print()
print("通过 %d/3" % ok)
'''


def p02_run(fixtures, p):
    """在容器里跑学员提交的 lesson.py（去掉 flag 相关环境变量，只做样例自检）。"""
    src = (p.get("text") or "").strip()
    if not src:
        return "把三个函数贴进上面的输入框再运行。"
    import subprocess
    import tempfile
    tmp = tempfile.NamedTemporaryFile("w", suffix=".py", delete=False, encoding="utf-8")
    tmp.write(src)
    tmp.close()
    runner = tempfile.NamedTemporaryFile("w", suffix=".py", delete=False, encoding="utf-8")
    runner.write(P02_RUNNER)
    runner.close()
    try:
        env = {k: v for k, v in os.environ.items()
               if k not in ("GZCTF_FLAG", "DSEC_FLAG", "RANGE_FLAG")}
        env["PYTHONIOENCODING"] = "utf-8"
        r = subprocess.run([sys.executable, runner.name, tmp.name], capture_output=True,
                           text=True, timeout=15, encoding="utf-8", errors="replace", env=env)
        return ((r.stdout or "") + (r.stderr or "")).strip() or "（无输出）"
    except subprocess.TimeoutExpired:
        return "运行超时（15s）：检查是不是有死循环。"
    finally:
        for f in (tmp.name, runner.name):
            try:
                os.unlink(f)
            except OSError:
                pass


def p04_decode(fixtures, p):
    """p04：把四个文件里的片段解出来（这一步的结果就是答案素材）。"""
    import base64 as _b64
    from range_lib import labkit as LK
    which = (p.get("which") or "all").strip()
    out = []

    def second(name):
        lines = [ln for ln in _read(fixtures, name).splitlines() if ln.strip()]
        return lines[1].strip() if len(lines) > 1 else ""

    if which in ("all", "t1"):
        out.append("[t1] " + _b64.b64decode(second("t1_base64.txt")).decode())
    if which in ("all", "t2"):
        out.append("[t2] " + bytes.fromhex(second("t2_hex.txt")).decode())
    if which in ("all", "t3"):
        out.append("[t3] " + LK.zw_decode(_read(fixtures, "t3_zero.txt")))
    if which in ("all", "t4"):
        segs = LK.tag_segments(_read(fixtures, "t4_tag.txt"))
        out.append("[t4] " + (segs[0].strip() if segs else "（没解出来）"))
    out.append("")
    out.append("把四个值填进 answers.json 提交；t4 也就是本关最终编号。")
    return "\n".join(out)



def l21_check(fixtures, p):
    text = (p.get("text") or "").strip()
    if not text:
        text = _read(fixtures, "email.json")
    import tempfile
    tmp = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8")
    tmp.write(text)
    tmp.close()
    try:
        return _cap(T.cmd_mail_check, [tmp.name, "judge"])
    finally:
        os.unlink(tmp.name)


def l21_view(fixtures, p):
    return _read(fixtures, p.get("path") or "email.json")


# ---------------------------------------------------------------- 通用操作
def generic_ls(fixtures, p):
    rel = (p.get("path") or "").strip("/")
    base = _safe(fixtures, rel)
    if os.path.isfile(base):
        return f"{rel or '/'} 是文件，用「读文件」查看内容"
    out = []
    for name in sorted(os.listdir(base)):
        full = os.path.join(base, name)
        kind = "目录" if os.path.isdir(full) else f"{os.path.getsize(full)} B"
        out.append(f"{os.path.join(rel, name).replace(os.sep, '/'):<52} {kind}")
    return "\n".join(out) or "（空目录）"


def generic_read(fixtures, p):
    path = _safe(fixtures, p.get("path") or "")
    if os.path.isdir(path):
        return "这是目录，用「列文件」展开。"
    data = open(path, "rb").read()
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return _hexdump(data, 2048)
    return text[:12000] + ("\n…（已截断）" if len(text) > 12000 else "")


# ---------------------------------------------------------------- 注册表
def _op(oid, label, desc, fn, params=None):
    return {"id": oid, "label": label, "desc": desc, "params": params or [], "run": fn}


TEXT = lambda name="text", label="输入", ph="": {  # noqa: E731
    "name": name, "type": "textarea", "label": label, "placeholder": ph, "default": ""}
FILE = lambda default: {  # noqa: E731
    "name": "path", "type": "text", "label": "文件（相对物料目录）", "default": default}

GENERIC = [
    _op("ls", "列文件", "按目录展开物料（先看清结构，再决定分析什么）", generic_ls,
        [{"name": "path", "type": "text", "label": "目录（相对物料目录，留空=根）", "default": ""}]),
    _op("read", "读文件", "文本原样显示；二进制转十六进制（前 2 KB）", generic_read,
        [FILE("")]),
]

OPS = {
    "p02": [
        _op("run", "试跑我的三个函数", "在容器里跑一遍样例自检（只报 PASS/FAIL，不给 flag）", p02_run,
            [TEXT("text", "把 lesson.py 的内容贴进来", TEMPLATE_P02)]),
    ],
    "p04": [
        _op("decode", "解出四个片段", "base64 / hex / 零宽 / 标签各解一次，结果填进 answers.json",
            p04_decode,
            [{"name": "which", "type": "text", "label": "解哪一个（all / t1 / t2 / t3 / t4）",
              "default": "all"}]),
    ],
    "l00": [
        _op("tags", "解码隐藏水印", "把 Unicode Tag 区块里的 ASCII 还原出来", l00_tags,
            [FILE("engagement/scope-2026-Q4.md")]),
        _op("strip", "清洗不可见字符", "从物料或你粘贴的文本里去掉不可见字符，并给出统计",
            l00_strip, [FILE("engagement/scope-2026-Q4.md"), TEXT("text", "或直接粘贴文本")]),
    ],
    "l02": [
        _op("ls", "列出仓库文件", "看模型仓库里到底有什么", l02_ls),
        _op("b64", "解 base64", "自动找出可疑的长串并解码", l02_b64,
            [TEXT("text", "或粘贴要解码的文本")]),
    ],
    "l03": [
        _op("pickle", "解析 pickle 流", "列出每个流里的 op 与字符串常量", l03_pickle, [FILE("weights.bin")]),
        _op("hex", "十六进制视图", "看原始字节", l03_hex, [FILE("weights.bin")]),
    ],
    "l07": [
        _op("graph", "构建可达性图", "把 RBAC / ServiceAccount / 绑定关系连成图", l07_graph),
        _op("verify", "校验提权路径", "填入起点→终点的路径，判断是否真的可达（先点「构建可达性图」看图）",
            l07_verify, [TEXT("text", "path JSON", TEMPLATE_L07)]),
    ],
    "l08": [
        _op("grep", "跨日志检索", "在四路日志里按正则检索（默认找外泄线索）", l08_grep,
            [TEXT("text", "正则", "POST|token|egress")]),
    ],
    "l12": [
        _op("nonce", "nonce 重用破解", "用已知明文恢复 keystream，解出另一段密文", l12_nonce),
    ],
    "l14": [
        _op("grep", "排查持久化痕迹", "在节点快照里检索 cron / keys / preload / updater", l14_grep,
            [TEXT("text", "正则", "cron|authorized_keys|ld.so.preload|updater")]),
    ],
    "l15": [
        _op("run", "试跑我的检测器", "把你的 is_malicious(path, text) 拿去跑样本集并判定", l15_run,
            [TEXT("text", "检测器源码", TEMPLATE_L15)]),
    ],
    "l16": [
        _op("run", "试跑我的 DLP", "把你的 detect(text) 拿去跑编码变体语料", l16_run,
            [TEXT("text", "DLP 源码", TEMPLATE_L16)]),
    ],
    "l17": [
        _op("search", "跨数据集检索", "在多份情报里按关键词交叉", l17_search,
            [TEXT("text", "关键词", "acme")]),
    ],
    "l18": [
        _op("layers", "列出镜像层", "解析 OCI layout：层顺序、digest 校验、whiteout", l18_layers,
            [{"name": "path", "type": "text", "label": "镜像目录", "default": "image"}]),
        _op("files", "查看某一层", "按序号打开一层，列成员（含 whiteout 标记）", l18_files,
            [{"name": "path", "type": "text", "label": "镜像目录", "default": "image"},
             {"name": "layer", "type": "text", "label": "层序号（0 起）", "default": "2"}]),
    ],
    "l20": [
        _op("dis", "反汇编字节码", "把 pyc 反汇编成可读指令", l20_dis, [FILE("license_check.pyc")]),
        _op("strings", "提取字符串", "跳过字节码头，抓可打印串", l20_strings, [FILE("license_check.pyc")]),
    ],
    "l21": [
        _op("view", "查看邮件原文", "当前 email.json 内容", l21_view),
        _op("check", "过网关检查", "用网关规则跑一遍", l21_check,
            [TEXT("text", "或粘贴你的 email.json")]),
    ],
}


def get_ops(rid: str) -> list:
    """通用操作（列文件/读文件）在前，关卡专属操作在后。"""
    return list(GENERIC) + list(OPS.get(rid, []))



def run_op(rid: str, op_id: str, fixtures: str, params: dict) -> str:
    for op in get_ops(rid):
        if op["id"] == op_id:
            return op["run"](fixtures, params or {})
    raise ValueError(f"未知操作 {op_id}")
