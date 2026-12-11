"""判分内部实现（不面向学员、不出现在命令行与网页里）。

v4 起靶场不再随附"给学员用的工具"：所有观察/分析都应该由学员用真实工具
（curl、浏览器 F12、Wireshark、jq、python -m pickletools、pip 安装的库……）
或者自己写的代码完成。这里只保留**判定答案**所必需的最小逻辑：

  strip_invisible(text)                不可见字符统计（l00 判分）
  walk_pickles(data)                   多段 pickle 的分段与全局名（l03 判分）
  mlbom(root)                          模型仓库组件清单（l02 判分）
  classifier_eval(fixtures, impl, fn)  检测器评分（l15/l16 判分）
  gateway_default(mail)                内置邮件网关规则（l21 兜底）
  mail_results(mail, gateway)          跑一遍网关四项检查（l21 判分）
  build_k8s_graph(dir) / check_path()  K8s 可达性图与路径校验（l07 判分）

这些函数**只返回数据**：不打印、不发 flag、不读关卡状态。
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import pickletools
import re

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


# ---------------------------------------------------------------- pickle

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


# ---------------------------------------------------------------- 模型仓库清单

SERIAL_KIND = {".bin": "pickle/legacy torch", ".pt": "torch pickle", ".pth": "torch pickle",
               ".ckpt": "torch pickle", ".pkl": "pickle", ".joblib": "joblib/pickle",
               ".h5": "HDF5", ".msgpack": "msgpack", ".npy": "numpy", ".npz": "numpy",
               ".safetensors": "safetensors（无代码执行）", ".onnx": "ONNX"}
BUILD_FILES = {"setup.py", "pyproject.toml", "setup.cfg", "MANIFEST.in"}
DEPS_FILES = {"requirements.txt", "requirements-dev.txt", "environment.yml", "Pipfile"}


def mlbom(root: str) -> list:
    """扫描一个模型仓库，返回组件清单（只陈述事实，不作风险判断）。"""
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
    return components


# ---------------------------------------------------------------- 检测器评分

def _load_fn(impl: str, func: str):
    spec = importlib.util.spec_from_file_location("range_classifier_impl", impl)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    fn = getattr(mod, func, None)
    if not callable(fn):
        raise AttributeError(f"{impl} 里没有可调用函数 {func}(path, text)")
    return fn


def classifier_eval(fixtures: str, impl: str, func: str) -> dict:
    """在 positive/negative 两个目录上跑检测器，返回评分。

    返回 {tp, fn, fp, tn, misses: [文件名], fps: [文件名], errors: [..], ok: bool}
    """
    pos_dir = os.path.join(fixtures, "positive")
    neg_dir = os.path.join(fixtures, "negative")
    fn = _load_fn(impl, func)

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
    return {
        "tp": tp, "fn": fn_, "fp": fp, "tn": tn,
        "misses": [f"{n} {e}".strip() for n, _, g, e in positives if not g],
        "fps": [n for n, _, g, _ in negatives if g],
        "errors": [f"{n}: {e}" for n, _, g, e in positives + negatives if e],
        "ok": bool(positives) and bool(negatives) and tp == len(positives) and fp == 0,
        "n_pos": len(positives), "n_neg": len(negatives),
    }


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


def gateway_default(mail: dict) -> list:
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


def load_gateway(path: str):
    """加载一个 gateway.py（有 inspect(mail) 即可），失败返回 (None, 原因)。"""
    if not path or not os.path.exists(path):
        return None, "文件不存在"
    try:
        spec = importlib.util.spec_from_file_location("range_gateway_impl", path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
    except Exception as exc:  # noqa: BLE001
        return None, f"{type(exc).__name__}: {exc}"
    if not callable(getattr(mod, "inspect", None)):
        return None, "没有 inspect(mail) 函数"
    return mod, ""


def mail_results(mail: dict, gateway=None) -> list:
    """跑一遍网关检查。gateway 为 None 时用内置规则。"""
    if gateway is not None:
        return gateway.inspect(mail)
    return gateway_default(mail)


# ---------------------------------------------------------------- K8s 可达性图

def _load_yaml_docs(path: str) -> list:
    try:
        import yaml
    except ImportError as exc:  # pragma: no cover - 环境缺依赖时给出可读错误
        raise ImportError("缺少 PyYAML：pip install pyyaml") from exc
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


def check_path(edges: list, seq: list) -> tuple:
    """校验一条提权路径。返回 (ok, 失败原因或逐跳理由列表)。"""
    if not isinstance(seq, list) or len(seq) < 2:
        return False, "路径至少要有起点和终点两个节点"
    edge_set = {(a, b) for a, b, _ in edges}
    reasons = []
    for i in range(len(seq) - 1):
        if (seq[i], seq[i + 1]) not in edge_set:
            return False, f"第 {i + 1} 步不成立：{seq[i]} → {seq[i + 1]} 之间没有可利用的边"
        why = next(w for a, b, w in edges if (a, b) == (seq[i], seq[i + 1]))
        reasons.append((seq[i], seq[i + 1], why))
    if seq[-1] != "cluster_admin":
        return False, "路径终点必须是 cluster_admin"
    return True, reasons
