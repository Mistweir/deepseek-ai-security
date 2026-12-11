#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Static inventory + security hotspot scanner for the deepseek-ai source corpus.

Scans the extracted repositories (deepseek-harness excluded: 25k files -> manual evidence).

Outputs (all under ../evidence and ../meta):
  evidence/repo_inventory.csv / .md
  evidence/security_hotspots.json
  evidence/security_hotspots.md
  evidence/secret_scan.md
  meta/scan_summary.json

This scanner is intentionally conservative: it is a *triage* tool that points a human
reviewer at interesting lines. It does not decide exploitability.
"""
import csv
import json
import os
import re
from collections import Counter, defaultdict

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPOS = os.path.join(BASE, "sources", "repos")
EVID = os.path.join(BASE, "evidence")
META = os.path.join(BASE, "meta")

TEXT_EXT = {
    ".py", ".pyi", ".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".cu", ".cuh", ".m",
    ".mm", ".rs", ".go", ".java", ".kt", ".ts", ".tsx", ".js", ".jsx", ".mjs",
    ".sh", ".bash", ".ps1", ".bat", ".cmake", ".txt", ".yml", ".yaml", ".toml",
    ".ini", ".cfg", ".conf", ".json", ".jsonl", ".md", ".rst", ".html", ".css",
    ".proto", ".sql", ".ipynb", ".dockerfile", ".tf", ".hcl", ".gradle", ".xml",
}
TEXT_NAMES = {"Dockerfile", "Makefile", "CMakeLists.txt", "setup.py", "requirements.txt",
              "pyproject.toml", "package.json", "docker-compose.yml", "Kconfig"}
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "dist", "build", "third_party",
             "3rdparty", ".github", "assets", "images", "docs/_build", "vendor", "website",
             "snapshots", "benchmarks"}
MAX_BYTES = 1 * 1024 * 1024
MAX_LINES = 20000
SKIP_REPOS = {"deepseek-harness"}  # 25k 文件，自动扫描太慢；该仓库用人工精选证据覆盖

# category -> list of (label, regex)
PATTERNS = {
    "deserialization": [
        ("torch.load", r"\btorch\.load\s*\("),
        ("pickle.load(s)", r"\bpickle\.(?:load|loads)\s*\("),
        ("joblib.load", r"\bjoblib\.load\s*\("),
        ("np.load allow_pickle", r"np\.load\s*\([^)]*allow_pickle\s*=\s*True"),
        ("safetensors load", r"\bsafetensors\.(?:torch\.)?load_file\s*\("),
        ("dill/marshal", r"\b(?:dill|marshal)\.loads?\s*\("),
    ],
    "code_execution": [
        ("eval", r"(?<![\w.])eval\s*\("),
        ("exec", r"(?<![\w.])exec\s*\("),
        ("os.system", r"\bos\.system\s*\("),
        ("subprocess shell=True", r"subprocess\.[A-Za-z_]+\([^)]*shell\s*=\s*True"),
        ("subprocess generic", r"subprocess\.(?:run|Popen|call|check_output|check_call)\s*\("),
        ("os.exec/spawn", r"os\.(?:exec\w*|spawn\w*|popen)\s*\("),
        ("ctypes", r"\bctypes\.(?:CDLL|cdll|windll)\b"),
        ("compile()", r"(?<![\w.])compile\s*\("),
    ],
    "model_loading": [
        ("from_pretrained", r"\.from_pretrained\s*\("),
        ("trust_remote_code", r"trust_remote_code\s*=\s*True"),
        ("AutoModel/AutoTokenizer", r"\bAuto(?:Model|Tokenizer|Config|Processor)"),
        ("hf_hub_download", r"hf_hub_download\s*\("),
        ("snapshot_download", r"snapshot_download\s*\("),
        ("sentencepiece", r"sentencepiece"),
    ],
    "network": [
        ("requests", r"\brequests\.(?:get|post|put|delete|Session)\s*\("),
        ("urllib", r"urllib\.request"),
        ("httpx/aiohttp", r"\b(?:httpx|aiohttp)\."),
        ("socket listen", r"\.(?:bind|listen|accept)\s*\("),
        ("flask/fastapi/gradio", r"\b(?:Flask|FastAPI|gradio|streamlit|uvicorn)\b"),
        ("grpc", r"\bgrpc\b"),
        ("TLS verify off", r"verify\s*=\s*False"),
    ],
    "secrets": [
        ("hardcoded key-ish", r"(?i)(?:api[_-]?key|secret|passwd|password|access[_-]?token)\s*[:=]\s*[\"'][^\"']{8,}"),
        ("AWS key", r"AKIA[0-9A-Z]{16}"),
        ("private key", r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
        ("HF token", r"hf_[A-Za-z0-9]{30,}"),
        ("wandb key", r"(?i)wandb[_-]?api[_-]?key\s*="),
    ],
    "infra": [
        ("privileged container", r"privileged\s*:\s*true"),
        ("hostPath", r"hostPath\s*:"),
        ("hostNetwork", r"hostNetwork\s*:\s*true"),
        ("SYS_ADMIN", r"SYS_ADMIN"),
        ("docker.sock", r"docker\.sock"),
        ("kubectl", r"\bkubectl\b"),
        ("ssh", r"\bssh\s+-"),
        ("curl pipe sh", r"curl[^\n|]*\|\s*(?:ba)?sh"),
        ("chmod 777", r"chmod\s+(?:-R\s+)?777"),
        ("sudo", r"(?<![\w-])sudo\s+"),
    ],
    "crypto": [
        ("md5/sha1", r"\b(?:md5|sha1)\s*\("),
        ("random for security", r"\brandom\.(?:random|randint|choice)\s*\("),
        ("insecure ssl", r"ssl\._create_unverified_context|CERT_NONE"),
    ],
    "ml_infra": [
        ("NCCL", r"\bnccl[A-Za-z]*\b"),
        ("NVSHMEM", r"\bnvshmem\b"),
        ("RDMA/ibverbs", r"\b(?:ibv_|ibverbs|rdma)\b"),
        ("FUSE", r"\bfuse\b"),
        ("CUDA driver", r"\bcu(?:Launch|Mem|Module|Ctx)[A-Za-z]*\b"),
        ("JIT compile", r"\b(?:jit|JIT)\b.*(?:compile|Compile)"),
        ("pynvml/nvidia-smi", r"nvidia-smi|pynvml"),
    ],
}

SECRET_FILE_RE = re.compile(r"(\.env$|\.pem$|\.key$|id_rsa|credentials|kubeconfig|\.p12$|\.pfx$)", re.I)


def is_text(path):
    ext = os.path.splitext(path)[1].lower()
    name = os.path.basename(path)
    if name in TEXT_NAMES:
        return True
    if ext in TEXT_EXT:
        return True
    return False


def scan_file(path):
    try:
        if os.path.getsize(path) > MAX_BYTES:
            return None
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            text = f.read()
    except OSError:
        return None
    return text


def main():
    os.makedirs(EVID, exist_ok=True)
    os.makedirs(META, exist_ok=True)
    repo_names = sorted(
        d for d in os.listdir(REPOS) if os.path.isdir(os.path.join(REPOS, d)) and not d.startswith("__")
    )
    inventory = []
    hotspots = []
    secret_hits = []
    summary = {}

    for repo in repo_names:
        if repo in SKIP_REPOS:
            print(f"{repo:42s} SKIP (manual evidence)", flush=True)
            continue
        root = os.path.join(REPOS, repo)
        ext_counter = Counter()
        loc = 0
        files = 0
        bytes_total = 0
        weight_files = []
        dep_files = []
        docker_files = []
        ci_files = []
        for dp, dns, fns in os.walk(root):
            dns[:] = [d for d in dns if d not in SKIP_DIRS]
            for fn in fns:
                p = os.path.join(dp, fn)
                rel = os.path.relpath(p, root).replace("\\", "/")
                try:
                    sz = os.path.getsize(p)
                except OSError:
                    continue
                files += 1
                bytes_total += sz
                ext = os.path.splitext(fn)[1].lower()
                ext_counter[ext or "(none)"] += 1
                if ext in {".safetensors", ".bin", ".pt", ".pth", ".ckpt", ".gguf", ".onnx", ".h5", ".npz"}:
                    weight_files.append((rel, sz))
                if fn in {"requirements.txt", "pyproject.toml", "environment.yml", "setup.py", "package.json", "pnpm-lock.yaml", "Cargo.toml", "go.mod"}:
                    dep_files.append(rel)
                if fn.lower().startswith("dockerfile") or "docker-compose" in fn.lower():
                    docker_files.append(rel)
                if rel.startswith(".github/workflows/"):
                    ci_files.append(rel)
                if SECRET_FILE_RE.search(fn):
                    secret_hits.append({"repo": repo, "path": rel, "kind": "sensitive-filename", "line": 0, "snippet": fn})
                if not is_text(p):
                    continue
                text = scan_file(p)
                if text is None:
                    continue
                lines = text.splitlines()[:MAX_LINES]
                loc += len(lines)
                # secret regex per line
                for i, line in enumerate(lines, 1):
                    if re.search(r"AKIA[0-9A-Z]{16}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|hf_[A-Za-z0-9]{30,}", line):
                        secret_hits.append({"repo": repo, "path": rel, "kind": "secret-pattern", "line": i, "snippet": line.strip()[:200]})
                for cat, pats in PATTERNS.items():
                    for label, rx in pats:
                        cre = re.compile(rx)
                        for i, line in enumerate(lines, 1):
                            if cre.search(line):
                                hotspots.append({
                                    "repo": repo, "path": rel, "line": i, "category": cat,
                                    "pattern": label, "snippet": line.strip()[:240],
                                })
        inventory.append({
            "repo": repo,
            "files": files,
            "text_loc": loc,
            "bytes": bytes_total,
            "top_ext": "; ".join(f"{k}:{v}" for k, v in ext_counter.most_common(5)),
            "weight_files": len(weight_files),
            "dep_files": len(dep_files),
            "docker_files": len(docker_files),
            "ci_files": len(ci_files),
        })
        summary[repo] = {
            "loc": loc,
            "hotspots": Counter(h["category"] for h in hotspots if h["repo"] == repo),
            "weight_files": weight_files,
            "dep_files": dep_files,
            "docker_files": docker_files,
            "ci_files": ci_files,
        }
        print(f"{repo:42s} files={files:6d} loc={loc:8d} hotspots={sum(1 for h in hotspots if h['repo']==repo)}", flush=True)

    # --- outputs ---
    with open(os.path.join(EVID, "repo_inventory.csv"), "w", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(inventory[0].keys()))
        w.writeheader()
        w.writerows(inventory)

    with open(os.path.join(EVID, "security_hotspots.json"), "w", encoding="utf-8") as f:
        json.dump(hotspots, f, ensure_ascii=False, indent=1)

    by_repo_cat = defaultdict(Counter)
    for h in hotspots:
        by_repo_cat[h["repo"]][h["category"]] += 1
    cats = list(PATTERNS.keys())
    lines = [
        "# 安全热点静态扫描结果（triage）",
        "",
        "> 工具：`meta/scan_repos.py`；方法：对已落盘仓库的文本文件做正则分类计数。",
        "> 说明：命中数 ≠ 漏洞数。很多命中是**设计使然**（如推理仓库必须 `from_pretrained`），",
        "> 本表用于把人工审计注意力引导到高价值区域。逐条证据见 `security_hotspots.json`。",
        "",
        "| 仓库 | 文本行数 | " + " | ".join(cats) + " | 合计 |",
        "|---|---:|" + "---:|" * len(cats) + "---:|",
    ]
    for inv in inventory:
        name = inv["repo"]
        row = by_repo_cat[name]
        total = sum(row.values())
        lines.append(f"| {name} | {inv['text_loc']} | " + " | ".join(str(row.get(c, 0)) for c in cats) + f" | {total} |")
    lines += ["", "## 高价值命中（跨仓库）", ""]
    for cat in cats:
        items = [h for h in hotspots if h["category"] == cat]
        lines.append(f"### {cat}（{len(items)} 条）")
        lines.append("")
        for h in items[:40]:
            sn = h["snippet"].replace("|", "\\|")[:140]
            lines.append(f"- `{h['repo']}/{h['path']}:{h['line']}` **{h['pattern']}** — `{sn}`")
        if len(items) > 40:
            lines.append(f"- … 其余 {len(items)-40} 条见 JSON")
        lines.append("")
    with open(os.path.join(EVID, "security_hotspots.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(lines))

    lines = ["# 敏感信息与凭据扫描", "", f"共命中 **{len(secret_hits)}** 条（文件名/内容模式）。", ""]
    if secret_hits:
        lines += ["| 仓库 | 文件 | 类型 | 行 | 证据 |", "|---|---|---|---:|---|"]
        for s in secret_hits:
            lines.append(f"| {s['repo']} | `{s['path']}` | {s['kind']} | {s['line']} | `{s['snippet'][:120]}` |")
    else:
        lines.append("未发现硬编码凭据或私钥文件。**但这不等于安全**：开源仓库通常只含演示代码；")
        lines.append("真实风险在部署时注入的环境变量、`.env`、Hugging Face token、云凭证与 K8s Secret。")
    with open(os.path.join(EVID, "secret_scan.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(lines))

    with open(os.path.join(META, "scan_summary.json"), "w", encoding="utf-8") as f:
        json.dump(summary, f, ensure_ascii=False, indent=1, default=str)
    print(f"DONE repos={len(inventory)} hotspots={len(hotspots)} secrets={len(secret_hits)}")


if __name__ == "__main__":
    main()
