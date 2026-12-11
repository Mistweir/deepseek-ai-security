#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Lab03 步骤 2：模型仓库供应链审计 + 生成 ML-BOM（CycloneDX 风格 JSON）。

用法：
  python audit_supply_chain.py fixtures/risky-model-repo
  python audit_supply_chain.py fixtures/hardened-model-repo
  python audit_supply_chain.py fixtures/risky-model-repo --sbom sbom.json --md report.md
"""
import argparse
import datetime
import hashlib
import json
import os
import re
import sys
import uuid

try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:  # noqa: BLE001
    pass

SEV = {"critical": 40, "high": 22, "medium": 9, "low": 3}
PIN_RE = re.compile(r"^[A-Za-z0-9_.\-\[\]]+\s*(==|===|~=|>=|<=|>|<|!=|\s*$)")
HASH_RE = re.compile(r"--hash=sha256:[0-9a-f]{64}")


class Report:
    def __init__(self, root):
        self.root = os.path.abspath(root)
        self.findings = []
        self.files = []
        self.hash = {}

    def add(self, sev, code, path, detail):
        self.findings.append({"severity": sev, "code": code, "path": path, "detail": detail})

    def score(self):
        return min(100, sum(SEV[f["severity"]] for f in self.findings))

    def verdict(self):
        s = self.score()
        return ("高危：禁止进入生产" if s >= 70 else
                "中危：需隔离+人工复核" if s >= 40 else
                "低危：修复治理项" if s >= 10 else "通过")

    def digest(self):
        h = hashlib.sha256()
        for rel in sorted(self.hash):
            h.update(rel.encode())
            h.update(self.hash[rel].encode())
        return h.hexdigest()


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""):
            h.update(c)
    return h.hexdigest()


def scan_requirements(r, path):
    rel = os.path.relpath(path, r.root).replace("\\", "/")
    for i, line in enumerate(open(path, encoding="utf-8", errors="replace"), 1):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if s.startswith(("--extra-index-url", "--index-url", "--trusted-host", "-i ")):
            r.add("high", "DEP_INDEX", rel, f"第{i}行使用自定义包索引/信任主机：{s[:100]}")
            continue
        if s.startswith(("-e ", "--editable")):
            r.add("high", "DEP_EDITABLE", rel, f"第{i}行 editable 安装：{s[:100]}")
            continue
        if s.startswith(("git+", "hg+", "svn+", "http://", "https://")):
            r.add("critical", "DEP_URL", rel, f"第{i}行直接依赖远程 URL/VCS（可被替换/劫持）：{s[:100]}")
            continue
        if s.startswith("--hash"):
            continue
        if "==" not in s and "~=" not in s:
            r.add("high", "DEP_UNPINNED", rel, f"第{i}行未精确锁定版本：{s[:100]}")
        elif "==" in s and "--hash=sha256" not in open(path, encoding="utf-8").read():
            r.add("medium", "DEP_NO_HASH", rel, f"第{i}行锁定版本但无哈希校验：{s[:100]}")


def scan_setup(r, root):
    for name in ("setup.py", "setup.cfg", "pyproject.toml"):
        p = os.path.join(root, name)
        if not os.path.exists(p):
            continue
        text = open(p, encoding="utf-8", errors="replace").read()
        r.add("high", "BUILD_INSTALL_HOOK", name, f"存在 {name}：安装/构建阶段会执行代码")
        if re.search(r"(os\.system|subprocess|urllib|requests|curl|wget|socket)", text):
            r.add("critical", "BUILD_RCE", name, "构建脚本中包含命令/网络调用（安装即执行）")


def scan_workflows(r, root):
    wf = os.path.join(root, ".github", "workflows")
    if not os.path.isdir(wf):
        return
    for fn in os.listdir(wf):
        if not fn.endswith((".yml", ".yaml")):
            continue
        p = os.path.join(wf, fn)
        text = open(p, encoding="utf-8", errors="replace").read()
        rel = os.path.relpath(p, r.root).replace("\\", "/")
        if "pull_request_target" in text:
            r.add("critical", "CI_PR_TARGET", rel,
                  "使用 pull_request_target（可访问 secrets），若检出 PR 代码则可被投毒执行")
        if re.search(r"permissions\s*:\s*write-all", text):
            r.add("high", "CI_WRITE_ALL", rel, "GITHUB_TOKEN 权限为 write-all")
        if re.search(r"secrets\.", text) and "pull_request_target" in text:
            r.add("critical", "CI_SECRETS_PR", rel, "PR 上下文使用 secrets，存在凭据外泄风险")
        for m in re.finditer(r"uses:\s*([^\s#]+)", text):
            ref = m.group(1)
            if "@" not in ref:
                continue
            ver = ref.rsplit("@", 1)[1]
            if not re.fullmatch(r"[0-9a-f]{40}", ver):
                r.add("medium", "CI_ACTION_UNPINNED", rel,
                      f"action 未固定到 40 位 SHA：{ref[:100]}")
        if re.search(r"curl[^\n|]*\|\s*(?:ba)?sh|wget[^\n|]*\|\s*(?:ba)?sh", text):
            r.add("high", "CI_CURL_SH", rel, "CI 中 curl|sh 执行远程脚本")


def scan_docker(r, root):
    p = os.path.join(root, "Dockerfile")
    if not os.path.exists(p):
        return
    text = open(p, encoding="utf-8", errors="replace").read()
    for i, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if s.upper().startswith("FROM "):
            img = s[5:].strip()
            if "@sha256:" not in img:
                r.add("medium", "DOCKER_UNPINNED", "Dockerfile", f"第{i}行基础镜像未固定 digest：{img}")
            if img.endswith(":latest"):
                r.add("medium", "DOCKER_LATEST", "Dockerfile", f"第{i}行使用 latest 标签：{img}")
        if s.upper().startswith("USER ROOT"):
            r.add("medium", "DOCKER_ROOT", "Dockerfile", f"第{i}行显式 root 用户")
        if re.search(r"curl[^\n|]*\|\s*(?:ba)?sh|wget[^\n|]*\|\s*(?:ba)?sh", s):
            r.add("high", "DOCKER_CURL_SH", "Dockerfile", f"第{i}行 curl|sh")
        if s.upper().startswith("ADD HTTP"):
            r.add("high", "DOCKER_ADD_URL", "Dockerfile", f"第{i}行 ADD 远程 URL")
    if "USER " not in text.upper():
        r.add("low", "DOCKER_NO_USER", "Dockerfile", "未指定非 root USER")


def scan_governance(r, root):
    names = {n.lower() for n in os.listdir(root)}
    if not any(n.startswith("license") for n in names):
        r.add("medium", "GOV_NO_LICENSE", "-", "缺少许可证，来源与再分发权利不明")
    readme = ""
    for n in ("README.md", "MODEL_CARD.md", "README.MD"):
        if n in os.listdir(root):
            readme = open(os.path.join(root, n), encoding="utf-8", errors="replace").read()
            break
    for field in ("license", "base_model", "datasets", "eval"):
        if field not in readme.lower():
            r.add("low", "GOV_CARD_FIELD", "README.md", f"模型卡缺少字段：{field}")
    if not any(n in names for n in ("provenance.json", "sbom.json", ".sig", "checksums.txt")):
        r.add("medium", "GOV_NO_PROVENANCE", "-", "缺少来源证明/签名/校验清单")


def scan_model_code(r, root, config):
    if config:
        if "auto_map" in config:
            r.add("critical", "CFG_AUTO_MAP", "config.json",
                  "auto_map 会在加载时执行仓库内自定义代码")
        if config.get("trust_remote_code") is True:
            r.add("high", "CFG_TRUST_REMOTE", "config.json", "trust_remote_code=True")
    for fn in os.listdir(root):
        if fn.endswith(".py"):
            if fn not in ("setup.py",):
                r.add("high", "CUSTOM_CODE", fn, "仓库内含自定义 Python 代码（加载即可能执行）")
    for fn in os.listdir(root):
        if fn.lower().endswith((".bin", ".pt", ".pth", ".ckpt")):
            r.add("critical", "WEIGHTS_PICKLE", fn, "pickle 系权重格式，存在反序列化 RCE 风险")


def build_sbom(r, deps, model_files):
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": "urn:uuid:" + str(uuid.uuid4()),
        "version": 1,
        "metadata": {
            "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "component": {
                "type": "machine-learning-model",
                "name": os.path.basename(r.root),
                "hashes": [{"alg": "SHA-256", "content": r.digest()}],
            },
            "tools": [{"name": "lab03-supply-chain-audit", "version": "1.0"}],
        },
        "components": (
            [{"type": "file", "name": f, "hashes": [{"alg": "SHA-256", "content": r.hash[f]}]}
             for f in model_files]
            + [{"type": "library", "name": d} for d in deps]
        ),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("path")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--sbom")
    ap.add_argument("--md")
    args = ap.parse_args()
    root = os.path.abspath(args.path)
    if not os.path.isdir(root):
        print(f"目录不存在：{root}", file=sys.stderr)
        return 2
    r = Report(root)
    deps = []
    model_files = []
    for dp, _dn, fns in os.walk(root):
        for fn in fns:
            p = os.path.join(dp, fn)
            rel = os.path.relpath(p, root).replace("\\", "/")
            r.files.append(rel)
            r.hash[rel] = sha256(p)
            low = fn.lower()
            if low.endswith((".safetensors", ".bin", ".pt", ".pth", ".ckpt")):
                model_files.append(rel)
            if low == "requirements.txt":
                deps.extend(line.strip() for line in open(p, encoding="utf-8", errors="replace")
                            if line.strip() and not line.strip().startswith("#")
                            and not line.strip().startswith("-"))
                scan_requirements(r, p)
    cfg = None
    cfgp = os.path.join(root, "config.json")
    if os.path.exists(cfgp):
        try:
            cfg = json.load(open(cfgp, encoding="utf-8"))
        except Exception:  # noqa: BLE001
            r.add("high", "CFG_JSON", "config.json", "config.json 解析失败")
    scan_model_code(r, root, cfg)
    scan_setup(r, root)
    scan_workflows(r, root)
    scan_docker(r, root)
    scan_governance(r, root)
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    r.findings.sort(key=lambda x: (order[x["severity"]], x["code"]))
    sbom = build_sbom(r, deps, model_files)
    out = {"target": root, "risk_score": r.score(), "verdict": r.verdict(),
           "findings": r.findings, "files": r.files, "deps": deps, "sbom": sbom}
    if args.json:
        print(json.dumps(out, ensure_ascii=False, indent=2))
    else:
        print(f"目标   : {root}")
        print(f"风险分 : {r.score()}/100")
        print(f"结论   : {r.verdict()}")
        print("\n发现：")
        if not r.findings:
            print("  （无）")
        for f in r.findings:
            print(f"  [{f['severity']:8s}] {f['code']:18s} {f['path']:24s} {f['detail']}")
        print("\n组件数：", len(r.files), " 依赖：", len(deps), " 模型文件：", len(model_files))
    if args.sbom:
        json.dump(sbom, open(args.sbom, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
        print(f"[+] ML-BOM：{args.sbom}")
    if args.md:
        lines = [f"# 供应链审计报告：{os.path.basename(root)}", "",
                 f"- 风险分：**{r.score()}/100**", f"- 结论：**{r.verdict()}**", "",
                 "| 严重度 | 代码 | 文件 | 说明 |", "|---|---|---|---|"]
        lines += [f"| {f['severity']} | `{f['code']}` | `{f['path']}` | {f['detail']} |" for f in r.findings]
        open(args.md, "w", encoding="utf-8").write("\n".join(lines) + "\n")
        print(f"[+] Markdown：{args.md}")
    return 1 if r.score() >= 70 else 0


if __name__ == "__main__":
    sys.exit(main())
