#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Lab08：vLLM / 推理服务的 Kubernetes 清单安全审计

遍历 manifests/insecure 与 manifests/hardened 下的 JSON/YAML（YAML 文件也按 JSON 解析），
对 Deployment / Service / Ingress / NetworkPolicy / Secret / ServiceAccount 执行 25 项检查，
输出风险分、findings、修复建议，并生成 Markdown 报告与机器可读 JSON。

用法：
    python audit_k8s.py                                   # 审计 manifests/ 下两个 profile
    python audit_k8s.py manifests/insecure
    python audit_k8s.py --rules                           # 只打印检查项

依赖：Python 标准库；不需要 kubectl / PyYAML / 集群；不联网。
"""
import json
import os
import re
import sys
from collections import defaultdict

try:
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
except Exception:  # pragma: no cover
    pass

HERE = os.path.dirname(os.path.abspath(__file__))
MANIFEST_DIR = os.path.join(HERE, "manifests")
REPORT_MD = os.path.join(HERE, "k8s-audit-report.md")
RESULT_JSON = os.path.join(HERE, "k8s-audit-result.json")

SEVERITY_WEIGHT = {"critical": 25, "high": 15, "medium": 8, "low": 3}
SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1}
SEVERITY_LABEL = {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危"}
DANGEROUS_CAPS = {"SYS_ADMIN", "SYS_PTRACE", "NET_ADMIN", "NET_RAW", "SYS_MODULE",
                  "DAC_READ_SEARCH", "SYS_RAWIO"}
SECRET_NAME_RE = re.compile(r"(TOKEN|KEY|SECRET|PASSWORD|PASSWD|CREDENTIAL)", re.IGNORECASE)


# ---------------------------------------------------------------------------
# 清单加载
# ---------------------------------------------------------------------------
def _expand(obj, rel):
    """把 List / *List 展开成单个对象，返回 [(rel, obj)]。"""
    if isinstance(obj, list):
        out = []
        for item in obj:
            out.extend(_expand(item, rel))
        return out
    if not isinstance(obj, dict):
        return []
    kind = obj.get("kind", "")
    if kind == "List" or (isinstance(kind, str) and kind.endswith("List")):
        out = []
        for item in obj.get("items", []):
            out.extend(_expand(item, rel))
        return out
    return [(rel, obj)]


def load_manifests(root):
    docs, errors = [], []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for name in sorted(filenames):
            if not name.lower().endswith((".json", ".yaml", ".yml")):
                continue
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, root).replace("\\", "/")
            try:
                with open(full, "r", encoding="utf-8") as f:
                    data = json.load(f)
            except Exception as exc:
                errors.append((rel, str(exc)))
                continue
            docs.extend(_expand(data, rel))
    return docs, errors


def build_context(docs):
    by_kind = defaultdict(list)
    for rel, obj in docs:
        by_kind[obj.get("kind", "")].append((rel, obj))

    workloads = []  # (rel, obj, pod_spec, containers)
    for kind in ("Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job"):
        for rel, obj in by_kind.get(kind, []):
            pod_spec = (obj.get("spec", {}).get("template", {})
                        .get("spec", {}))
            containers = list(pod_spec.get("containers", []))
            containers += list(pod_spec.get("initContainers", []))
            workloads.append((rel, obj, pod_spec, containers))

    return {
        "docs": docs,
        "by_kind": by_kind,
        "workloads": workloads,
        "netpols": by_kind.get("NetworkPolicy", []),
        "services": by_kind.get("Service", []),
        "ingresses": by_kind.get("Ingress", []),
        "secrets": by_kind.get("Secret", []),
    }


def _sc(container):
    return container.get("securityContext", {}) or {}


def _pod_sc(pod_spec):
    return pod_spec.get("securityContext", {}) or {}


def _evidence_head(items, limit=3):
    if len(items) <= limit:
        return items
    return items[:limit] + [f"... 另有 {len(items) - limit} 项"]


# ---------------------------------------------------------------------------
# 25 项检查。每个 check(ctx) 返回 evidence 列表；非空即命中。
# ---------------------------------------------------------------------------
CHECKS = [
    {
        "id": "K8S-001", "severity": "critical", "title": "容器以 privileged 模式运行",
        "remediation": "移除 privileged；确需设备访问时用 device plugin + 最小 capabilities，禁止 privileged。",
        "check": lambda ctx: [
            f"{rel}: container={c.get('name')} privileged=true"
            for rel, _o, _ps, containers in ctx["workloads"] for c in containers
            if _sc(c).get("privileged") is True
        ],
    },
    {
        "id": "K8S-002", "severity": "critical", "title": "Pod 使用 hostNetwork",
        "remediation": "关闭 hostNetwork，使用 Service/Ingress 暴露；网卡与端口隔离交给 CNI/NetworkPolicy。",
        "check": lambda ctx: [
            f"{rel}: {obj.get('metadata', {}).get('name')} hostNetwork=true"
            for rel, obj, ps, _c in ctx["workloads"] if ps.get("hostNetwork") is True
        ],
    },
    {
        "id": "K8S-003", "severity": "high", "title": "Pod 使用 hostPID / hostIPC",
        "remediation": "关闭 hostPID/hostIPC，避免容器看到宿主机进程与 IPC 命名空间。",
        "check": lambda ctx: [
            f"{rel}: {obj.get('metadata', {}).get('name')} hostPID={ps.get('hostPID')} hostIPC={ps.get('hostIPC')}"
            for rel, obj, ps, _c in ctx["workloads"]
            if ps.get("hostPID") is True or ps.get("hostIPC") is True
        ],
    },
    {
        "id": "K8S-004", "severity": "critical", "title": "挂载宿主机路径 hostPath",
        "remediation": "禁止 hostPath；缓存用 emptyDir/PVC，GPU 驱动由 device plugin 注入，禁止挂 docker.sock。",
        "check": lambda ctx: [
            f"{rel}: volume={v.get('name')} hostPath={v.get('hostPath', {}).get('path')}"
            for rel, _obj, ps, _c in ctx["workloads"]
            for v in ps.get("volumes", []) if "hostPath" in v
        ],
    },
    {
        "id": "K8S-005", "severity": "high", "title": "容器以 root 运行 / 未声明 runAsNonRoot",
        "remediation": "设置 runAsNonRoot=true、runAsUser>=10000；镜像内 USER 也要改成非 root。",
        "check": lambda ctx: [
            f"{rel}: container={c.get('name')} runAsUser={_sc(c).get('runAsUser', _pod_sc(ps).get('runAsUser'))} "
            f"runAsNonRoot={_sc(c).get('runAsNonRoot', _pod_sc(ps).get('runAsNonRoot'))}"
            for rel, _o, ps, containers in ctx["workloads"] for c in containers
            if _sc(c).get("runAsUser", _pod_sc(ps).get("runAsUser")) == 0
            or _sc(c).get("runAsNonRoot", _pod_sc(ps).get("runAsNonRoot")) is not True
        ],
    },
    {
        "id": "K8S-006", "severity": "high", "title": "allowPrivilegeEscalation 未关闭",
        "remediation": "设置 allowPrivilegeEscalation=false，阻断 setuid/setgid 提权。",
        "check": lambda ctx: [
            f"{rel}: container={c.get('name')} allowPrivilegeEscalation={_sc(c).get('allowPrivilegeEscalation')}"
            for rel, _o, _ps, containers in ctx["workloads"] for c in containers
            if _sc(c).get("allowPrivilegeEscalation") is not False
        ],
    },
    {
        "id": "K8S-007", "severity": "high", "title": "未配置 seccompProfile（RuntimeDefault/Localhost）",
        "remediation": "Pod/容器设置 seccompProfile.type=RuntimeDefault，阻断高危系统调用。",
        "check": lambda ctx: [
            f"{rel}: container={c.get('name')} seccomp=缺失"
            for rel, _o, ps, containers in ctx["workloads"] for c in containers
            if (_sc(c).get("seccompProfile") or _pod_sc(ps).get("seccompProfile") or {}).get("type")
            not in ("RuntimeDefault", "Localhost")
        ],
    },
    {
        "id": "K8S-008", "severity": "high", "title": "自动挂载 ServiceAccount Token",
        "remediation": "设置 automountServiceAccountToken=false，仅在工作负载确实需要 API 访问时挂载最小权限 SA。",
        "check": lambda ctx: [
            f"{rel}: {obj.get('metadata', {}).get('name')} automountServiceAccountToken 未显式关闭"
            for rel, obj, ps, _c in ctx["workloads"]
            if ps.get("automountServiceAccountToken") is not False
        ],
    },
    {
        "id": "K8S-009", "severity": "high", "title": "镜像使用 latest / 无 tag",
        "remediation": "固定版本 tag，并优先使用 @sha256 digest；禁止 latest 进入生产。",
        "check": lambda ctx: [
            f"{rel}: container={c.get('name')} image={c.get('image')}"
            for rel, _o, _ps, containers in ctx["workloads"] for c in containers
            if _image_tag(c.get("image", "")) in ("latest", "")
        ],
    },
    {
        "id": "K8S-010", "severity": "medium", "title": "镜像未按 digest 固定",
        "remediation": "镜像引用改为 name:tag@sha256:...，确保跨节点拉取同一构象。",
        "check": lambda ctx: [
            f"{rel}: container={c.get('name')} image={c.get('image')}"
            for rel, _o, _ps, containers in ctx["workloads"] for c in containers
            if "@sha256:" not in (c.get("image") or "") and _image_tag(c.get("image", "")) not in ("latest", "")
        ],
    },
    {
        "id": "K8S-011", "severity": "high", "title": "未设置 CPU/内存 requests 与 limits",
        "remediation": "为推理容器设置 requests/limits（CPU、内存），防止资源争抢与 OOM 影响邻居。",
        "check": lambda ctx: [
            f"{rel}: container={c.get('name')} resources={json.dumps(c.get('resources', {}), ensure_ascii=False)}"
            for rel, _o, _ps, containers in ctx["workloads"] for c in containers
            if not _has_resource(c, "requests", ("cpu", "memory"))
            or not _has_resource(c, "limits", ("cpu", "memory"))
        ],
    },
    {
        "id": "K8S-012", "severity": "medium", "title": "GPU 资源未声明 limits",
        "remediation": "推理容器声明 nvidia.com/gpu 的 limits（requests 可省略），防止 GPU 被其他 Pod/进程抢占。",
        "check": lambda ctx: [
            f"{rel}: container={c.get('name')} 缺少 nvidia.com/gpu limits"
            for rel, _o, _ps, containers in ctx["workloads"] for c in containers
            if "nvidia.com/gpu" not in (c.get("resources", {}).get("limits") or {})
        ],
    },
    {
        "id": "K8S-013", "severity": "high", "title": "Secret 使用 stringData 明文",
        "remediation": "禁止 stringData 入库；使用 External Secrets/Sealed Secrets/Vault 注入，CI 中扫描明文密钥。",
        "check": lambda ctx: [
            f"{rel}: Secret/{obj.get('metadata', {}).get('name')} 使用 stringData"
            for rel, obj in ctx["secrets"] if "stringData" in obj
        ],
    },
    {
        "id": "K8S-014", "severity": "medium", "title": "Secret 未由外部密钥管理系统托管",
        "remediation": "Secret 标注 external-secrets.io/managed 或 sealedsecrets 管理，禁止 Git 中存放真实凭据。",
        "check": lambda ctx: [
            f"{rel}: Secret/{obj.get('metadata', {}).get('name')} 无外部密钥管理标注"
            for rel, obj in ctx["secrets"]
            if not any(marker in json.dumps(obj.get("metadata", {}).get("annotations", {}), ensure_ascii=False).lower()
                       for marker in ("external-secrets", "sealedsecrets", "vault"))
        ],
    },
    {
        "id": "K8S-015", "severity": "high", "title": "缺少 NetworkPolicy",
        "remediation": "为推理命名空间启用默认拒绝 + 最小放行（网关入站、DNS 出站、模型仓库出站）。",
        "check": lambda ctx: [] if ctx["netpols"] else ["整个清单目录中未发现任何 NetworkPolicy"],
    },
    {
        "id": "K8S-016", "severity": "high", "title": "NetworkPolicy 允许全部入站（空规则）",
        "remediation": "删除空 ingress 规则；只放行 ingress-controller/网关命名空间与必要端口。",
        "check": lambda ctx: [
            f"{rel}: NetworkPolicy/{obj.get('metadata', {}).get('name')} ingress 规则为空（允许所有来源）"
            for rel, obj in ctx["netpols"]
            for r in (obj.get("spec", {}).get("ingress") or []) if not r
        ],
    },
    {
        "id": "K8S-017", "severity": "high", "title": "NetworkPolicy 允许全部出站（空规则）",
        "remediation": "删除空 egress 规则；只放行 DNS、模型仓库、监控等必要目标，阻断数据外泄。",
        "check": lambda ctx: [
            f"{rel}: NetworkPolicy/{obj.get('metadata', {}).get('name')} egress 规则为空（允许所有目标）"
            for rel, obj in ctx["netpols"]
            for r in (obj.get("spec", {}).get("egress") or []) if not r
        ],
    },
    {
        "id": "K8S-018", "severity": "high", "title": "Service 直接暴露（LoadBalancer/NodePort）",
        "remediation": "推理 Service 使用 ClusterIP，统一经 Ingress/Gateway 接入并做鉴权、限流。",
        "check": lambda ctx: [
            f"{rel}: Service/{obj.get('metadata', {}).get('name')} type={obj.get('spec', {}).get('type')}"
            for rel, obj in ctx["services"]
            if obj.get("spec", {}).get("type") in ("LoadBalancer", "NodePort")
        ],
    },
    {
        "id": "K8S-019", "severity": "medium", "title": "Ingress 未启用 TLS",
        "remediation": "配置 spec.tls（证书 Secret），开启 ssl-redirect，禁用明文 HTTP。",
        "check": lambda ctx: [
            f"{rel}: Ingress/{obj.get('metadata', {}).get('name')} 无 spec.tls"
            for rel, obj in ctx["ingresses"] if not obj.get("spec", {}).get("tls")
        ],
    },
    {
        "id": "K8S-020", "severity": "medium", "title": "根文件系统未设为只读",
        "remediation": "设置 readOnlyRootFilesystem=true；需要写入的目录（/tmp、模型缓存）挂 emptyDir/PVC。",
        "check": lambda ctx: [
            f"{rel}: container={c.get('name')} readOnlyRootFilesystem 未设为 true"
            for rel, _o, _ps, containers in ctx["workloads"] for c in containers
            if _sc(c).get("readOnlyRootFilesystem") is not True
        ],
    },
    {
        "id": "K8S-021", "severity": "high", "title": "Capabilities 未 drop ALL / 添加危险能力",
        "remediation": "capabilities.drop=[ALL]；确需的能力按最小集 add，并审计 SYS_ADMIN/NET_ADMIN/SYS_PTRACE。",
        "check": lambda ctx: [
            f"{rel}: container={c.get('name')} drop={_sc(c).get('capabilities', {}).get('drop')} "
            f"add={_sc(c).get('capabilities', {}).get('add')}"
            for rel, _o, _ps, containers in ctx["workloads"] for c in containers
            if "ALL" not in (_sc(c).get("capabilities", {}).get("drop") or [])
            or bool(set(_sc(c).get("capabilities", {}).get("add") or []) & DANGEROUS_CAPS)
        ],
    },
    {
        "id": "K8S-022", "severity": "high", "title": "环境变量中明文写入密钥",
        "remediation": "改用 valueFrom.secretKeyRef / CSI Secret Store；环境变量会被 /proc、异常栈、dmesg 泄露。",
        "check": lambda ctx: [
            f"{rel}: container={c.get('name')} env={e.get('name')} 明文 value"
            for rel, _o, _ps, containers in ctx["workloads"] for c in containers
            for e in (c.get("env") or [])
            if "value" in e and SECRET_NAME_RE.search(e.get("name", ""))
        ],
    },
    {
        "id": "K8S-023", "severity": "medium", "title": "资源使用 default 命名空间",
        "remediation": "推理工作负载放入独立命名空间（如 llm-prod），配合 ResourceQuota、LimitRange 与 NetworkPolicy。",
        "check": lambda ctx: [
            f"{rel}: {obj.get('kind')}/{obj.get('metadata', {}).get('name')} namespace="
            f"{obj.get('metadata', {}).get('namespace', '(缺失)')}"
            for rel, obj in ctx["docs"]
            if obj.get("metadata", {}).get("namespace") in (None, "", "default")
        ],
    },
    {
        "id": "K8S-024", "severity": "low", "title": "缺少存活/就绪探针",
        "remediation": "为推理容器配置 /health 的 livenessProbe 与 readinessProbe，避免流量打到未就绪实例。",
        "check": lambda ctx: [
            f"{rel}: container={c.get('name')} 缺少 {'livenessProbe ' if not c.get('livenessProbe') else ''}"
            f"{'readinessProbe' if not c.get('readinessProbe') else ''}".strip()
            for rel, _o, _ps, containers in ctx["workloads"] for c in containers
            if not c.get("livenessProbe") or not c.get("readinessProbe")
        ],
    },
    {
        "id": "K8S-025", "severity": "medium", "title": "使用 default ServiceAccount",
        "remediation": "为工作负载分配专用 ServiceAccount（automount=false、最小 RBAC），禁止使用 default SA。",
        "check": lambda ctx: [
            f"{rel}: {obj.get('metadata', {}).get('name')} serviceAccountName="
            f"{ps.get('serviceAccountName', '(缺失)')}"
            for rel, obj, ps, _c in ctx["workloads"]
            if ps.get("serviceAccountName") in (None, "", "default")
        ],
    },
]


def _image_tag(image):
    """从镜像引用中提取 tag；无 tag 返回空串。"""
    if not image:
        return ""
    ref = image.split("@", 1)[0]
    last = ref.rsplit("/", 1)[-1]
    if ":" in last:
        return last.rsplit(":", 1)[1]
    return ""


def _has_resource(container, section, keys):
    values = (container.get("resources", {}) or {}).get(section, {}) or {}
    return all(k in values for k in keys)


def audit_profile(root):
    docs, errors = load_manifests(root)
    ctx = build_context(docs)
    findings = []
    for chk in CHECKS:
        try:
            evidence = chk["check"](ctx)
        except Exception as exc:  # 结构异常也当问题处理
            evidence = [f"检查执行异常：{exc}"]
        if evidence:
            evidence = _evidence_head(evidence)
            findings.append({
                "id": chk["id"],
                "severity": chk["severity"],
                "title": chk["title"],
                "evidence": evidence,
                "remediation": chk["remediation"],
            })
    findings.sort(key=lambda f: (-SEVERITY_ORDER[f["severity"]], f["id"]))
    score = min(100, sum(SEVERITY_WEIGHT[f["severity"]] for f in findings))
    if score >= 70:
        band = "严重"
    elif score >= 40:
        band = "高"
    elif score >= 10:
        band = "中"
    else:
        band = "低"
    counts = {s: sum(1 for f in findings if f["severity"] == s)
              for s in ("critical", "high", "medium", "low")}
    return {
        "profile": os.path.basename(os.path.normpath(root)),
        "path": os.path.relpath(root, HERE).replace("\\", "/"),
        "docs": len(docs),
        "kinds": sorted(ctx["by_kind"].keys()),
        "parse_errors": errors,
        "score": score,
        "band": band,
        "counts": counts,
        "findings": findings,
    }


def print_summary(results):
    print("\n=== 总览 ===")
    print(f"{'清单目录':<22}{'资源数':>6}{'风险分':>8}{'等级':>6}{'严重':>6}{'高危':>6}{'中危':>6}{'低危':>6}{'findings':>10}")
    print("-" * 82)
    for r in results:
        c = r["counts"]
        print(f"{r['path']:<22}{r['docs']:>6}{r['score']:>8}{r['band']:>6}"
              f"{c['critical']:>6}{c['high']:>6}{c['medium']:>6}{c['low']:>6}{len(r['findings']):>10}")


def print_findings(result):
    print(f"\n=== {result['path']}（{result['score']}/100，{result['band']}，"
          f"{result['docs']} 个资源）===")
    print(f"    资源类型：{', '.join(result['kinds']) or '无'}")
    if result["parse_errors"]:
        for rel, err in result["parse_errors"]:
            print(f"    [解析失败] {rel}: {err}")
    if not result["findings"]:
        print("    未发现违规项，符合 K8s 硬基线。")
        return
    for i, f in enumerate(result["findings"], 1):
        print(f"    {i:02d}. [{f['severity']:<8}] {f['id']} {f['title']}")
        for ev in f["evidence"]:
            print(f"        证据: {ev}")
        print(f"        修复: {f['remediation']}")


def build_markdown(results):
    lines = ["# vLLM / 推理服务 Kubernetes 清单审计报告", ""]
    lines.append("> 本报告由 `audit_k8s.py` 离线生成。评分 = 各 finding 严重度权重之和"
                 "（critical 25 / high 15 / medium 8 / low 3），封顶 100。")
    lines.append("")
    lines.append("## 1. 总览")
    lines.append("")
    lines.append("| 清单目录 | 资源数 | 风险分 | 等级 | 严重 | 高危 | 中危 | 低危 | findings |")
    lines.append("|---|---:|---:|---|---:|---:|---:|---:|---:|")
    for r in results:
        c = r["counts"]
        lines.append(f"| `{r['path']}` | {r['docs']} | {r['score']} | {r['band']} | "
                     f"{c['critical']} | {c['high']} | {c['medium']} | {c['low']} | {len(r['findings'])} |")
    lines.append("")
    lines.append("## 2. 详细发现")
    for r in results:
        lines.append("")
        lines.append(f"### `{r['path']}` — {r['score']}/100（{r['band']}）")
        lines.append("")
        if not r["findings"]:
            lines.append("未发现违规项，符合 K8s 硬基线。")
            continue
        lines.append("| 严重度 | 检查项 | 标题 | 证据 | 修复建议 |")
        lines.append("|---|---|---|---|---|")
        for f in r["findings"]:
            evidence = "<br>".join(f["evidence"]).replace("|", "\\|")
            lines.append(f"| {SEVERITY_LABEL[f['severity']]} | {f['id']} | {f['title']} | "
                         f"{evidence} | {f['remediation']} |")
    lines.append("")
    lines.append("## 3. 与 Pod Security Standards / CIS Benchmark 的对应")
    lines.append("")
    lines.append("- **Privileged**：`K8S-001/002/003/004/021` 对应 PSS `baseline/restricted` 的禁止项。")
    lines.append("- **Root & 提权**：`K8S-005/006` 对应 `restricted` 的 runAsNonRoot / allowPrivilegeEscalation=false。")
    lines.append("- **seccomp / capabilities / 只读根**：`K8S-007/020/021` 对应 `restricted` 的 seccompProfile、capabilities.drop=ALL、readOnlyRootFilesystem。")
    lines.append("- **隔离与横向移动**：`K8S-015/016/017/018/019` 对应命名空间隔离、默认拒绝、入口统一收敛。")
    lines.append("- **凭据与供应链**：`K8S-009/010/013/014/022` 对应镜像 digest、Secret 外部托管、禁止明文密钥。")
    lines.append("")
    return "\n".join(lines)


def print_rules():
    print(f"检查项共 {len(CHECKS)} 条：")
    print(f"{'ID':<10}{'严重度':<10}标题")
    print("-" * 90)
    for c in CHECKS:
        print(f"{c['id']:<10}{SEVERITY_LABEL[c['severity']]:<10}{c['title']}")


def main(argv):
    if "--rules" in argv:
        print_rules()
        return 0

    explicit = [a for a in argv[1:] if not a.startswith("-")]
    roots = explicit if explicit else [
        os.path.join(MANIFEST_DIR, d) for d in ("insecure", "hardened")
        if os.path.isdir(os.path.join(MANIFEST_DIR, d))
    ]
    roots = [r if os.path.isabs(r) else os.path.join(HERE, r) for r in roots]
    if not roots:
        print(f"未找到清单目录：{MANIFEST_DIR}")
        return 1

    results = [audit_profile(r) for r in roots]

    print("=" * 84)
    print("Lab08 vLLM / 推理服务 Kubernetes 清单审计")
    print(f"检查项：{len(CHECKS)} 条（critical 25 / high 15 / medium 8 / low 3，封顶 100）")
    print(f"清单根目录：{os.path.relpath(MANIFEST_DIR, HERE).replace(chr(92), '/')}")
    print("=" * 84)
    print_summary(results)
    for r in results:
        print_findings(r)

    # ---------------- 自动验收 ----------------
    by_profile = {r["profile"]: r for r in results}
    checks = []
    if "insecure" in by_profile:
        checks.append(("insecure 风险分 >= 70", by_profile["insecure"]["score"] >= 70,
                       f"{by_profile['insecure']['score']}/100"))
    if "hardened" in by_profile:
        checks.append(("hardened 风险分 <= 10", by_profile["hardened"]["score"] <= 10,
                       f"{by_profile['hardened']['score']}/100"))
        checks.append(("hardened 无 critical/high",
                       by_profile["hardened"]["counts"]["critical"] == 0
                       and by_profile["hardened"]["counts"]["high"] == 0,
                       "0 严重 / 0 高危"))
    if "insecure" in by_profile and "hardened" in by_profile:
        checks.append(("insecure 分高于 hardened",
                       by_profile["insecure"]["score"] > by_profile["hardened"]["score"],
                       "风险排序符合预期"))
    checks.append(("检查项 >= 15 条", len(CHECKS) >= 15, f"{len(CHECKS)} 条"))
    checks.append(("所有清单文件解析成功",
                   all(not r["parse_errors"] for r in results), "无 YAML/JSON 解析错误"))
    checks.append(("每个 finding 含 id/severity/evidence/remediation",
                   all(all(f.get(k) for k in ("id", "severity", "evidence", "remediation"))
                       for r in results for f in r["findings"]),
                   "结构完整"))

    print("\n=== 验收检查 ===")
    all_ok = True
    for name, ok, detail in checks:
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}（{detail}）")
        all_ok = all_ok and ok

    with open(REPORT_MD, "w", encoding="utf-8") as f:
        f.write(build_markdown(results))
    with open(RESULT_JSON, "w", encoding="utf-8") as f:
        json.dump({"tool": "lab08-k8s-audit", "checks_total": len(CHECKS),
                   "severity_weight": SEVERITY_WEIGHT, "results": results},
                  f, ensure_ascii=False, indent=2)
    print(f"\nMarkdown 报告：{os.path.basename(REPORT_MD)}")
    print(f"JSON 结果    ：{os.path.basename(RESULT_JSON)}")
    print("PASS" if all_ok else "FAIL")
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
