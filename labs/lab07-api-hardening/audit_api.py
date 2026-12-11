#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Lab07：LLM 推理 API / 网关配置审计器

对 configs/ 下的 JSON 配置逐条执行规则引擎检查，输出：
    1) 终端：每个配置的风险分、等级、findings（含严重度 / 证据 / 原因 / 修复建议）
    2) audit-report.md：可直接提交给安全评审的 Markdown 报告
    3) audit-result.json：机器可读结果，供 CI 卡点使用

用法：
    python audit_api.py                     # 审计 configs/ 下全部 *.json
    python audit_api.py configs/insecure.json
    python audit_api.py --rules            # 只打印规则库清单

依赖：Python 标准库；不联网。
"""
import glob
import ipaddress
import json
import os
import sys
from urllib.parse import urlparse

try:
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
except Exception:  # pragma: no cover
    pass

HERE = os.path.dirname(os.path.abspath(__file__))
CONFIG_DIR = os.path.join(HERE, "configs")
REPORT_MD = os.path.join(HERE, "audit-report.md")
RESULT_JSON = os.path.join(HERE, "audit-result.json")

SEVERITY_WEIGHT = {"critical": 25, "high": 15, "medium": 8, "low": 3}
SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1}
SEVERITY_LABEL = {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危"}


def get(cfg, dotted, default=None):
    """按 'a.b.c' 路径读配置，缺失时返回默认值。"""
    cur = cfg
    for part in dotted.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return default
    return cur


def _fmt(value):
    return json.dumps(value, ensure_ascii=False)


def rule(rule_id, severity, title, field, check, why, remediation):
    return {
        "id": rule_id,
        "severity": severity,
        "title": title,
        "field": field,
        "check": check,
        "why": why,
        "remediation": remediation,
    }


def _is_ip(host):
    if not host:
        return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _upstream_host(cfg):
    url = get(cfg, "upstream_url", "") or ""
    return urlparse(url).hostname or ""


# ---------------------------------------------------------------------------
# 规则库：25 条，覆盖鉴权 / TLS / 网络暴露 / 管理面 / 可观测性 / 日志 / 限额 / 上游
# ---------------------------------------------------------------------------
RULES = [
    # ---- 鉴权 ----
    rule("AUTH-001", "critical", "推理 API 未启用鉴权", "auth.enabled",
         lambda c: not bool(get(c, "auth.enabled", False)),
         "未鉴权的推理端点等于开放的算力与模型能力，任何能访问该端口的人都能消耗额度、"
         "窃取模型输出，甚至通过提示注入触发工具链。",
         "默认拒绝：接入 OIDC/JWT 或 mTLS，网关层统一鉴权，缺失凭据返回 401。"),
    rule("AUTH-002", "high", "鉴权模式为 none/open", "auth.mode",
         lambda c: str(get(c, "auth.mode", "")).lower() in ("none", "open", "anonymous", ""),
         "显式声明无鉴权模式，通常意味着开发/调试配置被带到了生产。",
         "生产环境改为 jwt / oidc / mtls，并删除 none 模式的分支。"),
    rule("AUTH-003", "medium", "仅使用静态 API Key", "auth.mode",
         lambda c: str(get(c, "auth.mode", "")).lower() in ("static_api_key", "api_key"),
         "静态密钥容易随日志、代码仓库、前端包泄露，且难以按租户细粒度吊销。",
         "升级为短期 JWT + 刷新令牌，或 mTLS 客户端证书；至少做到按租户一密钥、可即时吊销。"),
    rule("AUTH-004", "medium", "令牌/密钥有效期过长", "auth.token_ttl_s",
         lambda c: get(c, "auth.token_ttl_s") is None or int(get(c, "auth.token_ttl_s") or 0) > 86400,
         "长期有效的凭据一旦泄露，攻击窗口以天/周计；无法通过轮换快速止损。",
         "访问令牌有效期 <= 1 小时，配合短时刷新令牌；建立密钥轮换与吊销流程。"),

    # ---- 传输安全 ----
    rule("TLS-001", "critical", "未启用 TLS", "tls.enabled",
         lambda c: not bool(get(c, "tls.enabled", False)),
         "提示词、模型输出、API Key 均以明文传输，可被旁路嗅探与中间人篡改。",
         "强制 HTTPS/TLS 1.3，关闭明文端口；证书由内部 CA 签发并自动轮换。"),
    rule("TLS-002", "high", "TLS 最低版本过低或未声明", "tls.min_version",
         lambda c: bool(get(c, "tls.enabled", False))
         and str(get(c, "tls.min_version", "")).upper() not in ("TLS1.2", "TLS1.3"),
         "TLS 1.0/1.1 已被主流合规要求淘汰，存在已知降级与 BEAST 类风险。",
         "最低版本设为 TLS 1.2（推荐 1.3），禁用弱套件与压缩。"),
    rule("TLS-003", "medium", "未启用 mTLS 客户端证书", "tls.client_ca",
         lambda c: bool(get(c, "tls.enabled", False)) and not bool(get(c, "tls.client_ca", False)),
         "只有服务端证书时，任何拿到 API Key 的客户端都能直连；内网推理服务应做双向认证。",
         "为网关与推理服务启用 mTLS；客户端证书由平台 CA 签发并绑定 workload identity。"),

    # ---- 网络暴露 ----
    rule("NET-001", "high", "监听所有网卡（0.0.0.0/::）", "bind",
         lambda c: str(get(c, "bind", "")).strip() in ("0.0.0.0", "::", "[::]", "*"),
         "推理端口暴露到所有网络接口，绕过网关直连后端，放大攻击面。",
         "默认绑定 127.0.0.1 或 Pod 内网地址，经 Ingress/网关统一入口；用 NetworkPolicy 限制来源。"),
    rule("NET-002", "high", "CORS 允许任意来源", "cors.allow_origins",
         lambda c: (lambda o: (not o) or ("*" in o))(get(c, "cors.allow_origins", [])),
         "浏览器端可被任意站点跨域调用推理 API，配合用户 Cookie/凭据造成 CSRF 与额度盗用。",
         "白名单精确到协议+域名+端口；需要跨域时使用短期 CORS 令牌，禁止 * 与 credentials 组合。"),
    rule("NET-003", "high", "未设置速率限制", "rate_limit",
         lambda c: get(c, "rate_limit") is None or int(get(c, "rate_limit") or 0) <= 0,
         "无限制的推理端点可被用于刷额度、DoS、以及在有限时间内做大规模提示注入探测。",
         "按租户/IP/Key 做多维限流（RPM+TPM+并发），返回 429 并记录审计日志。"),
    rule("NET-004", "medium", "限速阈值过宽", "rate_limit",
         lambda c: int(get(c, "rate_limit") or 0) > 600,
         "单 IP 分钟级 600 次以上对 LLM 推理而言成本极高，异常流量难以触发告警。",
         "结合业务压测定基线，通常 60–300 RPM/租户；GPU 集群按 token/秒二次限流。"),
    rule("NET-005", "high", "Host 头校验缺失", "allowed_hosts",
         lambda c: (lambda h: (not h) or ("*" in h))(get(c, "allowed_hosts", [])),
         "未校验 Host/SNI 可导致 Host 头注入、缓存投毒与虚拟主机混淆。",
         "配置 allowed_hosts 白名单，网关层拒绝未知 Host，并启用 TLS SNI 校验。"),
    rule("NET-006", "medium", "无条件信任代理请求头", "trust_proxy_headers",
         lambda c: bool(get(c, "trust_proxy_headers", False)),
         "直接信任 X-Forwarded-For/X-Real-IP 会被伪造，导致限流、审计、封禁全部绕过。",
         "只在可信代理 CIDR 内解析转发头，边缘网关负责剥离客户端伪造的同类头。"),

    # ---- 管理面 ----
    rule("ADMIN-001", "critical", "管理接口对外开放", "admin_endpoints_enabled",
         lambda c: bool(get(c, "admin_endpoints_enabled", False)),
         "/admin、/metrics、/debug、/reload 等接口一旦暴露，常直接导致模型热替换、配置读取或 RCE。",
         "管理面绑定内网/独立端口并强制 mTLS；默认关闭，按需临时开启并审批。"),

    # ---- 可观测性与信息暴露 ----
    rule("OBS-001", "medium", "指标端点公开", "metrics_public",
         lambda c: bool(get(c, "metrics_public", False)),
         "/metrics 会泄露模型名、版本、GPU 型号、请求量与错误率，为攻击者提供侦察信息。",
         "指标走独立内网端口 + mTLS，或在网关层做鉴权与来源限制。"),
    rule("OBS-002", "high", "调试模式开启", "debug",
         lambda c: bool(get(c, "debug", False)),
         "debug 模式常伴随详细异常栈、环境变量、内部地址回显，甚至调试器端口。",
         "生产强制 debug=false；用结构化错误码替代异常栈，调试信息只进内网日志。"),
    rule("OBS-003", "low", "模型清单全量暴露", "model_listing",
         lambda c: str(get(c, "model_listing", "")).lower() == "full",
         "/v1/models 返回完整模型清单与元数据，便于攻击者选择高价值目标并判断版本漏洞。",
         "关闭或仅返回当前租户被授权的模型名；元数据（量化格式、上下文长度）不对外。"),
    rule("OBS-004", "low", "模型名称可枚举", "model_listing",
         lambda c: str(get(c, "model_listing", "")).lower() in ("names", "list"),
         "即使不给元数据，模型名本身也能暴露业务与版本信息。",
         "按租户做模型可见性控制；对外只暴露别名（alias）而非真实权重名。"),

    # ---- 日志与隐私 ----
    rule("LOG-001", "high", "记录完整提示词", "log_prompts",
         lambda c: bool(get(c, "log_prompts", False)),
         "提示词中常含商业机密、代码、个人数据；明文落盘会把推理服务变成隐私泄露源。",
         "默认不记录原文；如需审计，只记录哈希/长度/脱敏模板，并设置访问控制与保留期限。"),
    rule("LOG-002", "critical", "记录 PII 明文", "log_pii",
         lambda c: bool(get(c, "log_pii", False)),
         "手机号、身份证、邮箱等 PII 落入日志即违反《个人信息保护法》最小必要原则，且扩大泄露半径。",
         "禁止记录 PII 原文；引入字段级脱敏（掩码/令牌化），日志平台做正则兜底与访问审计。"),

    # ---- 资源限额 ----
    rule("LIM-001", "medium", "输入 token 上限缺失或过大", "max_input_tokens",
         lambda c: int(get(c, "max_input_tokens") or 0) <= 0
         or int(get(c, "max_input_tokens") or 0) > 32768,
         "超长输入会放大上下文注入、显存耗尽与按 token 计费的成本攻击面。",
         "按业务设置 4k–32k 上限；超限返回 413，并在网关层做长度预检。"),
    rule("LIM-002", "medium", "输出 token 上限缺失或过大", "max_output_tokens",
         lambda c: int(get(c, "max_output_tokens") or 0) <= 0
         or int(get(c, "max_output_tokens") or 0) > 8192,
         "不限制输出会导致生成长文本拖垮 GPU、放大成本，并可能帮助攻击者批量生成有害内容。",
         "设置输出上限（如 1024），流式响应也要有硬性截断。"),
    rule("LIM-003", "medium", "请求超时缺失或过长", "request_timeout_s",
         lambda c: int(get(c, "request_timeout_s") or 0) <= 0
         or int(get(c, "request_timeout_s") or 0) > 120,
         "无超时会让慢请求长期占用 worker，形成低成本 DoS（slowloris 类）。",
         "网关与推理服务分别设置 30–60s 超时；长任务走异步队列并返回任务 ID。"),

    # ---- 上游链路 ----
    rule("UP-001", "medium", "上游使用明文 HTTP", "upstream_url",
         lambda c: str(get(c, "upstream_url", "")).lower().startswith("http://"),
         "网关到推理后端的流量若为明文，内网嗅探即可拿到完整提示词与输出。",
         "上游使用 https + 内部 CA；同一 Pod 内可用 unix socket + 网络策略。"),
    rule("UP-002", "low", "上游使用裸 IP 地址", "upstream_url",
         lambda c: _is_ip(_upstream_host(c)),
         "裸 IP 绕过服务发现与证书主机名校验，难以做 mTLS 身份绑定和流量治理。",
         "使用服务名/内部域名，配合 DNS 与证书一致性校验；如需直连 IP 必须固定并做 mTLS。"),
]


def audit_config(path):
    with open(path, "r", encoding="utf-8") as f:
        cfg = json.load(f)

    findings = []
    for r in RULES:
        try:
            violated = bool(r["check"](cfg))
        except Exception as exc:  # 配置字段类型异常也算问题，不能静默放过
            violated = True
            rule = r
            findings.append({
                "id": r["id"],
                "severity": r["severity"],
                "title": r["title"],
                "evidence": f"{r['field']} = <无法求值: {exc}>",
                "why": r["why"],
                "remediation": r["remediation"],
            })
            continue
        if violated:
            findings.append({
                "id": r["id"],
                "severity": r["severity"],
                "title": r["title"],
                "evidence": f"{r['field']} = {_fmt(get(cfg, r['field'], None))}",
                "why": r["why"],
                "remediation": r["remediation"],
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
        "file": os.path.basename(path),
        "path": os.path.relpath(path, HERE).replace(os.sep, "/"),
        "profile": cfg.get("profile", os.path.splitext(os.path.basename(path))[0]),
        "score": score,
        "band": band,
        "counts": counts,
        "findings": findings,
        "rules_total": len(RULES),
    }


def print_summary(results):
    print("\n=== 总览 ===")
    header = f"{'配置':<20}{'风险分':>8}{'等级':>6}{'严重':>6}{'高危':>6}{'中危':>6}{'低危':>6}{'findings':>10}"
    print(header)
    print("-" * 74)
    for r in results:
        c = r["counts"]
        print(f"{r['file']:<20}{r['score']:>8}{r['band']:>6}{c['critical']:>6}"
              f"{c['high']:>6}{c['medium']:>6}{c['low']:>6}{len(r['findings']):>10}")


def print_findings(result):
    print(f"\n=== {result['file']}（{result['score']}/100，{result['band']}）===")
    if not result["findings"]:
        print("  未发现违规项，符合生产基线。")
        return
    for i, f in enumerate(result["findings"], 1):
        print(f"  {i:02d}. [{f['severity']:<8}] {f['id']} {f['title']}")
        print(f"      证据 : {f['evidence']}")
        print(f"      原因 : {f['why']}")
        print(f"      修复 : {f['remediation']}")


def build_markdown(results):
    lines = []
    lines.append("# LLM 推理 API / 网关配置审计报告")
    lines.append("")
    lines.append("> 本报告由 `audit_api.py` 离线生成。评分 = 各 finding 严重度权重之和"
                 "（critical 25 / high 15 / medium 8 / low 3），封顶 100。")
    lines.append("")
    lines.append("## 1. 总览")
    lines.append("")
    lines.append("| 配置 | 风险分 | 等级 | 严重 | 高危 | 中危 | 低危 | findings |")
    lines.append("|---|---:|---|---:|---:|---:|---:|---:|")
    for r in results:
        c = r["counts"]
        lines.append(f"| `{r['file']}` | {r['score']} | {r['band']} | {c['critical']} | "
                     f"{c['high']} | {c['medium']} | {c['low']} | {len(r['findings'])} |")
    lines.append("")
    lines.append("## 2. 详细发现")
    for r in results:
        lines.append("")
        lines.append(f"### `{r['file']}` — {r['score']}/100（{r['band']}）")
        lines.append("")
        if not r["findings"]:
            lines.append("未发现违规项，符合生产基线。")
            continue
        lines.append("| 严重度 | 规则 | 标题 | 证据 | 原因 | 修复建议 |")
        lines.append("|---|---|---|---|---|---|")
        for f in r["findings"]:
            lines.append(
                f"| {SEVERITY_LABEL[f['severity']]} | {f['id']} | {f['title']} | "
                f"`{f['evidence']}` | {f['why']} | {f['remediation']} |"
            )
    lines.append("")
    lines.append("## 3. 评分口径与使用方式")
    lines.append("")
    lines.append("- 风险分仅用于横向比较配置“离生产基线有多远”，不是概率，也不能替代人工评审。")
    lines.append("- CI 卡点建议：`hardened` 类配置必须 <= 10 分；出现 critical 直接失败。")
    lines.append("- 规则库与修复建议见 `audit_api.py`；新增规则时同步补测试与 README 基线表。")
    lines.append("")
    return "\n".join(lines)


def print_rules():
    print(f"规则库共 {len(RULES)} 条：")
    print(f"{'ID':<10}{'严重度':<10}{'字段':<24}标题")
    print("-" * 92)
    for r in RULES:
        print(f"{r['id']:<10}{SEVERITY_LABEL[r['severity']]:<10}{r['field']:<24}{r['title']}")


def main(argv):
    if "--rules" in argv:
        print_rules()
        return 0

    explicit = [a for a in argv[1:] if not a.startswith("-")]
    if explicit:
        paths = explicit
    else:
        paths = sorted(glob.glob(os.path.join(CONFIG_DIR, "*.json")))

    if not paths:
        print(f"未找到配置文件：{CONFIG_DIR}")
        return 1

    results = [audit_config(p) for p in paths]

    print("=" * 84)
    print("Lab07 LLM 推理 API / 网关配置审计")
    print(f"规则库：{len(RULES)} 条（critical 25 / high 15 / medium 8 / low 3，封顶 100）")
    print(f"配置目录：{os.path.relpath(CONFIG_DIR, HERE)}（{len(results)} 个配置）")
    print("=" * 84)
    print_summary(results)
    for r in results:
        print_findings(r)

    # ---------------- 自动断言：配置分级必须符合预期 ----------------
    by_profile = {r["profile"]: r for r in results}
    checks = []
    if "insecure" in by_profile:
        checks.append(("insecure 风险分 >= 70", by_profile["insecure"]["score"] >= 70,
                       f"{by_profile['insecure']['score']}/100"))
    if "hardened" in by_profile:
        checks.append(("hardened 风险分 <= 10", by_profile["hardened"]["score"] <= 10,
                       f"{by_profile['hardened']['score']}/100"))
    if "insecure" in by_profile and "hardened" in by_profile:
        checks.append(("insecure 分高于 hardened",
                       by_profile["insecure"]["score"] > by_profile["hardened"]["score"],
                       "风险排序符合预期"))
    if "medium" in by_profile and "hardened" in by_profile:
        checks.append(("medium 分高于 hardened",
                       by_profile["medium"]["score"] > by_profile["hardened"]["score"],
                       f"{by_profile['medium']['score']} > {by_profile['hardened']['score']}"))
    checks.append(("规则条数 >= 20", len(RULES) >= 20, f"{len(RULES)} 条"))
    checks.append(("每个 finding 均含 id/severity/why/remediation",
                   all(all(k in f and f[k] for k in ("id", "severity", "why", "remediation"))
                       for r in results for f in r["findings"]),
                   "结构完整"))

    print("\n=== 验收检查 ===")
    all_ok = True
    for name, ok, detail in checks:
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}（{detail}）")
        all_ok = all_ok and ok

    markdown = build_markdown(results)
    with open(REPORT_MD, "w", encoding="utf-8") as f:
        f.write(markdown)
    with open(RESULT_JSON, "w", encoding="utf-8") as f:
        json.dump({"tool": "lab07-api-hardening", "rules_total": len(RULES),
                   "severity_weight": SEVERITY_WEIGHT, "results": results},
                  f, ensure_ascii=False, indent=2)
    print(f"\nMarkdown 报告：{os.path.basename(REPORT_MD)}")
    print(f"JSON 结果    ：{os.path.basename(RESULT_JSON)}")
    print("PASS" if all_ok else "FAIL")
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
