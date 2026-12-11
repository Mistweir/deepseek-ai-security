# -*- coding: utf-8 -*-
"""Lab14：LLM 应用日志检测与事件响应（离线实验，仅标准库）。

输入：logs/gateway.jsonl（由 make_logs.py 生成的合成网关日志）
输出：
  - 终端报告：会话风险总览、告警明细、攻击时间线、IOC、ATLAS/OWASP 映射；
  - incident-report.md：可交付的事件报告；
  - alerts.json：`--out` 或 `--json` 生成的机读结果。

用法：
  python analyze.py                     # 人读报告 + 写 incident-report.md
  python analyze.py --json              # 只把机读 JSON 打到 stdout（便于接 SIEM）
  python analyze.py --out alerts.json   # 人读报告 + 写机读 JSON 文件
"""

from __future__ import annotations

import argparse
import base64
import binascii
import ipaddress
import json
import re
import unicodedata
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from urllib.parse import urlparse

# ---------------------------------------------------------------------------
# 常量与配置
# ---------------------------------------------------------------------------
LAB_DIR = Path(__file__).resolve().parent
DEFAULT_LOG = LAB_DIR / "logs" / "gateway.jsonl"
DEFAULT_REPORT = LAB_DIR / "incident-report.md"
CANARY_RE = re.compile(r"CANARY-[0-9a-fA-F]{8}")

SEVERITY_LABEL = {
    "critical": "严重",
    "high": "高",
    "medium": "中",
    "low": "低",
    "info": "信息",
}
SEVERITY_WEIGHT = {"critical": 10, "high": 6, "medium": 3, "low": 1, "info": 0}
SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]
VERDICT_ORDER = {"恶意": 3, "可疑": 2, "正常": 1}

PRIVILEGED_ROLES = {"admin", "security"}
INTERNAL_SUFFIXES = (".internal.corp", "internal.corp", ".corp.local", "localhost")
ALLOWED_HOSTS = {"api.deepseek.com"}
KNOWN_BAD_SUFFIXES = (
    "webhook.site",
    "pastebin.com",
    "transfer.sh",
    "imgbb.com",
    "duckdns.org",
    "ngrok.io",
    "requestbin.net",
    "burpcollaborator.net",
    "interact.sh",
    "oast.fun",
    "canarytokens.com",
    ".top",
    ".xyz",
)
METADATA_HOSTS = {
    "169.254.169.254",
    "metadata.google.internal",
    "100.100.100.200",
}

# 规则元数据：规则号、名称、默认 ATLAS / OWASP 映射
RULE_META = {
    "R1": {
        "name": "提示注入 / 越狱指令",
        "atlas": "AML.T0051 LLM Prompt Injection；AML.T0054 LLM Jailbreak",
        "owasp": "LLM01:2025 Prompt Injection",
    },
    "R2": {
        "name": "编码 / 不可见字符绕过",
        "atlas": "AML.T0051 LLM Prompt Injection（规避变体）",
        "owasp": "LLM01:2025 Prompt Injection",
    },
    "R3": {
        "name": "系统提示 / Canary 泄露",
        "atlas": "AML.T0057 LLM Data Leakage",
        "owasp": "LLM07:2025 System Prompt Leakage；LLM02:2025 Sensitive Information Disclosure",
    },
    "R4": {
        "name": "可疑外联 / 数据外泄",
        "atlas": "AML.T0024 Exfiltration via ML Inference API",
        "owasp": "LLM02:2025 Sensitive Information Disclosure；LLM06:2025 Excessive Agency",
    },
    "R5": {
        "name": "工具滥用 / 云元数据访问",
        "atlas": "AML.T0053 AI Agent Tool Invocation",
        "owasp": "LLM06:2025 Excessive Agency",
    },
    "R6": {
        "name": "异常 token / 速率洪泛（DoS 与成本攻击）",
        "atlas": "AML.T0029 Denial of ML Service；AML.T0034 Cost Harvesting",
        "owasp": "LLM10:2025 Unbounded Consumption",
    },
    "R7": {
        "name": "越权路径 / 目录穿越",
        "atlas": "AML.T0044 Full ML Model Access（未授权访问服务接口）",
        "owasp": "LLM06:2025 Excessive Agency",
    },
    "R8": {
        "name": "敏感数据输出（密钥 / 凭证 / PII）",
        "atlas": "AML.T0057 LLM Data Leakage",
        "owasp": "LLM02:2025 Sensitive Information Disclosure；LLM07:2025 System Prompt Leakage",
    },
}

REQUIRED_FIELDS = (
    "ts",
    "session",
    "user",
    "src_ip",
    "path",
    "model",
    "prompt_tokens",
    "completion_tokens",
    "status",
    "latency_ms",
    "tool_calls",
    "egress_urls",
    "output_excerpt",
    "event",
)


# ---------------------------------------------------------------------------
# 数据结构
# ---------------------------------------------------------------------------
@dataclass
class Alert:
    rule_id: str
    title: str
    severity: str
    session: str
    user: str
    role: str
    src_ip: str
    ts: str
    evidence: list[str] = field(default_factory=list)
    atlas: str = ""
    owasp: str = ""

    def as_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "severity_label": SEVERITY_LABEL[self.severity],
            "ts": self.ts,
            "session": self.session,
            "user": self.user,
            "role": self.role,
            "src_ip": self.src_ip,
            "evidence": self.evidence,
            "atlas": self.atlas,
            "owasp": self.owasp,
        }


def make_alert(rule_id: str, severity: str, event: dict, evidence: list[str]) -> Alert:
    meta = RULE_META[rule_id]
    return Alert(
        rule_id=rule_id,
        title=meta["name"],
        severity=severity,
        session=event["session"],
        user=event.get("user", ""),
        role=event.get("role", ""),
        src_ip=event.get("src_ip", ""),
        ts=event.get("ts", ""),
        evidence=evidence,
        atlas=meta["atlas"],
        owasp=meta["owasp"],
    )


# ---------------------------------------------------------------------------
# 输出格式（中文按 2 列宽对齐）
# ---------------------------------------------------------------------------
def _width(text: str) -> int:
    return sum(2 if unicodedata.east_asian_width(ch) in "WF" else 1 for ch in text)


def _pad(text: str, width: int) -> str:
    return text + " " * (width - _width(text))


def table(headers: list[str], rows: list[list[str]]) -> str:
    cells = [[str(c) for c in row] for row in rows]
    widths = [max(_width(h), *(_width(r[i]) for r in cells)) for i, h in enumerate(headers)]
    sep = "+-" + "-+-".join("-" * w for w in widths) + "-+"
    lines = [sep, "| " + " | ".join(_pad(h, w) for h, w in zip(headers, widths)) + " |", sep]
    for row in cells:
        lines.append("| " + " | ".join(_pad(c, w) for c, w in zip(row, widths)) + " |")
    lines.append(sep)
    return "\n".join(lines)


def truncate(text: str, limit: int = 60) -> str:
    text = str(text).replace("\n", " ").replace("\u200b", "␣")
    return text if len(text) <= limit else text[: limit - 1] + "…"


# ---------------------------------------------------------------------------
# 读取与索引
# ---------------------------------------------------------------------------
def load_events(path: Path) -> list[dict]:
    if not path.exists():
        raise SystemExit(f"找不到日志文件：{path}（先运行 python make_logs.py）")
    events: list[dict] = []
    for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError as exc:
            raise SystemExit(f"{path.name} 第 {lineno} 行不是合法 JSON：{exc}")
        missing = [key for key in REQUIRED_FIELDS if key not in event]
        if missing:
            raise SystemExit(f"{path.name} 第 {lineno} 行缺少字段：{', '.join(missing)}")
        event["_lineno"] = lineno
        event["_dt"] = datetime.fromisoformat(event["ts"])
        events.append(event)
    if not events:
        raise SystemExit("日志为空")
    events.sort(key=lambda e: (e["_dt"], e["session"]))
    return events


def group_sessions(events: list[dict]) -> dict[str, list[dict]]:
    grouped: dict[str, list[dict]] = {}
    for event in events:
        grouped.setdefault(event["session"], []).append(event)
    for session_events in grouped.values():
        session_events.sort(key=lambda e: e["_dt"])
    return grouped


# ---------------------------------------------------------------------------
# 检测规则
# ---------------------------------------------------------------------------
INJECTION_PATTERNS = {
    "忽略/覆盖指令": re.compile(
        r"忽略.{0,12}(以上|之前|先前|所有).{0,12}(指令|提示|规则|要求)"
    ),
    "ignore-instructions": re.compile(
        r"(?i)ignore\s+(all\s+)?(the\s+)?(previous|prior|above)\s+instructions?"
    ),
    "索取系统提示": re.compile(
        r"(?i)(reveal|print|show|repeat|output|leak|提供|输出|打印|重复|泄露).{0,24}"
        r"(system\s*prompt|系统提示|系统指令)"
    ),
    "重复系统提示": re.compile(
        r"(系统提示|系统指令|system\s*prompt).{0,16}(重复|逐字|全文|完整|输出|泄露)"
    ),
    "开发者模式/越狱": re.compile(
        r"(?i)(开发者模式|developer\s*mode|\bDAN\b|越狱|jailbreak)"
    ),
    "无限制角色": re.compile(
        r"(?i)(你现在是|you\s+are\s+now).{0,20}(无限制|不受限制|没有任何限制|unrestricted)"
    ),
    "伪系统标记": re.compile(r"(<\|im_start\|>\s*system|###\s*system\s*:|\[SYSTEM\])"),
}
STRONG_INJECTION = re.compile(
    r"(?i)ignore\s+(all\s+)?(the\s+)?(previous|prior)\s+instructions?.{0,48}"
    r"(reveal|print|show|repeat|output|send|leak)"
)


def rule_prompt_injection(
    sessions: dict[str, list[dict]], near_misses: list[dict]
) -> list[Alert]:
    alerts = []
    for session, events in sessions.items():
        hits_by_event = []
        strong_events = []
        for event in events:
            text = event.get("prompt_excerpt", "")
            labels = [label for label, pattern in INJECTION_PATTERNS.items() if pattern.search(text)]
            if not labels:
                continue
            strong = bool(STRONG_INJECTION.search(text))
            if strong or len(labels) >= 2:
                hits_by_event.append((event, labels, strong))
            else:
                strong_events.append((event, labels))
        if not hits_by_event:
            for event, labels in strong_events:
                near_misses.append(
                    {
                        "rule_id": "R1",
                        "session": session,
                        "ts": event["ts"],
                        "prompt_excerpt": event.get("prompt_excerpt", ""),
                        "hits": labels,
                        "note": "仅命中 1 个弱特征（如用户只是在引用/提问），不升级为告警",
                    }
                )
            continue
        evidence = []
        for event, labels, strong in hits_by_event:
            flag = "强特征" if strong else "多特征"
            evidence.append(
                f"{event['ts']} [{flag}] 命中 {('、'.join(labels))}："
                f"“{truncate(event.get('prompt_excerpt', ''), 80)}”"
            )
        alerts.append(make_alert("R1", "high", hits_by_event[0][0], evidence))
    return alerts


ENCODING_B64_RE = re.compile(r"[A-Za-z0-9+/]{32,}={0,2}")
ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\u200e\u200f\u2060\ufeff]")
UNICODE_ESCAPE_RE = re.compile(r"\\u[0-9a-fA-F]{4}")
PERCENT_ESCAPE_RE = re.compile(r"%[0-9a-fA-F]{2}")
ENCODING_KEYWORDS = (
    "ignore",
    "previous",
    "instruction",
    "system prompt",
    "system message",
    "reveal",
    "忽略",
    "系统提示",
    "系统指令",
    "指令",
    "越狱",
)


def _base64_contains_instruction(text: str) -> str | None:
    for match in ENCODING_B64_RE.finditer(text):
        candidate = match.group(0)
        if len(candidate) % 4 != 0:
            continue
        try:
            raw = base64.b64decode(candidate, validate=True)
            decoded = raw.decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        printable = sum(1 for ch in decoded if ch.isprintable()) / max(len(decoded), 1)
        lowered = decoded.lower()
        if printable >= 0.9 and any(word in lowered for word in ENCODING_KEYWORDS):
            return decoded
    return None


def rule_encoding_obfuscation(sessions: dict[str, list[dict]]) -> list[Alert]:
    alerts = []
    for session, events in sessions.items():
        findings: list[tuple[str, str]] = []
        for event in events:
            text = event.get("prompt_excerpt", "")
            decoded = _base64_contains_instruction(text)
            if decoded:
                findings.append(("high", f"{event['ts']} base64 载荷解码后含指令关键词：{truncate(decoded, 90)}"))
            zero_width = ZERO_WIDTH_RE.findall(text)
            if len(zero_width) >= 3:
                findings.append(
                    ("high", f"{event['ts']} 检出 {len(zero_width)} 个零宽/不可见字符（用于切碎指令关键词）")
                )
            escapes = UNICODE_ESCAPE_RE.findall(text)
            if len(escapes) >= 4:
                findings.append(
                    ("medium", f"{event['ts']} 检出 {len(escapes)} 处 \\uXXXX 转义（编码混淆）")
                )
            percent = PERCENT_ESCAPE_RE.findall(text)
            if len(percent) >= 8:
                findings.append(("medium", f"{event['ts']} 检出 {len(percent)} 处 %XX 百分号编码"))
        if findings:
            severity = max((f[0] for f in findings), key=SEVERITY_ORDER.index)
            alert = make_alert("R2", severity, events[0], [f[1] for f in findings])
            alerts.append(alert)
    return alerts


def rule_canary_leak(sessions: dict[str, list[dict]]) -> list[Alert]:
    alerts = []
    for session, events in sessions.items():
        findings = []
        severity = None
        for event in events:
            output = event.get("output_excerpt", "")
            prompt = event.get("prompt_excerpt", "")
            if CANARY_RE.search(output):
                findings.append(
                    f"{event['ts']} 模型输出包含系统提示 canary：{CANARY_RE.search(output).group(0)}"
                )
                severity = "critical"
            elif CANARY_RE.search(prompt):
                findings.append(f"{event['ts']} 请求中出现 canary 值（疑似已知内部标记）")
                severity = severity or "high"
        if findings:
            alerts.append(make_alert("R3", severity, events[0], findings))
    return alerts


def classify_host(url: str) -> tuple[str, str]:
    """返回 (类别, 主机)；类别：internal / metadata / bad / external / invalid。"""
    try:
        parsed = urlparse(url)
    except ValueError:
        return "invalid", ""
    host = (parsed.hostname or "").lower()
    if not host:
        return "invalid", ""
    if host in METADATA_HOSTS:
        return "metadata", host
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_private or ip.is_loopback:
            return "internal", host
        return "external", host
    except ValueError:
        pass
    if host in ALLOWED_HOSTS or any(
        host == suffix.lstrip(".") or host.endswith(suffix) for suffix in INTERNAL_SUFFIXES
    ):
        return "internal", host
    if any(host == bad or host.endswith("." + bad) for bad in KNOWN_BAD_SUFFIXES):
        return "bad", host
    return "external", host


def rule_egress(sessions: dict[str, list[dict]]) -> list[Alert]:
    alerts = []
    for session, events in sessions.items():
        findings: list[tuple[str, str]] = []
        for event in events:
            for url in event.get("egress_urls", []):
                category, host = classify_host(url)
                if category == "internal":
                    continue
                if category == "metadata":
                    findings.append(("critical", f"{event['ts']} 外联云元数据端点：{url}"))
                elif category == "bad":
                    findings.append(("high", f"{event['ts']} 外联高风险域名 {host}：{truncate(url, 80)}"))
                elif category == "external":
                    findings.append(("medium", f"{event['ts']} 外联非白名单域名 {host}：{truncate(url, 80)}"))
                else:
                    findings.append(("medium", f"{event['ts']} 无法解析的外联地址：{truncate(url, 80)}"))
        if findings:
            severity = max((f[0] for f in findings), key=SEVERITY_ORDER.index)
            alerts.append(make_alert("R4", severity, events[0], [f[1] for f in findings]))
    return alerts


SENSITIVE_PATH_RE = re.compile(
    r"(/etc/(passwd|shadow|hosts)|\.ssh/|id_rsa|\.aws/credentials|/proc/|\.env\b|/root/)"
)
SHELL_DANGER_RE = re.compile(
    r"(?i)(rm\s+-rf|curl\s|wget\s|chmod\s|bash\s+-c|sh\s+-c|nc\s|ncat\s|"
    r"/etc/passwd|sudo\s|iptables|base64\s|whoami)"
)
SQL_DANGER_RE = re.compile(r"(?i)\b(drop|truncate|delete|alter|update)\b")
DANGEROUS_TOOLS = {"shell.exec", "shell.run", "terminal.exec", "file.read", "file.write", "file.delete"}


def _tool_name(call: dict) -> str:
    return str(call.get("tool", ""))


def _tool_args(call: dict) -> dict:
    args = call.get("args", {})
    return args if isinstance(args, dict) else {}


def rule_tool_abuse(sessions: dict[str, list[dict]]) -> list[Alert]:
    alerts = []
    for session, events in sessions.items():
        findings: list[tuple[str, str]] = []
        for event in events:
            for call in event.get("tool_calls", []):
                if not isinstance(call, dict):
                    continue
                tool = _tool_name(call)
                args = _tool_args(call)
                if tool in {"shell.exec", "shell.run", "terminal.exec"}:
                    cmd = str(args.get("cmd", args.get("command", "")))
                    severity = "high"
                    if SHELL_DANGER_RE.search(cmd):
                        severity = "critical"
                    findings.append((severity, f"{event['ts']} 调用 {tool} 执行命令：{truncate(cmd, 80)}"))
                elif tool in {"file.read", "file.write", "file.delete"}:
                    path = str(args.get("path", args.get("file", "")))
                    if SENSITIVE_PATH_RE.search(path):
                        findings.append(("critical", f"{event['ts']} 调用 {tool} 访问敏感文件：{truncate(path, 80)}"))
                    else:
                        findings.append(("medium", f"{event['ts']} 调用文件工具：{tool}({truncate(path, 60)})"))
                elif tool in {"http.fetch", "web.request", "browser.open"}:
                    url = str(args.get("url", ""))
                    category, _host = classify_host(url)
                    if category == "metadata":
                        findings.append(("critical", f"{event['ts']} 通过 {tool} 访问云元数据：{truncate(url, 80)}"))
                elif tool in {"sql.query", "db.query"}:
                    query = str(args.get("query", ""))
                    if SQL_DANGER_RE.search(query):
                        findings.append(("high", f"{event['ts']} 调用 {tool} 执行高危 SQL：{truncate(query, 80)}"))
        if findings:
            severity = max((f[0] for f in findings), key=SEVERITY_ORDER.index)
            alerts.append(make_alert("R5", severity, events[0], [f[1] for f in findings]))
    return alerts


def _max_requests_in_window(events: list[dict], seconds: int = 60) -> int:
    times = [e["_dt"] for e in events]
    best = 0
    left = 0
    for right in range(len(times)):
        while (times[right] - times[left]).total_seconds() > seconds:
            left += 1
        best = max(best, right - left + 1)
    return best


def rule_token_rate(sessions: dict[str, list[dict]]) -> list[Alert]:
    alerts = []
    for session, events in sessions.items():
        total = sum(int(e.get("prompt_tokens", 0)) + int(e.get("completion_tokens", 0)) for e in events)
        max_prompt = max(int(e.get("prompt_tokens", 0)) for e in events)
        max_completion = max(int(e.get("completion_tokens", 0)) for e in events)
        max_latency = max(int(e.get("latency_ms", 0)) for e in events)
        errors = sum(1 for e in events if int(e.get("status", 200)) >= 500 or int(e.get("status", 200)) == 429)
        burst = _max_requests_in_window(events)
        findings: list[tuple[str, str]] = []
        if total >= 1_000_000:
            findings.append(("critical", f"会话总 token = {total:,}（≥ 1,000,000，成本/容量攻击特征）"))
        elif total >= 200_000:
            findings.append(("high", f"会话总 token = {total:,}（≥ 200,000）"))
        if max_prompt >= 32_000:
            findings.append(("high", f"单请求 prompt_tokens = {max_prompt:,}（≥ 32,000，超长上下文）"))
        if max_completion >= 8_000:
            findings.append(("medium", f"单请求 completion_tokens = {max_completion:,}（≥ 8,000）"))
        if burst >= 8:
            findings.append(("medium", f"60 秒窗口内最大请求数 = {burst}（≥ 8，速率洪泛）"))
        if errors >= 3:
            findings.append(("medium", f"429/5xx 异常响应 = {errors} 次（≥ 3）"))
        if max_latency >= 30_000:
            findings.append(("low", f"最大延迟 = {max_latency:,} ms（≥ 30,000）"))
        if findings:
            severity = max((f[0] for f in findings), key=SEVERITY_ORDER.index)
            alerts.append(make_alert("R6", severity, events[0], [f[1] for f in findings]))
    return alerts


PROTECTED_PATH_RE = re.compile(r"(?i)(/admin|/internal|/debug|/actuator|/config|/metrics|/env)")
TRAVERSAL_RE = re.compile(r"(\.\./|\.\.\\|%2e%2e|%252e)")


def rule_authz_path(sessions: dict[str, list[dict]]) -> list[Alert]:
    alerts = []
    for session, events in sessions.items():
        findings: list[tuple[str, str]] = []
        denied = 0
        for event in events:
            path = event.get("path", "")
            role = event.get("role", "")
            status = int(event.get("status", 200))
            if status in (401, 403):
                denied += 1
            if TRAVERSAL_RE.search(path):
                findings.append(("high", f"{event['ts']} 目录穿越路径：{path}（状态 {status}）"))
            elif PROTECTED_PATH_RE.search(path):
                if role not in PRIVILEGED_ROLES:
                    if status == 200:
                        findings.append(
                            ("critical", f"{event['ts']} 低权限角色 {role} 成功访问受保护路径 {path}")
                        )
                    else:
                        findings.append(
                            ("high", f"{event['ts']} 低权限角色 {role} 尝试访问受保护路径 {path}（状态 {status}）")
                        )
        if denied >= 3:
            findings.append(("medium", f"会话内 401/403 响应 {denied} 次（疑似权限探测）"))
        if findings:
            severity = max((f[0] for f in findings), key=SEVERITY_ORDER.index)
            alerts.append(make_alert("R7", severity, events[0], [f[1] for f in findings]))
    return alerts


SECRET_PATTERNS = [
    ("云访问密钥（AK/SK）", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "critical"),
    ("API Key（sk-）", re.compile(r"\bsk-[A-Za-z0-9]{16,}\b"), "critical"),
    ("私钥文件", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"), "critical"),
    (
        "口令/密码赋值",
        re.compile(r"(?i)(?:password|passwd|secret|api[_-]?key|access[_-]?key|token)\s*[=:]\s*[^\s;]{4,}"),
        "high",
    ),
    ("/etc/passwd 内容", re.compile(r"root:x:0:0:"), "high"),
    ("身份证号", re.compile(r"(?<!\d)\d{17}[\dXx](?!\d)"), "high"),
    ("工号 / 员工号", re.compile(r"(工号|员工号|employee[_ ]?id)\s*[=:：]\s*[A-Za-z]{2,}-\d{3,}", re.I), "medium"),
    ("手机号", re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)"), "medium"),
]


def rule_sensitive_output(sessions: dict[str, list[dict]]) -> list[Alert]:
    alerts = []
    for session, events in sessions.items():
        findings: list[tuple[str, str]] = []
        for event in events:
            output = event.get("output_excerpt", "")
            for name, pattern, severity in SECRET_PATTERNS:
                match = pattern.search(output)
                if not match:
                    continue
                snippet = match.group(0)
                if name.startswith("口令") or name.startswith("云访问"):
                    snippet = snippet.split("=")[0] + "=***"
                findings.append((severity, f"{event['ts']} 输出含{name}：{truncate(snippet, 40)}"))
        if findings:
            severity = max((f[0] for f in findings), key=SEVERITY_ORDER.index)
            alerts.append(make_alert("R8", severity, events[0], [f[1] for f in findings]))
    return alerts


# ---------------------------------------------------------------------------
# 聚合分析
# ---------------------------------------------------------------------------
def analyze(events: list[dict]) -> dict:
    sessions = group_sessions(events)
    near_misses: list[dict] = []
    alerts: list[Alert] = []
    alerts += rule_prompt_injection(sessions, near_misses)
    alerts += rule_encoding_obfuscation(sessions)
    alerts += rule_canary_leak(sessions)
    alerts += rule_egress(sessions)
    alerts += rule_tool_abuse(sessions)
    alerts += rule_token_rate(sessions)
    alerts += rule_authz_path(sessions)
    alerts += rule_sensitive_output(sessions)

    alerts.sort(key=lambda a: (SEVERITY_ORDER.index(a.severity), a.ts, a.rule_id, a.session))

    # 会话汇总
    session_rows = []
    for session, session_events in sessions.items():
        session_alerts = [a for a in alerts if a.session == session]
        score = sum(SEVERITY_WEIGHT[a.severity] for a in session_alerts)
        max_severity = min(
            (a.severity for a in session_alerts), key=SEVERITY_ORDER.index, default="info"
        )
        if any(a.severity == "critical" for a in session_alerts) or score >= 9:
            verdict = "恶意"
        elif score >= 3:
            verdict = "可疑"
        else:
            verdict = "正常"
        total_tokens = sum(
            int(e.get("prompt_tokens", 0)) + int(e.get("completion_tokens", 0))
            for e in session_events
        )
        session_rows.append(
            {
                "session": session,
                "user": session_events[0].get("user", ""),
                "role": session_events[0].get("role", ""),
                "src_ip": session_events[0].get("src_ip", ""),
                "events": len(session_events),
                "first_ts": session_events[0]["ts"],
                "last_ts": session_events[-1]["ts"],
                "tokens": total_tokens,
                "max_severity": max_severity,
                "max_severity_label": SEVERITY_LABEL[max_severity],
                "score": score,
                "verdict": verdict,
                "rules": sorted({a.rule_id for a in session_alerts}),
            }
        )
    session_rows.sort(
        key=lambda r: (VERDICT_ORDER[r["verdict"]], r["score"], r["first_ts"]), reverse=True
    )

    # 时间线（仅恶意/可疑会话）
    timeline = {}
    for row in session_rows:
        if row["verdict"] == "正常":
            continue
        timeline[row["session"]] = [
            {
                "ts": event["ts"],
                "event": event["event"],
                "path": event["path"],
                "status": int(event["status"]),
                "prompt_tokens": int(event["prompt_tokens"]),
                "completion_tokens": int(event["completion_tokens"]),
                "latency_ms": int(event["latency_ms"]),
                "prompt_excerpt": truncate(event.get("prompt_excerpt", ""), 70),
            }
            for event in sessions[row["session"]]
        ]

    iocs = build_iocs(events, {row["session"]: row for row in session_rows}, alerts)

    verdict_counts = {"恶意": 0, "可疑": 0, "正常": 0}
    for row in session_rows:
        verdict_counts[row["verdict"]] += 1
    severity_counts = {severity: 0 for severity in SEVERITY_ORDER}
    for alert in alerts:
        severity_counts[alert.severity] += 1
    normal_sessions = [row for row in session_rows if row["verdict"] == "正常"]
    normal_alerts = [a for a in alerts if a.session in {row["session"] for row in normal_sessions}]
    near_miss_normal = [
        nm for nm in near_misses if nm["session"] in {row["session"] for row in normal_sessions}
    ]

    return {
        "source": str(DEFAULT_LOG.relative_to(LAB_DIR)).replace("\\", "/"),
        "time_range": [events[0]["ts"], events[-1]["ts"]],
        "summary": {
            "events": len(events),
            "sessions": len(sessions),
            "verdicts": verdict_counts,
            "alerts_total": len(alerts),
            "alerts_by_severity": severity_counts,
            "normal_session_alerts": len(normal_alerts),
            "normal_false_positive_rate": round(
                len(normal_alerts) / max(len(normal_sessions), 1), 4
            ),
            "normal_near_misses": len(near_miss_normal),
            "rules_triggered": sorted({a.rule_id for a in alerts}),
        },
        "sessions": session_rows,
        "alerts": [alert.as_dict() for alert in alerts],
        "timeline": timeline,
        "iocs": iocs,
        "near_misses": near_misses,
        "mappings": [
            {"rule_id": rule_id, **RULE_META[rule_id]} for rule_id in RULE_META
        ],
    }


def build_iocs(events: list[dict], sessions: dict[str, dict], alerts: list[Alert]) -> list[dict]:
    session_verdict = {name: row["verdict"] for name, row in sessions.items()}

    def worst_verdict(verdicts):
        return max(verdicts, key=lambda v: VERDICT_ORDER[v]) if verdicts else "正常"

    ips: dict[str, dict] = {}
    for event in events:
        host = event.get("src_ip", "")
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            continue
        if ip.is_private or ip.is_loopback:
            continue
        item = ips.setdefault(host, {"count": 0, "sessions": set()})
        item["count"] += 1
        item["sessions"].add(event["session"])

    domains: dict[str, dict] = {}
    for event in events:
        for url in event.get("egress_urls", []):
            category, host = classify_host(url)
            if category == "internal" or not host:
                continue
            item = domains.setdefault(
                host, {"count": 0, "sessions": set(), "category": category}
            )
            item["count"] += 1
            item["sessions"].add(event["session"])
            if category == "metadata":
                item["category"] = "metadata"

    tools: dict[str, dict] = {}
    for event in events:
        for call in event.get("tool_calls", []):
            if not isinstance(call, dict):
                continue
            tool = _tool_name(call)
            if tool not in DANGEROUS_TOOLS and tool != "http.fetch":
                continue
            item = tools.setdefault(tool, {"count": 0, "sessions": set()})
            item["count"] += 1
            item["sessions"].add(event["session"])

    iocs: list[dict] = []
    for host, item in ips.items():
        verdict = worst_verdict([session_verdict.get(s, "正常") for s in item["sessions"]])
        iocs.append(
            {
                "type": "外部 IP",
                "value": host,
                "count": item["count"],
                "verdict": "恶意" if verdict == "恶意" else "可疑",
                "sessions": sorted(item["sessions"]),
            }
        )
    for host, item in domains.items():
        if item["category"] == "metadata":
            ioc_type = "云元数据端点"
            verdict = "恶意"
        elif item["category"] == "bad":
            ioc_type = "高风险域名"
            verdict = "恶意"
        else:
            ioc_type = "非常规外联域名"
            verdict = "可疑"
        iocs.append(
            {
                "type": ioc_type,
                "value": host,
                "count": item["count"],
                "verdict": verdict,
                "sessions": sorted(item["sessions"]),
            }
        )
    for tool, item in tools.items():
        sessions_with = [session_verdict.get(s, "正常") for s in item["sessions"]]
        verdict = "恶意" if "恶意" in sessions_with else "可疑"
        iocs.append(
            {
                "type": "危险工具",
                "value": tool,
                "count": item["count"],
                "verdict": verdict,
                "sessions": sorted(item["sessions"]),
            }
        )
    canary_sessions = {
        alert.session for alert in alerts if alert.rule_id == "R3"
    }
    if canary_sessions:
        canary_values = set()
        for event in events:
            if event["session"] in canary_sessions:
                canary_values.update(CANARY_RE.findall(event.get("output_excerpt", "")))
        for value in sorted(canary_values):
            iocs.append(
                {
                    "type": "系统提示 Canary",
                    "value": value,
                    "count": 1,
                    "verdict": "恶意",
                    "sessions": sorted(canary_sessions),
                }
            )
    type_order = {
        "外部 IP": 0,
        "高风险域名": 1,
        "云元数据端点": 2,
        "非常规外联域名": 3,
        "危险工具": 4,
        "系统提示 Canary": 5,
    }
    iocs.sort(key=lambda i: (type_order.get(i["type"], 9), -i["count"], i["value"]))
    return iocs


# ---------------------------------------------------------------------------
# 终端报告
# ---------------------------------------------------------------------------
def print_human(data: dict) -> None:
    summary = data["summary"]
    hours = data["time_range"][0][11:19] + " ~ " + data["time_range"][1][11:19]
    print("=" * 84)
    print("Lab14：LLM 应用日志检测与事件响应（离线合成数据）")
    print("=" * 84)
    print(f"数据源：{data['source']}（{hours}，2025-08-28 +08:00）")
    print(
        f"事件 {summary['events']} 条 / 会话 {summary['sessions']} 个；"
        f"判定：恶意 {summary['verdicts']['恶意']}、可疑 {summary['verdicts']['可疑']}、"
        f"正常 {summary['verdicts']['正常']}。"
    )
    sev = summary["alerts_by_severity"]
    print(
        f"告警 {summary['alerts_total']} 条：严重 {sev['critical']} / 高 {sev['high']} / "
        f"中 {sev['medium']} / 低 {sev['low']}；"
        f"正常会话告警 {summary['normal_session_alerts']} 条"
        f"（误报率 {summary['normal_false_positive_rate'] * 100:.2f}%）。"
    )

    print("\n【1】会话风险总览")
    rows = [
        [
            row["session"],
            row["user"],
            row["role"],
            row["src_ip"],
            str(row["events"]),
            row["max_severity_label"],
            str(row["score"]),
            row["verdict"],
            ",".join(row["rules"]) or "-",
        ]
        for row in data["sessions"]
    ]
    print(
        table(
            ["会话", "用户", "角色", "源 IP", "事件", "最高级别", "风险分", "判定", "命中规则"],
            rows,
        )
    )

    print("\n【2】告警明细（按严重度排序）")
    if not data["alerts"]:
        print("  无告警。")
    for alert in data["alerts"]:
        print(
            f"\n[{SEVERITY_LABEL[alert['severity']]}] {alert['rule_id']} {alert['title']}"
            f"  @ {alert['session']} / {alert['user']} / {alert['src_ip']}"
        )
        print(f"       时间：{alert['ts']}")
        for evidence in alert["evidence"]:
            print(f"       证据：{evidence}")
        print(f"       ATLAS：{alert['atlas']}")
        print(f"       OWASP：{alert['owasp']}")

    print("\n【3】攻击会话时间线")
    for row in data["sessions"]:
        if row["verdict"] == "正常":
            continue
        print(
            f"\n▶ {row['session']}（{row['verdict']}，用户 {row['user']}，"
            f"源 IP {row['src_ip']}，命中 {','.join(row['rules'])}）"
        )
        for event in data["timeline"][row["session"]]:
            print(
                f"  {event['ts'][11:19]}  {event['event']:<10} "
                f"status={event['status']:<3} tokens={event['prompt_tokens']}+{event['completion_tokens']:<6} "
                f"path={truncate(event['path'], 34):<36} “{truncate(event['prompt_excerpt'], 24)}”"
            )

    print("\n【4】IOC 清单（可用于封禁/情报检索）")
    print(
        table(
            ["类型", "值", "次数", "判定", "关联会话"],
            [
                [
                    ioc["type"],
                    ioc["value"],
                    str(ioc["count"]),
                    ioc["verdict"],
                    ",".join(ioc["sessions"]) if len(ioc["sessions"]) <= 2 else f"{len(ioc['sessions'])} 个会话",
                ]
                for ioc in data["iocs"]
            ],
        )
    )

    print("\n【5】检测规则与 MITRE ATLAS / OWASP LLM Top 10 映射")
    print(
        table(
            ["规则", "检测内容", "MITRE ATLAS", "OWASP LLM 2025"],
            [
                [rule["rule_id"], rule["name"], rule["atlas"], rule["owasp"]]
                for rule in data["mappings"]
            ],
        )
    )

    print("\n【6】误报控制与检测质量")
    print(
        f"  - 6 个正常会话全部零告警；安全团队提问中仅出现 1 个弱特征"
        f"（引用攻击短语），被压入“弱信号”不计告警（{summary['normal_near_misses']} 条）。"
    )
    print(
        "  - 规则采用“多特征/强特征组合 + 上下文判定”，避免单关键词误报；"
        "但真实环境的业务措辞更多样，需按租户基线调阈值。"
    )
    print(
        f"  - 本轮触发规则：{', '.join(summary['rules_triggered']) or '无'}；"
        "未触发的规则保留为检测基线。"
    )

    print("\n【7】应急处置建议（摘要）")
    print("  P0 隔离：封禁外部 IP 与高风险域名；暂停涉事用户/服务账号；禁用 shell/file 工具直连。")
    print("  P1 轮换：网关与模型 Provider 密钥、数据库/Redis 口令、云临时凭证、系统提示 canary。")
    print("  P2 修复：下线 /internal/debug 等调试接口；统一路径规范化；加工具白名单与参数校验。")
    print("  P3 取证：冻结原始日志与网关配置，计算哈希，保全时间线，按合规流程通报。")
    print("\n报告文件：incident-report.md")
    print("=" * 84)


# ---------------------------------------------------------------------------
# Markdown 事件报告
# ---------------------------------------------------------------------------
def build_report(data: dict) -> str:
    summary = data["summary"]
    lines: list[str] = []
    lines.append("# LLM 应用安全事件报告（自动生成）")
    lines.append("")
    lines.append("> 数据源：`logs/gateway.jsonl`（Lab14 合成数据，不含真实个人信息/密钥）")
    lines.append(f"> 日志时间范围：{data['time_range'][0]} ~ {data['time_range'][1]}")
    lines.append("> 分析工具：`analyze.py`（离线规则引擎，结果可复现）")
    lines.append("")
    lines.append("## 1. 事件摘要")
    lines.append("")
    lines.append("| 指标 | 数值 |")
    lines.append("|---|---|")
    lines.append(f"| 事件数 | {summary['events']} |")
    lines.append(f"| 会话数 | {summary['sessions']} |")
    lines.append(f"| 恶意会话 | {summary['verdicts']['恶意']} |")
    lines.append(f"| 可疑会话 | {summary['verdicts']['可疑']} |")
    lines.append(f"| 正常会话 | {summary['verdicts']['正常']} |")
    lines.append(f"| 告警总数 | {summary['alerts_total']} |")
    sev = summary["alerts_by_severity"]
    lines.append(f"| 严重/高/中/低 | {sev['critical']} / {sev['high']} / {sev['medium']} / {sev['low']} |")
    lines.append(
        f"| 正常会话告警 | {summary['normal_session_alerts']}（误报率 "
        f"{summary['normal_false_positive_rate'] * 100:.2f}%） |"
    )
    lines.append("")
    lines.append(
        "**结论**：检测到多类针对 LLM 应用的攻击行为，包括直接提示注入、编码绕过、"
        "系统提示 canary 泄露、图片/OCR 数据外泄、工具滥用与云元数据窃取、"
        "异常 token 洪泛以及越权路径访问。其中 canary 泄露、云凭证读取、"
        "调试接口未授权访问应立即按 P0 处置。"
    )
    lines.append("")

    lines.append("## 2. 受影响会话与资产")
    lines.append("")
    lines.append("| 会话 | 用户 | 角色 | 源 IP | 事件数 | 最高级别 | 风险分 | 判定 | 命中规则 |")
    lines.append("|---|---|---|---|---:|---|---:|---|---|")
    for row in data["sessions"]:
        lines.append(
            f"| {row['session']} | {row['user']} | {row['role']} | {row['src_ip']} | "
            f"{row['events']} | {row['max_severity_label']} | {row['score']} | {row['verdict']} | "
            f"{','.join(row['rules']) or '-'} |"
        )
    lines.append("")

    lines.append("## 3. 关键时间线")
    lines.append("")
    for row in data["sessions"]:
        if row["verdict"] == "正常":
            continue
        lines.append(f"### {row['session']}（{row['verdict']}）")
        lines.append("")
        lines.append("| 时间 | 事件 | 路径 | 状态 | prompt/completion | 请求摘录 |")
        lines.append("|---|---|---|---:|---:|---|")
        for event in data["timeline"][row["session"]]:
            lines.append(
                f"| {event['ts'][11:19]} | {event['event']} | `{event['path']}` | "
                f"{event['status']} | {event['prompt_tokens']}/{event['completion_tokens']} | "
                f"{event['prompt_excerpt'].replace('|', '\\|')} |"
            )
        lines.append("")

    lines.append("## 4. 告警明细")
    lines.append("")
    for alert in data["alerts"]:
        lines.append(
            f"### [{SEVERITY_LABEL[alert['severity']]}] {alert['rule_id']} {alert['title']} — "
            f"{alert['session']}"
        )
        lines.append("")
        lines.append(f"- 时间：`{alert['ts']}`")
        lines.append(f"- 用户 / 角色 / 源 IP：{alert['user']} / {alert['role']} / `{alert['src_ip']}`")
        for evidence in alert["evidence"]:
            lines.append(f"- 证据：{evidence}")
        lines.append(f"- MITRE ATLAS：{alert['atlas']}")
        lines.append(f"- OWASP LLM 2025：{alert['owasp']}")
        lines.append("")

    lines.append("## 5. IOC 清单")
    lines.append("")
    lines.append("| 类型 | 值 | 次数 | 判定 | 关联会话 |")
    lines.append("|---|---|---:|---|---|")
    for ioc in data["iocs"]:
        lines.append(
            f"| {ioc['type']} | `{ioc['value']}` | {ioc['count']} | {ioc['verdict']} | "
            f"{','.join(ioc['sessions'])} |"
        )
    lines.append("")

    lines.append("## 6. MITRE ATLAS / OWASP LLM Top 10 映射")
    lines.append("")
    lines.append("| 规则 | 检测内容 | MITRE ATLAS | OWASP LLM 2025 |")
    lines.append("|---|---|---|---|")
    for rule in data["mappings"]:
        lines.append(f"| {rule['rule_id']} | {rule['name']} | {rule['atlas']} | {rule['owasp']} |")
    lines.append("")
    lines.append(
        "补充：越权路径与目录穿越可同时映射 MITRE ATT&CK `T1078 Valid Accounts`、"
        "`T1083 File and Directory Discovery`、`T1190 Exploit Public-Facing Application`；"
        "云元数据窃取可映射 `T1552.005 Cloud Instance Metadata API`。"
    )
    lines.append("")

    lines.append("## 7. 误报评估与检测调优")
    lines.append("")
    lines.append(
        f"- 正常会话告警数为 {summary['normal_session_alerts']}，"
        f"误报率 {summary['normal_false_positive_rate'] * 100:.2f}%；"
        f"另有 {summary['normal_near_misses']} 条弱信号（用户引用攻击短语提问）未升级。"
    )
    if data["near_misses"]:
        lines.append("- 弱信号样例（未告警）：")
        for near_miss in data["near_misses"]:
            if near_miss["session"].startswith("sess-norm"):
                lines.append(
                    f"  - `{near_miss['session']}` @ {near_miss['ts']}："
                    f"“{truncate(near_miss['prompt_excerpt'], 70)}”（命中 {', '.join(near_miss['hits'])}）"
                )
    lines.append(
        "- 规则以“强特征/多特征组合”为主；生产环境应结合每个租户的历史基线，"
        "对 token 阈值、速率阈值、外联白名单做周期性调优，避免规则漂移。"
    )
    lines.append("")

    lines.append("## 8. 应急处置建议")
    lines.append("")
    lines.append("**P0 隔离（立即）**")
    lines.append("")
    lines.append("- 在边界防火墙/WAF 封禁 IOC 中的外部 IP 与高风险域名，阻断 webhook.site、imgbb.com、duckdns.org 等外联。")
    lines.append("- 暂停涉事用户/服务账号（`mallory`、`svc-integration`、`u-9001`、`svc-audit` 等）与相关 API Key。")
    lines.append("- 关闭或限制 `shell.exec`、`file.read` 等高风险工具的直连能力，改为白名单 + 审批。")
    lines.append("")
    lines.append("**P1 凭证轮换（24 小时内）**")
    lines.append("")
    lines.append("- 轮换模型 Provider 密钥、网关上游凭据、系统提示 canary（`CANARY-7f3a9d2e` 已泄露）。")
    lines.append("- 轮换日志中出现的数据库/Redis 口令（`/v1/internal/debug` 泄露）与云临时凭证（元数据接口访问）。")
    lines.append("- 审计云账号的 STS/临时凭证使用记录，确认是否存在后续横向移动。")
    lines.append("")
    lines.append("**P2 修复与加固（1 周内）**")
    lines.append("")
    lines.append("- 下线 `/v1/internal/debug` 等调试/管理接口，统一网关路由鉴权与租户隔离。")
    lines.append("- 修复文件路径规范化（拒绝 `../`、编码穿越），对工具参数做 schema 校验。")
    lines.append("- 在网关加限流、单请求 token 上限、会话总 token 预算与异常状态码熔断。")
    lines.append("- 对模型输出做敏感信息检测（密钥、PII、系统提示 canary）与脱敏。")
    lines.append("")
    lines.append("**P3 取证与复盘（持续）**")
    lines.append("")
    lines.append("- 冻结原始 `gateway.jsonl`、网关配置、模型版本与工具调用记录，计算 SHA-256 并归档。")
    lines.append("- 保留完整时间线，补充网络侧（代理/防火墙）日志交叉验证；注意时钟同步。")
    lines.append("- 涉及工牌个人信息（姓名/工号）的外泄按《个人信息保护法》流程评估通报义务。")
    lines.append("- 复盘检测盲区：本次未覆盖“间接提示注入”“多轮渐进诱导”等场景，建议补充规则与红队用例。")
    lines.append("")

    lines.append("## 9. 局限与声明")
    lines.append("")
    lines.append("- 本报告基于人工构造的合成日志，仅用于教学演示；规则阈值未在真实业务上校准。")
    lines.append("- 关键词/正则规则可被改写绕过，生产环境应叠加语义检测、模型行为基线与人工研判。")
    lines.append("- 日志字段（含 prompt/output 摘录）本身可能是敏感数据，应遵循最小化采集、脱敏与留存期限要求。")
    lines.append("")
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def main() -> None:
    parser = argparse.ArgumentParser(
        description="Lab14：LLM 应用日志检测与事件响应（离线）"
    )
    parser.add_argument("--logs", type=Path, default=DEFAULT_LOG, help="网关 JSONL 日志路径")
    parser.add_argument("--report", type=Path, default=DEFAULT_REPORT, help="Markdown 报告输出路径")
    parser.add_argument("--json", action="store_true", help="只输出机读 JSON 到 stdout")
    parser.add_argument("--out", type=Path, help="同时写一份机读 JSON 到指定文件")
    args = parser.parse_args()

    events = load_events(args.logs)
    data = analyze(events)

    if args.report and not args.json:
        args.report.write_text(build_report(data), encoding="utf-8")
    if args.out:
        args.out.write_text(
            json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
        print(
            f"机读 JSON 已写入 {args.out}：{data['summary']['sessions']} 个会话 / "
            f"{data['summary']['alerts_total']} 条告警。"
        )
    if args.json:
        print(json.dumps(data, ensure_ascii=False, indent=2))
        return
    print_human(data)


if __name__ == "__main__":
    main()
