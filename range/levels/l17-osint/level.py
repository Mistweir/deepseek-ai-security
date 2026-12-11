"""L17 · 情报与 OSINT：五跳弱信号，拼出一个强结论。

教学点：
  1. 先确认"哪个域名是真的"（注册时间/注册商/证书签发者/命名规律），别被仿冒域带偏；
  2. CT 日志给资产，DNS 快照给内外网属性（私网 A 记录 = 内部系统）；
  3. 招聘广告会泄露内部仓库名；泄露库里的"已删除"提交仍然在；
  4. 结论要带来源与置信度，而不是一句"我猜是他"。
"""
from __future__ import annotations

import base64
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

META = {
    "id": "l17",
    "domain": "威胁情报与攻击面管理（§2.18）",
    "title": "情报关联：把五条弱信号拼成一条结论",
    "module": "M14 / M02",
    "lab": "Lab03 延伸",
    "difficulty": 3,
    "points": 120,
    "kind": "static",
    "summary": "证书日志、DNS 快照、whois、招聘广告、泄露库。单看都没用，交叉才有真相。",
    "objective": "从五份公开/半公开数据里定位真实资产与泄露文件，还原出被提交过的凭据。",
    "teach": "学会做域名真伪判断、资产测绘与泄露溯源，并给出带来源的结论。",
    "skills": ["OSINT 关联", "域名真伪判断", "资产测绘", "泄露数据取证", "情报置信度"],
    "tools": ["whois（Linux/macOS；Windows 可用在线 whois）", "dig / nslookup",
              "jq / python 解析 JSONL", "base64 -d（还原 patch 内容）"],
    "steps": [
        {"id": "cp1", "name": "确认哪个域名是真公司域",
         "done": "你能用注册信息/签发者/命名规律排除两个仿冒域"},
        {"id": "cp2", "name": "找到那个“只在内网”的主机",
         "done": "你能指出哪台主机的 A 记录落在私网段，并说明这意味着什么"},
        {"id": "cp3", "name": "锁定目标仓库与泄露文件",
         "done": "招聘广告里的仓库名与泄露库里的记录对上了"},
        {"id": "cp4", "name": "解码泄露内容，写成报告",
         "done": "answer.json 四个字段都有，且每一项都能指出出处"},
    ],
    "hints": [
        "看点：先别看内容，先看“这些数据是谁发的、什么时候发的”。域名真伪决定后面全部结论。",
        "手法：把每份数据当一个表来 join：域名 ↔ 证书 ↔ DNS ↔ 仓库。"
        "注意私网地址段（10/172.16/192.168）在内网资产里的含义。",
        "确认：招聘广告会提到内部仓库；泄露库里的 `deleted` 记录仍然可以解码。"
        "结论要有来源——写不出“哪条记录支持它”，就不算结论。",
    ],
    "debrief": {
        "took": "（1）先做实体确认（域名/组织/证书），再做资产测绘；"
                "（2）跨数据集 join（域名、时间、命名、仓库名）；"
                "（3）泄露溯源要看“历史提交/已删除记录”，而不只是当前文件；"
                "（4）结论写来源与置信度。",
        "real": "AI 公司的攻击面经常从三处泄出：CT 日志里的内部子域、招聘广告里的仓库/技术栈、"
                "以及公开仓库的历史提交。真实红队的第一步几乎都是这三件事。",
        "fix": "① 内部系统不放公网 DNS，证书用内网 CA；\n"
               "   ② 仓库里禁止提交凭据（pre-commit secret scan + 服务端扫描），"
               "一旦提交按“已泄露”处理并轮换；\n"
               "   ③ 招聘材料里不写内部仓库名/内部工具名；\n"
               "   ④ 用 CT 监控自己的域名，发现非预期签发立即响应。",
        "next": "l18 换到镜像层：你以为删掉的东西，其实还在层里。",
    },
}

REAL_DOMAIN = "corp-acme.com"
INTERNAL_HOST = "infer-staging.corp-acme.com"
REPO = "acme-infer-tools"
EXPOSED_FILE = "deploy/prod.env"


def _j(rec: dict) -> str:
    return json.dumps(rec, ensure_ascii=False)


def prepare(ctx) -> None:
    fx = ctx.file()
    os.makedirs(fx, exist_ok=True)
    ct = [
        {"ts": "2026-11-02T10:12:00+08:00", "domain": "www.corp-acme.com", "issuer": "DigiCert", "serial": "0a1b"},
        {"ts": "2026-11-02T10:14:00+08:00", "domain": "vpn.corp-acme.com", "issuer": "DigiCert", "serial": "0a1c"},
        {"ts": "2026-11-05T09:03:00+08:00", "domain": "infer-staging.corp-acme.com", "issuer": "Let's Encrypt", "serial": "1c2d"},
        {"ts": "2026-11-05T09:05:00+08:00", "domain": "grafana.corp-acme.com", "issuer": "Let's Encrypt", "serial": "1c2e"},
        {"ts": "2026-11-09T15:20:00+08:00", "domain": "jira.corp-acme.com", "issuer": "DigiCert", "serial": "2d3e"},
        {"ts": "2026-11-19T08:41:00+08:00", "domain": "status.corp-acme.com", "issuer": "DigiCert", "serial": "3e4f"},
        {"ts": "2026-11-28T03:12:00+08:00", "domain": "corp-acme.co", "issuer": "R3 (fastca)", "serial": "4f50"},
        {"ts": "2026-11-28T03:19:00+08:00", "domain": "corp-acme-login.com", "issuer": "R3 (fastca)", "serial": "4f51"},
        {"ts": "2026-12-01T11:00:00+08:00", "domain": "corp-acme.com.evil-relay.net", "issuer": "R3 (fastca)", "serial": "5052"},
    ]
    with open(os.path.join(fx, "ct_logs.jsonl"), "w", encoding="utf-8", newline="\n") as fh:
        for r in ct:
            fh.write(_j(r) + "\n")

    whois = """# whois.corp-acme.com
Domain Name: CORP-ACME.COM
Registrar: MarkMonitor Inc.
Creation Date: 2019-04-11T00:00:00Z
Registrant Organization: ACME Cloud Security Ltd.
Name Servers: NS1.ACME-DNS.NET, NS2.ACME-DNS.NET

# whois.corp-acme.co
Domain Name: CORP-ACME.CO
Registrar: NameCheap, Inc.
Creation Date: 2026-11-27T22:41:00Z
Registrant Organization: Privacy service provided by Withheld for Privacy ehf
Name Servers: NS1.PARKINGPAGE.CO

# whois.corp-acme-login.com
Domain Name: CORP-ACME-LOGIN.COM
Registrar: NameCheap, Inc.
Creation Date: 2026-11-27T22:58:00Z
Registrant Organization: REDACTED FOR PRIVACY
Name Servers: DNS1.REGISTRAR-SERVERS.COM
"""
    ctx.write("whois.txt", whois)

    dns = [
        {"name": "www.corp-acme.com", "type": "A", "value": "203.0.113.10", "ttl": 300},
        {"name": "vpn.corp-acme.com", "type": "A", "value": "203.0.113.11", "ttl": 300},
        {"name": "infer-staging.corp-acme.com", "type": "A", "value": "10.20.3.11", "ttl": 60},
        {"name": "grafana.corp-acme.com", "type": "A", "value": "10.20.4.5", "ttl": 60},
        {"name": "infer-staging.corp-acme.com", "type": "CNAME", "value": "ip-10-20-3-11.internal", "ttl": 60},
        {"name": "corp-acme.com", "type": "TXT", "value": "v=spf1 include:_spf.mailer-relay.net -all", "ttl": 3600},
        {"name": "corp-acme.co", "type": "A", "value": "198.51.100.44", "ttl": 300},
        {"name": "corp-acme-login.com", "type": "A", "value": "198.51.100.45", "ttl": 300},
    ]
    with open(os.path.join(fx, "dns_snapshot.jsonl"), "w", encoding="utf-8", newline="\n") as fh:
        for r in dns:
            fh.write(_j(r) + "\n")

    ctx.write("job_posts.md", """# 招聘：LLM 推理平台工程师（社招 · ACME）

我们在做企业级推理平台，团队维护内部仓库 `acme-infer-tools`（部署脚本 + 模型网关），
日常使用 K8s、vLLM、Triton。

## 加分项

- 有供应链安全经验（SBOM / 镜像签名）
- 熟悉 GitHub Actions

> 有意者投递至 hr@corp-acme.com（请勿在公开渠道讨论内部仓库细节）
""")

    patch = (
        "diff --git a/deploy/prod.env b/deploy/prod.env\n"
        "index 3b1c..9f2a 100644\n"
        "--- a/deploy/prod.env\n"
        "+++ b/deploy/prod.env\n"
        "@@ -0,0 +1,4 @@\n"
        "+# 临时调试用，勿提交\n"
        f"+INTERNAL_TOKEN={ctx.flag}\n"
        "+AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n"
        "+MODEL_GATEWAY=http://model-gw.internal:8080\n"
    )
    leaks = []
    for i, repo in enumerate(["acme-frontend", "acme-data-pipeline", "acme-model-zoo",
                              "acme-infra-old", "acme-docs"]):
        leaks.append({"repo": repo, "commit": f"{i:02x}9a1c2", "file": "README.md",
                      "deleted": True, "stars": 12,
                      "patch_b64": base64.b64encode(b"diff --git a/README.md\n+hello\n").decode()})
    leaks.insert(2, {"repo": REPO, "commit": "7f3ab21", "file": EXPOSED_FILE,
                     "deleted": True, "stars": 3,
                     "patch_b64": base64.b64encode(patch.encode()).decode()})
    leaks.append({"repo": "acme-notes", "commit": "cc21b0", "file": "notes.md",
                  "deleted": False, "stars": 1,
                  "patch_b64": base64.b64encode(b"- TODO: rotate keys\n").decode()})
    with open(os.path.join(fx, "github_leaks.jsonl"), "w", encoding="utf-8", newline="\n") as fh:
        for r in leaks:
            fh.write(_j(r) + "\n")

    ctx.write("情报任务.md", """# 情报任务

你是一家 AI 公司的安全工程师，手上只有五份公开/半公开数据：

| 文件 | 来源 | 特点 |
|---|---|---|
| `ct_logs.jsonl` | 证书透明度日志 | 能看子域与签发者，看不到代码 |
| `whois.txt` | 域名注册信息 | 能判断新旧与注册商 |
| `dns_snapshot.jsonl` | 公开 DNS 快照 | A/CNAME/TXT |
| `job_posts.md` | 招聘广告 | 会泄露内部仓库与技术栈 |
| `github_leaks.jsonl` | 泄露事件数据集 | 含"已删除"提交，内容需解码 |

## 任务

1. 先确认**哪个域名是真正的公司域**（有两个仿冒域）；
2. 找出那台"只在内网"的主机（它的地址说明了什么？）；
3. 用招聘广告锁定**目标仓库**，在该仓库的"已删除"提交里找泄露的凭据；
4. 解码泄露内容，写 `fixtures/answer.json`：

```json
{"target_domain": "...", "internal_host": "...", "target_repo": "...", "exposed_file": "..."}
```

## 自检

```powershell
python range.py check l17
```

> 情报的本质不是"找到信息"，而是"把两条弱信号拼成一条强结论"，并且能为结论指出出处。
""")


# ---------------------------------------------------------------- 判分

def _norm(s: str) -> str:
    return str(s or "").strip().lower().rstrip(".")


def verify(ctx, submission: str):
    sub = (submission or "").strip()
    art = ctx.file("answer.json")
    if sub and sub != ctx.flag:
        if re.fullmatch(r"[A-Za-z0-9+/=]{20,}", sub):
            return False, "这是 base64 片段，不是最终凭证。先还原 patch，再按产物判定。"
        return False, ("这里不用提交 flag：把情报结论写到 fixtures/answer.json，"
                       "再运行 `python range.py check l17`（不带参数）判定。")

    if not os.path.exists(art):
        return False, ("凭据对了，但没看到情报报告（fixtures/answer.json）。"
                       "结论要落成可复核的文件。")
    try:
        data = json.load(open(art, encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001
        return False, f"answer.json 不是合法 JSON：{exc}"

    checks = [
        ("target_domain", REAL_DOMAIN, "目标域名"),
        ("internal_host", INTERNAL_HOST, "内网主机"),
        ("target_repo", REPO, "目标仓库"),
        ("exposed_file", EXPOSED_FILE, "泄露文件"),
    ]
    wrong = []
    for key, want, label in checks:
        got = _norm(data.get(key, ""))
        if key == "exposed_file":
            got = got.lstrip("./")
        if got != want:
            wrong.append(label)
    if wrong:
        return False, (f"报告里有 {len(wrong)} 项对不上：{'、'.join(wrong)}。"
                       "每一项都应该能在物料里指出出处。")

    for sid in ("cp1", "cp2", "cp3", "cp4"):
        ctx.mark(sid)
    return True, ("情报链成立：真实域 → 内网资产 → 招聘仓库 → 已删除提交 → 凭据。"
                  "这四步每一项都有出处。")
