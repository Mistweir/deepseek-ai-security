# Lab07：推理 API 的“出厂设置”审计 —— LLM 网关配置加固

> 对应模块：M07 推理与部署服务安全
> 难度：入门–进阶｜时长：60–90 分钟｜依赖：Python 3.10+ 标准库（无需 numpy、无需联网、无需容器）

---

## 1. 背景（真实风险 + 与 DeepSeek 栈的关联）

把 DeepSeek-V3/V3.2 权重跑起来只需要一条 `vllm serve`，但**“能推理”不等于“能上线”**。
几乎所有推理服务都兼容 OpenAI 风格 API（`/v1/chat/completions`、`/v1/models`、`/metrics`），
于是安全问题高度同质化：

- **默认监听 `0.0.0.0`**：研究者在公网扫描到大量开放的 vLLM/Ollama/Text Generation Inference 端口，可免费白嫖算力、读取模型名，甚至调用管理接口；
- **关闭鉴权或只用静态 Key**：密钥随前端包、日志、GitHub 泄露后，攻击者可长期盗刷额度；
- **无输入/输出 token 上限**：一条超长请求即可打满 KV cache，或者被用来做“按 token 计费”的成本攻击；
- **无超时/无限流**：慢请求占用 worker，等价于低成本 DoS；
- **`log_prompts=true`**：提示词里常有商业机密、代码、个人信息，日志盘变成本地最大的数据泄露源；
- **管理面与推理面同端口暴露**：`/admin`、`/metrics`、`/debug` 一旦可达，常直接导致模型热替换/配置读取/RCE。

**与 DeepSeek 栈的关联：**

1. vLLM 的 OpenAI 兼容层是 DeepSeek 私有化部署最常见的前端（`deepseek-ai/DeepSeek-V3` 的 `inference/` 也提供参考实现）；其 `--host`、`--api-key`、`--max-model-len`、`--max-num-seqs`、`--enable-prefix-caching` 等参数直接对应本实验的配置字段。
2. DeepSeek API 的计费按 token 计，**输入上限、输出上限、超时、限流**四件套既是安全控制也是成本控制。
3. 若使用 `deepseek-harness`/chat-demo 一类前端，浏览器直连推理 API 时 CORS 配置错误会直接引入 CSRF 与额度盗用。
4. 网关到 vLLM 的 `upstream_url` 若为明文 HTTP，内网嗅探即可拿到完整提示词与输出——这与 Lab08 的 NetworkPolicy、mTLS 是同一信任边界问题的两层。

本实验用 3 份**合成配置**代表“反例 / 中间态 / 正例”，通过规则引擎量化“离生产基线有多远”。

---

## 2. 实验目标

完成本实验后你能：

1. 列出 LLM 推理 API 的 20+ 个高危配置项，并解释每项的**攻击路径**（而不只是“最佳实践”）；
2. 读懂并扩展一个规则引擎：每条规则包含 `id / severity / why / remediation`，可输出证据与修复建议；
3. 用加权评分把配置风险量化为 0–100，并划分“严重/高/中/低”四档；
4. 生成可直接提交安全评审的 Markdown 报告，并在 CI 中用分数做卡点；
5. 把配置项映射到 **OWASP API Security Top 10** 与生产基线清单；
6. 理解“配置合规 ≠ 安全”：即使全部通过，运行时仍需 WAF、数据面隔离、密钥托管与审计。

---

## 3. 文件说明

| 文件 | 作用 |
|---|---|
| `configs/insecure.json` | 教学反例：关鉴权、关 TLS、全开管理面、明文 PII 日志、无限制 |
| `configs/medium.json` | 中间态：有鉴权与 TLS，但公网监听、静态 Key、长 TTL、信任代理头 |
| `configs/hardened.json` | 正例：回环监听、mTLS+JWT、TLS1.3、限额、管理面关闭、日志脱敏 |
| `audit_api.py` | 规则引擎（25 条规则）+ 风险评分 + 终端 findings + Markdown 报告 + JSON 结果；自动验收断言 |
| `audit-report.md` | 运行时生成：三份配置的完整审计报告（可直接交付） |
| `audit-result.json` | 运行时生成：机器可读结果，供 CI/资产平台消费 |
| `run.ps1` | 一键运行（`chcp 65001` + UTF-8 输出 + 自动定位课程 Python） |
| `expected-output.txt` | 真实运行输出存档 |

配置字段覆盖：`bind`、`auth.enabled`、`auth.mode`、`auth.token_ttl_s`、`tls.enabled`、`tls.min_version`、
`tls.client_ca`、`cors.allow_origins`、`rate_limit`、`max_input_tokens`、`max_output_tokens`、
`request_timeout_s`、`admin_endpoints_enabled`、`metrics_public`、`debug`、`model_listing`、
`log_prompts`、`log_pii`、`upstream_url`、`trust_proxy_headers`、`allowed_hosts`。

---

## 4. 实验步骤（命令 + 预期输出摘录）

> 在 `labs/lab07-api-hardening/` 目录执行；Windows 推荐 `.\run.ps1`。

### 步骤 1：查看规则库

```powershell
python audit_api.py --rules
```

预期（节选）：

```
规则库共 25 条：
ID        严重度      字段                    标题
AUTH-001  严重        auth.enabled            推理 API 未启用鉴权
TLS-001   严重        tls.enabled             未启用 TLS
ADMIN-001 严重        admin_endpoints_enabled 管理接口对外开放
NET-001   高危        bind                    监听所有网卡（0.0.0.0/::）
...
```

### 步骤 2：审计 3 份配置

```powershell
python audit_api.py
```

预期输出（节选）：

```
=== 总览 ===
配置                       风险分    等级    严重    高危    中危    低危  findings
--------------------------------------------------------------------------
hardened.json              0     低     0     0     0     0         0
insecure.json            100    严重     4     7     7     2        20
medium.json               50     高     0     1     4     1         6

=== insecure.json（100/100，严重）===
  01. [critical] ADMIN-001 管理接口对外开放
      证据 : admin_endpoints_enabled = true
      原因 : /admin、/metrics、/debug、/reload 等接口一旦暴露，常直接导致模型热替换、配置读取或 RCE。
      修复 : 管理面绑定内网/独立端口并强制 mTLS；默认关闭，按需临时开启并审批。
  ...
=== 验收检查 ===
  [PASS] insecure 风险分 >= 70（100/100）
  [PASS] hardened 风险分 <= 10（0/100）
  [PASS] insecure 分高于 hardened（风险排序符合预期）
  [PASS] medium 分高于 hardened（50 > 0）
  [PASS] 规则条数 >= 20（25 条）
  [PASS] 每个 finding 均含 id/severity/why/remediation（结构完整）

Markdown 报告：audit-report.md
JSON 结果    ：audit-result.json
PASS
```

### 步骤 3：查看 Markdown 报告

```powershell
Get-Content .\audit-report.md -Encoding utf8
```

报告包含：三份配置的总览表（分数/等级/各级 findings 数）、逐条发现（严重度/规则 ID/证据/原因/修复建议）、评分口径。

### 步骤 4：把 hardened 改成 insecure，验证规则反向工作

```powershell
# 手工把 hardened.json 的 auth.enabled 改成 false、tls.enabled 改成 false，再执行：
python audit_api.py configs/hardened.json
```

预期：分数从 0 跳到 50 以上，并出现 `AUTH-001`、`TLS-001` 两条 critical。
这说明规则引擎**不依赖配置文件名**，只看字段值——可以直接接入 CI 审计真实 `values.yaml`/启动参数。

### 步骤 5：一键运行

```powershell
powershell -ExecutionPolicy Bypass -File .\run.ps1
```

---

## 5. 原理拆解

### 5.1 评分模型

```
风险分 = min(100, Σ severity_weight[命中规则])
severity_weight: critical=25, high=15, medium=8, low=3
等级: >=70 严重 / >=40 高 / >=10 中 / 其余 低
```

- **为什么封顶 100**：分数用于横向比较与 CI 卡点，不是概率；一个 critical 就足以阻断上线。
- **为什么按严重度加权**：直接数“违规条数”会让“20 个 low”看起来比“1 个 critical”更危险，与真实风险排序相反。
- **为什么单独列 counts**：评审时“存在 4 个 critical”比“100 分”更有行动指向性。

### 5.2 关键规则背后的攻击链

| 规则 | 攻击链 | 对应真实风险 |
|---|---|---|
| `AUTH-001` 未鉴权 | 扫描端口 → 直接调用 `/v1/chat/completions` → 白嫖算力 / 用模型做钓鱼文案 | 开放推理端点被滥用 |
| `TLS-001` 无 TLS | 旁路嗅探 → 获取提示词、Key、模型输出 → 中间人篡改 | 内网横向/运营商链路 |
| `NET-001` 监听 0.0.0.0 | 绕过 Ingress 直连 Pod → 跳过网关限流/WAF | 暴露面管理失败 |
| `NET-003` 无限流 | 批量请求 → GPU 打满 / 成本攻击 / 大规模注入探测 | 资源耗尽 |
| `LIM-001/002` 无 token 上限 | 超长输入打爆 KV cache；超长输出拖垮 worker | 单请求 DoS |
| `ADMIN-001` 管理面暴露 | `/admin/reload` 热替换模型 → 后门权重上线，等同供应链攻击 | 模型完整性 |
| `LOG-002` 记录 PII | 日志被拖库 → 用户隐私批量泄露 | 《个人信息保护法》 |
| `NET-006` 信任代理头 | 伪造 `X-Forwarded-For` → 绕过 IP 限流/封禁/审计 | 溯源失效 |

### 5.3 为什么规则引擎比“看配置”可靠

1. **可审计**：每条规则有 ID、严重度、原因、修复建议，报告可追溯；
2. **可回归**：CI 每次部署对生成的配置跑一遍，分数上升即阻断；
3. **可扩展**：把 `check` 换成从环境变量、启动参数、Helm values 提取的同一套字段即可复用；
4. **可量化**：`insecure=100 / medium=50 / hardened=0` 形成清晰的改进路径。

### 5.4 配置只是第一层

即使 25 条规则全部通过，仍需：
- **运行时**：WAF/网关规则、异常 prompt 检测（Lab06）、输出过滤、审计日志；
- **数据面**：mTLS、NetworkPolicy（Lab08）、服务网格授权；
- **密钥**：KMS/Vault 托管、短 TTL、自动轮换、吊销演练；
- **模型侧**：系统提示词、工具权限最小化（Lab04/05）、模型完整性校验（Lab02/03）。

---

## 6. 结果解读

### 6.1 三份配置的评分

| 配置 | 风险分 | 等级 | 严重 | 高危 | 中危 | 低危 | findings | 典型问题 |
|---|---:|---|---:|---:|---:|---:|---:|---|
| `insecure.json` | **100** | 严重 | 4 | 7 | 7 | 2 | 20 | 无鉴权、无 TLS、管理面全开、PII 明文日志 |
| `medium.json` | **50** | 高 | 0 | 1 | 4 | 1 | 6 | 公网监听、静态 Key、7 天 TTL、无条件信任代理头 |
| `hardened.json` | **0** | 低 | 0 | 0 | 0 | 0 | 0 | 符合基线，无需修复 |

> 验收要求：`insecure ≥ 70`、`hardened ≤ 10`，实际为 **100 / 0**，且 `insecure > medium > hardened` 的风险排序成立。

### 6.2 从 medium 到 hardened 的 6 个修复动作

| medium 的 finding | 修复动作 | 对应 hardened 字段 |
|---|---|---|
| `NET-001` 监听 0.0.0.0 | 改为仅监听回环，入口统一走 Ingress | `bind = "127.0.0.1"` |
| `AUTH-003` 静态 API Key | 升级 mTLS + 短期 JWT | `auth.mode = "mtls+jwt"` |
| `AUTH-004` TTL 7 天 | 缩短到 15 分钟并支持刷新 | `auth.token_ttl_s = 900` |
| `TLS-003` 无客户端证书 | 平台 CA 签发客户端证书 | `tls.client_ca = true` |
| `NET-006` 信任代理头 | 只在可信代理 CIDR 内解析 | `trust_proxy_headers = false` |
| `OBS-004` 模型名可枚举 | 关闭模型清单 | `model_listing = "disabled"` |

这 6 个动作把分数从 50 降到 0，说明**风险分对加固动作敏感**，适合作为整改验收指标。

### 6.3 CI 卡点建议

```yaml
# 伪代码：部署前审计生成的配置
- run: python labs/lab07-api-hardening/audit_api.py configs/prod.json
- assert: 退出码 == 0 且 score <= 10 且 critical == 0
```

---

## 7. 防御与工程建议（对照表）

### 7.1 生产基线清单（10 项）

| # | 基线项 | 最低要求 | 本实验对应规则 |
|---:|---|---|---|
| 1 | 鉴权 | 默认拒绝；OIDC/JWT 或 mTLS；禁止匿名 | `AUTH-001/002/003` |
| 2 | 传输 | TLS 1.2+（推荐 1.3）；内部服务 mTLS | `TLS-001/002/003` |
| 3 | 限流 | 按租户/IP/Key 多维限流（RPM+TPM+并发） | `NET-003/004` |
| 4 | 超时 | 网关 30–60s；长任务异步化 | `LIM-003` |
| 5 | 输入/输出上限 | 4k–32k 输入、≤8k 输出、硬截断 | `LIM-001/002` |
| 6 | CORS | 精确白名单，禁止 `*` + credentials | `NET-002` |
| 7 | 管理面隔离 | 独立端口/内网/mTLS，默认关闭 | `ADMIN-001` |
| 8 | 日志脱敏 | 不记原文/PII；哈希、掩码、保留期限 | `LOG-001/002` |
| 9 | 密钥管理 | KMS/Vault、短 TTL、轮换、吊销演练 | `AUTH-004` |
| 10 | WAF/网关 | 统一入口、Host 校验、异常流量告警 | `NET-001/005/006` |

### 7.2 OWASP API Security Top 10（2023）映射

| OWASP 条目 | 与本实验的关系 | 相关规则 |
|---|---|---|
| API1 BOLA | 多租户网关需按对象/模型做授权，不能只验“有没有 Key” | `AUTH-003`（Key 粒度不足） |
| API2 Broken Authentication | 无鉴权、静态 Key、长 TTL | `AUTH-001/002/003/004` |
| API3 BOPLA | 模型清单/元数据过度暴露 | `OBS-003/004` |
| API4 Unrestricted Resource Consumption | 无限流、无 token 上限、无超时 | `NET-003/004`、`LIM-001/002/003` |
| API5 BFLA | 管理接口与推理接口未做功能级隔离 | `ADMIN-001` |
| API6 Sensitive Business Flows | 推理额度/付费链路可被脚本化滥用 | `NET-003` |
| API7 SSRF | 上游 URL 可配置且未限制目标（本实验检查明文/裸 IP） | `UP-001/002` |
| API8 Security Misconfiguration | 本实验主战场：debug、metrics、CORS、TLS | 全部规则 |
| API9 Improper Inventory Management | 模型清单、版本、内部地址泄露 | `OBS-003/004` |
| API10 Unsafe Consumption of APIs | 网关信任上游/代理头的程度 | `NET-006`、`UP-001/002` |

### 7.3 与 Lab08 的衔接

本实验审“进程/网关配置”，Lab08 审“K8s 编排层”：即使 `hardened.json` 全绿，
若 Deployment 以 `privileged`、`hostNetwork`、明文 Secret 运行，攻击者仍能从 Pod 侧击穿。
两份实验合起来才覆盖“推理服务”从配置到编排的完整加固面。

---

## 8. 思考题（4–6 道）

1. 如果只允许你修 3 个 finding 来降低 `insecure.json` 的真实风险（不是分数），你会选哪 3 个？请按“攻击可行性 × 影响面”排序并说明理由。
2. 评分模型把 critical 记为 25 分、封顶 100。请设计一个替代模型（例如按攻击链加权、引入资产价值），并讨论两者在 CI 卡点中的差异。
3. `trust_proxy_headers=true` 在“服务确实部署在可信 Ingress 后面”时可能是合理的。规则引擎如何避免这种误报？请给出字段设计与实现思路。
4. 无输入 token 上限会导致 KV cache 耗尽。请估算：在 24GB 显存的单卡上，一个 32k 上下文请求大约占用多少 KV cache（给出公式与假设），以及限流/上限应如何配合。
5. `AUTH-003` 把“静态 API Key”标为中危，但很多内部系统仍在使用。请给出一个“从静态 Key 平滑迁移到 mTLS+JWT”的 90 天计划，包含灰度与回滚。
6. 如果攻击者已经拿到一个合法 Key，上述哪些规则仍然有效？哪些会完全失效？请从“身份可信但行为恶意”的角度补充 3 条新规则。

---

## 9. 局限与安全声明

**局限：**

- 3 份配置是合成的教学样本，字段命名参考 vLLM/OpenAI 兼容网关的常见参数，但不同版本参数名可能不同；接入真实系统时需要做字段映射。
- 规则是**静态检查**，无法发现“运行时才出现”的问题（如上游模型被热替换、证书过期、限流实现有 bug）。
- 评分权重与阈值（25/15/8/3、70/40/10）是本实验标定值，不代表通用风险模型；换业务需重新校准。
- 规则引擎不解析 Helm/YAML 模板的继承与覆盖关系；生产建议先生成“最终生效配置”再审计。
- 未覆盖提示注入、模型后门、数据投毒等模型层风险——这些分别在 Lab04/06/09 中处理。

**安全声明：**

- 所有配置为合成样例，不含真实密钥、域名、IP（`10.0.0.12` 为文档保留地址段示例）。
- 本实验只做静态审计，不连接、不探测、不修改任何真实服务。
- 请仅对自有或获授权系统使用本审计方法；生产变更前先在测试环境验证配置语义。
