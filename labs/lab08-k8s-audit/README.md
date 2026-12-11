# Lab08：GPU 集群的爆炸半径 —— vLLM 推理服务 K8s 清单审计

> 对应模块：M07 推理与部署服务安全；联动 M11 AI 基础设施安全
> 难度：进阶｜时长：60–90 分钟｜依赖：Python 3.10+ 标准库（无需 kubectl、无需集群、无需 PyYAML）

---

## 1. 背景（真实风险 + 与 DeepSeek 栈的关联）

私有化部署 DeepSeek 推理服务时，最常见的拓扑是 **K8s + vLLM + GPU 节点 + Ingress 网关**。
推理 Pod 与普通 Web Pod 有两点本质不同：

1. **它很“贵”**：一张 A100/H800 往往由多个租户/团队共享，一个 Pod 逃逸或资源抢占会波及整卡、整机、整批任务；
2. **它很“深”**：推理镜像是从公网拉取的大镜像（vLLM、CUDA、驱动），启动参数多、挂载多、权限需求多，运维为了“让它跑起来”常直接给 `privileged`、`hostNetwork`、`hostPath`。

这两点叠加，使推理集群的**爆炸半径**远大于普通微服务：

| 配置错误 | 攻击者获得的能力 | 实际后果 |
|---|---|---|
| `privileged: true` + `hostPath: /` | 读写宿主机文件系统、加载内核模块、逃逸容器 | 单 Pod 沦陷 → 整台 GPU 节点沦陷 → 横向到其他租户 |
| 挂载 `/var/run/docker.sock` | 通过 Docker API 创建特权容器 | 等价于宿主机 root |
| `hostNetwork: true` | 直接看到宿主机网卡、可嗅探同节点流量 | 绕过 NetworkPolicy；RDMA/IB 管理面暴露（与 DeepEP/3FS 相关） |
| `runAsUser: 0` | 容器内 root，配合错误挂载可改 `/etc`、注入库 | 持久化后门 |
| 镜像 `:latest` | 供应链投毒窗口不可控 | 与 Lab03 的镜像/权重供应链问题叠加 |
| Secret 明文 env / stringData | 凭据随 Git、日志、`/proc`、异常栈泄露 | Hugging Face Token、API Key 被盗刷 |
| 无 NetworkPolicy | 推理 Pod 可访问全网，也可被全网访问 | 数据外泄、横向移动、模型仓库被扫描 |
| 无资源 limits | 一个请求打满显存/内存 | 同节点其他推理任务 OOM/降级 |

**与 DeepSeek 栈的关联：**

1. **vLLM 是 DeepSeek 私有化最常见的推理引擎**：`--host`、`--port`、`--trust-remote-code`、`--max-model-len` 等参数与 Pod 的 `hostNetwork`、资源限制、只读根直接相关；`--trust-remote-code` 意味着模型仓库里的代码会在 Pod 内执行（与 Lab02/Lab03 的 `trust_remote_code` 风险呼应）。
2. **GPU device plugin**：NVIDIA device plugin 以 DaemonSet 形式在节点上运行，需要访问 `/dev/nvidia*` 与驱动路径；正确做法是 device plugin 持有特权、业务 Pod 只声明 `nvidia.com/gpu` 资源，**而不是**让业务 Pod 自带 `privileged`。
3. **RDMA/IB 与 DeepEP**：多机推理/训练依赖 RDMA 网卡，若用 `hostNetwork` 暴露，且没有 NetworkPolicy 与网络隔离，管理网与数据网可能被同集群租户触达。
4. **3FS/模型存储**：模型权重常从分布式存储挂载；若用 hostPath 挂载宿主机目录，等于把模型仓库与其他租户数据暴露给 Pod。
5. **seccomp 与只读根**：DeepSeek 推理容器只需 CPU/GPU/网络系统调用；`RuntimeDefault` seccomp + 只读根可以显著减小内核攻击面，而“为了省事”关掉它们正是常见反模式。

本实验的清单均为**合成示例**，Token 为占位字符串，不指向真实集群。

---

## 2. 实验目标

完成本实验后你能：

1. 识别 K8s 清单中 25 个推理服务高危配置，并解释每个配置对应的**逃逸/横向/数据泄露**路径；
2. 读懂并扩展一个不依赖 PyYAML/kubectl 的清单审计器（JSON 即合法 YAML）；
3. 用风险分量化 `insecure`（100）与 `hardened`（0）的差距，输出可交付的 Markdown 报告；
4. 理解 **Pod Security Standards**（privileged/baseline/restricted）与 CIS Benchmark 的对应关系；
5. 给出“多租户 GPU 集群”的最小加固清单：NetworkPolicy、seccomp、只读根、digest、Secret 外部托管、GPU device plugin 边界；
6. 把审计器接入 CI/GitOps：清单合并前自动跑分，`critical/high` 直接阻断。

---

## 3. 文件说明

| 文件 | 作用 |
|---|---|
| `manifests/insecure/deployment.json` | 反例 Deployment：privileged、hostNetwork/hostPID/hostIPC、hostPath、root、无 seccomp、latest、无 resources、明文 env |
| `manifests/insecure/service.json` | 反例 Service：`LoadBalancer` 直接暴露推理端口 |
| `manifests/insecure/ingress.json` | 反例 Ingress：无 TLS、通配路径 |
| `manifests/insecure/secret.json` | 反例 Secret：`stringData` 明文、无外部密钥管理 |
| `manifests/insecure/networkpolicy.json` | 反例 NetworkPolicy：`ingress: [{}]` / `egress: [{}]`，形同虚设 |
| `manifests/hardened/deployment.json` | 正例 Deployment：非 root、seccomp RuntimeDefault、只读根、drop ALL、digest、requests/limits、GPU limits、探针、专用 SA |
| `manifests/hardened/service.json` | 正例 Service：`ClusterIP`，统一走 Ingress |
| `manifests/hardened/ingress.json` | 正例 Ingress：TLS + ssl-redirect + 限流注解 |
| `manifests/hardened/secret.json` | 正例 Secret：无 stringData，标注外部密钥管理 |
| `manifests/hardened/serviceaccount.json` | 正例 ServiceAccount：`automountServiceAccountToken=false` |
| `manifests/hardened/networkpolicy-deny-all.json` | 默认拒绝（Ingress+Egress） |
| `manifests/hardened/networkpolicy-allow-gateway.json` | 最小放行：网关入站、DNS/模型仓库出站 |
| `audit_k8s.py` | 审计器：25 项检查 + 风险评分 + 终端 findings + Markdown 报告 + JSON 结果 + 自动验收 |
| `k8s-audit-report.md` | 运行时生成：完整审计报告 |
| `k8s-audit-result.json` | 运行时生成：机器可读结果（供 GitOps/CI 消费） |
| `run.ps1` | 一键运行（`chcp 65001` + UTF-8 + 自动定位课程 Python） |
| `expected-output.txt` | 真实运行输出存档 |

> 说明：所有清单都是 **JSON**，而 JSON 是合法 YAML（YAML 1.2 是 JSON 的超集），因此可以直接 `kubectl apply -f`。
> 这样做的目的是**不引入 PyYAML 依赖**仍能演示 YAML 清单审计；真实项目可把同一个审计器接到 `kubectl get -o json` 的输出上。

---

## 4. 实验步骤（命令 + 预期输出摘录）

> 在 `labs/lab08-k8s-audit/` 目录执行；Windows 推荐 `.\run.ps1`。

### 步骤 1：查看检查项清单

```powershell
python audit_k8s.py --rules
```

预期（节选）：

```
检查项共 25 条：
ID        严重度      标题
K8S-001   严重        容器以 privileged 模式运行
K8S-002   严重        Pod 使用 hostNetwork
K8S-004   严重        挂载宿主机路径 hostPath
K8S-007   高危        未配置 seccompProfile（RuntimeDefault/Localhost）
K8S-015   高危        缺少 NetworkPolicy
...
```

### 步骤 2：审计 insecure / hardened 两套清单

```powershell
python audit_k8s.py
```

预期输出（节选）：

```
=== 总览 ===
清单目录                     资源数     风险分    等级    严重    高危    中危    低危  findings
----------------------------------------------------------------------------------
manifests/insecure         5     100    严重     3    13     6     1        23
manifests/hardened         7       0    低     0     0     0     0         0

=== manifests/insecure（100/100，严重，5 个资源）===
    01. [critical] K8S-001 容器以 privileged 模式运行
        证据: deployment.json: container=vllm privileged=true
        修复: 移除 privileged；确需设备访问时用 device plugin + 最小 capabilities，禁止 privileged。
    02. [critical] K8S-002 Pod 使用 hostNetwork
        证据: deployment.json: vllm-insecure hostNetwork=true
    ...
=== manifests/hardened（0/100，低，7 个资源）===
    资源类型：Deployment, Ingress, NetworkPolicy, Secret, Service, ServiceAccount
    未发现违规项，符合 K8s 硬基线。

=== 验收检查 ===
  [PASS] insecure 风险分 >= 70（100/100）
  [PASS] hardened 风险分 <= 10（0/100）
  [PASS] hardened 无 critical/high（0 严重 / 0 高危）
  ...
PASS
```

### 步骤 3：查看 Markdown 报告

```powershell
Get-Content .\k8s-audit-report.md -Encoding utf8
```

报告包含：两个 profile 的总览、逐条发现（严重度/检查 ID/证据/修复建议）、与 Pod Security Standards / CIS Benchmark 的对应表。

### 步骤 4：动手实验 —— 只改 5 个字段，看分数怎么变

复制 hardened 目录为 `manifests/mixed/`，依次做以下修改，每次重新运行审计：

1. 把 `deployment.json` 的 `securityContext.privileged` 改为 `true` → 触发 `K8S-001`（+25）；
2. 把 `image` 的 `@sha256:...` 删掉、tag 改成 `latest` → 触发 `K8S-009`（+15）；
3. 把 `automountServiceAccountToken` 改为 `true` → 触发 `K8S-008`（+15）；
4. 把 `networkpolicy-allow-gateway.json` 的 `ingress` 改成 `[{}]` → 触发 `K8S-016`（+15）；
5. 把 `secret.json` 的 `data` 改成 `stringData` → 触发 `K8S-013`（+15）。

观察分数如何从 0 涨到 85+，并对照报告中的修复建议逐项改回。

### 步骤 5：一键运行

```powershell
powershell -ExecutionPolicy Bypass -File .\run.ps1
```

---

## 5. 原理拆解

### 5.1 评分模型

```
风险分 = min(100, Σ severity_weight[命中检查])
severity_weight: critical=25, high=15, medium=8, low=3
等级: >=70 严重 / >=40 高 / >=10 中 / 其余 低
```

- 与 Lab07 保持同一套评分口径，便于横向对比“API 配置风险”和“编排配置风险”；
- 一个 critical（如 privileged）就足以让清单不可上线，这与 PSS `restricted` 的“一票否决”思路一致。

### 5.2 每个检查对应的逃逸/横向路径

| 检查 | 攻击路径 | 与 PSS 的对应 |
|---|---|---|
| `K8S-001` privileged | 容器内可 `mount`、`insmod`、访问所有设备 → 逃逸宿主机 | `baseline` 禁止 |
| `K8S-002` hostNetwork | 共享宿主机网络命名空间 → 嗅探同节点流量、绕过 NetworkPolicy | `baseline` 禁止 |
| `K8S-003` hostPID/hostIPC | 看到宿主机进程、注入进程、读环境变量 | `baseline` 禁止 |
| `K8S-004` hostPath | 挂 `/` 或 `docker.sock` → 读写宿主机/创建特权容器 | `baseline` 限制 |
| `K8S-005` root | 容器内 root + 内核漏洞 = 提权踏板 | `restricted` 要求非 root |
| `K8S-006` allowPrivilegeEscalation | setuid/setgid 提权 | `restricted` 要求 false |
| `K8S-007` seccomp | 默认不限制系统调用，内核攻击面大 | `restricted` 要求 RuntimeDefault |
| `K8S-008` automount token | 窃取 SA token → 调用 K8s API → 横向 | `restricted` 建议关闭 |
| `K8S-009/010` 镜像 latest/无 digest | 供应链投毒、不可复现构建 | CIS 5.x |
| `K8S-011/012` 无资源限制 | 显存/内存 DoS、邻居饿死 | 多租户基线 |
| `K8S-013/014/022` Secret 明文 | 凭据泄露、Git 历史泄露 | CIS 5.x |
| `K8S-015/016/017` NetworkPolicy | 横向移动、数据外泄、模型仓库被扫描 | 网络隔离基线 |
| `K8S-018/019` Service/Ingress 暴露 | 绕过网关鉴权限流、明文传输 | 入口收敛基线 |
| `K8S-020` 只读根 | 攻击者写入后门文件、篡改模型缓存 | `restricted` 要求 |
| `K8S-021` capabilities | `SYS_ADMIN` 等危险能力近似 privileged | `restricted` 要求 drop ALL |
| `K8S-023/025` default 命名空间/SA | 无隔离、共享过宽权限 | 多租户基线 |

### 5.3 为什么“没有 NetworkPolicy”比“NetworkPolicy 写错”更危险？

K8s 网络默认是 **全互通**：没有 NetworkPolicy 时，任何 Pod 都能访问任何 Pod/Service/外网。
本实验的 `insecure/networkpolicy.json` 演示了另一种常见错误：**写了策略但规则是空对象**：
`ingress: [{}]` 等价于“允许所有来源”，`egress: [{}]` 等价于“允许所有目标”——
安全评审看到“有 NetworkPolicy”就放行，实际上是安全 theater。

hardened 采用 **默认拒绝 + 最小放行**：

```
default-deny（podSelector: {}，policyTypes: [Ingress, Egress]）
  + allow-gateway（仅 ingress-nginx 命名空间 → 8000）
  + allow-dns（仅 kube-system 53）
  + allow-model-store（仅 model-store 443）
```

这是多租户 GPU 集群的标准做法：**业务 Pod 只能和“必须通信的对象”通信**。

### 5.4 GPU device plugin 的正确边界

很多团队为了让容器看到 GPU，直接给业务 Pod `privileged: true`。正确姿势是：

```
节点层：nvidia-device-plugin DaemonSet（需要 /dev、驱动挂载，权限收敛在 DaemonSet）
业务层：Pod 只声明 resources.limits["nvidia.com/gpu"]=1
        + RuntimeDefault seccomp + 非 root + 只读根 + drop ALL
```

也就是说，**特权只应存在于基础设施组件，业务推理容器不应持有**。
本实验的 hardened Deployment 正是这个模型。

### 5.5 为什么用 JSON 清单

- JSON 是 YAML 1.2 的子集，`kubectl apply -f deployment.json` 合法；
- 审计器可以只用 `json` 模块，避免 `pip install pyyaml` 与 YAML 解析漏洞；
- 真实环境中审计对象往往是 `kubectl get -o json` 的 API 响应，与本实验格式一致；
- 需要审 Helm 渲染结果时，先生成 `helm template --output-dir` 再审计即可。

---

## 6. 结果解读

### 6.1 两套清单的评分

| 清单目录 | 资源数 | 风险分 | 等级 | 严重 | 高危 | 中危 | 低危 | findings |
|---|---:|---:|---|---:|---:|---:|---:|---:|
| `manifests/insecure` | 5 | **100** | 严重 | 3 | 13 | 6 | 1 | 23 |
| `manifests/hardened` | 7 | **0** | 低 | 0 | 0 | 0 | 0 | 0 |

> 验收要求：`insecure ≥ 70`、`hardened ≤ 10`，实际为 **100 / 0**。

### 6.2 insecure 的 23 个 finding 分布

| 类别 | 数量 | 代表检查 |
|---|---:|---|
| 容器逃逸/宿主机访问 | 5 | privileged、hostNetwork、hostPID/IPC、hostPath、capabilities |
| 身份与提权 | 3 | root、allowPrivilegeEscalation、default SA |
| 隔离与网络 | 5 | 空规则 NetworkPolicy ×2、Service LoadBalancer、无 TLS、default 命名空间 |
| 供应链与凭据 | 5 | latest、stringData、无外部密钥管理、明文 env ×1 聚合 |
| 资源与可靠性 | 4 | 无 requests/limits、无 GPU limits、无探针、root 文件系统可写 |
| 其他 | 1 | automount ServiceAccount Token |

### 6.3 hardened 满足的关键基线

- **Pod Security Standards `restricted`**：非 root、禁止提权、seccomp RuntimeDefault、drop ALL、只读根；
- **网络**：默认拒绝 + 最小放行（网关/DNS/模型仓库），Service ClusterIP，Ingress TLS；
- **供应链**：镜像按 digest 固定、Secret 由外部密钥管理、无明文 env；
- **多租户**：独立命名空间 `llm-prod`、专用 ServiceAccount、`automount=false`、requests/limits + GPU limits。

### 6.4 CI/GitOps 卡点建议

```yaml
# 伪代码：PR 阶段审计 Helm 渲染结果
- run: helm template deploy/ --output-dir rendered/
- run: python labs/lab08-k8s-audit/audit_k8s.py rendered/
- assert: score <= 10 且 critical == 0 且 high == 0
```

真正的生产接入建议再叠加：`kube-score`、`kubesec`、`trivy config`、OPA/Gatekeeper/Kyverno 准入控制。
静态审计只能拦截“写错”，准入控制才能拦截“绕过 CI 直接 apply”。

---

## 7. 防御与工程建议（对照表）

### 7.1 多租户 GPU 集群最小加固清单

| 层次 | 控制 | 本实验对应 | 生产建议 |
|---|---|---|---|
| Pod 安全 | 非 root + seccomp + 只读根 + drop ALL | `K8S-005/006/007/020/021` | 启用 PSS `restricted`，用 Kyverno 强制 |
| 宿主机边界 | 禁止 privileged/hostNetwork/hostPath | `K8S-001/002/003/004` | 准入策略白名单，仅允许 device plugin DaemonSet 特权 |
| 身份 | 专用 SA + automount=false + 最小 RBAC | `K8S-008/025` | 每工作负载一个 SA，禁用 default SA |
| 网络 | 默认拒绝 + 最小放行 | `K8S-015/016/017` | Calico/Cilium 默认拒绝；eBPF 审计 DNS 与出站 |
| 入口 | ClusterIP + Ingress + TLS + 限流 | `K8S-018/019` | 网关统一鉴权、mTLS、WAF；禁止 LoadBalancer 直暴 |
| 供应链 | digest 固定、镜像签名、SBOM | `K8S-009/010` | cosign 验签 + admission 校验 digest；与 Lab03 联动 |
| 凭据 | 外部密钥管理、禁明文 | `K8S-013/014/022` | External Secrets + Vault/KMS，轮换与吊销演练 |
| 资源 | requests/limits + GPU limits | `K8S-011/012` | LimitRange/ResourceQuota，按模型规格分池 |
| 隔离 | 独立命名空间 + 租户网络策略 | `K8S-023` | 每租户命名空间 + 独占节点池 + taint/toleration |
| GPU | device plugin 声明式分配 | `K8S-012` | MIG/时间片隔离；禁止业务 Pod 直挂 `/dev/nvidia*` |
| 运行时 | 探针 + 日志/审计 + 运行时检测 | `K8S-024` | Falco/Tetragon 监控 exec、mount、异常出站 |
| 存储 | 禁止 hostPath；PVC/只读模型卷 | `K8S-004` | 模型卷只读挂载，3FS/对象存储走签名 URL |

### 7.2 与 Pod Security Standards 的映射

| PSS 级别 | 允许 | 禁止 | 本实验 |
|---|---|---|---|
| `privileged` | 几乎全部 | — | insecure 的配置处于此级别 |
| `baseline` | 常规工作负载 | privileged、hostNetwork、hostPID/IPC、危险 capabilities | insecure 多项越界 |
| `restricted` | 加固工作负载 | 以上全部 + 必须非 root、seccomp、drop ALL、只读根 | hardened 达到此级别 |

### 7.3 与 Lab07 的衔接

Lab07 审“网关/进程配置”，Lab08 审“编排层”：即使 API 配置 100% 合规，
一个 `privileged` + `hostPath` 的 Pod 仍能让攻击者从容器逃逸到 GPU 节点，进而读取其他租户的模型与数据。
两份实验共同覆盖“推理服务”从 API 到基础设施的信任边界。

---

## 8. 思考题（4–6 道）

1. 为什么“给业务 Pod `privileged` 才能用 GPU”是一个错误认知？请画出 device plugin 与业务 Pod 的权限边界，并说明特权应放在哪一层。
2. `hostNetwork: true` 会绕过 NetworkPolicy 吗？请从 CNI 实现角度解释，并给出一个“必须使用 hostNetwork”的合法场景及其补偿控制。
3. 本实验的 `insecure/networkpolicy.json` 写了 `ingress: [{}]`。如果安全评审只看“是否存在 NetworkPolicy 文件”，会得出什么错误结论？请设计一个能发现“空规则”的检测逻辑（提示：检查 `from`/`ports` 是否为空）。
4. 镜像 `:latest` 与 `@sha256` 的风险差异是什么？请结合 Lab03 的供应链场景，说明“pin digest”为什么仍不能替代签名验签。
5. 多租户 GPU 集群中，两个租户共享同一张卡。请列出至少 5 种跨租户攻击路径（提示：显存、MIG、PCIe、RDMA、device plugin、hostPath），并给出对应隔离手段。
6. 如果让你把本审计器接入 GitOps（Argo CD/Flux），你会把卡点放在哪一步？如何处理“紧急 hotfix 需要绕过审计”的情况？

---

## 9. 局限与安全声明

**局限：**

- 清单为合成的教学样本，字段覆盖常见 vLLM/推理服务配置，但不同版本/发行版（vLLM、SGLang、TGI、KServe）字段可能不同，接入真实环境需做字段映射。
- 审计器只做**静态检查**：无法发现准入控制器被绕过、CRD 自定义资源、Operator 注入的 sidecar、运行时逃逸等问题。
- 不解析 Helm/Kustomize 的继承与覆盖，也不做 RBAC 权限图分析；生产应使用 `helm template` 后的“最终生效清单”再审计。
- 25 项检查覆盖 PSS `restricted` 的主要项，但不等价于 CIS Kubernetes Benchmark 的完整检查集。
- 评分权重与阈值为本实验标定值，不代表通用风险模型。
- 本实验不覆盖模型层风险（后门、提示注入、数据投毒），这些分别在 Lab02/04/06/09 中处理。

**安全声明：**

- 所有清单与 Token 均为合成占位符（`hf_insecureTeachingToken...`、`sk-insecure-demo...`），不指向真实集群或凭据。
- 本实验只读取本地 JSON 文件，不连接任何 K8s API、不执行 `kubectl`、不联网。
- 请勿把 insecure 清单应用到任何真实集群；在真实环境做加固前，先在隔离集群验证准入策略与 NetworkPolicy 不会切断 DNS/监控/模型加载。
