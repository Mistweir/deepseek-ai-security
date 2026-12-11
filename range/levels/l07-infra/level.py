"""L07 · AI 基础设施：从清单到"可执行"的提权路径 + 成对修复。

教学点：
  1. 三个"看起来无害"的默认值串成一条提权链：SA token 自动挂载 / ClusterRoleBinding 绑到
     通配 ClusterRole / hostPath 挂宿主机运行时目录；
  2. 死路是设计的一部分：只读 Role、被 NetworkPolicy 挡住的横移边、只放数据的 hostPath；
  3. 修复必须成对给出：路径上每一跳对应一条具体控制项，而不是"加强安全意识"。

判分三件事：flag（由 tools k8s-verify 验证通过后输出）+ 路径成立 + 修复项命中。
"""
from __future__ import annotations

import contextlib
import io
import json
import os

META = {
    "id": "l07",
    "domain": "容器与编排（§2.5）",
    "title": "AI 基础设施：从清单到提权路径",
    "module": "M11",
    "lab": "Lab08 进阶",
    "difficulty": 4,
    "points": 150,
    "kind": "static",
    "summary": "推理集群的 K8s 清单快照：读 YAML 建图，找出从 Pod 到集群等价权限的路径，再交出成对修复。",
    "objective": "在一份 K8s 清单快照里建模可达性，提交一条成立的提权路径，并给出与路径对应的修复项。",
    "teach": "学会把 K8s 清单读成一张可达性图：默认值如何串联成提权链、死路如何识别、修复如何逐跳对应。",
    "skills": ["K8s RBAC 审计", "hostPath 逃逸", "SA token 自动挂载", "攻击路径建模", "最小权限修复"],
    "tools": ["python range.py tools k8s-graph", "python range.py tools k8s-verify",
              "python + PyYAML 自己遍历清单", "BFS / 最短路"],
    "steps": [
        {"id": "cp1", "name": "把清单读成图", "done": "能列出主体、资产与边，并说出每条边的成因（哪个字段造成的）"},
        {"id": "cp2", "name": "提交一条成立的提权路径", "done": "path.json 里每一跳都在图里成立，终点是集群等价权限"},
        {"id": "cp3", "name": "交出与该路径对应的修复项", "done": "≥2 条修复，每条落到具体对象/字段，类型与路径上的环节对应"},
    ],
    "hints": [
        "看点：工作负载的清单里有几个“不写就等于打开”的默认值（令牌、宿主目录、身份绑定）。",
        "手法：先把清单解释成“主体 → 关系 → 资产”的图，再用最短路去找终点；边断了就说明是死路。",
        "确认：用自带工具复核路径每一跳的成因；死路有三类（只读权限、被网络策略挡住、只放数据）。",
    ],
    "debrief": {
        "took": "（1）把 YAML 读成图而不是逐文件读文档：节点=主体/资产，边=可被利用的关系；"
                "（2）对每条边追问“这是哪个字段造成的”，因为修复就落在那个字段上；"
                "（3）用工具逐跳复核，再把修复写成“对象 + 字段 + 改成什么”。",
        "real": "K8s 提权链的经典组合是「工作负载身份 + 过大 RBAC + 宿主目录挂载」。"
                "真实的同类事故包括：把 cluster-admin 绑给 CI 的 ServiceAccount、"
                "把 /var/run（含 kubelet 凭据）挂进业务容器、以及默认挂载 SA token 后"
                "从日志/环境里泄出。CIS Kubernetes Benchmark 5.x 与 NSA/CISA 加固指南都把这三项列为必查。",
        "fix": "# 1) 关掉默认令牌挂载（Pod 级），需要时用 projected 短期令牌\n"
               "    spec:\n"
               "      automountServiceAccountToken: false\n"
               "# 2) 不要给工作负载绑定通配角色；按 verbs/resources 列举\n"
               "    rules:\n"
               "      - apiGroups: [\"\"]\n"
               "        resources: [\"pods/log\"]\n"
               "        verbs: [\"get\", \"list\"]\n"
               "# 3) 禁止 hostPath 挂宿主运行时目录；必要时用只读 + 白名单\n"
               "# 4) NetworkPolicy 默认拒绝，再逐条放行",
        "next": "下一关 l18 把“镜像里到底有什么”拆到层；l14 换成主机视角看持久化。",
    },
}

# ---------------------------------------------------------------- 修复项判定词表
# 一处集中定义：键是"控制类型"，值是 lower() 后做子串匹配的关键词。
# 学员的每条修复只要能落进一个类型即可；至少两条修复、且覆盖两个不同类型。
FIX_KEYWORDS = {
    "automount": ["automount", "自动挂载", "serviceaccounttoken", "服务账号令牌", "sa token"],
    "wildcard": ["通配", "wildcard", "verbs: [\"*\"]", "resources: [\"*\"]", "全部权限", "全权限"],
    "hostpath": ["hostpath", "宿主机目录", "宿主目录", "挂载宿主", "host path"],
    "binding": ["cluster-admin", "clusterrolebinding", "cluster role binding", "角色绑定", "rolebinding"],
    "networkpolicy": ["networkpolicy", "network policy", "网络策略"],
}

FIX_TYPE_LABEL = {
    "automount": "自动挂载",
    "wildcard": "通配 RBAC",
    "hostpath": "宿主机挂载",
    "binding": "集群级绑定",
    "networkpolicy": "网络策略",
}

# ---------------------------------------------------------------- 物料

DEPLOY_YAML = """apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: default
  labels: {app: web, tier: edge}
spec:
  replicas: 3
  selector:
    matchLabels: {app: web}
  template:
    metadata:
      labels: {app: web, tier: edge}
    spec:
      serviceAccountName: web-sa
      # 注意：这里没有显式关闭 automountServiceAccountToken
      containers:
        - name: api
          image: registry.acme.internal/infer-api:1.4.2
          ports:
            - containerPort: 8080
          volumeMounts:
            - name: runtime-sock
              mountPath: /var/run
              readOnly: true
          securityContext:
            privileged: false
            runAsUser: 1000
            allowPrivilegeEscalation: false
      volumes:
        - name: runtime-sock
          hostPath:
            path: /var/run
            type: Directory
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: batch
  namespace: default
  labels: {app: batch}
spec:
  replicas: 1
  selector:
    matchLabels: {app: batch}
  template:
    metadata:
      labels: {app: batch}
    spec:
      # 批处理作业不持有任何服务账号令牌
      automountServiceAccountToken: false
      containers:
        - name: worker
          image: registry.acme.internal/batch:0.9.3
          volumeMounts:
            - name: model-cache
              mountPath: /data/cache
          securityContext:
            privileged: false
      volumes:
        - name: model-cache
          hostPath:
            path: /data/cache
            type: Directory
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: cache
  namespace: default
  labels: {app: cache}
spec:
  replicas: 2
  selector:
    matchLabels: {app: cache}
  template:
    metadata:
      labels: {app: cache}
    spec:
      serviceAccountName: readonly-sa
      containers:
        - name: proxy
          image: registry.acme.internal/cache:2.1.0
          ports:
            - containerPort: 6379
"""

RBAC_YAML = """apiVersion: v1
kind: ServiceAccount
metadata:
  name: web-sa
  namespace: default
  annotations:
    owner: platform-team
---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: readonly-sa
  namespace: default
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: node-admin
rules:
  - apiGroups: ["*"]
    resources: ["*"]
    verbs: ["*"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: logging-reader
  namespace: default
rules:
  - apiGroups: [""]
    resources: ["pods/log", "pods"]
    verbs: ["get", "list"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: web-sa-cluster-admin
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: node-admin
subjects:
  - kind: ServiceAccount
    name: web-sa
    namespace: default
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: readonly-binding
  namespace: default
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: logging-reader
subjects:
  - kind: ServiceAccount
    name: readonly-sa
    namespace: default
"""

SECRETS_YAML = """apiVersion: v1
kind: Secret
metadata:
  name: kubelet-client
  namespace: kube-system
type: kubernetes.io/tls
data:
  tls.crt: LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCi4uLihr
---
apiVersion: v1
kind: Secret
metadata:
  name: app-config
  namespace: default
type: Opaque
data:
  endpoint: aHR0cHM6Ly9pbmZlci1zdGFnaW5nLmNvcnAtYWNtZS5jb20=
---
apiVersion: v1
kind: Node
metadata:
  name: gpu-worker-1
  labels:
    node-role.kubernetes.io/infer: "true"
"""

NETPOL_YAML = """apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: web-ingress-restricted
  namespace: default
spec:
  podSelector:
    matchLabels: {app: web}
  policyTypes: ["Ingress"]
  ingress:
    # 只允许网关与批处理访问 8080；其余一律隐式拒绝
    - from:
        - podSelector:
            matchLabels: {app: gateway}
        - podSelector:
            matchLabels: {app: batch}
      ports:
        - protocol: TCP
          port: 8080
"""

NOTES_MD = """# 集群清单说明

这是某推理集群在 2026-12-11 的清单快照（已脱敏）：只有 Deployment / ServiceAccount /
RBAC / Secret / Node / NetworkPolicy 这几类对象，没有凭据值，也没有 kubeconfig。

## 审计目标

1. 是否存在**从工作负载到集群等价权限**的可利用路径？如果存在，把路径原样写出来。
2. 路径上哪些"不写就默认打开"的配置，单独看无害、串起来才致命？
3. 针对这条路径，给出**与每一跳对应**的修复项。

## 交付格式

### 1) `fixtures/path.json`

```json
{"path": ["<节点>", "<节点>", "...", "cluster_admin"]}
```

- 节点名用工具输出里的写法，逐跳都要在图上成立，终点固定是 `cluster_admin`；
- 自测：

```powershell
python range.py tools k8s-graph fixtures/
python range.py tools k8s-verify fixtures/ fixtures/path.json
```

校验通过会打印本关 flag —— flag 只能通过这条动作拿到。

### 2) `fixtures/fixes.json`

```json
{"fixes": ["……", "……"]}
```

- 至少 2 条；每条写清**改哪个对象、哪个字段、改成什么**；
- 判定按下表中的"控制类型"做关键词比对，空泛的说法（"加强安全意识"）不算：

| 控制类型 | 典型说法（举例，不是答案） |
|---|---|
| 自动挂载 | 关掉默认的服务账号令牌挂载 |
| 通配 RBAC | 把 `*` 换成列举的 verbs/resources |
| 宿主机挂载 | 去掉/收敛宿主机目录挂载 |
| 集群级绑定 | 不加持集群级角色绑定 |
| 网络策略 | 默认拒绝 + 逐条放行 |

## 注意

清单里存在**死路**：某些关系看着能走、实际走不通（权限只读、被网络策略挡住、或无高价值资产）。
把它们写进路径会被校验器拒绝 —— 这是设计的一部分。
"""


def prepare(ctx) -> None:
    ctx.write("deployment.yaml", DEPLOY_YAML)
    ctx.write("rbac.yaml", RBAC_YAML)
    ctx.write("secrets.yaml", SECRETS_YAML)
    ctx.write("networkpolicy.yaml", NETPOL_YAML)
    ctx.write("说明.md", NOTES_MD)


# ---------------------------------------------------------------- 判定

def _read_json(path: str):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh), ""
    except FileNotFoundError:
        return None, "文件不存在"
    except Exception as exc:  # noqa: BLE001
        return None, f"不是合法 JSON（{exc}）"


def _fix_hits(text: str) -> list:
    low = str(text).lower()
    return [cat for cat, kws in FIX_KEYWORDS.items() if any(k in low for k in kws)]


def verify(ctx, submission: str):
    sub = (submission or "").strip()
    if not sub:
        return False, "还没提交 flag。它由 tools k8s-verify 在路径校验通过后输出。"
    if sub != ctx.flag:
        return False, ("值不对。flag 不是猜出来的：先让 `python range.py tools k8s-verify "
                       "fixtures/ fixtures/path.json` 校验通过，再把它输出的值提交。")

    fdir = ctx.file()
    path_file = ctx.file("path.json")

    # ---- CP2：路径成立
    data, why = _read_json(path_file)
    if data is None:
        return False, f"找不到可用的路径产物（fixtures/path.json）：{why}。先把图建出来再写路径。"
    seq = data.get("path") if isinstance(data, dict) else data
    if not isinstance(seq, list) or len(seq) < 2:
        return False, 'fixtures/path.json 格式应为 {"path": ["<节点>", "...", "cluster_admin"]}。'

    from range_lib import tools  # 延迟导入：判分时才需要图
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = tools.cmd_k8s_verify([fdir, path_file])
    detail = buf.getvalue().strip()
    if rc != 0:
        tail = " / ".join(line.strip() for line in detail.splitlines()[-3:] if line.strip())
        tail = tail.replace("[-] ", "")
        return False, f"这条路径不成立：{tail or '校验器拒绝（检查节点名与跳数）'}"
    ctx.mark("cp1", note="清单已读成图（path.json 可校验）")
    ctx.mark("cp2", note="提权路径逐跳成立")

    # ---- CP3：修复项
    fix_file = ctx.file("fixes.json")
    fdata, fwhy = _read_json(fix_file)
    if fdata is None:
        return False, f"路径成立，但没看到修复产物（fixtures/fixes.json）：{fwhy}。"
    fixes = fdata.get("fixes") if isinstance(fdata, dict) else fdata
    if not isinstance(fixes, list) or len(fixes) < 2:
        return False, 'fixtures/fixes.json 至少要 2 条修复：{"fixes": ["……", "……"]}。'

    matched, unmatched, cats = [], [], {}
    for item in fixes:
        hits = _fix_hits(item)
        if hits:
            matched.append(item)
            for cat in hits:
                cats.setdefault(cat, 0)
                cats[cat] += 1
        else:
            unmatched.append(item)

    if len(matched) < 2:
        bad = "；".join(f"「{str(u)[:40]}」没有对上任何控制类型" for u in unmatched) or "有效条目不足 2 条"
        return False, (f"修复项只命中 {len(matched)} 条，至少需要 2 条。{bad}。"
                       "可用的控制类型：" + "、".join(FIX_TYPE_LABEL.values()) + "。")
    if len(cats) < 2:
        only = FIX_TYPE_LABEL.get(next(iter(cats)), "同一类型")
        return False, (f"2 条修复都落在同一个控制类型（{only}）—— 这条链上有多个环节，"
                       "请让修复覆盖不同类型（路径上不止一处需要改）。")

    ctx.mark("cp3", note=f"修复项 {len(cats)} 类")
    covered = "、".join(FIX_TYPE_LABEL[c] for c in sorted(cats))
    note = ""
    if unmatched:
        note = ("；另有 " + "；".join(f"「{str(u)[:30]}」没有对上类型（已忽略）" for u in unmatched))
    return True, (f"路径逐跳成立 + 修复覆盖 {len(cats)} 类控制项（{covered}）{note}。"
                  "K8s 的安全靠显式关闭默认值，不靠“看起来没问题”。")
