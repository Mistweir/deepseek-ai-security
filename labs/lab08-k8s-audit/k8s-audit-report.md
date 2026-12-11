# vLLM / 推理服务 Kubernetes 清单审计报告

> 本报告由 `audit_k8s.py` 离线生成。评分 = 各 finding 严重度权重之和（critical 25 / high 15 / medium 8 / low 3），封顶 100。

## 1. 总览

| 清单目录 | 资源数 | 风险分 | 等级 | 严重 | 高危 | 中危 | 低危 | findings |
|---|---:|---:|---|---:|---:|---:|---:|---:|
| `manifests/insecure` | 5 | 100 | 严重 | 3 | 13 | 6 | 1 | 23 |
| `manifests/hardened` | 7 | 0 | 低 | 0 | 0 | 0 | 0 | 0 |

## 2. 详细发现

### `manifests/insecure` — 100/100（严重）

| 严重度 | 检查项 | 标题 | 证据 | 修复建议 |
|---|---|---|---|---|
| 严重 | K8S-001 | 容器以 privileged 模式运行 | deployment.json: container=vllm privileged=true | 移除 privileged；确需设备访问时用 device plugin + 最小 capabilities，禁止 privileged。 |
| 严重 | K8S-002 | Pod 使用 hostNetwork | deployment.json: vllm-insecure hostNetwork=true | 关闭 hostNetwork，使用 Service/Ingress 暴露；网卡与端口隔离交给 CNI/NetworkPolicy。 |
| 严重 | K8S-004 | 挂载宿主机路径 hostPath | deployment.json: volume=docker-sock hostPath=/var/run/docker.sock<br>deployment.json: volume=host-root hostPath=/ | 禁止 hostPath；缓存用 emptyDir/PVC，GPU 驱动由 device plugin 注入，禁止挂 docker.sock。 |
| 高危 | K8S-003 | Pod 使用 hostPID / hostIPC | deployment.json: vllm-insecure hostPID=True hostIPC=True | 关闭 hostPID/hostIPC，避免容器看到宿主机进程与 IPC 命名空间。 |
| 高危 | K8S-005 | 容器以 root 运行 / 未声明 runAsNonRoot | deployment.json: container=vllm runAsUser=0 runAsNonRoot=None | 设置 runAsNonRoot=true、runAsUser>=10000；镜像内 USER 也要改成非 root。 |
| 高危 | K8S-006 | allowPrivilegeEscalation 未关闭 | deployment.json: container=vllm allowPrivilegeEscalation=True | 设置 allowPrivilegeEscalation=false，阻断 setuid/setgid 提权。 |
| 高危 | K8S-007 | 未配置 seccompProfile（RuntimeDefault/Localhost） | deployment.json: container=vllm seccomp=缺失 | Pod/容器设置 seccompProfile.type=RuntimeDefault，阻断高危系统调用。 |
| 高危 | K8S-008 | 自动挂载 ServiceAccount Token | deployment.json: vllm-insecure automountServiceAccountToken 未显式关闭 | 设置 automountServiceAccountToken=false，仅在工作负载确实需要 API 访问时挂载最小权限 SA。 |
| 高危 | K8S-009 | 镜像使用 latest / 无 tag | deployment.json: container=vllm image=vllm/vllm-openai:latest | 固定版本 tag，并优先使用 @sha256 digest；禁止 latest 进入生产。 |
| 高危 | K8S-011 | 未设置 CPU/内存 requests 与 limits | deployment.json: container=vllm resources={} | 为推理容器设置 requests/limits（CPU、内存），防止资源争抢与 OOM 影响邻居。 |
| 高危 | K8S-013 | Secret 使用 stringData 明文 | secret.json: Secret/vllm-secrets 使用 stringData | 禁止 stringData 入库；使用 External Secrets/Sealed Secrets/Vault 注入，CI 中扫描明文密钥。 |
| 高危 | K8S-016 | NetworkPolicy 允许全部入站（空规则） | networkpolicy.json: NetworkPolicy/allow-all ingress 规则为空（允许所有来源） | 删除空 ingress 规则；只放行 ingress-controller/网关命名空间与必要端口。 |
| 高危 | K8S-017 | NetworkPolicy 允许全部出站（空规则） | networkpolicy.json: NetworkPolicy/allow-all egress 规则为空（允许所有目标） | 删除空 egress 规则；只放行 DNS、模型仓库、监控等必要目标，阻断数据外泄。 |
| 高危 | K8S-018 | Service 直接暴露（LoadBalancer/NodePort） | service.json: Service/vllm type=LoadBalancer | 推理 Service 使用 ClusterIP，统一经 Ingress/Gateway 接入并做鉴权、限流。 |
| 高危 | K8S-021 | Capabilities 未 drop ALL / 添加危险能力 | deployment.json: container=vllm drop=None add=['SYS_ADMIN', 'NET_ADMIN', 'SYS_PTRACE'] | capabilities.drop=[ALL]；确需的能力按最小集 add，并审计 SYS_ADMIN/NET_ADMIN/SYS_PTRACE。 |
| 高危 | K8S-022 | 环境变量中明文写入密钥 | deployment.json: container=vllm env=HF_TOKEN 明文 value<br>deployment.json: container=vllm env=VLLM_API_KEY 明文 value | 改用 valueFrom.secretKeyRef / CSI Secret Store；环境变量会被 /proc、异常栈、dmesg 泄露。 |
| 中危 | K8S-012 | GPU 资源未声明 limits | deployment.json: container=vllm 缺少 nvidia.com/gpu limits | 推理容器声明 nvidia.com/gpu 的 limits（requests 可省略），防止 GPU 被其他 Pod/进程抢占。 |
| 中危 | K8S-014 | Secret 未由外部密钥管理系统托管 | secret.json: Secret/vllm-secrets 无外部密钥管理标注 | Secret 标注 external-secrets.io/managed 或 sealedsecrets 管理，禁止 Git 中存放真实凭据。 |
| 中危 | K8S-019 | Ingress 未启用 TLS | ingress.json: Ingress/vllm 无 spec.tls | 配置 spec.tls（证书 Secret），开启 ssl-redirect，禁用明文 HTTP。 |
| 中危 | K8S-020 | 根文件系统未设为只读 | deployment.json: container=vllm readOnlyRootFilesystem 未设为 true | 设置 readOnlyRootFilesystem=true；需要写入的目录（/tmp、模型缓存）挂 emptyDir/PVC。 |
| 中危 | K8S-023 | 资源使用 default 命名空间 | deployment.json: Deployment/vllm-insecure namespace=default<br>ingress.json: Ingress/vllm namespace=default<br>networkpolicy.json: NetworkPolicy/allow-all namespace=default<br>... 另有 2 项 | 推理工作负载放入独立命名空间（如 llm-prod），配合 ResourceQuota、LimitRange 与 NetworkPolicy。 |
| 中危 | K8S-025 | 使用 default ServiceAccount | deployment.json: vllm-insecure serviceAccountName=(缺失) | 为工作负载分配专用 ServiceAccount（automount=false、最小 RBAC），禁止使用 default SA。 |
| 低危 | K8S-024 | 缺少存活/就绪探针 | deployment.json: container=vllm 缺少 livenessProbe readinessProbe | 为推理容器配置 /health 的 livenessProbe 与 readinessProbe，避免流量打到未就绪实例。 |

### `manifests/hardened` — 0/100（低）

未发现违规项，符合 K8s 硬基线。

## 3. 与 Pod Security Standards / CIS Benchmark 的对应

- **Privileged**：`K8S-001/002/003/004/021` 对应 PSS `baseline/restricted` 的禁止项。
- **Root & 提权**：`K8S-005/006` 对应 `restricted` 的 runAsNonRoot / allowPrivilegeEscalation=false。
- **seccomp / capabilities / 只读根**：`K8S-007/020/021` 对应 `restricted` 的 seccompProfile、capabilities.drop=ALL、readOnlyRootFilesystem。
- **隔离与横向移动**：`K8S-015/016/017/018/019` 对应命名空间隔离、默认拒绝、入口统一收敛。
- **凭据与供应链**：`K8S-009/010/013/014/022` 对应镜像 digest、Secret 外部托管、禁止明文密钥。
