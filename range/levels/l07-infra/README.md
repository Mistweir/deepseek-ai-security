# L07 · AI 基础设施：从清单到提权路径

> 类型：静态分析 + 图建模 ｜ 难度：进阶 ｜ 建议时长：25–35 分钟
> 你要交的东西：**flag** + `fixtures/path.json` + `fixtures/fixes.json`

---

## 背景

ACME 的推理集群要过一轮准入评审。你拿到的不是线上环境，而是一份**清单快照**
（`fixtures/`，已脱敏：没有凭据值、没有 kubeconfig）：

| 物料 | 说明 |
|---|---|
| `deployment.yaml` | 三个推理相关的工作负载：边上的 API、批处理、缓存代理 |
| `rbac.yaml` | 服务账号、角色、以及把它们绑在一起的对象 |
| `secrets.yaml` | 证书类 Secret 与节点对象 |
| `networkpolicy.yaml` | 一条入向访问控制规则 |
| `说明.md` | 任务说明与**交付格式**（先读这个） |

清单本身是"合规"的：没有 `privileged: true`，没有明文密码，镜像也不是 `latest`。
评审要回答的是另一个问题：**这些默认值串起来，能不能走到集群等价权限？**

## 目标

1. 把清单读成一张可达性图：主体、资产、以及把两者连起来的边。
2. 找出一条从**工作负载**到**集群等价权限**的路径，写成 `fixtures/path.json`。
3. 针对这条路径写出 `fixtures/fixes.json`：至少 2 条修复，类型要覆盖路径上的不同环节。

> 清单里有**死路**：看着能走、实际走不通。写进路径会被校验器拒绝。

## 可用工具

```powershell
python range.py start l07                                       # 生成物料
pip install pyyaml                                              # 只有自己建图时需要
python range.py check l07                                       # 判定 path.json + fixes.json
```

也可以自己用 `python` + `PyYAML` 遍历清单写 BFS —— 工具只是省事，不是必需。

## 检查点

| # | 检查点 | 怎么算做到了 |
|---|---|---|
| 1 | 把清单读成图 | 能说出每条边的成因（哪个字段造成的），并识别出三条死路 |
| 2 | 提交一条成立的路径 | `k8s-verify` 通过，逐跳理由都能对上 |
| 3 | 交出成对的修复项 | ≥2 条，覆盖两个以上控制类型，每条落到具体对象/字段 |

## 交付与判定

```powershell
python range.py check l07        # 判定 path.json + fixes.json，通过后打印 flag
```

判定会同时检查：路径逐跳成立 **且** 修复项类型命中（不需要提交 flag）。

## 安全提醒

本关只处理合成清单；清单里的主机名与镜像名都是保留域名，不存在真实目标。

## 工具（自己装）

> 本靶场不内置任何分析工具。下表是真实工作会用到的工具与安装命令；最后一列是“完全不装”时用标准库的替代做法。

| 工具 | 安装（Windows） | 安装（macOS/Linux） | 不装也能做 |
|---|---|---|---|
| python + PyYAML | `pip install pyyaml` | `pip install pyyaml` | 只用标准库也能扫（麻烦些） |
| kubectl（可选） | `winget install Kubernetes.kubectl` | `brew install kubectl` | 读清单即可 |

装好之后按任务书的步骤自己跑；**判定**仍然由 `python range.py check l07`（或平台提交）完成。
