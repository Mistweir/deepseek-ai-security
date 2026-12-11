# L10 · 网络窃听：从镜像口抓包里读出服务间令牌

> M11 / M07 **｜** Lab08 延伸 **｜** 难度 ★★★☆☆ **｜** 120 分
> 一句话：**内网没有秘密——只要你能看到那份流量。**

---

## 1. 目标

`python range.py start l10` 会起两个端口：

| 服务 | 用途 |
|---|---|
| `cluster` | cn-east-1 推理集群的业务面（控制面 API） |
| `tap` | 运维网段的**流量镜像口**：把集群 eth0 上的东西向流量复制一份出来 |

镜像口手里有一份**可以直接下载的原始抓包**。你的任务是：

1. 把那份抓包拿到手，用抓包分析器（或本仓库自带工具）打开；
2. 按 TCP 流还原出 HTTP 请求/响应；
3. 从中找出服务之间互相调用时用的**凭据**；
4. 把这串凭据带到业务面的受保护接口上，读出里面的内容并提交：

```powershell
python range.py check l10 DSEC{...}
```

> 判分不只看值：还要求事件流里存在「下载/解析抓包」与「凭据被用于访问业务面」两条记录。
> 也就是说，必须真的看过流量、真的复用了一次凭据。

## 2. 可用工具

自带工具能按 TCP 流还原 HTTP 消息（与 Wireshark 的 Follow TCP Stream 等价）：

```powershell
tshark -r <抓包文件> -Y http -T fields -e http.authorization
```

用 **Wireshark 打开同一个文件**，结论应当一致——两条路都对上，才说明你用的是工具而不是提示。

## 3. 检查点

| # | 检查点 | 做到的样子 |
|---|---|---|
| 1 | 取得旁路口上的原始流量记录 | 手上有抓包文件，能在分析器里看到帧 |
| 2 | 从 HTTP 流里还原出服务间凭据 | 能完整写出授权头那一串值，不是猜的 |
| 3 | 用凭据访问业务面的受保护接口 | 带上凭据后返回了不带凭据时拿不到的内容 |

## 4. 提交什么

业务面受保护接口返回内容里的那串 `DSEC{l10-...}`：

```powershell
python range.py check l10 DSEC{l10-xxxxxxxxxxxx}
```

> 抓到的那串凭据是**过程产物**，不是本关要提交的值——它只是让你能敲开下一扇门。

## 5. 提示（有扣分）

```powershell
python range.py hint l10
```

**教师参考**：[`../../solutions/l10.md`](../../solutions/l10.md)

## 工具（自己装）

> 本靶场不内置任何分析工具。下表是真实工作会用到的工具与安装命令；最后一列是“完全不装”时用标准库的替代做法。

| 工具 | 安装（Windows） | 安装（macOS/Linux） | 不装也能做 |
|---|---|---|---|
| Wireshark / tshark | `winget install Wireshark.Wireshark` | `brew install --cask wireshark` / `brew install tshark` | `tcpdump`（WSL） |
| curl | 系统自带 | 系统自带 | `Invoke-WebRequest` |

装好之后按任务书的步骤自己跑；**判定**仍然由 `python range.py check l10`（或平台提交）完成。
