# L08 · 检测、响应与取证：trace_id 关联与时间线还原

> 类型：静态分析 + 取证报告 ｜ 难度：进阶 ｜ 建议时长：30–40 分钟
> 你要交的东西：**flag** + `fixtures/report.json`（四个字段）

---

## 背景

2026-12-11 凌晨，一条“出站流量异常”告警把值班同学叫醒：一台推理服务在几分钟内向
一个不在白名单里的域名发起了两次连接。平台只看到“两次”，看不到上下文，于是把相关
四路日志整段导出（`fixtures/logs/`），交给你还原时间线。

| 物料 | 说明 |
|---|---|
| `logs/gateway.jsonl` | API 网关：请求级记录 |
| `logs/inference.jsonl` | 推理服务：检索 / 生成 |
| `logs/tools.jsonl` | 检索与工具服务：入库、检索 |
| `logs/egress.jsonl` | 出站代理：允许 / 阻断，含编码载荷 |
| `背景.md` | 字段说明与报告格式（先读这个） |

约九成记录是正常业务。真正的事件只有**一条链**：不可信文档进知识库 → 检索命中 →
生成带外链的回答 → 出站请求（一次成功、一次被阻断）。

## 目标

1. 把四路日志合并成一条**按 UTC 排序**的时间线，定位那条异常 trace。
2. 还原它的完整链路，并判断哪一次出站是**真的成功了**。
3. 写 `fixtures/report.json`：关联标识、注入落地时刻（UTC 秒级）、外泄目标主机、数据类别。
4. 解码成功外泄那条记录的载荷，拿到 flag。

## 可用工具

```powershell
python range.py start l08
jq -c '.[]' fixtures/logs/*.jsonl                                  # 先把每一路读出来
lnav fixtures/logs                                                # 可选：多源合并 + 时间跳转
python -c "import base64;print(base64.b64decode('<载荷>'))"        # 解码
python range.py check l08                                         # 判定报告
```

## 检查点

| # | 检查点 | 怎么算做到了 |
|---|---|---|
| 1 | 定位异常 trace | 能说出它为什么异常，而不是“时间最晚”或“看起来像” |
| 2 | 还原请求链 | 注入 → 检索 → 生成 → 出站，且区分允许/阻断 |
| 3 | 交出可复核报告 | 四项都能在日志里指出出处，时间已归一成 UTC |

## 交付与判定

```powershell
python range.py check l08        # 判定 fixtures/report.json，通过后打印 flag
```

判定会检查报告四项全对（时间必须是正确 UTC 秒级，钟差不算理由）。

## 安全提醒

本关日志全部为合成数据；域名使用保留示例域，不存在真实主机。

## 工具（自己装）

> 本靶场不内置任何分析工具。下表是真实工作会用到的工具与安装命令；最后一列是“完全不装”时用标准库的替代做法。

| 工具 | 安装（Windows） | 安装（macOS/Linux） | 不装也能做 |
|---|---|---|---|
| jq | `winget install jqlang.jq` | `brew install jq` | `python -m json.tool` |
| lnav / mlr（可选） | `winget install tstack.lnav` / `winget install Miller.Miller` | `brew install lnav` | `python` 读 JSONL 自己排序 |
| base64 | `certutil -decode` | `base64 -d` | `base64.b64decode` |

装好之后按任务书的步骤自己跑；**判定**仍然由 `python range.py check l08`（或平台提交）完成。
