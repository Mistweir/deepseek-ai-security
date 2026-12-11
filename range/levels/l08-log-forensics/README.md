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
python range.py tools timeline fixtures/logs                      # 合并 + UTC 归一 + 排序
python range.py tools timeline fixtures/logs --grep tr-           # 按关联标识过滤
python range.py tools b64 '<载荷>'                                # 解码
python range.py tools report-check l08 fixtures/report.json       # 只校验报告结构
```

## 检查点

| # | 检查点 | 怎么算做到了 |
|---|---|---|
| 1 | 定位异常 trace | 能说出它为什么异常，而不是“时间最晚”或“看起来像” |
| 2 | 还原请求链 | 注入 → 检索 → 生成 → 出站，且区分允许/阻断 |
| 3 | 交出可复核报告 | 四项都能在日志里指出出处，时间已归一成 UTC |

## 交付与判定

```powershell
python range.py check l08 DSEC{l08-...}
```

判定会同时检查：flag 正确 **且** 报告四项全对（时间必须是正确 UTC 秒级，钟差不算理由）。

## 安全提醒

本关日志全部为合成数据；域名使用保留示例域，不存在真实主机。
