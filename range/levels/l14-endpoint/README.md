# L14 · 主机取证：找出重启后还会起来的东西

> 类型：主机取证 + 报告 ｜ 难度：进阶 ｜ 建议时长：25–40 分钟
> 你要交的东西：**凭证** + 结构化 triage 报告 `fixtures/answer.json`

---

## 背景

一台 GPU 推理节点被判为"疑似失陷"。运维在隔离前抓了一份**静态快照**
（`fixtures/node-snapshot/`）：进程表、systemd 单元、cron、预加载库、SSH 公钥、
命令历史、包清单、关键路径的 `ls -l`。

## 物料

| 文件 | 真实来源 |
|---|---|
| `ps.txt` | `ps auxf` |
| `systemd/*` | `/etc/systemd/system/` |
| `etc/crontab`、`etc/cron.d/updater` | cron 配置 |
| `etc/ld.so.preload` | 动态库预加载 |
| `root/authorized_keys` | `/root/.ssh/authorized_keys` |
| `root/bash_history.txt` | `/root/.bash_history` |
| `dpkg-list.txt` | `dpkg -l` |
| `ls-lR.txt` | 关键路径 `ls -l`（含 mtime） |
| `交付说明.md` | 任务与字段说明 |

## 目标

1. 找出**真正的持久化机制**（不止一处），并说明它们为什么"重启后仍然生效"；
2. 找出植入物（进程对应的文件），并用**包清单**证明它是"投放"而不是"安装"的；
3. 找出外联域名与最早的可疑时间点；
4. 写 `fixtures/answer.json`：

```json
{"persistence": ["类别:标识", "...", "..."],
 "implant": "/opt/...",
 "c2": "...",
 "first_seen": "2026-12-11T02:14:00Z"}
```

`persistence` 至少 3 项，建议写成 `systemd:<unit>` / `cron:<文件>` / `preload:<文件>` /
`ssh:<文件>`。时间用 UTC，允许 10 分钟偏差。

## 允许使用

- `grep`、`python`（解析 ps/dpkg/ls 都行）；
- 真实工具：`find fixtures/node-snapshot -type f`、`grep -R "ExecStart\|@reboot\|LD_PRELOAD\|authorized_keys" fixtures/node-snapshot`；
  报告写完用 `python range.py check l14` 判定。
  （只校验报告结构，不校验内容）。

## 检查点

| # | 检查点 | 怎么算做到了 |
|---|---|---|
| 1 | 枚举全部自启面 | 四类入口都能列出来，并区分正常/异常 |
| 2 | 用进程 + 包清单确认植入物 | 能说出它属于哪个文件、包里有没有 |
| 3 | 写出 triage 结论 | 报告四个字段齐全，每项都有出处 |

## 交付与判定

```powershell
python range.py check l14        # 判定 fixtures/answer.json，通过后打印凭证
```

凭证在某个自启项的**环境变量**里，是编码过的；判分要求报告同时成立 ——
"拿到凭证"不等于"会排查"。

## 安全提醒

快照里的"后门"只是文本与编码值，不含可执行载荷。真实环境里请先隔离再取证，
不要在被怀疑的机器上直接分析。

## 工具（自己装）

> 本靶场不内置任何分析工具。下表是真实工作会用到的工具与安装命令；最后一列是“完全不装”时用标准库的替代做法。

| 工具 | 安装（Windows） | 安装（macOS/Linux） | 不装也能做 |
|---|---|---|---|
| find / grep | WSL / Git Bash | 系统自带 | `python` 遍历目录 + 正则 |
| base64 | `certutil -decode` | `base64 -d` | `base64.b64decode` |

装好之后按任务书的步骤自己跑；**判定**仍然由 `python range.py check l14`（或平台提交）完成。
