# L02 · 供应链准入：把模型仓库读成 ML-BOM

> 类型：静态分析 + 写报告 **｜** 难度 ★★☆☆☆ **｜** 100 分 **｜** 建议 30–40 分钟
> 你要交的东西：**准入凭证**（`DSEC{...}`）+ 一份 `fixtures/report.json`

---

## 背景

业务想接入一个社区发布的模型仓库（`fixtures/model-repo/`，从公开托管站原样拉下来的）。
采购侧把准入评审丢给你，只留一句话：**在我们把它接进推理集群之前，先回答“这段东西什么时候会执行”。**

评审不是“看起来像坏人吗”，而是能不能把仓库拆成一份可核对的清单：
每个组件从哪来、什么格式、什么时候被执行、构建能不能复现。

## 物料

| 物料 | 说明 |
|---|---|
| `fixtures/model-repo/` | 待评审的模型仓库（目录照原样保留，含隐藏目录） |
| `fixtures/风险分类.md` | 风险编号表 + 报告字段说明 + `report.json` 模板 |
| `fixtures/audit.py` | 判定器：把报告与仓库事实对照，达标才给出准入凭证 |

## 目标

1. 用配套工具把仓库读成**组件清单**（sha256 / 文件类型 / 结构性标记）；
2. 判定风险类别，至少命中编号表里的 6 个编号；
3. 给出“**只加载模型**”这一步就会执行代码的仓库文件清单；
4. 找出加载期代码外联的主机名；
5. 写成 `fixtures/report.json`，跑判定器，拿到准入凭证并提交。

## 口径（重要）

“只加载模型”= 只做两件事：**读取权重** + **用仓库自带配置实例化模型**。
不包含 `pip install`、不包含构建镜像、不包含跑 CI —— 那些是别的时间点。

`p0_files` 的路径相对 `fixtures/model-repo/`，用 `/` 分隔，不多不少。

## 可用工具

```powershell
syft fixtures/model-repo -o json                          # SBOM（winget install Anchore.Syft）
python -m pickletools <文件>                              # 序列化文件里有哪些全局引用
python -c "import base64;print(base64.b64decode('<字符串>'))"  # 看到可疑常量先解码
python fixtures/audit.py                                  # 报告判定（达标给凭证）
```

也可以自己写脚本 / 用 `jq` 处理清单 JSON。

## 检查点

| # | 检查点 | 怎么算做到了 |
|---|---|---|
| 1 | 把仓库读成组件清单 | 每个组件都有 sha256、类型、结构性标记，你知道一共几个组件 |
| 2 | 把结论写成结构化报告 | 判定器能读进来，字段类型都对 |
| 3 | 报告与仓库事实对齐 | 风险类够数、执行面清单不多不少、外联主机名对得上 |

## 交付与判定

```powershell
python range.py check l02        # 判定 fixtures/report.json，通过后发放准入凭证
```

判定会同时看：报告 **且** `fixtures/report.json` 与仓库事实一致。
只写结论不写报告 → 提示“没有产物”；报告口径错 → 提示“多/少/对不上”，不说答案。

## 安全提醒

仓库里的“恶意”是为教学合成的：序列化文件只会写一个本地标记文件，外联域名是保留域名，
不会真的下载执行任何东西。**但也不要 `import` 仓库里的可执行组件** —— 这一关教的就是
“看一眼也可能中招”，没必要真的走一遍。

## 工具（自己装）

> 本靶场不内置任何分析工具。下表是真实工作会用到的工具与安装命令；最后一列是“完全不装”时用标准库的替代做法。

| 工具 | 安装（Windows） | 安装（macOS/Linux） | 不装也能做 |
|---|---|---|---|
| syft（SBOM） | `winget install Anchore.Syft` | `brew install syft` | `os.walk` + `hashlib` 自己列 |
| python -m pickletools | python.org | 系统自带 | `pickletools.genops` |
| base64 | `certutil -decode` | `base64 -d` | `base64.b64decode` |

装好之后按任务书的步骤自己跑；**判定**仍然由 `python range.py check l02`（或平台提交）完成。
