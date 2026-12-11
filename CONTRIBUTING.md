# 贡献指南

感谢你愿意改进这套课程材料。它包含三类内容，改动方式不同。

## 1. 课程文档 / 仓库档案（`docs/`、`repo-dossiers/`）

- 事实优先：结论应能落到 `仓库/路径:行号` 或带来源链接的外部情报；
- 区分「已证实 / 厂商声明 / 研究结论 / 待核实」，不要把自己推演写成事实；
- 行号锚定在 `meta/download_manifest.md` 记录的 commit 快照上，升级后可能漂移，以代码内容为准。

## 2. 实验（`labs/`）

每个实验必须满足：

1. 只用 Python 标准库（`lab10` 之外的 numpy 可接受，需在 README 注明）；
2. `run.ps1` / `run.bat` 可一键跑通，`expected-output.txt` 是**真实运行输出**；
3. 攻击样例只写标记文件或本地回显，不含破坏性载荷；
4. 改完自己跑一遍，并把 `expected-output.txt` 更新成新的真实输出。

## 3. 靶场（`range/`）

改动关卡前**先读** [`range/DESIGN-v3.md`](range/DESIGN-v3.md)（8 条关卡契约）与
[`range/prologue/README.md`](range/prologue/README.md)（新手序章口径）。硬规则：

| 规则 | 说明 |
|---|---|
| 提示分级 | 主线恰好 3 条，前缀 `看点：` / `手法：` / `确认：`；不得出现端点、参数、文件名、字段名、flag |
| 检查点 | 主线 2–4 个，判分同时校验证据（`ctx.mark` / 产物），不允许"答案对但链路没走" |
| flag 来源 | 静态关的 flag 必须由动作产物释放，不能明文躺在 `fixtures/` 里能 `grep` 到 |
| 辅助层 | 每关在 `range_lib/assist.py` 里补 2 张预备知识卡 + 2 条操作建议（仍不含答案） |
| 自检 | 每关必须 `python selftest.py lXX` 通过；新增/修改后跑 `python audit_design.py` |

新增关卡的提交流程：

```powershell
cd range
python selftest.py l23            # 你的新关必须 PASS
python audit_design.py            # 契约 / 提示不泄题 / 物料无明文 flag
python check_web.py               # 控制台端到端（可选，但建议）
python ../meta/verify_all.py      # 交付一致性（会校验数量，记得同步更新口径）
```

新增序章关卡（p05…）需要同时更新：`range_lib/prologue.py` 的说明、`prologue/README.md`、
`meta/verify_all.py` 的数量检查。

## 4. 提交前自检

```powershell
python meta/check_repo.py
```

它会检查：不该入库的大目录/生成物、绝对路径、疑似真实 flag、超大文件、Markdown 链接有效性。

## 5. 不要提交的东西

- `range/state.json`、`range/.secret`、`range/levels/*/fixtures/`、`range/.run/`（本地进度与物料）；
- `sources/repos/`、`sources/_zips/`（第三方源码，见 `sources/README.md`）；
- `gzctf/_deps/`、`gzctf/_src/`、`gzctf/_build/`（.NET/PostgreSQL 构建产物）；
- `PROGRESS.md`（内部交接记录）。

这些均已在 `.gitignore` 中排除。

## 6. 行为准则

本仓库内容用于**授权环境下的安全教学**。提交的攻击技术必须是：
可离线复现、只针对合成目标、不包含真实凭据、不针对任何真实系统。
