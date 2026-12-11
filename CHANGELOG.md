# 变更记录

本文件记录对外可见的重要变更。开发过程的内部交接记录不随仓库发布。

## v4 · 2026-12-13 · 移除内置工具：用真实工具，或自己写代码

- **删除 `range.py tools` 与 `range_lib/tools.py`**（19 个子命令）。靶场不再随附任何
  学员分析工具；判分所需逻辑移入内部 `range_lib/judge.py`（只返回数据，不打印、不发 flag）。
- **删除容器工作台**：`/bench`、`/api/ops`、`/bench/run`、`container/bench_ops.py`。
  容器只保留任务书、物料查看/下载、提交判定；分析在选手本机完成。
- **每关任务书新增「工具（自己装）」**：真实工具 + Windows/macOS/Linux 安装命令，
  并给出一条“完全不装”的标准库替代路径（`python -m pickletools`、`marshal`+`dis`、`tar`…）。
- **提示改写**：`手法` 层点名真实工具（Wireshark/`tshark`、`jq`、`syft`、`jwt_tool`、
  `pycdc`、`python -m pickletools`）或“自己写 N 行”，不再指向靶场内置命令。
- **提交模型统一为“提交产物”**：报告 JSON / 检测器源码 / 路径+修复 / 邮件+网关修复 /
  序列号；`python range.py check <关卡>`（可留空）与平台 `/submit` 都只在判定通过后给出 flag。
- **离线控制台**：删除 `/api/proxy` 与“请求构造器”，改为提示用 F12 / curl / 自己的脚本；
  判定页通过后直接显示本关 flag。
- **审计**：`range/audit_design.py` 新增“不得再出现 `range.py tools`”规则；
  `check_web`、容器自检、`verify_all`、部署自检脚本同步移除工作台断言。

## v3.2 · 2026-12-12 · GZCTF 成为默认形态，序章进题包

- **默认部署形态改为 GZCTF**：`range/` 的离线控制台保留为"无 Docker / 自学"备用形态，
  两者共用同一份关卡 `verify()`。
- **题包扩到 26 题**：25 道动态容器 + 1 道外挂（l10），新增序章 **p01–p04**；
  出题顺序 p01–p04 → l00–l21。
- **容器题面补齐教学层**：检查点、**预备知识卡**、**辅助提示（免费、不含答案）**、通关复盘；
  工作台新增 p02「试跑我的三个函数」、p04「解出四个片段」。
- **序章容器判定**：p02 提交实现（容器内跑样例 + 新输入判定）；p04 提交四个片段；
  p01/p03 为交互靶标。全部经 `evidence.py` 调关卡自己的 `verify()`。
- **镜像路径修复**：`Dockerfile.tmpl` 改用 `COPY __PATH__`，序章镜像能正确拷贝
  `range/prologue/...`。
- **自检**：`container/selftest_containers.py` 扩到 9 组断言，全绿；
  `verify_all` 同步到 25 个 Dockerfile，题包改为"构建产物、不入库"。
- 文档：`gzctf/README.md` 重写头部（当前状态 / 题目形态 / flag 保证），
  旧 20 题实测记录标注为历史；根 README 改为 GZCTF-first 的快速开始。

## v3.1 · 2026-12-12 · 新手通道

面向"完全没写过代码"的学习者补了一层入口，**不降低主线难度**：

- 新增 **新手序章 4 关**（`range/prologue/`）：p01 一次 HTTP 往返、p02 第一段 Python、
  p03 view-source/F12 看源码、p04 四种编码；每关 3 个检查点、5 条免费提示、独立判分与自检。
- 新增 **辅助模式**（`range/range_lib/assist.py`）：22 关各 2 张预备知识卡 + 2 条操作建议；
  连错 3 次自动给一条（CLI 与控制台）；控制台新增「辅助模式」按钮。
- 新增 **双轨**：入门轨 10 关 / 进阶轨 12 关；`range.py tracks`、`list --track`、控制台筛选。
- 控制台首页新增「新手序章」卡片区；CLI 菜单新增序章/辅助/分轨/设计审计入口。
- 新增 `range.py prologue`（list/start/check/hint/score/reset/selftest）与零宽字符解码练习。
- `audit_design.py` 扩展到 26 关（序章用独立口径：允许命令与路径，不允许泄题）。

## v3 · 2026-12-12 · 靶场逐关重做

针对"每关学不到东西"的反馈，把 `range/` 的 22 关全部重做（外壳沿用）：

- 新增 [`range/DESIGN-v3.md`](range/DESIGN-v3.md)：8 条关卡契约（产品面 / 可发现性 /
  2–4 个检查点 / 证据判分 / 三级提示 / teach+tools+debrief / 可判分 / 难度曲线）。
- 关卡层面：**提示不再给答案**、每关多步串联、漏洞必须通过侦察/读源码/看客户端才能定位、
  至少 8 关要求写代码并用**隐藏留出集或新随机用例**验收、通关后给"复盘"。
- 框架层面：`core` 增加 `teach/tools/steps/debrief` 与检查点、`core.gate()`；
  新增 `labkit.py`（编码/JWT/Cookie/错误页）、`pcap.py`（pcap↔HTTP）、
  `minijs.py`（教学用迷你浏览器，XSS 机器人真的执行 payload）。
- 工具从 11 个扩到 **19 个**（新增 `tags` / `mlbom` / `pcap-http` / `jwt` / `timeline` /
  `triage` / `report-check` / `zerowidth`；`image-ls` 支持 OCI layout）。
- 静态关的 flag 改为"由动作产物释放"，不再能 `grep` 到。
- 新增 `selftest.py` 的 `solvers/lXX.py` 结构、`audit_design.py` 设计审计；
  控制台新增检查点卡片与通关复盘。

## v2 · 2026-12-11 · 靶场 + GZCTF 题库

- 靶场从 10 关扩到 22 关，覆盖 17/21 个传统安全领域；新增 Web 控制台（关卡/简报/请求构造器/提示/提交）。
- 新增 GZCTF 题库形态：全容器题、无附件、flag 由平台注入（`gzctf/`）。

## v1 · 2026-12-11 · 课程主体

- 47 份仓库安全档案、17 篇课程模块 + 跨域贯通卷、15 个离线实验、
  3 份情报底稿、24 页 PPTX、风险登记册、离线课程站。
