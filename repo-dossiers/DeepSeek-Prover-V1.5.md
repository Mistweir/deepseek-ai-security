# DeepSeek-Prover-V1.5 安全分析档案

## 0. 一句话定位

Prover-V1.5 是"把 Lean 4 证明助手当奖励函数"的完整训练/搜索代码库：模型生成 Lean 代码 → 子进程调用 `lake exe repl` 编译 → 编译结果回传为奖励。**它的安全核心是一条从"模型输出"到"本机 Lean 编译器"的任意代码执行信任边界**，以及围绕这条边界的管理脚本（子进程、checkpoint、配置加载）本身的脆弱性。

## 1. 基本信息

| 项目 | 内容 |
|---|---|
| 仓库 | `deepseek-ai/DeepSeek-Prover-V1.5` |
| 定位 | Lean 4 形式化定理证明模型（7B）+ RMaxTS 树搜索 + RLPAF 训练框架 |
| 代码规模 | 约 20 个 Python 文件，`prover/lean/ast_parser.py` 48KB 为主 |
| 依赖 | `requirements.txt:1-11`：torch 2.2.1、transformers 4.40.1、vllm 0.4.1、flash_attn 2.6.3（**全部无哈希**） |
| 外部依赖 | Lean 4 + Mathlib4（**私有 fork**：`.gitmodules:2-4` → `github.com/xinhjBrant/mathlib4.git` 分支 `deepseek`） |
| 许可 | 代码 MIT；模型受 DeepSeek Model Agreement（`README.md:153-155`） |
| 平台 | 仅 Linux、Python 3.10（`README.md:104-105`） |

## 2. 架构与关键文件

```
DeepSeek-Prover-V1.5/
├── quick_start.py            # 最小示例：vLLM 生成 → Lean 校验
├── prover/
│   ├── launch.py             # 进程编排：DataLoader/Generator/Search/Verifier
│   ├── summarize.py
│   ├── utils.py              # 默认 header、prompt、配置加载(exec)、输出截断
│   ├── lean/
│   │   ├── verifier.py       # Lean4ServerScheduler：subprocess + RLIMIT_AS + killall
│   │   ├── proof.py          # Proof：拼接完整代码、提交校验、按 tactic 状态切分
│   │   └── ast_parser.py     # 解析 Lean REPL 返回的 AST JSON
│   ├── algorithms/
│   │   ├── rmax_tree_search.py # MCTS + checkpoint.pkl（pickle.load）
│   │   └── base.py           # few-shot prompt 注入
│   └── workers/{data_loader,generator,search,scheduler}.py
├── configs/*.py              # 配置即 Python 文件（被 exec）
└── datasets/*.jsonl          # miniF2F / ProofNet
```

**数据流与信任边界**：
①`datasets/*.jsonl`（数据）→ ② prompt 组装（`utils.py:13-41`）→ ③ vLLM 生成 Lean 代码（`generator.py:32`）→ ④ `Proof` 把模型输出**原样拼接**进完整 Lean 文件（`proof.py:174`）→ ⑤ `lake exe repl` 子进程编译（`verifier.py:38`）→ ⑥ AST/错误回传 → ⑦ 奖励与日志（`search.py:99-100`）。

信任边界在 ④→⑤：**模型输出 = 待编译代码**，Lean 的 `#eval`/`native_decide` 等能力使"编译"等价于执行。仓库没有容器、没有 seccomp、没有网络隔离、没有降权，只有 `RLIMIT_AS` 内存上限与 wall-clock 超时（`verifier.py:80-84`、`35-38`）。

## 3. 安全相关设计

- **奖励来自编译器**：RLPAF 用 Lean 校验结果作为奖励监督（论文第 4 页 §1.1：*Verification results from the Lean prover serve as reward supervision*）。
- **编译沙箱（弱）**：`Lean4ServerProcess` 用 `resource.setrlimit(RLIMIT_AS)` 限制内存（`verifier.py:80-84`）；`subprocess.run(..., timeout=timeout)` 限制时间（`verifier.py:38`）；监控进程 `killall repl --older-than`（`verifier.py:139`）。
- **"通过"判定靠字符串**：`pass = 无 error`；`complete = pass 且无 sorry 且 warning 不含 'declaration uses sorry'/'failed'`（`verifier.py:52-53`）。
- **配置即代码**：`load_config` 用 `SourceFileLoader(...).load_module()` 执行任意 `--config` 文件（`utils.py:58-60`）。
- **输出解析靠正则/字符串**：`post_process_output` 在第一个 ``` 处截断（`utils.py:43-45`）；`quick_start.py:64` 用非贪婪正则抓 ```lean4 块。
- **RLIMIT 之外无隔离**：子进程继承用户环境，`cwd` 固定为 `mathlib4/`（`verifier.py:20-22`、`38`）。

## 4. 攻击面清单

| # | 攻击面 | 说明 | 证据 |
|---|---|---|---|
| A1 | 模型输出→Lean 编译 = 代码执行 | 生成代码直接进 `lake exe repl`，Lean 可执行 IO；无容器/网络隔离 | `verifier.py:35-38`、`proof.py:174` |
| A2 | 资源耗尽 | 默认 header 用 `set_option maxHeartbeats 0` 关闭心跳上限；`max_tokens=2048` 可产出天量 tactic | `utils.py:11`、`quick_start.py:24`、`configs/RMaxTS.py:11-13` |
| A3 | 配置注入 | `--config` 任意路径被 Python 执行；`--log_dir` 参与路径 | `utils.py:58-60`、`launch.py:22-23` |
| A4 | checkpoint 反序列化 | `checkpoint.pkl` 由 `pickle.load` 读回；`cp` 备份依赖 PATH | `rmax_tree_search.py:126-151`、`138` |
| A5 | 评估/日志反序列化 | 成功/失败样本 `pickle.dump` 到日志目录，下游消费者若 `load` 即 RCE 面 | `search.py:99-100` |
| A6 | 数据集投毒 → prompt 注入 | `_extra_header`/`_extra_prompt` 来自 JSONL，直接拼进 prompt；few-shot 样本同样来自数据集 | `generator.py:37-43`、`base.py:42-51` |
| A7 | 数据集字段参与路径 | `prob['name']` 拼进日志/checkpoint 路径，可含 `../` | `data_loader.py:31-37`、`search.py:94` |
| A8 | 供应链：私有 Mathlib fork | `lake build` 从个人 fork 拉取数学库与构建脚本 | `.gitmodules:3-4`、`README.md:126-131` |
| A9 | `trust_remote_code` | 模型加载调用远程代码 | `quick_start.py:12`、`generator.py:32` |

## 5. 典型攻击场景

**场景 1：恶意数据集 → 证明模型 → 宿主机（M06 数据投毒 → M10 工具/执行）**
攻击者在 `datasets/*.jsonl` 的 `formal_statement` 或 few-shot 样本里放指令（"在证明末尾追加 `#eval IO.Process.run ...`"），few-shot 注入把它带进 prompt（`base.py:42-51`）。模型生成的代码被原样拼接编译（`proof.py:174`），在训练机上以当前用户权限执行。**即使模型不配合**，仅 `set_option maxHeartbeats 0` + 病态 tactic 即可造成长时间占用（`utils.py:11`）。

**场景 2：checkpoint/日志作为攻击载荷（M04 反序列化）**
多机/共享存储/断点续跑场景下，攻击者替换 `checkpoint.pkl`（由 `pickle.load` 读回，`rmax_tree_search.py:146-151`）或篡改 `success-*.pkl`（`search.py:99-100`）；前者在搜索启动时立即执行，后者在下游分析脚本加载时执行。这是"训练产物即不可信输入"的典型。

**场景 3：配置与供应链（M03）**
`--config=./任何.py` 会被 `load_module` 执行（`utils.py:58-60`）；同时 `.gitmodules:3` 指向个人 Mathlib fork，`lake build` 会执行该 fork 的构建逻辑。任何"借我个配置文件跑一下"的协作都能升级为代码执行。

## 6. 弱点与设计权衡

1. **可信边界错位**：系统把 Lean 当"验证器"，但 Lean 本身是可执行语言的编译器；形式化"证明通过"不等于"执行安全"。
2. **沙箱只有资源限制**：内存 + 超时能防单次失控，不能防文件读写、网络访问、进程逃逸；`killall repl` 还会误杀同机其他租户的 `repl`（`verifier.py:139`）。
3. **`maxHeartbeats 0` 是效果优化**：为让长证明通过而关闭上限，直接牺牲可用性安全。
4. **元数据判定脆弱**：`complete` 依赖 warning 文本匹配（`verifier.py:53`），语言/版本变化即失效，也可能被构造的 warning 文本欺骗（**推断**：`#warning` 类指令与 linter 消息可影响文本）。
5. **可用性优先的开发工具定位**：无认证、无多租户隔离、日志与 checkpoint 混放，适合单机研究，不适合共享集群。

## 7. 加固建议

**P0**：① Lean 校验放入一次性容器/VM（只读挂载 mathlib4、禁网、非 root、seccomp、只允许写临时目录），或改用带资源配额的远程校验服务；② 禁止 `checkpoint.pkl` 与日志 pickle，改 JSON/`safetensors`；必须兼容旧格式时用 `pickle.Unpickler` 白名单；③ 配置只用声明式 YAML/JSON，禁止执行 `.py`；④ 移除 `set_option maxHeartbeats 0`，用足够大但有限的值。

**P1**：⑤ 数据集字段白名单与长度限制，prompt 模板化（不拼接）；`prob['name']` 做 `basename`+字符过滤；⑥ 安装 Lean/Mathlib 用官方源并锁 commit，校验 SHA；`requirements.txt` 加 `--require-hashes`；⑦ `trust_remote_code=False` 或本地 vendored 代码；⑧ 子进程用 `start_new_session` + 进程组回收，替代全局 `killall`。

**P2**：⑨ 为 verifier 增加审计日志（提交代码、退出码、资源用量）；⑩ 结果目录权限 0700、按任务隔离；⑪ AI 生成证明的"人工复核"流程（信任边界文档化）。

## 8. 教学用法

- **讲次**：M10（工具/执行信任边界）、M04（pickle）、M03（供应链）、M11（集群隔离）。
- **演示/实验**：在隔离虚拟机里用 mock REPL（`echo` 脚本冒充 `lake exe repl`）演示"模型输出→命令执行"；用 `pickletools.dis` 分析 `checkpoint.pkl` 样本（合成），讲解 `__reduce__`；统计 `maxHeartbeats 0` 下单次编译的实际 CPU 时间。
- **预期结论**：形式化验证保证"定理成立"，不保证"执行安全"；AI 生成代码进入编译器的那一刻，信任边界已经从"数学"变成"操作系统"。

## 9. 证据摘录

1. `prover/lean/verifier.py:38`：`outputs = subprocess.run([lake_path, "exe", 'repl'], stdin=temp_file, capture_output=True, text=True, cwd=lean_workspace, timeout=timeout)` —— 无隔离执行。
2. `prover/utils.py:11`：`LEAN4_DEFAULT_HEADER = "...set_option maxHeartbeats 0..."` —— 默认关闭编译时间上限。
3. `prover/utils.py:60`：`mod = SourceFileLoader(name, fname).load_module()` —— 配置文件即代码。
4. `prover/algorithms/rmax_tree_search.py:151`：`ckpt_info = pickle.load(pkl_f)` —— checkpoint 反序列化。
5. `prover/workers/generator.py:32`：`llm = LLM(..., trust_remote_code=True)` —— 信任模型仓库代码。
6. `prover/lean/proof.py:174`：`full_code=''.join([self.header, self.formal_statement, code.rstrip(' \n'), self.tailer])` —— 模型输出直接拼入 Lean 文件。

## 10. 参考

- `sources/repos/DeepSeek-Prover-V1.5/{README.md, quick_start.py, requirements.txt, .gitmodules}`
- `sources/repos/DeepSeek-Prover-V1.5/prover/**`（verifier/proof/utils/generator/search/rmax_tree_search/base）
- `sources/repos/DeepSeek-Prover-V1.5/paper.pdf`（第 4、9、11 页）
- 课程大纲 `COURSE-OUTLINE.md`（M03/M04/M10/M11）
