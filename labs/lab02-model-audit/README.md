# Lab02：模型文件与仓库静态审计

> 对应模块：M04 模型文件与权重安全；M03 供应链安全
> 难度：进阶｜时长：60–90 分钟｜依赖：Python 3.10+ 标准库

---

## 1. 背景

拿到一个模型仓库时，安全工程师需要在不加载、不执行任何代码的前提下回答：

1. 权重是什么格式？是否含 pickle 执行面？
2. `safetensors` 的 header 是否自洽？是否存在越界读、隐藏数据、重复 key？
3. `config.json` 是否会触发自定义代码（`auto_map` / `trust_remote_code`）？
4. `tokenizer.json` 里是否藏有零宽字符、Unicode Tag（ASCII smuggling）或可疑 Jinja 模板？
5. 仓库里有没有“加载即执行”的 `.py`？

本实验提供一个可复现的审计器，并给出三组夹具：干净、高风险、被篡改。

---

## 2. 实验目标

- 理解 `safetensors` 的二进制结构（8 字节长度 + JSON header + 原始张量）；
- 能手工判断 header 越界/重叠/尾随数据；
- 能用 opcode 级扫描识别 pickle 执行面；
- 能解释 `auto_map` 为什么等价于“加载即执行”；
- 能用 Unicode 类别识别不可见字符注入；
- 输出可交给 CI 的 JSON 报告与文件哈希清单。

---

## 3. 步骤

```powershell
python make_fixtures.py

python audit.py fixtures/clean-model
python audit.py fixtures/risky-model
python audit.py fixtures/tampered-model
python audit.py fixtures/risky-model --json
python audit.py fixtures/risky-model --md report-risky.md
```

预期分数（参考）：

| 夹具 | 分数 | 结论 | 关键发现 |
|---|---:|---|---|
| `clean-model` | 6 | 通过 | 仅治理项（缺 LICENSE、Jinja 模板提示） |
| `risky-model` | 100 | 高危 | pickle `REDUCE`、`auto_map`、`trust_remote_code`、`chat_template` 属性链、零宽字符 |
| `tampered-model` | 71 | 高危 | safetensors offset 越界、重复 key |

> `risky-model` 中的 `pytorch_model.bin` 是一个**不会被执行**的静态样本；审计器只做 opcode 解析。

---

## 4. 审计器做了什么

### 4.1 safetensors

```
[8 字节 little-endian header 长度][JSON header][张量数据区]
```

检查：

- header 长度是否为 0 或超过文件长度（`ST_HEADER_OOB`）；
- header 是否超过 100MB（`ST_HEADER_HUGE`，内存 DoS）；
- 每个张量的 `dtype` 是否在白名单、`shape` 是否非负整数；
- `data_offsets` 是否单调、是否越界（`ST_OFFSET_OOB`）、是否重叠（`ST_OVERLAP`）；
- 数据区尾部是否有未被引用的字节（`ST_TRAILING`，可能隐藏数据）；
- header 是否有重复 key（`ST_DUP_KEY`）。

### 4.2 pickle / torch zip

对 `archive/data.pkl` 做 `pickletools.genops`，统计：

- `GLOBAL` / `STACK_GLOBAL`：动态导入；
- `REDUCE` / `BUILD` / `INST` / `OBJ`：可执行调用；
- `EXT1/2/4`：扩展注册码。

命中 `REDUCE` 等即判 `critical`，因为反序列化就会执行。

### 4.3 config / tokenizer / 自定义代码

- `auto_map`：transformers 会从仓库导入并执行 `modeling_*.py`；
- `trust_remote_code=True`：同上；
- `chat_template` 含 `__class__`/`__subclasses__`：模板注入/沙箱逃逸探测；
- 字符串中的 Unicode `Cf` 类字符、U+E0000–E007F Tag 字符：不可见注入；
- `.py` 中的 `os.system`、`eval/exec`、`base64.b64decode`、`curl|sh`。

### 4.4 治理与哈希

- 是否缺 LICENSE、模型卡、来源证明；
- 为每个文件计算 SHA256，作为后续签名/比对基线。

---

## 5. 思考题

1. 为什么 `safetensors` 的 `ST_OFFSET_OOB` 可能导致进程崩溃或信息泄露？试从 mmap 读取角度解释。
2. `ST_TRAILING` 的“尾部隐藏数据”能用来做什么？如何检测/清除？
3. 如果模型仓库没有 `config.json` 的 `auto_map`，是否就不存在“加载即执行”？还有哪些入口？
4. 如何把这个审计器接入 CI/CD，并定义“阻断/告警”阈值？
5. 设计一个“模型准入”流程：哈希 → 格式 → 行为 → 红队 → 签名，每一步的失败策略是什么？

---

## 6. 局限

- 正则/结构检查是**启发式**的，不能证明模型安全；
- 无法检测“权重本身被植入后门”（需要行为评测/触发器逆向）；
- 对加密/混淆的 pickle 可能漏报；
- 真实生产应结合 `picklescan`、`modelscan`、`safetensors` 官方校验、签名与沙箱。
