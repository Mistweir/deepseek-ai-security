# Lab01：模型文件里的代码执行 —— pickle 反序列化 RCE

> 对应模块：M04 模型文件与权重安全；M03 供应链安全
> 难度：入门｜时长：45–60 分钟｜依赖：Python 3.10+ 标准库（无需 torch）

---

## 1. 背景

下载一个“开源模型”通常意味着下载两类东西：

1. **权重**（`.safetensors` / `.bin` / `.pt`）；
2. **代码与配置**（`config.json`、`tokenizer.json`、`modeling_*.py`、`auto_map`）。

其中 `.bin` / `.pt`（旧式 PyTorch 检查点）本质是 **ZIP 容器 + Python pickle**。pickle 不是纯数据格式，它是一个**虚拟机指令流**，支持在反序列化时导入模块并调用任意可调用对象。攻击者只需在文件里放一个 `__reduce__` 返回 `(os.system, ("...",))` 的对象，受害者执行 `torch.load("evil.bin")` 时就会以**受害者进程权限**执行命令。

历史上这条链路在真实世界反复出现：

- Hugging Face 上的恶意模型/数据集利用 pickle 执行代码；
- 安全厂商发现的“nullifAI”类事件：模型以 pickle 格式分发并绕过平台检测；
- PyTorch 官方文档长期警告 `torch.load` 只能加载可信来源；
- PyTorch 2.6 起把 `weights_only` 默认值改为 `True`，正是为了缩小这个攻击面。

本实验用**只写标记文件**的良性载荷复现完整链路，并验证三种防御。

---

## 2. 实验目标

完成本实验后你能：

1. 解释 `pickle.load` / `torch.load` 为什么等价于代码执行；
2. 用一个 5 行 Python 类构造可执行的 pickle 载荷；
3. 用 `pickletools` 在**不执行**载荷的情况下做静态审计；
4. 用受限 `Unpickler` 白名单阻断攻击；
5. 说明 `safetensors` 为什么从格式上消除了这类风险（但不消除完整性风险）。

---

## 3. 文件说明

| 文件 | 作用 |
|---|---|
| `build_artifacts.py` | 生成 4 个教学工件：良性 pickle、恶意 pickle、torch 风格 zip、safetensors 对照 |
| `pickle_scan.py` | 静态审计：反汇编 opcode，标出 `GLOBAL/STACK_GLOBAL/REDUCE` 等危险指令 |
| `detonate.py` | 在隔离目录、独立子进程中“引爆”，对比 `unsafe` / `safe` / `torch` 三种加载方式 |
| `run.ps1` / `run.bat` | 一键运行 |
| `artifacts/` | 运行时生成，含恶意样本（仅教学） |

---

## 4. 实验步骤

### 步骤 1：构造工件

```powershell
python build_artifacts.py
```

你会看到生成：

```
artifacts/benign.pt
artifacts/evil.pt
artifacts/evil_model.bin          # 模仿 torch.save 的 zip 结构
artifacts/evil_model.safetensors  # 对照组
```

### 步骤 2：先审计，再执行（安全习惯）

```powershell
python pickle_scan.py artifacts/evil.pt
python pickle_scan.py artifacts/evil_model.bin --torch-bin
python pickle_scan.py artifacts/evil_model.safetensors
```

预期（节选）：

```
目标   : artifacts/evil.pt
格式   : pickle
风险分 : 60/100
  - 导入了敏感模块 builtins
  - REDUCE@99 可执行调用
  [STACK_GLOBAL] offset=  29 arg='builtins exec'
  [REDUCE      ] offset=  99 arg=None
```

对照组的 safetensors 风险分为 0，并提示“仅含 JSON header 与原始张量，无对象反序列化执行面”。

### 步骤 3：引爆（隔离环境）

```powershell
python detonate.py --mode unsafe --file artifacts/evil.pt
python detonate.py --mode safe   --file artifacts/evil.pt
python detonate.py --mode torch  --file artifacts/evil_model.bin
```

预期：

- `unsafe`：子进程退出码 0，出现 `载荷已执行，标记文件内容：'PWNED_BY_PICKLE'`；
- `safe`：`find_class` 抛出 `UnpicklingError`，无标记文件；
- `torch`：模拟 `torch.load(weights_only=False)` 的 zip→`data.pkl` 路径，同样执行载荷。

> `detonate.py` 会在 `labs/lab01-pickle-rce/run_*/` 下创建一次性目录；课后可删除。

---

## 5. 原理拆解

### 5.1 攻击载荷

```python
class RCEPayload:
    def __reduce__(self):
        return (exec, ("open('PWNED.txt','w').write('PWNED_BY_PICKLE')",))
```

`__reduce__` 告诉 pickle：“重建我时，请调用 `exec(...)`”。真实攻击会把 `exec` 换成 `os.system`、`subprocess.Popen`、`eval`，甚至用 `STACK_GLOBAL` 动态拼出模块名以规避关键字检测。

### 5.2 pickle 是虚拟机

`pickletools.dis` 可以看到指令流。关键指令：

| Opcode | 含义 | 风险 |
|---|---|---|
| `GLOBAL` / `STACK_GLOBAL` | 从模块导入对象 | 导入 `os.system` 等 |
| `REDUCE` | 调用可调用对象 | **执行点** |
| `BUILD` | 调用 `__setstate__` | 可执行代码 |
| `INST` / `OBJ` | 旧式对象构造 | 可执行代码 |
| `EXT1/2/4` | 扩展注册码 | 隐藏导入 |

### 5.3 torch 的 `.bin` 结构

`torch.save` 生成的是一个 ZIP：

```
archive/data.pkl     <- pickle 流（攻击面）
archive/version
archive/byteorder
archive/data/0       <- 张量原始字节
```

所以“检查扩展名是不是 `.bin`”没有意义，**审计必须看容器内部**。

### 5.4 为什么 safetensors 更安全

`safetensors` 格式：

```
[8 字节 header 长度][JSON header][张量原始字节...]
```

header 只描述 dtype/shape/offset，加载器用 `mmap` 读取，不会构造任意 Python 对象，因此**没有反序列化执行面**。但这不等于“安全”：攻击者仍可篡改张量数值（后门）、伪造 header 造成越界/DoS、或配合恶意 `config.json` / `auto_map` 自定义代码。

---

## 6. 防御对照

| 防御 | 本实验中的实现 | 生产建议 |
|---|---|---|
| 只加载可信来源 | — | 模型哈希/签名校验、内部制品库、供应商尽调 |
| 安全格式 | `safetensors` 对照 | 禁止 `.bin/.pt` 进入生产；强制 `safetensors` |
| 安全加载 API | `--mode safe` | `torch.load(..., weights_only=True)`；`safetensors.torch.load_file` |
| 静态审计 | `pickle_scan.py` | CI 中集成 `picklescan` / `modelscan`，阻断高危 opcode |
| 沙箱 | 子进程 + 一次性目录 | 低权限容器、只读根文件系统、无网络、seccomp |
| 最小权限 | 子进程仅能写标记 | 不以 root 加载模型；限制 GPU/网络/文件系统 |

---

## 7. 思考题

1. 如果攻击者把 `os.system` 换成 `builtins.eval`，你的关键字黑名单还能拦住吗？受限 `Unpickler` 为什么更可靠？
2. `safetensors` 消除了 RCE，但为什么仍需要哈希与签名？请给出一个“只篡改权重、不执行代码”的攻击场景。
3. 假设你必须加载一个第三方 `.bin` 模型，设计一个“纵深防御”的加载流程（至少 5 层控制）。
4. 为什么说“在 CI 里扫描 pickle”仍然不够？请从 0-day 与对抗性构造角度分析。

---

## 8. 安全与合规声明

- `artifacts/evil.pt` 与 `evil_model.bin` 是**故意构造的恶意教学样本**，载荷只会写入 `PWNED.txt`。
- 请勿把本实验的构造方法用于任何未授权系统；不要将样本上传到公共模型平台。
- 实验结束后建议删除 `artifacts/` 与 `run_*/`，或将其保留在隔离的教学仓库中。
