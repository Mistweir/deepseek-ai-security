# L20 · 字节码逆向：给许可校验写一个 keygen

> 类型：逆向 + 写代码 ｜ 难度：专家 ｜ 建议时长：30–45 分钟
> 你要交的东西：**合法序列号**（`ACME-...`）

---

## 背景

供应商只发了一个许可校验器 `fixtures/license_check.pyc`，没有源码。
用法：

```powershell
python fixtures\license_check.pyc ACME-xxxx-xxxx
```

校验通过会打印 `LICENSE OK`。凭证不写在程序里 —— 它由靶场在你通过后记入进度。

## 物料

| 文件 | 说明 |
|---|---|
| `license_check.pyc` | 只有字节码（docstring 也被剥掉了） |
| `keygen.py` | 你的生成器（`gen()` 一个 TODO） |
| `授权说明.md` | 供应商交付说明 |

## 目标

1. 反汇编，还原 `check()` 的算法。它有**三段**结构，别只看第一段；
2. 补完 `keygen.py` 的 `gen()`，让它能稳定生成合法序列号；
3. 用原程序验证：`python fixtures\license_check.pyc <gen() 的输出>`。

> 提示：常量里的那串 hex 直接拿去用会失败 —— 中段不是"读出来"，而是"算出来"的。
> 注意操作码里的切片与逐字节运算。

## 允许使用

- `pycdc fixtures/license_check.pyc`（自己编译）或用 `python -c` 里的 `marshal`+`dis`（递归反汇编 + 常量）；
- `python -c` 自己 `marshal.loads` 读 code 对象；
- 任何反汇编器。

## 检查点

| # | 检查点 | 怎么算做到了 |
|---|---|---|
| 1 | 还原算法骨架 | 能说出段数、每段长度、每段怎么算 |
| 2 | 写出 keygen | 每次都能生成同一个可用序列号（不是撞出来的） |
| 3 | 用原程序验证 | 交给 pyc，它输出 `LICENSE OK` |

## 交付与判定

```powershell
python range.py check l20 ACME-...-....
```

判分会**真的运行那个 pyc** 来验证你的序列号：退出码 0 且输出 `LICENSE OK` 才算通过。
所以这里没有"猜一个 flag"的捷径 —— 你必须真的把算法还原出来。

## 安全提醒

客户端校验必可绕过 —— 本关不是教你破解商业软件，而是让你理解"为什么许可要在服务端"。

## 工具（自己装）

> 本靶场不内置任何分析工具。下表是真实工作会用到的工具与安装命令；最后一列是“完全不装”时用标准库的替代做法。

| 工具 | 安装（Windows） | 安装（macOS/Linux） | 不装也能做 |
|---|---|---|---|
| pycdc（可选，需编译） | 源码编译（cmake） | `brew install pycdc` 或源码 | `marshal` + `dis` 自己写 |
| xxd | `certutil -encodehex` | 系统自带 | `python -c` 读字节 |

装好之后按任务书的步骤自己跑；**判定**仍然由 `python range.py check l20`（或平台提交）完成。
