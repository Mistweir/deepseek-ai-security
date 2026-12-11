# P02 · 第一段 Python：三个小函数

> 序章 ｜ 不需要编程基础 ｜ 大约 20–30 分钟
> 学完你会：写一个能跑的小脚本，并且知道改一行就跑一次。

---

## 0. 10 分钟 Python（够用版）

一段 Python 长这样，从上往下执行：

```python
import base64                 # 引入一个工具库

name = "小明"                  # 变量：等号右边算出来，存到左边
count = 3
text = name + "会写 Python"    # 字符串用 + 拼接

def hello(who):               # def 定义一个函数；括号里是参数
    return "你好，" + who      # return 把结果交回去

print(hello("世界"))           # print 打印到屏幕
```

你需要知道的就这些：

| 想做的事 | 写法 |
|---|---|
| 看一个值长什么样 | `print(x)`；`print(repr(x))` 能看见引号和隐藏字符 |
| 字符串 → 字节 | `s.encode()` |
| 字节 → 字符串 | `b.decode()` |
| base64 解码 | `base64.b64decode(s)` → 字节 → `.decode()` |
| 十六进制 → 字节 | `bytes.fromhex(s)` |
| 读文件 | `open(路径, encoding="utf-8").read()` |
| 按行切开 | `.splitlines()` |
| 取第二行 | `lines[1]`（**下标从 0 开始**） |
| 跑脚本 | `python 文件名.py` |

> 报错不要慌：终端最后一行通常直接说错在哪（`IndentationError` = 缩进不对，
> `NameError` = 变量名拼错，`TypeError` = 类型不对）。改一处、存一次、跑一次。

## 1. 你要做什么

打开 `fixtures/lesson.py`（用 VS Code 或任何编辑器），里面有**三个 TODO**：

| 函数 | 要求 | 提示 |
|---|---|---|
| `decode_b64(s)` | 返回解码后的文本 | `base64.b64decode(s).decode()` |
| `hex_to_text(s)` | 返回十六进制对应的文本 | `bytes.fromhex(s).decode()` |
| `second_line(path)` | 返回文件第二行（不含换行） | `open(...).read().splitlines()[1]` |

把 `raise NotImplementedError(...)` 那一行**删掉/替换**成你的 `return ...`。

## 2. 运行自检

```powershell
python fixtures\lesson.py
```

它会逐行打印 `PASS` / `FAIL`：

```
FAIL  T1 decode_b64 -> NotImplementedError: 补完 decode_b64
FAIL  T2 hex_to_text -> NotImplementedError: 补完 hex_to_text
FAIL  T3 second_line -> NotImplementedError: 补完 second_line

还有 3 个没通过。改一处、存一次、跑一次。
```

三个都 `PASS` 后，它会打印一个编号：

```
PASS  T1 decode_b64 -> '你好，这是 base64'
PASS  T2 hex_to_text -> '你好，这是 hex'
PASS  T3 second_line -> '第二行'

编号：DSEC{p02-...}
```

## 3. 提交

```powershell
python range.py prologue check p02 DSEC{...}
```

判分不会只看这三个固定样例：它会用**新的字符串和新文件**再调用一次你的三个函数。
所以要让逻辑成立，而不是把答案背下来。

## 4. 卡住了怎么办

1. `python range.py prologue hint p02`（序章提示免费，共 5 条）；
2. 先把 `raise NotImplementedError(...)` 改成 `return ""`，跑一次看报错消失、变成 FAIL —— 这说明你改对位置了；
3. 再慢慢填真正的逻辑。

## 5. 复盘

- 你现在会的就是后面所有关卡的"最小工作单元"：**读数据 → 解码 → 返回结果**；
- 三个习惯值得从第一天就养成：写 `encoding="utf-8"`、用 `repr()` 看真实内容、
  一次只改一处。

> 下一关 p03：换战场，不写代码，用浏览器把网页"看穿"。

## 工具（自己装）

> 本靶场不内置任何分析工具。下表是真实工作会用到的工具与安装命令；最后一列是“完全不装”时用标准库的替代做法。

| 工具 | 安装（Windows） | 安装（macOS/Linux） | 不装也能做 |
|---|---|---|---|
| Python 3 | python.org 安装包 | 系统自带/brew | 本来就是写代码 |
| 编辑器（VS Code 等） | `winget install Microsoft.VisualStudioCode` | `brew install --cask visual-studio-code` | 记事本也能写 |

装好之后按任务书的步骤自己跑；**判定**仍然由 `python range.py check p02`（或平台提交）完成。
