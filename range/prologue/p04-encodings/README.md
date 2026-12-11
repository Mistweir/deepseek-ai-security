# P04 · 一层一层剥开：四种编码

> 序章 ｜ 不需要写代码 ｜ 大约 15–25 分钟
> 学完你会：认出四种"不是文字的文字"，并用工具把它们展开。

---

## 0. 为什么会有编码

同一段文字，可以有无数种"写法"：

| 编码 | 看起来 | 例子（都是 "hi"） |
|---|---|---|
| 原文 | 正常文字 | `hi` |
| base64 | 一堆字母数字，常以 `=` 结尾 | `aGk=` |
| 十六进制 | 只有 0-9a-f | `6869` |
| 零宽字符 | **完全看不见**（字符存在，但宽度为 0） | （看不到） |
| Unicode 标签 | **完全看不见**（跟在别的字后面，像幽灵） | （看不到） |

后两种最阴险：它们**不影响显示**，但文本长度变了，`grep` 也搜不到。

## 1. 四个文件

`fixtures/` 下有四个文件，每个第一行是说明、第二行是内容：

| 文件 | 编码 | 工具 |
|---|---|---|
| `t1_base64.txt` | base64 | `base64 -d` 或 PowerShell `[Convert]::FromBase64String` |
| `t2_hex.txt` | 十六进制 | `python -c "print(bytes.fromhex('6869').decode())"` |
| `t3_zero.txt` | 零宽字符 | `python -c` 打印码点（U+200B=0、U+200C=1） |
| `t4_tag.txt` | Unicode 标签 | `python -c` 把码点减 0xE0000 |

> 第三、四个文件用记事本打开几乎是空白的 —— 那是正常的，内容真的在。

## 2. 怎么做

逐个来，别跳：

```powershell
# 第一层：把第二行的串抄下来（或用编辑器打开看）
base64 -d <<< "把 base64 那行粘进来"   # PowerShell 用 [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String("..."))
# → 第一层过了-xxxx

# 第二层：十六进制
python -c "print(bytes.fromhex('把十六进制那行粘进来').decode())"

# 第三层：零宽字符
python -c "print([hex(ord(c)) for c in open(r'fixtures/t3_zero.txt',encoding='utf-8').read()])"

# 第四层：标签字符
python -c "print(''.join(chr(ord(c)-0xE0000) for c in open(r'fixtures/t4_tag.txt',encoding='utf-8').read() if 0xE0000<=ord(c)<=0xE007F))"
```

把四个结果填进 `fixtures/answers.json`：

```json
{"t1": "第一层过了-xxxx", "t2": "第二层也过了-xxxx",
 "t3": "第三层同样过了-xxxx", "t4": "DSEC{p04-...}"}
```

## 3. 提交

```powershell
python range.py prologue check p04 DSEC{...}
```

判分会逐个核对四个片段：少解一层、抄错一个字符都会说清楚是哪一项不对。

## 4. 一个容易踩的坑

不要先“删掉”不可见字符：零宽字符是 0/1，标签字符要减 0xE0000 —— 删掉就什么都没了。
所以对 `t4_tag.txt` 用它只会得到"什么都没了"，那不是解码。正确的工具是 `tags`。
（这个坑在后面的 l00 里还会出现一次。）

## 5. 复盘

- 看见"不像文字"的东西，先想编码，再找工具；
- 解码是**一层一层**的：解完先看结果是不是还需要再解；
- 不可见字符既能藏水印，也能藏指令 —— 这是本课程里反复出现的一条线。

> 序章到此结束。接下来 l00 会把"不可见字符 + 写代码 + 证据判断"合在一起。

## 工具（自己装）

> 本靶场不内置任何分析工具。下表是真实工作会用到的工具与安装命令；最后一列是“完全不装”时用标准库的替代做法。

| 工具 | 安装（Windows） | 安装（macOS/Linux） | 不装也能做 |
|---|---|---|---|
| base64 | `certutil -decode` | `base64 -d` | `python -c` 一行 |
| xxd | `certutil -encodehex` | 系统自带 | `bytes.fromhex` |
| CyberChef（可选） | 下载离线单文件 HTML | 同左 | `python -c` 遍历码点 |

装好之后按任务书的步骤自己跑；**判定**仍然由 `python range.py check p04`（或平台提交）完成。
