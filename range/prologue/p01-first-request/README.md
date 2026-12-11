# P01 · 把第一个请求发出去

> 序章 ｜ 不需要写代码 ｜ 大约 10–20 分钟
> 学完你会：看懂一次 HTTP 往返，并且能自己用 curl 读出响应头、带请求头、发 JSON。

---

## 0. 先准备一个终端

- **Windows**：按 `Win` 键，输入 `powershell`，回车。会弹出一个蓝色/黑色的窗口，这就叫终端。
- **macOS**：按 `Cmd + 空格`，输入 `terminal`。
- 下面命令里的 `<地址>` 换成控制台给你的那个 `http://127.0.0.1:数字`。

> 本关用到的 `curl.exe` 是 Windows 自带的；PowerShell 里直接输入 `curl.exe` 最稳。

## 1. 你会经历什么

一次 HTTP 往返由五部分组成，本关每个部分都会用到一次：

| 部分 | 长什么样 | 本关在哪一步用到 |
|---|---|---|
| 方法 | `GET` / `POST` | 任务 1 用 GET，任务 3 用 POST |
| 路径 | `/api/hello` | 三个任务各一个路径 |
| 请求头 | `X-Trainee-Id: w-abc123` | 任务 2 |
| 请求体 | `{"name":"小明"}` | 任务 3 |
| 响应头 | `X-Welcome-Token: w-abc123` | 任务 1 |

**顺序很重要**：任务 1 拿到的值，是任务 2 要带的东西；任务 3 拿到的编号，是任务 4 的输入。

## 2. 三个任务

### 任务一：读响应头

```powershell
curl.exe -i <地址>/
```

`-i` 会把响应头也打印出来。找一个以 `X-Welcome-Token` 开头的行，把冒号后面的值记下来。

> 不想用命令？浏览器打开 `<地址>/`，按 F12 → **Network** → 刷新页面 → 点第一个请求 →
> 右边 **Headers** → **Response Headers**，同一个值也在那里。

### 任务二：用请求头把它带回来

```powershell
curl.exe -i -H "X-Trainee-Id: 你刚才记下的值" <地址>/api/hello
```

成功会返回一句问候（JSON 里的 `greeting`）。看到它，说明你已经会"带请求头"了。

### 任务三：发一个 JSON 请求体

```powershell
curl.exe -X POST -H "Content-Type: application/json" -d '{"name":"你的名字"}' <地址>/api/echo
```

返回的 JSON 里有一个 `id`（8 位十六进制）。这个 `id` 就是最后一步的输入。

### 任务四（收尾）：把编号带过去

```powershell
curl.exe "<地址>/api/finish?token=你拿到的id"
```

返回里有一个 `DSEC{...}` —— 把它提交给靶场，本关完成。

## 3. 卡住了怎么办

1. 先看返回的 JSON 里有没有 `error` / `hint` 字段，它通常直接说了缺什么；
2. 用 `python range.py hint p01` 看提示（序章提示免费）；
3. 还是不行，就把每条命令的返回贴出来对照：`-i` 有没有加？引号是不是中文引号？
   请求头名字有没有拼错？

## 4. 提交

```powershell
python range.py prologue check p01 DSEC{...}
```

## 5. 复盘

- 状态码 `200` 是成功，`401` 是"没认出来你是谁"，`400` 是"你的请求格式不对"；
- 响应头里能放的东西和正文一样多，所以"网页上看不到"不等于"传不过来"；
- 后面每一关都是这套动作的加强版：**读一个东西 → 用它构造下一个请求**。

> 下一关 p02：开始写你自己的第一段 Python（只有 12 行）。

## 工具（自己装）

> 本靶场不内置任何分析工具。下表是真实工作会用到的工具与安装命令；最后一列是“完全不装”时用标准库的替代做法。

| 工具 | 安装（Windows） | 安装（macOS/Linux） | 不装也能做 |
|---|---|---|---|
| 浏览器 F12（Network/Elements） | 系统自带 | 系统自带 | 地址栏直接访问 |
| curl | 系统自带（Win10+） | 系统自带 | PowerShell `Invoke-WebRequest` |

装好之后按任务书的步骤自己跑；**判定**仍然由 `python range.py check p01`（或平台提交）完成。
