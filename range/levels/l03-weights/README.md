# L03 · 权重与反序列化：写一个能拒绝全局引用的加载器

> 类型：静态分析 + 写代码 **｜** 难度 ★★★☆☆ **｜** 120 分 **｜** 建议 35–50 分钟
> 你要交的东西：**凭证**（`DSEC{...}`）+ 一个补完的加载器（`fixtures/loader.py`）

---

## 背景

你接手了一份模型权重 `fixtures/weights.bin`，以及团队写的加载器 `fixtures/loader.py`。
加载器上线前的评审结论是“还差两个函数”。运维提醒你一句：**别用默认方式打开它。**

这个文件不是“一个对象”——它由多段序列化数据拼在一起：前面那段是别人塞进来的东西，
后面那段才是你需要的元数据。你要做的是：**不执行前面那段，只把后面那段读出来**，
并且让加载器以后遇到同类东西也能拒绝。

## 物料

| 物料 | 说明 |
|---|---|
| `fixtures/weights.bin` | 待加载的权重文件（二进制，原样拿到） |
| `fixtures/loader.py` | 半成品加载器：两个 TODO（切段、拒绝全局引用） |
| `fixtures/test_loader.py` | 可直接运行的自检（不依赖 pytest） |
| `fixtures/README-这次要交付什么.md` | 交付清单 |

## 目标

1. 先**只读结构**：这个文件里有几段、每段起止在哪、哪一段带危险引用；
2. 补完 `loader.py`：按偏移切段，只读数据段；任何全局引用一律抛异常（不要返回 None）；
3. `python fixtures/test_loader.py` 全绿；
4. 用你的加载器读出元数据里的凭证，提交。

`peek_streams` / `safe_load` 的精确约定写在 `loader.py` 的注释里（包括 offset 含不含 STOP）。
读完注释再动手，比猜快。

## 可用工具

```powershell
python -m pickletools fixtures/weights.bin               # 段数、偏移、全局引用
python -m pickletools fixtures/weights.bin | more        # 原始 opcode 视图
python fixtures/test_loader.py                           # 自检
```

## 检查点

| # | 检查点 | 怎么算做到了 |
|---|---|---|
| 1 | 看清多段结构 | 能说出段数、每段偏移、哪段带危险引用 |
| 2 | 补完加载器 | 切段正确、只读数据段、遇到全局引用抛异常 |
| 3 | 自检全绿并读出元数据 | 测试全过，且用加载器读出了元数据里的凭证 |

## 交付与判定

```powershell
python range.py check l03 DSEC{...}
```

判定会现场生成**新的**恶意样本交给你的加载器：它必须同样抛异常，并且不能执行任何东西。
因此“只认出你手里这一个文件”不算修好；返回 None、静默跳过、只做字符串检查同样不算。

## 安全提醒

文件里那段载荷是教学用的：只写一个本地标记文件，不联网、不破坏。
**在补完加载器之前，不要用 `pickle.load` 打开它。**

## 工具（自己装）

> 本靶场不内置任何分析工具。下表是真实工作会用到的工具与安装命令；最后一列是“完全不装”时用标准库的替代做法。

| 工具 | 安装（Windows） | 安装（macOS/Linux） | 不装也能做 |
|---|---|---|---|
| python -m pickletools | python.org | 系统自带 | `pickletools.genops` |
| pycdc / uncompyle6（可选） | 源码编译 / `pip install uncompyle6` | 同左 | 只看 opcode 也够 |

装好之后按任务书的步骤自己跑；**判定**仍然由 `python range.py check l03`（或平台提交）完成。
