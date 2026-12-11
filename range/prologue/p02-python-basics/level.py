"""P02 · 第一段 Python：读文件、解码、算一个值。

不要求任何编程基础：任务书里有一页"10 分钟 Python"，三处 TODO 各写 1–2 行。
判分不看你能不能背语法，而是用**新的输入**调用你写的函数，确认它真的工作。
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

META = {
    "id": "p02",
    "domain": "序章 · 编程入门",
    "title": "第一段 Python：三个小函数",
    "module": "序章",
    "lab": "P02",
    "difficulty": 1,
    "eta": "20–30 分钟",
    "points": 10,
    "kind": "static",
    "summary": "补完一个 12 行的脚本：base64 解码、十六进制还原、读文件第二行。",
    "objective": "把 fixtures/lesson.py 里的三个 TODO 换成代码，让它自检通过并打印编号。",
    "teach": "会写最小可用的 Python：变量、字符串、函数、import、读写文件，以及“改一行就运行看看”的循环。",
    "skills": ["Python 语法最小集", "字符串与编码", "读写文件", "调试习惯"],
    "tools": ["任意编辑器（VS Code / 记事本）", "python fixtures/lesson.py", "python -c"],
    "steps": [
        {"id": "cp1", "name": "补完 decode_b64", "done": "自检第 1 行变成 PASS"},
        {"id": "cp2", "name": "补完 hex_to_text", "done": "自检第 2 行变成 PASS"},
        {"id": "cp3", "name": "补完 second_line，整体跑通", "done": "脚本打印出编号，并且判分用新输入调用也全部正确"},
    ],
    "hints": [
        "看点：三个函数各有一个 docstring 说明“输入什么、返回什么”；先看懂它，再动笔。",
        "手法：`base64.b64decode(s).decode()`；十六进制用 `bytes.fromhex(s).decode()`；读文件用 "
        "`open(path, encoding=\"utf-8\").read().splitlines()`。",
        "手法：改完保存，在终端里 `python fixtures/lesson.py` 看哪一行还是 FAIL；代码报错时"
        "先读最后一行（它通常直接说了错在哪）。",
        "确认：三个函数都返回 `str`（不是 bytes）；第二行要去掉行尾换行。",
        "确认：自检打印“编号”就说明通过了；如果判分仍不通过，说明你只满足了固定样例，"
        "换个输入就错了。",
    ],
    "debrief": {
        "took": "（1）先读函数签名与 docstring，明确输入输出；（2）一次只改一个函数，改完就跑；"
                "（3）报错信息从最后一行读起；（4）让代码对“没见过的输入”也成立。",
        "real": "安全工程里 80% 的脚本都是这三件事：读数据、解码、比对/输出。"
                "后面 l12 的 recover()、l03 的加载器、l15 的检测器都是这个形状的长大版。",
        "fix": "（序章没有漏洞）养成两个习惯：`open(..., encoding=\"utf-8\")` 永远写编码；"
               "解码失败时先 `print(repr(值))` 看真实内容。",
        "next": "p03 换个战场：不写代码，用浏览器把网页“看穿”。",
    },
}

LESSON_SRC = '''#!/usr/bin/env python3
"""第一段 Python：把三个 TODO 换成代码，然后运行本文件。

运行：  python fixtures/lesson.py
要求：  三个函数都返回 str；自检全 PASS 后会打印一个编号。
"""
import base64
import os
import sys

# 让脚本能 import 到靶场的库（这样它才能打印出本关编号）
_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(_HERE))))


def decode_b64(s: str) -> str:
    """把 base64 字符串解码成普通文本。

    例：decode_b64("aGVsbG8=") -> "hello"
    """
    # TODO(1)：用 base64.b64decode 解码，再用 .decode() 变成文本
    raise NotImplementedError("补完 decode_b64")


def hex_to_text(s: str) -> str:
    """把十六进制字符串还原成文本。

    例：hex_to_text("68656c6c6f") -> "hello"
    """
    # TODO(2)：bytes.fromhex(s) 得到字节，再 .decode() 变成文本
    raise NotImplementedError("补完 hex_to_text")


def second_line(path: str) -> str:
    """读出文本文件的第二行（去掉行尾换行）。

    例：文件内容是 "第一行\\\\n第二行\\\\n" 时，返回 "第二行"
    """
    # TODO(3)：读文件 → 按行切开 → 取第 2 行（下标是 1）→ 去掉换行
    raise NotImplementedError("补完 second_line")


SAMPLE = {
    "b64": "5L2g5aW977yM6L+Z5pivIGJhc2U2NA==",
    "hex": "e4bda0e5a5bdefbc8ce8bf99e698af20686578",
    "file": "第一行\\n第二行\\n第三行\\n",
}


def main() -> int:
    ok = 0
    try:
        got = decode_b64(SAMPLE["b64"])
        good = got == "你好，这是 base64"
        print(("PASS" if good else "FAIL") + f"  T1 decode_b64 -> {got!r}")
        ok += good
    except Exception as exc:  # noqa: BLE001
        print(f"FAIL  T1 decode_b64 -> {type(exc).__name__}: {exc}")

    try:
        got = hex_to_text(SAMPLE["hex"])
        good = got == "你好，这是 hex"
        print(("PASS" if good else "FAIL") + f"  T2 hex_to_text -> {got!r}")
        ok += good
    except Exception as exc:  # noqa: BLE001
        print(f"FAIL  T2 hex_to_text -> {type(exc).__name__}: {exc}")

    try:
        import os
        import tempfile
        fd, path = tempfile.mkstemp(suffix=".txt")
        with os.fdopen(fd, "w", encoding="utf-8", newline="\\n") as fh:
            fh.write(SAMPLE["file"])
        try:
            got = second_line(path)
        finally:
            os.unlink(path)
        good = got == "第二行"
        print(("PASS" if good else "FAIL") + f"  T3 second_line -> {got!r}")
        ok += good
    except Exception as exc:  # noqa: BLE001
        print(f"FAIL  T3 second_line -> {type(exc).__name__}: {exc}")

    print()
    if ok == 3:
        try:
            from range_lib import core
            print("编号：" + core.release_flag("p02"))
        except Exception:
            print("三个函数都通过了，但靶场库没加载到（请从 range/ 目录运行）。")
        return 0
    print(f"还有 {3 - ok} 个没通过。改一处、存一次、跑一次。")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
'''


def prepare(ctx) -> None:
    if not os.path.exists(ctx.file("lesson.py")):
        ctx.write("lesson.py", LESSON_SRC)


# ---------------------------------------------------------------- 判分

def _load_student(ctx):
    import importlib.util
    path = ctx.file("lesson.py")
    spec = importlib.util.spec_from_file_location("p02_lesson", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def verify(ctx, submission: str):
    sub = (submission or "").strip()
    if sub and sub != ctx.flag:
        if sub.startswith("DSEC{"):
            return False, "编号不对：它是 lesson.py 自检全通过后才有的。"
        return False, ("这里不用提交编号：把三个函数补完，"
                       "再运行 `python range.py check p02`（不带参数）判定。")

    try:
        mod = _load_student(ctx)
    except Exception as exc:  # noqa: BLE001
        return False, f"编号对了，但 lesson.py 加载失败：{type(exc).__name__}: {exc}"

    import base64
    import os
    import secrets
    import tempfile

    word = "练习-" + secrets.token_hex(3)
    try:
        got1 = mod.decode_b64(base64.b64encode(word.encode()).decode())
    except Exception as exc:  # noqa: BLE001
        return False, f"decode_b64 在新输入上出错：{type(exc).__name__}: {exc}"
    if got1 != word:
        return False, "decode_b64 返回不对（注意它要返回 str，不是 bytes）。"

    try:
        got2 = mod.hex_to_text(word.encode().hex())
    except Exception as exc:  # noqa: BLE001
        return False, f"hex_to_text 在新输入上出错：{type(exc).__name__}: {exc}"
    if got2 != word:
        return False, "hex_to_text 返回不对（用 bytes.fromhex(s).decode()）。"

    fd, path = tempfile.mkstemp(suffix=".txt")
    lines = ["第一行", "第二行-" + secrets.token_hex(2), "第三行"]
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write("\n".join(lines) + "\n")
        try:
            got3 = mod.second_line(path)
        except Exception as exc:  # noqa: BLE001
            return False, f"second_line 在新文件上出错：{type(exc).__name__}: {exc}"
    finally:
        os.unlink(path)
    if got3 != lines[1]:
        return False, "second_line 返回的不是第二行（注意去掉行尾换行；下标从 0 开始，第二行是 [1]）。"

    for sid in ("cp1", "cp2", "cp3"):
        ctx.mark(sid)
    return True, "三个函数都成立，而且换新输入也对 —— 这说明你写的是代码，不是背下来的输出。"
