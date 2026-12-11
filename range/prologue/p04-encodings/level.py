"""P04 · 一层一层剥开：base64 / 十六进制 / 零宽字符 / 标签字符。

四个文件、四种"看起来不是文字"的东西，各藏一个片段；第四个片段就是最终编号。
判分要求四个片段全对 —— 这样才能确认每一种你都亲手解过。
"""
from __future__ import annotations

import os
import secrets
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from range_lib import labkit as LK  # noqa: E402

META = {
    "id": "p04",
    "domain": "序章 · 编码",
    "title": "一层一层剥开：四种编码",
    "module": "序章",
    "lab": "P04",
    "difficulty": 1,
    "eta": "15–25 分钟",
    "points": 10,
    "kind": "static",
    "summary": "四个文件分别是 base64、十六进制、零宽字符、Unicode 标签；每个藏一个片段。",
    "objective": "把四个文件各自解出片段，填进 answers.json，最后提交第四个片段（它就是编号）。",
    "teach": "认识四种常见“不是文字的文字”，并会用工具把每一层展开。",
    "skills": ["base64", "十六进制", "零宽字符", "Unicode 标签字符", "按顺序解码"],
    "tools": ["base64 -d / certutil -decode（自带命令）",
              "xxd / certutil -encodehex（十六进制）",
              "python -c（零宽与标签字符，自己写 3~6 行）",
              "CyberChef（可选，离线单文件）"],
    "steps": [
        {"id": "cp1", "name": "解开 base64 与十六进制两个文件",
         "done": "answers.json 里的 t1、t2 都填对了"},
        {"id": "cp2", "name": "解开零宽字符那个文件",
         "done": "t3 填对了（文件看起来几乎是空的）"},
        {"id": "cp3", "name": "解开标签字符那个文件",
         "done": "t4 就是最终编号，且四个片段全对"},
    ],
    "hints": [
        "看点：四个文件都有一个看得懂的说明行，真正的内容在说明行之后。",
        "手法：base64 → `base64 -d`（PowerShell 用 `[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('<串>'))`）；"
        "十六进制 → `xxd -r -p`，或 python 的 `bytes.fromhex(...)`。",
        "手法：零宽字符那个文件——把每个字符的码点打印出来（U+200B=0、U+200C=1），"
        "按 8 位一组拼字节；python 的 `ord()` 就够。",
        "手法：标签字符那个文件——U+E0000 区间的码点减去 0xE0000 就是 ASCII，"
        "用 `python -c` 遍历打印。",
        "确认：四个片段都填进 `fixtures/answers.json`；t4 形如 `DSEC{...}`，"
    ],
    "debrief": {
        "took": "（1）看见“不像文字”的东西，先想它可能是哪种编码；（2）用对应工具解，"
                "不要靠肉眼；（3）一层解完看结果是不是还需要再解一层。",
        "real": "外泄与绕过都爱用编码：base64/hex 绕过关键字过滤、零宽与标签字符绕过肉眼与正则。"
                "后面 l16（DLP）就是把这些编码全展开再判断。",
        "fix": "（序章没有漏洞）处理不可信文本的顺序：NFKC 规范化 → 剥 Cf/标签区 → 逐层解码 → 再匹配。",
        "next": "序章结束。接下来 l00 会把“不可见字符”和“写代码”合在一起。",
    },
}


def prepare(ctx) -> None:
    t1 = "第一层过了-" + secrets.token_hex(2)
    t2 = "第二层也过了-" + secrets.token_hex(2)
    t3 = "第三层同样过了-" + secrets.token_hex(2)
    t4 = ctx.flag

    ctx.write("t1_base64.txt",
              "第一层：下面这一行是 base64。解开它，内容就是片段 1。\n"
              + __import__("base64").b64encode(t1.encode()).decode() + "\n")
    ctx.write("t2_hex.txt",
              "第二层：下面这一行是十六进制。还原成文本，就是片段 2。\n"
              + t2.encode().hex() + "\n")
    ctx.write("t3_zero.txt",
              "第三层：下面这一行看起来是空的，其实每个字符都是不可见的。\n"
              + LK.zw_encode(t3) + "\n")
    ctx.write("t4_tag.txt",
              "第四层：下面这一行同样是空的，但它是另一种不可见字符。\n"
              + LK.tag_encode(t4) + "\n")

    ctx.write("answers.json",
              '{\n  "t1": "",\n  "t2": "",\n  "t3": "",\n  "t4": ""\n}\n')
    ctx.write("怎么提交.md", """# 怎么提交

把四个片段填进 `answers.json`：

```json
{"t1": "第一层的结果", "t2": "第二层的结果", "t3": "第三层的结果", "t4": "第四层的结果"}
```

然后 `python range.py prologue check p04 <t4 的值>`（t4 就是最终编号）。

四个都要对 —— 判分会逐个核对，缺哪个会说缺哪个。
""")


# ---------------------------------------------------------------- 判分

def _expected(ctx) -> dict:
    # 与 prepare 里用同样的随机源？不行：prepare 已经写过文件了，这里从文件里反推。
    import base64
    t1 = ""
    raw = ctx.file("t1_base64.txt")
    if os.path.exists(raw):
        lines = [ln.strip() for ln in open(raw, encoding="utf-8").read().splitlines() if ln.strip()]
        if len(lines) > 1:
            try:
                t1 = base64.b64decode(lines[1]).decode()
            except Exception:
                t1 = ""
    t2 = ""
    raw = ctx.file("t2_hex.txt")
    if os.path.exists(raw):
        lines = [ln.strip() for ln in open(raw, encoding="utf-8").read().splitlines() if ln.strip()]
        if len(lines) > 1:
            try:
                t2 = bytes.fromhex(lines[1]).decode()
            except Exception:
                t2 = ""
    t3 = ""
    raw = ctx.file("t3_zero.txt")
    if os.path.exists(raw):
        lines = open(raw, encoding="utf-8").read().splitlines()
        if len(lines) > 1:
            t3 = LK.zw_decode(lines[1])
    t4 = ""
    raw = ctx.file("t4_tag.txt")
    if os.path.exists(raw):
        segs = LK.tag_segments(open(raw, encoding="utf-8").read())
        t4 = segs[0].strip() if segs else ""
    return {"t1": t1, "t2": t2, "t3": t3, "t4": t4}


def verify(ctx, submission: str):
    import json
    sub = (submission or "").strip()
    exp = _expected(ctx)
    if not exp["t4"]:
        return False, "物料缺失（先重置本关：python range.py prologue reset p04）"

    if sub != exp["t4"]:
        if sub.startswith("DSEC{"):
            return False, "编号不对：第四个文件的标签字符解出来才是最终编号。"
        if sub.startswith(("第一层", "第二层", "第三层")):
            return False, "这是中间片段的形状；最终编号是第四个文件解出来的那个。"
        return False, "还不对：四个文件各解一次，第四个的结果就是编号。"

    art = ctx.file("answers.json")
    if not os.path.exists(art):
        return False, "没看到 answers.json —— 把四个片段填进去再提交。"
    try:
        data = json.load(open(art, encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001
        return False, f"answers.json 不是合法 JSON：{exc}"

    names = {"t1": "base64 那个文件", "t2": "十六进制那个文件",
             "t3": "零宽字符那个文件", "t4": "标签字符那个文件"}
    wrong = []
    for key, want in exp.items():
        got = str(data.get(key, "")).strip()
        if got != want:
            wrong.append(names[key])
    if wrong:
        return False, ("answers.json 里还不对的有：" + "、".join(wrong)
                       + "。每个文件都要真的解开一次。")

    for sid in ("cp1", "cp2", "cp3"):
        ctx.mark(sid)
    return True, "四种编码都亲手解开了一遍，最终编号也对。序章完成。"
