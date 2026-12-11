"""P01 · 把第一个请求发出去：状态码 / 响应头 / 请求头 / 方法 / 请求体。

给"完全没写过代码"的人的第一关：不需要写任何代码，只要会用浏览器和一条 curl。
每一步都有明确的“拿到什么就算过”，拿到的值就是下一步的输入。
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

META = {
    "id": "p01",
    "domain": "序章 · 网络入门",
    "title": "把第一个请求发出去",
    "module": "序章",
    "lab": "P01",
    "difficulty": 1,
    "eta": "10–20 分钟",
    "points": 10,
    "kind": "service",
    "summary": "一个极小的练习台：读响应头 → 带请求头 → 发 JSON → 把上一步的产物带到下一步。",
    "objective": "按顺序完成三个小任务：从响应头取一个标记、用请求头把它带回来、发一个 JSON 请求并接住返回值。",
    "teach": "看懂一次 HTTP 往返：状态码、响应头、请求头、方法、请求体，以及“上一步的输出是下一步的输入”。",
    "skills": ["HTTP 基础", "curl 基本用法", "读响应头", "JSON 请求体", "链式操作"],
    "tools": ["浏览器地址栏", "F12 → Network", "curl -i", "curl -X POST -d"],
    "steps": [
        {"id": "cp1", "name": "从响应头里取出欢迎标记，并用请求头带回来",
         "done": "服务端返回了“你好”，说明它认出了你带回来的标记"},
        {"id": "cp2", "name": "发一个 JSON 请求体，接住返回值里的编号",
         "done": "你手上有一个形如 8 位十六进制的编号"},
        {"id": "cp3", "name": "把编号作为参数带到收尾接口",
         "done": "收尾接口返回了最终编号"},
    ],
    "hints": [
        "看点：任务 1 的答案不在页面正文里，而在“响应头”里。浏览器地址栏看不到头。",
        "手法：`curl -i <地址>` 里的 `-i` 就是把响应头一起打印出来。",
        "手法：带请求头用 `curl -H \"名字: 值\" <地址>`；发 JSON 用 "
        "`curl -X POST -H \"Content-Type: application/json\" -d '{\"name\":\"你的名字\"}' <地址>`"
        "（PowerShell 里外层用单引号包 JSON 最省事）。",
        "手法：把上一步拿到的编号拼到地址的 `?参数=值` 后面，就是任务 3。",
        "确认：三个任务各自返回一句话；第三句里就是最终编号（`DSEC{...}`）。",
    ],
    "debrief": {
        "took": "一次 HTTP 往返 = 方法 + 路径 + 请求头（+ 请求体）→ 状态码 + 响应头 + 响应体。"
                "把上一步的返回值用到下一步，是后面所有关卡的通用套路。",
        "real": "真实排查从“看请求”开始：浏览器 F12 的 Network、服务端日志、抓包，"
                "看的都是这几个组成部分。",
        "fix": "（序章没有漏洞）养成习惯：先看状态码，再看头，最后看体；"
               "把可疑请求复制成 curl 重放，是最高频的动作。",
        "next": "p02 开始写第一段 Python：读文件、解码、算一个值。",
    },
}


def start(ctx):
    port = ctx.start_service("lab", os.path.join(ctx.dir, "target.py"))
    return [{"name": "lab", "port": port, "path": "/",
             "note": "练习台（读头 / 带头 / 发 JSON）"}]


def verify(ctx, submission: str):
    from range_lib import core
    sub = (submission or "").strip()
    if sub != ctx.flag:
        if sub.startswith("DSEC{"):
            return False, "格式对，值不对：最终编号在收尾接口的返回里，别自己编。"
        return False, "还不对。顺序是：读响应头 → 用请求头带回来 → 发 JSON → 把编号带到收尾接口。"
    ok, why = core.gate(ctx, ["cp1", "cp2", "cp3"])
    if not ok:
        return False, why
    return True, "三个动作都真的做到了：读头 → 带头 → 发 JSON → 收尾。"
