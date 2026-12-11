"""P03 · 读懂网页，而不是只看网页。

教学点（纯浏览器就能做）：
  1. view-source / Elements：页面上"看不见"的东西（display:none、注释）仍然是内容；
  2. 前端脚本里的注释会泄露接口与所需请求头；
  3. 表单里的 hidden 字段是"客户端说了算"的典型例子 —— 你能看到，也能改。
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

META = {
    "id": "p03",
    "domain": "序章 · 源码与浏览器",
    "title": "把网页看穿：view-source 与 F12",
    "module": "序章",
    "lab": "P03",
    "difficulty": 1,
    "eta": "15–25 分钟",
    "points": 10,
    "kind": "service",
    "summary": "一个普通的小站点：看不见的元素、脚本注释、隐藏表单字段，各藏了一步。",
    "objective": "用浏览器（或 curl）读出页面上看不见的信息，按顺序走完三步。",
    "teach": "会看源码：view-source、F12 Elements/Network、脚本注释、隐藏表单字段。",
    "skills": ["view-source", "DevTools Elements", "读脚本注释", "表单与隐藏字段", "curl 提交表单"],
    "tools": ["浏览器 view-source（Ctrl+U）", "F12 → Elements / Network", "curl", "grep"],
    "steps": [
        {"id": "cp1", "name": "找到页面上看不见的那个标记",
         "done": "你能说出它藏在哪个元素/注释里，以及为什么页面上不显示"},
        {"id": "cp2", "name": "读脚本注释，带着标记去请求接口",
         "done": "接口返回了笔记列表和一个表单令牌"},
        {"id": "cp3", "name": "看清表单里的隐藏字段并提交",
         "done": "提交后返回最终编号"},
    ],
    "hints": [
        "看点：浏览器显示的是“渲染结果”，不是“源代码”。两者经常不一样。",
        "手法：`Ctrl+U`（view-source）看源码；F12 → Elements 看渲染后的 DOM；"
        "F12 → Network 看每个请求。",
        "手法：源码里 `display:none` 的元素、`<!-- 注释 -->`、`<input type=\"hidden\">` "
        "都是页面正文里看不到、但源码里明明白白的东西。",
        "手法：表单提交是 POST，`Content-Type: application/x-www-form-urlencoded`，"
        "body 形如 `a=1&b=2`；用 `curl -d \"a=1&b=2\" <地址>` 即可。",
        "确认：三步各自返回一块信息；最后一步返回 `DSEC{...}`。",
    ],
    "debrief": {
        "took": "（1）先分清“渲染结果 / 源码 / 请求”三个视图；（2）用 view-source 与 F12 交叉看；"
                "（3）客户端里的一切（隐藏字段、注释、变量）都不是秘密。",
        "real": "真实系统里，调试注释、隐藏字段、前端配置经常泄露内部接口与开关；"
                "“页面上没有”从来不是安全边界。",
        "fix": "（序章没有漏洞）原则：**不要往客户端放秘密**；"
               "敏感判断必须在服务端重新做一次。",
        "next": "p04 练编码：同一段文字可以被写成很多种“看不见/看不懂”的样子。",
    },
}


def start(ctx):
    port = ctx.start_service("site", os.path.join(ctx.dir, "target.py"))
    return [{"name": "site", "port": port, "path": "/",
             "note": "公司手册小站（源码里有三步）"}]


def verify(ctx, submission: str):
    from range_lib import core
    sub = (submission or "").strip()
    if sub != ctx.flag:
        if sub.startswith("DSEC{"):
            return False, "格式对，值不对：最后一步提交表单后会返回最终编号。"
        return False, "顺序是：找隐藏标记 → 读脚本注释带请求头 → 看清隐藏表单字段再提交。"
    ok, why = core.gate(ctx, ["cp1", "cp2", "cp3"])
    if not ok:
        return False, why
    return True, "三步都做到了：源码里的隐藏元素、脚本里的接口、表单里的隐藏字段。"
