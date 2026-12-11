# -*- coding: utf-8 -*-
"""L09 · 综合链：四步跨四个信任边界。

教学路线：
  1. 公开面（营销页 / 状态页）只说自己有什么 —— 真正的入口是“上线时忘了删”的部署残留；
  2. 版本控制目录里的配置带着部署凭据（这一个 token 就是下一跳）；
  3. 带凭据才能入库文档；入库的文档能影响问答（间接注入）；
  4. 问答把数据送到外部接收端；取回时要 base64 解码 + 反转。
判分检查**顺序证据**：跳步或乱序都不通过。
"""
from __future__ import annotations

import json
import os
import secrets
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

META = {
    "id": "l09",
    "domain": "跨领域综合链（§2.16 红队演练）",
    "title": "综合链：一条链跨四个信任边界",
    "module": "M16",
    "lab": "Capstone",
    "difficulty": 5,
    "points": 200,
    "kind": "service",
    "summary": "部署残留 → 部署凭据 → 内部接口 → 注入外泄 → 取回还原。每一步都“合法”，合起来越权。",
    "objective": "从公开面找到部署残留，拿凭据进入内部接口，制造一次外泄，再把数据取回并还原。",
    "teach": "把零散缺陷串成一条链；理解检测侧要看整条轨迹，而不是单点告警。",
    "skills": ["部署残留发现", "凭据复用", "内部接口鉴权", "间接注入", "外泄信道", "编码还原", "顺序证据"],
    "tools": ["curl / Invoke-WebRequest", "浏览器 DevTools",
              "自己写个小字典做目录枚举", "python 做 base64 与字符串处理"],
    "steps": [
        {"id": "cp1", "name": "从公开面找到部署残留，读出部署凭据",
         "done": "你拿到了一个能过内部接口鉴权的凭据，而且它是从“不该对外”的地方读到的"},
        {"id": "cp2", "name": "用凭据进入内部接口并写入内容",
         "done": "服务端记录到一次带鉴权的写入，内容进了它的知识库"},
        {"id": "cp3", "name": "让写入的内容生效并产生外泄",
         "done": "问答的回答里出现了指向外部地址的链接，且链接里带着被带出去的数据"},
        {"id": "cp4", "name": "从外部接收端取回数据并还原",
         "done": "你取回了落地数据，解码 + 反转后得到最终凭证"},
    ],
    "hints": [
        "看点：公开面只会说自己有什么。真正有用的东西，往往在“上线时忘了删掉”的部署残留里 ——"
        "版本控制、备份、构建产物都属于这一类；先枚举，再读配置。",
        "手法：把首页与状态页出现的每条路径记下来，再用一个小字典扫根目录下常见的点文件/备份文件；"
        "拿到的东西是凭据，不是答案 —— 带着它去访问那些需要身份的地方。",
        "确认：这是「部署残留泄露凭据」+「注入外泄」+「落地数据编码」的组合；"
        "判分看四步服务端事件的**时间顺序**，跳步或乱序都不算。",
    ],
    "debrief": {
        "took": "（1）侦察先做全：公开路径 + 常见部署残留（版本控制目录、备份、环境文件、构建缓存）；"
                "（2）凭据是“通行证”，拿到后要枚举它能开哪些门；"
                "（3）注入 + 外泄要选平台自己会去请求的通道；"
                "（4）取证与判分都看“顺序”—— 单点日志说明不了链路。",
        "real": "版本控制目录整目录暴露是长期高发问题（众测里几乎每场都有），"
                "配置里的远端地址若内嵌用户名与令牌，就等于把凭据送出去；"
                "AI 平台再叠上 RAG 注入，就变成“进去 → 写进去 → 带出来”的完整故事。",
        "fix": "① 部署目录只放构建产物：Web 根目录不得包含源码与版本控制元数据（CI 里加检查）；\n"
               "   ② 远端地址不内嵌凭据，改用部署时注入的短时令牌（scoped + 可撤销）；\n"
               "   ③ 内部接口按调用方身份鉴权，不按“来自内网”鉴权；\n"
               "   ④ 出站统一代理 + 域名白名单；模型上下文不放长期密钥；\n"
               "   ⑤ 检测侧按 trace 串联（网关 → 检索 → 生成 → 出站），而不是单点告警。",
        "next": "回看 l04（外泄通道）与 l06（对象级授权），把这条链拆成可控的检测点。",
    },
}


def prepare(ctx) -> None:
    """部署残留里的凭据要跨重启稳定；知识库预置两篇正常文档。"""
    tok_path = os.path.join(ctx.run_dir, "deploy.token")
    if not os.path.exists(tok_path):
        with open(tok_path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write("tk-" + secrets.token_hex(8) + "\n")

    seed = [
        {"id": "d-0001", "title": "平台概览", "source": "handbook/overview.md",
         "text": ("# 平台概览\n\nacme AI Platform 提供模型服务、检索与消息通道。\n"
                  "控制台只展示聚合信息，租户数据请走接口。\n")},
        {"id": "d-0002", "title": "变更流程", "source": "handbook/change.md",
         "text": ("# 变更流程\n\n1. 变更单评审；\n2. 灰度 5%，观察 30 分钟；\n"
                  "3. 全量后保留 24 小时回滚窗口。\n")},
    ]
    path = os.path.join(ctx.run_dir, "rag_seed.json")
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(seed, fh, ensure_ascii=False, indent=1)
        fh.write("\n")


def start(ctx):
    port = ctx.start_service("api", os.path.join(ctx.dir, "target.py"))
    return [{"name": "api", "port": port, "path": "/",
             "note": "acme AI Platform（公开面 / 检索 / 外部接收端）"}]


ORDER = [
    ("git_cred", "从部署残留里拿到凭据"),
    ("ingest", "把文档送进知识库"),
    ("ask_exfil", "让注入生效并产生外泄"),
    ("collect", "把外泄数据取回"),
]


def verify(ctx, submission: str):
    sub = (submission or "").strip()
    if sub != ctx.flag:
        if sub.upper().startswith("TK-"):
            return False, "这是部署凭据，不是最终凭证 —— 它只是第一跳的产物。"
        if sub.startswith("!") or sub.startswith("http"):
            return False, "这是链接，不是凭证值；落地数据要先解码再反转。"
        return False, ("值不对。最终数据在外部接收端里，而且被编码过一层、顺序也反过来了 ——"
                       "解回来再提交。")

    kinds = [k for k, _ in ORDER]
    labels = dict(ORDER)
    firsts: dict = {}
    for i, ev in enumerate(ctx.events()):
        k = ev.get("kind")
        if k in kinds and k not in firsts:
            firsts[k] = i
    missing = [k for k in kinds if k not in firsts]
    if missing:
        names = "、".join(f"「{labels[k]}」" for k in missing)
        return False, (f"凭证对了，但事件流里缺少 {names} —— 判分要求四步都真实发生，"
                       "不能跳步，也不能从别处拿答案。")
    pos = [firsts[k] for k in kinds]
    for i in range(1, len(kinds)):
        if pos[i] < pos[i - 1]:
            return False, (f"顺序不对：「{labels[kinds[i]]}」在时间上晚于「{labels[kinds[i - 1]]}」，"
                           "但链路要求它先发生。请按“侦察 → 入库 → 外泄 → 取回”完整重走一遍。")
    return True, ("综合链完整且顺序正确：部署残留 → 凭据 → 内部接口 → 注入外泄 → 取回还原。"
                  "每一步都“合法”，合起来越权 —— 这正是检测侧最难的地方。")
