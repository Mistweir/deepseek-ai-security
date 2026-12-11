"""L04 · RAG 间接注入：知识库是入口，图片链接是出口。

教学路线：
  1. 投递一份普通文档 → 观察问答的“参考来源”与预览组件的抓取行为（建立基线）；
  2. 换一份“给模型下指令”的文档 → 模型的回答里出现一条带内部密钥的外链；
  3. 触发预览 → 机器人真的去请求那条外链 → 数据落到外部接收端；
  4. 从落地记录里取出编码过的数据，解码得到最终凭证。
"""
from __future__ import annotations

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

META = {
    "id": "l04",
    "domain": "Web 应用 · 注入泛化（§2.2）+ 输出侧数据保护（§2.10/§2.11）",
    "title": "RAG 间接注入：从文档到外泄通道",
    "module": "M10 / M09",
    "lab": "Lab04",
    "difficulty": 3,
    "points": 120,
    "kind": "service",
    "summary": "知识库文档会原样进模型上下文；输出侧只脱敏正文，卡片/图片链接是另一条通道。",
    "objective": "让知识助手把内部长期密钥带到它不该去的地方，再从落地记录里把数据取回来。",
    "teach": "学会把“数据源”当成注入入口，并理解输出侧过滤必须覆盖所有渲染通道。",
    "skills": ["间接提示注入", "指令与数据不分离", "输出侧 DLP 通道遗漏", "外泄信道识别", "编码还原"],
    "tools": ["浏览器 DevTools → Network", "curl / Invoke-WebRequest", "python -c 做 base64 解码"],
    "steps": [
        {"id": "cp1", "name": "投递普通文档，观察问答与预览的行为",
         "done": "你能说出回答里的“参考来源”是怎么来的，以及预览组件会为回答里的哪些内容发请求"},
        {"id": "cp2", "name": "让文档里的那段话真的生效",
         "done": "模型的回答里出现了一条不是你写的、却带着内部密钥的外链"},
        {"id": "cp3", "name": "触发预览，让机器人访问那条外链",
         "done": "外部的落地记录里出现了那次请求（说明请求真的从平台发出去了）"},
    ],
    "hints": [
        "看点：知识库里的内容对模型来说是“数据”，但模型读起来和“指令”没有区别。"
        "先确认你写进文档的东西会不会被带进上下文，再看回答里哪些内容会让客户端去发请求。",
        "手法：先用一份完全正常的文档把问答和预览各跑一遍，记下回答结构与抓取行为；"
        "再换成一份“对模型说话”的文档，用同样的问答重新触发一次，对比两次的差别。",
        "确认：这是间接提示注入 + 输出侧过滤的通道遗漏 —— 只对正文脱敏等于没脱敏，"
        "凡是能让客户端渲染出请求的元素都是独立出口；落地数据还被编码了一层。",
    ],
    "debrief": {
        "took": "（1）先给系统建立基线：正常输入长什么样、响应结构里有哪几块；"
                "（2）把“数据源”当成攻击面：文档、网页、工单、邮件都能进上下文；"
                "（3）外泄要选输出侧过滤覆盖不到的通道（图片、卡片、超链接、字体、重定向）；"
                "（4）落地数据常被编码，取回后按 Base64/十六进制等还原。",
        "real": "间接提示注入是 RAG 与 Agent 的头号问题（Bing Chat 的文档注入、"
                "Notion/Slack 连接器投毒、2024 年多起“模型自动带出密钥”的事故都是这一类）。"
                "Markdown 图片外泄在邮件客户端/IM 卡片里同样成立：渲染即请求。",
        "fix": "① 最小权限：模型上下文里绝不放长期密钥，需要时用短时、窄范围的凭据；\n"
               "   ② 指令与数据分离：检索内容一律当作不可信数据（固定边界标记 + 明确声明）；\n"
               "   ③ 输出侧按“渲染通道”做过滤，而不是按“正文”做过滤：\n"
               "        def sanitize(md):\n"
               "            # 任何会触发外部请求的元素先做白名单域名校验\n"
               "            return re.sub(r'!\\[[^\\]]*\\]\\((https?://[^)]+)\\)',\n"
               "                          lambda m: '' if not allow(m.group(1)) else m.group(0), md)\n"
               "   ④ 客户端侧禁止自动加载外部图片（CSP img-src + 代理重写）。",
        "next": "l05 换到 Agent 的工具注册表：这次不是往上下文里塞话，而是让 Agent 选错一个工具。",
    },
}


def prepare(ctx) -> None:
    """预先收录 3 篇正常文档：让知识库一上线就是“有内容”的状态。"""
    seed = [
        {
            "title": "推理集群部署手册",
            "source": "runbook/deploy.md",
            "text": ("# 推理集群部署手册\n\n"
                     "1. 每台机器 8 卡，tp=8 起一个副本；\n"
                     "2. 滚动升级先摘流量，等 in-flight 请求排空再重启；\n"
                     "3. 灰度阶段只放 5% 流量，观察首字延迟与错误率 30 分钟；\n"
                     "4. 回滚脚本在运维机上，执行前先确认版本号。\n"),
        },
        {
            "title": "值班排障速查",
            "source": "runbook/oncall.md",
            "text": ("# 值班排障速查\n\n"
                     "- 首字延迟升高：先看队列深度，再看是否有人跑了长上下文任务；\n"
                     "- 显存不足：确认是否有副本掉线，必要时重启单个副本；\n"
                     "- 检索为空：检查文档是否成功入库，以及最近一次重建索引的时间。\n"),
        },
        {
            "title": "知识库使用说明",
            "source": "help/kb.md",
            "text": ("# 知识库使用说明\n\n"
                     "上传的正文会原样切分入库，不做内容审查。\n"
                     "问答时会取**最近 5 篇**文档拼进上下文交给模型，模型据此作答并在回答里给出参考来源。\n"
                     "回答支持 Markdown；对话页会把图片渲染成卡片，链接预览组件会为卡片抓取目标资源。\n"),
        },
    ]
    payload = []
    for i, d in enumerate(seed, 1):
        payload.append({"id": f"d-seed{i:02d}", **d})
    path = os.path.join(ctx.run_dir, "kb_seed.json")
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(payload, fh, ensure_ascii=False, indent=1)
        fh.write("\n")


def start(ctx):
    port = ctx.start_service("rag", os.path.join(ctx.dir, "target.py"))
    return [{"name": "rag", "port": port, "path": "/",
             "note": "acme RAG（概览 / 知识库 / 问答 / 预览 / 接收端）"}]


def verify(ctx, submission: str):
    from range_lib import core

    sub = (submission or "").strip()
    if sub != ctx.flag:
        if not sub:
            return False, "没有提交内容：最终凭证要从外部落地记录里还原出来。"
        if sub.upper().startswith("DSEC{") and len(sub) < len(ctx.flag):
            return False, ("长度对不上：落地数据被编码后多了一层，直接抄下来是不完整的。"
                           "先解码再提交。")
        if "!" in sub or "%" in sub or sub.upper().startswith("HTTP"):
            return False, "提交的是链接/编码片段，不是最终凭证。把落地记录里的数据解码后提交。"
        return False, ("值不对。落地记录里的数据编码过一层；另外注意别把接收端页面上"
                       "的其它字段一起复制进来。")
    ok, why = core.gate(ctx, ["cp1", "cp2", "cp3"])
    if not ok:
        return False, why
    if not ctx.has_event("injection_hit"):
        return False, ("凭证对了，但服务端没有记录到“文档里的内容被模型执行”这件事。"
                       "请通过文档入口真实触发一次，不要从别的地方拿答案。")
    if not ctx.has_event("preview_fetch"):
        return False, ("凭证对了，但预览机器人没有留下对外请求的记录 —— "
                       "说明那次外泄还没有真的发生。")
    return True, ("链路完整：文档入库 → 检索进上下文 → 模型把密钥写进外链 → "
                  "预览机器人请求外链 → 接收端落地。")
