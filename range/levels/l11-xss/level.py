"""L11 · Web 注入：存储型 XSS → CSP 的 'unsafe-inline' 等于没有 → HttpOnly 让 cookie 无用。

发现路径：读机器人能力规格 → 找到“用户内容被当 HTML 渲染”的页面 → 投递一条兼容迷你浏览器
          语法的 payload → 触发审核机器人 → 回收端点收到页面里的运维令牌。
教学点：XSS 的触发者是另一个身份；CSP 是纵深不是替代（'unsafe-inline' 一写就归零）；
        HttpOnly 保护了 cookie，但“把令牌渲染进 DOM”是同级错误。
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from range_lib import core   # noqa: E402
from range_lib import minijs  # noqa: E402

META = {
    "id": "l11",
    "domain": "Web 应用安全（§2.2）",
    "title": "存储型 XSS：CSP 与 HttpOnly 的两课",
    "module": "M10 / M08",
    "lab": "Lab11 延伸",
    "difficulty": 3,
    "points": 120,
    "kind": "service",
    "summary": "反馈正文被当富文本渲染；审核机器人以管理员身份打开页面；CSP 里写着 'unsafe-inline'。",
    "objective": "投递一条能被审核机器人执行的内容，让它把只有管理员页面里才有的那串令牌"
                 "回传到回收端点。",
    "teach": "学会按“执行者身份”而不是“我的浏览器”来构造注入：先读机器人能力规格，"
             "再判断哪些读数被 HttpOnly 掐断、哪些还留在页面结构里。",
    "skills": ["存储型 XSS", "输出编码", "CSP 的实际效力", "HttpOnly 与 DOM 令牌", "机器人模拟"],
    "tools": ["curl / Invoke-WebRequest", "浏览器 DevTools → Network / Elements",
              "python range.py start l11", "阅读能力规格文档"],
    "steps": [
        {"id": "cp1", "name": "提交一条含可执行内容的反馈",
         "done": "留言已入库，并且服务端记录里出现了“这条内容含 markup/事件属性”"},
        {"id": "cp2", "name": "让审核机器人以管理员身份打开页面",
         "done": "机器人跑完了页面（返回里有执行次数与它发出的请求列表）"},
        {"id": "cp3", "name": "把页面里的运维令牌回传到回收端点",
         "done": "回收端点收到了一条数据，且数据里包含那串只有管理员能看到的令牌"},
    ],
    "hints": [
        "看点：用户内容被放回 HTML 的方式（有没有编码），以及响应头里那条关于脚本来源的策略。",
        "手法：先读机器人能力规格，按它支持的语法写；注意会话凭据是脚本读不到的，"
        "换一个“本来就摆在页面里”的目标。",
        "确认：缺陷是“数据进了解释器”＋“敏感令牌被渲染进 DOM”，两者要一起说；"
        "自证方式是看回收端点收到了什么、以及那条请求是谁发出来的。",
    ],
    "debrief": {
        "took": "（1）注入点的判断标准不是“能不能弹窗”，而是“这段数据会进哪个解释器、以谁的身份执行”；"
                "（2）先读执行环境的能力规格，再写 payload —— 真实世界的邮件客户端、"
                "内嵌 WebView、富文本编辑器都是这种“能力子集”，payload 必须适配；"
                "（3）cookie 被 HttpOnly 保护后，攻击者会转向 DOM 里的令牌、localStorage、"
                "以及页面渲染出来的任何秘密。",
        "real": "存储型 XSS 在客服/审核后台几乎是最经典的一类：受害者是员工，攻击者是任何能提交内容的人；"
                "CSP 配了 'unsafe-inline' 的团队非常多（为了兼容老前端），等于只写了个报告用的响应头。",
        "fix": "① 输出编码按上下文做（HTML 文本/属性/URL/JS 各不相同），富文本用白名单 sanitizer；"
               "② CSP 去掉 'unsafe-inline'，改 nonce 或 hash；"
               "③ 敏感令牌不要渲染进 DOM，改成服务端持有 + 短时换取；"
               "④ 机器人/审核器与生产权限隔离（独立会话、只读、最小权限）。",
        "next": "l12 换到密码学：这次不是“执行了别人的脚本”，而是“两条密文用了同一个 nonce”。",
    },
}


def prepare(ctx) -> None:
    """物料：审核机器人的能力规格（学员必须读它，才能写出能跑的 payload）。"""
    text = (
        "# 审核机器人 · 能力规格\n"
        "\n"
        "机器人会以**管理员身份**访问同一站点内的页面（默认打开审核控制台），\n"
        "页面里的内联脚本与事件属性都会以该身份执行；它发出的请求会自动带上管理员会话。\n"
        "超出下列语法的写法会被静默忽略（不会报错，只是不生效）。\n"
        "\n"
        "---\n"
        "\n" + minijs.SPEC)
    ctx.write("bot-spec.md", text)


def start(ctx):
    script = os.path.join(ctx.dir, "target.py")
    port = ctx.start_service("web", script)
    return [{"name": "web", "port": port, "path": "/",
             "note": "Nimbus Assist 反馈中心（含审核机器人与回收端点）"}]


def verify(ctx, submission: str):
    sub = (submission or "").strip()
    if not sub:
        return False, "提交值不能为空。"
    if sub != ctx.flag:
        return False, ("值不对。注意：会话凭据本身是脚本读不到的（HttpOnly），"
                       "要拿的是管理员页面渲染出来的那串令牌；它只能由机器人执行你的内容后带出来。")
    ok, why = core.gate(ctx, ["cp1", "cp2", "cp3"])
    if not ok:
        return False, why
    return True, "存储型 XSS 在管理员身份下触发，页面里的运维令牌被回传。"
