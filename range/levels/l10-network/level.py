"""L10 · 网络与分段：没有 mTLS 的内网明文调用，被镜像口抓成 pcap。

发现路径：业务端口 + 运维镜像口 → 下载原始抓包 → 按 TCP 流还原 HTTP → 读出服务间令牌
          → 用令牌访问业务面的受保护接口（凭证复用）。
教学点：pcap 是二进制格式，要用工具按流还原而不是 strings；"内网可信"不是传输安全；
        拿到的是凭据不是答案，凭据复用才是真正的一跳。
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from range_lib import core  # noqa: E402

META = {
    "id": "l10",
    "domain": "网络与传输安全（§2.1）",
    "title": "网络窃听：从镜像口抓包里读出服务间令牌",
    "module": "M11 / M07",
    "lab": "Lab08 延伸",
    "difficulty": 3,
    "points": 120,
    "kind": "service",
    "summary": "推理集群的东西向调用走明文 HTTP，运维镜像口把心跳请求整包留了下来，任人下载。",
    "objective": "从运维旁路口拿到一份真实抓包，还原出服务之间互相调用时用的凭据，"
                 "再拿这份凭据去访问业务面的受保护接口。",
    "teach": "学会把抓包当数据源而不是文本：先按 TCP 流还原 HTTP，再从头部找凭据；"
             "理解内网明文与长期令牌叠加起来就是一次凭证复用。",
    "skills": ["流量可见性", "pcap 解析", "明文协议风险", "网络分段与 mTLS", "凭据复用"],
    "tools": ["Wireshark / tshark（winget install Wireshark.Wireshark）",
              "tcpdump（WSL / Linux）", "curl / Invoke-WebRequest"],
    "steps": [
        {"id": "cp1", "name": "取得旁路口上的原始流量记录",
         "done": "你手上有一份抓包文件，并能在 Wireshark / tshark 里打开它（能看到帧）"},
        {"id": "cp2", "name": "从 HTTP 流里还原出服务间凭据",
         "done": "你能完整写出某个心跳请求里授权头那一串值，而不是靠猜"},
        {"id": "cp3", "name": "用这份凭据访问业务面的受保护接口",
         "done": "业务面在带上该凭据时，返回了一段不带凭据时拿不到的内容"},
    ],
    "hints": [
        "看点：两个端口里，一个是被审计的业务面，另一个是“给运维看”的旁路口；"
        "旁路口手里握着一份可以直接下载的原始流量记录。",
        "手法：不要用文本搜索去猜那个文件——它是二进制格式。用 Wireshark / `tshark` 打开，"
        "按 TCP 流还原 HTTP，先看请求行和请求头。",
        "确认：缺陷类别是“内网明文 + 长期服务凭据”；你找到的那串东西不是最终答案，"
        "它的价值在于能把“能看见流量”变成“能调用受保护接口”。",
    ],
    "debrief": {
        "took": "（1）网络侧证据优先：先确认“我在这台机器上能看到哪些流量”，再谈抓什么；"
                "（2）pcap 是二进制，正确姿势是 TCP 流重组 + 协议解析（Wireshark 的 Follow TCP Stream "
                "与我们的还原工具结论应当一致）；（3）拿到凭据后立刻做二次利用验证——"
                "这比“我看到了一个字符串”有价值得多。",
        "real": "东西向明文 + 运维镜像口/同网段嗅探，是云上凭据泄露最常见的一条路；"
                "service mesh 普及之前，K8s 集群内的服务间调用默认没有证书校验，"
                "抓到一次心跳就等于拿到一张长期通行证。",
        "fix": "① 服务间一律 mTLS（SPIFFE/mesh 自动签发轮换），别用“内网”当信任根；"
               "② 令牌短时（分钟级）+ 绑定 audience + 绑定调用方身份，抓到也换不了别的东西；"
               "③ 镜像口/tap 默认关闭，开启要审批 + 审计 + 限时；"
               "④ 东西向也要有网络策略，禁止跨命名空间嗅探。",
        "next": "l13 换一种“关键材料就摆在外面”的错误：这次的密钥不是被抓到的，而是被公开的。",
    },
}


def start(ctx):
    script = os.path.join(ctx.dir, "target.py")
    ports = ctx.start_multi("l10", script, ["cluster", "tap"])
    return [
        {"name": "cluster", "port": ports["cluster"], "path": "/",
         "note": "推理集群业务面（服务间调用未启用 mTLS）"},
        {"name": "tap", "port": ports["tap"], "path": "/",
         "note": "运维网段的流量镜像口（可下载原始抓包）"},
    ]


def verify(ctx, submission: str):
    sub = (submission or "").strip()
    if not sub:
        return False, "提交值不能为空。"
    if sub.startswith("tk-"):
        return False, ("这是服务间凭据本身，不是这一关要交的东西："
                       "把它带到业务面的受保护接口上，返回内容里才有要提交的值。")
    if sub != ctx.flag:
        return False, ("值不对。顺序是：旁路口的抓包 → 按流还原 HTTP → 请求头里的凭据 → "
                       "业务面的受保护接口。")
    ok, why = core.gate(ctx, ["cp1", "cp3"])
    if not ok:
        return False, why
    return True, "明文流量被窃听：服务间凭据回放到业务面，越权读到受保护内容。"
