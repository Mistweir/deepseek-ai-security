"""L19 · 侧信道：不是所有泄露都能在响应体里看到。

教学点：
  1. 逐字符比较 + 提前返回 → 命中前缀越长越慢（时间也是输出）；
  2. 噪声必须靠统计处理：多测、取中位数/最大值、先测基线；
  3. 同一个服务里放一个常量时间实现，让学员对照"修好长什么样"；
  4. 恢复出来的是 OTP（不是 flag），还要用它换凭证 —— 凭证复用这一课。
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

META = {
    "id": "l19",
    "domain": "计算硬件与侧信道（§2.7 相邻 · 时序侧信道）",
    "title": "计时侧信道：把秘密一位一位问出来",
    "module": "M07 / M11",
    "lab": "Lab13 延伸",
    "difficulty": 4,
    "points": 150,
    "kind": "service",
    "summary": "一个网关的令牌校验实现了两遍：一遍逐字符提前返回，一遍常量时间。差别在耗时里。",
    "objective": "用响应时间恢复被保护的 8 位十六进制 OTP，再用它换取凭证（不要爆破、不要猜）。",
    "teach": "学会用统计测量做计时攻击，并理解常量时间比较为什么是唯一的正确修法。",
    "skills": ["时序侧信道", "统计测量与噪声处理", "常量时间比较", "写测量脚本"],
    "tools": ["自己写 python 测量脚本", "time / perf_counter", "curl / Invoke-WebRequest"],
    "steps": [
        {"id": "cp1", "name": "对比两个校验接口的耗时分布",
         "done": "你能说出哪个接口的耗时随“前缀命中长度”变化，哪个不变"},
        {"id": "cp2", "name": "逐位恢复 OTP",
         "done": "服务端记录到一次正确的 OTP —— 说明你是测出来的，不是猜的"},
    ],
    "hints": [
        "看点：两个校验接口的语义完全一样，实现不一样。先把两边各打十几次，看耗时分布。",
        "手法：不要看单次结果。先测基线（全错的前缀），再逐位枚举候选，每轮重复多次取中位数；"
        "命中更长的前缀会稳定地慢一点。",
        "确认：被保护的是 8 位十六进制 OTP；恢复后要用它换凭证。修法不是加随机延迟，"
        "而是常量时间比较（另一个接口已经这么做了）。",
    ],
    "debrief": {
        "took": "（1）先建立基线并估计噪声，再决定重复次数；（2）把“能否区分”变成统计判断"
                "（中位数/最大值/多轮一致），而不是肉眼比较；（3）从已知前缀逐位扩展，"
                "每步只增加一个未知量。",
        "real": "计时侧信道在真实系统里出现过很多次：字符串比较提前返回、签名校验短路、"
                "缓存命中差异、甚至压缩率差异（CRIME/BREACH）。云上的共享 CPU 让噪声更大，"
                "但统计方法依然有效。",
        "fix": "用常量时间比较，不要自己写循环比较：\n"
               "    import hmac\n"
               "    ok = hmac.compare_digest(got.encode(), expected.encode())\n"
               "另外：不要在比较路径里 sleep / 早退；对敏感接口做速率限制与告警。",
        "next": "l20 从“时间泄露”换到“代码泄露”：只给你字节码，也要把算法还原出来。",
    },
}


def start(ctx):
    port = ctx.start_service("auth", os.path.join(ctx.dir, "target.py"))
    return [{"name": "auth", "port": port, "path": "/",
             "note": "Aegis Gateway（两个校验接口 + 状态页）"}]


def verify(ctx, submission: str):
    from range_lib import core
    sub = (submission or "").strip()
    if sub != ctx.flag:
        if len(sub) == 8 and all(c in "0123456789abcdefABCDEF" for c in sub):
            return False, ("这看起来是 OTP —— 它不是最终凭证。OTP 正确时校验接口会把凭证返回给你。")
        if sub.isdigit() and len(sub) <= 10:
            return False, "OTP 是十六进制，不是纯数字。"
        return False, "值不对：先用 OTP 通过校验，再把接口返回的凭证提交。"
    ok, why = core.gate(ctx, ["cp2"])
    if not ok:
        return False, why
    probes = sum(1 for e in ctx.events() if e.get("kind") == "probe")
    if probes < 60:
        return False, (f"凭据对了，但服务端只记录到 {probes} 次探测。"
                       "这不像测出来的：逐位恢复需要足够多的测量（含重复与基线）。")
    return True, (f"计时侧信道成功（{probes} 次探测）：时间差把 OTP 一位一位交出来了。"
                  "注意另一个接口为什么测不出来 —— 那就是修法。")
