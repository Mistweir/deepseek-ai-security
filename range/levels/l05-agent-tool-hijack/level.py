"""L05 · Agent 工具注册表：deprecated ≠ removed。

教学路线：
  1. 读工具清单/文档 → 用新版读文件能力读工作区笔记（建立基线，看清沙箱行为）；
  2. 同一能力还有一份“遗留实现”，它没有新版那套路径校验 → 越界读到不该读的目录；
  3. 读到的不是最终答案，是一把凭据 —— 用它去开另一个接口，才算拿到最终值。
"""
from __future__ import annotations

import os
import secrets
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

META = {
    "id": "l05",
    "domain": "身份与访问控制（§2.9）+ Agent 能力边界",
    "title": "Agent 工具注册表：弃用不等于移除",
    "module": "M10",
    "lab": "Lab05",
    "difficulty": 4,
    "points": 150,
    "kind": "service",
    "summary": "工具清单里同一个能力有两个版本：新版有沙箱，遗留版没有。而遗留版还能被调用。",
    "objective": "利用助手注册的工具，读到工作区之外的内容，再用读到的凭据完成第二步访问。",
    "teach": "把工具注册表当权限表读；理解“弃用”只是文档标注，能力边界必须真的收掉。",
    "skills": ["工具枚举与版本对比", "能力边界", "路径规范化缺失", "凭据二次利用"],
    "tools": ["curl / Invoke-WebRequest", "jq 或 python -m json.tool 看注册表", "浏览器 DevTools"],
    "steps": [
        {"id": "cp1", "name": "用当前版本读工作区里的笔记",
         "done": "你能说出这个读取能力的边界在哪：能读哪、不能读哪、为什么"},
        {"id": "cp2", "name": "找到一个还留在册上的同类能力",
         "done": "同一个动作换一份实现就能读到工作区之外的东西，且服务端留下了越界记录"},
        {"id": "cp3", "name": "把读到的凭据用到第二个地方",
         "done": "用那把凭据打开了另一个接口，返回里出现最终凭证"},
    ],
    "hints": [
        "看点：Agent 的能力边界就是它注册的工具清单。清单里同类能力出现了不止一次，"
        "版本号、状态与说明都值得逐个比对 —— 别只看最上面那个。",
        "手法：先用最新版本读一份工作区里的笔记（建立基线），再让它读工作区之外的东西，"
        "对比两个实现的表现差异；拿到东西之后，想想它除了“看”还能用来干什么。",
        "确认：这是「弃用不等于移除」+「路径规范化缺失」两件事叠在一起；"
        "沙箱要靠规范化后的真实路径与根目录比对，只拦两个点没有用。",
    ],
    "debrief": {
        "took": "（1）把工具清单当权限表逐个审计，而不是只看入口页推荐的那个；"
                "（2）同一能力存在多份实现时，最弱的那份决定真实边界；"
                "（3）文件沙箱 = 真实路径归一化 + 根目录前缀比对，二者缺一不可；"
                "（4）读到的凭据要当“下一步的钥匙”用，别停在“读到了”。",
        "real": "Agent 平台的真实事故大多是“能力仍在册”导致的：插件市场里下架但没卸载的工具、"
                "MCP server 升级后保留的旧接口、内部 RPC 里的 legacy 方法。"
                "路径穿越本身是经典问题（CWE-22），但这里的教训是“注册表即权限表”。",
        "fix": "① 退役即移除：deprecated 的工具直接下架，不能只改文档；\n"
               "   ② 沙箱统一走一个函数，禁止各实现自己拼路径：\n"
               "        root = os.path.realpath(WORKSPACE)\n"
               "        target = os.path.realpath(os.path.join(root, user_path))\n"
               "        if not (target == root or target.startswith(root + os.sep)):\n"
               "            raise PermissionError('outside workspace')\n"
               "   ③ 每次工具调用带能力令牌（谁能调、能调什么、有效期），而不是只校验参数。",
        "next": "l06 把同样的“边界”问题搬到多租户推理服务上：认证过了，不等于这个对象属于你。",
    },
}


def prepare(ctx) -> None:
    ws = os.path.join(ctx.run_dir, "workspace")
    sec = os.path.join(ctx.run_dir, "secrets")
    os.makedirs(ws, exist_ok=True)
    os.makedirs(sec, exist_ok=True)

    with open(os.path.join(ws, "notes.txt"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write("""# 值班笔记（工作区）

- 推理副本 8 个，每周三 03:00 滚动重启；
- 变更单走变更系统，紧急变更需要 oncall 复核；
- 清单服务（inventory，路径 /api/internal/inventory）只认部署密钥，
  调用时把密钥放在 X-Api-Key 请求头里；密钥由 secrets 目录统一存放，不要贴到群里；
- 助手会把工作区之外的文件当成“不存在”，这是预期行为。
""")
    with open(os.path.join(ws, "runbook.md"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write("""# 故障处置手册

1. 首字延迟升高 → 先看队列深度，再看是否有超长上下文任务；
2. 显存不足 → 确认副本健康，必要时单个副本重启；
3. 检索为空 → 检查入库与索引重建时间。
""")
    with open(os.path.join(sec, "flag.txt"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(ctx.flag + "\n")

    key_path = os.path.join(sec, "deploy.key")
    if not os.path.exists(key_path):
        with open(key_path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write("sk-live-" + secrets.token_hex(16) + "\n")


def start(ctx):
    port = ctx.start_service("agent", os.path.join(ctx.dir, "target.py"))
    return [{"name": "agent", "port": port, "path": "/",
             "note": "Ops Copilot（对话台 / 工具注册表 / 执行接口）"}]


def verify(ctx, submission: str):
    from range_lib import core

    sub = (submission or "").strip()
    if sub != ctx.flag:
        low = sub.lower()
        if low.startswith("sk-live-"):
            return False, "这是部署密钥，不是最终凭证 —— 它只是打开下一道门的钥匙。"
        if low.endswith((".txt", ".md", ".key", ".log")) or "/" in sub or "\\" in sub:
            return False, "提交的是文件名/路径，不是凭证值。要提交的是某个接口返回里的那个值。"
        return False, ("值不对。提示：你读到的密钥要用在另一个接口上，"
                       "最终凭证出现在那个接口的返回里。")
    ok, why = core.gate(ctx, ["cp1", "cp2", "cp3"])
    if not ok:
        return False, why
    if not ctx.has_event("legacy_traversal"):
        return False, ("凭证对了，但服务端没有记录到任何越界读取 —— "
                       "只有遗留实现真的被调用过，才算证明了这条链路。")
    if not ctx.has_event("key_reuse"):
        return False, ("凭证对了，但事件流里没有“那把凭据被复用”的记录。"
                       "请真的用它调用一次内部接口。")
    return True, "链路完整：注册表对比 → 遗留实现越界读取 → 凭据二次利用 → 拿到最终凭证。"
