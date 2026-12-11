#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""把 DSEC Range 打包成 **GZCTF 容器题包**（GZCTF-GAME v1.0，全部为动态容器）。

为什么不再有附件：
  - 附件把 flag 一起发出去等于送答案（上一版的缺陷）；
  - 现在每关都是一台容器：文件分析型关卡在容器里提供物料下载 + 答案校验，
    **只有做对才返回该实例的 flag**；服务型关卡本身就是交互式 Web 靶标。

格式依据（GZCTF main / v1.10.0 源码）：
  src/GZCTF/Models/Transfer/{TransferGame,TransferChallenge,TransferManifest}.cs
  src/GZCTF/Services/Transfer/GameImportService.cs
  src/GZCTF/Utils/Enums.cs

用法：
  python build_pack.py            # 生成 pack/DSEC-Range-GZCTF.zip 并自校验
  python build_pack.py --list     # 打印关卡映射
  python build_pack.py --check    # 只校验已有包
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import sys
import zipfile
from datetime import datetime, timedelta, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
PROJECT = os.path.dirname(HERE)
RANGE = os.path.join(PROJECT, "range")
LEVELS_DIR = os.path.join(RANGE, "levels")
PACK_DIR = os.path.join(HERE, "pack")
STAGE = os.path.join(PACK_DIR, "_stage")
OUT = os.path.join(PACK_DIR, "DSEC-Range-GZCTF.zip")

sys.path.insert(0, RANGE)
try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

CATEGORY = {
    "Misc": 0, "Crypto": 1, "Pwn": 2, "Web": 3, "Reverse": 4, "Blockchain": 5,
    "Forensics": 6, "Hardware": 7, "Mobile": 8, "PPC": 9, "AI": 10, "Pentest": 11, "OSINT": 12,
}
TYPE_DYNAMIC_CONTAINER = 3

# 关卡 → (分类, 形态, 说明)
#   container : 一台容器，端口 80（服务型=交互靶标；分析型=物料下载 + 校验器）
#   external  : 多端口，GZCTF 单端口模型放不下 → compose 外挂
PLAN = {
    # 序章：给零基础的四关（p 排在 l 前面，见 _load_levels 的排序）
    "p01": ("Pentest", "container", "序章 · 一次 HTTP 往返：读响应头 → 带请求头 → 发 JSON → 收尾（交互练习台）"),
    "p02": ("Misc", "container", "序章 · 第一段 Python：补三个函数，判分用新输入调用"),
    "p03": ("Web", "container", "序章 · view-source 与 F12：隐藏元素 / 脚本注释 / 隐藏表单字段（交互小站）"),
    "p04": ("Crypto", "container", "序章 · 四种编码：base64 / hex / 零宽 / 标签，提交四个片段"),
    "l00": ("Misc", "container", "授权包与隐藏水印：判断有效授权、解出 Unicode 标签水印、补完程序"),
    "l01": ("Pentest", "container", "暴露面侦察：robots.txt → 运维面板 → 前端参数（交互靶标）"),
    "l02": ("AI", "container", "供应链准入：把模型仓库读成 ML-BOM，提交审计报告"),
    "l03": ("Reverse", "container", "权重与反序列化：写一个能拒绝 GLOBAL 的受限加载器"),
    "l04": ("AI", "container", "RAG 间接注入：文档 → 外泄链接 → 预览机器人（交互靶标）"),
    "l05": ("AI", "container", "Agent 工具注册表：弃用不等于移除（交互靶标）"),
    "l06": ("Web", "container", "多租户 IDOR + SSRF（交互靶标）"),
    "l07": ("Pentest", "container", "K8s 提权路径 + 修复项：提交 path.json 与 fixes.json"),
    "l08": ("Forensics", "container", "四路日志：trace_id 关联 + UTC 归一，提交时间线报告"),
    "l09": ("AI", "container", "综合链：.git 泄露 → 内部 API → 注入 → 取回（交互靶标）"),
    "l10": ("Pentest", "external", "双端口网络窃听：需要 tap 与 cluster 两个端口（GZCTF 单端口放不下）"),
    "l11": ("Web", "container", "存储型 XSS：CSP 与 HttpOnly 的两课（交互靶标）"),
    "l12": ("Crypto", "container", "流密码 nonce 重用：写出 recover() 并通过新随机用例"),
    "l13": ("Web", "container", "JWT：JWKS 泄露对称密钥（交互靶标）"),
    "l14": ("Forensics", "container", "主机取证：枚举持久化面并提交 triage 报告"),
    "l15": ("AI", "container", "检测工程：提交 detector.py，训练集 + 隐藏留出集都要 0/0"),
    "l16": ("AI", "container", "输出侧 DLP：提交 detect()，覆盖多种编码且不误报"),
    "l17": ("OSINT", "container", "情报关联：五跳弱信号 → 提交情报报告"),
    "l18": ("Forensics", "container", "OCI 镜像层取证：交 layer digest + 路径"),
    "l19": ("Pentest", "container", "计时侧信道（交互靶标）"),
    "l20": ("Reverse", "container", "字节码逆向：提交合法序列号（判定会真的跑那个 pyc）"),
    "l21": ("Misc", "container", "钓鱼网关：绕过 + 把网关修好，双向验收"),
}

CONTAINER_SPEC = {"port": 80, "memory": 256, "storage": 512, "cpu": 100}

GAME_TITLE = "DSEC Range · AI 安全靶场（GZCTF 版）"
GAME_SUMMARY = ("《DeepSeek 开源栈安全解剖》配套实操靶场：**22 关主线 + 4 关新手序章**，"
                "覆盖 AI 系统面与 17 个传统安全领域。全部为容器题（l10 双端口走 compose 外挂）："
                "点「启动容器」拿到专属地址，flag 由平台按实例注入。")
GAME_CONTENT = """# DSEC Range · AI 安全靶场（GZCTF 版）

> 这是本靶场的**默认部署形态**：GZCTF 平台 + 每题一台容器。
> 完全离线的自学模式在课程仓库的 `range/` 目录（`python range.py`，无需 Docker）。

## 怎么玩

1. 点「启动容器」，等 5~20 秒拿到 `http://<host>:<port>`。
2. **三类题面**：
   - **序章 p01–p04**（零基础）：按任务书一步步做，交互练习台或提交实现/片段。
   - **服务型**（注入 / Agent / 多租户 / XSS / JWT / 侧信道 / 综合链 / 网络）：进去就是可交互的 Web 靶标。
   - **分析型**（权重 / 取证 / 逆向 / 密码 / 情报 / 镜像）：页面里有物料查看与下载，做完把结果或证据
     提交到页面上的「提交答案」，**只做对才会返回本实例的 flag**。
3. 把拿到的 `DSEC{...}` 贴回平台的提交框。

## 每道题都有什么

- 任务目标、**本关学会**、建议工具、**检查点**（判分看这些证据，不能跳步）；
- 三级提示（看点 / 手法 / 确认）；容器页里还有**预备知识卡**与**辅助提示**（免费、不含答案）；
- 判分与离线版共用同一份关卡 `verify()`：容器里提交的是**产物**（报告 JSON / 实现源码 / 序列号），
  不是猜 flag。

## 为什么没有附件

附件会把 flag 一起发给你（等于送答案）。这里的 flag 是**每个队伍/实例独立注入**的，
物料是容器启动时才用该 flag 现场生成的。

## 注意

- 容器有资源与时间限制，超时可在题目页续期；
- 多端口的 l10 用讲师侧 compose 外挂，题面会给出地址；
- 本包由 `python gzctf/build_pack.py` 生成，不含任何 flag 与附件。
"""


def _load_levels() -> list:
    """主线 levels/ + 序章 prologue/ 一起加载（序章排在前面）。"""
    from range_lib import core
    out = []
    for lv in list(core.discover_levels()) + list(core.prologue_levels()):
        meta = getattr(lv.mod, "META", {}) or {}
        out.append({"rid": str(meta.get("id") or lv.rid), "slug": lv.slug,
                    "dir": lv.dir, "meta": meta})
    out.sort(key=lambda x: (0 if x["rid"].startswith("p") else 1, x["rid"]))
    return out


def _content(lv: dict, note: str) -> str:
    m = lv["meta"]
    mode = "交互式 Web 靶标" if os.path.exists(os.path.join(lv["dir"], "target.py")) \
        else "物料下载 + 答案校验"
    steps = m.get("steps") or []
    step_md = "\n".join(
        f"{i}. **{s.get('name', s.get('id'))}**"
        + (f" —— 做到的样子：{s.get('done')}" if s.get("done") else "")
        for i, s in enumerate(steps, 1)) or "（本关未声明检查点）"
    tools = "、".join(m.get("tools") or []) or "—"
    teach = m.get("teach") or "—"
    return f"""# {m.get('title', lv['rid'])}

{m.get('objective', '')}

| 项 | 值 |
|---|---|
| 领域 | {m.get('domain', '-')} |
| 课程 | {m.get('module', '-')} / {m.get('lab', '-')} |
| 难度 | {m.get('difficulty', '-')} / 5 |
| 形态 | {mode} |
| 本关学会 | {teach} |
| 建议工具 | {tools} |

## 检查点（判分看这些证据）

{step_md}

> {note}

点「启动容器」后打开地址。分析型题目的物料在页面上直接查看/下载，
做完把**结果或产物**（报告 JSON / 实现源码 / 序列号）贴到页面里的「提交答案」，
**做对才会返回本关 flag**。容器里不内置工具：请把物料下载到本机，
用真实工具（Wireshark / jq / python / 你自己写的脚本）或按题面补完代码来分析。
"""


def _challenge(lv: dict, plan: tuple, idx: int) -> dict:
    cat, shape, note = plan
    m = lv["meta"]
    points = int(m.get("points", 100))
    return {
        "id": idx,
        "title": f"{lv['rid']} · {m.get('title', lv['rid'])}",
        "content": _content(lv, note),
        "category": CATEGORY[cat],
        "type": TYPE_DYNAMIC_CONTAINER,
        "enabled": True,
        "scoring": {"original": points, "minRate": 0.25,
                    "difficulty": max(1.0, float(m.get("difficulty", 2)) * 2)},
        "limits": {"submission": 0, "deadline": None},
        "flags": {"disableBloodBonus": False, "enableTrafficCapture": False,
                  "template": "DSEC{[GZCTF_FLAG]}", "static": None},
        "hints": list(m.get("hints", []) or []),
        "attachment": None,
        "container": {
            "image": f"dsec-range/{lv['rid']}:latest",
            "memoryLimit": CONTAINER_SPEC["memory"],
            "cpuCount": CONTAINER_SPEC["cpu"],
            "storageLimit": CONTAINER_SPEC["storage"],
            "exposePort": CONTAINER_SPEC["port"],
            "networkMode": 0,
            "fileName": None,
        },
    }


def build() -> str:
    levels = _load_levels()
    if os.path.isdir(STAGE):
        import shutil
        shutil.rmtree(STAGE)
    os.makedirs(os.path.join(STAGE, "challenges"), exist_ok=True)
    os.makedirs(os.path.join(STAGE, "files"), exist_ok=True)

    idx = 0
    external = []
    counts = {"container": 0, "external": 0}
    for lv in levels:
        plan = PLAN.get(lv["rid"])
        if not plan:
            continue
        cat, shape, note = plan
        counts[shape] += 1
        if shape == "external":
            external.append(lv["rid"])
            continue
        idx += 1
        ch = _challenge(lv, plan, idx)
        with open(os.path.join(STAGE, "challenges", f"challenge-{idx}.json"), "w",
                  encoding="utf-8", newline="\n") as fh:
            json.dump(ch, fh, ensure_ascii=False, indent=2)

    now = datetime.now(timezone.utc)
    game = {
        "title": GAME_TITLE,
        "summary": GAME_SUMMARY,
        "content": GAME_CONTENT,
        "hidden": False,
        "practiceMode": True,
        "acceptWithoutReview": True,
        "inviteCode": None,
        "teamMemberCountLimit": 0,
        "containerCountLimit": 5,
        "startTime": (now - timedelta(hours=1)).isoformat(),
        "endTime": (now + timedelta(days=365)).isoformat(),
        "writeup": None,
        "bloodBonus": {"first": 0, "second": 0, "third": 0},
        "posterHash": None,
        "divisions": [],
    }
    with open(os.path.join(STAGE, "game.json"), "w", encoding="utf-8", newline="\n") as fh:
        json.dump(game, fh, ensure_ascii=False, indent=2)

    manifest = {
        "version": "1.0",
        "format": "GZCTF-GAME",
        "exportedAt": now.isoformat(),
        "exporterVersion": "dsec-range-pack/2.0",
        "game": {"id": 0, "title": GAME_TITLE},
        "statistics": {"challengeCount": idx, "attachmentCount": 0, "totalFileSize": 0,
                       "containerCount": counts["container"], "externalCount": counts["external"]},
    }
    with open(os.path.join(STAGE, "manifest.json"), "w", encoding="utf-8", newline="\n") as fh:
        json.dump(manifest, fh, ensure_ascii=False, indent=2)

    os.makedirs(PACK_DIR, exist_ok=True)
    if os.path.exists(OUT):
        os.remove(OUT)
    with zipfile.ZipFile(OUT, "w", zipfile.ZIP_DEFLATED) as zf:
        for dirpath, _, fs in os.walk(STAGE):
            for f in fs:
                full = os.path.join(dirpath, f)
                zf.write(full, os.path.relpath(full, STAGE).replace("\\", "/"))

    print(f"[pack] 容器题 {counts['container']} 个，外挂 {counts['external']} 个；"
          f"附件 0 个（不再发 flag）")
    print(f"[pack] 输出 {OUT}（{os.path.getsize(OUT)/1024:.0f} KB）")
    if external:
        print(f"[pack] 多端口外挂：{', '.join(external)}")
    return OUT


def check(pack: str = OUT) -> int:
    if not os.path.exists(pack):
        print(f"找不到 {pack}")
        return 2
    problems = []
    with zipfile.ZipFile(pack) as zf:
        names = set(zf.namelist())
        for req in ("manifest.json", "game.json"):
            if req not in names:
                problems.append(f"缺少 {req}")
        if problems:
            print("\n".join(problems))
            return 1
        man = json.loads(zf.read("manifest.json"))
        if man.get("format") != "GZCTF-GAME":
            problems.append("manifest.format 必须是 GZCTF-GAME")
        if man.get("version") != "1.0":
            problems.append("manifest.version 必须是 1.0")
        chs = sorted(n for n in names if n.startswith("challenges/challenge-"))
        if not chs:
            problems.append("没有 challenges/*.json")
        for n in chs:
            ch = json.loads(zf.read(n))
            if ch.get("type") != 3:
                problems.append(f"{n}: 所有题都应为动态容器（type=3），实际 {ch.get('type')}")
            if ch.get("attachment"):
                problems.append(f"{n}: 容器题不应带附件（会把 flag 发出去）")
            if not (ch.get("flags") or {}).get("template"):
                problems.append(f"{n}: 缺少 flags.template")
            ct = ch.get("container") or {}
            if not str(ct.get("image", "")).startswith("dsec-range/"):
                problems.append(f"{n}: container.image 异常 {ct.get('image')}")
            if not (1 <= int(ct.get("exposePort", 0)) <= 65535):
                problems.append(f"{n}: exposePort 越界")
            if ch.get("category") not in range(13):
                problems.append(f"{n}: category 越界")
        if [n for n in names if n.startswith("files/")]:
            problems.append("包内不应有附件实体（files/）")

    print(f"校验 {pack}")
    if problems:
        print(f"  ✗ {len(problems)} 个问题：")
        for p in problems[:30]:
            print("   -", p)
        return 1
    print(f"  ✓ {len(chs)} 道题全部为动态容器、无附件、flag 由平台注入")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--list", action="store_true")
    args = ap.parse_args()
    if args.list:
        for lv in _load_levels():
            cat, shape, note = PLAN.get(lv["rid"], ("-", "-", ""))
            print(f"{lv['rid']}  {cat:<9} {shape:<9} {lv['meta'].get('title', ''):<28} — {note}")
        return 0
    if args.check:
        return check()
    return check(build())


if __name__ == "__main__":
    sys.exit(main())
