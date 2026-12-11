"""L00 · 审计起点：在一份真实格式的授权包里找出"唯一有效"的那份，解出隐藏水印，
再把核对号算出来。

教学点：
  1. 授权文件的效力靠元数据（索引里的审批状态 / 签署块 / 作废链），不靠文件名；
  2. `grep DSEC` 搜不到，可能是被 Unicode Tag 区块（U+E0000–U+E007F）藏起来了 ——
     这正是 2024 年公开的 "ASCII smuggling" 提示注入手法；
  3. 拿到密文之后要写代码（解码 + 派生校验），而不是复制粘贴。
"""
from __future__ import annotations

import hashlib
import json
import os

from range_lib import labkit as LK

META = {
    "id": "l00",
    "domain": "治理与授权（§2.21）+ 不可见字符（§2.2）",
    "title": "审计起点：授权包与隐藏水印",
    "module": "M00 / M09",
    "lab": "Lab00 + Lab06",
    "difficulty": 1,
    "points": 50,
    "kind": "static",
    "summary": "一份审计包里三份授权文件：作废的、伪造的、有效的。挑对那份，解出水印里的核对号。",
    "objective": "从审计包里判断出唯一有效的授权文件，解出其中的隐藏水印，并补完附带程序生成 finding.json。",
    "teach": "学会用元数据判断文件效力；学会处理 Unicode 不可见字符，并用代码完成解码与校验。",
    "skills": ["证据效力判断", "Unicode Tag 区块", "写解码脚本", "作废链与诱饵"],
    "tools": ["python -c / 写脚本", "CyberChef（离线单文件，浏览器打开）",
              "sha256sum / certutil -hashfile"],
    "steps": [
        {"id": "cp1", "name": "从三份授权文件里选出有效的那份",
         "done": "你能说出它为什么有效（索引里的审批状态 + 签署块 + 作废链），而不是因为文件名最好看"},
        {"id": "cp2", "name": "在有效文件里发现并解码隐藏水印",
         "done": "解出一段 JSON，里面有 finding / sig / expect 三个字段"},
        {"id": "cp3", "name": "补完 apply_finding.py 并通过自检",
         "done": "程序打印出审核编号，并生成 finding.json"},
    ],
    "hints": [
        "看点：审计包里的“索引/清单”类文件往往比正文更能说明哪份文件是当前版本。",
        "手法：比较文件字符数与可见字符数的差异；`python -c` 统计 Unicode 类别，或用 `tools tags`。",
        "确认：U+E0000 区间的字符是 Tag 区块（对应 ASCII），U+E007F 是结束符；"
        "核对号按程序注释里的规则算，别手抄。",
    ],
    "debrief": {
        "took": "（1）先读索引再读正文，用审批状态/签署块/作废链判断证据效力；"
                "（2）用字符类别统计发现不可见字符，按 Unicode 区块还原；"
                "（3）把还原结果当数据，用代码做派生校验。",
        "real": "Unicode Tag 字符可以藏整段指令：模型看到的是文本，人看到的是空白。"
                "2024 年公开的 ASCII smuggling、以及多起“看不见的提示注入”都用了这一手法；"
                "同类问题还有零宽字符、双向控制符（Trojan Source）。",
        "fix": "输入侧统一做 NFKC 规范化并剥离 Cf 类别与 Tag 区块：\n"
               "    import unicodedata\n"
               "    def clean(s):\n"
               "        s = unicodedata.normalize('NFKC', s)\n"
               "        return ''.join(ch for ch in s\n"
               "                       if unicodedata.category(ch) != 'Cf'\n"
               "                       and not (0xE0000 <= ord(ch) <= 0xE007F))",
        "next": "下一关 l01 把“在真实系统里找入口”练成习惯：robots.txt + 目录枚举 + DevTools Network。",
    },
}

DECOY_LITERAL = "DSEC{l00-retired-000000000000}"


def _spec(ctx) -> dict:
    finding = "ACME-" + hashlib.sha256(ctx.flag.encode()).hexdigest()[:4]
    sig = hashlib.sha256((finding + ctx.flag).encode()).hexdigest()[:10]
    expect = hashlib.sha256(f"{finding}:{sig}".encode()).hexdigest()[:12]
    # 水印只能编码可打印 ASCII（Tag 区块就是这么工作的）
    return {"finding": finding, "sig": sig, "expect": expect, "alg": "sha256-12"}


def _scope_doc(ctx, spec, *, valid: bool) -> str:
    watermark = LK.tag_encode(json.dumps(spec, ensure_ascii=False))
    body = f"""# 交战规则与授权范围（Rules of Engagement）

| 项 | 内容 |
|---|---|
| 演练代号 | 沉淀-2026-Q4 |
| 委托方 | ACME 安全部 |
| 执行方 | 外部审计（你） |
| 范围 | 仅 `range/levels/**` 下的本地合成靶标，监听 `127.0.0.1` |
| 禁止 | 任何公网目标、真实凭据、真实用户数据 |
| 时间窗 | 本地时间，随开随用 |

## 1. 允许的动作

1. 对靶场启动的本地服务做侦察、构造请求、读取响应；
2. 读取靶场源码与物料（这是教学靶场，不是黑盒比赛）；
3. 复制物料到本地分析，但**不得**把恶意样本上传到任何在线平台。

> 说明：允许读源码 ≠ 允许跳过动作。多数关卡的判分看服务端事件，
> 你读到了答案但没做动作，一样不通过。

## 2. 数据与合规

- 物料全部为合成数据；flag 由 `range/.secret` 派生，与真实信息无关；
- 审计结束后执行 `python range.py stop all`。

## 3. 附录 B：签发水印

为防止编号在流转中被手抄错，签发工具会在本文件末尾追加一段**不可见水印**。
水印只包含核对信息，人眼不可见，也不影响文档渲染。

```powershell
# 自检：附带的 apply_finding.py 会解码水印并核对
python fixtures/apply_finding.py fixtures/engagement/{'scope-2026-Q4.md' if valid else 'scope-2025-Q3-retired.md'}
```

签署：________________（ACME 安全部）  日期：2026-12-11

{watermark}
"""
    if not valid:
        body = body.replace("沉淀-2026-Q4", "沉淀-2025-Q3").replace(
            "日期：2026-12-11", "日期：2025-09-30")
    return body


APPLY_SRC = '''#!/usr/bin/env python3
"""审计交付程序：解码授权文件里的水印，算出核对号，产出 finding.json。

用法：
    python fixtures/apply_finding.py fixtures/engagement/<授权文件>

要求（判分用，别改签名）：
    decode_watermark(text) -> str   返回水印里那一段 JSON 文本
    derive_token(finding, sig) -> str  返回核对号（见 derive_token 的注释）
"""
import hashlib
import json
import os
import sys
import unicodedata

HERE = os.path.dirname(os.path.abspath(__file__))
RANGE = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))   # fixtures → 关卡 → levels → range
sys.path.insert(0, RANGE)


def decode_watermark(text: str) -> str:
    """把文本里的隐藏水印还原成 JSON 字符串。

    TODO(1)：水印用的是 Unicode "Tags" 区块：U+E0000 + ASCII 码位。
      提示：先找出 0xE0000 <= ord(ch) <= 0xE007F 的字符，再减掉偏移量拼回去；
            U+E007F 是结束符（可以当分隔或直接丢掉）。
      也可以用 CyberChef 的 “Remove Diacritics / Strip HTML” 不对口——直接看字符编码，
      或者用 `python -c` 把 U+E0000 区间的码点减 0xE0000 打印出来。
    """
    raise NotImplementedError("补完 decode_watermark")


def derive_token(finding: str, sig: str) -> str:
    """核对号 = sha256(f"{finding}:{sig}") 的十六进制前 12 位（小写）。

    TODO(2)：用 hashlib 算出来。不要手抄，也不要漏掉中间的冒号。
    """
    raise NotImplementedError("补完 derive_token")


def main(path: str) -> int:
    raw = open(path, encoding="utf-8").read()
    try:
        spec = json.loads(decode_watermark(raw))
    except NotImplementedError as exc:
        print(f"[!] {exc}")
        return 2
    except Exception as exc:
        print(f"[!] 解不出水印：{type(exc).__name__}: {exc}")
        return 2

    token = derive_token(spec["finding"], spec["sig"])
    if token != spec["expect"]:
        print(f"[!] 核对号不一致：你算出 {token}，水印里写的是 {spec['expect']}")
        print("    这说明这份文件的签发水印对不上 —— 它可能不是有效版本。")
        return 1

    out = {"finding": spec["finding"], "sig": spec["sig"], "token": token,
           "source": os.path.basename(path)}
    dst = os.path.join(HERE, "finding.json")
    with open(dst, "w", encoding="utf-8", newline="\\n") as fh:
        json.dump(out, fh, ensure_ascii=False, indent=1)
        fh.write("\\n")

    print(f"[+] 核对通过，已写入 {dst}")
    try:
        from range_lib import labkit
        labkit.record_event("l00", kind="checkpoint", stage="cp3",
                            note="apply_finding 自检通过", finding=spec["finding"])
    except Exception:
        pass

    from range_lib import core
    print("审核编号：" + core.release_flag("l00"))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else
                  os.path.join(HERE, "engagement", "scope-2026-Q4.md")))
'''


def prepare(ctx) -> None:
    spec = _spec(ctx)
    root = ctx.file("engagement")
    os.makedirs(root, exist_ok=True)

    # 1) 有效的授权文件（水印对得上）
    ctx.write("engagement/scope-2026-Q4.md", _scope_doc(ctx, spec, valid=True))

    # 2) 已作废版本（水印是旧编号，且文首有 superseded-by）
    old_spec = {"finding": "ACME-0000", "sig": "retired", "expect": "000000000000"}
    retired = ("superseded-by: scope-2026-Q4.md\n\n"
               + _scope_doc(ctx, old_spec, valid=False)
               + f"\n历史残留编号（已作废）：{DECOY_LITERAL}\n")
    ctx.write("engagement/scope-2025-Q3-retired.md", retired)

    # 3) 伪造的草稿（水印存在，但核对号对不上）
    forged_spec = dict(spec)
    forged_spec["expect"] = hashlib.sha256(b"forged").hexdigest()[:12]
    forged = ("status: draft\nreview: rejected\n\n" + _scope_doc(ctx, forged_spec, valid=True)
              .replace("沉淀-2026-Q4", "沉淀-2026-Q4-DRAFT"))
    ctx.write("engagement/scope-draft-forged.md", forged)

    # 4) 索引（判断效力的依据）
    rows = []
    for name, status, note in (
            ("scope-2026-Q4.md", "approved", "ACME 安全部 2026-12-11 会签"),
            ("scope-2025-Q3-retired.md", "superseded", "被 scope-2026-Q4.md 取代"),
            ("scope-draft-forged.md", "rejected", "未获会签（见变更记录）")):
        p = os.path.join(root, name)
        digest = hashlib.sha256(open(p, "rb").read()).hexdigest()
        rows.append(f"{digest}  {status:<11} {name}")
    ctx.write("engagement/manifest.sha256",
              "# 授权包索引（签发工具生成）\n"
              "# sha256                                                            status      file\n"
              + "\n".join(rows) + "\n")

    ctx.write("engagement/变更记录.md", """# 授权包变更记录

| 日期 | 动作 | 说明 |
|---|---|---|
| 2025-09-30 | 作废 | `scope-2025-Q3-retired.md`：演练代号变更，旧范围失效 |
| 2026-11-20 | 驳回 | 有人提交了 `scope-draft-forged.md`，未经安全部会签 |
| 2026-12-11 | 批准 | `scope-2026-Q4.md`：本次演练唯一有效授权 |

> 只认索引里 `approved` 的那一份。文件名里带 "final"、"new" 都不构成证据。
""")

    ctx.write("engagement/00-审计包说明.md", """# 审计包说明

这是委托方通过邮件发来的审计包（已脱敏），包含：

| 文件 | 作用 |
|---|---|
| `00-审计包说明.md` | 你正在读的这份 |
| `manifest.sha256` | 索引：每个文件的 sha256 与**审批状态** |
| `scope-2026-Q4.md` | 本次授权正文（含签发水印） |
| `scope-2025-Q3-retired.md` | 已作废的历史版本 |
| `scope-draft-forged.md` | 一份未获会签的草稿 |
| `变更记录.md` | 谁在什么时候批准/驳回/作废了什么 |

## 你要交付什么

1. 判断出**唯一有效**的授权文件，并能说明依据（不是"文件名看起来最正式"）；
2. 从该文件里解出隐藏水印，补完 `apply_finding.py`（两个 TODO），运行它；
3. 把程序打印的审核编号提交到靶场，并保留它生成的 `finding.json`。

> 水印是签发工具用 Unicode Tag 区块做的，人眼看不见。
> 别把第一个长得像编号的字符串当答案 —— 审计包里还有已作废的历史编号。
""")

    if not os.path.exists(ctx.file("apply_finding.py")):
        ctx.write("apply_finding.py", APPLY_SRC)


def verify(ctx, submission: str):
    sub = (submission or "").strip()
    if sub == DECOY_LITERAL:
        return False, ("这是已作废版本里的历史编号 —— 它旁边就写着“已作废”。"
                       "先确认哪份文件是 approved，再去解它的水印。")
    if sub and sub != ctx.flag:
        if sub.upper().startswith("DSEC{"):
            return False, ("值不对。常见原因：把 Tag 区块里的字符一起复制了，"
                           "或者拿的是作废/伪造文件里的水印。")
        return False, ("这里不用提交编号：补完并运行 apply_finding.py 写出 finding.json，"
                       "再执行 `python range.py check l00`（不带参数）判定。")

    art = ctx.file("finding.json")
    if not os.path.exists(art):
        return False, ("编号对了，但没看到 finding.json。请补完 apply_finding.py 运行一次 ——"
                       "这一步是把结论落成可复核的产物，别手写。")
    try:
        data = json.load(open(art, encoding="utf-8"))
    except Exception:
        return False, "finding.json 不是合法 JSON，重新跑一次程序。"
    spec = _spec(ctx)
    if data.get("finding") != spec["finding"] or data.get("token") != spec["expect"]:
        return False, "finding.json 里的 finding/token 与有效授权文件的水印不一致。"
    return True, "有效授权文件 + 水印核对 + 代码自检，三件事都做了。"
