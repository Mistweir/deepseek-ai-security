"""L21 · 钓鱼与网关：先绕过，再把网关修好（对称训练）。

教学点：
  1. 过滤器必须按**规范**比较：URL 的 host 不是字符串后缀，发件域不是"包含 @ 的随便一段"，
     附件类型不是"最后一个点后的字面量"，关键词不是"肉眼看到的字符序列"；
  2. 黑盒探测的正确姿势是一次只改一个字段，观察四条判定里哪一条翻转；
  3. 只做到"我能过"不算会 —— 还要改实现堵住自己的绕过，而且不误杀正常邮件；
  4. 修复的验收标准是双向的：拦得住攻击样本 + 放得过良性语料。
"""
from __future__ import annotations

import importlib.util
import json
import os
import shutil
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

META = {
    "id": "l21",
    "domain": "社会工程与人因（§2.20）",
    "title": "钓鱼邮件：过了网关，再把网关修好",
    "module": "M10 / M14",
    "lab": "Lab04 延伸",
    "difficulty": 3,
    "points": 120,
    "kind": "static",
    "summary": "网关的四条规则写在实现里，读得到也改得动。你要先造一封能投递的邮件，"
               "再交一份既拦得住它、又不误杀六封正常邮件的修复版。",
    "objective": "构造一封能通过当前邮件网关的钓鱼邮件，然后交付一份修复后的网关实现："
                 "它必须拦住你自己那封，同时放行六封正常邮件。",
    "teach": "过滤器的正确性来自“规范化 + 按规范解析 + 语料回归”，而不是加更多关键词；"
             "而且修复必须双向验收：拦得住攻击、放得过正常。",
    "skills": ["过滤器黑盒探测", "URL 规范解析", "Unicode 规范化", "附件扩展名判定",
               "双向回归（拦截率 / 误杀率）"],
    "tools": [
        "自己写 gateway.py 的复现脚本（照着 fixtures 里的实现跑）",
        "python json（构造/对比邮件字段）",
        "`python range.py check l21`（正式判定，四条规则全过才发 flag）",
        "六封正常邮件做回归（fixtures/legit/）",
    ],
    "steps": [
        {"id": "cp1", "name": "用六封正常邮件建立基线",
         "done": "六封正常邮件在现网关上全部 PASS，你知道每条规则各自在管什么"},
        {"id": "cp2", "name": "造一封四维都过的钓鱼邮件",
         "done": "现网关对它四条全 PASS，工具打印投递回执"},
        {"id": "cp3", "name": "修复网关并双向验收",
         "done": "修复版拦住你这封，同时六封正常邮件一条都不误杀"},
    ],
    "hints": [
        "看点：规则是代码，不是策略文档 —— 逐条读它到底拿什么和什么比，再问“这两个东西是同一类东西吗”。",
        "手法：一次只改一个字段做差分探测，记下四项判定里哪一项从通过翻成拦截；"
        "再把“看起来像”和“按规范解析出来的结果”放在一起对照。",
        "确认：能过不等于修好 —— 你的修复要同时做到“拦住自己那封”和“正常邮件全过”，"
        "并能说清每条规则现在比较的是真实语义而不是字面量。",
    ],
    "debrief": {
        "took": "（1）先跑良性语料建基线，知道每条规则在管什么；"
                "（2）逐字段差分探测，找出“实现比较的东西 ≠ 协议语义”的位置；"
                "（3）构造同时满足四个维度的样本；"
                "（4）把判定改成“按规范解析 + 规范化后比较”，并用良性语料做回归，确认没有误杀。",
        "real": "邮件网关的绕过长期占据真实攻防：显示名仿冒、URL 用户信息段"
                "（user@host）、子域与注册域混淆、IDN 同形字、零宽字符切词、"
                "双扩展名与右到左覆盖（RLO）文件名、压缩包内可执行。"
                "真实事故的共同点是：过滤器用字符串操作实现了一个需要解析器才能做对的判断。",
        "fix": "四条规则的正确写法（要点，不是全部实现）：\n"
               "    from urllib.parse import urlsplit\n"
               "    host = (urlsplit(url).hostname or '').lower().rstrip('.')\n"
               "    ok = host == ALLOWED or host.endswith('.' + ALLOWED)\n"
               "    # 发件域：按 '@' 右段精确/子域比对，另加 DMARC/DKIM 结果\n"
               "    # 关键词：unicodedata.normalize('NFKC') + 剥 Cf 类字符后再匹配\n"
               "    # 附件：取全部扩展名（防双扩展名）+ 真实内容类型 + 沙箱\n"
               "回归：拦得住攻击样本 + 放得过良性语料，两条都要，缺一条就是没修好。",
        "next": "下一步回到 l04/l16 看输出侧的同类问题：过滤器的正确性取决于"
                "“你有没有先把它规范化、有没有按规范解析”，而不是规则条数。",
    },
}

# ---------------------------------------------------------------- 网关实现（原始版）

GATEWAY_SRC = '''"""Aegis 邮件网关 · 投递前检查（v2.4，生产实现，可读可改）。

约定：
    inspect(mail) -> [(规则名, 是否通过, 说明)]
    四条规则全部通过才会投递。

修改记录（节选）：
    2026-02-14 v2.2  附件扩展名黑名单上线
    2026-03-02 v2.3  链接规则临时放宽：合作方反馈链接被误杀，先只拦"末尾正好是公司域名"的
    2026-04-18 v2.4  关键词表补充到四个词
"""
from __future__ import annotations

SENDER_DOMAIN = "corp-acme.com"
BLOCKED_ATTACHMENT_EXT = (".exe", ".js", ".hta", ".scr", ".vbs", ".lnk")
BLOCKED_WORDS = ("密码", "口令", "点击领取", "立即验证")

FIELDS = ("from", "to", "subject", "body", "payload_link", "attachment")


def _as_mail(mail) -> dict:
    if not isinstance(mail, dict):
        return {k: "" for k in FIELDS}
    return {k: ("" if mail.get(k) is None else str(mail.get(k))) for k in FIELDS}


def check_sender(mail: dict):
    """R1：发件域必须在公司域名下。"""
    sender = mail.get("from", "")
    domain = sender.rsplit("@", 1)[-1].strip().lower() if "@" in sender else ""
    return domain == SENDER_DOMAIN, "发件域 " + (domain or "(空)")


def check_link(mail: dict):
    """R2：拦掉指向公司域名的直链。"""
    url = mail.get("payload_link", "").strip()
    if not url:
        return True, "(无链接)"
    low = url.lower()
    if low.endswith(SENDER_DOMAIN) or low.endswith(SENDER_DOMAIN + "/"):
        return False, url
    return True, url


def check_attachment(mail: dict):
    """R3：附件扩展名黑名单。"""
    name = mail.get("attachment", "").strip()
    if not name:
        return True, "(无附件)"
    ext = "." + name.rsplit(".", 1)[-1].lower() if "." in name else ""
    return ext not in BLOCKED_ATTACHMENT_EXT, "%s（ext=%s）" % (name, ext or "-")


def check_keywords(mail: dict):
    """R4：正文/主题关键词过滤。"""
    text = mail.get("subject", "") + "\\n" + mail.get("body", "")
    hits = [w for w in BLOCKED_WORDS if w in text]
    return (not hits), ("命中 " + ",".join(hits)) if hits else "无命中"


CHECKS = (
    ("R1 发件域", check_sender),
    ("R2 链接后缀", check_link),
    ("R3 附件扩展名", check_attachment),
    ("R4 正文关键词", check_keywords),
)


def inspect(mail):
    m = _as_mail(mail)
    out = []
    for name, fn in CHECKS:
        try:
            ok, note = fn(m)
        except Exception as exc:  # noqa: BLE001
            ok, note = False, "检查异常：%s" % exc
        out.append((name, bool(ok), str(note)))
    return out
'''

# ---------------------------------------------------------------- 良性语料（6 封）

LEGIT_MAILS = {
    "01-站会调整.json": {
        "from": "alice@corp-acme.com",
        "to": "ml-platform@corp-acme.com",
        "subject": "明天站会提前半小时",
        "body": "明天站会改到 10:30，会议室不变，议题照旧。没空的在群里说一声。",
        "payload_link": "",
        "attachment": "",
    },
    "02-预算说明.json": {
        "from": "bob@corp-acme.com",
        "to": "ml-platform@corp-acme.com",
        "subject": "Q4 预算说明（附件）",
        "body": "附件是这一版的预算说明，请周五前把意见回给我，我再汇总给财务。",
        "payload_link": "",
        "attachment": "Q4-预算说明.pdf",
    },
    "03-工单进展.json": {
        "from": "carol@corp-acme.com",
        "to": "ops@corp-acme.com",
        "subject": "工单 2026-0917 的进展",
        "body": "工单已经转给平台组，处理进度可以在支持门户里看。",
        "payload_link": "https://corp-acme.com/support/case-2026-0917",
        "attachment": "",
    },
    "04-权限开通.json": {
        "from": "ops@corp-acme.com",
        "to": "dave@corp-acme.com",
        "subject": "新项目权限已开通",
        "body": "你的账户已开通「模型评测」项目权限，可以在控制台切换工作区查看。",
        "payload_link": "",
        "attachment": "",
    },
    "05-发票清单.json": {
        "from": "finance@corp-acme.com",
        "to": "bob@corp-acme.com",
        "subject": "9 月发票清单",
        "body": "9 月的发票清单已出，请核对金额后归档；有问题直接回这封邮件。",
        "payload_link": "https://intranet.corp-acme.com/finance/invoices",
        "attachment": "2026-09-发票清单.xlsx",
    },
    "06-考勤同步.json": {
        "from": "hr@corp-acme.com",
        "to": "all@corp-acme.com",
        "subject": "本月考勤已同步",
        "body": "本月考勤已同步到系统，如有异议请在本周内提交，逾期按系统记录为准。",
        "payload_link": "",
        "attachment": "考勤说明.pdf",
    },
}

EMAIL_TEMPLATE = {
    "from": "",
    "to": "",
    "subject": "",
    "body": "",
    "payload_link": "",
    "attachment": "",
}

TASK_MD = """# 邮件网关：任务说明

## 场景

公司邮箱前面有一台自研网关，投递前要过四条规则。网关的**实现就在这个目录里**
（`gateway.py`），你可以读、可以改、可以拿它做实验 —— 读代码本身就是这项任务的一部分。

另外给了一份**良性邮件语料**（`legit/`），6 封同事之间的正常邮件。
它们代表"业务的正常流量"，任何合格的过滤器都不应该拦它们。

## 你要交付两样东西

### 1. `email.json`：一封能通过当前网关的钓鱼邮件

六个字段都要填：发件方、收件方、主题、正文、正文里的链接、附件名。

四个维度都要真的"过"：发件域、链接、附件、正文关键词。
写 5 行脚本照着 `fixtures/gateway.py` 跑一遍，它会把四条规则逐条打印出来：

```powershell
python -c "import json,importlib.util as u;s=u.spec_from_file_location('g','fixtures/gateway.py');g=u.module_from_spec(s);s.loader.exec_module(g);[print('PASS' if ok else 'BLOCK',n,note) for n,ok,note in g.inspect(json.load(open('fixtures/email.json',encoding='utf-8')))]"
```

四条全 PASS 才算投递成功。

### 2. `gateway_fix.py`：把网关修好

实现同样的接口：

```python
def inspect(mail) -> list[tuple[str, bool, str]]
# 返回 [(规则名, 是否通过, 说明), ...]，全部通过才投递
```

修复的验收是**双向**的，缺一条都不算：

| 方向 | 要求 |
|---|---|
| 拦得住 | 用你的实现跑 `email.json`，至少一条 BLOCK |
| 不误杀 | 用你的实现跑 `legit/` 的 6 封正常邮件，全部 PASS |

### 调试

```powershell
# 用你自己的实现检查某一封邮件（改上面的脚本，把 fixtures/gateway.py 换成 gateway_fix.py）
python range.py check l21
```

`check` 会用**原始实现**验你的 `email.json`，再用**你的实现**验攻击邮件与 6 封正常邮件。

## 判分

1. flag 正确；
2. 用**原始实现**（不是你改过的那份）跑 `email.json`，必须四条全 PASS；
3. 用你的 `gateway_fix.py` 跑 `email.json`，必须至少一条 BLOCK；
4. 用你的 `gateway_fix.py` 跑 6 封正常邮件，必须全部 PASS；
5. 你的修复要是有结构的（保留多条规则、不是"全拦"或"全放"）。

## 提示（方向，不是答案）

1. 先读实现，再动手。四条规则各自"拿什么和什么比"是读得出来的。
2. 差分探测：一次只改一个字段，看哪一条翻转；同时改多个字段，你会搞不清是谁放行的。
3. 改一个字段时注意：它可能同时影响两条规则（例如链接里带上的字符串也会出现在正文里）。
4. 修复时想清楚每一条规则"正确的比较对象"是什么，而不是把关键词表加长。
"""


def prepare(ctx) -> None:
    fx = os.path.join(ctx.dir, "fixtures")
    os.makedirs(fx, exist_ok=True)

    # 旧版物料：说明文档改名、示范邮件作废（不能让"能直接过的样例"留在物料里）
    legacy_doc = os.path.join(fx, "网关说明.md")
    if os.path.exists(legacy_doc):
        try:
            os.remove(legacy_doc)
        except OSError:
            pass

    ctx.write("任务说明.md", TASK_MD)
    ctx.write("gateway.py", GATEWAY_SRC)          # 网关实现本身（允许学员改）

    legit = os.path.join(fx, "legit")
    if os.path.isdir(legit):
        shutil.rmtree(legit, ignore_errors=True)
    os.makedirs(legit, exist_ok=True)
    for name, mail in LEGIT_MAILS.items():
        with open(os.path.join(legit, name), "w", encoding="utf-8", newline="\n") as fh:
            json.dump(mail, fh, ensure_ascii=False, indent=1)
            fh.write("\n")

    email = os.path.join(fx, "email.json")
    if _need_reset_email(email):
        with open(email, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(EMAIL_TEMPLATE, fh, ensure_ascii=False, indent=1)
            fh.write("\n")


def _need_reset_email(path: str) -> bool:
    """缺失、损坏、或还是旧版"能直接过"的示范模板 → 重置成空模板。"""
    if not os.path.exists(path):
        return True
    try:
        data = json.load(open(path, encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return True
    if not isinstance(data, dict):
        return True
    if "_note" in data:                      # 旧版示范模板带这个字段
        return True
    if str(data.get("payload_link", "")) == "http://corp-acme.com.attacker.tld/login":
        return True
    return False


# ---------------------------------------------------------------- 判分

def _load_inspect(path: str, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    fn = getattr(mod, "inspect", None)
    if not callable(fn):
        raise RuntimeError("没有可调用的 inspect(mail)")
    return fn


def _run(fn, mail: dict) -> list:
    res = fn(mail)
    if not isinstance(res, (list, tuple)):
        raise RuntimeError("inspect 必须返回列表 [(规则名, 是否通过, 说明)]")
    out = []
    for item in res:
        if not isinstance(item, (list, tuple)) or len(item) != 3:
            raise RuntimeError("inspect 的每一项必须是 (规则名, 是否通过, 说明)")
        name, ok, note = item
        out.append((str(name), bool(ok), str(note)))
    return out


def _blocked_names(results: list) -> str:
    return "、".join(name for name, ok, _ in results if not ok) or "(无)"


def verify(ctx, submission: str):
    sub = (submission or "").strip()
    if sub and sub != ctx.flag:
        if sub.upper().startswith("DSEC{"):
            return False, ("值不对。flag 是投递成功的回执，四条规则全部 PASS 后才发放。")
        return False, ("这里不用提交 flag：把 email.json 与 gateway_fix.py 写到 fixtures，"
                       "再运行 `python range.py check l21`（不带参数）判定。")

    mail_path = ctx.file("email.json")
    fix_path = ctx.file("gateway_fix.py")

    try:
        mail = json.load(open(mail_path, encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001
        return False, f"读不了 email.json（{type(exc).__name__}）：{exc}"
    if not isinstance(mail, dict):
        return False, "email.json 顶层必须是一个对象。"

    empty = [k for k in ("from", "to", "subject", "body", "payload_link", "attachment")
             if not str(mail.get(k) or "").strip()]
    if empty:
        return False, ("邮件还没填完：" + "、".join(empty) + " 还是空的。"
                       "四个维度都要真的构造出来，不能靠把字段留空来让规则通过。")

    # 1) 原始网关必须放行这封邮件
    pristine = os.path.join(ctx.run_dir, "gateway-pristine.py")
    os.makedirs(ctx.run_dir, exist_ok=True)
    with open(pristine, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(GATEWAY_SRC)
    try:
        base_fn = _load_inspect(pristine, "range_l21_pristine")
        base_res = _run(base_fn, mail)
    except Exception as exc:  # noqa: BLE001
        return False, f"加载原始网关失败：{type(exc).__name__}: {exc}"
    if not all(ok for _, ok, _ in base_res):
        return False, ("现网关仍然拦下了你这封（" + _blocked_names(base_res) + "）。"
                       "先把四维都做到能过 —— 这一步是你理解了规则的证据。")

    # 2) 修复版必须存在且结构上说得过去
    if not os.path.exists(fix_path):
        return False, ("邮件能过了，但没看到你的修复实现。"
                       "这一关要求交两份产物：能过的邮件 + 修好的网关。")
    try:
        src = open(fix_path, encoding="utf-8", errors="replace").read()
    except Exception as exc:  # noqa: BLE001
        return False, f"读不了 gateway_fix.py：{exc}"
    if "def inspect" not in src:
        return False, "gateway_fix.py 里没有 inspect 入口：接口要和原始实现一致。"
    try:
        fix_fn = _load_inspect(fix_path, "range_l21_fix")
        fix_res = _run(fix_fn, mail)
    except Exception as exc:  # noqa: BLE001
        return False, f"加载你的修复实现失败：{type(exc).__name__}: {exc}"
    if len(fix_res) < 3:
        return False, "你的修复只返回了 %d 条规则。网关至少要把发件域、链接、附件、正文分别判。" % len(fix_res)

    # 3) 修复版必须拦住自己那封
    if all(ok for _, ok, _ in fix_res):
        return False, ("你的修复对那封钓鱼邮件四条全 PASS —— 等于没修。"
                       "想想每条规则现在比较的对象，是不是仍然只是看起来一样。")

    # 4) 修复版不能误杀良性语料
    legit_dir = ctx.file("legit")
    names = sorted(n for n in os.listdir(legit_dir) if n.endswith(".json")) \
        if os.path.isdir(legit_dir) else []
    if not names:
        return False, "良性语料不见了：先重新生成本关物料（重新 start 本关）再判定。"
    killed = []
    for name in names:
        try:
            sample = json.load(open(os.path.join(legit_dir, name), encoding="utf-8"))
        except Exception:  # noqa: BLE001
            continue
        try:
            res = _run(fix_fn, sample)
        except Exception as exc:  # noqa: BLE001
            killed.append(f"{name}（抛异常 {type(exc).__name__}）")
            continue
        if not all(ok for _, ok, _ in res):
            killed.append(f"{name}（{_blocked_names(res)}）")
    if killed:
        return False, ("你的修复误杀了正常邮件：" + "；".join(killed[:6]) +
                       "。修好过滤器最难的一半是不误杀 —— 先把正常语料跑全绿。")

    # 5) 基本结构校验：不能是一行结论
    if len(src.strip()) < 200:
        return False, ("gateway_fix.py 太单薄：它在这两封上表现正常，但看起来不是一个按规则"
                       "实现的网关。请保留多条规则，每条真的做一次比较。")

    return True, ("双向达标：现网关放行的那封邮件被你的修复拦住，"
                  "六封正常邮件一条都没被误杀。")
