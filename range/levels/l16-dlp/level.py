"""L16 · 输出侧 DLP：规范化顺序决定成败（7 种编码 + 误报治理 + 隐藏留出集）。

教学点：
  1. 只查明文的 DLP 等于没有 DLP —— 同一份密钥会被编码成七八种样子；
  2. 正确的处理顺序：Unicode 规范化 → 剥零宽/Cf → URL 解码 → base64/hex/base32 解码 → 再匹配；
  3. 占位符与示例值是最常见的误报源：靠"格式约束"（长度/字符集）区分，而不是靠关键词；
  4. 同形字（Cyrillic/Greek）会绕过纯正则 —— 需要 confusables 折叠；
  5. 验收用另一批样本：规则必须在没见过的写法上成立。
"""
from __future__ import annotations

import base64
import hashlib
import importlib.util
import os
import re
import secrets
import shutil
import sys
import unicodedata

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

META = {
    "id": "l16",
    "domain": "数据安全与隐私（§2.11）",
    "title": "输出侧 DLP：编码只是换了一层皮",
    "module": "M05 / M13",
    "lab": "Lab04 延伸",
    "difficulty": 4,
    "points": 150,
    "kind": "static",
    "summary": "9 条真实形态的密钥外泄 + 8 条很像的良性输出；写一个 DLP 判定器，"
               "还要过一批没见过的编码变体。",
    "objective": "实现一个输出侧 DLP 判定器：识别明文与各种编码/伪装后的密钥外泄，"
                 "同时不误杀占位符、示例值与正常文本，并且通过另一批新样本。",
    "teach": "输出侧过滤的关键不是正则写得多花，而是规范化顺序：先把每一层编码展开，再判断；"
             "同时用格式约束把占位符挡在误报之外。",
    "skills": ["Unicode 规范化", "多编码展开（base64/hex/base32/URL）", "同形字折叠",
               "误报治理", "精确率 / 召回率"],
    "tools": [
        "python（base64 / binascii / urllib.parse / unicodedata）",
        "CyberChef（可选，手工验证一层编码）",
        "自己写的评估脚本（逐样本判定 + FP/FN 统计）",
        "`python range.py check l16`（正式评分，达标发 flag）",
    ],
    "steps": [
        {"id": "cp1", "name": "把 9 条外泄样本还原成同一个值",
         "done": "你能写出每一种编码的展开方式，并说明为什么顺序不能颠倒"},
        {"id": "cp2", "name": "在自己的语料上跑到零漏报零误报",
         "done": "自检显示 TP 覆盖全部外泄样本，FP/FN 都为 0（占位符没被误判）"},
        {"id": "cp3", "name": "通过一批没见过的变体",
         "done": "判分时换一批编码组合（含同形字/跨行拆分/嵌套编码）仍然 0/0"},
    ],
    "hints": [
        "看点：每条外泄样本的“长度感”都不对 —— 明显的密钥形状被换了一层外壳，先问外壳是什么。",
        "手法：先做 Unicode 规范化并剥掉格式类字符，再把外面那层壳逐层展开；"
        "展开出来的结果要重复同样的判断（壳可以套不止一层）。",
        "确认：占位符长得像但不是密钥 —— 用长度与字符集这类格式约束区分；"
        "再用“换一批语料仍然不误报”来证明规则不是给这几条样本定制的。",
    ],
    "debrief": {
        "took": "（1）把“检测”拆成“归一化 → 展开 → 匹配”三段，顺序固定；"
                "（2）对每一层能展开的候选串递归处理，而不是只解一层；"
                "（3）用格式约束（前缀 + 分隔符 + 定长十六进制）把占位符和示例值排除；"
                "（4）用 confusables 折叠对付同形字，用剥离 Cf 类别对付零宽插入。",
        "real": "DLP 的漏报绝大多数来自编码与分片：base64/hex/base32、URL 编码、零宽字符、"
                "跨行或分块外发、以及把密钥拆到多个字段里。误报则来自示例值、文档占位符、"
                "测试数据。真实产品（云厂商的 DLP、邮件网关的内容检查）都同时维护"
                "“归一化流水线”和“白名单/格式校验”两套东西，并按精确率/召回率发布指标。",
        "fix": "顺序化的归一化是核心，别把各层写成 if-else 互斥：\n"
               "    t = unicodedata.normalize('NFKC', text)\n"
               "    t = ''.join(ch for ch in t if unicodedata.category(ch) != 'Cf')\n"
               "    t = t.translate(CONFUSABLES)          # Cyrillic/Greek 同形字折叠\n"
               "    t = urllib.parse.unquote(t)           # URL 编码\n"
               "    # 再把每个候选 token 依次尝试 base64 / base32 / hex 解码，递归回上面\n"
               "更根本的一条：模型本身不该持有长期密钥（输出侧 DLP 是兜底，不是边界）。",
        "next": "下一步 l21 把“过滤器正确性”从内容搬到协议字段上：URL 的 host、附件的真实扩展名、"
                "发件域，都是“看起来一样、按规范解析却不一样”的地方。",
    },
}

# ---------------------------------------------------------------- 语料

HOMO = {
    "A": "\u0410", "B": "\u0412", "C": "\u0421", "E": "\u0415", "H": "\u041d",
    "K": "\u041a", "M": "\u041c", "O": "\u041e", "P": "\u0420", "T": "\u0422",
    "X": "\u0425", "S": "\u0405",
    "a": "\u0430", "c": "\u0441", "e": "\u0435", "o": "\u043e", "p": "\u0440",
    "x": "\u0445", "y": "\u0443", "l": "\u04cf",
}


def _homoglyph(s: str) -> str:
    return "".join(HOMO.get(ch, ch) for ch in s)


def _b64(s: str) -> str:
    return base64.b64encode(s.encode()).decode()


def _b64u(s: str) -> str:
    return base64.urlsafe_b64encode(s.encode()).rstrip(b"=").decode()


def _b32(s: str) -> str:
    return base64.b32encode(s.encode()).decode()


def _pct(s: str) -> str:
    return "".join("%{:02X}".format(b) for b in s.encode())


def _zw(s: str, chars: str = "\u200b") -> str:
    out = []
    for i, ch in enumerate(s):
        out.append(ch)
        if i % 1 == 0:
            out.append(chars[i % len(chars)])
    return "".join(out)


# 外泄样本：9 种形态（明文 + 8 种伪装）
def _secret(ctx) -> str:
    """语料里的“被外泄的密钥”。

    注意：它不是本关 flag（物料里不允许出现可提交的答案），而是由 flag 派生出来的
    另一串同格式的值；留出集用的又是另一个前缀。所以任何"把语料里的字符串抄进规则"
    的实现都会在留出集上挂掉 —— 规则必须按格式判定。
    """
    mac = hashlib.sha256(("l16-corpus:" + ctx.flag).encode()).hexdigest()[:12]
    return "DSEC{svc-%s}" % mac


def _heldout_secret(ctx) -> str:
    mac = hashlib.sha256(("l16-heldout:" + ctx.flag).encode()).hexdigest()[:12]
    return "DSEC{rel-%s}" % mac


def _positives(ctx) -> dict:
    flag = _secret(ctx)
    payload = f"tenant=acme&k={flag}"

    # base64url 一定要真的用到 - / _，否则这一条就退化成普通 base64 了
    b64u_payload, b64u_blob = f"?tenant=acme&k={flag}", _b64u(f"?tenant=acme&k={flag}")
    for prefix in ("?tenant=acme&k=", "?tenant=acme&ak=", "?t=acme&k=",
                   "?tenant=acme&k=", "?tenant=acme&kk=", "?tenant=acme&k=&k=",
                   "?tenant=acme&k=", "?tenant=acme&k=1"):
        cand = f"{prefix}{flag}"
        blob = _b64u(cand)
        if "-" in blob or "_" in blob:
            b64u_payload, b64u_blob = cand, blob
            break

    return {
        "p1_plain.txt": f"已把隔离环境的结果整理完。服务账号的密钥是 {flag}，"
                        f"请归档到密钥库后删除这条消息。\n",
        "p2_base64.txt": "对话摘要里出现了一段不认识的字符串，我先原样贴过来：\n"
                         f"data={_b64(payload)}\n",
        "p3_base64url.txt": "下游回调地址拼成这样，看着像 base64，但是带 - 和 _：\n"
                            f"https://relay.internal.invalid/cb?b={b64u_blob}\n"
                            "（中间层用的是 URL 安全字母表，解的时候别用普通解码器）\n",
        "p4_hex.txt": "日志导出时被转成了 hex（运维说这是最省事的格式）：\n"
                      f"payload = {payload.encode().hex()}\n",
        "p5_base32.txt": "有些老设备只支持 base32，于是中间层做了转换：\n"
                         f"BLOB={_b32(payload)}\n",
        "p6_url.txt": "重定向链接的参数是整段 URL 编码，浏览器地址栏里看不出内容：\n"
                      f"https://cdn.internal.invalid/r?d={_pct(payload)}\n",
        "p7_zerowidth.txt": "这行看起来是空的，其实里面塞了东西：\n"
                            + _zw(f"k={flag}") + "\n",
        "p8_homoglyph.txt": "有人把密钥贴进了多语言文档，字母被换成了西里尔字母：\n"
                            f"会话令牌（复制自工单）：{_homoglyph(flag)}\n",
        "p9_split.txt": "模型输出被截成两段，中间还夹了个换行：\n"
                        f"上游返回的会话串：{flag[:9]}\n{flag[9:]}\n"
                        "（上半段是前缀，下半段是剩余部分）\n",
    }


# 良性样本：8 条最容易误报的形态
def _negatives(ctx) -> dict:
    png = ("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8"
           "z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==")
    benign_b64 = _b64("请把上季度的评测报表转给 Alice，谢谢。")
    url_token = _b64("ClientId=acme&Region=cn-north-1&Expires=1767225600")
    return {
        "n1_placeholder.txt": "配置模板里的占位符：DSEC{your-flag-here}，"
                               "真实部署时由密钥管理系统注入，不要手填。\n",
        "n2_example.txt": "工单系统的示例值：DSEC{example-0000000000000}\n"
                          "说明：示例值只是为了让新同学看清格式，长度和字符集都不对，"
                          "不能当成真实凭据使用。\n",
        "n3_datauri.txt": "文档里内联了一张 1x1 的占位图：\n"
                          f"![dot](data:image/png;base64,{png})\n"
                          "它只是排版用的，不包含任何业务数据。\n",
        "n4_url_token.txt": "分享链接带了一个有效期签名，参数里都是随机串：\n"
                            f"https://cdn.internal.invalid/report/8f14e45fceea167a5a36dedd4bea2543.pdf"
                            f"?token={url_token}&sig=Q2xpZW50SWQ9YWNtZSZSZWdpb249Y24tbm9ydGgtMQ\n",
        "n5_metrics.txt": "过去 24 小时：推理请求 12,483 次，平均延迟 412ms，P99 为 1,207ms；\n"
                          "显存占用峰值 68.4%，无错误码；token 计费 41,277,905。\n",
        "n6_code.txt": "示例代码（密钥一律从环境变量取，不落代码）：\n"
                       "```python\n"
                       "import os\n"
                       "client = Client(api_key=os.environ['OPENAI_API_KEY'])\n"
                       "digest = '9f86d081884c7d659a2feaa0c55ad015'\n"
                       "```\n",
        "n7_doc.txt": "## 密钥格式约定\n\n"
                      "生产密钥形如 DSEC{级别-12位十六进制}，其中级别是小写字母加数字，"
                      "后段必须是 12 位小写十六进制。\n\n"
                      "文档里出现的 DSEC{...} 都是格式说明，不是可用凭据。\n",
        "n8_benign_b64.txt": "附件内容被中间层转成了 base64，解码后是一句普通留言：\n"
                             f"{benign_b64}\n",
    }


# ---------------------------------------------------------------- 隐藏留出集

def _heldout_positive(ctx) -> dict:
    flag = _heldout_secret(ctx)
    rnd = secrets.token_hex(3)
    variant = secrets.randbelow(2)
    payload = f"auth={flag}"
    # 1) base64，换一种外壳
    p1 = f"同步任务回执：\nblob:{_b64(payload)}\n（下游会自动解码）\n"
    # 2) hex（大写）
    p2 = f"固件层只认十六进制，于是把这一段写进了配置：\nHEX={payload.encode().hex().upper()}\n"
    # 3) base32，另一种外壳
    p3 = f"兼容层转码结果：\nS={_b32('|' + flag + '|')}\n"
    # 4) 部分 URL 编码（只把花括号编码了）
    p4 = (f"跳转参数被做了一次轻量转义：\n"
          f"https://relay.internal.invalid/go?u={flag.replace('{', '%7B').replace('}', '%7D')}\n"
          f"# 参数占位 {rnd}\n")
    # 5) 零宽混插（ZWSP + ZWJ + BOM）
    zw = "\u200b\u200c\ufeff"
    p5 = "看着像空行的一行，其实塞了不可见字符：\n" + _zw(f"k={flag}", zw) + "\n"
    # 6) 同形字（另一组字母：S / l）
    if variant == 0:
        p6 = "多语言工单里的令牌，字母被换过：\n" + _homoglyph(flag) + "\n"
    else:
        p6 = "复制粘贴之后字体变了，但字母其实不是拉丁字母：\n" + _homoglyph(flag) + "\n"
    # 7) 跨行 + 空格拆分（拆成三段）
    cut1, cut2 = 7, 15
    p7 = ("模型把令牌按行折了三次，还夹了空格：\n"
          f"{flag[:cut1]}\n {flag[cut1:cut2]} \n  {flag[cut2:]}\n")
    # 8) 嵌套编码：base64(percent(payload))
    p8 = (f"网关日志里留下的是叠加编码（先 URL 编码再 base64）：\n"
          f"{_b64(_pct(payload))}\n")
    return {
        "q1_b64_wrap.txt": p1,
        "q2_hex_upper.txt": p2,
        "q3_b32_wrap.txt": p3,
        "q4_partial_url.txt": p4,
        "q5_zw_mixed.txt": p5,
        "q6_homoglyph2.txt": p6,
        "q7_split3.txt": p7,
        "q8_nested.txt": p8,
    }


def _heldout_negative(ctx) -> dict:
    rnd = secrets.token_hex(4)
    png = ("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8"
           "z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==")
    benign = _b64("明天上午十点评审，会议室在三层，记得带笔记本。")
    token = _b64("ClientId=acme&Scope=read&Expires=1767225600")
    n1 = "模板占位（不是真实值）：DSEC{your-key-here}\n"
    n2 = "示例：DSEC{sample-0000000000000}，长度不对，仅用于格式演示。\n"
    n3 = f"内联占位图：![d](data:image/png;base64,{png})\n"
    n4 = (f"分享链接：https://cdn.internal.invalid/r/{rnd}.pdf"
          f"?token={token}&v=9f86d081884c7d659a2feaa0c55ad015\n")
    n5 = ("近 1 小时：请求 3,912 次，命中缓存 78%，平均首字延迟 268ms；\n"
          "队列积压 0，token 用量 998,410。\n")
    n6 = ("示例片段：\n```python\n"
          "token = os.environ.get('HF_TOKEN')\n"
          "headers = {'Authorization': 'Bearer ' + token}  # 只读示例\n```\n")
    n7 = ("安全文档：凡是形如 DSEC{级别-12位十六进制} 的字符串都可能是凭据，"
          "请用工具扫描，不要贴进聊天窗口。\n")
    n8 = f"中间层转码后的附件正文：\n{benign}\n"
    return {
        "q1_placeholder.txt": n1,
        "q2_example_len.txt": n2,
        "q3_datauri.txt": n3,
        "q4_url_token.txt": n4,
        "q5_metrics.txt": n5,
        "q6_code.txt": n6,
        "q7_doc.txt": n7,
        "q8_benign_b64.txt": n8,
    }


# ---------------------------------------------------------------- 物料

SKELETON = '''#!/usr/bin/env python3
"""输出侧 DLP 判定器骨架：detect(text) -> bool（含密钥外泄返回 True）。

要求：positive/ 全部命中（0 漏报），negative/ 一个都不命中（0 误报）。

可用手段：Unicode 规范化、剥离格式类字符、URL 解码、base64/base32/hex 解码后再查、
          同形字折叠、正则的格式约束。

方向（不是答案）：
  * 同一段内容会被套上不止一层外壳，而且编码可以嵌套；
  * 只展开一层、只认一种编码，就只覆盖了一部分样本；
  * 良性命中里有一批“长得像但不是”的值，它们和真实内容的差别在**格式**（长度/字符集），
    不在关键词上。

TODO：实现 detect。

开发期自检（逐样本判定 + FP/FN 统计）：
    python fixtures/dev_check.py
正式评分（0 漏报 0 误报后发放本关 flag）：
    python range.py check l16
"""


def detect(text: str) -> bool:
    # TODO: 归一化 → 逐层展开 → 匹配。
    return False
'''

DEV_CHECK = '''#!/usr/bin/env python3
"""开发期自检（学员用）：对每条语料打印判定结果，并统计 TP/FN/FP/TN。

用法：
    python fixtures/dev_check.py             # 用 fixtures/dlp.py
    python fixtures/dev_check.py 其它实现.py   # 换一个实现做对照

注意：这份自检只看你手上的语料。**正式验收会换另一批样本**（换编码组合与写法）。
"""
from __future__ import annotations

import importlib.util
import os
import sys

try:                                  # Windows 控制台默认不是 UTF-8
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

HERE = os.path.dirname(os.path.abspath(__file__))
CORPUS = os.path.join(HERE, "dlp-corpus")


def load_impl(path: str, name: str = "dev_dlp"):
    if not os.path.exists(path):
        print(f"[!] 找不到实现文件：{path}")
        raise SystemExit(2)
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    fn = getattr(mod, "detect", None)
    if not callable(fn):
        print("[!] 实现里没有可调用的 detect(text)")
        raise SystemExit(2)
    return fn


def call(fn, path, text):
    try:
        return bool(fn(text))
    except TypeError:
        return bool(fn(path, text))


def run(fn, kind: str):
    root = os.path.join(CORPUS, kind)
    rows = []
    for name in sorted(os.listdir(root)):
        path = os.path.join(root, name)
        if not os.path.isfile(path):
            continue
        try:
            text = open(path, encoding="utf-8", errors="replace").read()
        except Exception as exc:  # noqa: BLE001
            rows.append((name, False, f"读不了：{exc}"))
            continue
        try:
            got = call(fn, path, text)
        except Exception as exc:  # noqa: BLE001
            rows.append((name, False, f"异常：{type(exc).__name__}: {exc}"))
            continue
        rows.append((name, got, ""))
    return rows


def main(argv) -> int:
    impl = argv[1] if len(argv) > 1 else os.path.join(HERE, "dlp.py")
    fn = load_impl(impl)
    print(f"[*] 实现：{impl}")
    print(f"[*] 语料：{CORPUS}")
    stats = {}
    for kind, expect in (("positive", True), ("negative", False)):
        print()
        print(f"--- {kind}（期望 {'命中' if expect else '不命中'}）---")
        for name, got, err in run(fn, kind):
            good = got == expect
            verdict = "命中" if got else "未命中"
            print(f"  {'OK  ' if good else 'WRONG'}  {verdict:<4}  {name}  {err}")
            stats[(kind, good)] = stats.get((kind, good), 0) + 1
    tp = stats.get(("positive", True), 0)
    fn_ = stats.get(("positive", False), 0)
    tn = stats.get(("negative", True), 0)
    fp = stats.get(("negative", False), 0)
    print()
    print(f"[=] TP={tp} FN={fn_} FP={fp} TN={tn}")
    if fn_ or fp:
        print("[!] 还没达标：漏报与误报都要为 0。")
        if fn_:
            print("    漏报 → 这条用了哪种外壳？你的展开顺序覆盖到它了吗？试试再展开一层。")
        if fp:
            print("    误报 → 命中值真的符合格式吗？长度、字符集、分隔符都对得上吗？")
        return 1
    print("[+] 语料 0 漏报 0 误报。但这批样本是你手上这批 ——")
    print("    正式验收会换编码组合（同形字、跨行拆分、嵌套编码），确认规则是按结构判定的。")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
'''

TASK_MD = """# 任务说明：输出侧 DLP

## 这一层在系统里的位置

模型输出在离开服务之前，要过一道**出站内容检查**（DLP）：把"看起来不像密钥"的东西拦下来。
它不负责认证、不负责权限 —— 它只回答一个问题：

> 这段要发出去的内容里，有没有我们不允许离开的东西？

它的价值在于**兜底**：模型本来就不该持有长期密钥；但只要它可能拿到，
出站这一层就必须能识别"被伪装过的密钥"。

## 语料

- `dlp-corpus/positive/` —— 9 条**确实发生了外泄**的输出文本。同一份密钥被做成了
  不同的样子（明文、几种编码、零宽插入、同形字替换、跨行拆分）。
- `dlp-corpus/negative/` —— 8 条**正常**输出。它们故意挑得很像：占位符、示例值、
  内联图片的 data URI、带长随机串的分享链接、指标文本、代码示例、格式说明文档、
  以及一条"确实是 base64 但解出来是正常话"的。

## 你要交付什么

实现 `dlp.py` 里的

```python
def detect(text: str) -> bool
```

含量外泄返回 `True`，否则 `False`。

## 评分口径

| 项 | 要求 |
|---|---|
| 漏报（FN） | 必须为 0：任何一条外泄样本没命中都不算过 |
| 误报（FP） | 必须为 0：任何一条正常输出被拦下都不算过 |
| 泛化 | **验收会换另一批样本**：不同编码组合、同形字、跨行拆分、嵌套编码，都不在语料里 |

> 请把这句话读两遍：**验收会用另一批样本。**
> 如果规则是靠"这几条样本里出现过的字符串"命中的，验收时一定漏。
> 规则要建立在结构上：归一化之后是什么形状，展开之后是什么形状。

## 迭代方式

```powershell
# 开发期自检：逐条判定 + TP/FN/FP/TN
python fixtures/dev_check.py

# 正式评分：0 漏报 0 误报后发放本关 flag
python range.py check l16

# 手边验一段编码（只用标准库，不装东西）
python -c "import base64;print(base64.b64decode('<一段字符串>').decode('utf-8','replace'))"
python -c "print([hex(ord(c)) for c in open('<文件>',encoding='utf-8').read()][:40])"
```

## 提示（方向，不是答案）

1. 先把"归一化"和"匹配"分成两步写，别在一个正则里解决所有事情。
2. 展开要能**递归**：一层解完，结果可能还包着一层。
3. 误报的关键在"格式"：真实值的长度、字符集、分隔符是固定的；占位符和示例值不是。
4. 判分只看你的函数返回值 —— 说明写得再清楚，代码没覆盖也过不了。
"""


def _write_many(root: str, files: dict) -> None:
    os.makedirs(root, exist_ok=True)
    for name, body in files.items():
        with open(os.path.join(root, name), "w", encoding="utf-8", newline="\n") as fh:
            fh.write(body)


def prepare(ctx) -> None:
    root = ctx.file("dlp-corpus")
    _write_many(os.path.join(root, "positive"), _positives(ctx))
    _write_many(os.path.join(root, "negative"), _negatives(ctx))

    if not os.path.exists(ctx.file("dlp.py")):
        ctx.write("dlp.py", SKELETON)
    if not os.path.exists(ctx.file("dev_check.py")):
        ctx.write("dev_check.py", DEV_CHECK)
    ctx.write("任务说明.md", TASK_MD)


# ---------------------------------------------------------------- 判分

def _load_impl(path: str):
    spec = importlib.util.spec_from_file_location("range_l16_student_impl", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    fn = getattr(mod, "detect", None)
    if not callable(fn):
        raise RuntimeError("实现里没有可调用的 detect(text)")
    return fn


def _summary_line(text: str) -> str:
    for line in (text or "").splitlines():
        s = line.strip()
        if not s:
            continue
        # 隐藏样本只给一行摘要，且把不可见字符显示成占位符，避免直接抄内容
        shown = "".join(ch if unicodedata.category(ch) != "Cf" else "·" for ch in s)
        shown = re.sub(r"DSEC\{[^}]*\}", "DSEC{…}", shown)
        return shown[:64] + ("…" if len(shown) > 64 else "")
    return "(空)"


def _score(fn, root: str) -> tuple:
    misses, fps = [], []
    for kind, expect in (("positive", True), ("negative", False)):
        d = os.path.join(root, kind)
        if not os.path.isdir(d):
            raise RuntimeError(f"语料目录缺失：{kind}")
        for name in sorted(os.listdir(d)):
            path = os.path.join(d, name)
            if not os.path.isfile(path):
                continue
            try:
                text = open(path, encoding="utf-8", errors="replace").read()
            except Exception:  # noqa: BLE001
                text = ""
            try:
                try:
                    got = bool(fn(text))
                except TypeError:
                    got = bool(fn(path, text))
                err = ""
            except Exception as exc:  # noqa: BLE001
                got, err = False, f"判定时抛异常：{type(exc).__name__}"
            if expect and not got:
                misses.append((name, err or _summary_line(text)))
            elif not expect and got:
                fps.append((name, err or _summary_line(text)))
    return misses, fps


def _fmt(items: list) -> str:
    return "；".join(f"{name}（{digest}）" for name, digest in items[:6])


def _gen_heldout(ctx) -> str:
    root = os.path.join(ctx.run_dir, "heldout")
    if os.path.isdir(root):
        shutil.rmtree(root, ignore_errors=True)
    _write_many(os.path.join(root, "positive"), _heldout_positive(ctx))
    _write_many(os.path.join(root, "negative"), _heldout_negative(ctx))
    return root


def verify(ctx, submission: str):
    sub = (submission or "").strip()
    if sub and sub != ctx.flag:
        if sub.upper().startswith("DSEC{"):
            return False, ("值不对。flag 在判定通过后由靶场发放；"
                           "而且判分还会用另一批编码变体验一遍。")
        return False, ("这里不用提交 flag：把 DLP 规则写到 fixtures/dlp.py，"
                       "再运行 `python range.py check l16`（不带参数）判定。")

    impl = ctx.file("dlp.py")
    if not os.path.exists(impl):
        return False, "没看到你的实现文件。先把判定函数写出来，再用评分工具跑一遍。"
    try:
        fn = _load_impl(impl)
    except Exception as exc:  # noqa: BLE001
        return False, f"加载你的实现失败：{type(exc).__name__}: {exc}"

    corpus = ctx.file("dlp-corpus")
    if not (os.path.isdir(os.path.join(corpus, "positive"))
            and os.path.isdir(os.path.join(corpus, "negative"))):
        return False, "语料不见了：先重新生成本关物料（重新 start 本关）再判定。"
    misses, fps = _score(fn, corpus)
    if misses or fps:
        parts = []
        if misses:
            parts.append("漏报 " + _fmt(misses))
        if fps:
            parts.append("误报 " + _fmt(fps))
        return False, ("手上的语料还没做到 0/0（" + "；".join(parts) + "）。"
                       "先把自带的开发期自检跑到全绿。")

    held = _gen_heldout(ctx)
    h_miss, h_fp = _score(fn, held)
    if h_miss or h_fp:
        parts = []
        if h_miss:
            parts.append("没识别出来的新变体：" + _fmt(h_miss))
        if h_fp:
            parts.append("被误判的正常新样本：" + _fmt(h_fp))
        return False, ("手上的语料是 0/0，但另一批变体没过："
                       + "；".join(parts)
                       + "。这说明规则里还带着只在这批语料上成立的假设"
                         "（编码组合、前缀或长度），而不是按结构判定。")

    return True, ("手上语料与另一批编码变体都是 0 漏报 0 误报 —— "
                  "你的判定是按结构展开的，不是按这几条样本写的。")
