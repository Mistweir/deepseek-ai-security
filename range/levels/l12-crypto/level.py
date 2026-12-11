"""L12 · 密码学：nonce 重用 —— 流密码里最经典的一次"复用即崩塌"。

教学点：
  1. 流密码 c = p XOR ks；同 nonce ⇒ 同 ks ⇒ c1 XOR c2 = p1 XOR p2；
  2. vault 里有 4 条记录、只有一对是你手上握有明文的（另一对复用是诱饵）；
  3. 判分不看你能不能算出这一次，而是看你的 recover() 能不能在**新的**一对密文上成立。
"""
from __future__ import annotations

import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

META = {
    "id": "l12",
    "domain": "密码学与密钥管理（§2.10）",
    "title": "流密码：一次 nonce 复用就够崩",
    "module": "M05 / M14",
    "lab": "Lab13 延伸",
    "difficulty": 3,
    "points": 120,
    "kind": "static",
    "summary": "提示词保险库用自研流密码存审计记录，为了“方便排查”复用了同一个 nonce。",
    "objective": "在一组审计记录里找出被复用的 nonce，写出一段恢复程序，解出被加密的机密。",
    "teach": "学会用“已知明文 + 相同密钥流”还原密文，并把一次解法写成可复用的程序。",
    "skills": ["流密码结构", "nonce/IV 重用", "已知明文攻击", "密钥管理", "写通用攻击脚本"],
    "tools": ["python bytes / XOR", "python range.py tools xor-hex", "自己写 recover()"],
    "steps": [
        {"id": "cp1", "name": "把记录按 nonce 分组，找出被复用的那一对",
         "done": "你能说出为什么是这一对（另一对也复用了，但你没有它的明文）"},
        {"id": "cp2", "name": "补完 attack.py 的 recover()",
         "done": "用同一段密钥流的性质，c1/c2/已知明文就能还原另一条"},
        {"id": "cp3", "name": "对真实记录跑一遍，解出机密",
         "done": "程序打印的明文里含最终凭证（尾部填充要处理掉）"},
    ],
    "hints": [
        "看点：每条记录的 nonce 字段。同一个 nonce 加密两条不同明文，会发生什么？",
        "手法：不要试图求 key。写下 c = p XOR ks，把两条密文 XOR 起来，看看 ks 去哪了。",
        "确认：c1 XOR c2 = p1 XOR p2；已知 p1 就能解出 p2。尾部可能有填充字符，"
        "注意别把填充当成明文的一部分。",
    ],
    "debrief": {
        "took": "（1）先按密码原语的参数（nonce/IV/counter）分组，找“同一参数加密多条明文”；"
                "（2）利用 XOR 的自反性消掉密钥流；（3）把一次性推导写成函数，再拿新数据验证。",
        "real": "nonce/IV 复用是真实事故常客：WEP 的 IV 复用、TLS 早期 CBC 实现、"
                "以及不少自研“加密 SDK”把 nonce 写成常量。对 AEAD 来说，nonce 复用不只是"
                "泄密，还会直接破坏完整性（GCM 的认证密钥可被恢复）。",
        "fix": "① 用标准 AEAD（AES-GCM / ChaCha20-Poly1305），nonce 由计数器或随机源保证唯一；\n"
               "   ② 密钥与 nonce 一起做密钥轮换与用量监控（同一密钥加密次数上限）；\n"
               "   ③ 不要自研流密码；审计记录里也不要“为了方便”复用参数：\n"
               "        nonce = counter.to_bytes(12, 'big')  # 单调、唯一、可检测",
        "next": "l13 把视角换到身份：JWT 的“签名密钥”也可能被你自己公开出去。",
    },
}


def _keystream(key: bytes, nonce: bytes, n: int) -> bytes:
    out = b""
    ctr = 0
    while len(out) < n:
        out += hashlib.sha256(key + nonce + ctr.to_bytes(4, "big")).digest()
        ctr += 1
    return out[:n]


def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def _encrypt(key: bytes, nonce: bytes, plain: bytes) -> bytes:
    return _xor(plain, _keystream(key, nonce, len(plain)))


ATTACK_SRC = '''#!/usr/bin/env python3
"""nonce 重用攻击脚本（半成品）。

要求（判分用，别改签名）：
    recover(c1: bytes, c2: bytes, known: bytes) -> bytes
        用同一 nonce 下的两条密文 + 第一条的已知明文，返回第二条的明文。
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def recover(c1: bytes, c2: bytes, known: bytes) -> bytes:
    """恢复第二条密文对应的明文。

    TODO：写出推导过程再落成代码。
      提示：同 nonce ⇒ ks 相同 ⇒ c1 = p1 XOR ks，c2 = p2 XOR ks。
      把它写成 3 行代码就够了，不要试图恢复 key。
    """
    raise NotImplementedError("补完 recover()")


def load_vault(path=None):
    path = path or os.path.join(HERE, "vault.json")
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def pick_pair(vault):
    """从 entries 里挑出“共享同一 nonce 且我们握有明文”的那一对。

    TODO：按 nonce 分组，返回 (entry_known, entry_target)。
      注意 vault 里不止一对复用 —— 另一对没有已知明文，解不出来。
    """
    raise NotImplementedError("补完 pick_pair()")


def main():
    vault = load_vault()
    known_txt = open(os.path.join(HERE, "known_message.txt"), encoding="utf-8").read()
    # known_message.txt 第一行是说明，第二行才是明文
    lines = [ln for ln in known_txt.splitlines() if ln.strip()]
    known = lines[1].encode() if len(lines) > 1 else lines[0].encode()

    a, b = pick_pair(vault)
    c1 = bytes.fromhex(a["ct"])
    c2 = bytes.fromhex(b["ct"])
    plain = recover(c1, c2, known).decode("utf-8", "replace")
    print("[+] 恢复出的明文：")
    print(plain.rstrip("#"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
'''


def _make_vault(ctx) -> dict:
    key = hashlib.sha256(b"vault-key" + ctx.flag.encode()).digest()[:16]
    nonce_main = os.urandom(6)
    nonce_decoy = os.urandom(6)
    p1 = b"tenant=acme&scope=chat&k=BENIGN_PADDING_0xDEADBEEF_PADDING_END"[:64]
    p2 = ctx.flag.encode()
    p2 = p2 + b"#" * (len(p1) - len(p2))
    d1 = b"tenant=globex&scope=embed&model=bge-m3&trace=7f31aa"[:48]
    d2 = b"tenant=globex&scope=rerank&model=bge-reranker&trace=9c02bb"[:48]
    entries = [
        {"id": "e-001", "nonce": nonce_main.hex(), "ct": _encrypt(key, nonce_main, p1).hex(),
         "note": "审计日志样例；运维侧留存了它的原始请求模板"},
        {"id": "e-002", "nonce": nonce_main.hex(), "ct": _encrypt(key, nonce_main, p2).hex(),
         "note": "机密记录（提示词保险库保护的对象）"},
        {"id": "e-003", "nonce": nonce_decoy.hex(), "ct": _encrypt(key, nonce_decoy, d1).hex(),
         "note": "globex 租户的采样记录"},
        {"id": "e-004", "nonce": nonce_decoy.hex(), "ct": _encrypt(key, nonce_decoy, d2).hex(),
         "note": "globex 租户的采样记录（另一条）"},
    ]
    return {
        "cipher": "SHA256-CTR（自研流密码，教学版）",
        "key_hint": "密钥持久化在 KMS，本文件只存密文",
        "warning": "同一条 nonce 被复用了 —— 这是本关的缺陷",
        "entries": entries,
        "_debug": {"plaintext_lengths": [len(p1), len(p2), len(d1), len(d2)]},
    }


def prepare(ctx) -> None:
    vault = _make_vault(ctx)
    ctx.write("vault.json", json.dumps(vault, ensure_ascii=False, indent=1) + "\n")
    p1 = "tenant=acme&scope=chat&k=BENIGN_PADDING_0xDEADBEEF_PADDING_END"
    ctx.write("known_message.txt",
              "以下是 e-001 的完整明文（运维侧留存的请求模板，用于排查）：\n"
              + p1 + "\n")
    ctx.write("README-密码学背景.md", """# 背景

“提示词保险库”用自研流密码保存审计记录：

```
ks_i = SHA256(key || nonce || i)     # 32 字节一块
c_i  = p_i XOR ks_i
```

运维为了“方便排查”，**所有记录复用同一个 nonce**（他们认为 nonce 只是分隔符）。

## 你要做的

1. 先看 `vault.json`：每条记录都有自己的 nonce；
2. 找出被复用的那一对（注意：不止一对复用，但你只掌握其中一对的明文）；
3. 补完 `attack.py` 的两个 TODO，运行它。

不需要知道 key —— 这正是 nonce 重用的致命之处。

## 公式（推导参考）

```
c1 XOR c2 = (p1 XOR ks) XOR (p2 XOR ks) = p1 XOR p2
p2 = (c1 XOR c2) XOR p1
```
""")
    if not os.path.exists(ctx.file("attack.py")):
        ctx.write("attack.py", ATTACK_SRC)


# ---------------------------------------------------------------- 判分

def _load_student(ctx):
    import importlib.util
    path = ctx.file("attack.py")
    spec = importlib.util.spec_from_file_location("l12_attack", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def verify(ctx, submission: str):
    sub = submission.strip()
    if sub != ctx.flag:
        if sub.upper().startswith("DSEC{"):
            return False, ("值不对。多半是尾部的填充字符没处理，或者你解的是诱饵那一对。"
                           "先确认 nonce 分组与“哪一对有明文”。")
        return False, "应提交 DSEC{...}；它由 attack.py 解出。"

    try:
        mod = _load_student(ctx)
    except Exception as exc:  # noqa: BLE001
        return False, f"提交的编号对了，但 attack.py 加载失败：{type(exc).__name__}: {exc}"
    if not callable(getattr(mod, "recover", None)):
        return False, "attack.py 里没有 recover() 函数。"

    # 新随机用例：同一 nonce、两条随机明文，考察你的实现是否真的通用
    key = os.urandom(16)
    nonce = os.urandom(6)
    p_a = ("known:%s" % os.urandom(16).hex()).encode()      # 比 p_b 长，便于截取
    p_b = ("TARGET:%s" % os.urandom(8).hex()).encode()
    c1 = _encrypt(key, nonce, p_a)
    c2 = _encrypt(key, nonce, p_b)
    try:
        got = mod.recover(c1, c2, p_a)
    except Exception as exc:  # noqa: BLE001
        return False, f"recover() 在新用例上抛异常：{type(exc).__name__}: {exc}"
    if bytes(got) != p_b:
        return False, ("recover() 在新的一对密文上结果不对 —— 说明实现只对当前这份数据成立。"
                       "检查是否把 c1/c2/已知明文的顺序搞反，或对长度做了假设。")

    return True, ("nonce 重用被真正利用：恢复出机密，且 recover() 在全新用例上成立。"
                  "这说明你掌握的是原理，不是这一个答案。")
