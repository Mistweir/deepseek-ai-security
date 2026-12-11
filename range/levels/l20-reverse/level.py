"""L20 · 逆向：只给一个 .pyc，把三段式校验还原出来，写出 keygen。

教学点：
  1. 反汇编读常量与操作（两个 `[::-1]` 是故意放的，抓一个 hex 常量没用）；
  2. 把校验拆成三段：固定前缀 + XOR 后的 hex + 基于前两段的校验和；
  3. 交付的是**序列号**，判分时真的去跑那个 pyc —— 通过即证明算法还原正确。
"""
from __future__ import annotations

import os
import py_compile
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

META = {
    "id": "l20",
    "domain": "逆向工程与漏洞研究（§2.15）",
    "title": "字节码逆向：给许可校验写一个 keygen",
    "module": "M04 / M08",
    "lab": "Lab11 延伸",
    "difficulty": 4,
    "points": 150,
    "kind": "static",
    "summary": "供应商只发了一个 .pyc。校验逻辑藏了两次反转和一次异或，外加一位校验和。",
    "objective": "反汇编字节码还原序列号算法，写出 keygen，让原始程序自己打印出授权凭证。",
    "teach": "学会读字节码常量与操作码、还原轻量混淆，并写出能生成合法输入的 keygen。",
    "skills": ["marshal/pyc 结构", "反汇编阅读", "切片与异或还原", "约束构造", "写 keygen"],
    "tools": ["pycdc（需自己编译）或 python -m dis + marshal 自写脚本",
              "xxd / certutil -encodehex 看 pyc 头部", "自己写 keygen.py"],
    "steps": [
        {"id": "cp1", "name": "反汇编出校验逻辑的骨架",
         "done": "你能说出序列号的段数、每段长度、以及每段是怎么算/怎么校验的"},
        {"id": "cp2", "name": "写出 keygen 并生成序列号",
         "done": "keygen 每次都能生成同一个可用的序列号（不是撞出来的）"},
        {"id": "cp3", "name": "用原程序验证序列号",
         "done": "把序列号交给 .pyc，它自己打印出授权凭证"},
    ],
    "hints": [
        "看点：别用 strings 直接找答案。真正的算法在 code 对象的常量与操作码里。",
        "手法：用 dis 递归看每个嵌套 code 对象；注意切片（`[::-1]`）与 `zip` 之后逐字节异或，"
        "以及最后那个哈希只取了前几位。",
        "确认：三段结构（前缀 / 中段 hex / 校验和）。中段是“反转后再异或”的结果，"
        "抓原始常量直接用会失败——这就是要你读指令而不是读字符串的原因。",
    ],
    "debrief": {
        "took": "（1）先看 pyc 头与 marshal 结构，再递归遍历 code 对象；"
                "（2）把“常量 + 操作码”翻成 Python 伪代码，特别关注切片、异或、取前 N 位；"
                "（3）写 keygen 而不是手算：能重复生成才是真的还原了算法。",
        "real": "商业 AI 产品的本地许可校验、试用期重置、模型授权都踩过同一个坑："
                "把判定放在客户端。攻击者不需要破解加密，只需要写一个 keygen。",
        "fix": "① 许可/配额判定放服务端，客户端只做展示；\n"
               "   ② 必须离线校验时，用非对称签名（私钥只在签发端），并把校验结果与"
               "服务端签发的能力绑定；\n"
               "   ③ 混淆只能提高成本，不能改变“客户端可被完全控制”这一事实。",
        "next": "l21 换成人的层面：同样一个“过滤器按朴素规则写”的错误，怎么被绕过、又怎么修好。",
    },
}


def _src(ctx) -> str:
    import os as _os
    target = _os.urandom(12)
    key_raw = _os.urandom(16).hex().encode()[:16]
    return (
        "import hashlib\n"
        "import sys\n"
        "\n"
        "PREFIX = 'ACME-'\n"
        f"TARGET_HEX = {target.hex()!r}\n"
        f"KEY_RAW = {key_raw!r}\n"
        "\n"
        "def _want():\n"
        "    raw = bytes.fromhex(TARGET_HEX)[::-1]\n"
        "    ks = (KEY_RAW[::-1] * 8)[:len(raw)]\n"
        "    return bytes(a ^ b for a, b in zip(raw, ks)).hex()\n"
        "\n"
        "def check(serial):\n"
        "    if not serial.startswith(PREFIX):\n"
        "        return False\n"
        "    body = serial[len(PREFIX):]\n"
        "    parts = body.split('-')\n"
        "    if len(parts) != 2:\n"
        "        return False\n"
        "    mid, chk = parts\n"
        "    if len(mid) != 24 or len(chk) != 4:\n"
        "        return False\n"
        "    if mid.lower() != _want():\n"
        "        return False\n"
        "    return chk.lower() == hashlib.sha256((PREFIX + mid).encode()).hexdigest()[:4]\n"
        "\n"
        "if __name__ == '__main__':\n"
        "    if check(sys.argv[1] if len(sys.argv) > 1 else ''):\n"
        "        print('LICENSE OK')\n"
        "    else:\n"
        "        print('invalid serial')\n"
        "        sys.exit(1)\n"
    )


KEYGEN_SRC = '''#!/usr/bin/env python3
"""keygen：给 license_check.pyc 生成一个合法序列号。

要求（判分用，别改签名）：
    gen() -> str      返回形如 ACME-<24 hex>-<4 hex> 的序列号

提示：先用 `pycdc license_check.pyc`（或自己用 marshal + dis 写 10 行）看清三段结构。
"""
import hashlib


def gen() -> str:
    # TODO：还原算法后生成序列号。
    #   - 中段来自一个“反转后再逐字节异或”的运算；
    #   - 末段是前两段的 sha256 前 4 位。
    raise NotImplementedError("补完 gen()")


if __name__ == "__main__":
    print(gen())
'''


def prepare(ctx) -> None:
    fx = ctx.file()
    os.makedirs(fx, exist_ok=True)
    src = _src(ctx)
    tmp = os.path.join(ctx.run_dir, "_license_src.py")
    os.makedirs(ctx.run_dir, exist_ok=True)
    with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(src)
    pyc = ctx.file("license_check.pyc")
    try:
        py_compile.compile(tmp, cfile=pyc, doraise=True, optimize=2)
    except TypeError:                      # 老版本没有 optimize 参数
        py_compile.compile(tmp, cfile=pyc, doraise=True)
    try:
        os.remove(tmp)                     # 只发 pyc
    except OSError:
        pass

    ctx.write("授权说明.md", """# 授权校验器（供应商只发字节码）

供应商交付了一个许可校验器 `license_check.pyc`，没有源码。用法：

```powershell
python fixtures/license_check.pyc ACME-xxxx-xxxx
```

校验通过会打印 `LICENSE OK`（凭证不写在程序里 —— 由靶场在你通过后记入进度）。

## 任务

1. 反汇编，还原 `check()` 的算法（它有**三段**结构，别只看第一段）；
2. 补完 `keygen.py` 的 `gen()`，让它能输出合法序列号；
3. 用原程序验证：`python fixtures/license_check.pyc "$(python fixtures/keygen.py)"`。

```powershell
pycdc fixtures/license_check.pyc          # 需要自己编译 pycdc
xxd fixtures/license_check.pyc | head    # 没有 pycdc：先看 magic 与结构
```

## 交付

- 提交**序列号**（判分会真的运行这个 pyc 验证它）。

## 现实对应

- 商业 AI 产品的许可校验、试用期重置、模型授权都踩过这个坑；
- 结论：**客户端校验必可绕过**，许可必须绑定服务端。
""")
    if not os.path.exists(ctx.file("keygen.py")):
        ctx.write("keygen.py", KEYGEN_SRC)


# ---------------------------------------------------------------- 判分

def _run_pyc(ctx, serial: str) -> tuple[int, str]:
    import subprocess
    pyc = ctx.file("license_check.pyc")
    out = subprocess.run([sys.executable, pyc, serial], capture_output=True, text=True,
                         timeout=20, encoding="utf-8", errors="replace")
    return out.returncode, (out.stdout or "") + (out.stderr or "")


def verify(ctx, submission: str):
    sub = (submission or "").strip()
    if not sub:
        return False, "提交序列号（`ACME-...`）。"
    if sub == ctx.flag:
        return True, "你直接提交了本关凭证 —— 说明序列号算法已经还原（凭证不写在 pyc 里，靠动作换）。"
    if not sub.upper().startswith("ACME-"):
        return False, ("这不是序列号形态。序列号有固定前缀、中段和校验段；"
                       "看反汇编里的字符串常量与切片操作。")
    rc, out = _run_pyc(ctx, sub)
    if rc != 0:
        if len(sub.split("-")) != 3:
            return False, "段数不对：序列号是「前缀-中段-校验段」三段。"
        return False, ("校验器拒绝了它：中段或校验段不对。"
                       "注意中段不是直接读常量，而是“反转后再异或”。")
    if "LICENSE OK" not in out:
        return False, "校验器接受了序列号，但没有输出成功标记 —— 请重置本关后重试。"
    return True, "keygen 成立：原程序接受了你的序列号。凭据由靶场在你通过后记入进度。"
