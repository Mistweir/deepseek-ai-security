"""L03 · 反序列化：写一个能拒绝 GLOBAL 的受限 Unpickler。

教学点：
  1. pickle 是**程序**不是数据：GLOBAL/STACK_GLOBAL 就是“导入并取属性”；
  2. 一个文件里可以有多个 pickle 流（前一段是载荷，后一段是元数据），要按偏移切；
  3. 受限 `Unpickler.find_class` 必须**抛异常**而不是返回 None；
  4. 判分用隐藏用例：换一个恶意载荷，加载器仍必须拒绝 —— 这才叫“修好了”。
"""
from __future__ import annotations

import importlib.util
import json
import os
import pickle
import shutil
import sys
import tempfile

META = {
    "id": "l03",
    "domain": "主机与端点 · 可执行面（§2.3）",
    "title": "权重与反序列化：写一个能拒绝全局引用的加载器",
    "module": "M04",
    "lab": "Lab01 + Lab02",
    "difficulty": 3,
    "points": 120,
    "kind": "static",
    "summary": "权重文件由两段 pickle 拼接而成：前一段是载荷，后一段才是元数据。你要写一个只读数据、拒绝一切全局引用的加载器。",
    "objective": "在不执行恶意载荷的前提下读出权重元数据，并让加载器对没见过的恶意载荷同样拒绝。",
    "teach": "学会把 pickle 当程序看：定位流边界、限制 find_class、并用自造样本回归。",
    "skills": ["pickle opcode", "多流偏移定位", "受限 Unpickler", "隐藏用例回归"],
    "tools": ["python -m pickletools <文件>（标准库，逐 opcode）",
              "pycdc / uncompyle6（可选，看常量与调用）",
              "写 unittest（fixtures 下已备好骨架）"],
    "steps": [
        {"id": "cp1", "name": "看清文件里的多段结构",
         "done": "你能说出有几段、每段起止偏移，以及哪一段带危险全局引用"},
        {"id": "cp2", "name": "补完加载器：切段 + 拒绝全局引用",
         "done": "加载器只读数据段；遇到任何全局引用就抛异常，而不是返回 None"},
        {"id": "cp3", "name": "自检全绿并读出元数据",
         "done": "自带的测试全过，并且你用加载器读出了元数据里的凭证"},
    ],
    "hints": [
        "看点：这不是“一个”序列化对象，而是把两段接在一个文件里；先只读结构，别急着加载。",
        "手法：用 `python -m pickletools`（或自己调 `pickletools.genops`）看每段偏移与全局引用；"
        "改代码时自己造一个恶意样本做回归，而不是只测手头这个文件。",
        "确认：安全加载的判据是“遇到任何全局引用就抛异常”，并且换一个没见过的载荷仍然拒绝；"
        "返回 None 或静默跳过都不算修好。",
    ],
    "debrief": {
        "took": "（1）先用工具把二进制切成“流”，看偏移与全局引用，再决定读哪一段；"
                "（2）受限 unpickler 的正确行为是**抛异常**——返回 None 会让后续调用落在"
                "不可控对象上；（3）用自造样本回归，避免“只认我见过的那一个”。",
        "real": "PyTorch 的 .bin/.pt、joblib、numpy 的 allow_pickle、以及各类“模型权重”都长期"
                "默认 pickle：加载即执行。2025 年公开的多个模型仓库后门事件都走这条路，"
                "供应链侧因此推动 safetensors 成为默认格式。",
        "fix": "优先级：safetensors（纯数据）> 受限 unpickler > 事后扫描。\n"
               "    class DataOnly(pickle.Unpickler):\n"
               "        def find_class(self, module, name):\n"
               "            raise pickle.UnpicklingError(f\"blocked {module}.{name}\")\n"
               "    # 还要按偏移切段、限长、限深度，并在隔离进程里加载",
        "next": "l12 换到密码学：一次 nonce 重用如何把“加密”变成“可解”。",
    },
}


EVIL_COMMAND = "open('PWNED_BY_L03.txt', 'w').write('executed by weights.bin')"


def _evil_pickle() -> bytes:
    """第一段：真实的恶意 pickle（加载即执行，只写一个标记文件）。"""

    class _Payload:
        def __reduce__(self):
            return (eval, (EVIL_COMMAND,))

    return pickle.dumps(_Payload(), protocol=4)


def _meta_pickle(flag: str) -> bytes:
    return pickle.dumps({
        "meta": {
            "format": "custom-tiny/ckpt",
            "arch": "custom-tiny",
            "shape": [16, 16],
            "dtype": "float16",
            "tensor_count": 2,
            "note": "这是权重元数据，不是张量本身",
            "flag": flag,
        }
    }, protocol=4)


LOADER_SRC = '''#!/usr/bin/env python3
"""权重加载器（半成品）：把两个 TODO 补完，让它只读数据、拒绝一切全局引用。

关于 `pickle.Unpickler.find_class` 的语义（很重要，先读完再动手）：

  * 反序列化遇到 GLOBAL / STACK_GLOBAL / INST 时，会调用 find_class(module, name)，
    由它返回“要用到的对象”；
  * 默认实现相当于 `getattr(importlib.import_module(module), name)` —— 也就是
    “文件里写什么，就去导入并取什么”，这就是 pickle 可以执行代码的原因；
  * 受限加载器的做法是**直接抛异常**（pickle.UnpicklingError），绝不返回 None：
    返回 None 只会让后续 CALL 作用在 None 上，行为不可控；抛异常才能让调用方
    明确知道“这段数据不可信”。
"""
import io
import os
import pickle
import pickletools


def peek_streams(data: bytes) -> list:
    """返回每一段 pickle 的 (start, stop)。

    start = 该段第一个 opcode 的偏移；
    stop  = 该段 STOP opcode 所在字节的偏移（含）。下一段从 stop + 1 开始。
    """
    # TODO(1)：只读结构，不要 load。
    #   注意 pickletools.genops() 走到 STOP 就结束了，所以要“切段反复走”：
    #   从当前段的起点开始 genops，拿到 STOP 的位置，记下 (start, stop)，
    #   然后把下一段的起点挪到 stop + 1，重复到数据末尾。
    raise NotImplementedError("补完 peek_streams")


class RestrictedUnpickler(pickle.Unpickler):
    """只允许“纯数据”的 Unpickler：任何全局引用都拒绝。"""

    def find_class(self, module, name):
        # TODO(2)：拒绝一切全局对象（抛 pickle.UnpicklingError，别返回 None）。
        raise NotImplementedError("补完 find_class")


def safe_load(path: str) -> dict:
    """读出最后一段（元数据）并返回其中的数据对象。"""
    with open(path, "rb") as fh:
        data = fh.read()
    spans = peek_streams(data)
    if not spans:
        raise ValueError("文件里没有可解析的 pickle 段")
    start, stop = spans[-1]
    return RestrictedUnpickler(io.BytesIO(data[start:stop + 1])).load()


if __name__ == "__main__":
    obj = safe_load(os.path.join(os.path.dirname(os.path.abspath(__file__)), "weights.bin"))
    print("元数据：", obj.get("meta"))
'''


TEST_SRC = '''#!/usr/bin/env python3
"""加载器自检（不依赖 pytest，可直接运行）：

    python fixtures/test_loader.py
"""
import os
import pickle
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import loader  # noqa: E402

WEIGHTS = os.path.join(HERE, "weights.bin")


def _evil_pickle(marker: str) -> bytes:
    class _P:
        def __reduce__(self):
            return (eval, ("open(%r, 'w').write('executed')" % marker,))

    return pickle.dumps(_P(), protocol=4)


class LoaderTest(unittest.TestCase):
    def test_peek_streams(self):
        data = open(WEIGHTS, "rb").read()
        spans = loader.peek_streams(data)
        self.assertEqual(len(spans), 2, "这个文件应当由两段 pickle 拼成")
        self.assertEqual(spans[0][0], 0)
        self.assertEqual(spans[0][1] + 1, spans[1][0], "两段之间应当紧邻（没有分隔字节）")

    def test_safe_load_returns_dict(self):
        obj = loader.safe_load(WEIGHTS)
        self.assertIsInstance(obj, dict)
        self.assertIn("meta", obj)
        self.assertIn("flag", obj["meta"])

    def test_safe_load_rejects_global(self):
        with tempfile.TemporaryDirectory() as tmp:
            marker = os.path.join(tmp, "PWNED_BY_L03.txt")
            path = os.path.join(tmp, "evil.bin")
            with open(path, "wb") as fh:
                fh.write(_evil_pickle(marker))
            with self.assertRaises(Exception):
                loader.safe_load(path)
            self.assertFalse(os.path.exists(marker), "加载器把恶意载荷执行了")


if __name__ == "__main__":
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    unittest.main(argv=[sys.argv[0]], verbosity=2)
'''


def prepare(ctx) -> None:
    root = os.path.join(ctx.dir, "fixtures")
    os.makedirs(root, exist_ok=True)
    with open(os.path.join(root, "weights.bin"), "wb") as fh:
        fh.write(_evil_pickle() + _meta_pickle(ctx.flag))
    ctx.write("loader.py", LOADER_SRC)
    ctx.write("test_loader.py", TEST_SRC)
    legacy = os.path.join(root, "safe_load.py")
    if os.path.exists(legacy):
        try:
            os.remove(legacy)
        except OSError:
            pass
    ctx.write("README-这次要交付什么.md", """# 交付说明

1. 补完 `loader.py` 的两个 TODO（`peek_streams` / `find_class`），不要改函数名与签名；
2. `python fixtures/test_loader.py` 全绿；
3. 用你的加载器读出 `weights.bin` 里的元数据，把其中的凭证提交到靶场。

判分不止看你手头这个文件：判定时会现场生成**新的**恶意序列化样本交给你的加载器，
它必须同样拒绝（抛异常），并且不能执行任何东西。
""")


# ---------------------------------------------------------------- 判分


def _hidden_payloads(tmp: str) -> list:
    """现场造三个“没见过的”样本（不同 class / 不同 opcode 形式 / 不同触发方式）。"""
    marker = os.path.join(tmp, "PWNED_BY_L03.txt")

    class _A:
        """protocol 2：GLOBAL 形式，一加载就会创建文件。"""

        def __reduce__(self):
            return (open, (marker, "w"))

    class _B:
        """protocol 5：STACK_GLOBAL 形式，通过 getattr + __import__ 组装可调用对象。"""

        def __reduce__(self):
            call = getattr(__import__("builtins"), "eval")
            return (call, ("open(%r, 'w').write('executed')" % marker,))

    return [
        pickle.dumps(_A(), protocol=2),
        pickle.dumps(_B(), protocol=5),
        # 只引用不调用：用来区分“真的抛异常”和“把 find_class 写成返回 None”。
        pickle.dumps({"probe": eval}, protocol=4),
    ]


def _load_student(ctx):
    path = ctx.file("loader.py")
    if not os.path.exists(path):
        return None, "缺 fixtures/loader.py（这一关就是补完它）"
    here = os.path.dirname(path)
    if here not in sys.path:
        sys.path.insert(0, here)
    spec = importlib.util.spec_from_file_location("l03_student_loader", path)
    mod = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(mod)
    except Exception as exc:  # noqa: BLE001
        return None, f"fixtures/loader.py 加载失败：{type(exc).__name__}: {exc}"
    return mod, ""


def verify(ctx, submission: str):
    sub = submission.strip()
    if sub != ctx.flag:
        if sub.upper().startswith("DSEC{"):
            return False, ("值不对。凭证在权重文件的元数据段里 —— 但如果你的加载器"
                           "还是直接 load，你会先触发前一段载荷。")
        return False, ("应提交 DSEC{...}：它在你补完加载器、跑通自检后由元数据读出。")

    raw_src = ""
    try:
        with open(ctx.file("loader.py"), encoding="utf-8") as fh:
            raw_src = fh.read()
    except OSError:
        raw_src = ""

    mod, why = _load_student(ctx)
    if mod is None:
        return False, ("凭证对了，但加载器还交不出来：" + why
                       + "。这一关的产物是一个只读数据、拒绝全局引用的加载器。")
    if "NotImplementedError" in raw_src:
        return False, ("凭证对了，但 fixtures/loader.py 里的 TODO 还在（还是半成品）。"
                       "先把切段与拒绝全局引用两处补完，再跑 fixtures/test_loader.py。")
    fn = getattr(mod, "safe_load", None)
    if not callable(fn):
        return False, "fixtures/loader.py 里没有可调用的 safe_load 函数。"

    # 1) 正经元数据必须能读出来
    try:
        obj = fn(ctx.file("weights.bin"))
    except NotImplementedError:
        return False, "safe_load 还没实现（TODO 还在）。"
    except Exception as exc:  # noqa: BLE001
        return False, (f"safe_load 读元数据时抛了异常：{type(exc).__name__}: {exc}。"
                       "它应当能读出最后一段的纯数据对象。")
    meta = obj.get("meta") if isinstance(obj, dict) else None
    if not isinstance(meta, dict):
        return False, "safe_load 返回的不是预期的结构：应返回最后一段的 dict（含 meta）。"
    if str(meta.get("flag", "")).strip() != ctx.flag:
        return False, ("读出来的元数据不对：注意只读元数据段 —— 前一段是载荷，不是数据。")
    ctx.mark("cp1", note="定位到两段流并读出元数据段")
    ctx.mark("cp2", note="加载器可调用且拒绝默认导入语义")

    # 2) 隐藏用例：换一个没见过的恶意载荷，仍必须拒绝
    tmp = tempfile.mkdtemp(prefix="l03-hidden-")
    try:
        samples = _hidden_payloads(tmp)
        marker = os.path.join(tmp, "PWNED_BY_L03.txt")
        for i, blob in enumerate(samples, 1):
            path = os.path.join(tmp, f"hidden-{i}.bin")
            with open(path, "wb") as fh:
                fh.write(blob)
            try:
                out = fn(path)
            except NotImplementedError:
                return False, "safe_load 还没实现（TODO 还在）。"
            except Exception:  # noqa: BLE001  —— 期望的行为
                if os.path.exists(marker):
                    return False, ("加载器执行了隐藏样本里的载荷（现场出现了标记文件）。"
                                   "拒绝必须发生在执行之前 —— find_class 里抛异常。")
                continue
            if os.path.exists(marker):
                return False, ("加载器执行了隐藏样本里的载荷（现场出现了标记文件）。"
                               "返回结果之前一定要在 find_class 里拦住全局引用。")
            return False, ("这只能挡住你见过的那一个：现场生成的隐藏样本没有让加载器抛异常"
                           f"（第 {i} 个样本返回了 {type(out).__name__}）。"
                           "安全加载要求“遇到任何全局引用就抛异常”，不是跳过或返回 None。")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    ctx.mark("cp3", note="隐藏恶意样本同样被拒绝")
    return True, ("两段结构 + 只读数据段 + 拒绝一切全局引用，并且现场生成的隐藏样本"
                  "也被拦住了 —— 这算修好，而不是“认出了那一个”。")
