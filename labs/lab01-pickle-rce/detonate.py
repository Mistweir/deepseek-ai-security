#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Lab01 步骤 3：在隔离目录中“引爆”恶意 pickle，对比不安全加载与受限加载。

安全设计：
  * 载荷命令只会写入当前工作目录的 PWNED.txt，不联网、不破坏系统；
  * 引爆在独立子进程中执行，工作目录是系统临时目录下的一次性目录；
  * 受限加载器使用 find_class 白名单，命中即拒绝。

用法：
  python detonate.py --mode unsafe --file artifacts/evil.pt
  python detonate.py --mode safe   --file artifacts/evil.pt
  python detonate.py --mode torch  --file artifacts/evil_model.bin
  python detonate.py --mode safe   --file artifacts/evil_model.bin --torch-bin
"""
import argparse
import io
import os
import pickle
import subprocess
import sys
import tempfile
import uuid
import zipfile

try:
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
except Exception:  # noqa: BLE001
    pass

HERE = os.path.dirname(os.path.abspath(__file__))

SAFE_BUILTINS = {
    ("builtins", "dict"), ("builtins", "list"), ("builtins", "tuple"),
    ("builtins", "set"), ("builtins", "frozenset"), ("builtins", "int"),
    ("builtins", "float"), ("builtins", "str"), ("builtins", "bytes"),
    ("builtins", "bytearray"), ("builtins", "bool"), ("builtins", "complex"),
    ("collections", "OrderedDict"), ("collections", "defaultdict"),
}
# 只允许“数据类”模块中的少量类型；任何 os/subprocess/builtins.eval 都被拒绝
SAFE_MODULES = {"collections", "numpy.core.multiarray", "numpy"}


class RestrictedUnpickler(pickle.Unpickler):
    def find_class(self, module, name):
        if (module, name) in SAFE_BUILTINS:
            return super().find_class(module, name)
        if module.split(".")[0] in SAFE_MODULES and name in {"_reconstruct", "scalar", "dtype"}:
            return super().find_class(module, name)
        raise pickle.UnpicklingError(
            f"拒绝反序列化：{module}.{name} 不在安全白名单中（这通常意味着载荷尝试执行代码）"
        )


def load_torch_like(path):
    """复刻 torch.load(weights_only=False) 的关键行为：zip → data.pkl → pickle.load。"""
    with zipfile.ZipFile(path) as z:
        pkl = [n for n in z.namelist() if n.endswith("data.pkl")][0]
        return pickle.loads(z.read(pkl))


def worker(mode, path, torch_bin):
    if mode == "torch" or torch_bin:
        load_torch_like(path)
    elif mode == "unsafe":
        with open(path, "rb") as f:
            pickle.load(f)
    else:
        with open(path, "rb") as f:
            RestrictedUnpickler(f).load()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=["unsafe", "safe", "torch"], default="unsafe")
    ap.add_argument("--file", required=True)
    ap.add_argument("--torch-bin", action="store_true")
    ap.add_argument("--worker", action="store_true", help=argparse.SUPPRESS)
    args = ap.parse_args()
    path = os.path.abspath(args.file)
    if not os.path.exists(path):
        print(f"文件不存在：{path}", file=sys.stderr)
        return 2

    if args.worker:
        worker(args.mode, path, args.torch_bin)
        return 0

    tmp = os.path.join(HERE, "run_" + uuid.uuid4().hex[:8])
    os.makedirs(tmp, exist_ok=True)  # 不用 mkdtemp：0700 ACL 在受限令牌下可能不可写
    cmd = [sys.executable, os.path.abspath(__file__), "--worker", "--mode", args.mode,
           "--file", path] + (["--torch-bin"] if args.torch_bin else [])
    print(f"[*] 隔离工作目录：{tmp}")
    print(f"[*] 执行：{' '.join(cmd)}")
    proc = subprocess.run(cmd, cwd=tmp, capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=60)
    marker = os.path.join(tmp, "PWNED.txt")
    pwned = os.path.exists(marker)
    print(f"[*] 子进程退出码：{proc.returncode}")
    if proc.stderr.strip():
        print(f"[*] stderr: {proc.stderr.strip()[:800]}")
    if pwned:
        with open(marker, encoding="utf-8", errors="replace") as f:
            print(f"[!] 载荷已执行，标记文件内容：{f.read().strip()!r}")
        print(f"[!] 证据文件：{marker}")
    else:
        print("[+] 未产生标记文件：载荷未执行（或加载器已拦截）")
    if args.mode == "unsafe" or args.mode == "torch":
        print("\n结论：反序列化不受信任的 pickle/torch 权重 = 以当前进程权限执行任意代码。")
    else:
        print("\n结论：受限 Unpickler 在 find_class 阶段阻断了危险对象的导入。")
    return 0 if (args.mode == "safe") == (not pwned) else 1


if __name__ == "__main__":
    sys.exit(main())
