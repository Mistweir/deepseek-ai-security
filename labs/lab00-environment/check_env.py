#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Lab00：环境自检 + 课程伦理/范围确认。

运行：python check_env.py
"""
import json
import os
import platform
import sys

try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:  # noqa: BLE001
    pass

HERE = os.path.dirname(os.path.abspath(__file__))
LABS = os.path.dirname(HERE)


def main():
    print("=" * 60)
    print("DeepSeek 开源栈安全课程 · 环境自检")
    print("=" * 60)
    print(f"Python      : {sys.version.split()[0]}")
    print(f"Platform    : {platform.platform()}")
    print(f"Executable  : {sys.executable}")
    try:
        import numpy
        print(f"numpy       : {numpy.__version__}")
    except Exception:  # noqa: BLE001
        print("numpy       : 未安装（Lab09/Lab10 需要）")

    print("\n实验清单：")
    labs = sorted(d for d in os.listdir(LABS) if d.startswith("lab") and os.path.isdir(os.path.join(LABS, d)))
    for d in labs:
        readme = os.path.join(LABS, d, "README.md")
        exp = os.path.join(LABS, d, "expected-output.txt")
        print(f"  {d:32s} README={'Y' if os.path.exists(readme) else 'N'} expected={'Y' if os.path.exists(exp) else 'N'}")

    print("\n必备第三方依赖：无（仅标准库 + numpy）")
    print("\n合规确认（请阅读并遵守）：")
    print("  1. 只对自有/获授权系统测试；")
    print("  2. 所有实验使用合成数据/合成模型文件；")
    print("  3. 不将攻击代码用于未授权系统；")
    print("  4. 发现真实漏洞遵循负责任披露。")


if __name__ == "__main__":
    main()
