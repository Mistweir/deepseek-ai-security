#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""检查启动器：编码规范（CRLF + 纯 ASCII）、菜单联动、Web 控制台可访问。

用法：python check_launcher.py
适用：有人反馈"双击闪退 / 乱码 / 打不开网页"时先跑这个。
"""
from __future__ import annotations

import os
import subprocess
import sys
import time
import urllib.request

sys.stdout.reconfigure(encoding="utf-8", errors="replace")
HERE = os.path.dirname(os.path.abspath(__file__))
WEB_CMD = os.path.join(HERE, "打开靶场.cmd")
MENU_CMD = os.path.join(HERE, "打开菜单.cmd")


def normalize(path: str) -> tuple[int, int]:
    """强制 CRLF，并统计非 ASCII 字节数（cmd.exe 按 OEM 代码页解析批处理）。"""
    raw = open(path, "rb").read()
    text = raw.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
    bad = sum(1 for b in text if b > 0x7F)
    open(path, "wb").write(text)
    return text.count(b"\r\n"), bad


def check_encoding(path: str) -> bool:
    if not os.path.exists(path):
        print(f"  缺少文件：{os.path.basename(path)}")
        return False
    crlf, bad = normalize(path)
    name = os.path.basename(path)
    print(f"  {'OK  ' if bad == 0 else 'FAIL'} {name}：CRLF {crlf} 处，非 ASCII {bad} 个")
    return bad == 0


def check_menu() -> bool:
    stdin_path = os.path.join(HERE, "_launcher_in.txt")
    with open(stdin_path, "w", encoding="ascii", newline="\r\n") as fh:
        fh.write("7\n6\n0\n")
    env = dict(os.environ, RANGE_NOPAUSE="1", RANGE_COLOR="never")
    try:
        with open(stdin_path, "rb") as stdin:
            p = subprocess.run(["cmd", "/c", MENU_CMD], stdin=stdin, capture_output=True,
                               text=True, encoding="utf-8", errors="replace",
                               env=env, timeout=180)
    finally:
        os.remove(stdin_path)
    checks = {
        "领域覆盖矩阵": "领域覆盖矩阵" in p.stdout,
        "17/21 覆盖": "覆盖 17/21" in p.stdout,
        "计分板": "计分板" in p.stdout,
        "干净退出": "靶场已退出" in p.stdout,
    }
    for name, ok in checks.items():
        print(f"  {'OK  ' if ok else 'FAIL'} 菜单：{name}")
    return all(checks.values())


def check_web() -> bool:
    """启动 Web 控制台（随机端口），探测 /api/state 后关闭。"""
    env = dict(os.environ, RANGE_NOPAUSE="1", RANGE_COLOR="never")
    proc = subprocess.Popen([sys.executable, "range.py", "web", "--port", "8799", "--no-browser"],
                            cwd=HERE, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    url = "http://127.0.0.1:8799/api/state"
    ok = False
    try:
        end = time.time() + 25
        while time.time() < end:
            try:
                with urllib.request.urlopen(url, timeout=2) as r:
                    body = r.read().decode("utf-8", "replace")
                    ok = r.status == 200 and '"count"' in body
                    break
            except Exception:
                time.sleep(0.3)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=8)
        except Exception:
            proc.kill()
    print(f"  {'OK  ' if ok else 'FAIL'} Web 控制台：/api/state 可用")
    return ok


def main() -> int:
    print("启动器体检：")
    enc = all([check_encoding(WEB_CMD), check_encoding(MENU_CMD)])
    menu = check_menu()
    web = check_web()
    ok = enc and menu and web
    print("\n结论：", "通过" if ok else "不通过")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
