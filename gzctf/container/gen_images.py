#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""为"容器形态"的关卡生成 Dockerfile 与构建命令（不依赖第三方工具）。

用法：
  python gen_images.py            # 生成 gzctf/container/images/lXX/Dockerfile + build.ps1/.sh
  python gen_images.py --build    # 生成后立刻调用 docker 构建（需要 Docker）
"""
from __future__ import annotations

import argparse
import os
import shutil
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
GZ = os.path.dirname(HERE)
PROJECT = os.path.dirname(GZ)
RANGE = os.path.join(PROJECT, "range")
OUT = os.path.join(HERE, "images")

sys.path.insert(0, GZ)
from build_pack import CONTAINER_SPEC, PLAN, _load_levels  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--build", action="store_true")
    args = ap.parse_args()

    tpl = open(os.path.join(HERE, "Dockerfile.tmpl"), encoding="utf-8").read()
    made = []
    for lv in _load_levels():
        rid, slug = lv["rid"], lv["slug"]
        if PLAN.get(rid, ("", "", ""))[1] != "container":
            continue
        rel = os.path.relpath(lv["dir"], PROJECT).replace("\\", "/")
        d = os.path.join(OUT, rid)
        os.makedirs(d, exist_ok=True)
        open(os.path.join(d, "Dockerfile"), "w", encoding="utf-8", newline="\n").write(
            tpl.replace("__PATH__", rel).replace("__LEVEL__", slug))
        made.append((rid, slug, rel))

    ps = ["# auto-generated: build all container challenge images (requires Docker)",
          "$ErrorActionPreference = 'Stop'",
          f"Set-Location '{PROJECT}'"]
    sh = ["#!/usr/bin/env bash", "set -euo pipefail", f"cd '{PROJECT}'"]
    for rid, slug, rel in made:
        tag = f"dsec-range/{rid}:latest"
        ctx_dockerfile = os.path.join("gzctf", "container", "images", rid, "Dockerfile").replace("\\", "/")
        ps.append(f'docker build -f "{ctx_dockerfile}" -t {tag} .')
        sh.append(f'docker build -f "{ctx_dockerfile}" -t {tag} .')
    open(os.path.join(OUT, "build.ps1"), "w", encoding="utf-8", newline="\r\n").write("\n".join(ps) + "\n")
    open(os.path.join(OUT, "build.sh"), "w", encoding="utf-8", newline="\n").write("\n".join(sh) + "\n")

    print(f"生成 {len(made)} 个 Dockerfile 到 {OUT}")
    for rid, slug, rel in made:
        spec = CONTAINER_SPEC if isinstance(CONTAINER_SPEC, dict) else {}
        port = spec.get("port", 80)
        mem = spec.get("memory", 256)
        print(f"  dsec-range/{rid}:latest  ← {rel}   port={port} mem={mem}MB")
    print("构建：pwsh gzctf/container/images/build.ps1   （或 bash build.sh）")
    if args.build:
        if not shutil.which("docker"):
            print("✗ 未安装 Docker，跳过构建（镜像构建需在有 Docker 的机器上执行）")
            return 3
        import subprocess
        r = subprocess.call(["powershell", "-NoProfile", "-File", os.path.join(OUT, "build.ps1")])
        return r
    return 0


if __name__ == "__main__":
    sys.exit(main())
