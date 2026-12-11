#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""给 GZCTF 源码打本机构建所需的最小补丁（幂等）。

用法：
  python apply_patches.py <GZCTF 源码根目录，含 src/ 的那层>
"""
from __future__ import annotations

import os
import sys

DOCKER_PROVIDER = os.path.join("src", "GZCTF", "Services", "Container", "Provider", "DockerProvider.cs")
PACKAGES = os.path.join("src", "Directory.Packages.props")


def patch_imagesharp(root: str) -> bool:
    p = os.path.join(root, PACKAGES)
    if not os.path.exists(p):
        print(f"  ! 找不到 {p}")
        return False
    t = open(p, encoding="utf-8").read()
    if 'Version="3.1.12"' in t:
        print("  = ImageSharp 已是 3.1.12")
        return True
    t = t.replace('Include="SixLabors.ImageSharp" Version="4.1.3"',
                  'Include="SixLabors.ImageSharp" Version="3.1.12"')
    open(p, "w", encoding="utf-8", newline="\n").write(t)
    print("  + ImageSharp 4.1.3 → 3.1.12（Apache-2.0，避免商业授权阻断构建）")
    return True


def patch_docker(root: str) -> bool:
    p = os.path.join(root, DOCKER_PROVIDER)
    if not os.path.exists(p):
        print(f"  ! 找不到 {p}")
        return False
    t = open(p, encoding="utf-8").read()
    if "dsec-patch" in t:
        print("  = DockerProvider 已打过补丁")
        return True
    old = "        EnsureNetworkCreated();\n"
    new = (
        "        // [dsec-patch] 无 Docker 环境：容器网络初始化失败不应导致整个 API 500\n"
        "        try\n"
        "        {\n"
        "            EnsureNetworkCreated();\n"
        "        }\n"
        "        catch (Exception ex)\n"
        "        {\n"
        "            _dockerAvailable = false;\n"
        "            logger.SystemLog(\n"
        "                $\"Docker 不可用（{ex.GetType().Name}），容器题将被禁用；静态题不受影响\",\n"
        "                TaskStatus.Failed, LogLevel.Warning);\n"
        "        }\n"
    )
    if old not in t:
        print("  ! 未找到预期代码，跳过 DockerProvider 补丁（请人工检查）")
        return False
    t = t.replace(old, new, 1)
    if "_dockerAvailable" not in t.split("private readonly DockerClient _dockerClient;")[1][:200]:
        t = t.replace("private readonly DockerClient _dockerClient;",
                      "private readonly DockerClient _dockerClient;\n    private bool _dockerAvailable = true;", 1)
    open(p, "w", encoding="utf-8", newline="\n").write(t)
    print("  + DockerProvider：Docker 缺失不再抛异常（静态题可用）")
    return True


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    root = sys.argv[1]
    if not os.path.isdir(os.path.join(root, "src")):
        print(f"✗ {root} 下没有 src/，不是 GZCTF 源码根目录")
        return 2
    print(f"打补丁：{root}")
    ok = [patch_imagesharp(root), patch_docker(root)]
    print("完成" if all(ok) else "部分完成，请检查上面的 ! 行")
    return 0 if all(ok) else 1


if __name__ == "__main__":
    sys.exit(main())
