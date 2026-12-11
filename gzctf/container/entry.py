#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""统一容器入口：
  - 服务型关卡（有 target.py）→ 直接跑 target.py（交互式 Web 靶标）
  - 文件分析型关卡（无 target.py）→ 跑 challenge_server.py（物料下载 + 答案校验，做对才给 flag）
"""
from __future__ import annotations

import os
import subprocess
import sys

APP = "/app" if os.path.isdir("/app") else os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, APP)

FLAG = (os.environ.get("GZCTF_FLAG") or os.environ.get("DSEC_FLAG") or "DSEC{dev-local}").strip()


def _resolve_level_dir() -> str:
    cands = [os.environ.get("DSEC_LEVEL"), os.path.join(APP, "level"), "/app/level",
             os.path.join(APP, "..", "levels")]
    for c in cands:
        if c and os.path.exists(os.path.join(c, "level.py")):
            return os.path.abspath(c)
    raise SystemExit(f"找不到关卡目录（尝试过：{[c for c in cands if c]}）")


LEVEL_DIR = _resolve_level_dir()
RUN_DIR = os.environ.get("DSEC_RUN", "/tmp/dsec")
os.makedirs(RUN_DIR, exist_ok=True)
PORT = os.environ.get("DSEC_PORT", "80")

has_target = os.path.exists(os.path.join(LEVEL_DIR, "target.py"))
script = os.path.join(LEVEL_DIR, "target.py") if has_target else os.path.join(APP, "challenge_server.py")

env = dict(os.environ)
env["PYTHONPATH"] = APP + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
env["PYTHONIOENCODING"] = "utf-8"
env["GZCTF_FLAG"] = FLAG
env["DSEC_LEVEL"] = LEVEL_DIR
env["DSEC_RUN"] = RUN_DIR

args = [sys.executable, script, "--port", PORT, "--flag", FLAG,
        "--events", os.path.join(RUN_DIR, "events.jsonl"), "--run", RUN_DIR]

print(f"[entry] level={os.path.basename(LEVEL_DIR)} mode={'service' if has_target else 'artifact'} "
      f"port={PORT} flag_len={len(FLAG)}", flush=True)
sys.stdout.flush()
sys.exit(subprocess.call(args, env=env))
