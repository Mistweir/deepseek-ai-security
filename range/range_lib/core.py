"""range_lib —— 导引式 AI 安全靶场公共库。

仅依赖 Python 标准库。提供：路径、状态、flag 派生、事件记录、端口与子进程管理、输出着色。
"""
from __future__ import annotations

import hmac
import hashlib
import importlib.util
import json
import os
import secrets
import socket
import subprocess
import sys
import time
import traceback
import unicodedata
from datetime import datetime, timezone

RANGE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PROJECT_DIR = os.path.dirname(RANGE_DIR)
LEVELS_DIR = os.path.join(RANGE_DIR, "levels")
PROLOGUE_DIR = os.path.join(RANGE_DIR, "prologue")
STATE_FILE = os.path.join(RANGE_DIR, "state.json")
SECRET_FILE = os.path.join(RANGE_DIR, ".secret")
RUN_DIR = os.path.join(RANGE_DIR, ".run")

IS_WIN = os.name == "nt"
_COLOR = None


# ---------------------------------------------------------------- 输出

def color_enabled() -> bool:
    global _COLOR
    if _COLOR is None:
        env = os.environ.get("RANGE_COLOR", "").strip().lower()
        if env in ("1", "true", "always"):
            _COLOR = True
        elif env in ("0", "false", "never"):
            _COLOR = False
        else:
            _COLOR = bool(getattr(sys.stdout, "isatty", lambda: False)()) and not os.environ.get("NO_COLOR")
    return _COLOR


_CODES = {
    "dim": "2", "bold": "1", "red": "31", "green": "32", "yellow": "33",
    "blue": "34", "magenta": "35", "cyan": "36", "grey": "90",
}


def c(text: str, *styles: str) -> str:
    if not color_enabled():
        return text
    codes = ";".join(_CODES[s] for s in styles if s in _CODES)
    return f"\x1b[{codes}m{text}\x1b[0m" if codes else text


def banner(title: str, sub: str = "") -> None:
    line = "═" * 68
    print()
    print(c(line, "cyan", "dim"))
    print(c(f"  {title}", "bold", "cyan"))
    if sub:
        print(c(f"  {sub}", "grey"))
    print(c(line, "cyan", "dim"))


def ok(msg: str) -> None:
    print(f"{c('[+]', 'green', 'bold')} {msg}")


def info(msg: str) -> None:
    print(f"{c('[*]', 'cyan')} {msg}")


def warn(msg: str) -> None:
    print(f"{c('[!]', 'yellow')} {msg}")


def err(msg: str) -> None:
    print(f"{c('[-]', 'red', 'bold')} {msg}")


def disp_width(text: str) -> int:
    w = 0
    for ch in text:
        w += 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1
    return w


def pad(text: str, width: int, align: str = "<") -> str:
    """按终端显示宽度补齐（中文按 2 列算）。"""
    text = str(text)
    gap = max(0, width - disp_width(text))
    if align == ">":
        return " " * gap + text
    if align == "^":
        left = gap // 2
        return " " * left + text + " " * (gap - left)
    return text + " " * gap


def trunc(text: str, width: int) -> str:
    text = str(text)
    while disp_width(text) > width and text:
        text = text[:-1]
    return text


# ---------------------------------------------------------------- 密钥与 flag

def ensure_secret() -> str:
    if os.path.exists(SECRET_FILE):
        with open(SECRET_FILE, "r", encoding="utf-8") as fh:
            val = fh.read().strip()
        if val:
            return val
    val = secrets.token_hex(32)
    with open(SECRET_FILE, "w", encoding="utf-8") as fh:
        fh.write(val + "\n")
    try:
        os.chmod(SECRET_FILE, 0o600)
    except Exception:
        pass
    return val


def flag_for(level_id: str) -> str:
    """每关一个稳定且不可猜的 flag（首次初始化时随机）。"""
    secret = ensure_secret().encode()
    mac = hmac.new(secret, f"flag:{level_id}".encode(), hashlib.sha256).hexdigest()[:12]
    return f"DSEC{{{level_id}-{mac}}}"


def flag_ok(submission: str, level_id: str) -> bool:
    sub = (submission or "").strip()
    return hmac.compare_digest(sub, flag_for(level_id))


# ---------------------------------------------------------------- 状态

_DEFAULT_STATE = {"version": 1, "created": None, "levels": {}, "history": []}


def load_state() -> dict:
    if os.path.exists(STATE_FILE):
        try:
            with open(STATE_FILE, "r", encoding="utf-8") as fh:
                st = json.load(fh)
            st.setdefault("levels", {})
            st.setdefault("history", [])
            return st
        except Exception:
            warn("state.json 损坏，已重建")
    st = dict(_DEFAULT_STATE)
    st["created"] = now_iso()
    return st


QUIET_SAVE = False  # selftest 置 True：只走内存状态，不污染真实进度


def save_state(st: dict) -> None:
    if QUIET_SAVE:
        return
    tmp = STATE_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(st, fh, ensure_ascii=False, indent=1)
    os.replace(tmp, STATE_FILE)


def now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def level_state(st: dict, rid: str) -> dict:
    return st["levels"].setdefault(rid, {"solved": False, "hints": 0, "checks": 0, "services": {}})


def solved_count(st: dict) -> int:
    return sum(1 for v in st["levels"].values() if v.get("solved"))


def total_score(st: dict, levels: list) -> tuple[int, int]:
    """返回 (当前得分, 满分)。"""
    score = total = 0
    by_id = {lv.rid: lv for lv in levels}
    for rid, ls in st["levels"].items():
        lv = by_id.get(rid)
        if not lv:
            continue
        total += lv.points
        if ls.get("solved"):
            score += max(0, lv.points - 5 * int(ls.get("hints", 0)))
    for lv in levels:
        if lv.rid not in st["levels"]:
            total += lv.points
    return score, total


# ---------------------------------------------------------------- 目录与端口

def run_dir_for(rid: str) -> str:
    p = os.path.join(RUN_DIR, rid)
    os.makedirs(p, exist_ok=True)
    return p


def events_path_for(rid: str) -> str:
    return os.path.join(run_dir_for(rid), "events.jsonl")


def truncate_events(rid: str) -> str:
    p = events_path_for(rid)
    with open(p, "w", encoding="utf-8") as fh:
        fh.write("")
    return p


def free_port() -> int:
    s = socket.socket()
    try:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])
    finally:
        s.close()


def port_open(port: int, host: str = "127.0.0.1", timeout: float = 0.35) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def wait_port(port: int, timeout: float = 12.0) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        if port_open(port):
            return True
        time.sleep(0.15)
    return False


# ---------------------------------------------------------------- 子进程服务

def spawn(args: list, env_extra: dict | None = None, log_path: str | None = None) -> subprocess.Popen:
    env = os.environ.copy()
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONPATH"] = RANGE_DIR + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    env.update({k: str(v) for k, v in (env_extra or {}).items()})
    out = open(log_path, "ab") if log_path else subprocess.DEVNULL
    kwargs = {}
    if IS_WIN:
        kwargs["creationflags"] = 0x08000000  # CREATE_NO_WINDOW
    return subprocess.Popen(args, env=env, stdout=out, stderr=subprocess.STDOUT, **kwargs)


def kill_pid(pid: int) -> bool:
    if not pid:
        return False
    try:
        if IS_WIN:
            subprocess.run(["taskkill", "/PID", str(pid), "/F", "/T"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
        else:
            os.kill(pid, 15)
        return True
    except Exception:
        return False


def pids_on_port(port: int) -> set:
    """找出监听该端口的进程（stop 的兜底：state.json 里 pids 丢了也能收干净）。"""
    pids = set()
    try:
        if IS_WIN:
            out = subprocess.run(["netstat", "-ano"], capture_output=True, text=True,
                                 timeout=8, errors="replace").stdout
            needle = f":{int(port)}"
            for line in out.splitlines():
                if needle not in line or "LISTENING" not in line.upper():
                    continue
                parts = line.split()
                if parts and parts[-1].isdigit():
                    pids.add(int(parts[-1]))
        else:
            out = subprocess.run(["lsof", "-ti", f"tcp:{int(port)}"], capture_output=True,
                                 text=True, timeout=8).stdout
            for tok in out.split():
                if tok.isdigit():
                    pids.add(int(tok))
    except Exception:
        return pids
    return pids


def kill_port(port: int) -> int:
    """杀掉监听该端口的进程，返回杀掉的个数。"""
    n = 0
    for pid in pids_on_port(port):
        if kill_pid(pid):
            n += 1
    return n


# ---------------------------------------------------------------- 关卡加载

class Level:
    """一个关卡的元数据 + 生命周期函数。"""

    def __init__(self, slug: str, mod, path: str, base_dir: str | None = None):
        self.slug = slug
        self.mod = mod
        self.path = path
        self.base_dir = base_dir or LEVELS_DIR
        meta = getattr(mod, "META", {}) or {}
        self.rid = str(meta.get("id") or slug.split("-")[0])
        self.title = meta.get("title", slug)
        self.module = meta.get("module", "-")
        self.lab = meta.get("lab", "-")
        self.difficulty = int(meta.get("difficulty", 1))
        self.points = int(meta.get("points", 100))
        self.kind = meta.get("kind", "static")          # static | service
        self.summary = meta.get("summary", "")
        self.domain = str(meta.get("domain", "-"))
        self.hints = list(meta.get("hints", []))
        self.objective = meta.get("objective", "")
        self.skills = list(meta.get("skills", []))
        # ---- v3 教学字段
        self.teach = str(meta.get("teach", "") or "")
        self.tools = list(meta.get("tools", []) or [])
        self.steps = [dict(s) for s in (meta.get("steps", []) or []) if s.get("id")]
        self.debrief = dict(meta.get("debrief", {}) or {})
        self.kind = "service" if meta.get("kind") == "service" else "static"
        # ---- 新手辅助层（预置在 assist.py，关卡 META 可覆盖）
        try:
            from . import assist as _assist
            extra = _assist.META_EXTRA.get(self.rid, {})
        except Exception:            # 辅助模块缺失不应影响关卡加载
            extra = {}
        self.prereq = [dict(x) if isinstance(x, dict) else {"t": str(x), "d": ""}
                       for x in (meta.get("prereq") or extra.get("prereq") or [])]
        self.assist = [str(x.get("text", "")) if isinstance(x, dict) else str(x)
                       for x in (meta.get("assist") or extra.get("assist") or [])]
        self.track = str(meta.get("track") or extra.get("track") or "")
        self.eta = str(meta.get("eta") or extra.get("eta") or "")

    # --- 检查点
    def step(self, sid: str) -> dict:
        for s in self.steps:
            if s["id"] == sid:
                return s
        return {}

    def step_name(self, sid: str) -> str:
        s = self.step(sid)
        return s.get("name") or s.get("id") or sid

    @property
    def dir(self) -> str:
        return os.path.join(self.base_dir, self.slug)

    def prepare(self, ctx: "Ctx") -> None:
        fn = getattr(self.mod, "prepare", None)
        if fn:
            fn(ctx)

    def start(self, ctx: "Ctx") -> list:
        fn = getattr(self.mod, "start", None)
        return fn(ctx) if fn else []

    def verify(self, ctx: "Ctx", submission: str):
        fn = getattr(self.mod, "verify", None)
        if not fn:
            return False, "该关卡没有判分器"
        res = fn(ctx, submission)
        if isinstance(res, tuple):
            return bool(res[0]), str(res[1]) if len(res) > 1 else ""
        return bool(res), ""


class Ctx:
    """传给关卡的生命周期上下文。"""

    def __init__(self, level: Level, state: dict):
        self.level = level
        self.rid = level.rid
        self.state = state
        self.ls = level_state(state, level.rid)
        self.dir = level.dir
        self.flag = flag_for(level.rid)
        self.run_dir = run_dir_for(level.rid)
        self.events_file = events_path_for(level.rid)
        self.ports: dict = self.ls.setdefault("services", {})
        self.meta: dict = self.ls.setdefault("meta", {})

    # --- 事件
    def add_event(self, kind: str, **fields) -> None:
        rec = {"ts": now_iso(), "level": self.rid, "kind": kind}
        rec.update(fields)
        with open(self.events_file, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")

    def events(self) -> list:
        out = []
        try:
            with open(self.events_file, "r", encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if line:
                        try:
                            out.append(json.loads(line))
                        except Exception:
                            pass
        except FileNotFoundError:
            pass
        return out

    def has_event(self, kind: str, **match) -> bool:
        for ev in self.events():
            if ev.get("kind") != kind:
                continue
            if all(ev.get(k) == v for k, v in match.items()):
                return True
        return False

    # --- 检查点（v3）
    def mark(self, sid: str, **fields) -> None:
        """记录一个检查点。只有关卡自己（target 服务端或 verify 前置动作）能打点。"""
        if not sid:
            return
        self.add_event("checkpoint", stage=sid, **fields)

    def stages_done(self) -> set:
        out = set()
        for ev in self.events():
            if ev.get("kind") == "checkpoint" and ev.get("stage"):
                out.add(str(ev["stage"]))
        return out

    def stage_table(self) -> list:
        """给 UI 用：[{id,name,done,how}]，不含答案。"""
        done = self.stages_done()
        return [{"id": s["id"], "name": s.get("name", s["id"]),
                 "done": s["id"] in done, "how": s.get("done", "")}
                for s in self.level.steps]

    def file(self, *parts) -> str:
        """物料路径（fixtures 下）。"""
        return os.path.join(self.dir, "fixtures", *parts)

    def write(self, rel: str, data, binary: bool = False) -> str:
        """写物料（相对 fixtures/）。"""
        path = os.path.join(self.dir, "fixtures", rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        if binary:
            with open(path, "wb") as fh:
                fh.write(data if isinstance(data, bytes) else str(data).encode())
        else:
            with open(path, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(data)
        return path

    # --- 服务
    def start_service(self, name: str, script: str, port: int | None = None) -> int:
        port = int(port or free_port())
        self.stop_service(name)
        log = os.path.join(self.run_dir, f"{name}.log")
        args = [sys.executable, script, "--port", str(port),
                "--events", self.events_file, "--flag", self.flag, "--run", self.run_dir]
        proc = spawn(args, env_extra={"RANGE_FLAG": self.flag, "RANGE_LEVEL": self.rid}, log_path=log)
        self.ports[name] = port
        self.ls.setdefault("pids", {})[name] = proc.pid
        save_state(self.state)
        if not wait_port(port):
            tail = ""
            try:
                with open(log, "r", encoding="utf-8", errors="replace") as fh:
                    tail = fh.read()[-800:]
            except Exception:
                pass
            err(f"服务 {name} 启动失败（端口 {port}）")
            if tail:
                print(c(tail, "grey"))
            raise RuntimeError(f"service {name} failed to start")
        return port

    def stop_service(self, name: str) -> None:
        pid = (self.ls.get("pids") or {}).get(name)
        killed = False
        if pid:
            killed = kill_pid(pid)
            (self.ls.get("pids") or {}).pop(name, None)
        # 兜底：pids 丢失（state 被并发覆盖）时按端口收
        for key in [k for k in list(self.ports) if k == name or k.startswith(name + ".")]:
            try:
                port = int(self.ports.get(key) or 0)
            except (TypeError, ValueError):
                port = 0
            if port and port_open(port) and kill_port(port):
                killed = True
            self.ports.pop(key, None)
        if killed or pid:
            save_state(self.state)

    def start_multi(self, name: str, script: str, port_names: list) -> dict:
        """一个进程监听多个端口：分配端口、写 ports.json、等待首个端口就绪。"""
        used = set()
        ports = {}
        for pname in port_names:
            p = free_port()
            while p in used:
                p = free_port()
            used.add(p)
            ports[pname] = p
        self.stop_service(name)
        pf = os.path.join(self.run_dir, f"{name}.ports.json")
        with open(pf, "w", encoding="utf-8") as fh:
            json.dump(ports, fh)
        first = ports[port_names[0]]
        log = os.path.join(self.run_dir, f"{name}.log")
        args = [sys.executable, script, "--port", str(first), "--ports-file", pf,
                "--events", self.events_file, "--flag", self.flag, "--run", self.run_dir]
        proc = spawn(args, env_extra={"RANGE_FLAG": self.flag, "RANGE_LEVEL": self.rid}, log_path=log)
        self.ports[name] = first
        for pname, p in ports.items():
            self.ports[f"{name}.{pname}"] = p
        self.ls.setdefault("pids", {})[name] = proc.pid
        save_state(self.state)
        if not wait_port(first):
            tail = ""
            try:
                with open(log, "r", encoding="utf-8", errors="replace") as fh:
                    tail = fh.read()[-900:]
            except Exception:
                pass
            err(f"服务 {name} 启动失败（端口 {first}）")
            if tail:
                print(c(tail, "grey"))
            raise RuntimeError(f"service {name} failed to start")
        # 多端口要等**全部**就绪：只等第一个端口会让慢一点的端口（如 l10 的 tap）
        # 在自检/学员首次请求时还没 listen。
        for pname, p in ports.items():
            if p != first and not wait_port(p):
                raise RuntimeError(f"service {name} 的 {pname} 端口 {p} 未就绪")
        return ports

    def stop_all(self) -> list:
        killed = []
        for name in list((self.ls.get("pids") or {}).keys()):
            self.stop_service(name)
            killed.append(name)
        # pids 丢失但端口仍在监听（state 被并发覆盖 / 进程被 parent 丢失）时按端口收。
        # 只有在“完全没有 pids 记录”时才做这个兜底，避免误杀复用了同端口号的其他服务。
        if not (self.ls.get("pids") or {}):
            for key, port in list(self.ports.items()):
                try:
                    if port and port_open(int(port)) and kill_port(int(port)):
                        killed.append(key)
                except (TypeError, ValueError):
                    pass
        self.ports.clear()
        save_state(self.state)
        return killed


def discover_levels(base: str | None = None) -> list:
    """按目录名排序加载 <base>/*/level.py（默认主线 levels/，序章传 prologue/）。"""
    base = base or LEVELS_DIR
    if not os.path.isdir(base):
        return []
    out = []
    for name in sorted(os.listdir(base)):
        d = os.path.join(base, name)
        lf = os.path.join(d, "level.py")
        if not (os.path.isdir(d) and os.path.exists(lf)):
            continue
        spec = importlib.util.spec_from_file_location(f"range_level_{name}", lf)
        mod = importlib.util.module_from_spec(spec)
        try:
            spec.loader.exec_module(mod)
        except Exception:
            err(f"关卡 {name} 加载失败：")
            traceback.print_exc()
            continue
        out.append(Level(name, mod, lf, base_dir=base))
    out.sort(key=lambda lv: lv.rid)
    return out


def prologue_levels() -> list:
    return discover_levels(PROLOGUE_DIR)


def find_level(rid_prefix: str, base: str | None = None) -> Level | None:
    levels = discover_levels(base)
    key = (rid_prefix or "").strip().lower()
    if not key:
        return None
    for lv in levels:
        if lv.rid.lower() == key:
            return lv
    cands = [lv for lv in levels if lv.rid.lower().startswith(key)]
    if len(cands) == 1:
        return cands[0]
    # 支持 "1" → l01
    if key.isdigit():
        for lv in levels:
            if lv.rid.lower() == f"l{int(key):02d}":
                return lv
    return None


def prerequisite_ok(levels: list, level: Level, state: dict) -> tuple[bool, str]:
    idx = [lv.rid for lv in levels].index(level.rid)
    if idx == 0:
        return True, ""
    prev = levels[idx - 1]
    if level_state(state, prev.rid).get("solved"):
        return True, ""
    return False, f"需要先通关 {prev.rid}（{prev.title}）"


def gate(ctx: "Ctx", need: list) -> tuple[bool, str]:
    """检查点证据门：答案对了但链路没走完 → 不通过（提示只说检查点名字）。"""
    done = ctx.stages_done()
    missing = [s for s in need if s not in done]
    if not missing:
        return True, ""
    names = "、".join(ctx.level.step_name(s) for s in missing)
    return False, (f"答案是对的，但证据链不完整：还差「{names}」这一步。"
                   "判分看服务端记录（CHECKPOINTS），不能跳步、也不能靠猜。")


def release_flag(rid: str) -> str:
    """给工具/关卡用的 flag 释放口：容器模式走平台注入，本地走派生。"""
    for key in ("DSEC_FLAG", "GZCTF_FLAG", "RANGE_FLAG"):
        val = (os.environ.get(key) or "").strip()
        if val:
            return val
    return flag_for(rid)

