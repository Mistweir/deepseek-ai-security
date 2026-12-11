#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""本机"假 dockerd"：把 Docker API 的最小可用子集映射到本地 Python 进程。

为什么需要它
------------
GZCTF 的动态容器题只认 Docker（或 Kubernetes）调度。本机是非管理员 + 无 WSL 发行版，
装不了 Docker Engine。但 GZCTF 与 Docker 之间就是 HTTP JSON —— 于是这里实现它真正用到的
那几个端点，把"创建容器"翻译成"用 GZCTF_FLAG 起一个靶标进程，并分配一个本地端口"。

实现范围（GZCTF v1.9/1.10 的 DockerProvider + DockerManager 实际调用）
  GET  /_ping, GET /version
  GET  /networks, POST /networks/create, POST /networks/{id}/connect
  POST /images/create                     （拉镜像：直接返回成功流）
  GET  /images/{name}/json                （镜像存在性检查）
  POST /containers/create?name=...        （创建：解析 Image / Env / ExposedPorts）
  POST /containers/{id}/start             （启动：分配端口 + 起进程）
  GET  /containers/{id}/json              （inspect：返回端口映射与运行状态）
  POST /containers/{id}/stop, DELETE /containers/{id}
  GET  /containers/json                   （列表，供清理线程用）

用法
----
  python gzctf/deploy/fake_docker.py --port 2375
  # GZCTF 侧：
  GZCTF_ContainerProvider__Config__Uri=tcp://127.0.0.1:2375
  GZCTF_ContainerProvider__Config__PublicEntry=127.0.0.1
"""
from __future__ import annotations

import argparse
import json
import os
import re
import socket
import subprocess
import sys
import threading
import time
import uuid
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

HERE = os.path.dirname(os.path.abspath(__file__))
GZ = os.path.dirname(HERE)
PROJECT = os.path.dirname(GZ)
RANGE = os.path.join(PROJECT, "range")
IS_WIN = os.name == "nt"

LOCK = threading.Lock()
CONTAINERS: dict[str, dict] = {}   # id -> {name, image, status, host_port, pid, env, level}
NETWORKS: dict[str, dict] = {}     # id -> {Name}


# ------------------------------------------------------------------ 工具
def free_port() -> int:
    s = socket.socket()
    try:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])
    finally:
        s.close()


def port_open(port: int, timeout: float = 0.4) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=timeout):
            return True
    except OSError:
        return False


def strip_api_prefix(path: str) -> str:
    m = re.match(r"^/v\d+(\.\d+)?(/.*)$", path)
    return m.group(2) if m else path


def resolve_level(image: str) -> str | None:
    """dsec-range/l11:latest → levels/l11-xss"""
    m = re.search(r"dsec-range/(l[0-9]{2})", image or "")
    if not m:
        return None
    rid = m.group(1)
    base = os.path.join(RANGE, "levels")
    for slug in sorted(os.listdir(base)) if os.path.isdir(base) else []:
        if slug.startswith(rid + "-"):
            return os.path.join(base, slug)
    return None


def env_dict(env_list) -> dict:
    out = {}
    for item in env_list or []:
        if isinstance(item, str) and "=" in item:
            k, v = item.split("=", 1)
            out[k] = v
    return out


def now_iso() -> str:
    """RFC3339 **UTC**（offset 必须为 0）。

    GZCTF 用 DateTimeOffset.Parse 读它，再存进 PostgreSQL 的 timestamptz；
    Npgsql 只接受 offset=0 的值，带 +08:00 会抛
    "Cannot write DateTimeOffset with Offset=08:00:00 ... only offset 0 (UTC) is supported"。
    """
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def log_request(line: str) -> None:
    try:
        path = os.path.join(GZ, "_deps", "fake-docker", "requests.log")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(f"{now_iso()} {line}\n")
    except Exception:
        pass


def launch(container: dict) -> None:
    """真正把靶标进程拉起来。"""
    level = container["level"]
    if not level or not os.path.isdir(level):
        container["status"] = "exited"
        container["error"] = f"找不到关卡目录：{level}"
        return
    port = container["host_port"]
    run_dir = os.path.join(GZ, "_deps", "fake-docker", container["id"][:12])
    os.makedirs(run_dir, exist_ok=True)
    env = dict(os.environ)
    env.update(container["env"])
    env["GZCTF_FLAG"] = container["env"].get("GZCTF_FLAG", "DSEC{dev-local}")
    env["DSEC_PORT"] = str(port)
    env["DSEC_LEVEL"] = level
    env["DSEC_RUN"] = run_dir
    env["PYTHONPATH"] = os.path.join(GZ, "container") + os.pathsep + os.path.join(RANGE)
    env["PYTHONIOENCODING"] = "utf-8"
    log = open(os.path.join(run_dir, "container.log"), "ab")
    kwargs = {}
    if IS_WIN:
        kwargs["creationflags"] = 0x08000000  # CREATE_NO_WINDOW
    proc = subprocess.Popen([sys.executable, os.path.join(GZ, "container", "entry.py")],
                            env=env, stdout=log, stderr=subprocess.STDOUT, **kwargs)
    container["pid"] = proc.pid
    container["status"] = "running"
    # 关键：started_at 必须是"现在"，否则 GZCTF 会算 expectStopAt=startedAt+2h 并立刻判定过期
    container["started_at"] = now_iso()
    for _ in range(40):
        if port_open(port):
            print(f"[fake-docker] {container['name']} → 127.0.0.1:{port} "
                  f"(level={os.path.basename(level)}, pid={proc.pid}, "
                  f"started={container['started_at']})", flush=True)
            return
        time.sleep(0.25)
    print(f"[fake-docker] {container['name']} 端口 {port} 未就绪（见 {run_dir}/container.log）",
          flush=True)


def stop(container: dict) -> None:
    pid = container.get("pid")
    if pid:
        try:
            if IS_WIN:
                subprocess.run(["taskkill", "/PID", str(pid), "/F", "/T"],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
            else:
                os.kill(pid, 15)
        except Exception:
            pass
    container["pid"] = None
    container["status"] = "exited"


# ------------------------------------------------------------------ HTTP
class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "fake-dockerd/1.0"

    def log_message(self, fmt, *a):
        pass

    # ---- 通用
    def _send(self, code: int, obj=None, raw: bytes | None = None, ctype="application/json"):
        body = raw if raw is not None else (
            b"" if obj is None else json.dumps(obj).encode())
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD" and body:
            self.wfile.write(body)

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n) if n else b""
        try:
            return json.loads(raw) if raw else {}
        except Exception:
            return {}

    def _parts(self):
        u = urlsplit(self.path)
        return strip_api_prefix(u.path), {k: v[0] for k, v in parse_qs(u.query).items()}

    # ---- 路由
    def do_GET(self):
        path, q = self._parts()
        log_request(f"GET {self.path}")
        if path in ("/_ping", "/ping"):
            return self._send(200, raw=b"OK", ctype="text/plain")
        if path == "/version":
            return self._send(200, {"Version": "24.0.9", "ApiVersion": "1.44",
                                    "Os": "windows", "Arch": "amd64"})
        if path == "/info":
            return self._send(200, {"Name": "fake-dockerd", "ServerVersion": "24.0.9",
                                    "OperatingSystem": "Windows", "Containers": len(CONTAINERS)})
        if path == "/networks":
            return self._send(200, [{"Name": v["Name"], "Id": k, "Driver": "bridge"}
                                    for k, v in NETWORKS.items()])
        if path.startswith("/images/") and path.endswith("/json"):
            name = path[len("/images/"):-len("/json")]
            return self._send(200, {"Id": "sha256:" + uuid.uuid5(uuid.NAMESPACE_DNS, name).hex,
                                    "RepoTags": [name], "Size": 1024, "Config": {}})
        if path == "/containers/json":
            with LOCK:
                items = [{"Id": cid, "Names": ["/" + c["name"]], "Image": c["image"],
                          "State": c["status"], "Status": c["status"]}
                         for cid, c in CONTAINERS.items()]
            return self._send(200, items)
        m = re.match(r"^/containers/([^/]+)/wait$", path)
        if m:
            cid = m.group(1)
            c = CONTAINERS.get(cid) or next(
                (x for x in CONTAINERS.values() if x["name"] == cid), None)
            if not c:
                return self._send(404, {"message": "No such container: " + cid})
            return self._send(200, {"StatusCode": 0})
        m = re.match(r"^/containers/([^/]+)/logs$", path)
        if m:
            cid = m.group(1)
            c = CONTAINERS.get(cid) or next(
                (x for x in CONTAINERS.values() if x["name"] == cid), None)
            if not c:
                return self._send(404, {"message": "No such container: " + cid})
            log_path = os.path.join(GZ, "_deps", "fake-docker", c["id"][:12], "container.log")
            try:
                data = open(log_path, "rb").read()[-65536:]
            except Exception:
                data = b"(no logs)"
            return self._send(200, raw=data, ctype="text/plain; charset=utf-8")
        m = re.match(r"^/containers/([^/]+)/json$", path)
        if m:
            cid = m.group(1)
            c = CONTAINERS.get(cid) or next(
                (x for x in CONTAINERS.values() if x["name"] == cid), None)
            if not c:
                return self._send(404, {"message": "No such container: " + cid})
            port = c["host_port"]
            exposed = c.get("exposed", 80)
            key = f"{exposed}/tcp"
            started = c.get("started_at") or now_iso()
            running = c["status"] == "running"
            return self._send(200, {
                "Id": c["id"],
                "Name": "/" + c["name"],
                "Image": c["image"],
                "State": {"Status": c["status"], "Running": running, "Paused": False,
                          "Restarting": False, "OOMKilled": False, "Dead": False,
                          "Pid": c.get("pid") or 0, "ExitCode": 0, "Error": "",
                          "StartedAt": started,
                          "FinishedAt": "0001-01-01T00:00:00Z"},
                "Config": {"Image": c["image"], "Env": [f"{k}={v}" for k, v in c["env"].items()],
                           "ExposedPorts": {key: {}}},
                "HostConfig": {"NetworkMode": "dsec_open"},
                "NetworkSettings": {
                    "IPAddress": "127.0.0.1",
                    "Ports": {key: [{"HostIp": "127.0.0.1", "HostPort": str(port)}]},
                    "Networks": {"dsec_open": {"IPAddress": "127.0.0.1", "NetworkID": "dsec_open"}},
                },
            })
        return self._send(404, {"message": f"GET {path} 未实现"})

    def do_POST(self):
        path, q = self._parts()
        body = self._body()
        if path == "/networks/create":
            nid = uuid.uuid4().hex
            NETWORKS[nid] = {"Name": body.get("Name") or q.get("name") or nid}
            return self._send(201, {"Id": nid, "Warning": ""})
        if re.match(r"^/networks/[^/]+/connect$", path):
            return self._send(200, {})
        if path == "/images/create":
            # 拉镜像：GZCTF 只关心是否成功，返回一段 JSON 流
            name = q.get("fromImage", "?")
            payload = (json.dumps({"status": f"fake pull {name}: ok"}) + "\n").encode()
            return self._send(200, raw=payload)
        if path == "/containers/create":
            image = body.get("Image", "")
            env = env_dict(body.get("Env"))
            exposed = 80
            for k in (body.get("ExposedPorts") or {}):
                m = re.match(r"^(\d+)", str(k))
                if m:
                    exposed = int(m.group(1))
                    break
            cid = uuid.uuid4().hex
            name = q.get("name") or body.get("Name") or cid[:12]
            level = resolve_level(image)
            with LOCK:
                CONTAINERS[cid] = {
                    "id": cid, "name": name, "image": image, "status": "created",
                    "host_port": free_port(), "pid": None, "env": env,
                    "level": level, "exposed": exposed,
                }
            print(f"[fake-docker] create {name} image={image} "
                  f"flag={'GZCTF_FLAG' in env} level={os.path.basename(level or '-')}", flush=True)
            return self._send(201, {"Id": cid, "Warnings": []})
        m = re.match(r"^/containers/([^/]+)/start$", path)
        if m:
            cid = m.group(1)
            c = CONTAINERS.get(cid) or next(
                (x for x in CONTAINERS.values() if x["name"] == cid), None)
            if not c:
                return self._send(404, {"message": "No such container: " + cid})
            with LOCK:
                if c["status"] != "running":
                    launch(c)
            return self._send(204)
        m = re.match(r"^/containers/([^/]+)/stop$", path)
        if m:
            cid = m.group(1)
            c = CONTAINERS.get(cid) or next(
                (x for x in CONTAINERS.values() if x["name"] == cid), None)
            if c:
                stop(c)
            return self._send(204)
        m = re.match(r"^/containers/([^/]+)/restart$", path)
        if m:
            c = CONTAINERS.get(m.group(1))
            if c:
                stop(c)
                launch(c)
            return self._send(204)
        return self._send(404, {"message": f"POST {path} 未实现"})

    def do_DELETE(self):
        path, q = self._parts()
        m = re.match(r"^/containers/([^/]+)$", path)
        if m:
            cid = m.group(1)
            c = CONTAINERS.get(cid) or next(
                (x for x in CONTAINERS.values() if x["name"] == cid), None)
            if c:
                stop(c)
                with LOCK:
                    CONTAINERS.pop(c["id"], None)
                print(f"[fake-docker] remove {cid[:12]}", flush=True)
            return self._send(204)
        return self._send(404, {"message": f"DELETE {path} 未实现"})

    def do_HEAD(self):
        self.do_GET()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=2375)
    ap.add_argument("--host", default="127.0.0.1")
    args = ap.parse_args()
    os.makedirs(os.path.join(GZ, "_deps", "fake-docker"), exist_ok=True)
    srv = ThreadingHTTPServer((args.host, args.port), Handler)
    srv.daemon_threads = True
    print(f"[fake-docker] 监听 http://{args.host}:{args.port}  （GZCTF: "
          f"GZCTF_ContainerProvider__Config__Uri=tcp://{args.host}:{args.port}）", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        for c in list(CONTAINERS.values()):
            stop(c)
        srv.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
