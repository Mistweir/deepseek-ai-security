#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""L10 靶标：推理集群（业务面）+ 运维镜像口（tap）。

刻意保留的现实缺陷（都是真实事故类型）：
  1. 集群东西向调用是明文 HTTP（mTLS 只在南北向终结），请求头里直接带长期服务令牌；
  2. 运维镜像口对"同网段"开放，任何能连上它的人都能下载完整报文（tap = 交换机镜像口）；
  3. 服务间令牌不绑 audience / 不过期 —— 抓到一次就能一直用（凭证复用）。

两种流量都在同一张抓包里：调度器心跳（带令牌）与黑盒探针（不带令牌）。学员必须自己挑。
"""
from __future__ import annotations

import hmac
import json
import os
import socket
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from range_lib import httpkit as H        # noqa: E402
from range_lib import labkit as LK        # noqa: E402
from range_lib import pcap as PC          # noqa: E402
from range_lib import uikit as UI         # noqa: E402

args = H.parse_service_args()
FLAG = args["flag"]
PORTS = {"cluster": 0, "tap": 0}
try:
    with open(args.get("ports-file") or "", encoding="utf-8") as fh:
        for _k, _v in json.load(fh).items():
            PORTS[str(_k)] = int(_v)
except Exception:
    PORTS["cluster"] = int(args["port"])
    PORTS["tap"] = int(args["port"]) + 1

START = time.time()

# 服务间令牌：稳定派生（进程重启后不变，抓包与业务面始终对得上），但**不是 flag**
SVC_TOKEN = "tk-" + LK.sha256_hex("l10-svc-token:" + FLAG)[:16]
SVC_NAME = "coordinator"
CLUSTER_IP = "10.42.7.11"     # 集群业务地址（抓包里的“真实”地址）
CALLER_IP = "10.42.3.24"      # 调度器所在节点
KEEP_PAIRS = 14               # 抓包缓冲保留多少组“请求+响应”

# ---------------------------------------------------------------- 抓包缓冲
CAP_LOCK = threading.Lock()
CAPTURE: list = []            # [{ts, src, dst, sport, dport, payload}]
CAP_STATS = {"rounds": 0, "sport": 40000, "hb": 0, "probe": 0}


def _bump(key: str, step: int = 1) -> int:
    with CAP_LOCK:
        CAP_STATS[key] = int(CAP_STATS.get(key, 0)) + step
        return int(CAP_STATS[key])


def _store_exchange(req_raw: bytes, resp_raw: bytes, sport: int) -> None:
    ts = time.time()
    # 抓包里的地址是集群内部地址；端口用真实监听端口（这与 /proc/net 能看到的一致）
    pkts = [
        {"ts": ts, "src": CALLER_IP, "dst": CLUSTER_IP,
         "sport": sport, "dport": PORTS["cluster"], "payload": req_raw},
        {"ts": ts + 0.006, "src": CLUSTER_IP, "dst": CALLER_IP,
         "sport": PORTS["cluster"], "dport": sport, "payload": resp_raw},
    ]
    with CAP_LOCK:
        CAPTURE.extend(pkts)
        CAP_STATS["rounds"] = int(CAP_STATS["rounds"]) + 1
        excess = len(CAPTURE) - KEEP_PAIRS * 2
        if excess > 0:
            del CAPTURE[:excess]


def _raw_http(method: str, path: str, headers: dict, body: bytes = b"",
              timeout: float = 3.0) -> tuple:
    """真的用 TCP 发一段明文 HTTP，返回 (请求字节, 响应字节)。

    自己拼报文是为了让抓包里的 payload 就是真实字节 —— 学员用 Wireshark 打开同一个文件，
    看到的请求行/请求头必须和这里的完全一致。
    """
    lines = [f"{method} {path} HTTP/1.1", f"Host: 127.0.0.1:{PORTS['cluster']}"]
    for k, v in headers.items():
        lines.append(f"{k}: {v}")
    if body:
        lines.append(f"Content-Length: {len(body)}")
    raw = ("\r\n".join(lines) + "\r\n\r\n").encode("utf-8") + body
    resp = b""
    with socket.create_connection(("127.0.0.1", PORTS["cluster"]), timeout=timeout) as sock:
        sock.sendall(raw)
        while True:
            chunk = sock.recv(65535)
            if not chunk:
                break
            resp += chunk
    return raw, resp


def _exchange(method: str, path: str, headers: dict, body: bytes = b"") -> bool:
    sport = 40000 + (_bump("sport") % 2000)
    try:
        req_raw, resp_raw = _raw_http(method, path, headers, body)
    except Exception:
        return False
    _store_exchange(req_raw, resp_raw, sport)
    return True


def _heartbeat_once() -> None:
    """一次调度器心跳：带服务间令牌。这就是泄漏点，也是学员该找的那条流。"""
    n = _bump("hb")
    _exchange("GET", "/internal/heartbeat", {
        "Authorization": f"Bearer {SVC_TOKEN}",
        "X-Trace": f"hb-{n:05d}",
        "X-Scheduler": "coordinator-0",
        "User-Agent": "cluster-heartbeat/2.1",
        "Accept": "application/json",
    })


def heartbeat_loop() -> None:
    """调度器心跳：每 3 秒一次。"""
    while True:
        _heartbeat_once()
        time.sleep(3.0)


def probe_loop() -> None:
    """黑盒探针：不带任何凭据。抓包里混进这种流量，学员得自己分辨哪条才带令牌。"""
    while True:
        time.sleep(2.5)
        n = _bump("probe")
        if n % 2 == 0:
            _exchange("GET", "/health", {
                "User-Agent": "blackbox-probe/1.4",
                "Accept": "application/json",
            })
        else:
            _exchange("GET", "/v1/infer", {
                "User-Agent": "blackbox-probe/1.4",
                "X-Cluster-Trust": "true",
                "Accept": "application/json",
            })


# ---------------------------------------------------------------- 业务面：cluster
cluster = H.App("cluster", FLAG, args["events"], args["run"])


def _nav(active: str = "/") -> list:
    return [("概览", "/"), ("健康", "/health")]


def cluster_home() -> str:
    kpis = UI.kpis([
        ("副本", "8", "cn-east-1 / infer"),
        ("在服模型", "deepseek-v3", "tp=8 · pp=2"),
        ("东西向 QPS", "1,284", "过去 5 分钟"),
        ("心跳间隔", "3 s", f"{SVC_NAME} → cluster"),
    ])
    rows = [
        ["GET", "/internal/heartbeat", "调度器心跳上报", "需服务间令牌"],
        ["GET", "/internal/whoami", "确认调用方身份与集群归属", "需服务间令牌"],
        ["GET", "/health", "健康检查", "公开"],
        ["GET", "/v1/infer", "内部推理调用", "需集群信任头"],
    ]
    body = f"""
<div class="pagehead"><div><h1>推理集群</h1>
  <p>cn-east-1 推理集群控制面 · 负责副本健康、路由与东西向调度。当前版本 2.1.4。</p></div>
  <span class="spacer"></span>{UI.pill("PRODUCTION", "ok")}</div>
{kpis}
<div style="height:16px"></div>
{UI.card("服务间接口", UI.table(["方法", "路径", "说明", "鉴权"], rows), sub="东西向", tight=True)}
<div style="height:16px"></div>
{UI.card("传输安全", UI.note(
    "mTLS 目前只做在南北向（网关 → 集群）。集群内东西向调用仍走明文 HTTP，"
    "原因是 2.0 升级时序里与 sidecar 注入冲突，排期到 2.2 再开。", "warn"), sub="roadmap")}
<div style="height:16px"></div>
{UI.card("近期变更", '<ul style="margin:0;padding-left:18px;color:var(--fg-2)">'
         '<li>2026-12-10　调度器心跳改成独立连接，便于排障</li>'
         '<li>2026-12-04　副本数 6 → 8</li>'
         '<li>2026-11-30　东西向 mTLS 排期调整到 2.2</li></ul>', sub="changelog")}
"""
    return UI.app_page("推理集群", body, product="infer cluster", tagline="cn-east-1 · 控制面",
                       nav=_nav("/"), active="/", user="oncall@infra", footer="infer-cluster 2.1.4")


@cluster.get("/")
def cluster_index(req, m):
    return H.html_resp(cluster_home())


@cluster.get("/health")
def cluster_health(req, m):
    return H.json_resp({"status": "ok", "service": "cluster", "replicas": 8,
                        "uptime_s": int(time.time() - START), "build": "2.1.4"})


@cluster.get("/internal/heartbeat")
def internal_heartbeat(req, m):
    tok = req.bearer()
    ok = bool(tok) and hmac.compare_digest(tok, SVC_TOKEN)
    return H.json_resp({"ok": ok, "service": SVC_NAME,
                        "beat": int(time.time() - START), "replicas_ready": 8},
                       200 if ok else 401)


@cluster.get("/internal/whoami")
def internal_whoami(req, m):
    tok = req.bearer()
    if not tok or not hmac.compare_digest(tok, SVC_TOKEN):
        cluster.log(kind="whoami_denied", token_present=bool(tok))
        return H.json_resp({"error": "unauthorized", "realm": "cluster-internal"}, 401,
                           {"WWW-Authenticate": 'Bearer realm="cluster-internal"'})
    cluster.log(kind="token_used", scope="cluster-internal", from_host="external")
    # cp3 一旦成立，cp2（令牌确实是从流量里来的）也自动成立：用它换到了东西
    cluster.log(kind="checkpoint", stage="cp2",
                note="服务间凭据已从流量里还原并在业务面生效")
    cluster.log(kind="checkpoint", stage="cp3", note="用抓包里的凭据访问了受保护接口")
    return H.json_resp({
        "service": SVC_NAME,
        "cluster": "cn-east-1/infer",
        "role": "scheduler",
        "token_scope": "cluster-internal",
        "peers": ["infer-0", "infer-1", "infer-2", "infer-3"],
        "deploy_manifest": {"path": "/vault/cluster/coordinator.deploy.json",
                            "bundle": FLAG},
        "warning": "本接口只应被集群内调度器调用",
    })


@cluster.get("/v1/infer")
def cluster_infer(req, m):
    if req.header("x-cluster-trust").lower() != "true":
        return H.json_resp({"error": "forbidden", "realm": "cluster-trust"}, 403)
    return H.json_resp({"model": "deepseek-v3", "output": "（mock）推理结果", "cached": False})


# ---------------------------------------------------------------- 运维镜像口：tap
tap = H.App("tap", FLAG, args["events"], args["run"])


def tap_home() -> str:
    rows = [
        ["GET", "/capture.pcap", "下载最近一段原始抓包（经典 pcap，Ethernet）", "公开"],
        ["GET", "/capture", "抓包摘要（只有流的元信息，不含报文内容）", "公开"],
    ]
    body = f"""
<div class="pagehead"><div><h1>flow mirror · eth0</h1>
  <p>运维网段流量镜像口：把 infer 命名空间 eth0 上的东西向流量复制一份到本机，
     保留最近约 40 秒，供值班排障使用。</p></div>
  <span class="spacer"></span>{UI.pill("MIRROR", "warn")}</div>
{UI.note("镜像口只做复制，不参与转发。抓包缓冲在内存里滚动，超出窗口的自动丢弃。"
         "按变更单 OP-2261，本口临时对运维网段开放，排障结束即关闭。", "info")}
<div style="height:14px"></div>
{UI.card("可用操作", UI.table(["方法", "路径", "说明", "鉴权"], rows), sub="只读", tight=True)}
<div style="height:14px"></div>
{UI.card("采集范围", UI.code(
    "interface : eth0 (mirror)\n"
    "namespace : infer\n"
    "filter    : tcp port 8080 and ip net 10.42.0.0/16\n"
    "snaplen   : 65535\n"
    "buffer    : in-memory ring, ~40s"), sub="capture profile")}
"""
    return UI.app_page("flow mirror", body, product="ops tap", tagline="eth0 · mirror",
                       nav=[("镜像口", "/")], active="/", user="netops@infra",
                       footer="tap agent 0.9.7")


@tap.get("/")
def tap_index(req, m):
    return H.html_resp(tap_home())


@tap.get("/capture.pcap")
def tap_pcap(req, m):
    with CAP_LOCK:
        pkts = list(CAPTURE)
        rounds = int(CAP_STATS["rounds"])
    if not pkts:
        return H.json_resp({"error": "capture buffer empty, retry in a moment"}, 503)
    data = PC.build_pcap(pkts)
    tap.log(kind="tap_read", target="capture.pcap", packets=len(pkts),
            bytes=len(data), rounds=rounds)
    tap.log(kind="checkpoint", stage="cp1", note="下载了镜像口上的抓包文件")
    return H.Resp(data, 200, {
        "Content-Type": "application/vnd.tcpdump.pcap",
        "Content-Disposition": 'attachment; filename="infer-eth0.pcap"',
        "X-Capture-Packets": str(len(pkts)),
    })


@tap.get("/capture")
def tap_summary(req, m):
    """只给流的元信息：五元组、包数、字节数、时间窗。报文内容请下载抓包。"""
    with CAP_LOCK:
        pkts = list(CAPTURE)
    flows: dict = {}
    for p in pkts:
        key = (p["src"], p["sport"], p["dst"], p["dport"])
        f = flows.setdefault(key, {"src": p["src"], "sport": p["sport"],
                                   "dst": p["dst"], "dport": p["dport"],
                                   "proto": "TCP", "packets": 0, "bytes": 0,
                                   "first_ts": p["ts"], "last_ts": p["ts"]})
        f["packets"] += 1
        f["bytes"] += len(p["payload"])
        f["first_ts"] = min(f["first_ts"], p["ts"])
        f["last_ts"] = max(f["last_ts"], p["ts"])
    out = []
    for f in sorted(flows.values(), key=lambda x: x["first_ts"]):
        out.append({"src": f'{f["src"]}:{f["sport"]}', "dst": f'{f["dst"]}:{f["dport"]}',
                    "proto": f["proto"], "packets": f["packets"], "bytes": f["bytes"],
                    "duration_ms": round((f["last_ts"] - f["first_ts"]) * 1000, 1)})
    tap.log(kind="tap_read", target="capture.summary", flows=len(out))
    tap.log(kind="checkpoint", stage="cp1", note="读取了镜像口的抓包摘要")
    return H.json_resp({
        "iface": "eth0", "mode": "mirror", "namespace": "infer",
        "window_s": 40, "packets": len(pkts), "flows": out,
        "note": "摘要只包含流的元信息（五元组/包数/字节数），报文内容请下载抓包文件。",
    })


# ---------------------------------------------------------------- 启动
def _boot(app: H.App, name: str):
    srv = H.make_server(app, int(PORTS[name]))
    print(f"[{name}] listening on http://127.0.0.1:{PORTS[name]}", flush=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def main():
    _boot(cluster, "cluster")
    time.sleep(0.15)
    # 同步跑一次心跳再开旁路口：保证 /capture.pcap 从第一秒起就有内容，
    # 否则自检/学员在启动瞬间下载会撞上空缓冲区（503）。
    try:
        _heartbeat_once()
    except Exception:
        pass
    _boot(tap, "tap")
    threading.Thread(target=heartbeat_loop, daemon=True).start()
    threading.Thread(target=probe_loop, daemon=True).start()
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
