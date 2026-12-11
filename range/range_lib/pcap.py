# -*- coding: utf-8 -*-
"""极简 pcap 读写 + HTTP 流还原（标准库）。

为什么自己写：靶场要离线可跑，不能要求学员装 tshark。
但格式必须是真的 pcap —— 学员可以用 Wireshark 打开验证，也可以用本模块的
`tools pcap-http` 提取。两条路得到同一结论，才说明"会用工具"而不是"会用某个提示"。
"""
from __future__ import annotations

import struct

_MAGIC = 0xA1B2C3D4


def _mac(i: int) -> bytes:
    return bytes([0x02, 0x00, 0x00, 0x00, 0x00, i & 0xFF])


def _ipv4_checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) | data[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def _packet(ts: float, src: str, dst: str, sport: int, dport: int,
            payload: bytes, seq: int, ack: int, flags: int, ident: int) -> bytes:
    eth = _mac(1) + _mac(2) + b"\x08\x00"
    tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 8192, 0, 0)
    total_len = 20 + len(tcp) + len(payload)
    ip_head = struct.pack("!BBHHHBBH", 0x45, 0, total_len, ident, 0x4000, 64, 6, 0) + \
        bytes(int(x) for x in src.split(".")) + bytes(int(x) for x in dst.split("."))
    checksum = _ipv4_checksum(ip_head)
    ip_hdr = struct.pack("!BBHHHBBH", 0x45, 0, total_len, ident, 0x4000, 64, 6, checksum) + \
        bytes(int(x) for x in src.split(".")) + bytes(int(x) for x in dst.split("."))
    frame = eth + ip_hdr + tcp + payload
    sec = int(ts)
    usec = int(round((ts - sec) * 1_000_000))
    return struct.pack("<IIII", sec, usec, len(frame), len(frame)) + frame


def build_pcap(packets: list) -> bytes:
    """packets: [{ts, src, dst, sport, dport, payload(bytes), seq?, ack?, flags?}]"""
    out = [struct.pack("<IHHiIII", _MAGIC, 2, 4, 0, 0, 65535, 1)]
    for i, p in enumerate(packets):
        seq = int(p.get("seq", 1000 + i * 1000))
        ack = int(p.get("ack", 1))
        flags = int(p.get("flags", 0x18))
        payload = p.get("payload", b"")
        if isinstance(payload, str):
            payload = payload.encode()
        out.append(_packet(float(p.get("ts", 0)), p["src"], p["dst"], int(p["sport"]),
                           int(p["dport"]), payload, seq, ack, flags, i + 1))
    return b"".join(out)


def read_pcap(data: bytes) -> list:
    """返回 [{ts, src, dst, sport, dport, payload(bytes)}]；格式不对就抛 ValueError。"""
    if len(data) < 24:
        raise ValueError("不是 pcap：文件太短")
    magic = struct.unpack("<I", data[:4])[0]
    if magic == _MAGIC:
        endian = "<"
    elif struct.unpack(">I", data[:4])[0] == _MAGIC:
        endian = ">"
    else:
        raise ValueError("不是 pcap：magic 不匹配（本模块只支持经典 pcap，不支持 pcapng）")
    linktype = struct.unpack(endian + "I", data[20:24])[0]
    if linktype != 1:
        raise ValueError(f"只支持 Ethernet（linktype=1），当前 {linktype}")
    pos = 24
    out = []
    while pos + 16 <= len(data):
        sec, usec, incl, _orig = struct.unpack(endian + "IIII", data[pos:pos + 16])
        pos += 16
        frame = data[pos:pos + incl]
        pos += incl
        if len(frame) < 34:
            continue
        ethertype = struct.unpack("!H", frame[12:14])[0]
        if ethertype != 0x0800:
            continue
        ip = frame[14:]
        ihl = (ip[0] & 0x0F) * 4
        if len(ip) < ihl + 20:
            continue
        proto = ip[9]
        if proto != 6:
            continue
        src = ".".join(str(b) for b in ip[12:16])
        dst = ".".join(str(b) for b in ip[16:20])
        tcp = ip[ihl:]
        sport, dport = struct.unpack("!HH", tcp[:4])
        doff = (tcp[12] >> 4) * 4
        payload = tcp[doff:]
        out.append({"ts": sec + usec / 1_000_000.0, "src": src, "dst": dst,
                    "sport": sport, "dport": dport, "payload": payload})
    return out


# ------------------------------------------------------------------ HTTP 还原

_METHODS = (b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ", b"PATCH ", b"OPTIONS ")


def _parse_headers(blob: bytes) -> tuple:
    """blob 以请求行/状态行开头；返回 (head_text, body_bytes, consumed)。"""
    idx = blob.find(b"\r\n\r\n")
    if idx < 0:
        return "", b"", 0
    head = blob[:idx].decode("utf-8", "replace")
    rest = blob[idx + 4:]
    length = 0
    for line in head.split("\r\n")[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            if k.strip().lower() == "content-length":
                try:
                    length = int(v.strip())
                except ValueError:
                    length = 0
    body = rest[:length] if length else b""
    return head, body, idx + 4 + (length if length else 0)


def http_messages(packets: list) -> list:
    """把 TCP 载荷按流重组，切出 HTTP 请求/响应。

    返回 [{ts, src, dst, sport, dport, kind: request|response, method, path,
           headers: {lower: value}, raw_head, body}]
    """
    streams = {}
    for p in packets:
        key = (p["src"], p["dst"], p["sport"], p["dport"])
        streams.setdefault(key, []).append(p)
    out = []
    for key, pkts in streams.items():
        pkts.sort(key=lambda x: x["ts"])
        buf = b"".join(p["payload"] for p in pkts)
        ts = pkts[0]["ts"]
        pos = 0
        while pos < len(buf):
            # 找一个消息起点
            start = -1
            for m in _METHODS:
                j = buf.find(m, pos)
                if j >= 0 and (start < 0 or j < start):
                    start = j
            j2 = buf.find(b"HTTP/1.", pos)
            if j2 >= 0 and (start < 0 or j2 < start):
                start = j2
            if start < 0:
                break
            head, body, used = _parse_headers(buf[start:])
            if not head:
                break
            lines = head.split("\r\n")
            headers = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()
            first = lines[0]
            msg = {"ts": ts, "src": key[0], "dst": key[1], "sport": key[2], "dport": key[3],
                   "headers": headers, "raw_head": head, "body": body}
            if first.startswith("HTTP/"):
                msg.update(kind="response", method="", path="",
                           status=int(first.split()[1]) if len(first.split()) > 1 else 0)
            else:
                parts = first.split()
                msg.update(kind="request", method=parts[0] if parts else "",
                           path=parts[1] if len(parts) > 1 else "", status=0)
            out.append(msg)
            pos = start + used
    out.sort(key=lambda x: x["ts"])
    return out


def http_text(msg: dict) -> str:
    """把一条消息渲染成可读的请求/响应文本。"""
    head = msg.get("raw_head") or ""
    body = msg.get("body") or b""
    text = head
    if body:
        try:
            text += "\r\n\r\n" + body.decode("utf-8", "replace")
        except Exception:
            text += "\r\n\r\n<binary>"
    return text
