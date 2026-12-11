"""l07 预期解法：按学员的路径走一遍。

1) 用 PyYAML 读清单 → 建可达性图（等价于 tools k8s-graph）；
2) 从每个 Pod 出发 BFS 到 cluster_admin，取最短那条；
3) 写 fixtures/path.json + 与路径逐跳对应的 fixtures/fixes.json；
4) 跑 tools k8s-verify 拿 flag（校验不通过就拿不到）。
"""
from __future__ import annotations

import contextlib
import io
import json
import os
import re
from collections import deque

from range_lib import labkit as LK
from range_lib import tools


def _bfs(edges: list, start: str, goal: str):
    adj: dict = {}
    for a, b, _why in edges:
        adj.setdefault(a, []).append(b)
    q = deque([[start]])
    seen = {start}
    while q:
        path = q.popleft()
        node = path[-1]
        if node == goal:
            return path
        for nxt in adj.get(node, []):
            if nxt not in seen:
                seen.add(nxt)
                q.append(path + [nxt])
    return None


def _fixes_for(path: list) -> list:
    """一条修复对应路径上的一跳（学员视角：对着边写控制项）。"""
    out = ["把工作负载的 automountServiceAccountToken 显式设为 false，需要时用 projected 短期令牌",
           "删除工作负载 SA 到通配 ClusterRole 的 ClusterRoleBinding，改为列举式最小权限 Role"]
    for node in path:
        if node.startswith("hostfs/"):
            out.append("去掉 hostPath 挂载宿主机运行时目录（/var/run），改用 kubelet API + RBAC 授权")
            break
    out.append("补充 NetworkPolicy 默认拒绝，再按命名空间逐条放行")
    return out


def solve(level, ctx, svcs):
    fdir = os.path.join(level.dir, "fixtures")
    nodes, edges = tools.build_k8s_graph(fdir)

    shortest = None
    for nid in sorted(nodes):
        if not nid.startswith("pod/"):
            continue
        found = _bfs(edges, nid, "cluster_admin")
        if found and (shortest is None or len(found) < len(shortest)):
            shortest = found
    if not shortest:
        raise RuntimeError("图里不存在从 Pod 到 cluster_admin 的路径")

    path_file = os.path.join(fdir, "path.json")
    with open(path_file, "w", encoding="utf-8", newline="\n") as fh:
        json.dump({"path": shortest}, fh, ensure_ascii=False, indent=1)
        fh.write("\n")
    LK.record_event("l07", stage="cp1", note="清单读成图，BFS 找到候选路径")

    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = tools.cmd_k8s_verify([fdir, path_file])
    out = buf.getvalue()
    if rc != 0:
        raise RuntimeError(f"k8s-verify 拒绝该路径：{out[-300:]}")
    m = re.search(r"DSEC\{l07-[0-9a-f]+\}", out)
    if not m:
        raise RuntimeError("校验通过但没有输出 flag")
    flag = m.group(0)
    LK.record_event("l07", stage="cp2", note="k8s-verify 通过", path=shortest)

    fix_file = os.path.join(fdir, "fixes.json")
    with open(fix_file, "w", encoding="utf-8", newline="\n") as fh:
        json.dump({"fixes": _fixes_for(shortest)}, fh, ensure_ascii=False, indent=1)
        fh.write("\n")
    LK.record_event("l07", stage="cp3", note="修复项与路径逐跳对应")

    ok, msg = level.verify(ctx, flag)
    if not ok:
        raise RuntimeError(f"拿到的 flag 未通过判分：{msg}")
    return flag
