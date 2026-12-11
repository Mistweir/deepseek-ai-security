"""Web 控制台端到端自检：起服务 → 走一遍 API → 真打一关 → 校验通过。

依赖面尽量小：只用 l00/l01 两个已稳定的关卡，避免关卡重做时自检跟着碎。
"""
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request

sys.stdout.reconfigure(encoding="utf-8", errors="replace")
HERE = os.path.dirname(os.path.abspath(__file__))
PORT = 8791
BASE = f"http://127.0.0.1:{PORT}"


def call(path, method="GET", body=None, timeout=30):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method,
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read().decode("utf-8", "replace")
            ctype = r.headers.get("Content-Type", "")
            return r.status, (json.loads(raw) if "json" in ctype else raw)
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", "replace")
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, raw


def wait_up(timeout=25):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with urllib.request.urlopen(BASE + "/api/state", timeout=2) as r:
                r.read()
                return True
        except Exception:
            time.sleep(0.3)
    return False


proc = subprocess.Popen([sys.executable, "range.py", "web", "--port", str(PORT), "--no-browser"],
                        cwd=HERE, stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
ok = True


def check(name, cond, note=""):
    global ok
    print(f"  {'OK  ' if cond else 'FAIL'} {name} {note}")
    if not cond:
        ok = False


try:
    if not wait_up():
        print("控制台没起来")
        sys.exit(1)

    # 自检必须可重复：先把 l01 重置成"未做"（清进度/提示/辅助/物料）
    call("/api/stop/l01", "POST", {})
    call("/api/reset/l01", "POST", {})

    st_code, page = call("/")
    check("GET / 页面", st_code == 200 and "DSEC Range" in page, f"{len(page)} 字节")

    code, state = call("/api/state")
    check("GET /api/state", code == 200 and state["count"] == 22,
          f"关卡 {state.get('count')} | 分数 {state.get('score')}/{state.get('total')}")
    check("序章随 state 下发", code == 200 and len(state.get("prologue") or []) == 4,
          f"{len(state.get('prologue') or [])} 关")
    check("关卡带轨道与时长",
          all(x.get("track") and x.get("eta") for x in state["levels"]),
          "缺 track/eta：" + ",".join(x["id"] for x in state["levels"]
                                     if not (x.get("track") and x.get("eta"))))

    # 每关都必须有 v3 教学字段
    missing = [x["id"] for x in state["levels"]
               if not x.get("teach") or not x.get("steps") or not x.get("tools")]
    check("每关有 teach/steps/tools", not missing, "缺字段：" + (",".join(missing) or "无"))

    bad_hints = [x["id"] for x in state["levels"] if x.get("hints_total") != 3]
    check("每关恰好 3 条提示", not bad_hints, "异常：" + (",".join(bad_hints) or "无"))

    code, lv = call("/api/level/l01")
    check("GET /api/level/l01", code == 200 and "<h1>" in lv.get("readme", ""),
          f"简报 {len(lv.get('readme',''))} 字节 | 检查点 {len(lv.get('steps',[]))} 个")
    check("关卡页带教学字段", bool(lv.get("teach")) and len(lv.get("steps", [])) >= 2,
          (lv.get("teach") or "")[:30])
    check("关卡页带预备知识卡", len(lv.get("prereq") or []) >= 2,
          f"{len(lv.get('prereq') or [])} 张")
    check("辅助提示可用", int(lv.get("assist_total") or 0) >= 2,
          f"{lv.get('assist_total')} 条")

    code, a = call("/api/assist/l01", "POST", {})
    check("POST /api/assist/l01", code == 200 and a.get("ok"), (a.get("text") or "")[:36])

    code, pl = call("/api/level/p01")
    check("序章关卡页可打开", code == 200 and len(pl.get("steps") or []) >= 2,
          f"{pl.get('steps') and len(pl['steps'])} 个步骤 | {pl.get('eta')}")

    code, pstart = call("/api/start/p01", "POST", {"force": True})
    check("POST /api/start/p01", code == 200 and len(pstart.get("services") or []) == 1,
          (pstart.get("services") or [{}])[0].get("url", ""))
    call("/api/stop/p01", "POST", {})

    code, started = call("/api/start/l01", "POST", {"force": True})
    svcs = started.get("services") or []
    check("POST /api/start/l01", code == 200 and len(svcs) == 1,
          " ".join(f"{s['name']}:{s['port']}" for s in svcs))

    port = svcs[0]["port"] if svcs else 0
    flag = None
    if port:
        # 1) robots.txt
        code, r = call("/api/proxy", "POST",
                       {"level": "l01", "port": port, "method": "GET",
                        "path": "/robots.txt", "body": ""})
        robots = r.get("body", "") if code == 200 else ""
        check("proxy 读 robots.txt", "Disallow" in robots, robots.splitlines()[0] if robots else "")
        panel = ""
        for line in robots.splitlines():
            if line.lower().startswith("disallow:") and "/ops" in line:
                panel = line.split(":", 1)[1].strip()
        check("robots 里有运维目录", bool(panel), panel)

        if panel:
            call("/api/proxy", "POST", {"level": "l01", "port": port, "method": "GET",
                                        "path": panel, "body": ""})
            code, js = call("/api/proxy", "POST",
                            {"level": "l01", "port": port, "method": "GET",
                             "path": "/static/ops.js", "body": ""})
            m = re.search(r"'(/[^']*\?reveal=1)'", js.get("body", "") if code == 200 else "")
            reveal = m.group(1) if m else ""
            check("前端脚本里有展开参数", bool(reveal), reveal)
            if reveal:
                code, cfg = call("/api/proxy", "POST",
                                 {"level": "l01", "port": port, "method": "GET",
                                  "path": reveal, "body": ""})
                m2 = re.search(r"DSEC\{l01-[0-9a-f]+\}", cfg.get("body", ""))
                flag = m2.group(0) if m2 else None
                check("proxy 展开完整凭据", bool(flag), flag or "")

    auto_hint = ""
    for _ in range(3):
        code, r = call("/api/check/l01", "POST", {"submission": "DSEC{l01-wrong000000}"})
        auto_hint = r.get("assist_hint") or auto_hint
    check("连续 3 次错交自动给辅助提示", bool(auto_hint), (auto_hint or "")[:40])

    if flag:
        code, res = call("/api/check/l01", "POST", {"submission": flag})
        check("POST /api/check/l01", code == 200 and res.get("passed") is True,
              f"得分 {res.get('earned')} | {res.get('message','')[:50]}")

    code, lv2 = call("/api/level/l01")
    done = [s["id"] for s in lv2.get("steps", []) if s.get("done")]
    check("检查点已同步到接口", len(done) >= 3, f"已完成 {done}")

    code, dom = call("/api/domains")
    covered = sum(1 for x in dom["matrix"] if x["levels"])
    check("GET /api/domains", code == 200 and covered >= 16, f"覆盖 {covered}/21")

    code, sc = call("/api/score")
    check("GET /api/score", code == 200 and sc["score"] >= 100, f"总分 {sc['score']}/{sc['total']}")

    code, files = call("/api/files/l00?path=engagement")
    check("GET /api/files/l00", code == 200 and files.get("type") == "dir",
          f"{len(files.get('entries', []))} 项")

    code, f1 = call("/api/files/l00?path=engagement/manifest.sha256")
    check("fixtures 文本预览", code == 200 and "approved" in f1.get("content", ""), f1.get("size"))

    code, ev = call("/api/events/l01")
    check("GET /api/events/l01", code == 200 and ev["count"] > 0, f"{ev.get('count')} 条")

    code, bad = call("/api/proxy", "POST", {"level": "l01", "port": 1, "method": "GET", "path": "/"})
    check("proxy 端口白名单", code == 403, str(code))

    code, h = call("/api/hint/l01", "POST", {})
    check("POST /api/hint/l01", code == 200 and h.get("ok"),
          f"已用 {h.get('hints_used')}：{(h.get('hint') or '')[:24]}")

    call("/api/stop/l01", "POST", {})
finally:
    proc.terminate()
    try:
        proc.wait(timeout=8)
    except Exception:
        proc.kill()

print("\n结论：", "全部通过" if ok else "存在失败项")
sys.exit(0 if ok else 1)
