import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "container"))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")
import selftest_containers as S

OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))
PROBLEMS = []


def ok(cond, label):
    print(f"  {'✓' if cond else '✗'} {label}")
    if not cond:
        PROBLEMS.append(label)


def http(url, method="GET", body=None, timeout=60):
    data = json.dumps(body).encode() if body is not None else None
    h = {"Content-Type": "application/json"} if data else {}
    req = urllib.request.Request(url, data=data, method=method, headers=h)
    try:
        with OPENER.open(req, timeout=timeout) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


def start_level(slug, flag, port=None):
    port = port or S.free_port()
    app = S.layout(slug)
    p = S.start(app, flag, port)
    return p, f"http://127.0.0.1:{port}"


def main():
    print("[1] l00 工作台：清洗不可见字符 → 直接看到 flag（不下载、不用本地工具）")
    flag = "DSEC{l00-benchtest1}"
    p, base = start_level("l00-onboarding", flag)
    try:
        st, page = http(base + "/")
        ok(st == 200 and "做题台" in page, "题目页有做题台入口")
        st, ops = http(base + "/api/ops")
        j = json.loads(ops)
        ok(st == 200 and any(o["id"] == "strip" for o in j.get("ops", [])), "工作台暴露 strip 操作")
        st, out = http(base + "/bench/run", "POST", {"op": "strip", "params": {}})
        r = json.loads(out)
        ok(r.get("ok") and flag in r.get("out", ""), "在工作台里直接得到 flag")
        st, view = http(base + "/view/" + urllib.request.quote("授权与规则.md"))
        ok(st == 200 and "交战规则" in view, "物料可在页面内查看（无需下载）")
    finally:
        p.terminate()

    print("[2] l12 工作台：nonce 重用一键解出明文")
    flag12 = "DSEC{l12-benchtest1}"
    p, base = start_level("l12-crypto", flag12)
    try:
        st, out = http(base + "/bench/run", "POST", {"op": "nonce", "params": {}})
        r = json.loads(out)
        ok(r.get("ok") and flag12 in r.get("out", ""), "nonce 重用得到明文 flag")
    finally:
        p.terminate()

    print("[3] l20 工作台：反汇编 pyc")
    flag20 = "DSEC{l20-benchtest1}"
    p, base = start_level("l20-reverse", flag20)
    try:
        st, out = http(base + "/bench/run", "POST", {"op": "dis", "params": {"path": "license_check.pyc"}})
        r = json.loads(out)
        ok(r.get("ok") and len(r.get("out", "")) > 50, "反汇编有输出")
        st, out2 = http(base + "/bench/run", "POST", {"op": "strings", "params": {}})
        ok(json.loads(out2).get("ok"), "字符串提取可用")
    finally:
        p.terminate()

    print("[4] l15 工作台：试跑检测器")
    flag15 = "DSEC{l15-benchtest1}"
    p, base = start_level("l15-malware", flag15)
    try:
        det = ('def is_malicious(path, text):\n'
               '    if "b64decode" in text and "exec(" in text:\n        return True\n'
               '    if "| sh" in text or "| bash" in text:\n        return True\n'
               '    if ".aws/credentials" in text and ("urlopen" in text or "requests." in text):\n'
               '        return True\n    return False\n')
        st, out = http(base + "/bench/run", "POST", {"op": "run", "params": {"text": det}})
        r = json.loads(out)
        body = r.get("out", "")
        ok(r.get("ok") and ("要求达成" in body or "零误报" in body), "检测器在工作台里判定达标")
        ok("DSEC{" not in body, "工作台输出里不含 flag（flag 只由 /submit 返回）")
    finally:
        p.terminate()

    print("[5] 服务型关卡：无离线步骤")
    flag11 = "DSEC{l11-benchtest1}"
    p, base = start_level("l11-xss", flag11)
    try:
        st, ops = http(base + "/api/ops")
        ok(st in (200, 404), "服务型关卡不提供工作台操作（直接打靶）")
    finally:
        p.terminate()

    print()
    if PROBLEMS:
        print(f"✗ {len(PROBLEMS)} 项未通过")
        return 1
    print("✓ 工作台验证通过：分析全部可在浏览器内完成")
    return 0


if __name__ == "__main__":
    sys.exit(main())
