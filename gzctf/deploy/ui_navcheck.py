"""导航连通性检查：起每个服务型靶标，抓页面里所有导航链接，逐个请求必须 200 且返回 HTML。

这就是"不要再出现点了没反应/混来混去"的自动守门人。
"""
import os
import re
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request

sys.stdout.reconfigure(encoding="utf-8", errors="replace")
ROOT = r"E:\Desktop\deepseek-ai-security\range"
OP = urllib.request.build_opener(urllib.request.ProxyHandler({}))

LEVELS = ["l04-prompt-injection", "l05-agent-tool-hijack", "l06-inference",
          "l09-capstone", "l11-xss", "l13-jwt", "l19-side-channel"]


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def get(url, accept="text/html"):
    req = urllib.request.Request(url, headers={"Accept": accept})
    try:
        with OP.open(req, timeout=8) as r:
            return r.status, r.headers.get("Content-Type", ""), r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.headers.get("Content-Type", ""), e.read().decode("utf-8", "replace")
    except Exception as exc:  # noqa: BLE001
        return 0, "", str(exc)


def main():
    problems = []
    for slug in LEVELS:
        port = free_port()
        run = os.path.join(os.environ.get("TEMP", "/tmp"), f"nav-{slug}")
        os.makedirs(run, exist_ok=True)
        env = dict(os.environ, PYTHONIOENCODING="utf-8")
        proc = subprocess.Popen(
            [sys.executable, os.path.join(ROOT, "levels", slug, "target.py"),
             "--port", str(port), "--flag", "DSEC{navcheck}",
             "--events", os.path.join(run, "e.jsonl"), "--run", run],
            env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        base = f"http://127.0.0.1:{port}"
        ready = False
        for _ in range(60):
            time.sleep(0.25)
            if get(base + "/")[0] == 200:
                ready = True
                break
        if not ready:
            print(f"  ✗ {slug}: 起不来")
            problems.append(f"{slug} 启动失败")
            proc.terminate()
            continue

        st, ctype, html = get(base + "/")
        navs = sorted(set(re.findall(r'<a class="(?:on|)"?[^"]*" href="(/[^"#]*)"', html)))
        navs = [n for n in navs if not n.startswith("/files/")]
        bad = []
        for path in navs:
            st2, ct2, body = get(base + path)
            is_html = "text/html" in ct2
            if st2 != 200 or not is_html:
                bad.append(f"{path} → {st2} {ct2.split(';')[0]}")
        mark = "✓" if not bad else "✗"
        print(f"  {mark} {slug:24} 导航 {len(navs)} 项：{' '.join(navs)}")
        for b in bad:
            print(f"       ✗ {b}")
            problems.append(f"{slug} {b}")
        proc.terminate()

    print()
    if problems:
        print(f"✗ {len(problems)} 个导航问题")
        return 1
    print("✓ 所有靶标导航全部 200 且返回 HTML")
    return 0


if __name__ == "__main__":
    sys.exit(main())
