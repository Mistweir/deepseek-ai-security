"""逐个起服务型靶标，抓页面截图并断言 200 + 含 uikit 顶栏。"""
import os
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request

sys.stdout.reconfigure(encoding="utf-8", errors="replace")
ROOT = r"E:\Desktop\deepseek-ai-security\range"
EDGE = r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
OUT = r"E:\Desktop\deepseek-ai-security\gzctf\assets"
OP = urllib.request.build_opener(urllib.request.ProxyHandler({}))
LEVELS = {
    "l04-prompt-injection": "/",
    "l05-agent-tool-hijack": "/",
    "l06-inference": "/",
    "l09-capstone": "/",
    "l11-xss": "/feedback",
    "l13-jwt": "/",
    "l19-side-channel": "/",
}
problems = []


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def main():
    for slug, path in LEVELS.items():
        port = free_port()
        run = os.path.join(os.environ.get("TEMP", "/tmp"), f"svc-{slug}")
        os.makedirs(run, exist_ok=True)
        env = dict(os.environ, PYTHONIOENCODING="utf-8")
        proc = subprocess.Popen(
            [sys.executable, os.path.join(ROOT, "levels", slug, "target.py"),
             "--port", str(port), "--flag", "DSEC{uicheck1}",
             "--events", os.path.join(run, "e.jsonl"), "--run", run],
            env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        url = f"http://127.0.0.1:{port}{path}"
        ok, body = False, ""
        for _ in range(40):
            time.sleep(0.25)
            try:
                with OP.open(url, timeout=3) as r:
                    body = r.read().decode("utf-8", "replace")
                    ok = r.status == 200
                    break
            except Exception:
                continue
        styled = "DSEC Ops Console" in body or '<header class="top">' in body or 'class="top"' in body
        has_kpi = 'class="kpis"' in body or "kpi" in body
        mark = "✓" if (ok and styled) else "✗"
        print(f"  {mark} {slug:24} {url.replace('http://127.0.0.1:', ':')} "
              f"{'200' if ok else 'FAIL'} uikit={styled} kpi={has_kpi} len={len(body)}")
        if not (ok and styled):
            err = b""
            try:
                proc.terminate()
                err = proc.stderr.read() or b""
            except Exception:
                pass
            print("     ", err.decode("utf-8", "replace")[-400:])
            problems.append(slug)
        # 截图
        try:
            subprocess.run([EDGE, "--headless=new", "--disable-gpu", "--hide-scrollbars",
                            f"--user-data-dir={os.path.join(os.environ.get('TEMP', '/tmp'), 'edgeui')}",
                            "--virtual-time-budget=3500", "--window-size=1440,1000",
                            f"--screenshot={os.path.join(OUT, f'svc-{slug[:3]}.png')}", url],
                           capture_output=True, timeout=90)
        except Exception:
            pass
        proc.terminate()
    print()
    print("失败：", problems or "无")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
