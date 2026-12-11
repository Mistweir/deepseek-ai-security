import urllib.request

urls = [
    "https://codeload.github.com/deepseek-ai/DeepSeek-V3/zip/refs/heads/main",
    "https://github.com/deepseek-ai/DeepSeek-V3/archive/refs/heads/main.zip",
    "https://api.github.com/repos/deepseek-ai/DeepSeek-V3/zipball/main",
    "https://codeload.github.com/deepseek-ai/DeepSeek-V3/legacy.zip/main",
]
for u in urls:
    try:
        req = urllib.request.Request(u, headers={"User-Agent": "x"})
        r = urllib.request.urlopen(req, timeout=60)
        d = r.read()
        print("OK", r.status, r.geturl(), len(d), u)
    except Exception as e:  # noqa: BLE001
        print("ERR", repr(e)[:150], u)
