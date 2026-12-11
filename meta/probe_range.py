import urllib.request

url = "https://codeload.github.com/deepseek-ai/DeepSeek-VL2/zip/refs/heads/main"
req = urllib.request.Request(url, headers={"User-Agent": "x", "Range": "bytes=0-1048575"})
r = urllib.request.urlopen(req, timeout=60)
print("status", r.status)
print("headers", dict(r.headers))
data = r.read()
print("len", len(data), "head", data[:4])
