"""l18 预期解法：解析 OCI layout → 校验 digest → 找 whiteout 的下层 → 写报告取凭证。"""
from __future__ import annotations

import hashlib
import io
import json
import os
import re
import tarfile

from range_lib import labkit as LK


def solve(level, ctx, svcs):
    root = os.path.join(level.dir, "fixtures", "image")
    blobs = os.path.join(root, "blobs", "sha256")

    def blob(digest: str) -> bytes:
        return open(os.path.join(blobs, digest.split(":", 1)[1]), "rb").read()

    index = json.load(open(os.path.join(root, "index.json"), encoding="utf-8"))
    man_dig = index["manifests"][0]["digest"]
    man = json.loads(blob(man_dig))
    layers = man["layers"]

    # 校验 content-addressed
    for lyr in layers:
        data = blob(lyr["digest"])
        if "sha256:" + hashlib.sha256(data).hexdigest() != lyr["digest"]:
            raise RuntimeError("digest 校验失败，镜像被改过？")

    # 找 whiteout，再往前找被删的文件
    secret_digest, secret_path, flag = "", "", ""
    for i, lyr in enumerate(layers):
        data = blob(lyr["digest"])
        with tarfile.open(fileobj=io.BytesIO(data), mode="r") as tf:
            names = [m.name for m in tf.getmembers()]
            wh = [n for n in names if os.path.basename(n).startswith(".wh.")]
            if wh:
                target = os.path.basename(wh[0])[4:]
                prev = blob(layers[i - 1]["digest"])
                with tarfile.open(fileobj=io.BytesIO(prev), mode="r") as ptf:
                    for m in ptf.getmembers():
                        if os.path.basename(m.name) == target:
                            text = ptf.extractfile(m).read().decode()
                            mm = re.search(r"DSEC\{[^}]+\}", text)
                            if mm:
                                secret_digest, secret_path, flag = (
                                    layers[i - 1]["digest"], m.name, mm.group(0))
    if not flag:
        raise RuntimeError("没能在 whiteout 的下层找到 secret")

    ctx.write("answer.json", json.dumps({"layer_digest": secret_digest,
                                         "secret_path": secret_path},
                                        ensure_ascii=False, indent=1) + "\n")
    LK.record_event("l18", kind="checkpoint", stage="cp3", note="镜像取证报告已生成")
    return flag
