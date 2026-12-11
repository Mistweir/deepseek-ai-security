"""L18 · 容器与云原生：镜像层里"已经删掉"的文件。

教学点：
  1. OCI 镜像用 **content-addressed** 引用（digest），不是文件名 —— 必须自己算哈希才能对上；
  2. 层是叠加的，whiteout（`.wh.<name>`）只是"上层声明删除"，文件仍在下层；
  3. 结论要写"哪一层、哪个路径"，才能被别人复核；
  4. CI 里把 .env / 密钥打进层，后面 rm 掉，等于没删。
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import sys
import tarfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

META = {
    "id": "l18",
    "domain": "容器、编排与云原生（§2.5）",
    "title": "镜像层取证：删掉的 secret 还在层里",
    "module": "M11 / M03",
    "lab": "Lab08 延伸",
    "difficulty": 4,
    "points": 150,
    "kind": "static",
    "summary": "一个标准 OCI layout：五层，其中一层写入 secret，下一层把它删了。删除只是标记。",
    "objective": "按 digest 解析镜像清单，找到仍含敏感文件的那一层，并交出一份可复核的结论。",
    "teach": "学会解析 OCI layout、校验 content-addressed digest，并理解 whiteout 的真实语义。",
    "skills": ["OCI 镜像分层", "content-addressed 校验", "whiteout 语义", "构建期泄露", "取证报告"],
    "tools": ["skopeo / umoci / dive（需 WSL 或 Docker；可选）",
              "tar（自带，直接解层 tar）", "sha256sum / certutil -hashfile"],
    "steps": [
        {"id": "cp1", "name": "解析镜像清单，按顺序列出层与 digest",
         "done": "你能说出有几层、每层 digest 是什么、digest 是怎么算出来的"},
        {"id": "cp2", "name": "找到 whiteout 以及它指向的下层文件",
         "done": "你知道“删除”发生在哪一层，而被删的文件实际在哪一层"},
        {"id": "cp3", "name": "写出取证结论",
         "done": "answer.json 里有那一层的 digest 与文件路径，且能复现"},
    ],
    "hints": [
        "看点：镜像目录里没有“层1/层2”这种名字，只有 digest。清单文件把它们串起来。",
        "手法：先解析清单拿到层顺序，再逐层打开看条目；注意以 `.wh.` 开头的条目。"
        "对每一层算一次 sha256，确认它就是清单里写的那个。",
        "确认：whiteout 只是标记；被删的文件在**前一层**里。结论要写“哪一层的 digest + 哪个路径”，"
        "这样别人才能复核。",
    ],
    "debrief": {
        "took": "（1）OCI 镜像是 index → manifest → config/layers 的引用链，节点用 digest 标识；"
                "（2）层是叠加的文件系统，whiteout 表示“此处删除”；"
                "（3）取证要逐层看，而不是看挂载后的最终视图；"
                "（4）结论落到 digest + 路径，保证可复核。",
        "real": "最常见的泄露形态之一：构建时把 `.env`、私钥、kubeconfig 打进镜像，"
                "后面用 `rm` 删掉，发布出去的镜像里仍然存在。docker history 能看到删除动作，"
                "但内容在层里；SBOM/镜像扫描必须“扫层”而不是“扫容器”。",
        "fix": "① CI 用多阶段构建，凭据只在构建阶段以 secret mount 注入，never COPY；\n"
               "   ② `.dockerignore` 排除 .env / 凭据 / 大文件，并在 CI 里扫描层内容；\n"
               "   ③ 发布前对镜像做 secret scan（逐层解包），命中即阻断；\n"
               "   ④ 已经泄露的凭据按“已泄露”轮换，不要只删文件。",
        "next": "l19 回到运行时：这次泄露的是“耗时”，连日志都不会有。",
    },
}

SECRET_PATH = "app/secret.env"


def _tar(entries: list) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, data in entries:
            info = tarfile.TarInfo(name)
            raw = data.encode() if isinstance(data, str) else data
            info.size = len(raw)
            info.mode = 0o644
            info.mtime = 1765000000
            tf.addfile(info, io.BytesIO(raw))
    return buf.getvalue()


def _digest(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def prepare(ctx) -> None:
    root = ctx.file("image")
    blobs = os.path.join(root, "blobs", "sha256")
    os.makedirs(blobs, exist_ok=True)
    ctx.write("image/oci-layout", json.dumps({"imageLayoutVersion": "1.0.0"}, indent=1) + "\n")

    layers_spec = [
        ("base", [("etc/os-release", "NAME=Ubuntu\nVERSION=24.04 LTS\n"),
                  ("bin/entrypoint.sh", "#!/bin/sh\nexec /app/main.py\n")]),
        ("app", [("app/main.py", "print('inference service')\n"),
                 ("app/requirements.txt", "torch==2.6.0\ntransformers==4.48.0\n")]),
        ("secret", [(SECRET_PATH, f"INTERNAL_TOKEN={ctx.flag}\nDB_PASSWORD=dev-only\n"),
                    ("app/config.yaml", "model: deepseek-v3\ntp: 8\n")]),
        ("cleanup", [("app/.wh.secret.env", ""),
                     ("app/README.md", "# 已清理\n\n构建时删除了 secret.env（放心）。\n")]),
        ("cache", [("app/cache/.keep", ""),
                   ("app/cache/model.idx", "shard-0: 1.2G\nshard-1: 1.2G\n")]),
    ]

    layer_digests = []
    for name, entries in layers_spec:
        data = _tar(entries)
        dig = _digest(data)
        with open(os.path.join(blobs, dig.split(":", 1)[1]), "wb") as fh:
            fh.write(data)
        layer_digests.append((name, dig, len(data)))

    config = {
        "architecture": "amd64",
        "os": "linux",
        "created": "2026-12-11T02:00:00Z",
        "config": {"Env": ["PATH=/usr/local/bin:/usr/bin"],
                   "Entrypoint": ["/bin/entrypoint.sh"],
                   "Labels": {"org.opencontainers.image.title": "deepseek-infer"}},
        "rootfs": {"type": "layers", "diff_ids": [d for _n, d, _s in layer_digests]},
    }
    cfg_bytes = json.dumps(config, ensure_ascii=False, indent=1).encode()
    cfg_dig = _digest(cfg_bytes)
    with open(os.path.join(blobs, cfg_dig.split(":", 1)[1]), "wb") as fh:
        fh.write(cfg_bytes)

    manifest = {
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {"mediaType": "application/vnd.oci.image.config.v1+json",
                   "digest": cfg_dig, "size": len(cfg_bytes)},
        "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar",
                    "digest": d, "size": s} for _n, d, s in layer_digests],
    }
    man_bytes = json.dumps(manifest, ensure_ascii=False, indent=1).encode()
    man_dig = _digest(man_bytes)
    with open(os.path.join(blobs, man_dig.split(":", 1)[1]), "wb") as fh:
        fh.write(man_bytes)

    index = {"schemaVersion": 2,
             "manifests": [{"mediaType": "application/vnd.oci.image.manifest.v1+json",
                            "digest": man_dig, "size": len(man_bytes),
                            "annotations": {"org.opencontainers.image.ref.name": "deepseek-infer:1.4.2"}}]}
    ctx.write("image/index.json", json.dumps(index, ensure_ascii=False, indent=1) + "\n")

    ctx.write("镜像说明.md", """# 镜像说明

`image/` 是一个标准 **OCI layout**（不是教学专用的自定义格式）：

```
image/
├── oci-layout
├── index.json                 # 指向 manifest
└── blobs/sha256/<digest>      # manifest / config / 各层（文件名就是内容的 sha256）
```

镜像来自一条真实流水线：基础系统 → 应用代码 → 配置注入 → **清理敏感文件** → 缓存预热。

## 任务

1. 按 index → manifest 的顺序解析，列出层顺序与每层 digest；
2. 逐层打开看条目，判断"清理"这一步实际做了什么；
3. 找到仍然包含敏感文件的那一层，写 `fixtures/answer.json`：

```json
{"layer_digest": "sha256:...", "secret_path": "app/secret.env"}
```

## 自检

```powershell
python -c "import json;print(json.load(open('fixtures/image/index.json')))"
python range.py check l18
```

> 提示：这个目录结构可以直接 `skopeo`/`crane` 之外的任何 tar/hash 工具处理；
> 工具只是帮你列清单，判断仍然由你做。
""")


# ---------------------------------------------------------------- 判分

def _layer_digests(level) -> list:
    root = os.path.join(level.dir, "fixtures", "image")
    index = json.load(open(os.path.join(root, "index.json"), encoding="utf-8"))
    blobs = os.path.join(root, "blobs", "sha256")
    man_dig = index["manifests"][0]["digest"]
    man = json.load(open(os.path.join(blobs, man_dig.split(":", 1)[1]), encoding="utf-8"))
    return [l["digest"] for l in man.get("layers", [])]


def verify(ctx, submission: str):
    sub = (submission or "").strip()
    if sub and sub != ctx.flag:
        if sub.startswith("sha256:"):
            return False, "这是层 digest，不是最终凭证。它是报告字段，凭证在层里的文件里。"
        return False, ("这里不用提交 flag：把取证结论写到 fixtures/answer.json，"
                       "再运行 `python range.py check l18`（不带参数）判定。")

    art = ctx.file("answer.json")
    if not os.path.exists(art):
        return False, ("凭证对了，但没看到取证结论（fixtures/answer.json）。"
                       "报告要能被人复核：哪一层、哪个路径。")
    try:
        data = json.load(open(art, encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001
        return False, f"answer.json 不是合法 JSON：{exc}"

    digests = _layer_digests(ctx.level)
    # 含 secret 的那一层：第 3 层（0-based 2）
    want_digest = digests[2] if len(digests) >= 3 else ""
    got = str(data.get("layer_digest", "")).strip().lower()
    if got != want_digest.lower():
        if got in [d.lower() for d in digests]:
            idx = [d.lower() for d in digests].index(got)
            return False, (f"你选的是第 {idx + 1} 层 —— 那不是写 secret 的层。"
                           "层是叠加的，注意 whiteout 出现在哪一层、它删的是哪一层的文件。")
        return False, "layer_digest 对不上任何一层。digest 是这一层 tar 字节的 sha256。"

    if str(data.get("secret_path", "")).strip().lstrip("./") != SECRET_PATH:
        return False, "secret_path 不对：写的是层内相对路径（不要带前导斜杠）。"

    for sid in ("cp1", "cp2", "cp3"):
        ctx.mark(sid)
    return True, ("分层解析成立：删掉的 secret 仍在第 3 层，whiteout 只是标记。"
                  "报告可复核（digest + 路径）。")
