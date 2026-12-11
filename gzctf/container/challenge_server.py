#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""GZCTF 题目服务（文件分析型关卡）：把一关做成"网页里可交互"的靶标。

设计要点（针对"不要附件、不要把 flag 放进附件"）：
  1. 容器启动时用平台注入的 **GZCTF_FLAG** 现场生成物料（fixtures），因此每个队伍/实例的
     物料里嵌的是各自不同的 flag；
  2. 物料通过 HTTP 下载（`/files/<path>`），**不再打包成附件**，也不存在明文 flag.txt；
  3. `/submit` 用关卡自己的 verify() 判分：**只有做对才把 flag 返回给选手**
     （即：flag 是奖励，不是随材料一起发出去的答案）。

路由：
  GET  /                    题目说明（README 渲染）+ 文件列表
  GET  /files/<path>        下载物料（目录会列 JSON）
  POST /submit              {"answer": "..."}      → {"ok": true, "flag": "..."} / {"ok": false}
  GET  /healthz             健康检查
"""
from __future__ import annotations

import importlib.util
import html
import json
import os
import sys
import urllib.parse

APP = "/app" if os.path.isdir("/app") else os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, APP)

from range_lib import httpkit as H  # noqa: E402
from range_lib import uikit as UI  # noqa: E402

FLAG = (os.environ.get("GZCTF_FLAG") or os.environ.get("DSEC_FLAG") or "DSEC{dev-local}").strip()


def _level_dir() -> str:
    cands = [os.environ.get("DSEC_LEVEL"), os.path.join(APP, "level"), "/app/level",
             os.path.join(APP, "..", "levels")]
    for c in cands:
        if c and os.path.exists(os.path.join(c, "level.py")):
            return os.path.abspath(c)
    raise SystemExit(f"找不到关卡目录（试过 {[c for c in cands if c]}）")


LEVEL_DIR = _level_dir()
RUN_DIR = os.environ.get("DSEC_RUN", "/tmp/dsec")
os.makedirs(RUN_DIR, exist_ok=True)
FIXTURES = os.path.join(LEVEL_DIR, "fixtures")


class Shim:
    """给 level.prepare() / level.verify() 用的最小上下文（对齐 core.Ctx 的接口）。"""

    def __init__(self, rid: str):
        self.flag = FLAG
        self.dir = LEVEL_DIR
        self.run_dir = RUN_DIR
        self.rid = rid
        self.meta: dict = {}
        self.ports: dict = {}
        self.events_file = os.path.join(RUN_DIR, "events.jsonl")
        steps = (META.get("steps") or []) if isinstance(META, dict) else []
        self.level = _LevelView(steps, rid)

    # --- 物料
    def file(self, *parts) -> str:
        return os.path.join(self.dir, "fixtures", *parts)

    def write(self, rel: str, data, binary: bool = False) -> str:
        path = os.path.join(self.dir, "fixtures", rel)
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        if binary:
            with open(path, "wb") as fh:
                fh.write(data if isinstance(data, bytes) else str(data).encode())
        else:
            with open(path, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(data)
        return path

    # --- 事件 / 检查点
    def add_event(self, kind, **fields):
        rec = {"kind": kind, **fields}
        try:
            with open(self.events_file, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
        except Exception:
            pass

    def mark(self, sid: str, **fields) -> None:
        if sid:
            self.add_event("checkpoint", stage=sid, **fields)

    def events(self) -> list:
        out = []
        try:
            with open(self.events_file, encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if line:
                        try:
                            out.append(json.loads(line))
                        except Exception:
                            pass
        except OSError:
            pass
        return out

    def has_event(self, kind: str, **match) -> bool:
        for ev in self.events():
            if ev.get("kind") != kind:
                continue
            if all(ev.get(k) == v for k, v in match.items()):
                return True
        return False

    def stages_done(self) -> set:
        return {str(e["stage"]) for e in self.events()
                if e.get("kind") == "checkpoint" and e.get("stage")}

    def stage_table(self) -> list:
        done = self.stages_done()
        return [{"id": s.get("id"), "name": s.get("name", s.get("id")),
                 "done": s.get("id") in done, "how": s.get("done", "")}
                for s in (META.get("steps") or [])]

    def stop_all(self) -> list:
        return []


class _LevelView:
    """给 core.gate() 用的最小 Level 视图（只需要 steps 与 step_name）。"""

    def __init__(self, steps: list, rid: str):
        self.rid = rid
        self.steps = [dict(s) for s in steps if s.get("id")]

    def step(self, sid: str) -> dict:
        return next((s for s in self.steps if s.get("id") == sid), {})

    def step_name(self, sid: str) -> str:
        s = self.step(sid)
        return s.get("name") or sid


def load_level():
    path = os.path.join(LEVEL_DIR, "level.py")
    spec = importlib.util.spec_from_file_location("gz_level", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


MOD = load_level()
META = getattr(MOD, "META", {}) or {}
RID = str(META.get("id") or os.path.basename(LEVEL_DIR).split("-")[0])
# 辅助层（预备知识卡 / 操作建议 / 复盘）：与离线版共用 range_lib/assist.py
try:
    from range_lib import assist as _ASSIST
    _EXTRA = _ASSIST.META_EXTRA.get(RID, {})
except Exception:  # noqa: BLE001
    _EXTRA = {}
PREREQ = list(META.get("prereq") or _EXTRA.get("prereq") or [])
ASSIST = list(META.get("assist") or _EXTRA.get("assist") or [])
DEBRIEF = dict(META.get("debrief") or {})
CTX = Shim(RID)

# 把判定器需要的上下文交给 evidence.py（容器模式与 CLI 模式共用关卡 verify）
try:
    from evidence import bind as _bind
    _bind(MOD, CTX, FLAG)
except Exception as _exc:  # noqa: BLE001
    print(f"[challenge] evidence.bind 失败：{_exc}", flush=True)


def bootstrap() -> None:
    """用动态 flag 现场生成物料。"""
    prepare = getattr(MOD, "prepare", None)
    if prepare:
        try:
            prepare(CTX)
            print(f"[challenge] 物料已生成（flag 长度 {len(FLAG)}）", flush=True)
        except Exception as exc:  # noqa: BLE001
            print(f"[challenge] prepare 失败：{exc}", flush=True)


bootstrap()

app = H.App("challenge", FLAG, os.path.join(RUN_DIR, "events.jsonl"), RUN_DIR)


def _list_rel(root: str, rel: str = "") -> list:
    base = os.path.join(root, rel)
    out = []
    if not os.path.isdir(base):
        return out
    for name in sorted(os.listdir(base)):
        p = os.path.join(base, name)
        r = os.path.join(rel, name).replace(os.sep, "/")
        out.append({"name": name, "path": r, "dir": os.path.isdir(p),
                    "size": 0 if os.path.isdir(p) else os.path.getsize(p)})
    return out


def _steps_from_meta() -> list:
    """v3：优先用关卡 META["steps"]（每个检查点一条），老关卡回落到硬编码表。"""
    out = []
    for s in (META.get("steps") or []):
        name = s.get("name") or s.get("id") or ""
        how = s.get("done") or ""
        out.append(f"{name}（{how}）" if how else name)
    return out or STEPS.get(CTX.rid, [])


STEPS = {
    # 兼容旧关卡（v2）：新的关卡都自带 META["steps"]
    "l00": ["通读审计包说明与索引，判断哪一份授权文件是当前有效的",
            "比较文件字符数与可见字符数，找出不可见字符",
            "补完附带程序的两个函数并运行，提交它打印的编号"],
    "l02": ["生成组件清单，逐个回答“它是什么格式、什么时候会被执行”",
            "把风险编号、会执行代码的文件、外联主机写成报告",
            "报告达标后提交 flag"],
}


@app.get("/")
def index(req, m):
    readme = ""
    p = os.path.join(LEVEL_DIR, "README.md")
    if os.path.exists(p):
        readme = open(p, encoding="utf-8").read()

    files = _list_rel(FIXTURES) if os.path.isdir(FIXTURES) else []
    rows = []
    for f in files:
        q = urllib.parse.quote(f["path"])
        kind = "目录" if f["dir"] else f'{f["size"]} B'
        links = (f'<a href="/view/{q}">浏览</a>'
                 if f["dir"] else f'<a href="/view/{q}">查看</a> · <a href="/files/{q}">下载</a>')
        rows.append(f'<tr><td class="mono">{UI.esc(f["path"])}</td>'
                    f'<td class="mono">{kind}</td><td>{links}</td></tr>')
    files_table = (f'<table class="kv"><tr><th>文件</th><th style="width:110px">大小</th>'
                   f'<th style="width:150px">操作</th></tr>{"".join(rows)}</table>'
                   if rows else '<div class="note">本关无需物料：直接在做题页完成。</div>')

    try:
        from bench_ops import get_ops
        ops = get_ops(CTX.rid)
    except Exception:
        ops = []

    hints = ""
    for i, h in enumerate(META.get("hints", []) or [], 1):
        hints += f"<li>{UI.esc(h)}</li>"
    hints_block = (f'<details><summary>查看线索（{len(META.get("hints", []) or [])} 条）</summary>'
                   f'<ul>{hints}</ul></details>' if hints else "")

    assist_items = ""
    for a in ASSIST:
        text = a.get("text", "") if isinstance(a, dict) else str(a)
        assist_items += f"<li>{UI.esc(text)}</li>"
    assist_block = (f'<details><summary>辅助提示（{len(ASSIST)} 条 · 免费 · 不含答案）</summary>'
                    f'<ul>{assist_items}</ul></details>' if assist_items else "")

    prereq_html = "".join(
        f'<div style="margin:0 0 10px"><b>{UI.esc(c.get("t", ""))}</b>'
        f'<div class="muted" style="white-space:pre-wrap">{UI.esc(c.get("d", ""))}</div></div>'
        for c in PREREQ if isinstance(c, dict))
    prereq_block = (f'<h2 style="font-size:16px;margin:26px 0 10px">开打前该知道的</h2>'
                    f'<div class="note">{prereq_html}</div>' if prereq_html else "")

    debrief_items = ""
    for key, label in (("took", "通用手法"), ("real", "真实世界"),
                       ("fix", "正确修法"), ("next", "下一步")):
        if DEBRIEF.get(key):
            debrief_items += (f'<p><b>{UI.esc(label)}</b></p>'
                              f'<pre class="term">{UI.esc(str(DEBRIEF[key]))}</pre>')
    debrief_block = (f'<details><summary>复盘（通关后再看）</summary>{debrief_items}</details>'
                     if debrief_items else "")

    skills = "、".join(META.get("skills", []) or ["—"])
    objective = UI.esc(META.get("objective", ""))
    teach = META.get("teach") or ""
    tools = "、".join(META.get("tools") or []) or "—"

    actions = ['<a class="btn-primary" href="/bench">打开做题台 →</a>']
    if rows:
        first = files[0]["path"]
        actions.append(f'<a class="btn-ghost" href="/view/{first}">查看物料</a>')

    body = f"""
<div class="lab">
<h1>{UI.esc(META.get('title', CTX.rid))}</h1>
<p class="lead">{objective}</p>

<div class="obj">
  <h2>任务目标</h2>
  <p>{objective}</p>
  <p class="muted">领域：{UI.esc(META.get('domain', '-'))} ·
     {'本关学会：' + UI.esc(teach) if teach else ''}</p>
  <p class="muted">建议工具：{UI.esc(tools)} ｜ 技能：{UI.esc(skills)}</p>
</div>

<div class="actions">{''.join(actions)}</div>

{prereq_block}

<h2>检查点（判分看这些证据，不能跳步）</h2>
<ol class="steps">{''.join(f"<li>{UI.esc(x)}</li>" for x in _steps_from_meta())}</ol>

<h2 style="font-size:16px;margin:26px 0 10px">本关物料</h2>
{files_table}

<h2 style="font-size:16px;margin:26px 0 10px">提交答案</h2>
<div class="note">判定通过后页面会返回本实例的 flag（每个队伍/实例不同）。</div>
<div style="height:12px"></div>
<fieldset><legend>答案 / 证据</legend>
  <textarea id="a" placeholder="DSEC{...}，或本关要求的证据（报告 JSON、实现源码、序列号等）"></textarea>
  <div style="margin-top:12px"><button onclick="sub()">提交</button></div>
  <div id="out" style="margin-top:12px"></div>
</fieldset>
<script>
async function sub(){{
  var out=document.getElementById('out');
  var answer=document.getElementById('a').value;
  out.textContent='判定中…';
  var r=await fetch('/submit',{{method:'POST',headers:{{'Content-Type':'application/json'}},
    body:JSON.stringify({{answer:answer}})}});
  var j=await r.json();
  out.innerHTML='';
  var box=document.createElement('div');
  box.className='note '+(j.ok?'':'bad');
  box.textContent=j.ok?('通过：'+j.flag):('不通过：'+(j.message||'答案不对'));
  out.appendChild(box);
}}
</script>

{hints_block}
{assist_block}
{debrief_block}

<h2 style="font-size:16px;margin:26px 0 10px">题目全文</h2>
<details><summary>展开</summary><pre>{UI.esc(readme)}</pre></details>
</div>
"""
    return H.html_resp(UI.lab_page(
        META.get("title", CTX.rid), body, site="DSEC Range",
        tagline="AI 安全实训", breadcrumb=CTX.rid,
        difficulty=str(META.get("difficulty", "")),
        footer="DSEC Range · 仅用于授权范围内的演练"))


@app.get("/healthz")
def healthz(req, m):
    return H.json_resp({"ok": True, "level": CTX.rid})


@app.get("/api/ops")
def api_ops(req, m):
    """工作台可用操作（前端据此渲染表单）。"""
    try:
        from bench_ops import get_ops
        ops = [{k: v for k, v in o.items() if k != "run"} for o in get_ops(CTX.rid)]
    except Exception as exc:  # noqa: BLE001
        ops = []
        print(f"[challenge] bench_ops 加载失败：{exc}", flush=True)
    return H.json_resp({"level": CTX.rid, "ops": ops})


@app.post("/bench/run")
def bench_run(req, m):
    body = req.json() or {}
    op_id = str(body.get("op", ""))
    params = body.get("params") or {}
    try:
        from bench_ops import run_op
        out = run_op(CTX.rid, op_id, FIXTURES, params)
        return H.json_resp({"ok": True, "out": out})
    except Exception as exc:  # noqa: BLE001
        return H.json_resp({"ok": False, "out": f"{type(exc).__name__}: {exc}"})


@app.get("/view/(.+)")
def view(req, m):
    """物料查看：文本原样 / 二进制转十六进制，不需要下载。"""
    rel = urllib.parse.unquote(m.group(1)).strip("/")
    base = os.path.realpath(FIXTURES)
    target = os.path.realpath(os.path.join(base, rel))
    if not (target == base or target.startswith(base + os.sep)):
        return H.json_resp({"error": "forbidden"}, 403)
    if os.path.isdir(target):
        entries = _list_rel(FIXTURES, rel) if rel else _list_rel(FIXTURES)
        rows = []
        for e in entries:
            q2 = urllib.parse.quote(e["path"])
            kind = "目录" if e["dir"] else f'{e["size"]} B'
            rows.append(f'<tr><td class="mono">{UI.esc(e["name"])}</td>'
                        f'<td class="mono">{kind}</td>'
                        f'<td><a href="/view/{q2}">浏览</a></td></tr>')
        body = f"""<div class="lab"><h1 style="font-size:22px">目录：{UI.esc(rel or '/')}</h1>
<p class="lead">共 {len(entries)} 项</p>
<div class="actions"><a class="btn-ghost" href="/">← 返回任务书</a></div>
<table class="kv"><tr><th>名称</th><th style="width:120px">大小</th><th style="width:120px">操作</th></tr>
{''.join(rows)}</table></div>"""
        return H.html_resp(UI.lab_page(rel or "物料目录", body, site="DSEC Range",
                                       tagline="AI 安全实训", breadcrumb=CTX.rid,
                                       difficulty=str(META.get("difficulty", ""))))
    if not os.path.isfile(target):
        return H.json_resp({"error": "not found"}, 404)
    raw = open(target, "rb").read()
    try:
        text = raw.decode("utf-8")
        kind = f"文本 · {len(raw)} B"
        content = UI.code(text)
    except UnicodeDecodeError:
        lines = []
        for off in range(0, min(len(raw), 8192), 16):
            chunk = raw[off:off + 16]
            hexs = " ".join(f"{b:02x}" for b in chunk)
            txt = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
            lines.append(f"{off:08x}  {hexs:<47}  {txt}")
        kind = f"二进制 · 显示前 8 KB（共 {len(raw)} B）"
        content = UI.code("\n".join(lines), term=True)

    body = f"""
<div class="lab">
<h1 style="font-size:22px">{UI.esc(rel)}</h1>
<p class="lead">{UI.esc(kind)}</p>
<div class="actions">
  <a class="btn-ghost" href="/">← 返回任务书</a>
  <a class="btn-ghost" href="/files/{rel}">下载原文件</a>
  <a class="btn-ghost" href="/bench">做题台</a>
</div>
{content}
</div>
"""
    return H.html_resp(UI.lab_page(rel, body, site="DSEC Range", tagline="AI 安全实训",
                                   breadcrumb=CTX.rid,
                                   difficulty=str(META.get("difficulty", "")),
                                   footer="DSEC Range · 物料查看"))


@app.get("/bench")
def bench(req, m):
    """做题台：物料查看 + 分析命令 + 试跑，全部在本页完成。"""
    try:
        from bench_ops import get_ops
        ops = get_ops(CTX.rid)
    except Exception:
        ops = []

    blocks = []
    for i, op in enumerate(ops):
        fields = []
        for prm in op["params"]:
            name = prm["name"]
            label = UI.esc(prm["label"])
            default = UI.esc(str(prm.get("default", "")))
            if prm.get("type") == "textarea":
                fields.append(f'<label class="field">{label}</label>'
                              f'<textarea data-arg="{name}" '
                              f'placeholder="{UI.esc(prm.get("placeholder", ""))}">{default}</textarea>')
            else:
                fields.append(f'<label class="field">{label}</label>'
                              f'<input data-arg="{name}" value="{default}">')
        blocks.append(f"""<fieldset data-op="{op['id']}" style="margin-bottom:16px">
<legend>{UI.esc(op['label'])}</legend>
<p class="muted" style="margin:0 0 8px">{UI.esc(op['desc'])}</p>
{''.join(fields)}
<div style="margin-top:12px"><button onclick="run('{op['id']}', this)">运行</button></div>
<pre class="out" hidden style="margin-top:12px"></pre>
</fieldset>""")

    empty = ('<div class="note">本关是交互式服务，没有离线分析步骤——按任务书的入口直接打即可。</div>'
             if not ops else "")

    body = f"""
<div class="lab">
<h1>做题台</h1>
<p class="lead">物料查看、分析命令、试跑都在这里完成，不需要下载到本地。</p>

<div class="actions">
  <a class="btn-ghost" href="/">← 返回任务书</a>
</div>

{empty}
{''.join(blocks)}
<script>
async function run(op, btn){{
  var sec=btn.closest('fieldset');
  var out=sec.querySelector('pre.out');
  var params={{}};
  sec.querySelectorAll('[data-arg]').forEach(function(el){{params[el.dataset.arg]=el.value;}});
  out.hidden=false; out.textContent='运行中…';
  var r=await fetch('/bench/run',{{method:'POST',headers:{{'Content-Type':'application/json'}},
    body:JSON.stringify({{op:op,params:params}})}});
  var j=await r.json();
  out.textContent=j.out;
}}
</script>
</div>
"""
    return H.html_resp(UI.lab_page("做题台", body, site="DSEC Range",
                                   tagline="AI 安全实训", breadcrumb=CTX.rid,
                                   difficulty=str(META.get("difficulty", "")),
                                   footer="DSEC Range · 工具在容器内执行"))


@app.get("/view/(.+)")
def view(req, m):
    """在页面里直接看物料内容（文本或十六进制），不必下载。"""
    rel = urllib.parse.unquote(m.group(1)).strip("/")
    base = os.path.realpath(FIXTURES)
    target = os.path.realpath(os.path.join(base, rel))
    if not (target == base or target.startswith(base + os.sep)):
        return H.json_resp({"error": "forbidden"}, 403)
    if not os.path.isfile(target):
        return H.json_resp({"error": "not found"}, 404)
    raw = open(target, "rb").read()
    try:
        text = raw.decode("utf-8")
        kind = f"文本 · {len(raw)} B"
        body_html = UI.code(text)
    except UnicodeDecodeError:
        lines = []
        for off in range(0, min(len(raw), 8192), 16):
            chunk = raw[off:off + 16]
            hexs = " ".join(f"{b:02x}" for b in chunk)
            txt = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
            lines.append(f"{off:08x}  {hexs:<47}  {txt}")
        kind = f"二进制 · 显示前 8 KB（共 {len(raw)} B）"
        body_html = UI.code("\n".join(lines), term=True)

    body = f"""
<div class="pagehead"><div><h1>{UI.esc(rel)}</h1><p>{UI.esc(kind)}</p></div>
  <span class="spacer"></span>
  <a class="btn ghost" href="/files/{rel}">下载原文件</a></div>
{UI.card("内容", body_html, tight=False)}
"""
    return H.html_resp(UI.page(
        rel, body, product="DSEC Ops Console", tagline="物料查看器",
        nav=[("概览", "/"), ("工作台", "/bench")], user="analyst@dsec", env="TRAINING"))


@app.get("/bench")
def bench(req, m):
    """工作台：所有分析都在这里完成，不用下载、不用本地装工具。"""
    try:
        from bench_ops import get_ops
        ops = get_ops(CTX.rid)
    except Exception:
        ops = []

    blocks = []
    for i, op in enumerate(ops):
        fields = []
        for prm in op["params"]:
            name = prm["name"]
            label = UI.esc(prm["label"])
            default = UI.esc(str(prm.get("default", "")))
            if prm.get("type") == "textarea":
                fields.append(
                    f'<label class="field">{label}</label>'
                    f'<textarea data-arg="{name}" placeholder="{UI.esc(prm.get("placeholder", ""))}">'
                    f'{default}</textarea>')
            else:
                fields.append(f'<label class="field">{label}</label>'
                              f'<input data-arg="{name}" value="{default}">')
        blocks.append(f"""<section class="card" data-op="{op['id']}" style="margin-top:16px">
<header><h3>{UI.esc(op['label'])}</h3><span class="spacer"></span>
  <span class="pill info"><i class="dot"></i>tool#{i + 1}</span></header>
<div class="body"><p class="muted" style="margin:0 0 4px">{UI.esc(op['desc'])}</p>
{''.join(fields)}
<div style="margin-top:12px"><button onclick="run('{op['id']}', this)">运行</button></div>
<pre class="term out" hidden></pre></div></section>""")

    empty = UI.note("本关是交互式服务，没有离线分析步骤——直接按题面打即可。", "info") if not ops else ""
    body = f"""
<div class="pagehead"><div><h1>工作台</h1>
  <p>这一关的所有分析都能在浏览器里做完：不用下载物料，也不用在本地装任何工具。</p></div>
  <span class="spacer"></span>{UI.pill(f"{len(ops)} 个操作", "info")}</div>
{empty}{''.join(blocks)}
<script>
async function run(op, btn){{
  const sec=btn.closest('section'); const out=sec.querySelector('pre.out');
  const params={{}}; sec.querySelectorAll('[data-arg]').forEach(el=>params[el.dataset.arg]=el.value);
  out.hidden=false; out.textContent='运行中…';
  const r=await fetch('/bench/run',{{method:'POST',headers:{{'Content-Type':'application/json'}},
    body:JSON.stringify({{op:op,params:params}})}});
  const j=await r.json(); out.textContent=j.out;
}}
</script>
"""
    return H.html_resp(UI.page(
        "工作台", body, product="DSEC Ops Console", tagline=f"{CTX.rid} · 分析工作台",
        nav=[("概览", "/"), ("工作台", "/bench")], active="/bench",
        user="analyst@dsec", env="TRAINING",
        footer="工具在容器内执行，flag 由提交判定返回"))


@app.get("/api/files")
def api_files(req, m):
    return H.json_resp({"files": _list_rel(FIXTURES) if os.path.isdir(FIXTURES) else []})


@app.get("/files/(.+)")
def files(req, m):
    rel = urllib.parse.unquote(m.group(1)).strip("/")
    base = os.path.realpath(FIXTURES)
    target = os.path.realpath(os.path.join(base, rel))
    if not target.startswith(base + os.sep) and target != base:
        return H.json_resp({"error": "forbidden"}, 403)
    if os.path.isdir(target):
        return H.json_resp({"entries": _list_rel(FIXTURES, rel)})
    if not os.path.isfile(target):
        return H.json_resp({"error": "not found"}, 404)
    data = open(target, "rb").read()
    name = os.path.basename(target)
    # 中文文件名必须用 RFC 5987 编码，否则 http.server 的 latin-1 头编码会炸
    quoted = urllib.parse.quote(name)
    return H.Resp(data, 200, {
        "Content-Type": "application/octet-stream",
        "Content-Disposition": f"attachment; filename=\"download\"; filename*=UTF-8''{quoted}",
    })


@app.post("/submit")
def submit(req, m):
    body = req.json() or {}
    answer = str(body.get("answer", "")).strip()
    if not answer:
        return H.json_resp({"ok": False, "message": "答案为空"}, 400)

    # 证据型关卡：提交路径/检测器/邮件，服务端验证通过后才给 flag
    checker = None
    try:
        from evidence import get as _get_checker
        checker = _get_checker(CTX.rid)
        if checker is None:
            print(f"[challenge] 未找到 {CTX.rid} 的证据校验器", flush=True)
    except Exception as exc:  # noqa: BLE001
        print(f"[challenge] evidence 导入失败：{type(exc).__name__}: {exc}", flush=True)
        checker = None
    if checker:
        try:
            ok, msg = checker(FIXTURES, answer)
        except Exception as exc:  # noqa: BLE001
            return H.json_resp({"ok": False, "message": f"判定异常：{exc}"}, 500)
        if ok:
            return H.json_resp({"ok": True, "flag": FLAG, "message": msg})
        return H.json_resp({"ok": False, "message": msg})

    try:
        passed, message = MOD.verify(CTX, answer)
    except Exception as exc:  # noqa: BLE001
        return H.json_resp({"ok": False, "message": f"判分异常：{exc}"}, 500)
    if passed:
        # 关键：flag 只在这里给出，物料里没有明文 flag
        return H.json_resp({"ok": True, "flag": FLAG, "message": message})
    return H.json_resp({"ok": False, "message": message or "答案不对"})


if __name__ == "__main__":
    args = H.parse_service_args()
    H.serve(app, args["port"])
