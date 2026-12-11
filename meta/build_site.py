#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""把课程 Markdown 预渲染为单文件离线站点 site/index.html（无外部依赖）。"""
import html
import json
import os
import re
from datetime import datetime

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUTDIR = os.path.join(BASE, "site")
OUT = os.path.join(OUTDIR, "index.html")

PAGES = []


def md_inline(text):
    text = html.escape(text, quote=False)
    text = re.sub(r"`([^`]+)`", r"<code>\1</code>", text)
    text = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", text)
    text = re.sub(r"(?<!\*)\*([^*]+)\*(?!\*)", r"<em>\1</em>", text)
    text = re.sub(r"\[([^\]]+)\]\(([^)]+)\)", r'<a href="\2">\1</a>', text)
    return text


def md_to_html(md):
    lines = md.replace("\r\n", "\n").split("\n")
    out = []
    i = 0
    in_code = False
    code_buf = []
    list_stack = []

    def close_lists():
        nonlocal list_stack
        while list_stack:
            out.append("</%s>" % list_stack.pop())

    while i < len(lines):
        line = lines[i]
        if line.strip().startswith("```"):
            if not in_code:
                close_lists()
                in_code = True
                code_buf = []
            else:
                lang = ""
                out.append('<pre class="code"><code>' + html.escape("\n".join(code_buf)) + "</code></pre>")
                in_code = False
            i += 1
            continue
        if in_code:
            code_buf.append(line)
            i += 1
            continue
        if not line.strip():
            close_lists()
            i += 1
            continue
        m = re.match(r"^(#{1,6})\s+(.*)$", line)
        if m:
            close_lists()
            level = len(m.group(1))
            out.append(f"<h{level}>{md_inline(m.group(2))}</h{level}>")
            i += 1
            continue
        if re.match(r"^\s*([-*_])\1{2,}\s*$", line):
            close_lists()
            out.append("<hr/>")
            i += 1
            continue
        if line.lstrip().startswith(">"):
            close_lists()
            buf = []
            while i < len(lines) and lines[i].lstrip().startswith(">"):
                buf.append(lines[i].lstrip()[1:].strip())
                i += 1
            out.append("<blockquote>" + md_inline(" ".join(buf)) + "</blockquote>")
            continue
        # table
        if "|" in line and i + 1 < len(lines) and re.match(r"^\s*\|?\s*:?-{2,}", lines[i + 1]):
            close_lists()
            header = [c.strip() for c in line.strip().strip("|").split("|")]
            i += 2
            rows = []
            while i < len(lines) and "|" in lines[i] and lines[i].strip():
                rows.append([c.strip() for c in lines[i].strip().strip("|").split("|")])
                i += 1
            out.append("<div class='tablewrap'><table><thead><tr>" +
                       "".join(f"<th>{md_inline(c)}</th>" for c in header) + "</tr></thead><tbody>" +
                       "".join("<tr>" + "".join(f"<td>{md_inline(c)}</td>" for c in row) + "</tr>" for row in rows) +
                       "</tbody></table></div>")
            continue
        m = re.match(r"^(\s*)([-*+]|\d+\.)\s+(.*)$", line)
        if m:
            indent = len(m.group(1))
            tag = "ol" if m.group(2)[0].isdigit() else "ul"
            if not list_stack:
                list_stack.append(tag)
                out.append(f"<{tag}>")
            out.append(f"<li>{md_inline(m.group(3))}</li>")
            i += 1
            continue
        close_lists()
        para = [line.strip()]
        i += 1
        while i < len(lines) and lines[i].strip() and not re.match(r"^(#{1,6}\s|```|\s*[-*+]\s|\s*\d+\.\s|\|)", lines[i]):
            para.append(lines[i].strip())
            i += 1
        out.append("<p>" + md_inline(" ".join(para)) + "</p>")
    close_lists()
    return "\n".join(out)


def add_page(group, title, path, md=None):
    rel = os.path.relpath(path, BASE).replace("\\", "/")
    if md is None:
        with open(path, encoding="utf-8") as f:
            md = f.read()
    PAGES.append({"group": group, "title": title, "path": rel, "html": md_to_html(md)})


def main():
    # docs
    docs_dir = os.path.join(BASE, "docs")
    for fn in sorted(os.listdir(docs_dir)):
        if fn.endswith(".md"):
            add_page("课程模块", fn.replace(".md", ""), os.path.join(docs_dir, fn))
    # outline / readme
    for fn, title in [("COURSE-OUTLINE.md", "课程大纲"), ("README.md", "课程总览")]:
        p = os.path.join(BASE, fn)
        if os.path.exists(p):
            add_page("导览", title, p)
    # labs
    labs_dir = os.path.join(BASE, "labs")
    for fn in sorted(os.listdir(labs_dir)):
        p = os.path.join(labs_dir, fn, "README.md")
        if os.path.exists(p):
            add_page("实验", fn, p)
    # dossiers
    dos_dir = os.path.join(BASE, "repo-dossiers")
    if os.path.isdir(dos_dir):
        for fn in sorted(os.listdir(dos_dir)):
            if fn.endswith(".md"):
                add_page("仓库档案", fn.replace(".md", ""), os.path.join(dos_dir, fn))
    # research
    res_dir = os.path.join(BASE, "meta", "research")
    if os.path.isdir(res_dir):
        for fn in sorted(os.listdir(res_dir)):
            if fn.endswith(".md"):
                add_page("情报底稿", fn.replace(".md", ""), os.path.join(res_dir, fn))

    # range（导引式靶场）
    rng_dir = os.path.join(BASE, "range")
    if os.path.isdir(rng_dir):
        main_readme = os.path.join(rng_dir, "README.md")
        if os.path.exists(main_readme):
            add_page("靶场", "靶场总览 · DSEC Range", main_readme)
        lv_dir = os.path.join(rng_dir, "levels")
        if os.path.isdir(lv_dir):
            for fn in sorted(os.listdir(lv_dir)):
                p = os.path.join(lv_dir, fn, "README.md")
                if os.path.exists(p):
                    add_page("靶场 · 关卡简报", fn, p)
        sol_dir = os.path.join(rng_dir, "solutions")
        if os.path.isdir(sol_dir):
            for fn in sorted(os.listdir(sol_dir)):
                if fn.endswith(".md"):
                    add_page("靶场 · 解法（教师）", fn.replace(".md", ""),
                             os.path.join(sol_dir, fn))
        # 新手序章（p01–p04）
        pro_dir = os.path.join(rng_dir, "prologue")
        if os.path.isdir(pro_dir):
            pro_readme = os.path.join(pro_dir, "README.md")
            if os.path.exists(pro_readme):
                add_page("靶场 · 新手序章", "序章总览", pro_readme)
            for fn in sorted(os.listdir(pro_dir)):
                p = os.path.join(pro_dir, fn, "README.md")
                if os.path.isdir(os.path.join(pro_dir, fn)) and os.path.exists(p):
                    add_page("靶场 · 新手序章", fn, p)

    data = json.dumps(PAGES, ensure_ascii=False).replace("</", "<\\/")
    now = datetime.now().strftime("%Y-%m-%d")
    html_doc = """<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>DeepSeek 开源栈安全解剖 · 课程站</title>
<style>
:root{--bg:#0f172a;--panel:#111c31;--card:#1e293b;--text:#e2e8f0;--muted:#94a3b8;--cyan:#22d3ee;--amber:#fbbf24;--line:#243349}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:15px/1.75 "Microsoft YaHei","PingFang SC",system-ui,sans-serif}
#app{display:flex;min-height:100vh}
aside{width:300px;flex:0 0 300px;background:var(--panel);border-right:1px solid var(--line);position:sticky;top:0;height:100vh;overflow:auto;padding:18px}
aside h1{font-size:18px;margin:0 0 4px;color:var(--cyan)}
aside .sub{font-size:12px;color:var(--muted);margin-bottom:14px}
#search{width:100%;padding:9px 10px;border-radius:8px;border:1px solid var(--line);background:#0b1324;color:var(--text);margin-bottom:14px;font-size:13px}
.g{font-size:11px;letter-spacing:.12em;color:var(--amber);margin:16px 0 6px;text-transform:uppercase}
.nav{display:block;width:100%;text-align:left;background:none;border:0;color:var(--text);padding:7px 9px;border-radius:7px;cursor:pointer;font-size:13px}
.nav:hover{background:var(--card)}.nav.on{background:var(--card);color:var(--cyan);box-shadow:inset 2px 0 0 var(--cyan)}
main{flex:1;min-width:0;padding:34px 46px 80px;max-width:1100px}
article{display:none}article.on{display:block}
h1,h2,h3,h4{line-height:1.3;color:#f8fafc}h1{font-size:30px;border-bottom:1px solid var(--line);padding-bottom:12px}
h2{font-size:22px;margin-top:34px;color:var(--cyan)}h3{font-size:17px;margin-top:24px;color:var(--amber)}
p{margin:10px 0}code{background:#0b1324;color:#a5f3fc;padding:2px 5px;border-radius:4px;font-family:Consolas,monospace;font-size:13px}
pre.code{background:#020617;border:1px solid var(--line);border-radius:10px;padding:14px;overflow:auto;line-height:1.5}
pre.code code{background:none;padding:0;color:#a5f3fc;font-size:12.5px}
blockquote{border-left:3px solid var(--amber);margin:14px 0;padding:8px 14px;background:#1a2234;color:#fde68a}
.tablewrap{overflow:auto;margin:14px 0}table{border-collapse:collapse;width:100%;font-size:13px}
th{background:#164e63;color:#fff;padding:8px;text-align:left}td{border:1px solid var(--line);padding:7px;vertical-align:top}
tr:nth-child(even) td{background:#131f33}a{color:var(--cyan)}
.meta{font-size:12px;color:var(--muted);margin-bottom:18px}
.badge{display:inline-block;background:#164e63;color:#cffafe;border-radius:999px;padding:2px 9px;font-size:11px;margin-right:6px}
footer{color:var(--muted);font-size:12px;border-top:1px solid var(--line);margin-top:40px;padding-top:14px}
@media(max-width:900px){aside{display:none}main{padding:20px}}
</style></head><body>
<div id="app"><aside>
<h1>DeepSeek 开源栈安全解剖</h1>
<div class="sub">网络空间安全 · AI 安全专题 · 课程站 v1.0</div>
<input id="search" placeholder="搜索标题 / 内容…"/>
<div id="nav"></div>
</aside><main><div id="meta" class="meta"></div><div id="content"></div>
<footer>本课程材料仅用于授权教学与防御研究 · 源码证据以快照 commit 为准 · __DATE__</footer></main></div>
<script>
const PAGES = __DATA__;
const nav=document.getElementById('nav'), content=document.getElementById('content'), meta=document.getElementById('meta');
let current=0;
function render(i){current=i;const p=PAGES[i];content.innerHTML=p.html;meta.innerHTML='<span class="badge">'+p.group+'</span> '+p.path;
document.querySelectorAll('.nav').forEach((b,j)=>b.classList.toggle('on',j===i));window.scrollTo(0,0);location.hash='p'+i;}
function build(filter=''){nav.innerHTML='';let last='';PAGES.forEach((p,i)=>{const hay=(p.title+p.html).toLowerCase();if(filter&&!hay.includes(filter.toLowerCase()))return;
if(p.group!==last){last=p.group;const g=document.createElement('div');g.className='g';g.textContent=p.group;nav.appendChild(g);}
const b=document.createElement('button');b.className='nav';b.textContent=p.title;b.onclick=()=>render(i);nav.appendChild(b);});}
document.getElementById('search').addEventListener('input',e=>build(e.target.value));
build();const h=location.hash.match(/^#p(\\d+)$/);render(h?Math.min(+h[1],PAGES.length-1):0);
</script></body></html>"""
    html_doc = html_doc.replace("__DATA__", data).replace("__DATE__", now)
    os.makedirs(OUTDIR, exist_ok=True)
    with open(OUT, "w", encoding="utf-8") as f:
        f.write(html_doc)
    print(f"OK {len(PAGES)} pages -> {OUT}")


if __name__ == "__main__":
    main()
