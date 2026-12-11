# -*- coding: utf-8 -*-
"""统一 UI 组件库：让容器里的每个靶标看起来像"真实系统的某个后台"。

设计取向
--------
- 深色控制台风格（生产环境常见的运维/管理界面），带环境徽标（PRODUCTION / STAGING）；
- 统一的设计令牌：颜色、圆角、间距、字体层级；
- 组件：顶栏、侧栏、卡片、指标条、表格、日志/终端块、表单、状态药丸、按钮、提示条；
- 只依赖标准库，纯字符串拼装，CLI 靶场与容器靶场共用同一套外观。

用法
----
    from range_lib import uikit as UI

    html = UI.page(
        product="Nimbus Assist", tagline="客服助手控制台",
        nav=[("会话", "/"), ("知识库", "/kb")], active="/",
        body=UI.card("会话列表", UI.table([...])),
        user="admin@nimbus",
    )
"""
from __future__ import annotations

import html as _html

# ------------------------------------------------------------------ 设计令牌
TOKENS = """
:root{
  /* 深色：底色更沉、层次更细 */
  --bg:#080c12; --bg-1:#0c121a; --bg-2:#111925; --bg-3:#16202e;
  --line:#1e2a3a; --line-2:#243345; --line-soft:rgba(255,255,255,.06);
  --fg:#e8eef7; --fg-2:#a8b6c8; --fg-3:#71829a;
  --acc:#5eead4; --acc-2:#2dd4bf; --acc-ink:#03251f;
  --ok:#4ade80; --warn:#fbbf24; --bad:#fb7185; --info:#60a5fa;
  --r-lg:14px; --r:10px; --r-sm:7px;
  --sh-1:0 1px 2px rgba(0,0,0,.4);
  --sh-2:0 8px 24px -8px rgba(0,0,0,.6), 0 1px 0 rgba(255,255,255,.04) inset;
  --font:"Inter var","Inter","Microsoft YaHei",system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;
  --mono:ui-monospace,SFMono-Regular,"JetBrains Mono",Consolas,"Liberation Mono",monospace;
}
*{box-sizing:border-box}
html{-webkit-font-smoothing:antialiased;text-rendering:optimizeLegibility}
body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.65 var(--font);
  font-feature-settings:"cv05","ss01"}
body::before{content:"";position:fixed;inset:0;pointer-events:none;z-index:0;
  background:
    radial-gradient(760px 420px at 8% -12%, rgba(45,212,191,.10), transparent 62%),
    radial-gradient(680px 380px at 104% -6%, rgba(96,165,250,.08), transparent 60%),
    linear-gradient(180deg, rgba(255,255,255,.02), transparent 22%)}
a{color:var(--acc);text-decoration:none}
a:hover{text-decoration:underline}
h1,h2,h3,h4{margin:0;font-weight:640;letter-spacing:-.015em;line-height:1.28}
code,kbd,pre,samp{font-family:var(--mono)}
"""

CSS = TOKENS + """
/* 顶栏 */
.top{position:sticky;top:0;z-index:30;display:flex;align-items:center;gap:14px;
  padding:0 22px;height:56px;background:rgba(9,13,19,.82);backdrop-filter:blur(14px) saturate(1.2);
  border-bottom:1px solid var(--line)}
.brand{display:flex;align-items:center;gap:10px;font:650 14.5px/1.2 var(--font)}
.logo{width:28px;height:28px;border-radius:9px;display:grid;place-items:center;
  background:linear-gradient(145deg,#2dd4bf,#0d9488);color:#02231f;font-weight:800;font-size:13px;
  box-shadow:0 1px 0 rgba(255,255,255,.25) inset,0 4px 12px -4px rgba(45,212,191,.55)}
.brand small{display:block;font:500 11.5px/1.3 var(--font);color:var(--fg-3);letter-spacing:.01em}
.nav{display:flex;gap:2px;margin-left:8px}
.nav a{padding:6px 11px;border-radius:8px;color:var(--fg-3);font:500 13.5px/1 var(--font)}
.nav a:hover{background:var(--bg-2);color:var(--fg);text-decoration:none}
.nav a.on{background:var(--bg-3);color:var(--fg);box-shadow:inset 0 0 0 1px var(--line)}
.spacer{flex:1}
.user{display:flex;align-items:center;gap:8px;color:var(--fg-2);font-size:13px}
.avatar{width:26px;height:26px;border-radius:50%;background:var(--bg-3);display:grid;place-items:center;
  font:600 11px/1 var(--font);color:var(--fg-2);box-shadow:inset 0 0 0 1px var(--line-2)}

/* 布局 */
.wrap{position:relative;z-index:1;max-width:1140px;margin:0 auto;padding:28px 22px 72px}
.split{display:grid;grid-template-columns:224px minmax(0,1fr);gap:24px;align-items:start}
.side{position:sticky;top:80px}
.side .grp{margin-bottom:20px}
.side .grp>h4{font:600 10.5px/1 var(--mono);letter-spacing:.14em;color:var(--fg-3);
  text-transform:uppercase;margin:0 0 8px 10px}
.side a{display:flex;align-items:center;gap:9px;padding:7px 10px;border-radius:9px;
  color:var(--fg-3);font-size:13.5px}
.side a:hover{background:var(--bg-2);color:var(--fg);text-decoration:none}
.side a.on{background:var(--bg-2);color:var(--fg);box-shadow:inset 2px 0 0 var(--acc),inset 0 0 0 1px var(--line)}
@media (max-width:880px){.split{grid-template-columns:1fr}}

/* 页头 */
.pagehead{display:flex;align-items:flex-start;gap:14px;margin:0 0 20px}
.pagehead h1{font-size:21px}
.pagehead p{margin:5px 0 0;color:var(--fg-2);font-size:13.5px;max-width:70ch}

/* 卡片 */
.card{background:linear-gradient(180deg,var(--bg-2),var(--bg-1));border:1px solid var(--line);
  border-radius:var(--r-lg);box-shadow:var(--sh-2);overflow:hidden}
.card+.card{margin-top:16px}
.card>header{display:flex;align-items:center;gap:10px;padding:13px 16px;
  border-bottom:1px solid var(--line-soft);background:rgba(255,255,255,.015)}
.card>header h3{font-size:14px;letter-spacing:-.01em}
.card>header .sub{color:var(--fg-3);font-size:12.5px;font-family:var(--mono)}
.card>.body{padding:16px}
.card>.body.tight{padding:0}

/* 指标 */
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px}
.kpi{background:var(--bg-2);border:1px solid var(--line);border-radius:var(--r);padding:13px 15px;
  box-shadow:var(--sh-1)}
.kpi .k{font:600 10.5px/1 var(--mono);letter-spacing:.13em;color:var(--fg-3);text-transform:uppercase}
.kpi .v{font:660 20px/1.2 var(--font);margin-top:7px;letter-spacing:-.02em;
  font-variant-numeric:tabular-nums}
.kpi .d{font-size:11.5px;color:var(--fg-3);margin-top:3px}
.kpi .v.ok{color:var(--ok)} .kpi .v.warn{color:var(--warn)} .kpi .v.bad{color:var(--bad)}

/* 表格 */
table{width:100%;border-collapse:separate;border-spacing:0;font-size:13.5px}
th{text-align:left;font:600 10.5px/1 var(--mono);letter-spacing:.12em;color:var(--fg-3);
  text-transform:uppercase;padding:11px 16px;border-bottom:1px solid var(--line);background:var(--bg-3)}
td{padding:12px 16px;border-bottom:1px solid var(--line-soft);vertical-align:middle;color:var(--fg-2)}
tbody tr:nth-child(even) td{background:rgba(255,255,255,.012)}
tbody tr:hover td{background:rgba(45,212,191,.05);color:var(--fg)}
tr:last-child td{border-bottom:0}
td.num,th.num{text-align:right;font-family:var(--mono);font-variant-numeric:tabular-nums}

/* 药丸 */
.pill{display:inline-flex;align-items:center;gap:6px;font:600 11px/1 var(--mono);
  letter-spacing:.04em;padding:5px 9px;border-radius:999px;border:1px solid var(--line-2);
  color:var(--fg-2);background:var(--bg-3)}
.pill.ok{color:#86efac;border-color:#1f4735;background:#0b241b}
.pill.warn{color:#fcd34d;border-color:#4a3a14;background:#241c0a}
.pill.bad{color:#fda4af;border-color:#4b2028;background:#250f13}
.pill.info{color:#93c5fd;border-color:#1e3558;background:#0b1726}
.dot{width:5px;height:5px;border-radius:50%;background:currentColor}

/* 代码 */
pre.code,pre.term{margin:0;background:#060a10;border:1px solid var(--line);border-radius:var(--r);
  padding:14px 16px;overflow:auto;font:12.5px/1.7 var(--mono);color:#cfe0f2;max-height:420px}
pre.term{color:#9df5cf;background:#050a0e}
code{background:var(--bg-3);border:1px solid var(--line-soft);padding:1px 6px;border-radius:5px;
  font-size:12.5px;color:#d5e5f6}
kbd{background:var(--bg-3);box-shadow:0 1px 0 var(--line-2);border:1px solid var(--line-2);
  border-radius:5px;padding:1px 6px;font-size:11.5px;color:var(--fg-2)}

/* 表单 */
label.field{display:block;font:500 12.5px/1.4 var(--font);color:var(--fg-2);margin:14px 0 6px}
label.field:first-child{margin-top:0}
input,textarea,select{width:100%;padding:10px 12px;border-radius:9px;border:1px solid var(--line-2);
  background:#0a121b;color:var(--fg);font:13.5px/1.55 var(--font);outline:none;
  transition:border-color .16s,box-shadow .16s,background .16s}
input::placeholder,textarea::placeholder{color:#54657c}
input:focus,textarea:focus,select:focus{border-color:#3c8f84;background:#0c1620;
  box-shadow:0 0 0 3px rgba(45,212,191,.14)}
textarea{min-height:104px;font-family:var(--mono);font-size:12.8px;line-height:1.6}
button,.btn{display:inline-flex;align-items:center;gap:7px;padding:9px 16px;border-radius:9px;
  border:1px solid #17756a;background:linear-gradient(180deg,#2dd4bf,#12a89a);color:var(--acc-ink);
  font:650 13.5px/1 var(--font);cursor:pointer;transition:filter .15s,transform .05s;
  box-shadow:0 1px 0 rgba(255,255,255,.22) inset,0 6px 16px -8px rgba(45,212,191,.7)}
button:hover{filter:brightness(1.06)}
button:active{transform:translateY(1px)}
.btn.ghost{background:var(--bg-2);border-color:var(--line-2);color:var(--fg-2);box-shadow:none}
.btn.ghost:hover{color:var(--fg)}

/* 提示条 */
.note{display:flex;gap:10px;padding:12px 15px;border-radius:var(--r);font-size:13px;
  border:1px solid var(--line-2);background:var(--bg-2);color:var(--fg-2);line-height:1.6}
.note.info{border-color:#1b3556;background:#0a1622;color:#b6d4f6}
.note.warn{border-color:#463612;background:#1d1708;color:#f3dfa2}
.note.bad{border-color:#4a2028;background:#1e0f12;color:#f6c2c8}
.note .ico{font-size:14px;line-height:1.5}

.muted{color:var(--fg-3)}
.mono{font-family:var(--mono)}
.flex{display:flex;align-items:center;gap:10px}
hr{border:0;border-top:1px solid var(--line-soft);margin:18px 0}
footer.foot{position:relative;z-index:1;max-width:1140px;margin:0 auto;padding:20px 22px 44px;
  color:var(--fg-3);font-size:11.5px;display:flex;gap:14px;align-items:center;
  border-top:1px solid var(--line-soft);font-family:var(--mono);letter-spacing:.02em}
"""


def esc(v) -> str:
    return _html.escape(str(v if v is not None else ""))


# ------------------------------------------------------------------ 组件
def pill(text: str, kind: str = "") -> str:
    cls = f"pill {kind}".strip()
    return f'<span class="{cls}"><i class="dot"></i>{esc(text)}</span>'


def kpis(items) -> str:
    """items: [(标签, 值, 说明, 值颜色)]"""
    out = []
    for it in items:
        k, v, d = it[0], it[1], (it[2] if len(it) > 2 else "")
        cls = it[3] if len(it) > 3 else ""
        out.append(f'<div class="kpi"><div class="k">{esc(k)}</div>'
                   f'<div class="v {esc(cls)}">{esc(v)}</div>'
                   f'{f"<div class=d>{esc(d)}</div>" if d else ""}</div>')
    return f'<div class="kpis">{"".join(out)}</div>'


def table(headers, rows, *, numeric=()) -> str:
    th = "".join(f'<th class="{"num" if i in numeric else ""}">{esc(h)}</th>'
                 for i, h in enumerate(headers))
    body = []
    for r in rows:
        tds = "".join(f'<td class="{"num" if i in numeric else ""}">{c}</td>'
                      for i, c in enumerate(r))
        body.append(f"<tr>{tds}</tr>")
    return f'<table><thead><tr>{th}</tr></thead><tbody>{"".join(body)}</tbody></table>'


def card(title: str, body: str, *, sub: str = "", actions: str = "", tight: bool = False) -> str:
    head = ""
    if title or actions:
        head = (f'<header><h3>{esc(title)}</h3>'
                f'{f"<span class=sub>{esc(sub)}</span>" if sub else ""}'
                f'<span class="spacer"></span>{actions}</header>')
    return f'<section class="card">{head}<div class="body{" tight" if tight else ""}">{body}</div></section>'


def code(text: str, *, term: bool = False) -> str:
    return f'<pre class="{"term" if term else "code"}">{esc(text)}</pre>'


def note(text: str, kind: str = "info", icon: str = "ⓘ") -> str:
    return f'<div class="note {kind}"><span class="ico">{icon}</span><div>{text}</div></div>'


def page(title: str, body: str, *, product: str = "DSEC", tagline: str = "",
         nav=None, active: str = "", user: str = "", env: str = "PRODUCTION",
         side: str = "", footer: str = "") -> str:
    navs = "".join(
        f'<a class="{"on" if href == active else ""}" href="{esc(href)}">{esc(label)}</a>'
        for label, href in (nav or []))
    initials = (user[:1] or "?").upper() if user else ""
    userbox = (f'<div class="user"><div class="avatar">{esc(initials)}</div>{esc(user)}</div>'
               if user else "")
    main = f'<div class="split"><aside class="side">{side}</aside><main>{body}</main></div>' \
        if side else body
    return f"""<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{esc(title)} · {esc(product)}</title><style>{CSS}</style></head><body>
<header class="top">
  <div class="brand"><span class="logo">{esc(product[:1])}</span>
    <div>{esc(product)}<small>{esc(tagline)}</small></div></div>
  <span class="env">{esc(env)}</span>
  <nav class="nav">{navs}</nav><span class="spacer"></span>{userbox}
</header>
<div class="wrap">{main}</div>
<footer class="foot"><span>{esc(product)}</span><span class="muted">{esc(footer)}</span>
<span class="spacer"></span><span class="muted">build 2026.12 · region cn-east-1</span></footer>
</body></html>"""



LAB_CSS = """
/* 任务书（lab）：克制的浅色、8px 栅格、细边框、单一强调色 */
body.lab{background:#f6f7f9;color:#141b24;
  font:15px/1.7 "Inter","Microsoft YaHei",system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;
  -webkit-font-smoothing:antialiased}
body.lab::before{content:"";position:fixed;inset:0;pointer-events:none;z-index:0;
  background:radial-gradient(900px 260px at 50% -8%, rgba(26,95,208,.06), transparent 70%)}
body.lab a{color:#1550b3;text-decoration:none}
body.lab a:hover{text-decoration:underline}
body.lab *{position:relative;z-index:1}

.lab-top{display:flex;align-items:center;gap:12px;padding:0 28px;height:56px;background:#fff;
  border-bottom:1px solid #e4e8ee}
.lab-top .mk{width:28px;height:28px;border-radius:8px;background:#12325c;color:#fff;
  display:grid;place-items:center;font:800 13px/1 "Inter",system-ui}
.lab-top .nm{font:650 14.5px/1.3 "Inter",system-ui;letter-spacing:-.01em}
.lab-top .nm span{font-weight:500;color:#71809a;font-size:12.5px}
.lab-top .sp{flex:1}
.lab-top .lnk{font:500 12.5px/1 var(--mono);color:#71809a;letter-spacing:.04em}

div.lab{max-width:880px;margin:0 auto;padding:36px 28px 80px}
div.lab h1{font:660 28px/1.3 "Inter",system-ui;letter-spacing:-.025em;margin:0 0 10px;color:#0e1721}
div.lab .lead{color:#46556a;font-size:15.5px;margin:0 0 24px;max-width:72ch}
div.lab h2{font:640 15px/1.4 "Inter",system-ui;letter-spacing:-.01em;margin:30px 0 12px;color:#1b2733}

.badge{display:inline-flex;align-items:center;gap:6px;font:700 11px/1 "Inter",system-ui;
  letter-spacing:.08em;text-transform:uppercase;padding:6px 10px;border-radius:6px}
.badge.apprentice{background:#eaf3ff;color:#0a55a0;border:1px solid #cfe3fb}
.badge.practitioner{background:#fff5e8;color:#86500a;border:1px solid #f7dcba}
.badge.expert{background:#fdecec;color:#94191f;border:1px solid #f7cbcb}

.obj{background:#fff;border:1px solid #e4e8ee;border-left:3px solid #1a5fd0;border-radius:12px;
  padding:20px 22px;margin:0 0 20px;box-shadow:0 1px 2px rgba(15,30,55,.04),0 6px 20px -14px rgba(15,30,55,.25)}
.obj h2{margin:0 0 10px;font:640 15px/1.4 "Inter",system-ui;color:#16202c}
.obj p{margin:8px 0;color:#33404f}
.obj .meta{margin-top:12px;padding-top:12px;border-top:1px solid #eef1f5;color:#66758a;font-size:12.5px}
.obj code,div.lab code{background:#f2f5f9;border:1px solid #e3e8ef;border-radius:5px;padding:1px 6px;
  font:12.5px/1.5 ui-monospace,Consolas,monospace;color:#123}

.steps{counter-reset:s;list-style:none;margin:0;padding:0;display:grid;gap:10px}
.steps li{counter-increment:s;background:#fff;border:1px solid #e4e8ee;border-radius:10px;
  padding:14px 16px 14px 48px;position:relative;color:#33404f;font-size:14px;
  box-shadow:0 1px 2px rgba(15,30,55,.03)}
.steps li::before{content:counter(s);position:absolute;left:16px;top:13px;width:22px;height:22px;
  border-radius:50%;background:#eaf1fb;color:#1a5fd0;font:700 12px/22px "Inter",system-ui;text-align:center}
.steps li b{color:#12202e}

.kv{width:100%;border-collapse:separate;border-spacing:0;font-size:14px;background:#fff;
  border:1px solid #e4e8ee;border-radius:12px;overflow:hidden;
  box-shadow:0 1px 2px rgba(15,30,55,.03)}
.kv th{text-align:left;font:700 10.5px/1 "Inter",system-ui;letter-spacing:.1em;color:#6b7a8e;
  text-transform:uppercase;background:#f7f9fc;padding:11px 16px;border-bottom:1px solid #e4e8ee}
.kv td{padding:12px 16px;border-bottom:1px solid #eef1f5;color:#283442}
.kv tbody tr:nth-child(even) td{background:#fbfcfe}
.kv tbody tr:hover td{background:#f4f8ff}
.kv tr:last-child td{border-bottom:0}
.kv td.mono{font-family:ui-monospace,Consolas,monospace;font-size:13px}

.actions{display:flex;gap:10px;flex-wrap:wrap;margin:22px 0}
.btn-primary{display:inline-flex;align-items:center;gap:8px;padding:11px 20px;border-radius:9px;
  background:linear-gradient(180deg,#1a5fd0,#134bac);color:#fff !important;border:1px solid #123f8f;
  font:640 14.5px/1 "Inter",system-ui;text-decoration:none !important;
  box-shadow:0 1px 0 rgba(255,255,255,.18) inset,0 8px 18px -10px rgba(19,75,172,.8)}
.btn-primary:hover{filter:brightness(1.05)}
.btn-ghost{display:inline-flex;align-items:center;gap:8px;padding:11px 20px;border-radius:9px;
  background:#fff;color:#22303f !important;border:1px solid #d9e0e9;
  font:600 14.5px/1 "Inter",system-ui;text-decoration:none !important}
.btn-ghost:hover{background:#f4f7fb;text-decoration:none !important}

div.lab .note{border-radius:10px;padding:13px 16px;font-size:13.5px;border:1px solid #e4e8ee;
  background:#fff;color:#3c4a5a;line-height:1.65}
div.lab .note.info{border-color:#d6e4f7;background:#f5f9ff;color:#28486f}
div.lab .note.warn{border-color:#f2ddb8;background:#fffbf2;color:#7a5312}
div.lab .note.bad{border-color:#f4cece;background:#fdf4f4;color:#8c1d22}

div.lab fieldset{border:1px solid #e4e8ee;border-radius:12px;background:#fff;padding:18px 20px;
  margin:0;box-shadow:0 1px 2px rgba(15,30,55,.03)}
div.lab legend{font:700 12px/1 "Inter",system-ui;color:#3c4a5a;padding:0 6px;letter-spacing:.02em}
div.lab textarea,div.lab input{width:100%;padding:11px 13px;border:1px solid #d9e0e9;border-radius:9px;
  background:#fff;color:#141b24;font:13.5px/1.6 "Inter",system-ui;outline:none;transition:.16s}
div.lab textarea{min-height:96px;font-family:ui-monospace,Consolas,monospace;font-size:12.8px}
div.lab textarea:focus,div.lab input:focus{border-color:#7ba7ea;box-shadow:0 0 0 3px rgba(26,95,208,.12)}
div.lab button{padding:11px 20px;border-radius:9px;border:1px solid #123f8f;
  background:linear-gradient(180deg,#1a5fd0,#134bac);color:#fff;font:640 14px/1 "Inter",system-ui;
  cursor:pointer;box-shadow:0 1px 0 rgba(255,255,255,.16) inset}
div.lab button:hover{filter:brightness(1.05)}
div.lab details{margin-top:12px}
div.lab summary{cursor:pointer;color:#3c4a5a;font-size:13.5px;font-weight:500}
div.lab summary:hover{color:#1550b3}
div.lab pre{background:#0d1620;color:#d6e4f2;border-radius:10px;padding:16px;overflow:auto;
  font:12.5px/1.7 ui-monospace,Consolas,monospace}
.lab-foot{max-width:880px;margin:0 auto;padding:0 28px 44px;color:#8494a3;font-size:12px;
  font-family:ui-monospace,Consolas,monospace}
"""


# ====================================================================== 任务书外壳
def lab_page(title: str, body: str, *, site: str = "DSEC Range", tagline: str = "安全实训靶场",
            breadcrumb: str = "", difficulty: str = "", footer: str = "") -> str:
    """关卡入口页（PortSwigger Academy 风格的任务书），白底、只讲任务。"""
    diff = ""
    if difficulty:
        key = {"1": "apprentice", "2": "apprentice", "3": "practitioner",
               "4": "expert", "5": "expert"}.get(str(difficulty)[:1], "practitioner")
        label = {"apprentice": "APPRENTICE", "practitioner": "PRACTITIONER",
                 "expert": "EXPERT"}[key]
        diff = f'<span class="badge {key}">{label} · 难度 {esc(difficulty)}/5</span>'
    crumb = f'<span class="lnk">{esc(breadcrumb)}</span><span class="sp"></span>' if breadcrumb else ""
    return f"""<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{esc(title)} | {esc(site)}</title><style>{CSS}{LAB_CSS}</style></head>
<body class="lab">
<div class="lab-top"><div class="mk">{esc(site[:1])}</div>
  <div class="nm">{esc(site)}<span class="lnk"> · {esc(tagline)}</span></div>
  <span class="sp"></span>{crumb}{diff}</div>
{body}
<div class="lab-foot">{esc(footer or site + " · 仅用于授权范围内的教学演练")}</div>
</body></html>"""


# ====================================================================== 靶标应用外壳
def app_page(title: str, body: str, *, product: str, tagline: str = "", nav=None,
             active: str = "", user: str = "", footer: str = "", side: str = "") -> str:
    """靶标应用外壳：只有产品自身的品牌与导航，不出现任何"训练/靶场"字样。"""
    navs = "".join(
        f'<a class="{"on" if href == active else ""}" href="{esc(href)}">{esc(label)}</a>'
        for label, href in (nav or []))
    initials = (user[:1] or "?").upper() if user else ""
    userbox = (f'<div class="user"><div class="avatar">{esc(initials)}</div>{esc(user)}</div>'
               if user else "")
    main = f'<div class="split"><aside class="side">{side}</aside><main>{body}</main></div>' \
        if side else body
    return f"""<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{esc(title)} · {esc(product)}</title><style>{CSS}</style></head><body>
<header class="top"><div class="brand"><span class="logo">{esc(product[:1])}</span>
  <div>{esc(product)}<small>{esc(tagline)}</small></div></div>
<nav class="nav">{navs}</nav><span class="spacer"></span>{userbox}</header>
<div class="wrap">{main}</div>
<footer class="foot"><span>{esc(product)}</span><span class="muted">{esc(footer)}</span></footer>
</body></html>"""


def page_list(title: str, headers, rows, *, product: str, tagline: str = "", nav=None,
              active: str = "", user: str = "", intro: str = "", footer: str = "") -> str:
    """靶标里的"列表页"（真实系统常见的二级页面）。"""
    body = ""
    if intro:
        body += f'<div class="pagehead"><div><h1>{esc(title)}</h1><p>{esc(intro)}</p></div></div>'
    else:
        body += f'<div class="pagehead"><div><h1>{esc(title)}</h1></div></div>'
    body += card(title, table(headers, rows) if rows
                 else f'<p class="muted" style="margin:0">{esc(intro or "暂无数据")}</p>',
                 sub=f"{len(rows)} 行", tight=True)
    return app_page(title, body, product=product, tagline=tagline, nav=nav,
                    active=active, user=user, footer=footer)
