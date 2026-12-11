"""控制台前端（单页，无外部依赖）。设计系统：深色 + 青/靛双色强调 + 卡片层级。"""

PAGE = r"""<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>DSEC Range · 靶场控制台</title>
<style>
/* ============================ tokens ============================ */
:root{
  --bg:#0a0e17; --bg-grad:radial-gradient(900px 500px at 15% -10%, #12303a 0%, transparent 60%),
                       radial-gradient(800px 500px at 100% 0%, #1b1f45 0%, transparent 55%);
  --surface:#0f1626; --surface-2:#141d31; --surface-3:#1a2440;
  --line:#1e2a41; --line-2:#27354f;
  --text:#e9eff9; --text-2:#a7b5cc; --text-3:#6e7e99;
  --accent:#2dd4bf; --accent-2:#7c86ff;
  --ok:#34d399; --warn:#fbbf24; --bad:#fb7185;
  --r-lg:16px; --r:12px; --r-sm:9px; --r-xs:6px;
  --shadow:0 18px 40px -20px rgba(0,0,0,.85);
  --mono:"Cascadia Mono",ui-monospace,Consolas,"SF Mono",monospace;
  --sans:"Inter","Microsoft YaHei UI","Microsoft YaHei","PingFang SC",system-ui,sans-serif;
}
*{box-sizing:border-box}
html,body{height:100%}
body{
  margin:0;color:var(--text);font:14px/1.6 var(--sans);
  background:var(--bg);background-image:var(--bg-grad);background-attachment:fixed;
  -webkit-font-smoothing:antialiased;
}
::selection{background:#2dd4bf44}
a{color:var(--accent);text-decoration:none}
a:hover{text-decoration:underline}
:focus-visible{outline:2px solid var(--accent);outline-offset:2px;border-radius:6px}

/* ============================ topbar ============================ */
.topbar{
  position:sticky;top:0;z-index:20;height:58px;display:flex;align-items:center;gap:16px;
  padding:0 22px;border-bottom:1px solid var(--line);
  background:rgba(10,14,23,.82);backdrop-filter:blur(14px);
}
.brand{display:flex;align-items:center;gap:10px;font-weight:650;letter-spacing:.2px}
.mark{width:28px;height:28px;flex:0 0 28px}
.brand small{display:block;font-weight:400;font-size:11px;color:var(--text-3);letter-spacing:.08em;
  text-transform:uppercase}
.crumbs{color:var(--text-3);font-size:12.5px;display:flex;gap:8px;align-items:center;min-width:0}
.crumbs b{color:var(--text-2);font-weight:500}
.top-spacer{flex:1}
.pill{display:inline-flex;align-items:center;gap:6px;height:28px;padding:0 11px;border-radius:999px;
  border:1px solid var(--line-2);background:var(--surface-2);font-size:12px;color:var(--text-2);
  white-space:nowrap}
.pill.ok{color:var(--ok);border-color:#1d4f43;background:#0f2a26}
.pill.lock{color:var(--text-3)}
.ring{width:34px;height:34px}
.kbd{font:11px/1 var(--mono);padding:3px 5px;border:1px solid var(--line-2);border-bottom-width:2px;
  border-radius:5px;color:var(--text-3);background:var(--surface)}

/* ============================ shell ============================ */
.shell{display:grid;grid-template-columns:262px minmax(0,1fr)}
.side{
  position:sticky;top:58px;height:calc(100vh - 58px);overflow:auto;padding:16px 12px 40px;
  border-right:1px solid var(--line);background:rgba(15,22,38,.55);
}
.side::-webkit-scrollbar,.main::-webkit-scrollbar,.scroll::-webkit-scrollbar{width:9px;height:9px}
.side::-webkit-scrollbar-thumb,.main::-webkit-scrollbar-thumb,.scroll::-webkit-scrollbar-thumb{
  background:#22304a;border-radius:99px;border:2px solid transparent;background-clip:padding-box}
.main{padding:26px 34px 110px;max-width:1220px}

.side-label{font-size:10.5px;letter-spacing:.16em;text-transform:uppercase;color:var(--text-3);
  margin:18px 10px 7px;font-weight:600}
.side-item{display:flex;align-items:center;gap:9px;width:100%;padding:7px 10px;margin:1px 0;
  border:0;border-radius:var(--r-sm);background:none;color:var(--text-2);font:13px var(--sans);
  text-align:left;cursor:pointer;transition:background .14s,color .14s}
.side-item:hover{background:var(--surface-2);color:var(--text)}
.side-item.on{background:linear-gradient(90deg,#123b3a,transparent);color:var(--accent);
  box-shadow:inset 2px 0 0 var(--accent)}
.side-item .rid{font:11.5px var(--mono);color:var(--text-3);min-width:26px}
.side-item.on .rid{color:var(--accent)}
.side-item.done .rid{color:var(--ok)}
.side-item.locked{opacity:.45}
.side-item .nm{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}

/* ============================ header ============================ */
.page-head{display:flex;align-items:flex-start;gap:18px;justify-content:space-between;margin-bottom:6px}
h1{font-size:26px;line-height:1.25;margin:0;letter-spacing:-.01em}
h1 .id{font:13px var(--mono);color:var(--text-3);display:block;margin-bottom:2px;letter-spacing:.06em}
.lede{color:var(--text-2);font-size:13.5px;max-width:62ch;margin:6px 0 0}
.chips{display:flex;gap:7px;flex-wrap:wrap;margin:12px 0 0}
.chip{display:inline-flex;align-items:center;gap:6px;height:25px;padding:0 10px;border-radius:999px;
  font-size:11.5px;color:var(--text-2);background:var(--surface-2);border:1px solid var(--line)}
.chip .dot{width:6px;height:6px;border-radius:99px;background:var(--accent)}
.chip.mono{font-family:var(--mono);font-size:11px}
.dots{letter-spacing:2px;color:var(--accent-2)}

/* ============================ cards & grid ============================ */
.section{margin-top:26px}
.sec-head{display:flex;align-items:center;gap:10px;margin:0 0 10px}
.sec-head h2{font-size:12px;letter-spacing:.14em;text-transform:uppercase;color:var(--text-3);
  margin:0;font-weight:600}
.sec-head .rule{flex:1;height:1px;background:linear-gradient(90deg,var(--line),transparent)}
.sec-head .aux{font-size:12px;color:var(--text-3)}

.card{background:linear-gradient(180deg,var(--surface-2),var(--surface));
  border:1px solid var(--line);border-radius:var(--r);padding:16px 18px;box-shadow:var(--shadow)}
.card.flush{padding:0;overflow:hidden}
.card-h{display:flex;align-items:center;justify-content:space-between;gap:12px;
  padding:13px 18px;border-bottom:1px solid var(--line);background:rgba(255,255,255,.012)}
.card-h b{font-size:12.5px;letter-spacing:.02em}
.card-b{padding:16px 18px}
.cols{display:grid;grid-template-columns:minmax(0,1.55fr) minmax(0,1fr);gap:16px;align-items:start}
.cols.files-grid{grid-template-columns:320px minmax(0,1fr)}
@media(max-width:1080px){.cols{grid-template-columns:1fr}}

/* tabs */
.tabs{display:flex;gap:2px;border-bottom:1px solid var(--line);margin:18px 0 20px}
.tab{height:34px;padding:0 16px;border:0;background:none;color:var(--text-3);font:13px var(--sans);
  cursor:pointer;border-bottom:2px solid transparent;margin-bottom:-1px;transition:color .15s,border-color .15s}
.tab:hover{color:var(--text)}
.tab.on{color:var(--accent);border-bottom-color:var(--accent)}

/* files tree + preview */
.tree{max-height:540px;overflow:auto}
.pv-head{display:flex;align-items:center;justify-content:space-between;gap:12px;padding:11px 14px;
  border-bottom:1px solid var(--line);font:12.5px var(--mono);color:var(--text-2)}
.pv-body{padding:16px 18px;max-height:560px;overflow:auto}

.cards{display:grid;grid-template-columns:repeat(auto-fill,minmax(316px,1fr));gap:13px}
.filters{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin:0 0 14px}
.fchip{height:28px;padding:0 12px;border-radius:999px;border:1px solid var(--line-2);
  background:var(--surface-2);color:var(--text-2);font:12.5px var(--sans);cursor:pointer;
  transition:.15s}
.fchip:hover{color:var(--text);border-color:#34506e}
.fchip.on{background:#0f3b3a;border-color:#1f7a70;color:var(--accent)}
.filters select{width:auto;height:28px;font-size:12.5px;border-radius:999px;padding:0 30px 0 12px;
  background-color:var(--surface-2)}
.lcard{position:relative;display:flex;flex-direction:column;gap:9px;padding:15px 16px 13px;
  border:1px solid var(--line);border-radius:var(--r);background:linear-gradient(180deg,#141d31,#101827);
  cursor:pointer;transition:transform .16s ease,border-color .16s,box-shadow .16s;text-align:left;
  color:inherit;font:inherit}
.lcard:hover{transform:translateY(-2px);border-color:#2b4a5f;box-shadow:0 22px 40px -26px #000}
.lcard.solved{border-color:#1d4f43;background:linear-gradient(180deg,#102a26,#0f1c1e)}
.lcard.locked{opacity:.55}
.lcard .top{display:flex;align-items:center;gap:8px;justify-content:space-between}
.lcard .rid{font:11.5px var(--mono);color:var(--text-3);letter-spacing:.06em}
.lcard h3{margin:0;font-size:15px;line-height:1.35;font-weight:600}
.lcard .sum{color:var(--text-3);font-size:12.5px;line-height:1.5;
  display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden}
.lcard .foot{display:flex;align-items:center;gap:8px;justify-content:space-between;margin-top:2px}
.state{display:inline-flex;align-items:center;gap:5px;font-size:11.5px;color:var(--text-3)}
.state.ok{color:var(--ok)}
.state.cur{color:var(--accent)}

/* ============================ hero ============================ */
.hero{display:grid;grid-template-columns:auto minmax(0,1fr) auto;gap:22px;align-items:center;
  padding:20px 22px;border:1px solid var(--line);border-radius:var(--r-lg);
  background:
    radial-gradient(700px 200px at 0% 0%, #0f3b3a55, transparent 60%),
    linear-gradient(180deg,#121c2e,#0f1626);
  box-shadow:var(--shadow)}
.hero h2{margin:0 0 4px;font-size:18px}
.hero p{margin:0;color:var(--text-2);font-size:13px}
.hero .stat{text-align:right}
.hero .stat b{font-size:24px;font-weight:650;letter-spacing:-.02em}
.hero .stat span{display:block;font-size:11px;color:var(--text-3);letter-spacing:.1em;text-transform:uppercase}
@media(max-width:820px){.hero{grid-template-columns:1fr;gap:14px}.hero .stat{text-align:left}}

/* ============================ controls ============================ */
.btn{display:inline-flex;align-items:center;justify-content:center;gap:7px;height:34px;padding:0 14px;
  border-radius:var(--r-sm);border:1px solid var(--line-2);background:var(--surface-2);color:var(--text);
  font:13px/1 var(--sans);cursor:pointer;transition:background .15s,border-color .15s,transform .08s}
.btn:hover{background:var(--surface-3);border-color:#34506e}
.btn:active{transform:translateY(1px)}
.btn.primary{background:linear-gradient(180deg,#22c4b0,#12a696);border-color:#18b3a2;color:#032520;
  font-weight:600}
.btn.primary:hover{background:linear-gradient(180deg,#2dd4bf,#17b8a6)}
.btn.ghost{background:transparent}
.btn.danger{color:var(--bad);border-color:#4a2634}
.btn.danger:hover{background:#2a1720}
.btn.sm{height:28px;padding:0 10px;font-size:12px;border-radius:var(--r-xs)}
.btn[disabled]{opacity:.45;cursor:not-allowed}
.btn-row{display:flex;gap:9px;flex-wrap:wrap;align-items:center}

.field{display:block}
.field>span{display:block;font-size:11px;color:var(--text-3);letter-spacing:.09em;text-transform:uppercase;
  margin:0 0 5px;font-weight:600}
input,textarea,select{width:100%;height:34px;padding:0 11px;color:var(--text);font:13px var(--sans);
  background:#0b1322;border:1px solid var(--line-2);border-radius:var(--r-sm);transition:border-color .15s,box-shadow .15s}
textarea{height:auto;min-height:78px;padding:9px 11px;font-family:var(--mono);font-size:12.5px;
  line-height:1.55;resize:vertical}
input::placeholder,textarea::placeholder{color:#4d5c76}
input:focus,textarea:focus,select:focus{outline:none;border-color:#2f7f78;box-shadow:0 0 0 3px #2dd4bf22}
select{appearance:none;background-image:linear-gradient(45deg,transparent 49%,var(--text-3) 50%),
  linear-gradient(-45deg,transparent 49%,var(--text-3) 50%);
  background-position:calc(100% - 16px) 14px,calc(100% - 11px) 14px;
  background-size:5px 5px,5px 5px;background-repeat:no-repeat;padding-right:30px}
.mono{font-family:var(--mono)}

/* ============================ services / events / files ============================ */
.svc{display:flex;align-items:center;gap:12px;justify-content:space-between;padding:10px 12px;
  border:1px solid var(--line);border-radius:var(--r-sm);background:#0d1626;margin-bottom:8px}
.svc:last-child{margin-bottom:0}
.svc .nm{display:flex;align-items:center;gap:9px;min-width:0}
.svc .nm b{font-weight:600;font-size:13px}
.svc .nm code{color:var(--text-3);font-size:11.5px}
.led{width:7px;height:7px;border-radius:99px;background:var(--ok);box-shadow:0 0 0 3px #34d39922}
.ev{display:grid;grid-template-columns:64px 1fr;gap:10px;padding:6px 0;border-bottom:1px dashed #1b2740;
  font:12px var(--mono);color:var(--text-2)}
.ev:last-child{border-bottom:0}
.ev time{color:var(--text-3)}
.ev b{color:var(--accent);font-weight:600}
.ev .kv{color:var(--text-3)}
.scroll{max-height:270px;overflow:auto}
.files{border:1px solid var(--line);border-radius:var(--r-sm);overflow:hidden}
.f{display:flex;align-items:center;gap:10px;justify-content:space-between;padding:8px 12px;
  border-bottom:1px solid #17223a;cursor:pointer;font-size:12.5px;transition:background .12s}
.f:last-child{border-bottom:0}
.f:hover{background:var(--surface-3)}
.f .n{display:flex;align-items:center;gap:8px;min-width:0;font-family:var(--mono)}
.f .s{color:var(--text-3);font-size:11px;white-space:nowrap}
pre.out{margin:10px 0 0;padding:12px 14px;border:1px solid var(--line);border-radius:var(--r-sm);
  background:#080e19;color:#c9d6ea;font:12px/1.6 var(--mono);white-space:pre-wrap;word-break:break-word;
  max-height:340px;overflow:auto}

/* ============================ hints / form ============================ */
.hint{display:flex;gap:10px;padding:10px 12px;border-radius:var(--r-sm);margin-bottom:8px;font-size:13px;
  border:1px solid var(--line);background:#0d1626;color:var(--text-2)}
.hint.locked{border-style:dashed;color:var(--text-3);background:transparent}
.hint.ok{border-color:#1d5f52;background:#0c1a18}
.hint .n{font:11px var(--mono);color:var(--text-3);flex:0 0 auto;padding-top:1px}
.hint:not(.locked) .n{color:var(--warn)}
.hint.ok .n{color:var(--ok)}
.brief-sec{margin:0 0 16px}
.brief-sec>b{display:block;font-size:12.5px;color:var(--text-2);margin-bottom:6px;
  letter-spacing:.02em;text-transform:none}
.brief-sec pre.code{white-space:pre-wrap}

/* ============================ toast ============================ */
.toast{position:fixed;right:22px;bottom:22px;z-index:40;display:flex;gap:10px;align-items:flex-start;
  max-width:440px;padding:12px 15px;border-radius:var(--r);border:1px solid #2a3d5c;
  background:rgba(20,29,49,.97);box-shadow:0 24px 48px -24px #000;
  opacity:0;transform:translateY(8px);pointer-events:none;transition:.22s ease}
.toast.on{opacity:1;transform:none}
.toast.bad{border-color:#5a2b39}
.toast.ok{border-color:#1d5f52}
.toast .ic{width:18px;height:18px;flex:0 0 18px;margin-top:1px}
.toast .msg{font-size:13px;line-height:1.5}

/* ============================ empty / misc ============================ */
.empty{padding:26px;text-align:center;color:var(--text-3);font-size:13px}
.empty svg{opacity:.5;margin-bottom:8px}
table{width:100%;border-collapse:collapse;font-size:13px}
th{font-size:10.5px;letter-spacing:.12em;text-transform:uppercase;color:var(--text-3);
  text-align:left;font-weight:600;padding:9px 12px;border-bottom:1px solid var(--line)}
td{padding:9px 12px;border-bottom:1px solid #18233c}
tbody tr:hover td{background:rgba(45,212,191,.05)}
.num{text-align:right;font-variant-numeric:tabular-nums}
.md{border:1px solid var(--line);border-radius:var(--r);padding:4px 20px 16px;background:#0c1422;
  max-height:560px;overflow:auto;font-size:13.5px}
.md h1{font-size:21px;margin:16px 0 8px}
.md h2{font-size:16px;margin:20px 0 8px;padding-bottom:6px;border-bottom:1px solid var(--line)}
.md h3{font-size:14px;margin:16px 0 6px;color:var(--warn)}
.md p{color:var(--text-2)}
.md table{font-size:12.5px;margin:10px 0}
.md th,.md td{border:1px solid var(--line);padding:6px 9px}
.md th{background:var(--surface-2)}
.md blockquote{margin:10px 0;padding:6px 14px;border-left:2px solid var(--accent);color:var(--text-3);
  background:#0f1a2a}
.md code{font-family:var(--mono);font-size:12px;background:#0a1322;padding:1px 5px;border-radius:5px;
  color:#9fe9df}
.md pre{background:#080e19;border:1px solid var(--line);border-radius:var(--r-sm);padding:12px 14px;
  overflow:auto;font-size:12px}
.md ul{padding-left:20px;color:var(--text-2)}
.md hr{border:0;border-top:1px solid var(--line);margin:18px 0}
@media(prefers-reduced-motion:reduce){*{transition:none!important;animation:none!important}}
@media(max-width:900px){
  .shell{grid-template-columns:1fr}.side{display:none}.main{padding:18px 16px 90px}
}
</style></head><body>

<header class="topbar">
  <div class="brand">
    <svg class="mark" viewBox="0 0 32 32" fill="none" aria-hidden="true">
      <rect x="2.5" y="2.5" width="27" height="27" rx="8" stroke="#2dd4bf" stroke-width="1.6" opacity=".9"/>
      <path d="M10 21.5 16 9.5l6 12" stroke="#2dd4bf" stroke-width="1.8" stroke-linecap="round" opacity=".55"/>
      <circle cx="16" cy="16" r="2.4" fill="#7c86ff"/>
    </svg>
    <div>DSEC Range<small>AI Security Lab</small></div>
  </div>
  <div class="crumbs" id="crumbs"></div>
  <div class="top-spacer"></div>
  <span class="pill" id="globalScore">0 / 0</span>
  <svg class="ring" id="ring" viewBox="0 0 36 36" aria-hidden="true">
    <circle cx="18" cy="18" r="14.5" fill="none" stroke="#1e2a41" stroke-width="3"/>
    <circle id="ringBar" cx="18" cy="18" r="14.5" fill="none" stroke="#2dd4bf" stroke-width="3"
            stroke-linecap="round" stroke-dasharray="91.1" stroke-dashoffset="91.1"
            transform="rotate(-90 18 18)"/>
  </svg>
</header>

<div class="shell">
  <nav class="side" id="side"></nav>
  <main class="main" id="main"></main>
</div>
<div class="toast" id="toast"><span class="ic" id="toastIc"></span><div class="msg" id="toastMsg"></div></div>

<script>
const S = { levels: [], prologue: [], cur: null, level: null, view: "home", filePath: "", filter: "all", domain: "", track: "", tab: "attack", sel: null };
const $ = (id) => document.getElementById(id);
const esc = (s) => String(s == null ? "" : s).replace(/[&<>"]/g,
  c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
const num = (n) => Number(n || 0).toLocaleString("en-US");
const ICON = {
  ok:'<svg viewBox="0 0 20 20" width="18" height="18" fill="none"><circle cx="10" cy="10" r="8.4" stroke="#34d399" stroke-width="1.4"/><path d="M6.4 10.3l2.4 2.4 4.8-5" stroke="#34d399" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/></svg>',
  bad:'<svg viewBox="0 0 20 20" width="18" height="18" fill="none"><circle cx="10" cy="10" r="8.4" stroke="#fb7185" stroke-width="1.4"/><path d="M7 7l6 6M13 7l-6 6" stroke="#fb7185" stroke-width="1.7" stroke-linecap="round"/></svg>',
  info:'<svg viewBox="0 0 20 20" width="18" height="18" fill="none"><circle cx="10" cy="10" r="8.4" stroke="#2dd4bf" stroke-width="1.4"/><path d="M10 6.4v.1M10 9v5" stroke="#2dd4bf" stroke-width="1.8" stroke-linecap="round"/></svg>'
};

function toast(msg, kind){
  const t = $("toast");
  t.className = "toast on " + (kind === "bad" ? "bad" : kind === "ok" ? "ok" : "");
  $("toastIc").innerHTML = kind === "bad" ? ICON.bad : kind === "ok" ? ICON.ok : ICON.info;
  $("toastMsg").innerHTML = esc(msg);
  clearTimeout(t._h); t._h = setTimeout(() => t.classList.remove("on"), 4600);
}
async function api(path, opt){
  const r = await fetch(path, opt);
  let j = null; try { j = await r.json(); } catch(e){}
  if (!r.ok) throw new Error((j && (j.error || j.message)) || ("HTTP " + r.status));
  return j;
}
const post = (path, body) => api(path, {method:"POST", headers:{"Content-Type":"application/json"},
  body: JSON.stringify(body || {})});
const dotColor = (tag) => {
  const palette = ["#2dd4bf","#7c86ff","#fbbf24","#fb7185","#34d399","#60a5fa","#f472b6"];
  let h = 0; for (const ch of String(tag)) h = (h * 31 + ch.charCodeAt(0)) % 997;
  return palette[h % palette.length];
};
const dots = (n) => "●".repeat(n) + "○".repeat(5 - n);

/* ------------------------------- state ------------------------------- */
async function loadState(){
  const st = await api("/api/state");
  S.levels = st.levels;
  S.prologue = st.prologue || [];
  const pct = st.count ? (100 * st.solved / st.count) : 0;
  $("globalScore").textContent = st.score + " / " + st.total + " 分";
  const C = 2 * Math.PI * 14.5;
  $("ringBar").setAttribute("stroke-dasharray", C.toFixed(1));
  $("ringBar").setAttribute("stroke-dashoffset", (C * (1 - pct / 100)).toFixed(1));
  $("ringBar").setAttribute("stroke", st.solved === st.count ? "#34d399" : "#2dd4bf");
  $("ring").title = `进度 ${st.solved}/${st.count}`;
  renderSide();
  $("crumbs").innerHTML = `共 <b>${st.count}</b> 关 · 已完成 <b>${st.solved}</b> · 当前 <b>${st.current || "—"}</b>`;
  return st;
}

function renderSide(){
  const groups = {};
  for (const lv of S.levels){
    const tag = lv.domain.replace(/（.*$/,"").trim() || "其他";
    (groups[tag] = groups[tag] || []).push(lv);
  }
  let html = `<div class="side-label">总览</div>
    <button class="side-item ${S.view==="home"?"on":""}" onclick="go('home')">
      <span class="rid">◎</span><span class="nm">关卡总览</span></button>
    <button class="side-item ${S.view==="domains"?"on":""}" onclick="go('domains')">
      <span class="rid">◈</span><span class="nm">领域覆盖矩阵</span></button>
    <button class="side-item ${S.view==="score"?"on":""}" onclick="go('score')">
      <span class="rid">▤</span><span class="nm">计分板</span></button>
    <button class="side-item ${S.view==="selftest"?"on":""}" onclick="go('selftest')">
      <span class="rid">✓</span><span class="nm">教师自检</span></button>
    <div class="side-label">关卡</div>`;
  for (const [g, items] of Object.entries(groups)){
    html += `<div class="side-label" style="margin-top:14px;color:#5f6f8a">${esc(g)}</div>`;
    for (const lv of items){
      const cls = ["side-item", lv.solved ? "done" : "", (!lv.unlocked && !lv.solved) ? "locked" : "",
                   (S.cur === lv.id && S.view === "level") ? "on" : ""].join(" ");
      const mark = lv.solved ? "✓" : (lv.unlocked ? "·" : "🔒");
      html += `<button class="${cls}" onclick="openLevel('${lv.id}')" title="${esc(lv.title)}">
        <span class="rid">${lv.id}</span><span class="nm">${mark} ${esc(lv.title)}</span></button>`;
    }
  }
  $("side").innerHTML = html;
}

/* ------------------------------- views ------------------------------- */
function go(v){
  S.view = v;
  if (v === "home") return renderHome();
  if (v === "domains") return renderDomains();
  if (v === "score") return renderScore();
  if (v === "selftest") return renderSelftest();
}
async function openLevel(rid){
  S.cur = rid; S.view = "level"; S.filePath = ""; S.tab = "attack"; S.sel = null;
  history.replaceState(null, "", "#" + rid);
  await loadState();
  S.level = await api("/api/level/" + rid);
  renderLevel();
  $("crumbs").innerHTML =
    `<button class="btn sm ghost" onclick="go('home')" style="height:24px">← 总览</button>
     <b>${esc(S.level.id)}</b> ${esc(S.level.title)}`;
}

function renderHome(){
  const st = {solved: S.levels.filter(l => l.solved).length, total: S.levels.length,
              score: S.levels.reduce((a,l)=>a+l.earned,0), max: S.levels.reduce((a,l)=>a+l.points,0)};
  const cur = S.levels.find(l => !l.solved && l.unlocked) || S.levels.find(l => !l.solved);
  const domains = [...new Set(S.levels.map(l => l.domain.split("（")[0].trim()))];
  let list = S.levels.slice().sort((a,b) => a.id.localeCompare(b.id));
  if (S.filter === "todo") list = list.filter(l => !l.solved);
  if (S.filter === "done") list = list.filter(l => l.solved);
  if (S.domain) list = list.filter(l => l.domain.split("（")[0].trim() === S.domain);
  if (S.track) list = list.filter(l => l.track === S.track);

  const pct = st.total ? st.solved / st.total : 0;
  const proDone = (S.prologue || []).filter(l => l.solved).length;
  const proSection = (S.prologue && S.prologue.length) ? `
    <div class="section">
      <div class="sec-head"><h2>新手序章</h2><span class="rule"></span>
        <span class="aux">${proDone}/${S.prologue.length} · 完全没基础就先做这四关（约 1.5–2 小时）</span></div>
      <div class="cards">${S.prologue.map(cardHtml).join("")}</div>
    </div>` : "";
  $("main").innerHTML = `
    <div class="hero">
      <svg width="76" height="76" viewBox="0 0 36 36" aria-hidden="true">
        <circle cx="18" cy="18" r="15.2" fill="none" stroke="#1e2a41" stroke-width="2.6"/>
        <circle cx="18" cy="18" r="15.2" fill="none" stroke="${st.solved === st.total ? "#34d399" : "#2dd4bf"}"
          stroke-width="2.6" stroke-linecap="round" stroke-dasharray="95.5"
          stroke-dashoffset="${(95.5 * (1 - pct)).toFixed(1)}" transform="rotate(-90 18 18)"/>
        <text x="18" y="19.4" text-anchor="middle" font-size="7.6" fill="#e9eff9"
          font-family="monospace">${st.solved}/${st.total}</text>
      </svg>
      <div>
        <h2>${st.solved === st.total ? "全部通关 —— 靶场完成" : "下一关 · " + (cur ? cur.id : "—") + " " + esc(cur ? cur.title : "")}</h2>
        <p>${cur ? esc(cur.objective) : "所有关卡已完成。可回看任一关做复盘，或跑教师自检确认可解性。"}</p>
        <div class="btn-row" style="margin-top:12px">
          ${cur ? `<button class="btn primary" onclick="openLevel('${cur.id}')">进入 ${cur.id}</button>` : ""}
          <button class="btn ghost" onclick="go('domains')">领域覆盖矩阵</button>
        </div>
      </div>
      <div class="stat"><b>${num(st.score)}</b><span>得分 · 满分 ${num(st.max)}</span></div>
    </div>

    ${proSection}

    <div class="section">
      <div class="sec-head"><h2>关卡</h2><span class="rule"></span>
        <span class="aux">${list.length} / ${S.levels.length} 关</span></div>
      <div class="filters">
        <button class="fchip ${S.filter==="all"?"on":""}" onclick="setFilter('all')">全部</button>
        <button class="fchip ${S.filter==="todo"?"on":""}" onclick="setFilter('todo')">未完成</button>
        <button class="fchip ${S.filter==="done"?"on":""}" onclick="setFilter('done')">已完成</button>
        <select onchange="setTrack(this.value)">
          <option value="">全部轨道</option>
          <option value="beginner" ${S.track==="beginner"?"selected":""}>入门轨</option>
          <option value="advanced" ${S.track==="advanced"?"selected":""}>进阶轨</option>
        </select>
        <select onchange="setDomain(this.value)">
          <option value="">全部领域</option>
          ${domains.map(d => `<option value="${esc(d)}" ${S.domain===d?"selected":""}>${esc(d)}</option>`).join("")}
        </select>
      </div>
      <div class="cards">${list.map(cardHtml).join("") || '<div class="empty">没有符合条件的关卡</div>'}</div>
    </div>`;
  renderSide();
}
function setFilter(f){ S.filter = f; renderHome(); }
function setDomain(d){ S.domain = d; renderHome(); }
function setTrack(t){ S.track = t; renderHome(); }

function cardHtml(lv){
  const cls = ["lcard", lv.solved ? "solved" : "", (!lv.unlocked && !lv.solved) ? "locked" : ""].join(" ");
  const state = lv.solved ? `<span class="state ok">✓ 已通关 · ${lv.earned} 分</span>`
    : lv.unlocked ? `<span class="state cur">· 可进入</span>`
    : `<span class="state">🔒 未解锁</span>`;
  const accent = dotColor(lv.domain);
  const trackTxt = lv.track === "beginner" ? "入门轨" : lv.track === "advanced" ? "进阶轨" : "";
  return `<button class="${cls}" onclick="openLevel('${lv.id}')"
      style="box-shadow:inset 2px 0 0 ${accent}33">
    <div class="top">
      <span class="rid" style="color:${lv.solved ? "var(--ok)" : "var(--text-3)"}">${lv.id}</span>
      <span class="chip mono" style="font-size:10.5px">
        <span class="dot" style="background:${accent}"></span>${esc(lv.domain.split("（")[0])}</span>
      ${trackTxt ? `<span class="chip" style="font-size:10.5px">${trackTxt}</span>` : ""}
    </div>
    <h3>${esc(lv.title)}</h3>
    <div class="sum">${esc(lv.summary)}</div>
    <div class="foot">
      <span class="state"><span class="dots">${dots(lv.difficulty)}</span>
        <span style="color:var(--text-3);margin-left:6px">${lv.points} 分${lv.eta ? " · " + esc(lv.eta) : ""}</span></span>
      ${state}
    </div>
  </button>`;
}

function levelTabs(){
  const items = [["attack","打靶"],["files","物料"],["brief","简报"]];
  return `<div class="tabs">${items.map(([k,lbl]) =>
    `<button class="tab ${S.tab===k?"on":""}" data-tab="${k}"
      onclick="setTab('${k}')">${lbl}</button>`).join("")}</div>`;
}
function setTab(t){
  S.tab = t;
  document.querySelectorAll(".tab").forEach(b => b.classList.toggle("on", b.dataset.tab === t));
  renderTab();
}

function renderLevel(){
  const lv = S.level;
  $("main").innerHTML = `
  <div class="page-head">
    <div>
      <h1><span class="id">${lv.id} · ${esc(lv.module)}</span>${esc(lv.title)}</h1>
      <p class="lede">${esc(lv.objective)}</p>
      <div class="chips">
        <span class="chip"><span class="dot" style="background:${dotColor(lv.domain)}"></span>${esc(lv.domain.split("（")[0])}</span>
        <span class="chip"><span class="dots">${dots(lv.difficulty)}</span></span>
        <span class="chip mono">${lv.points} 分</span>
        ${lv.solved ? '<span class="pill ok">✓ 已通关</span>' : ''}
      </div>
    </div>
    <div class="btn-row">
      ${lv.solved ? "" : `<button class="btn primary" onclick="startLevel()">▶ 启动本关</button>`}
      <button class="btn ghost" onclick="resetLevel()">↺ 重置</button>
    </div>
  </div>
  ${levelTabs()}
  <div id="tabbody"></div>`;
  renderSide();
  renderTab();
}

function renderTab(){
  const lv = S.level, box = $("tabbody"); if(!box) return;
  if(S.tab === "attack"){ box.innerHTML = tabAttack(lv); loadEvents(); }
  else if(S.tab === "files"){ box.innerHTML = tabFiles(lv); loadFiles(S.filePath || ""); }
  else box.innerHTML = tabBrief(lv);
}

/* ---------------- 打靶 ---------------- */
function tabAttack(lv){
  const svc = lv.services.length
    ? lv.services.map(s => `<div class="svc">
        <div class="nm"><span class="led"></span><b>${esc(s.name)}</b>
          <code>127.0.0.1:${s.port}</code></div>
        <div class="btn-row">
          <a class="btn sm ghost" href="${esc(s.url)}" target="_blank" rel="noopener">打开 ↗</a>
          <button class="btn sm" onclick="stopLevel()">停止</button>
        </div></div>`).join("")
    : `<div class="empty">${lv.kind === "service"
        ? "尚未启动 · 点右上「启动本关」拉起靶标服务"
        : "静态关卡 · 去「物料」页签查看文件"}</div>`;

  const builder = lv.services.length ? `
    <div class="card flush" style="margin-top:16px">
      <div class="card-h"><b>请求构造器</b>
        <span style="font-size:11.5px;color:var(--text-3)">页面内直达靶标</span></div>
      <div class="card-b">
        <div style="display:grid;grid-template-columns:104px minmax(0,1fr) auto;gap:8px;align-items:center">
          <select id="pm">${["GET","POST","PUT","DELETE"].map(x=>`<option>${x}</option>`).join("")}</select>
          <select id="pp">${lv.services.map(s=>`<option value="${s.port}">${esc(s.name)} · 127.0.0.1:${s.port}</option>`).join("")}</select>
          <button class="btn primary" onclick="sendReq()">发送</button>
        </div>
        <input id="ppath" value="/" placeholder="/v1/... ?a=b" class="mono" style="margin-top:8px"/>
        <textarea id="pbody" placeholder="请求体（JSON / 表单），GET 可留空" style="margin-top:8px"></textarea>
        <input id="pauth" placeholder="Authorization: Bearer xxx（可选）" class="mono" style="margin-top:8px"/>
        <pre class="out" id="pres" style="display:none"></pre>
      </div>
    </div>` : "";

  const hints = lv.hints.map(h => h.text == null
    ? `<div class="hint locked"><span class="n">${String(h.n).padStart(2,"0")}</span><span>未解锁</span></div>`
    : `<div class="hint"><span class="n">${String(h.n).padStart(2,"0")}</span><span>${esc(h.text)}</span></div>`
  ).join("");

  const steps = (lv.steps || []).map((s, i) => `
    <div class="hint ${s.done ? "ok" : ""}" style="align-items:flex-start">
      <span class="n">${s.done ? "✓" : String(i+1).padStart(2,"0")}</span>
      <span><b>${esc(s.name)}</b>
        ${s.how ? `<div style="color:var(--text-3);font-size:11.5px;margin-top:3px">做到的样子：${esc(s.how)}</div>` : ""}
      </span>
    </div>`).join("");
  const stepsCard = steps ? `
      <div class="sec-head"><h2>检查点</h2><span class="rule"></span>
        <span class="aux">判分看这些证据 · 不能跳步</span></div>
      <div class="card flush"><div class="card-b" style="padding:12px">${steps}</div></div>` : "";

  const prereq = (lv.prereq || []).map(c => `
    <div style="margin:0 0 10px">
      <b style="font-size:12.5px">${esc(c.t || "")}</b>
      <div style="color:var(--text-2);font-size:12.5px;line-height:1.6;white-space:pre-wrap">${esc(c.d || "")}</div>
    </div>`).join("");
  const prereqCard = prereq ? `
      <div class="sec-head"><h2>开打前该知道的</h2><span class="rule"></span>
        <span class="aux">读完再动手 · 免费</span></div>
      <div class="card flush"><div class="card-b" style="padding:12px">${prereq}</div></div>` : "";

  const assists = (lv.assist || []).filter(a => a.text != null).map(a => `
    <div class="hint"><span class="n">A${a.n}</span><span>${esc(a.text)}</span></div>`).join("");

  return `
  <div class="cols">
    <div>
      ${prereqCard}
      ${stepsCard}
      <div class="sec-head"><h2>目标服务</h2><span class="rule"></span>
        <span class="aux">${lv.services.length ? lv.services.length + " 个在跑" : "未启动"}</span></div>
      <div class="card flush"><div class="card-b" style="padding:12px">${svc}</div></div>
      ${builder}
      <div class="sec-head"><h2>事件流</h2><span class="rule"></span>
        <span class="aux" id="evcount">—</span></div>
      <div class="card flush"><div class="card-b" style="padding:12px">
        <div class="btn-row" style="margin-bottom:8px">
          <button class="btn sm ghost" onclick="loadEvents()">刷新</button>
          <span style="font-size:11.5px;color:var(--text-3)">判分依据 · 防守视角</span>
        </div>
        <div class="scroll" id="events"></div>
      </div></div>
    </div>
    <aside>
      <div class="sec-head"><h2>提交 flag</h2><span class="rule"></span></div>
      <div class="card flush"><div class="card-b" style="padding:12px">
        <div style="display:flex;gap:8px">
          <input id="flagbox" placeholder="DSEC{...}" class="mono" style="flex:1"/>
          <button class="btn primary" onclick="submitFlag()">提交</button>
        </div>
        <div style="margin-top:9px;font-size:11.5px;color:var(--text-3);line-height:1.5">
          判分同时核对服务端事件证据（必须真的完成动作）。
        </div>
      </div></div>
      <div class="sec-head"><h2>提示</h2><span class="rule"></span>
        <span class="aux">${lv.hints_used}/${lv.hints_total} 已用 · 每条 -5</span></div>
      <div class="card flush"><div class="card-b" style="padding:12px">
        ${hints || '<div class="empty">本关无提示</div>'}
        <button class="btn sm" style="margin-top:4px" onclick="nextHint()">解锁下一条</button>
      </div></div>
      <div class="sec-head"><h2>辅助模式</h2><span class="rule"></span>
        <span class="aux">免费 · 不含答案 · ${lv.assist_used || 0}/${lv.assist_total || 0}</span></div>
      <div class="card flush"><div class="card-b" style="padding:12px">
        ${assists || '<div class="empty">还没有展开的辅助提示</div>'}
        <button class="btn sm" style="margin-top:4px" onclick="nextAssist()">再要一条（免费）</button>
        <div style="margin-top:9px;font-size:11.5px;color:var(--text-3);line-height:1.5">
          连续 3 次不通过会自动给一条；也可以在命令行运行 python range.py assist ${lv.id} 看全部。
        </div>
      </div></div>
    </aside>
  </div>`;
}

/* ---------------- 物料 ---------------- */
function tabFiles(lv){
  return `
  <div class="cols files-grid">
    <div class="card flush">
      <div class="card-h"><b>文件</b>
        <button class="btn sm ghost" onclick="openDir('')">⌂ 根目录</button></div>
      <div class="card-b" style="padding:10px">
        <div class="tree" id="files"></div>
      </div>
    </div>
    <div class="card flush">
      <div class="pv-head">
        <span id="pvname">未选择文件</span>
        <span class="btn-row" id="pvactions"></span>
      </div>
      <div class="pv-body" id="pvbody"><div class="empty">从左侧选择文件查看内容</div></div>
    </div>
  </div>`;
}

/* ---------------- 简报 ---------------- */
function tabBrief(lv){
  const skills = (lv.skills || []).map(s => `<span class="chip">${esc(s)}</span>`).join("");
  const tools = (lv.tools || []).map(s => `<span class="chip">${esc(s)}</span>`).join("");
  const d = lv.debrief || {};
  const debrief = (d.took || d.real || d.fix || d.next) ? `
    <div class="card flush" style="margin-top:18px">
      <div class="card-h"><b>复盘（通关后解锁）</b><span style="font-size:11.5px;color:var(--text-3)">手法 / 现实 / 修复 / 下一步</span></div>
      <div class="card-b">
        ${d.took ? `<div class="brief-sec"><b>通用手法</b><div class="md" style="white-space:pre-wrap">${esc(d.took)}</div></div>` : ""}
        ${d.real ? `<div class="brief-sec"><b>真实世界对应</b><div class="md" style="white-space:pre-wrap">${esc(d.real)}</div></div>` : ""}
        ${d.fix ? `<div class="brief-sec"><b>正确修法</b><pre class="code">${esc(d.fix)}</pre></div>` : ""}
        ${d.next ? `<div class="brief-sec"><b>下一步</b><div class="md">${esc(d.next)}</div></div>` : ""}
      </div>
    </div>`
    : `<div class="note info" style="margin-top:18px">通关后这里会出现「复盘」：通用手法、真实世界对应、正确修法、下一步。</div>`;
  return `<div class="section" style="margin-top:0">
    ${lv.teach ? `<div class="note info" style="margin-bottom:12px"><b>本关学会：</b>${esc(lv.teach)}</div>` : ""}
    ${skills ? `<div class="chips" style="margin:0 0 8px">${skills}</div>` : ""}
    ${tools ? `<div style="margin:0 0 12px"><span style="font-size:11.5px;color:var(--text-3);margin-right:6px">工具</span>${tools}</div>` : ""}
    <div class="md">${lv.readme}</div>
    ${debrief}
  </div>`;
}

/* ---------------- 动作 ---------------- */
async function startLevel(force){
  try{
    const r = await post("/api/start/" + S.cur, force ? {force:true} : {});
    toast(r.message || "已启动", "ok");
    await loadState(); S.level = await api("/api/level/" + S.cur); renderLevel();
  }catch(e){
    if(!force && /需要先通关/.test(e.message)){
      if(confirm(e.message + "\n\n仍要进入本关吗？（跳关，不推荐）")) return startLevel(true);
      return;
    }
    toast("启动失败：" + e.message, "bad");
  }
}
async function stopLevel(){
  await post("/api/stop/" + S.cur, {}); toast("已停止服务");
  S.level = await api("/api/level/" + S.cur); renderLevel();
}
async function resetLevel(){
  await post("/api/reset/" + S.cur, {}); toast("已重置本关");
  await loadState(); S.level = await api("/api/level/" + S.cur); renderLevel();
}
async function nextHint(){
  const r = await post("/api/hint/" + S.cur, {});
  toast(r.message || ("已解锁提示 " + r.n + "（-5 分）"));
  S.level = await api("/api/level/" + S.cur); renderLevel();
}
async function submitFlag(){
  const box = $("flagbox"); if(!box) return;
  const v = box.value.trim();
  if(!v) return toast("先填写 flag", "bad");
  const r = await post("/api/check/" + S.cur, {submission: v});
  if(r.passed){
    toast("通过！" + (r.message || "") + " · 本关 " + r.earned + " 分", "ok");
    await loadState(); S.level = await api("/api/level/" + S.cur); renderLevel();
  } else {
    toast("不通过：" + (r.message || ""), "bad");
    if(r.assist_hint){
      setTimeout(() => toast("辅助模式： " + r.assist_hint, "ok"), 700);
      S.level = await api("/api/level/" + S.cur); renderTab();
    }
  }
}
async function nextAssist(){
  const r = await post("/api/assist/" + S.cur, {});
  if(r.ok) toast("辅助提示 " + r.n + "：" + r.text, "ok");
  else toast(r.message || "辅助提示已全部给出");
  S.level = await api("/api/level/" + S.cur); renderTab();
}
async function sendReq(){
  const port = Number($("pp").value), method = $("pm").value, path = $("ppath").value || "/";
  const body = $("pbody").value, auth = $("pauth").value.trim();
  const headers = {};
  if(body.trim()) headers["Content-Type"] = "application/json";
  if(auth) headers["Authorization"] = auth;
  const out = $("pres"); out.style.display = "block"; out.textContent = "请求中…";
  try{
    const r = await post("/api/proxy", {level: S.cur, port, method, path, headers, body});
    out.textContent = `HTTP ${r.status}\n\n` + (r.body || "");
    loadEvents();
  }catch(e){ out.textContent = "请求失败：" + e.message; }
}
async function loadEvents(){
  if(!$("events")) return;
  const r = await api("/api/events/" + S.cur);
  const el = $("evcount"); if(el) el.textContent = r.count + " 条";
  $("events").innerHTML = r.events.slice().reverse().map(e => {
    const ts = (e.ts || "").slice(11, 19);
    const rest = Object.entries(e).filter(([k]) => !["ts","kind","level","service"].includes(k))
      .map(([k,v]) => `<span class="kv">${esc(k)}=</span>${esc(typeof v === "object" ? JSON.stringify(v) : v)}`)
      .join(" ");
    return `<div class="ev"><time>${esc(ts)}</time><div><b>${esc(e.kind || "?")}</b> ${rest}</div></div>`;
  }).join("") || '<div class="empty">暂无事件 · 启动服务并交互后出现</div>';
}

/* ---------------- 文件树与预览 ---------------- */
async function loadFiles(path){
  S.filePath = path || "";
  const r = await api("/api/files/" + S.cur + "?path=" + encodeURIComponent(S.filePath));
  const box = $("files"); if(!box) return;
  if(r.type === "dir"){
    const up = S.filePath ? `<div class="f" onclick="openDir('${parentPath(S.filePath)}')">
      <span class="n">↩ 上级</span><span class="s">..</span></div>` : "";
    box.innerHTML = up + (r.entries.map(e => `<div class="f"
      onclick="${e.dir ? `openDir('${e.rel}')` : `openFile('${e.rel}')`}">
      <span class="n">${e.dir ? "▸" : "·"} ${esc(e.name)}</span>
      <span class="s">${e.dir ? "" : e.size + " B"}</span></div>`).join("")
      || '<div class="empty">空目录</div>');
  } else if(r.type === "none"){
    box.innerHTML = `<div class="empty">${esc(r.note || "本关没有 fixtures")}</div>`;
  } else if(r.type === "dir"){
    /* noop */
  } else {
    box.innerHTML = `<div class="empty">${esc(r.error || "读取失败")}</div>`;
  }
}
async function openFile(path){
  S.filePath = parentPath(path);
  const r = await api("/api/files/" + S.cur + "?path=" + encodeURIComponent(path));
  S.sel = r;
  $("pvname").textContent = r.path + (r.size != null ? "  ·  " + r.size + " B" : "");
  $("pvactions").innerHTML = `
    ${r.raw ? `<a class="btn sm ghost" href="${esc(r.raw)}" target="_blank" rel="noopener">新标签打开 ↗</a>` : ""}
    ${r.download ? `<a class="btn sm" href="${esc(r.download)}">下载</a>` : ""}
    <button class="btn sm ghost" onclick="copyPath('${esc(r.path)}')">复制路径</button>`;
  const body = $("pvbody");
  if(r.kind === "markdown" && r.html){
    body.innerHTML = `<div class="md" style="border:0;padding:0">${r.html}</div>`;
  } else if(r.type === "file" && !r.binary){
    body.innerHTML = `<pre class="out" style="margin:0">${esc(r.content)}</pre>`;
  } else if(r.type === "binary" || r.binary){
    body.innerHTML = `<div class="empty">二进制文件${r.size ? " · " + r.size + " 字节" : ""}
      <div style="margin-top:10px">${r.download ? `<a class="btn sm" href="${esc(r.download)}">下载</a>` : ""}</div>
      </div>`;
  } else {
    body.innerHTML = `<div class="empty">${esc(r.error || "无法预览")}</div>`;
  }
  loadFiles(S.filePath);
}
const parentPath = (p) => p.split("/").filter(Boolean).slice(0, -1).join("/");
const openDir = (p) => loadFiles(p);
async function copyPath(p){
  try{ await navigator.clipboard.writeText(p); toast("已复制：" + p, "ok"); }
  catch(e){ toast("复制失败，请手动选择文本", "bad"); }
}


/* ------------------------------- other views ------------------------------- */
async function renderDomains(){
  const r = await api("/api/domains");
  const covered = r.matrix.filter(x => x.levels.length).length;
  $("main").innerHTML = `
    <div class="page-head"><div>
      <h1><span class="id">COVERAGE</span>领域覆盖矩阵</h1>
      <p class="lede">对照贯通卷 §2 的 21 个传统安全领域。当前覆盖 ${covered}/21。</p>
    </div></div>
    <div class="section" style="margin-top:14px"><div class="card flush">
      <table><thead><tr><th>编号</th><th>领域</th><th>关卡</th><th>状态</th></tr></thead>
      <tbody>${r.matrix.map(x => `<tr>
        <td class="mono" style="color:var(--text-3)">${x.tag}</td>
        <td>${esc(x.name)}</td>
        <td class="mono" style="color:var(--text-2)">${x.levels.join(", ") || "—"}</td>
        <td>${x.levels.length ? '<span class="state ok">✓ 已覆盖</span>'
                              : '<span class="state">未覆盖</span>'}</td></tr>`).join("")}
      </tbody></table></div></div>`;
  renderSide();
}
async function renderScore(){
  const r = await api("/api/score");
  const pct = r.total ? Math.round(100 * r.score / r.total) : 0;
  $("main").innerHTML = `
    <div class="page-head"><div>
      <h1><span class="id">SCOREBOARD</span>计分板</h1>
      <p class="lede">总分 <b>${num(r.score)}</b> / ${num(r.total)}（${pct}%）· 提示每条扣 5 分。</p>
    </div></div>
    <div class="section" style="margin-top:14px"><div class="card flush">
      <table><thead><tr><th>关卡</th><th>标题</th><th class="num">得分</th><th class="num">提示</th></tr></thead>
      <tbody>${r.rows.map(x => `<tr>
        <td class="mono" style="color:var(--text-3)">${x.id}</td>
        <td>${x.solved ? '<span class="state ok">✓</span> ' : ""}${esc(x.title)}</td>
        <td class="num ${x.solved ? "ok" : ""}">${x.earned}/${x.points}</td>
        <td class="num" style="color:var(--text-3)">${x.hints}</td></tr>`).join("")}
      </tbody></table></div></div>`;
  renderSide();
}
async function renderSelftest(){
  $("main").innerHTML = `
    <div class="page-head"><div>
      <h1><span class="id">SELFTEST</span>教师自检</h1>
      <p class="lede">用预期解法真实攻破每一关，验证可解性与判分正确性（不写入学员进度）。</p>
    </div>
    <div class="btn-row"><button class="btn primary" onclick="runSelftest()">开始自检</button></div></div>
    <div class="section" style="margin-top:14px"><div class="card flush">
      <div class="card-h"><b>结果</b><span id="stline" style="font-size:12px;color:var(--text-3)">未运行</span></div>
      <div class="card-b"><div id="strows"></div></div></div></div>`;
  renderSide(); pollSelftest();
}
async function runSelftest(){ await post("/api/selftest", {}); pollSelftest(); }
async function pollSelftest(){
  const r = await api("/api/selftest");
  const line = $("stline"); if(!line) return;
  line.textContent = r.running ? "运行中…" : (r.done ? `完成 · 通过 ${r.passed}/${r.rows.length}` : "未运行");
  $("strows").innerHTML = r.rows.map(x => {
    const cls = x.status === "PASS" ? "state ok" : (x.status === "SKIP" ? "state" : "state");
    const col = x.status === "PASS" ? "var(--ok)" : (x.status === "SKIP" ? "var(--warn)" : "var(--bad)");
    return `<div class="ev"><time>${esc(x.id)}</time><div>
      <b style="color:${col}">${x.status}</b>
      <span class="kv">${esc((x.message || "").slice(0, 110))}</span></div></div>`;
  }).join("");
  if(r.running) setTimeout(pollSelftest, 1500);
}

/* ------------------------------- boot ------------------------------- */
function parseHash(){
  const raw = location.hash.replace("#","");
  const [rid, tab, ...rest] = raw.split("/");
  return {rid, tab, file: rest.join("/")};
}
(async function boot(){
  const st = await loadState();
  const {rid, tab, file} = parseHash();
  if (st.levels.some(l => l.id === rid)) {
    await openLevel(rid);
    if (tab && ["attack","files","brief"].includes(tab)) setTab(tab);
    if (file) setTimeout(() => openFile(decodeURIComponent(file)), 30);
    return;
  }
  if (["home","domains","score","selftest"].includes(rid)) return go(rid);
  renderHome();
  window.addEventListener("hashchange", () => {
    const {rid, tab} = parseHash();
    if (st.levels.some(l => l.id === rid)) {
      if (S.cur !== rid) openLevel(rid).then(() => { if (tab) setTab(tab); });
      else if (tab) setTab(tab);
    } else if (["home","domains","score","selftest"].includes(rid)) go(rid);
  });
})();
</script></body></html>
"""
