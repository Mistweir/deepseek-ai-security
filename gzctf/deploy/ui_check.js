// 真浏览器 UI 自检：登录 → 进入比赛 → 点题目 → 断言弹窗渲染 / 无 4xx-5xx / 无 wsrx 报错
// 依赖：pwsh -Command "npm install puppeteer-core --prefix gzctf/_deps/pptr"
const path = require('path');
const puppeteer = require(path.join(__dirname, '..', '_deps', 'pptr', 'node_modules', 'puppeteer-core'));

const EDGE = process.env.DSEC_EDGE || 'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe';
const BASE = (process.env.DSEC_BASE || 'http://127.0.0.1:8090').replace(/\/$/, '');
const USER = process.env.DSEC_USER || 'dsecxafwn8';
const PASS = process.env.DSEC_PASS || 'Player@2026';
const GAME = process.env.DSEC_GAME || '';
const OUT = path.join(__dirname, '..', 'assets');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const problems = [];
const ok = (cond, label) => {
  console.log(`  ${cond ? '✓' : '✗'} ${label}`);
  if (!cond) problems.push(label);
};

(async () => {
  const browser = await puppeteer.launch({
    executablePath: EDGE, headless: 'new',
    args: ['--no-sandbox', '--disable-gpu'], defaultViewport: { width: 1440, height: 1000 },
  });
  const page = await browser.newPage();
  const bad = [];
  const slow = [];
  const errs = [];
  const t0map = new Map();
  let clicking = false;

  page.on('response', (r) => {
    if (!clicking) return;
    if (r.status() >= 400) bad.push(`${r.status()} ${r.request().method()} ${r.url()}`);
  });
  page.on('request', (r) => t0map.set(r, Date.now()));
  page.on('requestfinished', (r) => {
    const t = t0map.get(r);
    if (t && Date.now() - t > 3000) slow.push(`${Date.now() - t}ms ${r.method()} ${r.url()}`);
    t0map.delete(r);
  });
  page.on('pageerror', (e) => errs.push(`[pageerror] ${e.message}`));
  page.on('requestfailed', (r) => errs.push(`[reqfail] ${r.url()} ${r.failure()?.errorText}`));

  await page.goto(BASE, { waitUntil: 'domcontentloaded' });
  const login = await page.evaluate(async (u, p) => {
    const r = await fetch('/api/Account/LogIn', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ userName: u, password: p }),
    });
    return r.status;
  }, USER, PASS);
  ok(login === 200, `登录（${USER}）HTTP ${login}`);

  const board = `${BASE}/games/${GAME}/challenges`;
  await page.goto(board, { waitUntil: 'networkidle2', timeout: 30000 });
  await sleep(2000);
  await page.screenshot({ path: path.join(OUT, 'spa-board.png') });
  const boardText = await page.evaluate(() => document.body.innerText);
  const count = (boardText.match(/^\s*\d{2,3}\s*pts\s*$/gm) || []).length;
  ok(boardText.includes('比赛题目'), '棋盘页渲染');
  ok(count >= 10, `题目卡片数量 ${count}`);

  // 点第一张卡片
  const picked = await page.evaluate(() => {
    const cands = [...document.querySelectorAll('div,button,a')]
      .filter((e) => /^l\d\d ·/.test((e.innerText || '').trim()));
    const el = cands[cands.length - 1];
    if (!el) return null;
    el.click();
    return (el.innerText || '').trim().split('\n')[0];
  });
  clicking = true;
  ok(!!picked, `点击题目卡片：${picked || '(没找到卡片)'}`);
  await sleep(5000);

  const dialog = await page.evaluate(() => {
    const t = document.body.innerText;
    return {
      hasCreate: t.includes('创建实例') || t.includes('启动容器') || t.includes('销毁容器'),
      hasFlag: t.includes('提交 flag') || t.includes('提交 flag'),
      hasPts: /\d+\s*pts/.test(t),
    };
  });
  await page.screenshot({ path: path.join(OUT, 'spa-challenge.png') });
  ok(dialog.hasPts, '题目弹窗渲染（含分值）');
  ok(dialog.hasCreate, '弹窗里有容器操作按钮（创建实例/启动容器）');
  ok(dialog.hasFlag, '弹窗里有 flag 提交框');

  ok(bad.length === 0, `点击后无 4xx/5xx（${bad.length} 个）` + (bad.length ? `\n     ${bad.slice(0, 5).join('\n     ')}` : ''));
  ok(slow.length === 0, `无 >3s 慢请求（${slow.length} 个）` + (slow.length ? `\n     ${slow.slice(0, 3).join('\n     ')}` : ''));
  ok(!errs.some((e) => e.includes('wsrx')), 'wsrx 探测无报错');
  ok(errs.length === 0, `无页面错误（${errs.length} 个）` + (errs.length ? `\n     ${errs.slice(0, 3).join('\n     ')}` : ''));

  await browser.close();
  console.log();
  if (problems.length) { console.log(`✗ UI 自检 ${problems.length} 项未通过`); process.exit(1); }
  console.log('✓ UI 自检通过（弹窗正常、无卡住、无报错）');
})().catch((e) => { console.error('FATAL', e.message); process.exit(1); });
