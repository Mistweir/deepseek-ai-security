// 逐题点击自检：每张卡片点一次，等弹窗内容（出现「难度」/「提交 flag」），记录失败项与挂起请求
const path = require('path');
const puppeteer = require(path.join(__dirname, '..', '_deps', 'pptr', 'node_modules', 'puppeteer-core'));

const EDGE = process.env.DSEC_EDGE || 'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe';
const BASE = (process.env.DSEC_BASE || 'http://127.0.0.1:8090').replace(/\/$/, '');
const USER = process.env.DSEC_USER || 'dsecxafwn8';
const PASS = process.env.DSEC_PASS || 'Player@2026';
const GAME = process.env.DSEC_GAME || '';
const OUT = path.join(__dirname, '..', 'assets');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

(async () => {
  const browser = await puppeteer.launch({
    executablePath: EDGE, headless: 'new',
    args: ['--no-sandbox', '--disable-gpu'], defaultViewport: { width: 1440, height: 1000 },
  });
  const page = await browser.newPage();
  const pendingMap = new Map();
  const bad = [];
  page.on('request', (r) => pendingMap.set(r, Date.now()));
  page.on('requestfinished', (r) => pendingMap.delete(r));
  page.on('requestfailed', (r) => { pendingMap.delete(r); });
  page.on('response', (r) => {
    if (r.status() >= 400) bad.push(`${r.status()} ${r.request().method()} ${r.url().replace(BASE, '')}`);
  });

  await page.goto(BASE, { waitUntil: 'domcontentloaded' });

  // 用新账号（注册→登录→建队→加入），避免老账号/旧实例残留干扰
  const prep = await page.evaluate(async (pwd) => {
    const uname = 'ui' + Math.random().toString(36).slice(2, 8);
    const j = (r) => r.json().catch(() => ({}));
    const reg = await fetch('/api/Account/Register', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ userName: uname, password: pwd, email: uname + '@dsec.local' }),
    });
    if (!reg.ok) return { error: 'register ' + reg.status };
    await fetch('/api/Account/LogIn', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ userName: uname, password: pwd }),
    });
    const t = await fetch('/api/Team', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'T-' + uname }),
    });
    const team = t.ok ? (await j(t)).id : null;
    return { uname, team };
  }, PASS);
  console.log('选手准备:', JSON.stringify(prep));

  // 自动探测当前 DSEC 比赛 id（重建题库后 id 会变）
  let GAME_ = GAME;
  if (!GAME_) {
    const st0 = await page.evaluate(async () => {
      const r = await fetch('/api/Game?count=50');
      if (!r.ok) return null;
      const j = await r.json();
      const list = (j.data || j).filter((g) => String(g.title || '').includes('DSEC'));
      const arr = list.length ? list : (j.data || j);
      arr.sort((a, b) => (b.id || 0) - (a.id || 0));
      return arr.length ? arr[0].id : null;
    });
    GAME_ = st0 || '2';
    console.log('自动探测比赛 id =', GAME_);
  }
  const joined = await page.evaluate(async (gid, team) => {
    const r = await fetch(`/api/Game/${gid}`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ teamId: team }),
    });
    return r.status;
  }, GAME_, prep.team);
  console.log('加入比赛:', joined);

  await page.goto(`${BASE}/games/${GAME_}/challenges`, { waitUntil: 'networkidle2', timeout: 30000 });
  await sleep(2500);

  // 只取"叶子卡片"：文本以 l## · 开头且足够短，并按标题去重
  const cards = await page.evaluate(() => {
    const all = [...document.querySelectorAll('div,button,a')]
      .filter((e) => /^l\d\d ·/.test((e.innerText || '').trim()))
      .filter((e) => (e.innerText || '').trim().length < 120);
    const seen = new Map();
    for (const el of all) {
      const title = (el.innerText || '').trim().split('\n')[0];
      if (!seen.has(title)) seen.set(title, el);
    }
    return [...seen.keys()];
  });
  console.log(`卡片数：${cards.length}`);
  const titles = cards;

  const results = [];
  for (let i = 0; i < titles.length; i++) {
    // 关闭已打开的弹窗
    await page.keyboard.press('Escape').catch(() => {});
    await sleep(400);
    const clicked = await page.evaluate((title) => {
      const all = [...document.querySelectorAll('div,button,a')]
        .filter((e) => /^l\d\d ·/.test((e.innerText || '').trim()))
        .filter((e) => (e.innerText || '').trim().length < 120);
      const el = all.find((e) => (e.innerText || '').trim().split('\n')[0] === title);
      if (!el) return false;
      el.click();
      return true;
    }, titles[i]);
    if (!clicked) { results.push([titles[i], false, 'click failed']); continue; }

    let loaded = false;
    let waited = 0;
    while (waited < 8000) {
      await sleep(500); waited += 500;
      loaded = await page.evaluate((title) => {
        const t = document.body.innerText;
        // 必须：弹窗标题与所点题目一致 + 内容已渲染（不是骨架屏）
        return t.includes(title) && t.includes('难度') && t.includes('提交 flag');
      }, titles[i]);
      if (loaded) break;
    }
    // 卡住时抓一下还没完成的请求
    let stuck = '';
    if (!loaded) {
      const now = Date.now();
      stuck = [...pendingMap.entries()]
        .filter(([, t0]) => now - t0 > 3000)
        .map(([r, t0]) => `${now - t0}ms ${r.method()} ${r.url().replace(BASE, '')}`)
        .slice(0, 4).join(' ; ');
      await page.screenshot({ path: path.join(OUT, `stuck-${titles[i].slice(0, 3)}.png`) });
    }
    results.push([titles[i], loaded, loaded ? `${waited}ms` : `超时 ${waited}ms ${stuck}`]);
    console.log(`  ${loaded ? '✓' : '✗'} ${titles[i]}  ${results[results.length - 1][2]}`);
  }

  const failed = results.filter((r) => !r[1]);
  console.log('\n=== 汇总 ===');
  console.log(`通过 ${results.length - failed.length}/${results.length}`);
  if (bad.length) console.log('4xx/5xx:\n' + [...new Set(bad)].slice(0, 10).join('\n'));

  // 收尾截图（第一道失败的题）
  if (failed.length) {
    const idx = results.findIndex((r) => !r[1]);
    await page.keyboard.press('Escape').catch(() => {});
    await sleep(300);
    await page.evaluate((title) => {
      const all = [...document.querySelectorAll('div,button,a')]
        .filter((e) => /^l\d\d ·/.test((e.innerText || '').trim()))
        .filter((e) => (e.innerText || '').trim().length < 120);
      const el = all.find((e) => (e.innerText || '').trim().split('\n')[0] === title);
      if (el) el.click();
    }, titles[idx]);
    await sleep(4000);
    await page.screenshot({ path: path.join(OUT, 'stuck-dialog.png') });
  }
  await browser.close();
  process.exit(failed.length ? 1 : 0);
})().catch((e) => { console.error('FATAL', e.message); process.exit(1); });
