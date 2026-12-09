// CDP-репро для подсказок в текстовом режиме маршрутизации.
// Запускает реальный frontend/index.html в headless Edge с заглушкой window.go.
const CDP = 'http://127.0.0.1:9333';

const stub = `(() => {
  const rules = [{rule:'ruleset:geosite-youtube', policy:'proxy', enable:true}];
  const app = {
    GetConfig: async () => ({}),
    GetVersion: async () => '0.3.8',
    GetTheme: async () => 'dark',
    GetProfiles: async () => [],
    GetActiveProfile: async () => '',
    GetRulesets: async () => rules,
    GetRulesetStatus: async () => ({loaded:true, last_update: Date.now()}),
    GetRulesetGroups: async () => ({geosite:['geosite-youtube','geosite-category-ru'], geoip:['geoip-private']}),
    RulesetsToText: async (rs) => (rs || []).map(r => r.rule + ' = ' + r.policy).join('\\n'),
    RulesetsFromText: async () => ({rules: [], error: ''}),
    SocksStatus: async () => false,
    GetClientExeExists: async () => true,
    SystemProxySupported: async () => true,
    GpuSupported: async () => true,
    VkAuthStatus: async () => ({}),
  };
  window.go = { main: { App: new Proxy(app, { get: (t, k) => (k in t ? t[k] : async () => ({})) }) } };
  window.runtime = { EventsOn: () => {}, EventsOff: () => {}, EventsEmit: () => {}, WindowSetTitle: () => {}, BrowserOpenURL: () => {} };
})();`;

const sleep = (ms) => new Promise(r => setTimeout(r, ms));

async function getTarget() {
  for (let i = 0; i < 50; i++) {
    try {
      const list = await (await fetch(CDP + '/json/list')).json();
      const page = list.find(t => t.type === 'page');
      if (page) return page;
    } catch (e) { /* Edge поднимается */ }
    await sleep(200);
  }
  throw new Error('CDP target not found');
}

async function main() {
  const page = await getTarget();
  const ws = new WebSocket(page.webSocketDebuggerUrl);
  const pending = new Map();
  let nextId = 1;
  ws.onmessage = (ev) => {
    const msg = JSON.parse(ev.data);
    if (msg.id && pending.has(msg.id)) {
      const { resolve, reject } = pending.get(msg.id);
      pending.delete(msg.id);
      msg.error ? reject(new Error(JSON.stringify(msg.error))) : resolve(msg.result);
    }
  };
  await new Promise((resolve, reject) => { ws.onopen = resolve; ws.onerror = reject; });
  const send = (method, params = {}) => new Promise((resolve, reject) => {
    const id = nextId++;
    pending.set(id, { resolve, reject });
    ws.send(JSON.stringify({ id, method, params }));
  });
  const evaluate = async (expression) => {
    const r = await send('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true });
    if (r.exceptionDetails) throw new Error(expression + ' -> ' + (r.exceptionDetails.text || 'exception'));
    return r.result.value;
  };

  await send('Page.enable');
  await send('Page.addScriptToEvaluateOnNewDocument', { source: stub });
  await send('Page.navigate', { url: 'file:///D:/Git/wdtt-windows/frontend/index.html' });

  for (let i = 0; i < 100; i++) {
    const ready = await evaluate("typeof toggleRoutingTextMode === 'function' && !!document.getElementById('btn-rules-text')").catch(() => false);
    if (ready) break;
    await sleep(100);
  }
  await sleep(300);

  // Открыть вкладку маршрутизации и текстовый режим.
  await evaluate("document.querySelector('[data-tab=\"routing\"]').click()");
  await sleep(500);
  await evaluate("document.getElementById('btn-rules-text').click()");
  await sleep(500);

  const setup = async (value, caretPos) => {
    await evaluate(`(() => {
      const ta = document.getElementById('rr-text');
      ta.value = ${JSON.stringify(value)};
      ta.focus();
      const p = ${caretPos === undefined ? 'ta.value.length' : caretPos};
      ta.setSelectionRange(p, p);
      ta.dispatchEvent(new Event('input', { bubbles: true }));
    })()`);
    await sleep(200);
  };

  const state = async () => evaluate(`(() => {
    const ta = document.getElementById('rr-text');
    const box = document.getElementById('rr-text-suggest');
    return {
      value: ta.value,
      caret: ta.selectionStart,
      popup: box.style.display,
      items: [...box.querySelectorAll('.rr-suggest-item')].map(e => e.textContent.trim()),
      tokenStart: ruleTextSuggest.tokenStart,
      tokenEnd: ruleTextSuggest.tokenEnd,
    };
  })()`);

  const clickItem = async (index = 0) => {
    const rect = await evaluate(`(() => {
      const el = document.querySelectorAll('#rr-text-suggest .rr-suggest-item')[${index}];
      if (!el) return null;
      const r = el.getBoundingClientRect();
      return { x: r.left + r.width / 2, y: r.top + r.height / 2 };
    })()`);
    if (!rect) return false;
    await send('Input.dispatchMouseEvent', { type: 'mousePressed', x: rect.x, y: rect.y, button: 'left', clickCount: 1 });
    await sleep(60);
    await send('Input.dispatchMouseEvent', { type: 'mouseReleased', x: rect.x, y: rect.y, button: 'left', clickCount: 1 });
    await sleep(300);
    return true;
  };

  console.log('--- A: policy token after "= "');
  await setup('domain:x = ', undefined);
  console.log('before click:', JSON.stringify(await state()));
  await clickItem(0);
  console.log('after click :', JSON.stringify(await state()));

  console.log('--- B: partial policy "d"');
  await setup('domain:x = d', undefined);
  console.log('before click:', JSON.stringify(await state()));
  await clickItem(0);
  console.log('after click :', JSON.stringify(await state()));

  console.log('--- C: replacing existing policy, caret at end');
  await setup('domain:x = proxy', undefined);
  console.log('before click:', JSON.stringify(await state()));
  await clickItem(0);
  console.log('after click :', JSON.stringify(await state()));

  console.log('--- D: rule token after "-> "');
  await setup('ruleset:geosite-youtube -> ', undefined);
  console.log('before click:', JSON.stringify(await state()));

  console.log('--- E: caret INSIDE existing policy word ("pro|xy"), pick direct');
  await setup('domain:x = proxy', 13);
  console.log('before click:', JSON.stringify(await state()));
  await clickItem(1);
  console.log('after click :', JSON.stringify(await state()));

  console.log('--- F: caret inside a ruleset token ("geosite-yo|utube")');
  await setup('ruleset:geosite-youtube', 21);
  console.log('before click:', JSON.stringify(await state()));
  await clickItem(0);
  console.log('after click :', JSON.stringify(await state()));

  console.log('--- G: switch existing policy "direct" -> proxy, caret at end');
  await setup('domain:x = direct', undefined);
  console.log('before click:', JSON.stringify(await state()));
  await clickItem(0);
  console.log('after click :', JSON.stringify(await state()));

  ws.close();
}

main().catch(e => { console.error('REPRO ERROR:', e); process.exit(1); });
