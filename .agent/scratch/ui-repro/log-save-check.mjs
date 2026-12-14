// CDP-smoke: selected log tab is what saveLog() hands to the Go save method.
const CDP = 'http://127.0.0.1:9333';

const stub = `(() => {
  const saved = [];
  window.__savedLogs = saved;
  const app = {
    GetConfig: async () => ({}),
    GetVersion: async () => '0.3.8',
    GetTheme: async () => 'dark',
    GetProfiles: async () => [],
    GetActiveProfile: async () => '',
    GetRulesets: async () => [],
    GetRulesetStatus: async () => ({loaded:true, last_update:Date.now()}),
    GetRulesetGroups: async () => ({geosite:[], geoip:[]}),
    SocksStatus: async () => false,
    GetClientExeExists: async () => true,
    SystemProxySupported: async () => true,
    GpuSupported: async () => true,
    VkAuthStatus: async () => ({}),
    SaveFileDialog: async (content) => { saved.push(content); return true; },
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
    const ready = await evaluate("typeof saveLog === 'function' && typeof switchLogTab === 'function'").catch(() => false);
    if (ready) break;
    await sleep(100);
  }
  await sleep(300);

  await evaluate(`(() => {
    state.logEntries = [];
    state.connEntries = [];
    log('WinDTT 0.3.7 · режим подключения raw', 'info');
    log('WRAP_AUTH_TIMEOUT: DTLS timeout, пароль не подтверждён', 'warn');
    connLog('→ example.com:443 - chrome.exe - [10ms, proxy]', 'dim');
    connLog('→ vps.example.net:51820 - curl.exe - [30ms, direct]', 'dim');
  })()`);

  const tooltip = await evaluate("document.querySelector('button[onclick=\\\"saveLog()\\\"]').title");
  await evaluate("document.querySelector('.tab[data-tab=\\\"logs\\\"]').click()");
  await sleep(100);

  await evaluate("switchLogTab('conn')");
  const connSaved = await evaluate("(async () => { await saveLog(); return window.__savedLogs[window.__savedLogs.length - 1]; })()");

  await evaluate("switchLogTab('general')");
  const genSaved = await evaluate("(async () => { await saveLog(); return window.__savedLogs[window.__savedLogs.length - 1]; })()");

  const problems = [];
  if (!connSaved.includes('→ example.com:443') || !connSaved.includes('chrome.exe') || !connSaved.includes('[30ms, direct]')) {
    problems.push('connections tab content missing');
  }
  if (connSaved.includes('WRAP_AUTH_TIMEOUT')) problems.push('connections export leaked general lines');
  if (!genSaved.includes('WRAP_AUTH_TIMEOUT') || !genSaved.includes('WinDTT 0.3.7')) {
    problems.push('general tab content missing');
  }
  if (genSaved.includes('→')) problems.push('general export leaked connection lines');
  if (!/^\[\d{2}:\d{2}:\d{2}\] \[(INFO|WARN|DIM)/.test(connSaved)) {
    problems.push('connections export lost timestamp/level');
  }
  if (!/^\[\d{2}:\d{2}:\d{2}\] \[(INFO|WARN|DIM)/.test(genSaved)) {
    problems.push('general export lost timestamp/level');
  }
  if (!tooltip.includes('секреты')) problems.push('save tooltip does not mention sanitization: ' + tooltip);

  console.log('TOOLTIP:', tooltip);
  console.log('CONN EXCERPT:\n' + connSaved);
  console.log('GENERAL EXCERPT:\n' + genSaved);
  if (problems.length) {
    console.log('RESULT: FAIL — ' + problems.join('; '));
    process.exitCode = 1;
  } else {
    console.log('RESULT: PASS — selected tab exported, context intact');
  }
  ws.close();
}

main().catch(e => { console.error('SMOKE ERROR:', e); process.exit(1); });
