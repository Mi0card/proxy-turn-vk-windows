'use strict';

// ── Состояния ─────────────────────────────────────────────────────────────────────

const state = {
  tunnelRunning:  false,
  tunnelPaused:   false,
  socksRunning:   false,
  logEntries:     [],   // [{ts, msg, lv}] — общий (туннель + маршрутизация + прокси)
  connEntries:    [],   // [{ts, msg, lv}] — подключения (→ host:port)
  rulesetGroups:  { geosite: [], geoip: [] }, // [{ts, msg, lv}] — маршрутизация
  logFilter:      'all',
  activeLogTab:   'general',
  lastPingMs:      null,
  activeTab:       'connect',
  uiVisible:       true, // окно показано: при false логи копятся, DOM не трогаем
  activeWorkers:  0,
  totalWorkers:   0,
  connProfiles:   [],   // [{name, vk, srv, sec, n, listen, captcha_mode, obfs_mode}]
  activeProfile:  '',
  loadedProfile:  null, // профиль, поля которого сейчас в форме (снимок для dirty-проверки)
  endedVkHashes:  [],   // завершённые звонки, для которых предлагаем замену
};

// Потолки логов: DOM-узлы дороги в отрисовке (особенно без GPU), а массивы
// растут бесконечно при потоке фоновых соединений системного прокси.
const LOG_DOM_MAX = 2000;     // максимум строк в одном лог-боксе
const LOG_HISTORY_MAX = 5000; // максимум записей в истории (save/filter)

// pushCapped добавляет запись и обрезает историю до LOG_HISTORY_MAX.
function pushCapped(arr, entry) {
  arr.push(entry);
  if (arr.length > LOG_HISTORY_MAX) arr.splice(0, arr.length - LOG_HISTORY_MAX);
}

// ── Иконки (inline SVG для динамической разметки) ───────────────────────────

const ICO = {
  clipboard: '<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="8" y="2" width="8" height="4" rx="1"/><path d="M16 4h2a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2h2"/></svg>',
  close:   '<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M18 6 6 18M6 6l12 12"/></svg>',
  trash:   '<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3 6h18"/><path d="M8 6V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6"/></svg>',
  up:      '<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="m18 15-6-6-6 6"/></svg>',
  down:    '<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="m6 9 6 6 6-6"/></svg>',
  first:   '<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M5 3h14"/><path d="m18 13-6-6-6 6"/><path d="M12 7v14"/></svg>',
  last:    '<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M5 21h14"/><path d="m6 11 6 6 6-6"/><path d="M12 3v14"/></svg>',
  moon:    '<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z"/></svg>',
  sun:     '<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41"/></svg>',
};

// Заголовки вкладок (шапка контента)
const TAB_META = {
  connect: { title: 'Подключение',  sub: 'Туннель WireGuard или RAW over VK TURN' },
  proxy:   { title: 'Прокси',       sub: 'SOCKS5 + HTTP прокси и системный прокси' },
  routing: { title: 'Маршрутизация', sub: 'Правила распределения трафика' },
  logs:    { title: 'Логи',         sub: 'События туннеля, прокси и маршрутизации' },
  wg:      { title: 'WireGuard',    sub: 'Конфигурация WireGuard' },
  deploy:  { title: 'Deploy',       sub: 'Установка wdtt-server на VPS' },
  settings:{ title: 'Настройки',    sub: 'Поведение окна и системный трей' },
  help:    { title: 'Справка',      sub: 'Инструкции и флаги wdtt-client' },
};

// Дефолты полей берём из HTML (единственный источник правды) — иначе литералы
// в HTML и JS расходятся. Значения захватываются до загрузки конфига.
const DEFAULTS = (() => {
  const v = (id, fb) => {
    const el = document.getElementById(id);
    return el && el.value !== undefined && el.value !== '' ? el.value : fb;
  };
  return {
    workers:  v('n-workers', '9'),
    listen:   v('listen', '127.0.0.1:9000'),
    pxHost:   v('px-host', '127.0.0.1'),
    pxSocks:  v('px-port', '1080'),
    pxHttp:   v('px-http-port', '1081'),
    captcha:  v('captcha-mode', 'auto'),
    obfs:     v('obfs-mode', 'audio'),
    connMode: v('conn-mode', 'vpn'),
    vkAuth:   v('vk-auth', 'teams'),
    accountPerHash: v('account-per-hash', '8'),
    rawPort:  v('raw-port', '56003'),
    sshPort:  v('d-port', '22'),
    wgPort:   v('d-wg', '51820'),
    wdttPort: v('d-wdtt', '56000'),
    rawDeployPort: v('d-raw', '56003'),
  };
})();

function setBtnLabel(btn, text) {
  if (!btn) return;
  const label = btn.querySelector('.btn-label');
  if (label) label.textContent = text;
  else btn.textContent = text;
}

// ── Toast (баннер ошибок вне вкладки Логи) ───────────────────────────────────

function showToast(msg, lv = 'error') {
  const box = document.getElementById('toast-box');
  if (!box) return;
  const el = document.createElement('div');
  el.className = 'toast toast-' + lv;
  el.textContent = msg;
  box.appendChild(el);
  setTimeout(() => el.classList.add('toast-out'), 4000);
  setTimeout(() => el.remove(), 4400);
}

// ── Busy-состояние кнопок (индикатор длительной операции) ────────────────────

// Кнопки, при занятости которых шапка показывает «Загрузка...».
const STATUS_BADGE_BUTTONS = new Set([
  'btn-connect', 'btn-pause', 'btn-stop',
  'btn-pstart', 'btn-pstop', 'btn-deploy', 'btn-undeploy',
]);

function setBusy(btn, busy, busyText) {
  if (!btn) return;
  const label = btn.querySelector('.btn-label');
  const getTxt = () => label ? label.textContent : btn.textContent;
  const setTxt = (t) => { if (label) label.textContent = t; else btn.textContent = t; };
  if (busy) {
    if (!btn.dataset.label) btn.dataset.label = getTxt();
    setTxt(busyText || '…');
    btn.disabled = true;
    btn.classList.add('is-busy');
  } else {
    if (btn.dataset.label) setTxt(btn.dataset.label);
    btn.disabled = false;
    btn.classList.remove('is-busy');
  }
  // Статус-бадж: «Загрузка...» на время операции, затем фактическое состояние
  // (иначе бейдж залипает после deploy/undeploy/старта прокси).
  if (STATUS_BADGE_BUTTONS.has(btn.id)) {
    if (busy) {
      const statusEl = document.getElementById('status-badge');
      if (statusEl) statusEl.innerHTML = '<span class="dot"></span> Загрузка...';
    } else {
      updateStatusBadge();
    }
  }
}

// ── Инициализация ──────────────────────────────────────────────────────────────────────

window.addEventListener('load', async () => {
  initTheme().catch(e => console.error('initTheme:', e));

  // Вкладки — не зависят от бэкенда.
  document.querySelectorAll('.tab').forEach(btn => {
    btn.addEventListener('click', () => switchTab(btn.dataset.tab));
  });

  // Подписка на события от Go — критичный минимум: регистрируем до любых
  // бэкенд-вызовов, чтобы UI ожил даже при ошибке загрузки конфига.
  window.runtime.EventsOn('log', onLog);
  window.runtime.EventsOn('tunnel:status', onTunnelStatus);
  window.runtime.EventsOn('tunnel:workers', onWorkers);
  window.runtime.EventsOn('tunnel:captcha', onCaptcha);
  window.runtime.EventsOn('tunnel:captcha:done', onCaptchaDone);
  window.runtime.EventsOn('socks:status', onSocksStatus);
  window.runtime.EventsOn('socks:stats', onSocksStats);
  window.runtime.EventsOn('socks:log', onSocksLog);
  window.runtime.EventsOn('tunnel:stats', onTunnelStats);
  window.runtime.EventsOn('tunnel:ping',  onTunnelPing);
  window.runtime.EventsOn('deploy:log', onDeployLog);
  window.runtime.EventsOn('tunnel:wgconfig', onWgConfig);
  window.runtime.EventsOn('vk:anon-disabled', onVkAnonDisabled);
  window.runtime.EventsOn('vk:ended', onVkEnded);
  window.runtime.EventsOn('sysproxy:status', onSysProxyStatus);
  window.runtime.EventsOn('ruleset:progress', onRulesetProgress);
  window.runtime.EventsOn('window:visibility', onWindowVisibility);

  // Режим входа по умолчанию (VK Teams) должен применяться и без конфига.
  updateVkModeControls();

  // Каждый бэкенд-вызов изолирован: сбой одного не обрывает инициализацию.
  try {
    const sysProxySupported = await window.go.main.App.SystemProxySupported();
    if (!sysProxySupported) {
      const row = document.getElementById('sysproxy-row');
      if (row) row.style.display = 'none';
    }
  } catch (e) { console.error('SystemProxySupported:', e); }

  try {
    const gpuSupported = await window.go.main.App.GpuSupported();
    if (!gpuSupported) {
      const card = document.getElementById('gpu-card');
      if (card) card.style.display = 'none';
    }
  } catch (e) { console.error('GpuSupported:', e); }

  // Загружаем конфиг и заполняем поля
  try {
    const cfg = await window.go.main.App.GetConfig();
    loadConfig(cfg);
  } catch (e) {
    console.error('GetConfig:', e);
    log('Не удалось загрузить конфигурацию: ' + e, 'error');
  }

  // Инициализируем профили подключения
  try {
    await initProfiles();
  } catch (e) { console.error('initProfiles:', e); }

  refreshVkStatus();
  updateVkGenControls();
  updateWorkersHint();

  // Восстанавливаем состояние кнопок прокси (если прокси уже запущен).
  try {
    const socksOn = await window.go.main.App.SocksStatus();
    if (socksOn) onSocksStatus(true);
  } catch (e) { /* SocksStatus недоступен — оставляем дефолт */ }

  // Статус бинарника — показываем только предупреждение, если он не найден.
  try {
    const exeExists = await window.go.main.App.GetClientExeExists();
    const binEl = document.getElementById('bin-status');
    if (!exeExists) {
      binEl.textContent = '⚠  wdtt-client.exe не найден';
      binEl.className = 'bin-status err';
    } else {
      binEl.textContent = '';
      binEl.className = 'bin-status';
    }
  } catch (e) { console.error('GetClientExeExists:', e); }

  // Справка
  try {
    const ver = await window.go.main.App.GetVersion();
    document.getElementById('help-text').textContent = helpText(ver);
    const sv = document.getElementById('sidebar-version');
    if (sv) sv.textContent = 'v' + ver;
    log('WinDTT v' + ver + ' запущен', 'success');
  } catch (e) { console.error('GetVersion:', e); }
  
  // Добавляем события для поля ввода правил
  const input = document.getElementById('rr-new');
  if (input) {
    input.addEventListener('input', onRuleInput);
    input.addEventListener('focus', openRuleSuggest);
    input.addEventListener('keydown', handleRuleSuggestKeydown);
    
    // Закрываем дропдаун при потере фокуса
    input.addEventListener('blur', function() {
      // Небольшая задержка чтобы позволить клику на элемент дропдауна сработать
      setTimeout(closeRuleSuggest, 150);
    });
    
    // Закрываем дропдаун при клике вне его
    document.addEventListener('mousedown', function(e) {
      const suggestBox = document.getElementById('rr-suggest');
      const input = document.getElementById('rr-new');
      
      if (suggestBox && input && 
          !suggestBox.contains(e.target) && 
          !input.contains(e.target)) {
        closeRuleSuggest();
      }
    });
  }

  // Текстовая правка правил: те же подсказки, но в textarea
  const rulesText = document.getElementById('rr-text');
  if (rulesText) {
    rulesText.addEventListener('input', onRoutingTextInput);
    rulesText.addEventListener('focus', onRoutingTextCaretMove);
    rulesText.addEventListener('click', onRoutingTextCaretMove);
    rulesText.addEventListener('keyup', onRoutingTextCaretKeyup);
    rulesText.addEventListener('keydown', handleRoutingTextSuggestKeydown);
    rulesText.addEventListener('scroll', updateRoutingTextSuggestPosition);
    // Задержка, чтобы клик по пункту подсказки успел сработать.
    rulesText.addEventListener('blur', function() {
      setTimeout(closeRoutingTextSuggest, 150);
    });
  }
  const rulesTextSuggest = document.getElementById('rr-text-suggest');
  if (rulesTextSuggest) {
    // Клик по подсказке не должен уводить фокус из textarea: иначе blur-таймер
    // спрячет попап раньше click и вставка не сработает.
    rulesTextSuggest.addEventListener('mousedown', function(e) {
      if (e.target.closest('.rr-suggest-item')) e.preventDefault();
    });
  }

  // «Скачивать правила через туннель» — сохраняем сразу при изменении.
  const rvt = document.getElementById('rr-via-tunnel');
  if (rvt) rvt.addEventListener('change', saveConfig);
});

// ── Вкладки ──────────────────────────────────────────────────────────────────────

function switchTab(name) {
  state.activeTab = name;
  document.querySelectorAll('.tab').forEach(b => b.classList.remove('active'));
  document.querySelectorAll('.tab-panel').forEach(p => { p.classList.remove('active'); p.classList.add('hidden'); });
  document.querySelector(`[data-tab="${name}"]`).classList.add('active');
  const panel = document.getElementById('tab-' + name);
  panel.classList.remove('hidden');
  panel.classList.add('active');

  // Обновляем заголовок и подзаголовок в шапке
  const meta = TAB_META[name] || { title: name, sub: '' };
  const hTitle = document.getElementById('header-title');
  const hSub = document.getElementById('header-subtitle');
  if (hTitle) hTitle.textContent = meta.title;
  if (hSub) hSub.textContent = meta.sub;

  // При переходе на логи — прокручиваем в конец
  if (name === 'logs') {
    const box = state.activeLogTab === 'conn'
      ? document.getElementById('conn-log-box')
      : document.getElementById('general-log-box');
    if (box) box.scrollTop = box.scrollHeight;
  }
  // При открытии роутинга — загружаем правила
  if (name === 'routing' && !state.routingLoaded) {
    state.routingLoaded = true;
    loadRoutingTab();
  }
}

// Свернуть / развернуть сайдбар
function toggleSidebar() {
  document.body.classList.toggle('sidebar-collapsed');
}

// ── Конфиг ────────────────────────────────────────────────────────────────────

function loadConfig(cfg) {
  // Устанавливаем только непустые значения — не затираем HTML-дефолты
  if (cfg.vk)       setVkHashes(cfg.vk);
  if (cfg.srv)      setVal('srv',        cfg.srv);
  if (cfg.sec)      setVal('sec',        cfg.sec);
  if (cfg.n)        setVal('n-workers',  cfg.n);
  if (cfg.listen)   setVal('listen',     cfg.listen);
  if (cfg.px_host)  setVal('px-host',    cfg.px_host);
  if (cfg.px_socks_port) setVal('px-port', cfg.px_socks_port);
  if (cfg.px_http_port) setVal('px-http-port', cfg.px_http_port);
  if (cfg.px_user)  setVal('px-user',    cfg.px_user);
  if (cfg.px_pass)  setVal('px-pass',    cfg.px_pass);

  const cm = document.getElementById('captcha-mode');
  if (cfg.captcha_mode) {
    for (let o of cm.options) if (o.value === cfg.captcha_mode) o.selected = true;
  }

  const om = document.getElementById('obfs-mode');
  if (cfg.obfs_mode && om) {
    for (let o of om.options) if (o.value === cfg.obfs_mode) o.selected = true;
  }
  const cmode = document.getElementById('conn-mode');
  if (cfg.conn_mode && cmode) {
    for (let o of cmode.options) if (o.value === cfg.conn_mode) o.selected = true;
  }
  const va = document.getElementById('vk-auth');
  if (va) {
    // Отсутствие vk_teams в старом конфиге = VK Teams (как в upstream).
    va.value = cfg.vk_teams !== false
      ? 'teams'
      : (cfg.vk_auth === 'anonymous' ? 'anonymous' : 'account');
  }
  if (cfg.raw_port) setVal('raw-port', cfg.raw_port);
  if (cfg.account_per_hash) setVal('account-per-hash', cfg.account_per_hash);

  const rvt = document.getElementById('rr-via-tunnel');
  if (rvt && cfg.rules_via_tunnel !== undefined) rvt.checked = !!cfg.rules_via_tunnel;

  const rdp = document.getElementById('rr-default-policy');
  if (rdp) rdp.value = cfg.routing_default || 'proxy';

  if (cfg.dns) setVal('rr-dns', cfg.dns);

  // px_use_auth: undefined → оставляем HTML-дефолт (checked)
  if (cfg.px_use_auth !== undefined) {
    document.getElementById('px-use-auth').checked = cfg.px_use_auth !== false;
  }
  const mtr = document.getElementById('minimize-tray');
  if (mtr && cfg.tray_on_exit !== undefined) mtr.checked = !!cfg.tray_on_exit;
  const mtm = document.getElementById('minimize-tray-on-min');
  if (mtm && cfg.tray_on_minimize !== undefined) mtm.checked = !!cfg.tray_on_minimize;
  // Автовосстановление: undefined → включаем (поведение по умолчанию — включено).
  const arw = document.getElementById('auto-restore-wake');
  if (arw) arw.checked = cfg.auto_restore_on_wake !== false;
  const arn = document.getElementById('auto-restore-net');
  if (arn) arn.checked = cfg.auto_restore_on_net_change !== false;
  // GPU: undefined/null → включено (совпадает с дефолтом в main.go).
  const gpu = document.getElementById('gpu-accel');
  if (gpu) gpu.checked = cfg.disable_gpu !== true;
  toggleAuth();
  updateVkModeControls();
}

function getAuthMode() {
  return document.getElementById('vk-auth')?.value || DEFAULTS.vkAuth;
}

// Та же нормализация, что normalizeTeamsWorkers в app.go: 9..54, кратно 9.
function teamsWorkersValue(raw) {
  let n = parseInt(raw, 10);
  if (!Number.isFinite(n) || n < 9) n = 9;
  if (n > 54) n = 54;
  return n - (n % 9);
}

function collectConfig() {
  const authMode = getAuthMode();
  return {
    vk:           getVkHashes(),
    srv:          getVal('srv'),
    sec:          getVal('sec'),
    n:            getVal('n-workers') || DEFAULTS.workers,
    listen:       getVal('listen') || DEFAULTS.listen,
    captcha_mode: document.getElementById('captcha-mode').value,
    obfs_mode:    document.getElementById('obfs-mode')?.value || DEFAULTS.obfs,
    conn_mode:    document.getElementById('conn-mode')?.value || DEFAULTS.connMode,
    raw_port:     getVal('raw-port') || DEFAULTS.rawPort,
    vk_auth:      authMode === 'teams' ? 'account' : authMode,
    vk_teams:     authMode === 'teams',
    account_per_hash: getVal('account-per-hash') || DEFAULTS.accountPerHash,
    device_id:    '',   // заполнится на Go-стороне
    px_host:      getVal('px-host') || DEFAULTS.pxHost,
    px_socks_port: getVal('px-port') || DEFAULTS.pxSocks,
    px_http_port: getVal('px-http-port') || DEFAULTS.pxHttp,
    px_use_auth:  document.getElementById('px-use-auth').checked,
    px_user:      getVal('px-user'),
    px_pass:      getVal('px-pass'),
    rules_via_tunnel: document.getElementById('rr-via-tunnel').checked,
    routing_default:  document.getElementById('rr-default-policy')?.value || 'proxy',
    dns:             getVal('rr-dns') || '',
    tray_on_exit: document.getElementById('minimize-tray')?.checked || false,
    tray_on_minimize: document.getElementById('minimize-tray-on-min')?.checked || false,
    auto_restore_on_wake: document.getElementById('auto-restore-wake')?.checked || false,
    auto_restore_on_net_change: document.getElementById('auto-restore-net')?.checked || false,
    disable_gpu: !(document.getElementById('gpu-accel')?.checked ?? true),
    theme:        document.body.classList.contains('light') ? 'light' : 'dark',
  };
}

async function saveConfig() {
  const cfg = collectConfig();
  await window.go.main.App.SaveConfig(cfg);
}

// GPU-ускорение WebView2 фиксируется при создании окна — применяется после перезапуска.
function onGpuToggle() {
  saveConfig();
  showToast('Настройка GPU применится после перезапуска приложения', 'warn');
}

// ── Профили подключения ───────────────────────────────────────────────────────

function collectProfile() {
  const setSel = (id, fallback) => {
    const el = document.getElementById(id);
    return el ? el.value : fallback;
  };
  return {
    name: '',
    vk:           getVkHashes(),
    srv:          getVal('srv'),
    sec:          getVal('sec'),
    n:            getVal('n-workers') || DEFAULTS.workers,
    listen:       getVal('listen') || DEFAULTS.listen,
    captcha_mode: setSel('captcha-mode', DEFAULTS.captcha),
    obfs_mode:    setSel('obfs-mode', DEFAULTS.obfs),
    conn_mode:    setSel('conn-mode', DEFAULTS.connMode),
  };
}

// Применяет профиль к форме (поля подключения).
function applyProfile(p) {
  if (!p) return;
  setVkHashes(p.vk);
  const direct = (id, v) => { const el = document.getElementById(id); if (el) el.value = v || ''; };
  direct('srv', p.srv);
  direct('sec', p.sec);
  direct('n-workers', p.n);
  direct('listen', p.listen);
  const setOpt = (id, v) => {
    const el = document.getElementById(id);
    if (!el) return;
    el.value = v || '';
  };
  setOpt('captcha-mode', p.captcha_mode);
  setOpt('obfs-mode', p.obfs_mode);
  setOpt('conn-mode', p.conn_mode || DEFAULTS.connMode);
  updateVkModeControls();
}

// Сбрасывает поля подключения к пустым значениям.
function clearForm() {
  setVkHashes('');
  const direct = (id) => { const el = document.getElementById(id); if (el) el.value = ''; };
  direct('srv'); direct('sec'); direct('n-workers'); direct('listen');
  direct('captcha-mode'); direct('obfs-mode'); direct('conn-mode');
}

// Снимок текущей формы в виде «профиля» (без имени) для dirty-проверки.
function formSnapshot() {
  const p = collectProfile();
  delete p.name;
  return p;
}

function profilesEqual(a, b) {
  if (!a || !b) return false;
  return ['vk','srv','sec','n','listen','captcha_mode','obfs_mode','conn_mode']
    .every(k => (a[k] || '') === (b[k] || ''));
}

// Есть ли несохранённые изменения относительно загруженного профиля?
function isProfileDirty() {
  return state.loadedProfile && !profilesEqual(formSnapshot(), state.loadedProfile);
}

function setLoadedProfile(p) {
  state.loadedProfile = p ? Object.assign({}, p) : null;
}

async function initProfiles() {
  const sel = document.getElementById('conn-profile');
  if (sel) {
    sel.addEventListener('change', onProfileChange);
  }
  document.getElementById('btn-prof-save').addEventListener('click', saveProfileFromForm);
  document.getElementById('btn-prof-add').addEventListener('click', addProfile);
  document.getElementById('btn-prof-rename').addEventListener('click', renameProfile);
  document.getElementById('btn-prof-del').addEventListener('click', deleteProfile);
  document.getElementById('profile-modal-ok').addEventListener('click', confirmProfileModal);
  document.getElementById('profile-modal-input').addEventListener('keydown', e => {
    if (e.key === 'Enter') { e.preventDefault(); confirmProfileModal(); }
    else if (e.key === 'Escape') { e.preventDefault(); closeProfileModal(); }
  });

  await refreshProfiles();
}

// Перечитывает профили из бэкенда, перерисовывает список и загружает активный
// профиль в форму. Отдельно от initProfiles, чтобы вызывать после импорта
// конфига без повторной регистрации обработчиков (иначе listeners дублируются).
async function refreshProfiles() {
  const profiles = await window.go.main.App.GetProfiles();
  const active = await window.go.main.App.GetActiveProfile();
  state.connProfiles = profiles || [];
  state.activeProfile = active || '';
  renderProfiles();

  // Автозагрузка активного профиля (чтобы «Подключить» сразу использовал его).
  const ap = state.connProfiles.find(p => p.name === state.activeProfile);
  if (ap) {
    applyProfile(ap);
    setLoadedProfile(ap);
  } else {
    setLoadedProfile(null);
  }
}

function renderProfiles() {
  const sel = document.getElementById('conn-profile');
  if (!sel) return;
  sel.innerHTML = '';
  if (state.connProfiles.length === 0) {
    const o = document.createElement('option');
    o.value = '';
    o.textContent = 'Профиль не выбран';
    sel.appendChild(o);
  } else {
    state.connProfiles.forEach(p => {
      const o = document.createElement('option');
      o.value = p.name;
      o.textContent = p.name;
      sel.appendChild(o);
    });
  }
  if (state.connProfiles.length) {
    sel.value = state.activeProfile && state.connProfiles.some(p => p.name === state.activeProfile)
      ? state.activeProfile
      : state.connProfiles[0].name;
  } else {
    sel.value = '';
  }
}

async function confirmDiscard() {
  if (!isProfileDirty()) return true;
  return window.go.main.App.ConfirmDialog(
    'Профиль изменён',
    'В форме есть несохранённые изменения. Продолжить без сохранения?'
  );
}

async function onProfileChange() {
  const sel = document.getElementById('conn-profile');
  const name = sel.value;
  if (name && name !== (state.loadedProfile && state.loadedProfile.name)) {
    if (!(await confirmDiscard())) {
      sel.value = state.loadedProfile ? state.loadedProfile.name : '';
      return;
    }
  }
  const p = state.connProfiles.find(x => x.name === name) || null;
  applyProfile(p);
  setLoadedProfile(p);
  if (name) {
    state.activeProfile = name;
    await window.go.main.App.SetActiveProfile(name);
  }
}

async function saveProfileFromForm() {
  const sel = document.getElementById('conn-profile');
  const name = sel.value;
  if (!name) {
    showToast('Сначала выберите или добавьте профиль', 'warn');
    return;
  }
  const p = collectProfile();
  p.name = name;
  await window.go.main.App.SaveProfile(p);
  state.activeProfile = name;
  await window.go.main.App.SetActiveProfile(name);
  const existing = state.connProfiles.find(x => x.name === name);
  if (existing) Object.assign(existing, p);
  else state.connProfiles.push(p);
  setLoadedProfile(p);
  showToast('Профиль сохранён', 'success');
  await saveConfig();
}

async function addProfile() {
  const sel = document.getElementById('conn-profile');
  const currentName = sel.value;
  if (currentName && !(await confirmDiscard())) return;
  state.modalMode = 'add';
  document.getElementById('profile-modal-title').textContent = 'Название нового профиля';
  document.getElementById('profile-modal-input').value = '';
  openProfileModal();
}

async function renameProfile() {
  const sel = document.getElementById('conn-profile');
  const name = sel.value;
  if (!name) { showToast('Сначала выберите профиль', 'warn'); return; }
  if (!(await confirmDiscard())) return;
  state.modalMode = 'rename';
  state.renameFrom = name;
  document.getElementById('profile-modal-title').textContent = 'Переименовать профиль';
  document.getElementById('profile-modal-input').value = name;
  openProfileModal();
}

async function deleteProfile() {
  const sel = document.getElementById('conn-profile');
  const name = sel.value;
  if (!name) { showToast('Сначала выберите профиль', 'warn'); return; }
  const ok = await window.go.main.App.ConfirmDialog('Удалить профиль', `Удалить профиль «${name}»?`);
  if (!ok) return;
  await window.go.main.App.DeleteProfile(name);
  state.connProfiles = state.connProfiles.filter(p => p.name !== name);
  if (state.activeProfile === name) state.activeProfile = '';
  state.loadedProfile = null;
  renderProfiles();
  // Автовыбор следующего профиля (или сброс формы, если профилей не осталось).
  const dsel = document.getElementById('conn-profile');
  const nextName = dsel.value;
  if (nextName) {
    const next = state.connProfiles.find(x => x.name === nextName) || null;
    applyProfile(next);
    setLoadedProfile(next);
    state.activeProfile = nextName;
  } else {
    clearForm();
  }
  await window.go.main.App.SetActiveProfile(state.activeProfile);
  await saveConfig();
  showToast('Профиль удалён', 'success');
}

function openProfileModal() {
  document.getElementById('profile-modal').style.display = 'flex';
  const inp = document.getElementById('profile-modal-input');
  inp.focus();
  inp.select();
}

function closeProfileModal() {
  document.getElementById('profile-modal').style.display = 'none';
}

async function confirmProfileModal() {
  const inp = document.getElementById('profile-modal-input');
  const name = inp.value.trim();
  closeProfileModal();
  if (!name) { showToast('Введите имя профиля', 'warn'); return; }

  if (state.modalMode === 'add') {
    if (state.connProfiles.some(p => p.name === name)) {
      showToast('Профиль с таким именем уже существует', 'error');
      return;
    }
    const p = { name, vk: '', srv: '', sec: '', n: DEFAULTS.workers, listen: DEFAULTS.listen, captcha_mode: DEFAULTS.captcha, obfs_mode: DEFAULTS.obfs, conn_mode: DEFAULTS.connMode };
    await window.go.main.App.SaveProfile(p);
    state.connProfiles.push(p);
    state.activeProfile = name;
    await window.go.main.App.SetActiveProfile(name);
    applyProfile(p);
    setLoadedProfile(p);
    renderProfiles();
    // Фокус на первый хеш, чтобы сразу начать ввод.
    const firstHash = document.querySelector('.vk-hash');
    if (firstHash) firstHash.focus();
    showToast('Профиль добавлен', 'success');
  } else if (state.modalMode === 'rename') {
    const oldName = state.renameFrom;
    if (name === oldName) return;
    if (state.connProfiles.some(p => p.name === name)) {
      showToast('Профиль с таким именем уже существует', 'error');
      return;
    }
    await window.go.main.App.RenameProfile(oldName, name);
    const p = state.connProfiles.find(x => x.name === oldName);
    if (p) {
      p.name = name;
      if (state.activeProfile === oldName) state.activeProfile = name;
      if (state.loadedProfile && state.loadedProfile.name === oldName) state.loadedProfile.name = name;
    }
    renderProfiles();
    showToast('Профиль переименован', 'success');
  }
  await saveConfig();
}

// ── Парсим wdtt:// / qwdtt:// ──────────────────────────────────────────────────

async function parseWdtt() {
  const link = (getVal('wlink') || '').trim();
  if (!link) return;
  if (/^qwdtt:(?:\/\/)?config/i.test(link)) {
    await importQwdtt(link);
    return;
  }
  const r = await window.go.main.App.ParseWdtt(link);
  if (r.ok) {
    setVal('srv', r.server);
    setVkHashes(r.hash);
    setVal('sec', r.secret);
    log('wdtt:// → ' + r.server, 'success');
  } else {
    log('Неверный формат wdtt://', 'error');
  }
}

// Импорт быстрой ссылки qWDTT (полный профиль, как в Android-апстриме):
// сохраняем/активируем профиль и заполняем им форму подключения.
async function importQwdtt(link) {
  const r = await window.go.main.App.ParseQwdtt(link);
  if (!r.ok) {
    log('Неверный формат qwdtt://', 'error');
    showToast('Неверный формат qwdtt://');
    return;
  }
  let name = r.name || 'QR Профиль';
  const base = name;
  for (let i = 2; state.connProfiles.some(p => p.name === name); i++) name = base + ' (' + i + ')';
  const p = {
    name,
    vk: r.hashes,
    srv: r.peer,
    sec: r.secret,
    n: r.workers,
    listen: r.listen,
    captcha_mode: 'auto',
    obfs_mode: 'audio',
    conn_mode: DEFAULTS.connMode,
  };
  await window.go.main.App.SaveProfile(p);
  await window.go.main.App.SetActiveProfile(name);
  const idx = state.connProfiles.findIndex(x => x.name === name);
  if (idx >= 0) state.connProfiles[idx] = p;
  else state.connProfiles.push(p);
  state.activeProfile = name;
  applyProfile(p);
  setLoadedProfile(p);
  renderProfiles();
  await saveConfig();
  log('qwdtt:// → профиль «' + name + '» (' + r.peer + ')', 'success');
  showToast('Профиль «' + name + '» импортирован');
}

// ── Туннель ────────────────────────────────────────────────────────────────────

async function connect() {
  const vk  = getVkHashes();
  const srv = getVal('srv').trim();
  const sec = getVal('sec').trim();
  const vkAuth   = getAuthMode();
  const isTeams  = vkAuth === 'teams';
  const nRaw = getVal('n-workers').trim() || DEFAULTS.workers;
  const n   = isTeams ? String(teamsWorkersValue(nRaw)) : nRaw;
  const lst = getVal('listen').trim()    || DEFAULTS.listen;
  const cm  = document.getElementById('captcha-mode').value;
  const om  = document.getElementById('obfs-mode')?.value || DEFAULTS.obfs;
  const connMode = document.getElementById('conn-mode')?.value || DEFAULTS.connMode;
  const rawPort  = getVal('raw-port') || DEFAULTS.rawPort;
  const perHash  = getVal('account-per-hash') || DEFAULTS.accountPerHash;

  if (!isTeams && !vk) { log('Введите VK хеш!', 'error'); return; }
  if (!srv) { log('Введите адрес VPS!', 'error'); return; }
  if (!sec) { log('Введите Secret!',    'error'); return; }

  // Нормализуем хеши: убираем URL-префиксы если есть.
  // VK Teams создаёт звонок сам — ссылки не нужны.
  const hash = isTeams ? '' : vk.split(',').map(h => {
    h = h.trim();
    return h.includes('/') ? h.split('/').pop() : h;
  }).filter(Boolean).join(',');

  const btn = document.getElementById('btn-connect');
  setBusy(btn, true, '…  Подключение');
  try {
    // device_id генерируется на Go стороне при первом запуске
    const cfg = await window.go.main.App.GetConfig();
    const deviceID = cfg.device_id || '';

    log('Подключение → ' + srv, 'info');
    if (vkAuth === 'account') {
      const vkErr = await window.go.main.App.VkEnsureLogin();
      if (vkErr) {
        log('VK: ' + vkErr, 'error');
        showToast('Вход в VK не выполнен: ' + vkErr);
        btn.disabled = false;
        return;
      }
      refreshVkStatus();
    }
    if (isTeams) {
      log(`VK Teams: ${n} потоков (${n / 9} × 9), вход и ссылки не нужны — звонок создаётся автоматически.`, 'info');
    }

    log('Подключение → ' + srv + ' (' + (connMode === 'raw' ? 'RAW' : 'WireGuard') + ')', 'info');
    if (connMode === 'raw') {
      log('RAW: сервер должен быть развёрнут с -listen-raw (порт ' + rawPort + ').', 'info');
    }
    const err = await window.go.main.App.TunnelStart(hash, srv, sec, n, lst, cm, deviceID, om,
      connMode, rawPort, isTeams ? 'teams' : vkAuth, perHash);
    if (err) {
      log('Ошибка: ' + err, 'error');
      showToast('Не удалось подключиться: ' + err);
      btn.disabled = false;
      return;
    }
    await saveConfig();
  } catch (e) {
    log('Ошибка: ' + e, 'error');
    showToast('Не удалось подключиться: ' + e);
    btn.disabled = false;
  } finally {
    setBusy(btn, false);
    // Состояние кнопки по факту запуска туннеля (setBusy(false) её переключает).
    updateTunnelUI();
  }
}

async function refreshVkStatus() {
  try {
    const s = await window.go.main.App.VkAuthStatus();
    const el = document.getElementById('vk-account-status');
    const btn = document.getElementById('btn-vk-login');
    if (el) {
      el.textContent = s.logged_in ? 'Вход выполнен' : (s.ever_logged_in ? 'Нужно обновить вход в VK' : 'Вход не выполнен');
    }
    if (btn) btn.textContent = s.ever_logged_in ? 'Войти заново' : 'Войти в VK';
  } catch (e) { console.error('VkAuthStatus:', e); }
}

async function vkLogin() {
  const btn = document.getElementById('btn-vk-login');
  setBusy(btn, true, 'Вход...');
  try {
    const err = await window.go.main.App.VkEnsureLogin();
    if (err) {
      log('VK: ' + err, 'error');
      showToast('Вход в VK не выполнен: ' + err);
      return;
    }
    log('VK: вход выполнен.', 'success');
    showToast('Вход в VK выполнен', 'success');
  } catch (e) {
    log('VK: ' + e, 'error');
  } finally {
    setBusy(btn, false);
    refreshVkStatus();
  }
}

function onVkAnonDisabled() {
  // В режимах Teams/аккаунта это событие от старого анонимного туннеля.
  if (getAuthMode() !== 'anonymous') return;
  const va = document.getElementById('vk-auth');
  if (va) va.value = 'account';
  updateVkModeControls();
  saveConfig();
  log('VK отключил анонимный вход. Войдите в аккаунт VK и подключитесь снова.', 'error');
  showToast('Нужен вход в VK: анонимный режим отключён', 'error');
  refreshVkStatus();
}

async function pauseResume() {
  const btn = document.getElementById('btn-pause');
  btn.disabled = true;
  try {
    if (state.tunnelPaused) {
      await window.go.main.App.TunnelResume();
      log('Туннель возобновлён.', 'info');
    } else {
      await window.go.main.App.TunnelPause();
      log('Туннель на паузе.', 'warn');
    }
  } catch (e) {
    log('Ошибка: ' + e, 'error');
    showToast('Не удалось переключить паузу: ' + e);
  } finally {
    btn.disabled = false; // фактическое состояние (текст/disabled) поправит updateTunnelUI()
  }
}

async function stop() {
  const btn = document.getElementById('btn-stop');
  setBusy(btn, true, '…  Остановка');
  try {
    const err = await window.go.main.App.TunnelStop();
    document.getElementById('captcha-panel').style.display = 'none';
    if (err) {
      log('Не удалось остановить туннель: ' + err, 'error');
      showToast('Не удалось остановить туннель: ' + err);
    } else {
      log('Туннель остановлен.', 'warn');
    }
  } catch (e) {
    log('Ошибка остановки: ' + e, 'error');
    showToast('Не удалось остановить туннель: ' + e);
  } finally {
    setBusy(btn, false);
    // Состояние кнопки по факту остановки туннеля (setBusy(false) её переключает).
    updateTunnelUI();
  }
}

async function sendCaptcha() {
  const token = getVal('captcha-token').trim();
  if (!token) { log('Вставьте токен капчи!', 'error'); return; }
  try {
    await window.go.main.App.TunnelSendCaptcha(token);
    setVal('captcha-token', '');
    document.getElementById('captcha-panel').style.display = 'none';
    log('Токен капчи отправлен.', 'info');
  } catch (e) {
    log('Ошибка отправки капчи: ' + e, 'error');
    showToast('Не удалось отправить токен капчи: ' + e);
  }
}

// ── События туннеля ─────────────────────────────────────────────────────────────

function onTunnelStatus(s) {
  state.tunnelRunning = s.running;
  state.tunnelPaused  = s.paused;
  updateTunnelUI();
}

function onWorkers(w) {
  state.activeWorkers = w.active;
  state.totalWorkers  = w.total;
  updateWorkersUI();
}

function onCaptcha(msg) {
  document.getElementById('captcha-panel').style.display = '';
  if (msg === 'webview') {
    log('Требуется капча — должно открыться отдельное окно VK. Реши её там; поле ниже — запасной вариант, если окно не появилось.', 'warn');
    showToast('Требуется капча — открылось отдельное окно VK', 'warn');
  } else {
    log('Требуется капча! Вставьте токен.', 'warn');
  }
}

function onCaptchaDone() {
  document.getElementById('captcha-panel').style.display = 'none';
  log('Капча обработана.', 'info');
}

function updateTunnelUI() {
  const { tunnelRunning: r, tunnelPaused: p } = state;
  const btnConnect = document.getElementById('btn-connect');
  const btnPause   = document.getElementById('btn-pause');
  const btnStop    = document.getElementById('btn-stop');

  if (r && p) {
    setBtnLabel(btnPause, 'Продолжить');
  } else if (r) {
    setBtnLabel(btnPause, 'Пауза');
  } else {
    state.activeWorkers = 0;
    updateWorkersUI();
    state.lastPingMs = null;
    const tb = document.getElementById('traffic-badge');
    if (tb) { tb.textContent = ''; tb.className = 'badge hidden'; }
    const sb2 = document.getElementById('speed-badge');
    if (sb2) { sb2.textContent = ''; sb2.className = 'badge hidden'; }
  }

  // Единственный писатель статус-баджа: updateStatusBadge знает про пинг и
  // паузу, поэтому статус-событие больше не стирает показанную задержку.
  updateStatusBadge();

  btnConnect.disabled = r;
  btnPause.disabled   = !r;
  btnStop.disabled    = !r;
}

function updateWorkersUI() {
  const el = document.getElementById('workers-badge');
  if (state.totalWorkers > 0 && state.tunnelRunning) {
    el.textContent = state.activeWorkers + '/' + state.totalWorkers + ' воркеров';
    el.className = state.activeWorkers > 0 ? 'badge connected' : 'badge paused';
  } else {
    el.className = 'badge hidden';
  }
}

// ── SOCKS5 ────────────────────────────────────────────────────────────────────

async function proxyStart() {
  const host     = getVal('px-host')      || DEFAULTS.pxHost;
  const s5port   = getVal('px-port')      || DEFAULTS.pxSocks;
  const httpPort = getVal('px-http-port') || DEFAULTS.pxHttp;
  const ua       = document.getElementById('px-use-auth').checked;
  const u        = ua ? getVal('px-user') : '';
  const pw       = ua ? getVal('px-pass') : '';

  if (s5port === httpPort) { log('SOCKS5 и HTTP порты должны быть разными!', 'error'); return; }
  if (ua && !u) { log('Введите логин!', 'error'); return; }

  const btn = document.getElementById('btn-pstart');
  setBusy(btn, true, '…  Запуск');
  try {
    const err = await window.go.main.App.ProxyStart(host, s5port, httpPort, u, pw, ua);
    if (err) {
      log('Ошибка запуска: ' + err, 'error');
      showToast('Прокси: ' + err);
      btn.disabled = false;
      return;
    }

    document.getElementById('btn-pstop').disabled = false;

    const via = state.tunnelRunning ? ' (через туннель)' : '';
    let hint = `SOCKS5: ${host}:${s5port}${via}\nHTTP:   ${host}:${httpPort}${via}`;
    if (ua) hint += `\nЛогин: ${u}`;
    const hintEl = document.getElementById('proxy-hint');
    hintEl.textContent = hint;
    hintEl.style.display = '';

    await saveConfig();
  } catch (e) {
    log('Ошибка запуска: ' + e, 'error');
    showToast('Прокси: ' + e);
    btn.disabled = false;
  } finally {
    setBusy(btn, false);
    // Состояние кнопок по факту запуска прокси (setBusy(false) их перевключает).
    const running = state.socksRunning;
    document.getElementById('btn-pstart').disabled = running;
    document.getElementById('btn-pstop').disabled  = !running;
  }
}

async function proxyStop() {
  try {
    await window.go.main.App.SocksStop();
  } catch (e) {
    log('Ошибка остановки: ' + e, 'error');
    showToast('Не удалось остановить прокси: ' + e);
  } finally {
    document.getElementById('btn-pstart').disabled = false;
    document.getElementById('btn-pstop').disabled  = true;
    document.getElementById('proxy-hint').style.display = 'none';
  }
}

// ── System Proxy UI ──────────────────────────────────────────────────────────

async function onSysProxyToggle() {
  const cb = document.getElementById('px-sysproxy');
  try {
    if (cb.checked) {
      const sErr = await window.go.main.App.SystemProxyEnable();
      if (sErr) {
        log('System proxy: ' + sErr, 'error');
        showToast('Системный прокси: ' + sErr);
        cb.checked = false;
      }
    } else {
      await window.go.main.App.SystemProxyDisable();
    }
  } catch (e) {
    log('System proxy: ' + e, 'error');
    showToast('Системный прокси: ' + e);
    cb.checked = false;
  }
}

function onSysProxyStatus(on) {
  const banner = document.getElementById('sysproxy-banner');
  if (banner) banner.style.display = on ? '' : 'none';
  // Синхронизируем чекбокс с Go-состоянием (напр. при выходе из приложения)
  const cb = document.getElementById('px-sysproxy');
  if (cb) cb.checked = on;
}

// Отдельный лог для подключений прокси (→ host:port)
function connLog(msg, lv = 'info') {
  const ts = new Date().toLocaleTimeString('ru', {hour12: false});
  const entry = {ts, msg, lv};
  pushCapped(state.connEntries, entry);
  // Вкладка может быть неактивна — DOM всё равно актуален. А скрытое окно
  // (трей) DOM не трогает: историю отрисуем одной пачкой при показе.
  if (state.uiVisible) appendConnLine(entry);
}

function appendConnLine({ts, msg, lv}) {
  const box = document.getElementById('conn-log-box');
  const stick = appendLogEntryTo(box, ts, lv, msg);
  if (box && stick && state.activeTab === 'logs' && state.activeLogTab === 'conn') {
    box.scrollTop = box.scrollHeight;
  }
}

function onTunnelStats(s) {
  const trafficEl = document.getElementById('traffic-badge');
  const speedEl   = document.getElementById('speed-badge');
  if (!trafficEl || !speedEl) return;
  const mb  = s.trafficMB || 0;
  const kbs = s.speedKBs  || 0;
  const traffic = mb >= 1024
    ? (mb / 1024).toFixed(2) + ' ГБ'
    : mb.toFixed(2) + ' МБ';
  const speed = kbs >= 1024
    ? (kbs / 1024).toFixed(1) + ' МБ/с'
    : kbs.toFixed(0) + ' КБ/с';
  trafficEl.textContent = 'трафик ' + traffic;
  trafficEl.className = 'badge connected';
  speedEl.textContent = 'скорость ' + speed;
  speedEl.className = 'badge connected';
}

function onSocksStatus(running) {
  state.socksRunning = running;
  const el = document.getElementById('proxy-status-label');
  const sb = document.getElementById('socks-badge');
  const btnStart = document.getElementById('btn-pstart');
  const btnStop  = document.getElementById('btn-pstop');
  if (running) {
    el.textContent = '● Локальный прокси включен';
    el.className = 'proxy-status connected';
    sb.innerHTML = '<span class="dot"></span> Локальный прокси';
    sb.className = 'badge connected';
    if (btnStart) btnStart.disabled = true;
    if (btnStop)  btnStop.disabled  = false;
  } else {
    el.textContent = '● Локальный прокси выключен';
    el.className = 'proxy-status disconnected';
    sb.className = 'badge hidden';
    if (btnStart) btnStart.disabled = false;
    if (btnStop)  btnStop.disabled  = true;
  }
}

function onTunnelPing(ms) {
  state.lastPingMs = ms;
  updateStatusBadge();
}

function updateStatusBadge() {
  const sb = document.getElementById('status-badge');
  if (!sb) return;
  const dot = '<span class="dot"></span> ';
  if (state.tunnelRunning && state.tunnelPaused) {
    sb.innerHTML = dot + 'Туннель пауза';
    sb.className = 'badge paused';
  } else if (state.tunnelRunning) {
    const ping = state.lastPingMs != null ? ` ${state.lastPingMs}ms` : '';
    sb.innerHTML = dot + 'Туннель' + ping;
    sb.className = 'badge connected';
  } else {
    sb.innerHTML = dot + 'Туннель выкл';
    sb.className = 'badge disconnected';
  }
}

function onSocksStats(stats) {
  const sb = document.getElementById('socks-badge');
  if (sb && state.socksRunning) {
    sb.innerHTML = stats.active > 0
      ? `<span class="dot"></span> Локальный прокси (${stats.active} соед.)`
      : '<span class="dot"></span> Локальный прокси';
    sb.className = 'badge connected';
  }
}

// Получаем события подключений прокси (батч строк из backend)
function onSocksLog(entries) {
  if (Array.isArray(entries)) {
    for (const e of entries) connLog(e.msg, e.lv);
  } else {
    connLog(entries.msg, entries.lv);
  }
}

// ── Лог маршрутизации (ruleset) ───────────────────────────────────────────

// Маршрутизация пишется в общий лог (вкладка «Общий»).
function routingLog(msg, lv = 'info') {
  log(msg, lv);
}

function toggleAuth() {
  const show = document.getElementById('px-use-auth').checked;
  document.getElementById('auth-fields').style.display = show ? '' : 'none';
}

function genPass() {
  const chars = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%';
  let p = '';
  for (let i = 0; i < 18; i++) p += chars[Math.floor(Math.random() * chars.length)];
  setVal('px-pass', p);
  const el = document.getElementById('px-pass');
  el.type = 'text';
  log('Новый пароль SOCKS5 сгенерирован.', 'info');
}

function genDeployPass() {
  const chars = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
  let p = '';
  for (let i = 0; i < 16; i++) p += chars[Math.floor(Math.random() * chars.length)];
  setVal('d-tunnel-pwd', p);
}

// ── Роутинг (ruleset-based routing) ───────────────────────────────────────

// Текущий список правил в редакторе (до сохранения).
let routingDraft = [];

// Текстовый режим: текст — это вид routingDraft, а не отдельное хранилище.
// Разбор и форматирование живут в Go (App.RulesetsToText / RulesetsFromText),
// чтобы грамматика правил не разъезжалась с SetRulesets.
let routingTextMode = false;
let routingTextBusy = false;

// Разбирает строку правила на {type, value} для отображения.
// types: geosite/geoip (из ruleset:...), domain, domain-suffix, keyword, regex, cidr, ip.
function splitRule(rule) {
  const s = rule || '';
  const m = /^(ruleset:|domain-suffix:|domain:|keyword:|regex:|cidr:|ip:)/i.exec(s);
  if (!m) return {type: s, value: ''};
  const prefix = m[1].toLowerCase();
  if (prefix === 'ruleset:') {
    const rest = s.slice(m[1].length);
    const idx = rest.indexOf('-');
    if (idx < 0) return {type: rest, value: ''};
    return {type: rest.slice(0, idx), value: rest.slice(idx + 1)};
  }
  return {type: prefix.slice(0, -1), value: s.slice(m[1].length)};
}

function routingRuleType(rule) {
  return splitRule(rule).type;
}

function routingRuleGroup(rule) {
  return splitRule(rule).value;
}

function renderRoutingList() {
  const container = document.getElementById('ruleset-list');
  if (!container) return;
  if (!routingDraft.length) {
    container.innerHTML = '<p class="hint">Правил пока нет. Добавьте правило выше.</p>';
    return;
  }
  container.innerHTML = routingDraft.map((rs, i) => `
    <div class="ruleset-item">
      <input type="checkbox" class="rr-enable" data-i="${i}" ${rs.enable ? 'checked' : ''} title="Включить правило">
      <span class="ruleset-type">${escHtml(routingRuleType(rs.rule))}</span>
      <span class="ruleset-group mono">${escHtml(routingRuleGroup(rs.rule) || rs.rule)}</span>
      <select class="sel rr-policy" data-i="${i}" title="Политика">
        <option value="proxy"  ${rs.policy === 'proxy'  ? 'selected' : ''}>proxy</option>
        <option value="direct" ${rs.policy === 'direct' ? 'selected' : ''}>direct</option>
        <option value="block"  ${rs.policy === 'block'  ? 'selected' : ''}>block</option>
      </select>
      <button class="icon-btn rr-first" data-i="${i}" title="В начало">${ICO.first}</button>
      <button class="icon-btn rr-up"   data-i="${i}" title="Вверх">${ICO.up}</button>
      <button class="icon-btn rr-down" data-i="${i}" title="Вниз">${ICO.down}</button>
      <button class="icon-btn rr-last" data-i="${i}" title="В конец">${ICO.last}</button>
      <button class="icon-btn rr-del"  data-i="${i}" title="Удалить">${ICO.close}</button>
    </div>
  `).join('');

  // Обработчики
  container.querySelectorAll('.rr-enable').forEach(el => {
    el.addEventListener('change', () => { const i = +el.dataset.i; if (routingDraft[i]) routingDraft[i].enable = el.checked; });
  });
  container.querySelectorAll('.rr-policy').forEach(el => {
    el.addEventListener('change', () => { const i = +el.dataset.i; if (routingDraft[i]) routingDraft[i].policy = el.value; });
  });
  container.querySelectorAll('.rr-first').forEach(el => {
    el.addEventListener('click', () => { const i = +el.dataset.i; if (i > 0) { const [t] = routingDraft.splice(i, 1); routingDraft.unshift(t); renderRoutingList(); } });
  });
  container.querySelectorAll('.rr-last').forEach(el => {
    el.addEventListener('click', () => { const i = +el.dataset.i; if (i < routingDraft.length - 1) { const [t] = routingDraft.splice(i, 1); routingDraft.push(t); renderRoutingList(); } });
  });
  container.querySelectorAll('.rr-up').forEach(el => {
    el.addEventListener('click', () => { const i = +el.dataset.i; if (i > 0) { const t = routingDraft[i-1]; routingDraft[i-1] = routingDraft[i]; routingDraft[i] = t; renderRoutingList(); } });
  });
  container.querySelectorAll('.rr-down').forEach(el => {
    el.addEventListener('click', () => { const i = +el.dataset.i; if (i < routingDraft.length - 1) { const t = routingDraft[i+1]; routingDraft[i+1] = routingDraft[i]; routingDraft[i] = t; renderRoutingList(); } });
  });
  container.querySelectorAll('.rr-del').forEach(el => {
    el.addEventListener('click', () => { const i = +el.dataset.i; routingDraft.splice(i, 1); renderRoutingList(); });
  });
}

async function loadRoutingTab() {
  const [rulesets, status, groups] = await Promise.all([
    window.go.main.App.GetRulesets(),
    window.go.main.App.GetRulesetStatus(),
    window.go.main.App.GetRulesetGroups(),
  ]);
  routingDraft = (rulesets || []).map(r => ({ rule: r.rule, policy: r.policy || 'proxy', enable: r.enable }));
  renderRoutingList();
  updateRoutingStatus(status);
  state.rulesetGroups = groups;
  populateRuleOptions(groups);
  if (routingTextMode) {
    // Импорт/перечитывание конфига заменил драфт: текст обязан показать новый
    // драфт, иначе «Список» перезапишет импортированные правила старым текстом.
    await refreshRoutingTextValue();
  }
}

function updateRoutingStatus(status) {
  const el = document.getElementById('routing-status');
  if (!el) return;
  // Встроенные правила (domain:/keyword:/regex:/cidr:/ip:) не требуют скачивания.
  const needsRulesets = (routingDraft || []).some(r => /^ruleset:/i.test(r.rule));
  if (status && status.loaded) {
    const when = status.last_update ? new Date(status.last_update).toLocaleString('ru') : 'неизвестно';
    el.textContent = '● Правила загружены (обновлены: ' + when + ')';
    el.className = 'proxy-status connected';
  } else if (routingDraft.length && !needsRulesets) {
    el.textContent = '● Маршрутизация активна (встроенные правила, скачивание не требуется)';
    el.className = 'proxy-status connected';
  } else if (routingDraft.length) {
    el.textContent = '● Правила не загружены — нажмите «Обновить правила», чтобы скачать geosite/geoip';
    el.className = 'proxy-status disconnected';
  } else {
    el.textContent = '● Правил нет — маршрутизация неактивна';
    el.className = 'proxy-status disconnected';
  }
}

function addRoutingRule() {
  const inp = document.getElementById('rr-new');
  let rule = (inp.value || '').trim();
  if (!rule) { showToast('Введите правило!'); return; }
  // Нормализуем правило: если нет известного префикса, добавляем "ruleset:"
  if (!/^(ruleset:|domain-suffix:|domain:|keyword:|regex:|cidr:|ip:)/i.test(rule)) {
    rule = 'ruleset:' + rule;
  }
  routingDraft.push({ rule, policy: 'proxy', enable: true });
  inp.value = '';
  renderRoutingList();
  closeRuleSuggest();
}

// ── Текстовый режим правил ───────────────────────────────────────────────

// Переключает карточку правил между списком и текстом (одна кнопка:
// «Текст» → «Список»; «Список» проверяет текст и применяет его).
function setRoutingTextMode(on) {
  routingTextMode = on;
  const inputRow = document.getElementById('rr-input-row');
  const list = document.getElementById('ruleset-list');
  const wrap = document.getElementById('rr-text-wrap');
  const btn = document.getElementById('btn-rules-text');
  if (inputRow) inputRow.style.display = on ? 'none' : '';
  if (list) list.style.display = on ? 'none' : '';
  if (wrap) wrap.style.display = on ? '' : 'none';
  if (btn) {
    btn.setAttribute('aria-pressed', on ? 'true' : 'false');
    setBtnLabel(btn, on ? 'Список' : 'Текст');
    btn.title = on
      ? 'Проверить текст и вернуться к списку правил'
      : 'Редактировать все правила одним текстом (по одному в строке)';
  }
  if (!on) {
    showRoutingTextError('');
    closeRoutingTextSuggest();
  }
}

async function toggleRoutingTextMode() {
  if (routingTextBusy) return;
  if (routingTextMode) { await applyRoutingText(); return; }

  const ta = document.getElementById('rr-text');
  if (!ta) return;
  routingTextBusy = true;
  const btn = document.getElementById('btn-rules-text');
  if (btn) btn.disabled = true;
  try {
    // Форматируем именно драфт: несохранённые строки списка тоже попадают в текст.
    const text = await window.go.main.App.RulesetsToText(routingDraft);
    ta.value = text || '';
    showRoutingTextError('');
    setRoutingTextMode(true);
    ta.focus();
    ta.setSelectionRange(ta.value.length, ta.value.length);
    // Подсказки не должны выскакивать сразу при открытии режима.
    closeRoutingTextSuggest();
  } catch (e) {
    showToast('Маршрутизация: не удалось открыть текст: ' + e);
    routingLog('Маршрутизация: не удалось открыть текстовый режим: ' + e, 'error');
  } finally {
    routingTextBusy = false;
    if (btn) btn.disabled = false;
  }
}

// Разбирает текст через Go. Возвращает { ok, rules }; при ошибке показывает её.
async function parseRoutingText() {
  const ta = document.getElementById('rr-text');
  if (!ta) return { ok: false };
  try {
    const res = await window.go.main.App.RulesetsFromText(ta.value);
    if (res && res.error) {
      showRoutingTextError(res.error);
      return { ok: false };
    }
    showRoutingTextError('');
    return { ok: true, rules: (res && res.rules) || [] };
  } catch (e) {
    showRoutingTextError('Не удалось обработать текст: ' + e);
    return { ok: false };
  }
}

async function applyRoutingText() {
  if (routingTextBusy) return false;
  routingTextBusy = true;
  const btn = document.getElementById('btn-rules-text');
  if (btn) btn.disabled = true;
  try {
    const parsed = await parseRoutingText();
    if (!parsed.ok) return false;
    routingDraft = parsed.rules;
    renderRoutingList();
    refreshRoutingStatus();
    setRoutingTextMode(false);
    return true;
  } finally {
    routingTextBusy = false;
    if (btn) btn.disabled = false;
  }
}

async function refreshRoutingStatus() {
  try {
    const status = await window.go.main.App.GetRulesetStatus();
    updateRoutingStatus(status);
  } catch (e) {
    // Статус не критичен: список и сохранение работают и без него.
  }
}

// Перерисовывает текст из текущего драфта (после импорта/перечитывания конфига).
async function refreshRoutingTextValue() {
  const ta = document.getElementById('rr-text');
  if (!ta) return;
  try {
    ta.value = (await window.go.main.App.RulesetsToText(routingDraft)) || '';
    showRoutingTextError('');
    closeRoutingTextSuggest();
  } catch (e) {
    // Оставляем текущий текст: разбор предупредит об ошибке при применении.
  }
}

function showRoutingTextError(msg) {
  const box = document.getElementById('rr-text-error');
  if (!box) return;
  box.textContent = msg || '';
  box.style.display = msg ? '' : 'none';
}

// ── Подсказки в текстовом редакторе ──────────────────────────────────────

const ruleTextSuggest = {
  open: false,
  selectedIndex: -1,
  items: [],
  tokenStart: 0,
  tokenEnd: 0,
};

// Ширина символа моноширинного шрифта textarea (кэшируется).
let routingTextCharWidth = 0;
function routingTextCharWidthPx(ta) {
  if (routingTextCharWidth > 0) return routingTextCharWidth;
  const cs = getComputedStyle(ta);
  const probe = document.createElement('span');
  probe.style.position = 'absolute';
  probe.style.visibility = 'hidden';
  probe.style.whiteSpace = 'pre';
  probe.style.fontFamily = cs.fontFamily;
  probe.style.fontSize = cs.fontSize;
  probe.style.fontWeight = cs.fontWeight;
  probe.textContent = '0'.repeat(50);
  document.body.appendChild(probe);
  const width = probe.getBoundingClientRect().width / 50;
  probe.remove();
  routingTextCharWidth = width > 0 ? width : 8;
  return routingTextCharWidth;
}

function routingTextLineHeightPx(ta) {
  const lh = parseFloat(getComputedStyle(ta).lineHeight);
  if (lh > 0) return lh;
  const fs = parseFloat(getComputedStyle(ta).fontSize) || 12.5;
  return Math.round(fs * 1.45);
}

// Токен под курсором: text — префикс перед курсором (для фильтра), start..end —
// всё слово целиком. Заменять нужно именно слово: иначе при курсоре в середине
// слова его хвост остаётся и получается "proxyoxy".
function routingTextToken(ta) {
  const value = ta.value;
  const caret = ta.selectionStart || 0;
  const match = /[^\s]*$/.exec(value.slice(0, caret));
  const text = match ? match[0] : '';
  const start = caret - text.length;
  let end = caret;
  while (end < value.length && !/\s/.test(value[end])) end++;
  return { start, end, text };
}

// Политики для подсказки в позиции после разделителя ("=" или "->").
const ROUTING_TEXT_POLICIES = ['proxy', 'direct', 'block'];

// Группы geosite/geoip и встроенные примеры — те же подсказки, что у #rr-new,
// но в текст вставляется каноническая форма ruleset:<группа>.
// После разделителя подсказываем только политики: иначе выбранная группа
// превратила бы строку в невалидную.
function routingTextSuggestItems(token, inPolicyPosition) {
  const typed = (token || '').toLowerCase();
  if (inPolicyPosition) {
    // Политик всего три: показываем все, чтобы можно было заменить уже
    // введённую (иначе подсказка показывала только текущее слово).
    return ROUTING_TEXT_POLICIES.map(p => ({ value: p, prefix: '=', label: p }));
  }

  const groups = state.rulesetGroups || { geosite: [], geoip: [] };
  const query = typed.startsWith('ruleset:') ? typed.slice('ruleset:'.length) : typed;
  const items = [];
  const MAX_GROUPS = 40;

  // "ruleset:" без продолжения — показываем первые группы, чтобы подсказка
  // не пропадала ровно после набора префикса.
  if (query || typed === 'ruleset:') {
    const addGroup = (name, prefix) => {
      if (items.length >= MAX_GROUPS) return;
      if (!name.toLowerCase().includes(query)) return;
      items.push({ value: 'ruleset:' + name, prefix, label: name.slice(prefix.length) });
    };
    for (const g of groups.geosite || []) addGroup(g, 'geosite-');
    for (const g of groups.geoip || []) addGroup(g, 'geoip-');
  }

  for (const example of INLINE_RULE_EXAMPLES) {
    if (typed && !example.toLowerCase().includes(typed)) continue;
    const sep = example.indexOf(':');
    items.push({ value: example, prefix: example.slice(0, sep + 1), label: example.slice(sep + 1) });
  }
  return items;
}

function showRoutingTextSuggest(allowEmpty) {
  const ta = document.getElementById('rr-text');
  const box = document.getElementById('rr-text-suggest');
  if (!ta || !box) return;
  const token = routingTextToken(ta);
  // Позиция после разделителя ("=" или "->") = ввод политики, а не правила.
  const before = ta.value.slice(0, token.start);
  const lineStart = before.lastIndexOf('\n') + 1;
  const inPolicyPosition = /(->|=)\s*$/.test(before.slice(lineStart));
  // Пустой токен: после разделителя политики показываем сразу, иначе закрываем.
  if (!token.text && !allowEmpty && !inPolicyPosition) { closeRoutingTextSuggest(); return; }
  const items = routingTextSuggestItems(token.text, inPolicyPosition);
  if (!items.length) { closeRoutingTextSuggest(); return; }
  ruleTextSuggest.items = items;
  ruleTextSuggest.tokenStart = token.start;
  ruleTextSuggest.tokenEnd = token.end;
  ruleTextSuggest.open = true;
  ruleTextSuggest.selectedIndex = -1;
  renderRoutingTextSuggest();
}

function renderRoutingTextSuggest() {
  const box = document.getElementById('rr-text-suggest');
  if (!box) return;
  box.innerHTML = ruleTextSuggest.items.map((it, i) => `
    <div class="rr-suggest-item" data-i="${i}" data-value="${escAttr(it.value)}">
      <span class="rr-type">${escHtml(it.prefix)}</span>${escHtml(it.label)}
    </div>
  `).join('');
  box.style.display = 'block';
  updateRoutingTextSuggestPosition();
  box.querySelectorAll('.rr-suggest-item').forEach(el => {
    el.addEventListener('click', () => {
      // Значение берём из элемента: таймер blur мог уже очистить items.
      applyRoutingTextSuggestion({ value: el.getAttribute('data-value') });
    });
  });
}

// Позиция попапа = моноширинная сетка textarea (wrap="off", line-height из CSS).
function updateRoutingTextSuggestPosition() {
  const ta = document.getElementById('rr-text');
  const box = document.getElementById('rr-text-suggest');
  if (!ta || !box || box.style.display === 'none') return;
  const cs = getComputedStyle(ta);
  const padL = parseFloat(cs.paddingLeft) || 0;
  const padT = parseFloat(cs.paddingTop) || 0;
  const lineH = routingTextLineHeightPx(ta);
  const charW = routingTextCharWidthPx(ta);
  const lines = ta.value.slice(0, ta.selectionStart || 0).split('\n');
  const line = lines.length - 1;
  const col = lines[line].length;

  let x = padL + col * charW - ta.scrollLeft;
  let y = padT + (line + 1) * lineH - ta.scrollTop;
  const maxX = Math.max(0, ta.clientWidth - (box.offsetWidth || 0) - 8);
  if (x > maxX) x = maxX;
  if (x < 0) x = 0;
  // Не помещается под курсором — показываем над строкой.
  const boxH = box.offsetHeight || 0;
  if (y + boxH > ta.clientHeight) {
    const above = padT + line * lineH - ta.scrollTop - boxH - 2;
    if (above >= 0) y = above;
  }
  box.style.left = x + 'px';
  box.style.top = y + 'px';
}

function closeRoutingTextSuggest() {
  ruleTextSuggest.open = false;
  ruleTextSuggest.selectedIndex = -1;
  ruleTextSuggest.items = [];
  const box = document.getElementById('rr-text-suggest');
  if (box) box.style.display = 'none';
}

function updateRoutingTextSuggestSelection() {
  const box = document.getElementById('rr-text-suggest');
  if (!box) return;
  box.querySelectorAll('.rr-suggest-item').forEach((el, i) => {
    el.classList.toggle('active', i === ruleTextSuggest.selectedIndex);
  });
  const active = box.querySelector('.rr-suggest-item.active');
  if (active && active.scrollIntoView) active.scrollIntoView({ block: 'nearest' });
}

// Заменяет только токен перед курсором; текст правее курсора не трогаем.
function applyRoutingTextSuggestion(item) {
  if (!item) return;
  const ta = document.getElementById('rr-text');
  if (!ta) return;
  const start = ruleTextSuggest.tokenStart;
  const end = ruleTextSuggest.tokenEnd;
  if (!(start >= 0 && end >= start && end <= ta.value.length)) {
    closeRoutingTextSuggest();
    return;
  }
  ta.value = ta.value.slice(0, start) + item.value + ta.value.slice(end);
  const caret = start + item.value.length;
  ta.focus();
  ta.setSelectionRange(caret, caret);
  // Закрываем после focus: обработчик фокуса иначе откроет попап заново.
  closeRoutingTextSuggest();
}

function handleRoutingTextSuggestKeydown(e) {
  if (!ruleTextSuggest.open || !ruleTextSuggest.items.length) return;
  const count = ruleTextSuggest.items.length;
  switch (e.key) {
    case 'ArrowDown':
      e.preventDefault();
      ruleTextSuggest.selectedIndex = (ruleTextSuggest.selectedIndex + 1) % count;
      updateRoutingTextSuggestSelection();
      break;
    case 'ArrowUp':
      e.preventDefault();
      ruleTextSuggest.selectedIndex = ruleTextSuggest.selectedIndex <= 0
        ? count - 1
        : ruleTextSuggest.selectedIndex - 1;
      updateRoutingTextSuggestSelection();
      break;
    case 'Enter':
    case 'Tab':
      // Enter без выбранного пункта должен вставлять перевод строки.
      if (ruleTextSuggest.selectedIndex >= 0) {
        e.preventDefault();
        applyRoutingTextSuggestion(ruleTextSuggest.items[ruleTextSuggest.selectedIndex]);
      }
      break;
    case 'Escape':
      e.preventDefault();
      closeRoutingTextSuggest();
      break;
  }
}

function onRoutingTextInput() {
  showRoutingTextSuggest(false);
}

function onRoutingTextCaretMove() {
  showRoutingTextSuggest(true);
}

function onRoutingTextCaretKeyup(e) {
  const nav = ['ArrowLeft', 'ArrowRight', 'Home', 'End', 'PageUp', 'PageDown'];
  if (!nav.includes(e.key)) return;
  showRoutingTextSuggest(false);
}

async function saveRoutingRules() {
  const btn = document.getElementById('btn-rules-save');
  const saved = document.getElementById('rules-saved');
  // Блокируем кнопку до первого await: иначе двойной клик запускает два сохранения.
  if (btn) { btn.disabled = true; setBtnLabel(btn, 'Сохраняю…'); }
  if (saved) saved.style.display = 'none';

  // В текстовом режиме сначала разбираем текст: при ошибке ничего не сохраняем.
  if (routingTextMode) {
    const parsed = await parseRoutingText();
    if (!parsed.ok) {
      if (btn) { btn.disabled = false; setBtnLabel(btn, 'Сохранить'); }
      showToast('Проверьте текст правил: исправьте ошибку в подсветке.');
      routingLog('Маршрутизация: текст правил содержит ошибку, сохранение отменено.', 'error');
      const ta = document.getElementById('rr-text');
      if (ta) ta.focus();
      return;
    }
    routingDraft = parsed.rules;
    renderRoutingList();
  }
  const configs = routingDraft.map(r => ({ rule: r.rule, policy: r.policy, enable: r.enable }));
  const err = await window.go.main.App.SetRulesets(configs, document.getElementById('rr-default-policy')?.value || 'proxy');
  if (err) {
    if (btn) { btn.disabled = false; setBtnLabel(btn, 'Сохранить'); }
    showToast('Маршрутизация: ' + err); routingLog('Маршрутизация: ' + err, 'error'); return;
  }
  // Убеждаемся, что правила загружены и применены к прокси.
  await window.go.main.App.EnsureRulesetsLoaded();
  // Сохраняем и остальные настройки (DNS и т.п.) — SaveConfig на Go-стороне
  // сохраняет переданные правила, т.к. collectConfig не отправляет rulesets.
  await saveConfig();
  routingLog('Маршрутизация: правила маршрутизации сохранены.', 'success');
  showToast('Правила маршрутизации сохранены.', 'success');
  const status = await window.go.main.App.GetRulesetStatus();
  updateRoutingStatus(status);

  // После сохранения обновляем список групп
  const groups = await window.go.main.App.GetRulesetGroups();
  state.rulesetGroups = groups;
  populateRuleOptions(groups);
  renderRuleSuggest();

  // Визуальный индикатор: кнопка «Сохранить» и надпись «Сохранено»
  if (btn) { setBtnLabel(btn, 'Сохранено'); btn.classList.add('saved'); }
  if (saved) saved.style.display = 'inline';
  setTimeout(() => {
    if (btn) { setBtnLabel(btn, 'Сохранить'); btn.classList.remove('saved'); btn.disabled = false; }
    if (saved) saved.style.display = 'none';
  }, 1500);
}

// ── Помощь по автоподсказкам ──────────────────────────────────────────────

// Примеры встроенных правил (не требуют скачивания дата-файлов).
const INLINE_RULE_EXAMPLES = [
  'domain:example.com',
  'domain-suffix:example.com',
  'keyword:example',
  'regex:\\.example\\.com$',
  'cidr:10.0.0.0/8',
  'ip:1.2.3.4',
];

// Заполняет список подсказок для автоподсказок в поле ввода правил
function populateRuleOptions(groups) {
  const datalist = document.getElementById('ruleset-options');
  if (!datalist) return;
  
  // Очищаем существующие опции
  datalist.innerHTML = '';
  
  // Добавляем опции для geosite групп
  groups.geosite.forEach(group => {
    const option = document.createElement('option');
    option.value = group;
    datalist.appendChild(option);
  });
  
  // Добавляем опции для geoip групп
  groups.geoip.forEach(group => {
    const option = document.createElement('option');
    option.value = group;
    datalist.appendChild(option);
  });

  // Добавляем примеры встроенных правил
  INLINE_RULE_EXAMPLES.forEach(example => {
    const option = document.createElement('option');
    option.value = example;
    datalist.appendChild(option);
  });
}

// ── Дропдаун подсказок ──────────────────────────────────────────────────

let ruleSuggestState = {
  open: false,
  selectedIndex: -1,
  filteredGroups: { geosite: [], geoip: [] }
};

function openRuleSuggest() {
  const input = document.getElementById('rr-new');
  if (!input) return;
  
  ruleSuggestState.open = true;
  const suggestBox = document.getElementById('rr-suggest');
  if (suggestBox) {
    suggestBox.style.display = 'block';
    renderRuleSuggest();
  }
}

function closeRuleSuggest() {
  ruleSuggestState.open = false;
  const suggestBox = document.getElementById('rr-suggest');
  if (suggestBox) {
    suggestBox.style.display = 'none';
  }
  ruleSuggestState.selectedIndex = -1;
}

function renderRuleSuggest() {
  const suggestBox = document.getElementById('rr-suggest');
  if (!suggestBox) return;
  
  const input = document.getElementById('rr-new');
  if (!input) return;
  
  const inputValue = (input.value || '').trim();
  
  // Фильтруем группы по введенному тексту
  let filteredGeosite = [];
  let filteredGeoip = [];
  
  if (inputValue) {
    const searchLower = inputValue.toLowerCase();
    filteredGeosite = state.rulesetGroups.geosite.filter(group => 
      group.toLowerCase().includes(searchLower)
    );
    filteredGeoip = state.rulesetGroups.geoip.filter(group => 
      group.toLowerCase().includes(searchLower)
    );
  } else {
    // Если ничего не введено, показываем все
    filteredGeosite = state.rulesetGroups.geosite;
    filteredGeoip = state.rulesetGroups.geoip;
  }
  
  ruleSuggestState.filteredGroups = {
    geosite: filteredGeosite,
    geoip: filteredGeoip
  };
  
  // Генерируем HTML для подсказок
  let html = '';
  
  if (filteredGeosite.length > 0) {
    html += `<div class="rr-suggest-head">geosite</div>`;
    filteredGeosite.forEach((group, index) => {
      html += `<div class="rr-suggest-item" data-index="${index}" data-type="geosite" data-value="${escAttr(group)}">
        <span class="rr-type">geosite-</span>
        ${escHtml(group.substring(8))}
      </div>`;
    });
  }
  
  if (filteredGeoip.length > 0) {
    html += `<div class="rr-suggest-head">geoip</div>`;
    filteredGeoip.forEach((group, index) => {
      html += `<div class="rr-suggest-item" data-index="${index}" data-type="geoip" data-value="${escAttr(group)}">
        <span class="rr-type">geoip-</span>
        ${escHtml(group.substring(6))}
      </div>`;
    });
  }

  // Встроенные правила — фильтруем примеры по введённому тексту.
  const filteredInline = INLINE_RULE_EXAMPLES.filter(e => {
    if (!inputValue) return true;
    return e.toLowerCase().includes(inputValue.toLowerCase());
  });
  if (filteredInline.length > 0) {
    html += `<div class="rr-suggest-head">встроенные (без скачивания)</div>`;
    filteredInline.forEach(example => {
      html += `<div class="rr-suggest-item" data-type="inline" data-value="${escAttr(example)}">
        <span class="rr-type">${escHtml(example.split(':')[0] + ':')}</span>
        ${escHtml(example.split(':').slice(1).join(':'))}
      </div>`;
    });
  }
  
  if (filteredGeosite.length === 0 && filteredGeoip.length === 0 && filteredInline.length === 0) {
    // Если ничего не найдено, показываем сообщение
    if (state.rulesetGroups.geosite.length === 0 && state.rulesetGroups.geoip.length === 0) {
      html = `<div class="rr-suggest-item rr-suggest-empty">
        Правила не загружены — встроенные правила (domain:/keyword:/...) работают без скачивания
      </div>`;
    } else {
      html = `<div class="rr-suggest-item rr-suggest-empty">
        Нет подходящих групп
      </div>`;
    }
  }
  
  suggestBox.innerHTML = html;
  
  // Добавляем обработчики событий для элементов подсказок
  const items = suggestBox.querySelectorAll('.rr-suggest-item');
  items.forEach((item, index) => {
    item.addEventListener('click', function() {
      const value = this.getAttribute('data-value');
      const input = document.getElementById('rr-new');
      if (input) {
        input.value = value;
        input.focus();
        closeRuleSuggest();
      }
    });
  });
}

function handleRuleSuggestKeydown(e) {
  if (!ruleSuggestState.open) return;
  
  const items = document.querySelectorAll('#rr-suggest .rr-suggest-item');
  if (items.length === 0) return;
  
  switch (e.key) {
    case 'ArrowDown':
      e.preventDefault();
      ruleSuggestState.selectedIndex = Math.min(ruleSuggestState.selectedIndex + 1, items.length - 1);
      updateRuleSuggestSelection();
      break;
    case 'ArrowUp':
      e.preventDefault();
      ruleSuggestState.selectedIndex = Math.max(ruleSuggestState.selectedIndex - 1, 0);
      updateRuleSuggestSelection();
      break;
    case 'Enter':
      e.preventDefault();
      if (ruleSuggestState.selectedIndex >= 0 && items[ruleSuggestState.selectedIndex]) {
        items[ruleSuggestState.selectedIndex].click();
      }
      break;
    case 'Escape':
      closeRuleSuggest();
      break;
  }
}

function updateRuleSuggestSelection() {
  const items = document.querySelectorAll('#rr-suggest .rr-suggest-item');
  items.forEach((item, index) => {
    if (index === ruleSuggestState.selectedIndex) {
      item.classList.add('active');
    } else {
      item.classList.remove('active');
    }
  });
}

// ── Работа с полем ввода правил ──────────────────────────────────────────

function onRuleInput() {
  const input = document.getElementById('rr-new');
  if (!input) return;
  
  const value = input.value.trim();
  
  if (value) {
    // Открываем дропдаун при вводе
    if (!ruleSuggestState.open) {
      openRuleSuggest();
    }
    renderRuleSuggest();
  } else {
    // Закрываем дропдаун при очистке
    closeRuleSuggest();
  }
}

// Флаг активного обновления правил — прогресс-бар показываем только когда
// обновление запущено пользователем (а не фоновой загрузкой при старте).
let rulesUpdating = false;

function onRulesetProgress(data) {
  if (!rulesUpdating) return;
  const bar = document.getElementById('rules-progress-bar');
  const label = document.getElementById('rules-progress-label');
  if (!bar || !label) return;
  const pct   = data && typeof data.pct === 'number' ? data.pct : -1;
  const stage = (data && data.stage) || '';
  const stageName = stage === 'geoip'   ? 'geoip.dat'
    : stage === 'geosite' ? 'geosite.dat'
    : 'правил';
  if (pct >= 0) {
    bar.classList.remove('indeterminate');
    bar.style.width = pct + '%';
    label.textContent = `Загрузка ${stageName}… ${pct}%`;
  } else {
    bar.classList.add('indeterminate');
    bar.style.width = '';
    label.textContent = `Загрузка ${stageName}…`;
  }
}

async function updateAllRulesets() {
  const btn = document.getElementById('btn-rules-update');
  setBusy(btn, true, '…  Обновление');
  const bar = document.getElementById('rules-progress');
  const barEl = document.getElementById('rules-progress-bar');
  if (barEl) { barEl.style.width = ''; barEl.classList.add('indeterminate'); }
  const label = document.getElementById('rules-progress-label');
  if (label) label.textContent = 'Загрузка правил…';
  if (bar) bar.style.display = '';
  rulesUpdating = true;
  try {
    const err = await window.go.main.App.UpdateRulesets();
    if (err) { showToast('Маршрутизация: ' + err); routingLog('Маршрутизация: ' + err, 'error'); }
    const status = await window.go.main.App.GetRulesetStatus();
    updateRoutingStatus(status);
    
    // После обновления правил обновляем список групп
    const groups = await window.go.main.App.GetRulesetGroups();
    state.rulesetGroups = groups;
    populateRuleOptions(groups);
    renderRuleSuggest();
  } catch (e) {
    routingLog('Маршрутизация: ' + e, 'error');
    showToast('Маршрутизация: ' + e);
  } finally {
    rulesUpdating = false;
    setBusy(btn, false);
    if (bar) bar.style.display = 'none';
  }
}


// ── Deploy ────────────────────────────────────────────────────────────────────

async function deploy() {
  const ip   = getVal('d-ip').trim();
  const port = getVal('d-port').trim() || DEFAULTS.sshPort;
  const user = getVal('d-user').trim();
  const pwd  = getVal('d-pwd');
  const wg   = getVal('d-wg').trim()   || DEFAULTS.wgPort;
  const wdtt = getVal('d-wdtt').trim() || DEFAULTS.wdttPort;
  const raw  = getVal('d-raw').trim()  || DEFAULTS.rawDeployPort;

  if (!ip || !user) { deployLog('Введите IP и пользователя!', 'error'); return; }

  const btn = document.getElementById('btn-deploy');
  try {
    deployLog('Получаю fingerprint ' + ip + ':' + port + '...', 'info');
    const fp = await window.go.main.App.DeployGetFingerprint(ip, port);
    if (!fp.ok) {
      deployLog('Не удалось получить fingerprint: ' + (fp.error || ''), 'error');
      showToast('Deploy: не удалось получить fingerprint');
      return;
    }

    const confirmed = await window.go.main.App.ConfirmDialog(
      'Подтверждение подключения',
      `Подключение к ${ip}\n\nSHA-256 fingerprint хост-ключа:\n${fp.fingerprint}\n\nЭто ваш сервер? Подключиться?`
    );
    if (!confirmed) { deployLog('Деплой отменён.', 'warn'); return; }

    clearDeployLog();
    const tunnelPwd = getVal('d-tunnel-pwd') || '';
    if (!tunnelPwd) { deployLog('Укажите пароль туннеля!', 'error'); return; }
    const adminID   = getVal('d-admin-id')   || '';
    const botToken  = getVal('d-bot-token')  || '';

    setBusy(btn, true, '…  Деплой');
    await window.go.main.App.DeployRun(ip, port, user, pwd, wg, wdtt, raw, tunnelPwd, adminID, botToken, fp.fingerprint);
  } catch (e) {
    deployLog('Ошибка деплоя: ' + e, 'error');
    showToast('Deploy: ' + e);
  } finally {
    setBusy(btn, false);
  }
}

async function undeploy() {
  const ip   = getVal('d-ip').trim();
  const port = getVal('d-port').trim() || DEFAULTS.sshPort;
  const user = getVal('d-user').trim();
  const pwd  = getVal('d-pwd');
  const wg   = getVal('d-wg').trim()   || DEFAULTS.wgPort;
  const wdtt = getVal('d-wdtt').trim() || DEFAULTS.wdttPort;

  if (!ip || !user) { deployLog('Введите IP и пользователя!', 'error'); return; }

  const btn = document.getElementById('btn-undeploy');
  try {
    // Fingerprint: берём сохранённый, или запрашиваем заново.
    const cfg = await window.go.main.App.GetConfig();
    let fingerprint = (cfg && cfg.fingerprint) || '';
    if (!fingerprint) {
      deployLog('Fingerprint не сохранён — получаю с сервера...', 'info');
      const fp = await window.go.main.App.DeployGetFingerprint(ip, port);
      if (!fp.ok) {
        deployLog('Не удалось получить fingerprint: ' + (fp.error || ''), 'error');
        showToast('Undeploy: не удалось получить fingerprint');
        return;
      }
      const ok = await window.go.main.App.ConfirmDialog(
        'Подтверждение',
        `SHA-256 fingerprint:\n${fp.fingerprint}\n\nЭто ваш сервер?`
      );
      if (!ok) { deployLog('Удаление отменено.', 'warn'); return; }
      fingerprint = fp.fingerprint;
    }

    const confirmed = await window.go.main.App.ConfirmDialog('Подтверждение', `Удалить wdtt-server с ${ip}?`);
    if (!confirmed) return;

    clearDeployLog();
    setBusy(btn, true, '…  Удаление');
    await window.go.main.App.UndeployRun(ip, port, user, pwd, wg, wdtt, fingerprint);
  } catch (e) {
    deployLog('Ошибка удаления: ' + e, 'error');
    showToast('Undeploy: ' + e);
  } finally {
    setBusy(btn, false);
  }
}

// ── Импорт / экспорт конфигурации ─────────────────────────────────────────────

async function exportConfig() {
  const content = await window.go.main.App.ExportConfig();
  if (!content) {
    log('Не удалось сериализовать конфигурацию.', 'error');
    showToast('Не удалось экспортировать конфигурацию');
    return;
  }
  const res = await window.go.main.App.SaveConfigDialog(content);
  if (res.canceled) { log('Экспорт отменён.', 'warn'); return; }
  if (!res.ok) {
    log('Ошибка экспорта: ' + (res.error || 'неизвестная'), 'error');
    showToast('Не удалось сохранить конфигурацию');
    return;
  }
  log('Конфигурация экспортирована.', 'success');
  showToast('Конфигурация экспортирована', 'success');
}

async function importConfig() {
  const confirmed = await window.go.main.App.ConfirmDialog(
    'Импорт конфигурации',
    'Импорт полностью заменит текущую конфигурацию. Продолжить?'
  );
  if (!confirmed) { log('Импорт отменён.', 'warn'); return; }
  const res = await window.go.main.App.ImportConfig();
  if (!res.ok) {
    // Пустой error = пользователь закрыл диалог выбора файла (не ошибка).
    if (!res.error) { log('Импорт отменён.', 'warn'); return; }
    log('Ошибка импорта: ' + res.error, 'error');
    showToast('Не удалось импортировать конфигурацию');
    return;
  }
  log('Конфигурация импортирована.', 'success');
  await applyImportedConfig(res.config);
  showToast('Конфигурация импортирована', 'success');
}

async function applyImportedConfig(cfg) {
  if (cfg) loadConfig(cfg);
  if (cfg && cfg.theme) applyTheme(cfg.theme);
  // Импорт заменяет профили в бэкенде — перечитываем их, иначе список профилей
  // останется пустым до перезапуска.
  await refreshProfiles();
  loadRoutingTab();
}

// ── WireGuard ─────────────────────────────────────────────────────────────────

function onWgConfig(conf) {
  const el = document.getElementById('wg-conf');
  if (el) {
    el.value = conf;
    log('WireGuard конфиг получен — вкладка WireGuard обновлена.', 'success');
  }
}

async function wgSave() {
  const conf = document.getElementById('wg-conf').value;
  if (!conf.trim()) { log('Конфиг пустой!', 'error'); return; }
  const ok = await window.go.main.App.SaveWgConfig(conf);
  if (ok) log('WireGuard конфиг сохранён.', 'success');
}

async function wgOpen() {
  const content = await window.go.main.App.OpenFileDialog('Открыть WireGuard конфиг');
  if (content) {
    document.getElementById('wg-conf').value = content;
    log('Конфиг загружен.', 'info');
  }
}

async function wgCopy() {
  const conf = document.getElementById('wg-conf').value;
  if (!conf.trim()) { log('Конфиг пустой!', 'error'); return; }
  try {
    await navigator.clipboard.writeText(conf);
    const hint = document.getElementById('wg-copy-hint');
    if (hint) {
      hint.style.display = '';
      setTimeout(() => { hint.style.display = 'none'; }, 2000);
    }
  } catch {
    log('Не удалось скопировать — используйте Ctrl+A, Ctrl+C в поле.', 'warn');
  }
}

// ── Лог ───────────────────────────────────────────────────────────────────────

// Находится ли скроллбокс у нижней границы (порог ~40px). Если юзер отмотал
// лог назад — автопрокрутка не срабатывает, чтобы не мешать просмотру.
function isNearBottom(box) {
  return box.scrollHeight - box.scrollTop - box.clientHeight < 40;
}

// Рендер одной строки лога в произвольный бокс. ts/lv/msg экранируются
// (ts и lv тоже — они попадают в innerHTML). Возвращает true, если до
// добавления строки скролл был у нижней границы.
function appendLogEntryTo(box, ts, lv, msg) {
  if (!box) return false;
  const stick = isNearBottom(box);
  const line = document.createElement('div');
  line.innerHTML = `<span class="log-ts">[${escHtml(String(ts))}]</span> <span class="log-${escAttr(String(lv))}">${escHtml(String(msg))}</span>`;
  box.appendChild(line);
  while (box.childElementCount > LOG_DOM_MAX) box.removeChild(box.firstElementChild);
  return stick;
}

function log(msg, lv = 'info') {
  const ts = new Date().toLocaleTimeString('ru', {hour12: false});
  const entry = {ts, msg, lv};
  pushCapped(state.logEntries, entry);
  if (!state.uiVisible) return; // скрытое окно: только история, без DOM
  const f = state.logFilter;
  if (f === 'all' || lv === f || (f === 'warn' && (lv === 'warn' || lv === 'error'))) {
    appendLogLine(entry);
  }
}

function onLog(entry) {
  log(entry.msg, entry.lv);
}

function appendLogLine({ts, msg, lv}) {
  const box = document.getElementById('general-log-box');
  const stick = appendLogEntryTo(box, ts, lv, msg);
  // Автопрокрутка только когда вкладка логов активна и юзер был внизу
  if (box && stick && state.activeTab === 'logs' && state.activeLogTab === 'general') {
    box.scrollTop = box.scrollHeight;
  }
}

// Окно вернулось из трея: рисуем накопленную историю одной пачкой вместо
// постоянных DOM-операций в скрытом WebView. Общий лог — с учётом фильтра;
// appendLogEntryTo сам держит потолок LOG_DOM_MAX.
function onWindowVisibility(visible) {
  const was = state.uiVisible;
  state.uiVisible = !!visible;
  if (!was && state.uiVisible) renderLogsFromHistory();
}

function renderLogsFromHistory() {
  const genBox = document.getElementById('general-log-box');
  if (genBox) {
    genBox.innerHTML = '';
    const f = state.logFilter;
    for (const e of state.logEntries.slice(-LOG_DOM_MAX)) {
      const match = f === 'all' || e.lv === f || (f === 'warn' && (e.lv === 'warn' || e.lv === 'error'));
      if (match) appendLogLine(e);
    }
    genBox.scrollTop = genBox.scrollHeight;
  }
  const connBox = document.getElementById('conn-log-box');
  if (connBox) {
    connBox.innerHTML = '';
    for (const e of state.connEntries.slice(-LOG_DOM_MAX)) appendConnLine(e);
    connBox.scrollTop = connBox.scrollHeight;
  }
}

function setFilter(f) {
  state.logFilter = f;
  const box = document.getElementById('general-log-box');
  box.innerHTML = '';
  state.logEntries.forEach(e => {
    if (f === 'all' || e.lv === f || (f === 'warn' && (e.lv === 'warn' || e.lv === 'error'))) {
      appendLogLine(e);
    }
  });
  box.scrollTop = box.scrollHeight;
}

async function saveLog() {
  // Обе вкладки идут через один бэкенд-метод: Go сам применяет санитайзер
  // перед записью, поэтому выбранная вкладка экспортируется без секретов.
  const entries = state.activeLogTab === 'general' ? state.logEntries
    : state.connEntries;
  const lines = entries
    .map(e => `[${e.ts}] [${e.lv.toUpperCase().padEnd(7)}] ${e.msg}`)
    .join('\n');
  const ok = await window.go.main.App.SaveFileDialog(lines);
  if (ok) log('Лог сохранён (секреты и адреса скрыты).', 'success');
}

function clearLog() {
  if (state.activeLogTab === 'general') {
    state.logEntries = [];
    document.getElementById('general-log-box').innerHTML = '';
  } else {
    state.connEntries = [];
    document.getElementById('conn-log-box').innerHTML = '';
  }
}

// ── Тема ─────────────────────────────────────────────────────────────────────

async function initTheme() {
  const saved = await window.go.main.App.GetTheme();
  if (saved) { applyTheme(saved); return; }
  // Тема ещё не выбрана — берём предпочтение ОС.
  const prefersLight = window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches;
  applyTheme(prefersLight ? 'light' : 'dark');
  // Сохраняем предпочтение ОС как пользовательский выбор
  if (window.go?.main?.App?.SetTheme) {
    window.go.main.App.SetTheme(prefersLight ? 'light' : 'dark');
  }
}

function applyTheme(theme) {
  const btn = document.getElementById('theme-btn');
  if (theme === 'light') {
    document.body.classList.add('light');
    if (btn) btn.innerHTML = ICO.sun;
  } else {
    document.body.classList.remove('light');
    if (btn) btn.innerHTML = ICO.moon;
  }
  // Сохраняем в конфиг Go — localStorage сбрасывается при перезапуске Wails
  if (window.go?.main?.App?.SetTheme) {
    window.go.main.App.SetTheme(theme);
  }
}

function toggleTheme() {
  const isLight = document.body.classList.contains('light');
  applyTheme(isLight ? 'dark' : 'light');
}

// ── VK хеши — динамический список ────────────────────────────────────────────

function addVkHash() {
  const list = document.getElementById('vk-list');
  if (document.querySelectorAll('.vk-hash').length >= 10) {
    showToast('VK принимает не больше 10 звонков', 'warn');
    return;
  }
  const row = document.createElement('div');
  row.className = 'vk-hash-row';
  row.innerHTML = `
    <input type="text" class="inp vk-hash" placeholder="e5rA_78w7leYpoKiqtDb...">
    <button class="icon-btn" onclick="pasteVkHash(this)" title="Вставить" aria-label="Вставить хеш из буфера обмена">${ICO.clipboard}</button>
    <button class="icon-btn vk-remove" onclick="removeVkHash(this)" title="Удалить" aria-label="Удалить хеш">${ICO.close}</button>
  `;
  list.appendChild(row);
  updateRemoveButtons();
  updateVkGenControls();
  row.querySelector('.vk-hash').focus();
}

function removeVkHash(btn) {
  btn.closest('.vk-hash-row').remove();
  updateRemoveButtons();
  updateVkGenControls();
}

function pasteVkHash(btn) {
  const inp = btn.closest('.vk-hash-row').querySelector('.vk-hash');
  navigator.clipboard.readText().then(t => { if (t) inp.value = t.trim(); }).catch(() => {});
}

function updateRemoveButtons() {
  const rows = document.querySelectorAll('.vk-hash-row');
  rows.forEach(row => {
    const btn = row.querySelector('.vk-remove');
    if (btn) btn.style.display = rows.length > 1 ? '' : 'none';
  });
}

function getVkHashes() {
  return [...document.querySelectorAll('.vk-hash')]
    .map(i => i.value.trim()).filter(Boolean).join(',');
}

function setVkHashes(hashStr) {
  const hashes = (hashStr || '').split(',').map(h => h.trim()).filter(Boolean).slice(0, 10);
  const list = document.getElementById('vk-list');
  if (!list) return;
  list.innerHTML = '';
  (hashes.length ? hashes : ['']).forEach((h) => {
    const row = document.createElement('div');
    row.className = 'vk-hash-row';
    const inp = document.createElement('input');
    inp.type = 'text'; inp.className = 'inp vk-hash';
    inp.placeholder = 'e5rA_78w7leYpoKiqtDb...';
    inp.value = h; // прямое присвоение — безопасно, не экранирует символы хеша
    const btnP = document.createElement('button');
    btnP.className = 'icon-btn'; btnP.innerHTML = ICO.clipboard;
    btnP.title = 'Вставить'; btnP.setAttribute('aria-label', 'Вставить хеш из буфера обмена');
    btnP.onclick = function() { pasteVkHash(this); };
    const btnR = document.createElement('button');
    btnR.className = 'icon-btn vk-remove'; btnR.innerHTML = ICO.close;
    btnR.title = 'Удалить'; btnR.setAttribute('aria-label', 'Удалить хеш');
    btnR.onclick = function() { removeVkHash(this); };
    row.appendChild(inp); row.appendChild(btnP); row.appendChild(btnR);
    list.appendChild(row);
  });
  updateRemoveButtons();
  updateVkGenControls();
}

function vkHashArray() {
  return getVkHashes().split(',').map(h => h.trim()).filter(Boolean);
}

function updateWorkersHint() {
  const inp = document.getElementById('n-workers');
  const hint = document.getElementById('n-workers-hint');
  if (!inp || !hint) return;
  const mode = getAuthMode();
  inp.disabled = mode === 'account';
  inp.max = mode === 'teams' ? '54' : '162';
  if (mode === 'teams') {
    hint.textContent = '9–54, шаг 9 · 9 потоков = 1 звонок';
  } else if (mode === 'account') {
    hint.textContent = '1–10 на ссылку · считается автоматически';
  } else {
    hint.textContent = 'кратно 9 · до 162';
  }
}

function updateVkGenControls() {
  const btn = document.getElementById('btn-vk-gen');
  const inp = document.getElementById('vk-gen-count');
  const hint = document.getElementById('vk-gen-hint');
  if (!btn || !inp || !hint) return;
  const free = Math.max(0, 10 - vkHashArray().length);
  const mode = getAuthMode();
  const account = mode === 'account';
  const max = Math.max(1, free);
  inp.max = String(max);
  let n = parseInt(inp.value, 10);
  if (!Number.isFinite(n) || n < 1) n = 1;
  if (n > max) n = max;
  inp.value = String(n);
  inp.disabled = free <= 0 || !account;
  btn.disabled = free <= 0 || !account;
  if (mode === 'teams') {
    hint.textContent = 'VK Teams создаёт звонок сам';
  } else if (!account) {
    hint.textContent = 'нужен режим «Аккаунт VK»';
  } else {
    hint.textContent = free > 0 ? `свободно ${free} из 10` : 'лимит 10 ссылок';
  }
}

// Показывает только те элементы, которые нужны выбранному режиму входа.
function updateVkModeControls() {
  const mode = getAuthMode();
  const isTeams = mode === 'teams';
  const isAccount = mode === 'account';
  const show = (id, on) => {
    const el = document.getElementById(id);
    if (el) el.style.display = on ? '' : 'none';
  };
  show('vk-hashes-row', !isTeams);
  show('vk-gen-row', isAccount);
  show('account-per-hash-row', isAccount);
  const card = document.getElementById('vk-account-card');
  if (card) card.style.display = isAccount ? '' : 'none';
  const ended = document.getElementById('vk-ended-card');
  if (ended) ended.style.display = (isAccount && state.endedVkHashes.length) ? '' : 'none';
  updateVkGenControls();
  updateWorkersHint();
}

// Пользователь сменил режим входа — сразу сохраняем, иначе рестарт приложения
// вернёт режим по умолчанию (VK Teams).
function onAuthModeChange() {
  updateVkModeControls();
  saveConfig();
}

async function persistActiveProfile() {
  const sel = document.getElementById('conn-profile');
  const name = sel ? sel.value : '';
  if (name) {
    const p = collectProfile();
    p.name = name;
    await window.go.main.App.SaveProfile(p);
    const idx = state.connProfiles.findIndex(x => x.name === name);
    if (idx >= 0) state.connProfiles[idx] = p;
    else state.connProfiles.push(p);
    setLoadedProfile(p);
  }
  await saveConfig();
}

async function generateVkHashes(countOverride) {
  const vkAuth = getAuthMode();
  if (vkAuth !== 'account') {
    showToast(vkAuth === 'teams'
      ? 'VK Teams создаёт звонок сам — ссылки не нужны'
      : 'Создание звонков доступно только в режиме «Аккаунт VK»', 'warn');
    return;
  }
  const free = Math.max(0, 10 - vkHashArray().length);
  if (free <= 0) {
    showToast('Уже 10 звонков — лимит VK', 'warn');
    return;
  }
  const inp = document.getElementById('vk-gen-count');
  let count = Number.isFinite(Number(countOverride)) ? Number(countOverride) : parseInt(inp.value, 10);
  if (!Number.isFinite(count) || count < 1) count = 1;
  if (count > free) count = free;
  if (count > 10) count = 10;

  await saveConfig();
  const loginErr = await window.go.main.App.VkEnsureLogin();
  if (loginErr) {
    log('VK: ' + loginErr, 'error');
    showToast('Вход в VK не выполнен: ' + loginErr);
    return;
  }

  const btn = document.getElementById('btn-vk-gen') || document.getElementById('btn-vk-replace');
  setBusy(btn, true, 'Создание...');
  try {
    log(`VK: создаю звонков — ${count}`, 'info');
    const r = await window.go.main.App.VkGenerateHashes(count);
    if (!r || !r.ok) {
      const msg = r && r.error ? r.error : 'не удалось создать звонки VK';
      log('VK: ' + msg, 'error');
      showToast('VK: ' + msg);
      return;
    }
    const hashes = Array.isArray(r.hashes) ? r.hashes : [];
    if (hashes.length) {
      setVkHashes([...vkHashArray(), ...hashes].slice(0, 10).join(','));
      await persistActiveProfile();
      log(`VK: создано звонков — ${hashes.length}`, 'success');
      showToast(`Создано звонков VK: ${hashes.length}`, 'success');
    }
    if (r.warning) {
      log('VK: ' + r.warning, 'warn');
      showToast(r.warning, 'warn');
    }
  } catch (e) {
    log('VK: ' + e, 'error');
    showToast('VK: ' + e);
  } finally {
    setBusy(btn, false);
    updateVkGenControls();
  }
}

function onVkEnded(hashes) {
  // Событие относится к запущенному аккаунт-туннелю; после переключения на
  // Teams его карточка не должна возвращаться.
  if (getAuthMode() !== 'account') {
    state.endedVkHashes = [];
    const card = document.getElementById('vk-ended-card');
    if (card) card.style.display = 'none';
    return;
  }
  state.endedVkHashes = Array.isArray(hashes) ? hashes.filter(Boolean) : [];
  const card = document.getElementById('vk-ended-card');
  const text = document.getElementById('vk-ended-text');
  if (!card || !text) return;
  if (!state.endedVkHashes.length) {
    card.style.display = 'none';
    text.textContent = '';
    return;
  }
  const n = state.endedVkHashes.length;
  text.textContent = `Завершено ${n} ${n === 1 ? 'звонок' : (n < 5 ? 'звонка' : 'звонков')}. Создать новые вместо них?`;
  card.style.display = '';
}

function dismissEndedVkHashes() {
  state.endedVkHashes = [];
  const card = document.getElementById('vk-ended-card');
  if (card) card.style.display = 'none';
}

async function replaceEndedVkHashes() {
  if (getAuthMode() !== 'account') {
    dismissEndedVkHashes();
    showToast('Замена звонков доступна только в режиме «Аккаунт VK»', 'warn');
    return;
  }
  const dead = state.endedVkHashes.slice();
  if (!dead.length) return;
  await saveConfig();
  const count = Math.min(dead.length, 10);
  const prev = await window.go.main.App.VkGenerateHashes(count);
  if (!prev || !prev.ok || !Array.isArray(prev.hashes) || !prev.hashes.length) {
    const msg = prev && prev.error ? prev.error : 'не удалось создать замену';
    log('VK: ' + msg, 'error');
    showToast('VK: ' + msg);
    return;
  }
  const fresh = prev.hashes.slice();
  const list = vkHashArray();
  for (const h of dead) {
    const idx = list.indexOf(h);
    const next = fresh.shift();
    if (idx >= 0) {
      if (next) list[idx] = next;
      else list.splice(idx, 1);
    } else if (next) {
      list.push(next);
    }
  }
  for (const h of fresh) if (list.length < 10) list.push(h);
  setVkHashes(list.slice(0, 10).join(','));
  await persistActiveProfile();
  dismissEndedVkHashes();
  if (prev.warning) {
    log('VK: ' + prev.warning, 'warn');
    showToast(prev.warning, 'warn');
  }
  log(`VK: заменено звонков — ${prev.hashes.length}`, 'success');
  if (state.tunnelRunning) {
    showToast('Новые звонки применятся со следующего подключения', 'warn');
  } else {
    showToast('Звонки заменены — подключаюсь', 'success');
    connect();
  }
}

// ── Deploy лог ───────────────────────────────────────────────────────────────

function deployLog(msg, lv = 'info') {
  const box = document.getElementById('deploy-log-box');
  if (!box) return;
  const ts = new Date().toLocaleTimeString('ru', {hour12: false});
  if (appendLogEntryTo(box, ts, lv, msg)) box.scrollTop = box.scrollHeight;
}

function onDeployLog(entry) {
  const box = document.getElementById('deploy-log-box');
  if (!box) return;
  if (appendLogEntryTo(box, entry.ts, entry.lv, entry.msg)) box.scrollTop = box.scrollHeight;
}

function clearDeployLog() {
  const box = document.getElementById('deploy-log-box');
  if (box) box.innerHTML = '';
}

// ── Переключение вкладок лога ────────────────────────────────────────────────

function switchLogTab(tab) {
  state.activeLogTab = tab;

  document.getElementById('ltab-general').classList.toggle('active', tab === 'general');
  document.getElementById('ltab-conn').classList.toggle('active',    tab === 'conn');

  document.getElementById('general-log-box').style.display = tab === 'general' ? '' : 'none';
  document.getElementById('conn-log-box').style.display    = tab === 'conn'    ? '' : 'none';

  // Фильтр показываем только для общего лога
  document.getElementById('log-filter-row').style.display = tab === 'general' ? '' : 'none';
}

// ── Helpers ───────────────────────────────────────────────────────────────────

function getVal(id) { return (document.getElementById(id) || {}).value || ''; }
function setVal(id, v) { const el = document.getElementById(id); if (el && v) el.value = v; }

function togglePass(id, cb) {
  const el = document.getElementById(id);
  if (el) el.type = cb.checked ? 'text' : 'password';
}

async function pasteInput(id) {
  try {
    const text = await navigator.clipboard.readText();
    setVal(id, text.trim());
  } catch {
    // Clipboard недоступен — ничего не делаем
  }
}

function escHtml(s) {
  return s.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
}

function escAttr(s) {
  return s.replace(/&/g,'&amp;').replace(/"/g,'&quot;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
}

// ── Help text ─────────────────────────────────────────────────────────────────
function helpText(ver) {
  return `WinDTT  v${ver}
WireGuard / RAW over VK TURN — туннель через звонки VK
  VK Teams (по умолчанию): вход и ссылки не нужны — звонок создаётся автоматически.
  Аккаунт VK: вход в отдельном окне; звонки можно создать кнопкой «Создать звонки VK».

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
ПОДКЛЮЧЕНИЕ
  1. Вставьте ссылку → «Разобрать»:
     · wdtt://…  — заполнит форму (VPS, Secret; VK хеш — для аккаунта/анонимного);
     · qwdtt://config?… — импортирует готовый профиль подключения.
     Либо заполните вручную: VPS адрес (IP:PORT), Secret. VK хеш нужен только
     для режимов «Аккаунт VK» и «Анонимно».
  2. Проверьте режим входа (по умолчанию «VK Teams»: вход не требуется).
  3. Нажмите «▶ Подключить».
  4. Для SOCKS5/HTTP/системного прокси используйте вкладку «Прокси».
     WireGuard-конфиг на одноимённой вкладке нужен только для внешнего клиента.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
ПРОКСИ (SOCKS5 + HTTP)
  Запускается на вкладке Прокси, оба протокола одновременно.
  После подключения трафик автоматически идёт через туннель.
  Настройте браузер:
    Firefox: Настройки → Сеть → Ручная настройка прокси
    Chrome:  расширение Proxy SwitchyOmega

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
МАРШРУТИЗАЦИЯ (по правилам)
  Задаёт, куда направлять трафик по правилам.
  Встроенные правила (без скачивания):
    domain:<домен>        — точное совпадение домена
    domain-suffix:<домен> — домен и все поддомены
    keyword:<текст>       — подстрока в домене
    regex:<шаблон>        — регулярное выражение по домену
    cidr:<подсеть>        — IP-подсеть (cidr:10.0.0.0/8)
    ip:<адрес>            — конкретный IP (ip:1.2.3.4)
  Правила из дата-файлов (нужно «Обновить правила»):
    ruleset:geosite-<группа>  — домены из geosite
    ruleset:geoip-<группа>    — подсети из geoip
  Примеры:
    domain-suffix:sobaka.com → block
    keyword:youtube          → proxy
    ruleset:geosite-category-ru → proxy
    ruleset:geoip-private       → direct
  Правила можно вводить без префикса "ruleset:"
  (geosite-... / geoip-...) — он добавляется автоматически.
  Текстовая правка: кнопка «Текст» в карточке правил открывает весь
    список текстом — одна строка на правило: правило = политика
    (можно и ->), # в начале — правило выключено, // — комментарий.
  Политики: block (заблокировать),
    direct (напрямую в обход туннеля),
    proxy (через туннель).
  Правила применяются сверху вниз — первое совпадение.
  Трафик без совпадения идёт по выбору «Трафик по умолчанию»
  (вверху вкладки): proxy / direct / block.
  Кнопка «Обновить правила» скачивает geosite/geoip
  из runetfreedom/russia-v2ray-rules-dat.
  DNS: укажите IP серверов через запятую (1.1.1.1, 8.8.8.8),
    пусто — использовать DNS из конфига сервера.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
DEPLOY
  Устанавливает wdtt-server на ваш VPS.
  Требуется: SSH доступ root; Debian/Ubuntu, CentOS/RHEL/Fedora/AlmaLinux/Rocky, Arch.
  
  Пароль туннеля — обязателен, запомните его.
  Этот же пароль вводится в поле Secret
  при подключении клиента.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
WIREGUARD
  Конфиг загружается автоматически при подключении.
  Кнопки: Открыть · Копировать · Скачать .conf.
  Это экспорт для внешнего WireGuard-клиента; встроенный VPN/RAW работает без него.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
ШАПКА
  Туннель 42ms — статус и пинг туннеля
  трафик 1.24 МБ   — суммарный трафик
  скорость 128 КБ/с — текущая скорость
  12/24 воркеров    — активных/всего
  Локальный прокси (3 соед.) — статус прокси`;
}
