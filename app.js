'use strict';
/* ============ ZeusVPN App v2.0 — real sing-box client ============ */
const $ = s => document.querySelector(s);
const $$ = s => [...document.querySelectorAll(s)];
const LS_KEY = 'zeusvpn_v1';
const SET_KEY = 'zeusvpn_settings_v1';
const state = { servers: [], subs: [] };
let settings = { allowProxy: false, selectedId: '', mode: 'system-proxy', routing: 'rule', autoSelect: false, autoUpdateHours: 0, lastSubUpdate: 0 };

try { settings = { ...settings, ...JSON.parse(localStorage.getItem(SET_KEY) || '{}') }; } catch (e) {}
function saveSettings() { try { localStorage.setItem(SET_KEY, JSON.stringify(settings)); } catch (e) {} }

function load() {
  try {
    const d = JSON.parse(localStorage.getItem(LS_KEY) || '{}');
    state.servers = Array.isArray(d.servers) ? d.servers : [];
    const rawSubs = Array.isArray(d.subs) ? d.subs : [];
    state.subs = rawSubs.map(s => typeof s === 'string' ? { url: s, addedAt: Date.now() } : s).filter(s => s && s.url);
  } catch (e) {}
}
function save() { try { localStorage.setItem(LS_KEY, JSON.stringify({ servers: state.servers, subs: state.subs })); } catch (e) { toast('⚠️ حافظه مرورگر پر است'); } }
const uid = () => Math.random().toString(36).slice(2, 10) + Date.now().toString(36).slice(-4);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

/* ---------- base64 helpers ---------- */
function b64ToUtf8(b64) {
  let b = String(b64).trim().replace(/-/g, '+').replace(/_/g, '/').replace(/\s/g, '');
  while (b.length % 4) b += '=';
  const bin = atob(b);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return new TextDecoder().decode(bytes);
}
function utf8ToB64(str) {
  const bytes = new TextEncoder().encode(str);
  let bin = '';
  const CH = 0x8000;
  for (let i = 0; i < bytes.length; i += CH) bin += String.fromCharCode.apply(null, bytes.subarray(i, i + CH));
  return btoa(bin);
}
function utf8ToB64Url(str) { return utf8ToB64(str).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); }
function looksB64(t) { t = t.trim(); return t.length > 8 && !t.includes('://') && /^[A-Za-z0-9+/\-_=\s]+$/.test(t); }

/* ---------- parsers ---------- */
function parseVmess(raw) {
  try {
    const j = JSON.parse(b64ToUtf8(raw.slice(8)));
    if (!j.add) return null;
    return { proto: 'vmess', name: j.ps || j.remarks || j.add, host: String(j.add), port: +j.port || 443,
      net: j.net || 'tcp', tls: j.tls === 'tls' ? 'tls' : 'none', sni: j.sni || j.host || '', fp: j.fp || '',
      path: j.path || '', hostHeader: j.host || '', uuid: j.id || '', aid: j.aid ?? 0, scy: j.scy || 'auto', raw };
  } catch (e) { return null; }
}
function urlParts(raw) {
  try {
    const u = new URL(raw);
    let name = u.hostname;
    try { name = decodeURIComponent(u.hash.slice(1)) || u.hostname; } catch (e) {}
    let user = u.username || '', pass = u.password || '';
    try { user = decodeURIComponent(user); } catch (e) {}
    try { pass = decodeURIComponent(pass); } catch (e) {}
    return { u, q: u.searchParams, user, pass, name, host: u.hostname, port: +u.port };
  } catch (e) { return null; }
}
function parseVless(raw) {
  const p = urlParts(raw); if (!p || !p.host) return null; const q = p.q;
  return { proto: 'vless', name: p.name, host: p.host, port: p.port || 443, net: q.get('type') || 'tcp',
    tls: q.get('security') || 'none', sni: q.get('sni') || '', fp: q.get('fp') || '', path: q.get('path') || '',
    hostHeader: q.get('host') || '', uuid: p.user, flow: q.get('flow') || '', pbk: q.get('pbk') || '',
    sid: q.get('sid') || '', spx: q.get('spx') || '', raw };
}
function parseTrojan(raw) {
  const p = urlParts(raw); if (!p || !p.host) return null; const q = p.q;
  return { proto: 'trojan', name: p.name, host: p.host, port: p.port || 443, net: q.get('type') || 'tcp',
    tls: q.get('security') || 'tls', sni: q.get('sni') || '', fp: q.get('fp') || '', path: q.get('path') || '',
    hostHeader: q.get('host') || '', password: p.user, raw };
}
function parseHy2(raw) {
  const p = urlParts(raw); if (!p || !p.host) return null; const q = p.q;
  return { proto: 'hy2', name: p.name, host: p.host, port: p.port || 443, net: 'udp', tls: 'tls',
    sni: q.get('sni') || '', auth: p.user && p.pass ? p.user + ':' + p.pass : (p.user || p.pass || ''), raw };
}
function parseTuic(raw) {
  const p = urlParts(raw); if (!p || !p.host) return null; const q = p.q;
  return { proto: 'tuic', name: p.name, host: p.host, port: p.port || 443, net: 'udp', tls: 'tls',
    sni: q.get('sni') || '', uuid: p.user, password: p.pass, raw };
}
function splitHostPort(hp) {
  hp = hp.trim();
  if (hp.startsWith('[')) { const e = hp.indexOf(']'); return [hp.slice(1, e), hp.slice(e + 2)]; }
  const k = hp.lastIndexOf(':'); return k > -1 ? [hp.slice(0, k), hp.slice(k + 1)] : [hp, ''];
}
function parseSS(raw) {
  try {
    let rest = raw.slice(5), name = '', query = '';
    const hi = rest.indexOf('#'); if (hi > -1) { try { name = decodeURIComponent(rest.slice(hi + 1)); } catch (e) {} rest = rest.slice(0, hi); }
    const qi = rest.indexOf('?'); if (qi > -1) { query = rest.slice(qi + 1); rest = rest.slice(0, qi); }
    let method, pass, host, port;
    if (rest.includes('@')) {
      const ai = rest.lastIndexOf('@'), info = rest.slice(0, ai), hp = rest.slice(ai + 1);
      if (info.includes(':')) { const k = info.indexOf(':'); method = decodeURIComponent(info.slice(0, k)); pass = decodeURIComponent(info.slice(k + 1)); }
      else { const dec = b64ToUtf8(info); const k = dec.indexOf(':'); method = dec.slice(0, k); pass = dec.slice(k + 1); }
      [host, port] = splitHostPort(hp);
    } else {
      const dec = b64ToUtf8(rest);
      const m = dec.match(/^([^:]+):([^@]*)@(.+)$/); if (!m) return null;
      method = m[1]; pass = m[2]; [host, port] = splitHostPort(m[3]);
    }
    if (!host || !method) return null;
    return { proto: 'ss', name: name || host, host, port: +port || 443, method, pass, net: 'tcp', tls: 'none', plugin: query, raw };
  } catch (e) { return null; }
}
function parseLink(raw) {
  if (window.ZeusCore) return window.ZeusCore.parseLink(raw);
  raw = raw.trim();
  if (raw.startsWith('vmess://')) return parseVmess(raw);
  if (raw.startsWith('vless://')) return parseVless(raw);
  if (raw.startsWith('trojan://')) return parseTrojan(raw);
  if (raw.startsWith('ss://')) return parseSS(raw);
  if (raw.startsWith('hysteria2://') || raw.startsWith('hy2://')) return parseHy2(raw);
  if (raw.startsWith('tuic://')) return parseTuic(raw);
  return null;
}

/* ---------- import ---------- */
function extractLines(text) {
  text = String(text || '').trim();
  // اگر کل متن یک Base64 چندخطی است، اول رمزگشایی کن
  if (looksB64(text)) {
    try { const dec = b64ToUtf8(text); if (dec.includes('://')) text = dec; } catch (e) {}
  }
  return text.split(/[\r\n\s]+/).map(l => l.trim()).filter(Boolean);
}
function importText(text, opts = {}) {
  const lines = extractLines(text);
  let added = 0, dup = 0, bad = 0;
  for (const l of lines) {
    if (l.startsWith('http://') || l.startsWith('https://')) continue; // لینک اشتراک جداگانه مدیریت می‌شود
    const ex = state.servers.find(s => s.raw === l);
    if (ex) { if (opts.tag && !ex.subUrl) ex.subUrl = opts.tag; dup++; continue; }
    const s = parseLink(l);
    if (s) { s.id = uid(); s.status = ''; s.ms = null; if (opts.tag) s.subUrl = opts.tag; state.servers.push(s); added++; }
    else bad++;
  }
  save(); render(); renderSubs(); updateStats();
  if (!opts.silent) toast(`⚡ ${added} کانفیگ اضافه شد` + (dup ? ` · ${dup} تکراری` : '') + (bad ? ` · ${bad} نامعتبر` : ''));
  return added;
}
async function importSub(url, opts = {}) {
  url = String(url).trim();
  if (!/^https?:\/\//.test(url)) { toast('❌ لینک اشتراک معتبر نیست'); return 0; }
  toast('⏳ در حال دریافت اشتراک...', -1);
  const txt = await fetchSub(url);
  if (!txt) { toast('❌ دریافت اشتراک ناموفق بود — اگر لینک خصوصی است، متن آن را کپی و در تب لینک بچسبان'); return 0; }
  let body = txt.trim();
  if (looksB64(body)) { try { body = b64ToUtf8(body); } catch (e) {} }
  if (opts.replace) {
    state.servers = state.servers.filter(s => s.subUrl !== url);
  }
  const n = importText(body, { silent: true, tag: url });
  if (!state.subs.some(s => s.url === url)) { state.subs.push({ url, addedAt: Date.now() }); save(); }
  renderSubs();
  if (!opts.quiet) toast(n || !opts.replace ? `📡 ${n} کانفیگ از اشتراک دریافت شد` : '📡 اشتراک به‌روز شد (کانفیگ جدیدی نبود)');
  return n;
}
async function fetchSub(url) {
  const tries = [url];
  if (settings.allowProxy) {
    tries.push('https://api.allorigins.win/raw?url=' + encodeURIComponent(url));
    tries.push('https://corsproxy.io/?url=' + encodeURIComponent(url));
  }
  for (const t of tries) {
    try {
      const ctrl = new AbortController();
      const to = setTimeout(() => ctrl.abort(), 15000);
      const r = await fetch(t, { cache: 'no-store', signal: ctrl.signal });
      clearTimeout(to);
      if (!r.ok) continue;
      const txt = await r.text();
      if (txt && txt.trim()) return txt;
    } catch (e) {}
  }
  return null;
}

/* ---------- render ---------- */
function render() {
  const list = $('#srvList'), filter = ($('#inFilter').value || '').toLowerCase();
  const items = state.servers.filter(s =>
    !filter || (s.name + ' ' + s.host + ' ' + s.proto).toLowerCase().includes(filter));
  $('#emptyState').style.display = state.servers.length ? 'none' : '';
  list.innerHTML = items.map(srvHTML).join('');
  $$('.srv [data-act]').forEach(btn => btn.addEventListener('click', onSrvAction));
}
function statusHTML(s) {
  if (s.status === 'testing') return `<span class="status testing"><span class="sdot"></span>در حال تست…</span>`;
  if (s.status === 'ok') return `<span class="status ok"><span class="sdot"></span>پاسخگو ${s.ms != null ? s.ms + 'ms' : ''}</span>`;
  if (s.status === 'bad') return `<span class="status bad"><span class="sdot"></span>عدم پاسخ</span>`;
  return `<span class="status"><span class="sdot"></span>تست نشده</span>`;
}
function srvHTML(s) {
  const sec = s.tls === 'tls' ? 'tls' : (s.tls === 'reality' ? 'reality' : '');
  return `<div class="srv${settings.selectedId === s.id ? ' selected' : ''}" data-id="${s.id}">
    <div class="head">
      <span class="proto ${esc(s.proto)}">${esc(s.proto.toUpperCase())}</span>
      <span class="name" title="${esc(s.name)}">${esc(s.name)}</span>
    </div>
    <div class="meta">
      <span class="m">📍 <b>${esc(s.host)}:${s.port}</b></span>
      <span class="m">🌐 <b>${esc((s.net || 'tcp') + (sec ? ' + ' + sec : ''))}</b>${s.sni ? ` · SNI: <b>${esc(s.sni)}</b>` : ''}</span>
      <span class="m">${statusHTML(s)}</span>
    </div>
    <div class="foot">
      <button class="btn small primary" data-act="connect">${window.__zeusNative ? '⚡ اتصال' : '🚀 ارسال به اپ'}</button>
      <button class="btn small ghost" data-act="select">${settings.selectedId === s.id ? '✅ انتخاب‌شده' : '🎯 انتخاب'}</button>
      <button class="btn small ghost" data-act="test">📶 تست</button>
      <button class="btn small ghost" data-act="qr">🔳 QR</button>
      <button class="btn small ghost" data-act="copy">📋 کپی</button>
      <button class="btn small ghost" data-act="edit">✏️</button>
      <button class="btn small ghost" data-act="json">🧾</button>
      <button class="btn small danger" data-act="del">🗑</button>
    </div>
  </div>`;
}
function onSrvAction(e) {
  const id = e.currentTarget.closest('.srv').dataset.id;
  const s = state.servers.find(x => x.id === id); if (!s) return;
  switch (e.currentTarget.dataset.act) {
    case 'open': openModal(s); break;
    case 'select': selectServer(s.id); break;
    case 'connect': selectServer(s.id); if (window.__zeusNative) toggleConnect(true); else openModal(s); break;
    case 'test': testOne(s); break;
    case 'qr': openModal(s); break;
    case 'copy': copy(s.raw, 'لینک کپی شد ✅'); break;
    case 'edit': {
      const n = prompt('نام جدید کانفیگ:', s.name);
      if (n && n.trim()) { s.name = n.trim(); save(); render(); toast('نام تغییر کرد ✏️'); }
      break;
    }
    case 'json': copyJSON(s); break;
    case 'del': state.servers = state.servers.filter(x => x.id !== id); save(); render(); updateStats(); toast('حذف شد 🗑'); break;
  }
}
function renderSubs() {
  const sec = $('#subSection'); if (!sec) return;
  sec.hidden = state.subs.length === 0;
  $('#subList').innerHTML = state.subs.map(s => {
    const count = state.servers.filter(x => x.subUrl === s.url).length;
    return `<div class="sub-item" data-url="${esc(s.url)}">
      <div class="sub-info">
        <b>📡 اشتراک (${count} کانفیگ)</b>
        <span class="sub-url">${esc(s.url)}</span>
      </div>
      <div class="sub-acts">
        <button class="btn small primary" data-subact="refresh">🔄 به‌روزرسانی</button>
        <button class="btn small ghost" data-subact="qr">🔳 QR / ارسال به اپ</button>
        <button class="btn small danger" data-subact="del">🗑</button>
      </div>
    </div>`;
  }).join('');
  $$('#subList [data-subact]').forEach(b => b.addEventListener('click', onSubAction));
}
async function onSubAction(e) {
  const url = e.currentTarget.closest('.sub-item').dataset.url;
  const act = e.currentTarget.dataset.subact;
  if (act === 'refresh') {
    e.currentTarget.disabled = true;
    await importSub(url, { replace: true });
    e.currentTarget.disabled = false;
  } else if (act === 'qr') {
    openSubModal(url);
  } else if (act === 'del') {
    state.subs = state.subs.filter(s => s.url !== url);
    save(); renderSubs();
    toast('اشتراک از لیست حذف شد (کانفیگ‌هایش باقی ماندند)');
  }
}
function updateStats() {
  $('#stTotal').textContent = state.servers.length;
  $('#stOnline').textContent = state.servers.filter(s => s.status === 'ok').length;
  $('#stProtos').textContent = new Set(state.servers.map(s => s.proto)).size;
  $('#hdStat').textContent = state.servers.length ? `${state.servers.length} کانفیگ` : 'آماده⚡';
}

/* ---------- connectivity tests (reachability) ---------- */
function withTimeout(promise, ms) {
  return new Promise(resolve => {
    const t = setTimeout(() => resolve(null), ms);
    promise.then(v => { clearTimeout(t); resolve(v); }).catch(() => { clearTimeout(t); resolve(null); });
  });
}
function wsTest(s) {
  return new Promise(res => {
    if (!('WebSocket' in window)) return res(null);
    let done = false; const t0 = performance.now();
    let ws;
    const proto = s.tls === 'tls' || s.tls === 'reality' ? 'wss' : 'ws';
    try { ws = new WebSocket(`${proto}://${s.host}:${s.port}${s.path || '/'}`); } catch (e) { return res(null); }
    const to = setTimeout(() => { if (!done) { done = true; try { ws.close(); } catch (e) {} res({ ok: false, ms: Math.round(performance.now() - t0) }); } }, 6000);
    ws.onopen = () => { if (!done) { done = true; clearTimeout(to); try { ws.close(); } catch (e) {} res({ ok: true, ms: Math.round(performance.now() - t0) }); } };
    ws.onerror = () => { if (!done) { done = true; clearTimeout(to); try { ws.close(); } catch (e) {} res({ ok: false, ms: Math.round(performance.now() - t0) }); } };
  });
}
async function testOne(s, rerender = true) {
  s.status = 'testing';
  if (rerender) render();
  const t0 = performance.now();
  let httpOk = false, msHttp = null;
  const secure = s.tls === 'tls' || s.tls === 'reality' || s.proto === 'trojan' || s.proto === 'hy2';
  const scheme = secure ? 'https' : 'http';
  const ctrl = new AbortController();
  const to = setTimeout(() => ctrl.abort(), 6000);
  try {
    await fetch(`${scheme}://${s.host}:${s.port}/`, { mode: 'no-cors', cache: 'no-store', signal: ctrl.signal });
    httpOk = true; msHttp = Math.round(performance.now() - t0);
  } catch (e) {}
  clearTimeout(to);
  const wsRes = (s.net === 'ws') ? await wsTest(s) : null;
  if (httpOk || (wsRes && wsRes.ok)) {
    s.status = 'ok';
    s.ms = wsRes && wsRes.ok ? wsRes.ms : msHttp;
  } else { s.status = 'bad'; s.ms = null; }
  save();
  if (rerender) { render(); updateStats(); }
}
async function testAll() {
  if (!state.servers.length) return toast('اول کانفیگ اضافه کن 🙂');
  toast('📶 در حال تست سرورها…', -1);
  const queue = [...state.servers];
  let done = 0;
  async function worker() {
    while (queue.length) {
      const s = queue.shift();
      await testOne(s, false);
      done++;
      updateStats();
    }
  }
  await Promise.all([worker(), worker(), worker(), worker(), worker()]);
  render(); updateStats();
  const ok = state.servers.filter(s => s.status === 'ok').length;
  toast(`✅ تست تمام شد — ${ok} از ${state.servers.length} سرور پاسخ داد (پاسخ‌دهی پورت ≠ اتصال تونل VPN)`);
}
function sortByPing() {
  if (!state.servers.length) return toast('لیست خالیه');
  state.servers.sort((a, b) => {
    const pa = a.status === 'ok' ? (a.ms ?? 99999) : 100000;
    const pb = b.status === 'ok' ? (b.ms ?? 99999) : 100000;
    return pa - pb;
  });
  save(); render();
  toast('⚡ بر اساس سرعت مرتب شد');
}

/* ---------- exports / deep links ---------- */
function deepLinks(s) {
  const enc = encodeURIComponent, raw = s.raw;
  return [
    { app: '⚡ Happ', scheme: 'happ://open', target: `happ://add/${enc(raw)}` },
    { app: '📦 V2Box', scheme: 'v2box://', target: `v2box://install-config?url=${enc(raw)}` },
    { app: '🟢 v2rayNG', scheme: 'v2rayng://', target: `v2rayng://install-config/?url=${enc(raw)}` },
    { app: '🟣 Hiddify', scheme: 'hiddify://', target: `hiddify://import/${enc(raw)}` }
  ];
}
function subDeepLinks(url) {
  const enc = encodeURIComponent;
  return [
    { app: '⚡ Happ', scheme: 'happ://open', target: `happ://add/${url}` },
    { app: '📦 V2Box', scheme: 'v2box://', target: `v2box://install-sub?url=${enc(url)}` },
    { app: '🟢 v2rayNG', scheme: 'v2rayng://', target: `v2rayng://install-config/?url=${enc(url)}` },
    { app: '🟣 Hiddify', scheme: 'hiddify://', target: `hiddify://import/${enc(url)}` }
  ];
}
function toOutbound(s) {
  const security = s.tls === 'tls' ? 'tls' : (s.tls === 'reality' ? 'reality' : 'none');
  const net = s.net === 'udp' ? 'tcp' : (s.net || 'tcp');
  const stream = { network: net, security };
  if (security === 'tls') stream.tlsSettings = { serverName: s.sni || s.hostHeader || s.host, ...(s.fp ? { fingerprint: s.fp } : {}) };
  if (security === 'reality') stream.realitySettings = { serverName: s.sni || s.host, publicKey: s.pbk || '', shortId: s.sid || '', spiderX: s.spx || '', fingerprint: s.fp || 'chrome' };
  if (net === 'ws') stream.wsSettings = { path: s.path || '/', ...(s.hostHeader ? { headers: { Host: s.hostHeader } } : {}) };
  if (net === 'grpc') stream.grpcSettings = { serviceName: s.path || '' };
  const base = { tag: s.name || s.proto, streamSettings: stream };
  switch (s.proto) {
    case 'vmess': return { ...base, protocol: 'vmess', settings: { vnext: [{ address: s.host, port: s.port,
      users: [{ id: s.uuid, alterId: +s.aid || 0, security: s.scy || 'auto' }] }] } };
    case 'vless': { const u = { id: s.uuid, encryption: 'none' }; if (s.flow) u.flow = s.flow; return { ...base, protocol: 'vless', settings: { vnext: [{ address: s.host, port: s.port, users: [u] }] } }; }
    case 'trojan': return { ...base, protocol: 'trojan', settings: { servers: [{ address: s.host, port: s.port, password: s.password }] } };
    case 'ss': return { ...base, protocol: 'shadowsocks', settings: { servers: [{ address: s.host, port: s.port, method: s.method, password: s.pass }] } };
    default: return null;
  }
}
function copyJSON(s) {
  const o = toOutbound(s);
  if (!o) return toast('⚠️ برای hy2/tuic در این خروجی پشتیبانی نمی‌شود — لینک خام را کپی کن');
  copy(JSON.stringify(o, null, 2), 'JSON کپی شد 🧾');
}
function subB64() { return utf8ToB64(state.servers.map(s => s.raw).join('\n')); }
function exportSub() {
  if (!state.servers.length) return toast('چیزی برای خروجی گرفتن نیست');
  download('zeusvpn-subscription.txt', subB64());
  toast('فایل اشتراک (Base64) دانلود شد 📤');
}
function exportJSON() {
  if (window.ZeusCore && state.servers.length) {
    try {
      const cfg = window.ZeusCore.buildSingBoxConfig(state.servers, {
        mode: settings.mode, routing: settings.routing, autoSelect: settings.autoSelect,
        selectedIndex: Math.max(0, state.servers.findIndex(x => x.id === settings.selectedId)),
        platform: window.__zeusNative ? window.__zeusNative.platform : 'web',
      });
      download('zeusvpn-sing-box.json', JSON.stringify(cfg, null, 2));
      toast('کانفیگ sing-box دانلود شد 🧾'); return;
    } catch (e) { toast('❌ ساخت کانفیگ sing-box ناموفق بود'); return; }
  }
  const out = state.servers.map(toOutbound).filter(Boolean);
  if (!out.length) return toast('پروتکل قابل خروجی JSON پیدا نشد');
  download('zeusvpn-config.json', JSON.stringify({ outbounds: out, remarks: 'ZeusVPN' }, null, 2));
  toast('فایل JSON دانلود شد 🧾');
}
function backup() {
  download('zeusvpn-backup.json', JSON.stringify({ app: 'ZeusVPN', version: 1, exportedAt: new Date().toISOString(), servers: state.servers, subs: state.subs }, null, 2));
  toast('فایل پشتیبان ذخیره شد 💾');
}
function restore(file) {
  const r = new FileReader();
  r.onload = () => {
    try {
      const d = JSON.parse(r.result);
      if (!Array.isArray(d.servers)) throw new Error('bad');
      state.servers = d.servers.filter(s => s && s.raw && parseLink(s.raw));
      state.subs = (d.subs || []).map(s => typeof s === 'string' ? { url: s, addedAt: Date.now() } : s).filter(Boolean);
      save(); render(); renderSubs(); updateStats();
      toast(`✅ ${state.servers.length} کانفیگ بازیابی شد`);
    } catch (e) { toast('❌ فایل پشتیبان معتبر نیست'); }
  };
  r.readAsText(file);
}
function download(name, text) {
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([text], { type: 'text/plain;charset=utf-8' }));
  a.download = name; document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 4000);
}

/* ---------- modal / QR ---------- */
let modalRaw = '', modalLinks = [];
function showQR(title, text, links) {
  modalRaw = text; modalLinks = links;
  $('#qrTitle').textContent = title;
  const box = $('#qrbox'); box.innerHTML = '';
  try { new QRCode(box, { text, width: 224, height: 224, colorDark: '#1e0b38', colorLight: '#ffffff', correctLevel: QRCode.CorrectLevel.M }); }
  catch (e) { box.innerHTML = '<small style="color:#333">QR در دسترس نیست</small>'; }
  $('#appLinks').innerHTML = links.map((l, i) => `<button type="button" class="btn ghost" data-li="${i}">${esc(l.app)}</button>`).join('');
  $$('#appLinks [data-li]').forEach(b => b.addEventListener('click', async () => {
    const l = modalLinks[+b.dataset.li];
    await copy(modalRaw, '');
    toast(`📋 لینک کپی شد — در حال باز کردن ${l.app}…`);
    setTimeout(() => { window.location.href = l.target; }, 150);
    setTimeout(() => { window.location.href = l.scheme; }, 1800);
  }));
  $('#qrModal').classList.add('open');
}
function openModal(s) { showQR(s.name || 'کانفیگ', s.raw, deepLinks(s)); }
function openSubModal(url) { showQR('اشتراک', url, subDeepLinks(url)); }
$('#btnCloseModal').addEventListener('click', () => $('#qrModal').classList.remove('open'));
$('#qrModal').addEventListener('click', e => { if (e.target === $('#qrModal')) $('#qrModal').classList.remove('open'); });
$('#btnCopyRaw').addEventListener('click', () => copy(modalRaw, 'لینک کپی شد ✅'));
$('#btnShareRaw').addEventListener('click', async () => {
  if (navigator.share) { try { await navigator.share({ title: 'ZeusVPN', text: modalRaw }); return; } catch (e) {} }
  copy(modalRaw, 'لینک کپی شد — در اپ مورد نظر Paste کن ✅');
});

/* ---------- clipboard ---------- */
async function copy(text, msg) {
  try { await navigator.clipboard.writeText(text); if (msg) toast(msg); }
  catch (e) {
    const ta = document.createElement('textarea'); ta.value = text; document.body.appendChild(ta);
    ta.select(); try { document.execCommand('copy'); if (msg) toast(msg); } catch (_) { toast('کپی نشد — دستی کپی کن'); }
    ta.remove();
  }
}

/* ---------- toast ---------- */
let toastTimer;
function toast(msg, ms) {
  const t = $('#toast'); t.textContent = msg; t.classList.add('show');
  clearTimeout(toastTimer);
  if (ms === -1) return; // بدون ناپدید شدن خودکار تا پیام بعدی
  toastTimer = setTimeout(() => t.classList.remove('show'), ms || 3400);
}

/* ---------- UI wiring ---------- */
$$('.tab').forEach(t => t.addEventListener('click', () => {
  $$('.tab').forEach(x => x.classList.remove('active')); t.classList.add('active');
  $$('.pane').forEach(p => p.hidden = true);
  $('#pane-' + t.dataset.tab).hidden = false;
}));
$('#btnAdd').addEventListener('click', () => {
  const v = $('#taLinks').value.trim();
  if (!v) return toast('اول لینک کانفیگ بچسبان 🙂');
  if (/^https?:\/\/\S+$/.test(v)) { importSub(v); $('#taLinks').value = ''; return; }
  const n = importText(v); if (n) $('#taLinks').value = '';
});
$('#btnFile').addEventListener('click', () => $('#fileImport').click());
$('#fileImport').addEventListener('change', e => {
  const f = e.target.files[0]; if (!f) return;
  const r = new FileReader();
  r.onload = () => importText(r.result);
  r.readAsText(f); e.target.value = '';
});
$('#chkProxy').checked = !!settings.allowProxy;
$('#chkProxy').addEventListener('change', e => { settings.allowProxy = e.target.checked; saveSettings(); });
$('#btnSub').addEventListener('click', () => {
  const u = $('#inSub').value.trim();
  if (!/^https?:\/\//.test(u)) return toast('لینک اشتراک معتبر نیست');
  importSub(u); $('#inSub').value = '';
});
$('#btnB64').addEventListener('click', () => {
  const v = $('#taB64').value.trim(); if (!v) return toast('متن Base64 خالیه');
  try { importText(b64ToUtf8(v)); $('#taB64').value = ''; }
  catch (e) { toast('❌ Base64 معتبر نبود'); }
});
$('#inFilter').addEventListener('input', render);
$('#btnTestAll').addEventListener('click', testAll);
$('#btnSort').addEventListener('click', sortByPing);
$('#btnExpSub').addEventListener('click', exportSub);
$('#btnCopySub').addEventListener('click', () => {
  if (!state.servers.length) return toast('لیست خالیه');
  copy(subB64(), 'لینک اشتراک Base64 کپی شد 📋');
});
$('#btnExpJson').addEventListener('click', exportJSON);
$('#btnBackup').addEventListener('click', backup);
$('#btnRestore').addEventListener('click', () => $('#fileRestore').click());
$('#fileRestore').addEventListener('change', e => { const f = e.target.files[0]; if (f) restore(f); e.target.value = ''; });
$('#btnUpdateAllSubs').addEventListener('click', async () => {
  if (!state.subs.length) return;
  for (const s of state.subs) await importSub(s.url, { replace: true, quiet: true });
  toast('✅ همه اشتراک‌ها به‌روزرسانی شدند');
});

let clearArm = false, clearTimer;
$('#btnClear').addEventListener('click', () => {
  if (!state.servers.length) return toast('لیست خالیه');
  if (!clearArm) {
    clearArm = true; $('#btnClear').textContent = '⚠️ مطمئنی؟ دوباره بزن';
    clearTimer = setTimeout(() => { clearArm = false; $('#btnClear').textContent = '🗑 پاک‌سازی همه'; }, 3000);
    return;
  }
  clearTimeout(clearTimer); clearArm = false;
  $('#btnClear').textContent = '🗑 پاک‌سازی همه';
  state.servers = []; state.subs = []; save(); render(); renderSubs(); updateStats(); toast('همه پاک شد 🗑');
});

document.addEventListener('keydown', e => { if (e.key === 'Escape') $('#qrModal').classList.remove('open'); });

/* drag & drop */
document.addEventListener('dragover', e => e.preventDefault());
document.addEventListener('drop', e => {
  e.preventDefault();
  const f = e.dataTransfer.files[0];
  if (f) { const r = new FileReader(); r.onload = () => importText(r.result); r.readAsText(f); }
  else { const t = e.dataTransfer.getData('text'); if (t) importText(t); }
});

/* PWA install prompt */
let deferredPrompt = null;
window.addEventListener('beforeinstallprompt', e => {
  e.preventDefault(); deferredPrompt = e;
  const b = $('#btnInstall'); b.hidden = false;
  b.addEventListener('click', async () => {
    if (!deferredPrompt) return;
    deferredPrompt.prompt();
    await deferredPrompt.userChoice;
    deferredPrompt = null; b.hidden = true;
  });
});

/* ---------- boot ---------- */
load(); render(); renderSubs(); updateStats();
if ('serviceWorker' in navigator && location.protocol === 'https:') {
  navigator.serviceWorker.register('./sw.js').catch(() => {});
}
/* ============ v2: native bridge + connect ============ */
function nativeBridge() {
  if (window.ZeusNative && typeof window.ZeusNative.connect === 'function') return window.ZeusNative;
  const a = window.ZeusNativeAndroid;
  if (a && typeof a.connect === 'function') {
    const parse = (txt, fallback) => { try { return JSON.parse(txt); } catch (e) { return fallback; } };
    return {
      platform: 'android',
      connect: async (configJson, options) => parse(a.connect(configJson, JSON.stringify(options || {})), { ok: false, error: 'bridge error' }),
      disconnect: async () => parse(a.disconnect(), { ok: true }),
      status: async () => parse(a.status(), { state: 'disconnected' }),
      // Android always tunnels via VpnService (TUN); no system-proxy mode.
      setSystemProxy: async () => (typeof a.setSystemProxy === 'function'
        ? parse(a.setSystemProxy('false'), { ok: false })
        : { ok: false, error: 'system proxy is not available on Android (TUN only)' }),
      // Log/traffic/status arrive via window.__zeusNativeEvent from native.
      onLog: () => () => {}, onTraffic: () => () => {},
    };
  }
  return null;
}
window.__zeusNative = nativeBridge();

const conn = { state: 'disconnected', up: 0, down: 0, upRate: 0, downRate: 0, connections: 0, startedAt: 0, error: '' };
const trafficHistory = [];
const logLines = [];

function fmtBytes(n) {
  n = +n || 0;
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let i = 0; while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
  return (i ? n.toFixed(2) : Math.round(n)) + ' ' + units[i];
}
function fmtRate(n) { return fmtBytes(n) + '/s'; }
function selectedServer() {
  return state.servers.find(s => s.id === settings.selectedId) || state.servers[0] || null;
}
function selectServer(id) {
  settings.selectedId = id; saveSettings(); render(); renderConnect();
}
function pushLog(line) {
  if (!line) return;
  logLines.push(String(line));
  if (logLines.length > 300) logLines.splice(0, logLines.length - 300);
  const box = $('#logBox');
  if (box) { box.textContent = logLines.join('\n'); box.scrollTop = box.scrollHeight; }
}
window.__zeusNativeEvent = function (type, payload) {
  let data = payload;
  if (typeof payload === 'string') { try { data = JSON.parse(payload); } catch (e) { data = payload; } }
  if (type === 'log') pushLog(typeof data === 'string' ? data : (data && data.message) || '');
  else if (type === 'traffic' && data) { Object.assign(conn, data); renderConnect(); }
  else if (type === 'status' && data) { Object.assign(conn, data); renderConnect(); }
};
function drawChart() {
  const cv = $('#trafficChart'); if (!cv) return;
  const ctx = cv.getContext('2d'); const W = cv.width, H = cv.height;
  ctx.clearRect(0, 0, W, H);
  const grad = ctx.createLinearGradient(0, 0, 0, H);
  grad.addColorStop(0, 'rgba(217,70,239,.45)'); grad.addColorStop(1, 'rgba(56,189,248,.05)');
  const max = Math.max(1024, ...trafficHistory.map(p => Math.max(p.up, p.down)));
  const line = (key, color, fill) => {
    if (trafficHistory.length < 2) return;
    ctx.beginPath();
    trafficHistory.forEach((p, i) => {
      const x = (i / (trafficHistory.length - 1)) * W;
      const y = H - 6 - (p[key] / max) * (H - 18);
      i ? ctx.lineTo(x, y) : ctx.moveTo(x, y);
    });
    ctx.strokeStyle = color; ctx.lineWidth = 2.4; ctx.stroke();
    if (fill) { ctx.lineTo(W, H); ctx.lineTo(0, H); ctx.closePath(); ctx.fillStyle = grad; ctx.fill(); }
  };
  line('down', '#d946ef', true);
  line('up', '#38bdf8', false);
}
function renderConnect() {
  const btn = $('#btnConnect'); if (!btn) return;
  const native = window.__zeusNative;
  const sel = selectedServer();
  btn.classList.toggle('connected', conn.state === 'connected');
  btn.classList.toggle('connecting', conn.state === 'connecting' || conn.state === 'disconnecting');
  btn.setAttribute('aria-pressed', conn.state === 'connected' ? 'true' : 'false');
  $('#connectLabel').textContent =
    conn.state === 'connected' ? 'قطع اتصال' :
    conn.state === 'connecting' ? 'در حال اتصال…' :
    conn.state === 'disconnecting' ? 'در حال قطع…' : 'اتصال';
  $('#connectState').textContent =
    !native ? 'حالت وب — برای اتصال، نسخه نصبی را نصب کن' :
    conn.state === 'connected' ? '✅ متصل' + (conn.mode === 'tun' ? ' (TUN)' : ' (پروکسی سیستمی)') :
    conn.state === 'connecting' ? '⏳ در حال برقراری تونل…' :
    conn.error ? '❌ ' + conn.error : 'قطع — یک سرور انتخاب کن و وصل شو';
  $('#connectNode').textContent = sel ? `${sel.name} · ${sel.host}:${sel.port} · ${String(sel.proto).toUpperCase()}` : 'سروری انتخاب نشده';
  $('#trDown').textContent = fmtRate(conn.downRate);
  $('#trUp').textContent = fmtRate(conn.upRate);
  $('#trDownTotal').textContent = 'مجموع ' + fmtBytes(conn.down);
  $('#trUpTotal').textContent = 'مجموع ' + fmtBytes(conn.up);
  $('#trConns').textContent = (conn.connections || 0) + ' اتصال فعال';
  $('#trTime').textContent = conn.state === 'connected' && conn.startedAt
    ? new Date(Date.now() - conn.startedAt).toISOString().slice(11, 19) : '—';
  $('#webNotice').hidden = !!native;
  $('#platformNote').textContent = native
    ? 'پلتفرم: ' + native.platform + ' · هسته: sing-box'
    : 'پلتفرم: وب (فقط مدیریت کانفیگ)';
  const modeSel = $('#selMode');
  if (native && native.platform === 'android') { modeSel.value = 'tun'; modeSel.disabled = true; }
  drawChart();
}
async function refreshNativeStatus() {
  const native = window.__zeusNative; if (!native) return;
  try {
    const st = await native.status();
    if (st) Object.assign(conn, st);
  } catch (e) {}
  trafficHistory.push({ up: conn.upRate || 0, down: conn.downRate || 0 });
  if (trafficHistory.length > 60) trafficHistory.shift();
  renderConnect();
}
// Poll native status until the tunnel really reaches `target` state.
// Android connect is asynchronous (VPN consent dialog + service start),
// so the UI must never show "connected" before the core confirms it.
async function waitForNativeState(native, target, timeoutMs) {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    let st = null;
    try { st = await native.status(); } catch (e) {}
    if (st && st.state) {
      Object.assign(conn, st);
      if (st.state === target) return st;
      if (target === 'connected' && (st.state === 'error'
          || (st.state === 'disconnected' && st.error))) {
        throw new Error(st.error || 'اتصال برقرار نشد');
      }
    }
    if (Date.now() > deadline) {
      throw new Error(target === 'connected'
        ? 'اتصال طول کشید و تأیید نشد — لاگ را بررسی کن'
        : 'قطع اتصال تأیید نشد');
    }
    renderConnect();
    await new Promise(r => setTimeout(r, 500));
  }
}
async function toggleConnect(forceConnect) {
  const native = window.__zeusNative;
  if (!native) { toast('🌐 در حالت وب تونل ساخته نمی‌شود — نسخه نصبی را نصب کن'); return; }
  if (conn.state === 'connected' && !forceConnect) {
    conn.state = 'disconnecting'; renderConnect();
    try {
      await native.disconnect();
      await waitForNativeState(native, 'disconnected', 15000);
    } catch (e) {}
    conn.state = 'disconnected'; conn.upRate = conn.downRate = 0; conn.startedAt = 0;
    pushLog('[zeus] disconnected'); renderConnect(); toast('اتصال قطع شد');
    return;
  }
  if (conn.state === 'connected' || conn.state === 'connecting') return;
  const sel = selectedServer();
  if (!sel) { toast('اول یک کانفیگ اضافه کن 🙂'); return; }
  if (!window.ZeusCore) { toast('❌ هسته ZeusVPN بارگذاری نشده'); return; }
  const mode = native.platform === 'android' ? 'tun' : settings.mode;
  let config;
  try {
    config = window.ZeusCore.buildSingBoxConfig(state.servers, {
      mode, routing: settings.routing, autoSelect: settings.autoSelect,
      selectedIndex: Math.max(0, state.servers.findIndex(s => s.id === sel.id)),
      platform: native.platform,
      // Loopback-only Clash API: desktop + Android read live traffic from it.
      enableClashApi: true,
    });
  } catch (e) { toast('❌ ' + e.message); return; }
  conn.state = 'connecting'; conn.error = ''; renderConnect();
  pushLog(`[zeus] connecting to ${sel.name} (${mode}/${settings.routing})…`);
  try {
    const res = await native.connect(JSON.stringify(config), {
      mode, routing: settings.routing, nodeTag: sel.name, mixedPort: 2080,
      clashPort: 19090, clashSecret: 'zeusvpn-local',
    });
    if (res && res.ok === false) throw new Error(res.error || 'connect failed');
    // Desktop connect resolves after start; Android resolves when the flow
    // begins (consent dialog may still be open). Either way, only mark
    // connected once native status confirms the tunnel is up.
    const st = await waitForNativeState(native, 'connected', 90000);
    conn.state = 'connected'; conn.mode = mode;
    conn.startedAt = st.startedAt || Date.now();
    pushLog('[zeus] connected ⚡'); toast('✅ وصل شدی ⚡');
  } catch (e) {
    conn.state = 'disconnected'; conn.error = e.message || String(e);
    pushLog('[zeus] connect failed: ' + conn.error);
    toast('❌ اتصال ناموفق: ' + conn.error);
  }
  renderConnect();
  refreshNativeStatus();
}
function initConnectUI() {
  const modeSel = $('#selMode'), routingSel = $('#selRouting'),
    autoChk = $('#chkAuto'), autoUpd = $('#selAutoUpdate');
  if (!modeSel) return;
  modeSel.value = settings.mode || 'system-proxy';
  routingSel.value = settings.routing || 'rule';
  autoChk.checked = !!settings.autoSelect;
  autoUpd.value = String(settings.autoUpdateHours || 0);
  modeSel.addEventListener('change', () => { settings.mode = modeSel.value; saveSettings(); });
  routingSel.addEventListener('change', () => { settings.routing = routingSel.value; saveSettings(); });
  autoChk.addEventListener('change', () => { settings.autoSelect = autoChk.checked; saveSettings(); });
  autoUpd.addEventListener('change', () => { settings.autoUpdateHours = +autoUpd.value; saveSettings(); scheduleAutoUpdate(); });
  $('#btnConnect').addEventListener('click', () => toggleConnect(false));
  $('#btnClearLogs').addEventListener('click', () => { logLines.length = 0; $('#logBox').textContent = ''; });
  const native = window.__zeusNative;
  if (native) {
    if (native.onLog) native.onLog(line => pushLog(typeof line === 'string' ? line : line && line.message));
    if (native.onTraffic) native.onTraffic(t => { if (t) { Object.assign(conn, t); renderConnect(); } });
    refreshNativeStatus();
    setInterval(refreshNativeStatus, 1000);
  }
  renderConnect();
  scheduleAutoUpdate();
}
let autoUpdateTimer = null;
function scheduleAutoUpdate() {
  clearInterval(autoUpdateTimer);
  const hours = +settings.autoUpdateHours || 0;
  if (!hours || !state.subs.length) return;
  const maybeUpdate = async () => {
    if (Date.now() - (settings.lastSubUpdate || 0) < hours * 3600 * 1000) return;
    settings.lastSubUpdate = Date.now(); saveSettings();
    for (const s of state.subs) await importSub(s.url, { replace: true, quiet: true });
    pushLog('[zeus] subscriptions auto-updated');
  };
  maybeUpdate();
  autoUpdateTimer = setInterval(maybeUpdate, 10 * 60 * 1000);
}
initConnectUI();
