'use strict';
/* ZeusVPN desktop — supervises the bundled sing-box core.
   Purple/navy UI is the shared web app; this process owns the tunnel,
   system-proxy state, tray and traffic polling via the Clash API. */
const { app, BrowserWindow, Tray, Menu, ipcMain, nativeImage, shell } = require('electron');
const { spawn, execFile } = require('child_process');
const fs = require('fs');
const path = require('path');
const http = require('http');

const PLATFORM = process.platform === 'win32' ? 'windows' : process.platform === 'darwin' ? 'macos' : 'linux';
let win = null, tray = null;
let core = null, coreRestarts = 0, stopping = false;
let status = { state: 'disconnected', platform: PLATFORM, mode: 'system-proxy',
  up: 0, down: 0, upRate: 0, downRate: 0, connections: 0, startedAt: 0, error: '' };
let lastTotals = null, lastPollAt = 0, pollTimer = null;
let clash = { port: 19090, secret: 'zeusvpn-local' };
let mixedPort = 2080;

const userFile = name => path.join(app.getPath('userData'), name);
function corePath() {
  const name = process.platform === 'win32' ? 'sing-box.exe' : 'sing-box';
  const candidates = [
    path.join(process.resourcesPath || '', 'core', name),
    path.join(__dirname, 'core', name),
  ];
  return candidates.find(p => { try { return fs.existsSync(p); } catch (e) { return false; } }) || candidates[1];
}
function sendLog(line) {
  const text = String(line).replace(/\x1b\[[0-9;]*m/g, '').trimEnd();
  if (!text) return;
  if (win && !win.isDestroyed()) win.webContents.send('zeus:log', text);
}
function sendTraffic() {
  if (win && !win.isDestroyed()) win.webContents.send('zeus:traffic', { ...status });
  updateTray();
}
function exec(cmd, args) {
  return new Promise(resolve => {
    execFile(cmd, args, { timeout: 15000, windowsHide: true }, (err, stdout, stderr) => {
      resolve({ ok: !err, stdout: String(stdout || ''), stderr: String(stderr || ''), err });
    });
  });
}

/* ---------------- system proxy ---------------- */
async function proxySnapshot() {
  const snap = { platform: PLATFORM, values: {} };
  if (PLATFORM === 'windows') {
    for (const name of ['ProxyEnable', 'ProxyServer', 'ProxyOverride']) {
      const r = await exec('reg', ['query', 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings', '/v', name]);
      const m = r.stdout.match(new RegExp(name + '\\s+REG_\\w+\\s+(.+)'));
      snap.values[name] = m ? m[1].trim() : null;
    }
  } else if (PLATFORM === 'macos') {
    const list = await exec('networksetup', ['-listallnetworkservices']);
    snap.services = list.stdout.split('\n').slice(1).map(s => s.trim()).filter(s => s && !s.startsWith('*'));
    for (const svc of snap.services) {
      snap.values[svc] = {};
      for (const kind of ['webproxy', 'securewebproxy', 'socksfirewallproxy']) {
        const r = await exec('networksetup', ['-get' + kind, svc]);
        const get = k => (r.stdout.match(new RegExp(k + ':\\s*(.+)')) || [])[1] || '';
        snap.values[svc][kind] = { enabled: /yes/i.test(get('Enabled')), server: get('Server'), port: get('Port') };
      }
    }
  } else {
    for (const key of [['org.gnome.system.proxy', 'mode'], ['org.gnome.system.proxy.http', 'host'],
      ['org.gnome.system.proxy.http', 'port'], ['org.gnome.system.proxy.https', 'host'],
      ['org.gnome.system.proxy.https', 'port'], ['org.gnome.system.proxy.socks', 'host'],
      ['org.gnome.system.proxy.socks', 'port']]) {
      const r = await exec('gsettings', ['get', key[0], key[1]]);
      snap.values[key.join(' ')] = r.ok ? r.stdout.trim() : null;
    }
  }
  return snap;
}
async function proxyApply(port) {
  const server = '127.0.0.1';
  if (PLATFORM === 'windows') {
    const key = 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings';
    await exec('reg', ['add', key, '/v', 'ProxyEnable', '/t', 'REG_DWORD', '/d', '1', '/f']);
    await exec('reg', ['add', key, '/v', 'ProxyServer', '/t', 'REG_SZ', '/d', `${server}:${port}`, '/f']);
    await exec('reg', ['add', key, '/v', 'ProxyOverride', '/t', 'REG_SZ', '/d', 'localhost;127.*;*.local;<local>', '/f']);
  } else if (PLATFORM === 'macos') {
    const snap = JSON.parse(fs.readFileSync(userFile('proxy-state.json'), 'utf8'));
    for (const svc of snap.services || []) {
      for (const kind of ['webproxy', 'securewebproxy', 'socksfirewallproxy']) {
        await exec('networksetup', ['-set' + kind, svc, server, String(port)]);
        await exec('networksetup', ['-set' + kind + 'state', svc, 'on']);
      }
    }
  } else {
    const set = (schema, key, value) => exec('gsettings', ['set', schema, key, String(value)]);
    await set('org.gnome.system.proxy', 'mode', 'manual');
    for (const proto of ['http', 'https', 'socks']) {
      await set(`org.gnome.system.proxy.${proto}`, 'host', server);
      await set(`org.gnome.system.proxy.${proto}`, 'port', port);
    }
    // KDE (best effort)
    for (const tool of ['kwriteconfig6', 'kwriteconfig5']) {
      await exec(tool, ['--file', 'kioslaverc', '--group', 'Proxy Settings', '--key', 'ProxyType', '1']);
      await exec(tool, ['--file', 'kioslaverc', '--group', 'Proxy Settings', '--key', 'httpProxy', `http://${server}:${port}`]);
      await exec(tool, ['--file', 'kioslaverc', '--group', 'Proxy Settings', '--key', 'httpsProxy', `http://${server}:${port}`]);
      await exec(tool, ['--file', 'kioslaverc', '--group', 'Proxy Settings', '--key', 'socksProxy', `socks://${server}:${port}`]);
    }
  }
}
async function proxyRestore() {
  const marker = userFile('proxy-state.json');
  if (!fs.existsSync(marker)) return;
  let snap;
  try { snap = JSON.parse(fs.readFileSync(marker, 'utf8')); } catch (e) { return; }
  try {
    if (PLATFORM === 'windows') {
      const key = 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings';
      for (const name of ['ProxyEnable', 'ProxyServer', 'ProxyOverride']) {
        const v = snap.values[name];
        if (v === null || v === undefined) await exec('reg', ['delete', key, '/v', name, '/f']);
        else if (name === 'ProxyEnable') await exec('reg', ['add', key, '/v', name, '/t', 'REG_DWORD', '/d', String(parseInt(v, 16) || 0), '/f']);
        else await exec('reg', ['add', key, '/v', name, '/t', 'REG_SZ', '/d', v, '/f']);
      }
    } else if (PLATFORM === 'macos') {
      for (const svc of snap.services || []) {
        for (const kind of ['webproxy', 'securewebproxy', 'socksfirewallproxy']) {
          const prev = (snap.values[svc] || {})[kind] || {};
          if (prev.server) await exec('networksetup', ['-set' + kind, svc, prev.server, prev.port || '0']);
          await exec('networksetup', ['-set' + kind + 'state', svc, prev.enabled ? 'on' : 'off']);
        }
      }
    } else {
      for (const [compound, value] of Object.entries(snap.values)) {
        if (value === null) continue;
        const [schema, key] = compound.split(' ');
        await exec('gsettings', ['set', schema, key, value.replace(/^'|'$/g, '')]);
      }
      for (const tool of ['kwriteconfig6', 'kwriteconfig5']) {
        await exec(tool, ['--file', 'kioslaverc', '--group', 'Proxy Settings', '--key', 'ProxyType', '0']);
      }
    }
  } finally {
    fs.rmSync(marker, { force: true });
  }
}
async function setSystemProxy(enabled, port) {
  if (enabled) {
    if (!fs.existsSync(userFile('proxy-state.json'))) {
      fs.writeFileSync(userFile('proxy-state.json'), JSON.stringify(await proxySnapshot()));
    }
    await proxyApply(port || mixedPort);
  } else {
    await proxyRestore();
  }
  return { ok: true };
}

/* ---------------- core supervision ---------------- */
function clashGet(pathname) {
  return new Promise(resolve => {
    const req = http.get({
      host: '127.0.0.1', port: clash.port, path: pathname, timeout: 3000,
      headers: clash.secret ? { Authorization: 'Bearer ' + clash.secret } : {},
    }, res => {
      let body = '';
      res.on('data', c => { body += c; });
      res.on('end', () => { try { resolve(JSON.parse(body)); } catch (e) { resolve(null); } });
    });
    req.on('error', () => resolve(null));
    req.on('timeout', () => { req.destroy(); resolve(null); });
  });
}
async function pollTraffic() {
  if (!core) return;
  const data = await clashGet('/connections');
  if (data) {
    const now = Date.now();
    const up = data.uploadTotal || 0, down = data.downloadTotal || 0;
    if (lastTotals && now > lastPollAt) {
      const dt = (now - lastPollAt) / 1000;
      status.upRate = Math.max(0, Math.round((up - lastTotals.up) / dt));
      status.downRate = Math.max(0, Math.round((down - lastTotals.down) / dt));
    }
    lastTotals = { up, down }; lastPollAt = now;
    status.up = up; status.down = down;
    status.connections = Array.isArray(data.connections) ? data.connections.length : 0;
  }
  sendTraffic();
}
async function isElevated() {
  if (PLATFORM === 'windows') {
    const r = await exec('net', ['session']);
    return r.ok;
  }
  return typeof process.getuid === 'function' && process.getuid() === 0;
}
async function connect(configJson, options) {
  if (core) return { ok: true, already: true };
  let config;
  try { config = JSON.parse(configJson); } catch (e) { return { ok: false, error: 'invalid config JSON' }; }
  const mode = options.mode || 'system-proxy';
  const bin = corePath();
  if (!fs.existsSync(bin)) {
    return { ok: false, error: 'sing-box core not found — run: npm run fetch-core (desktop/)' };
  }
  if (mode === 'tun' && !(await isElevated())) {
    if (PLATFORM === 'windows') {
      fs.writeFileSync(userFile('last-connect.json'), JSON.stringify({ configJson, options }));
      const exe = process.execPath.replace(/'/g, "''");
      const r = await exec('powershell', ['-NoProfile', '-Command',
        `Start-Process '${exe}' -Verb RunAs -ArgumentList '--zeus-autoconnect'`]);
      if (!r.ok) return { ok: false, error: 'TUN needs administrator rights and elevation was declined. / حالت TUN نیازمند دسترسی مدیر است.' };
      return { ok: false, error: 'Relaunching as administrator for TUN… / در حال اجرای مجدد با دسترسی مدیر…' };
    }
    return { ok: false, error: 'TUN needs root: run ZeusVPN with sudo, or grant the core cap_net_admin (Linux: sudo setcap cap_net_admin+ep <sing-box>). System-proxy mode needs no privileges. / حالت TUN نیازمند دسترسی root است.' };
  }
  const mixed = (config.inbounds || []).find(i => i.type === 'mixed');
  if (mixed) mixedPort = mixed.listen_port || mixedPort;
  const clashApi = config.experimental && config.experimental.clash_api;
  if (clashApi && clashApi.external_controller) {
    clash.port = +String(clashApi.external_controller).split(':').pop() || clash.port;
    clash.secret = clashApi.secret || '';
  }
  const configPath = userFile('sing-box.json');
  fs.writeFileSync(configPath, JSON.stringify(config, null, 2), { mode: 0o600 });
  fs.writeFileSync(userFile('last-connect.json'), JSON.stringify({ configJson, options }));

  stopping = false;
  status = { ...status, state: 'connecting', mode, error: '', up: 0, down: 0, upRate: 0, downRate: 0 };
  lastTotals = null;
  const startCore = () => {
    core = spawn(bin, ['run', '-c', configPath], { windowsHide: true });
    status.pid = core.pid;
    core.stdout.on('data', d => String(d).split('\n').forEach(sendLog));
    core.stderr.on('data', d => String(d).split('\n').forEach(sendLog));
    core.on('error', err => {
      sendLog('[zeus] core error: ' + err.message);
      status.state = 'disconnected'; status.error = err.message; core = null; sendTraffic();
    });
    core.on('exit', async (code) => {
      const wasStopping = stopping;
      core = null;
      clearInterval(pollTimer); pollTimer = null;
      if (!wasStopping && coreRestarts < 5) {
        coreRestarts++;
        sendLog(`[zeus] core exited (${code}), restarting ${coreRestarts}/5…`);
        setTimeout(() => { if (!stopping) startCore(); }, Math.min(1000 * 2 ** coreRestarts, 15000));
        return;
      }
      status.state = 'disconnected'; status.upRate = status.downRate = 0;
      if (!wasStopping) status.error = 'sing-box exited with code ' + code;
      await proxyRestore().catch(() => {});
      sendTraffic();
    });
  };
  startCore();
  // Give the core a moment; surface an immediate crash as a connect error.
  await new Promise(r => setTimeout(r, 900));
  if (!core) return { ok: false, error: status.error || 'sing-box failed to start — see logs' };
  coreRestarts = 0;
  if (mode === 'system-proxy') {
    try { await setSystemProxy(true, mixedPort); }
    catch (e) { sendLog('[zeus] system proxy failed: ' + e.message); }
  }
  status.state = 'connected'; status.startedAt = Date.now();
  pollTimer = setInterval(pollTraffic, 1000);
  pollTraffic();
  sendTraffic();
  return { ok: true };
}
async function disconnect() {
  stopping = true;
  clearInterval(pollTimer); pollTimer = null;
  if (core) {
    const proc = core; core = null;
    proc.kill('SIGTERM');
    setTimeout(() => { try { proc.kill('SIGKILL'); } catch (e) {} }, 4000);
  }
  await proxyRestore().catch(() => {});
  status = { ...status, state: 'disconnected', upRate: 0, downRate: 0, connections: 0, startedAt: 0 };
  sendTraffic();
  return { ok: true };
}

/* ---------------- window / tray ---------------- */
function updateTray() {
  if (!tray) return;
  const connected = status.state === 'connected';
  tray.setToolTip('ZeusVPN — ' + (connected ? 'connected ⚡' : 'disconnected'));
  tray.setContextMenu(Menu.buildFromTemplate([
    { label: connected ? 'قطع اتصال (Disconnect)' : 'اتصال (Connect)', click: async () => {
      if (connected) await disconnect();
      else {
        try {
          const last = JSON.parse(fs.readFileSync(userFile('last-connect.json'), 'utf8'));
          await connect(last.configJson, last.options || {});
        } catch (e) { if (win) { win.show(); win.focus(); } }
      }
    } },
    { label: 'نمایش ZeusVPN', click: () => { if (win) { win.show(); win.focus(); } } },
    { type: 'separator' },
    { label: 'خروج (Quit)', click: async () => { await disconnect(); app.quit(); } },
  ]));
}
function createWindow() {
  win = new BrowserWindow({
    width: 1180, height: 860, minWidth: 380, minHeight: 620,
    title: 'ZeusVPN', backgroundColor: '#070b1f', autoHideMenuBar: true,
    icon: path.join(__dirname, 'web', 'icons', 'icon-512.png'),
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true, nodeIntegration: false, sandbox: true,
    },
  });
  win.webContents.setWindowOpenHandler(({ url }) => {
    if (/^https?:\/\//.test(url)) shell.openExternal(url);
    return { action: 'deny' };
  });
  const index = path.join(__dirname, 'web', 'index.html');
  win.loadFile(fs.existsSync(index) ? index : path.join(__dirname, '..', 'index.html'));
  win.on('closed', () => { win = null; });
}
async function init() {
  await proxyRestore().catch(() => {}); // crash recovery: undo leftover system proxy
  createWindow();
  try {
    const icon = nativeImage.createFromPath(path.join(__dirname, 'web', 'icons', 'icon-192.png'));
    tray = new Tray(icon.resize({ width: 22, height: 22 }));
    updateTray();
    tray.on('click', () => { if (win) { win.show(); win.focus(); } });
  } catch (e) { /* tray is optional */ }
  if (process.argv.includes('--zeus-autoconnect')) {
    try {
      const last = JSON.parse(fs.readFileSync(userFile('last-connect.json'), 'utf8'));
      await connect(last.configJson, last.options || {});
    } catch (e) { sendLog('[zeus] autoconnect failed: ' + e.message); }
  }
}

if (!app.requestSingleInstanceLock()) {
  app.quit();
} else {
  app.on('second-instance', () => { if (win) { win.show(); win.focus(); } });
  app.whenReady().then(init);
  app.on('window-all-closed', () => { /* keep running in tray */ });
  app.on('before-quit', async e => {
    if (core || fs.existsSync(userFile('proxy-state.json'))) {
      e.preventDefault();
      await disconnect().catch(() => {});
      app.exit(0);
    }
  });
  ipcMain.handle('zeus:connect', (_e, configJson, options) => connect(configJson, options || {}));
  ipcMain.handle('zeus:disconnect', () => disconnect());
  ipcMain.handle('zeus:status', () => ({ ...status }));
  ipcMain.handle('zeus:system-proxy', (_e, enabled) => setSystemProxy(enabled, mixedPort));
  ipcMain.handle('zeus:autostart', (_e, enabled) => {
    app.setLoginItemSettings({ openAtLogin: !!enabled, openAsHidden: true });
    return { ok: true, enabled: app.getLoginItemSettings().openAtLogin };
  });
}
