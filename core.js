'use strict';
/* ZeusVPN core — share-link parsing + sing-box config generation.
   Works in browser (window.ZeusCore), Electron, Android WebView and Node (tests). */
(function (root, factory) {
  const api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api;
  root.ZeusCore = api;
})(typeof self !== 'undefined' ? self : globalThis, function () {

  /* ---------- base64 ---------- */
  function b64ToUtf8(b64) {
    let b = String(b64).trim().replace(/-/g, '+').replace(/_/g, '/').replace(/\s/g, '');
    while (b.length % 4) b += '=';
    if (typeof Buffer !== 'undefined') return Buffer.from(b, 'base64').toString('utf8');
    const bin = atob(b); const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return new TextDecoder().decode(bytes);
  }
  function utf8ToB64(str) {
    if (typeof Buffer !== 'undefined') return Buffer.from(str, 'utf8').toString('base64');
    const bytes = new TextEncoder().encode(str); let bin = '';
    for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
    return btoa(bin);
  }
  function looksB64(t) { t = String(t || '').trim(); return t.length > 8 && !t.includes('://') && /^[A-Za-z0-9+/\-_=\s]+$/.test(t); }

  /* ---------- parsing ---------- */
  function urlParts(raw) {
    try {
      const u = new URL(raw);
      let name = u.hostname;
      try { name = decodeURIComponent(u.hash.slice(1)) || u.hostname; } catch (e) {}
      let user = u.username || '', pass = u.password || '';
      try { user = decodeURIComponent(user); } catch (e) {}
      try { pass = decodeURIComponent(pass); } catch (e) {}
      const q = {};
      u.searchParams.forEach((v, k) => { q[k.toLowerCase()] = v; });
      return { u, q, user, pass, name, host: u.hostname.replace(/^\[|\]$/g, ''), port: +u.port };
    } catch (e) { return null; }
  }
  const truthy = v => v === '1' || v === 'true' || v === 'yes';
  function common(p) {
    const q = p.q;
    return {
      name: p.name, host: p.host, port: p.port || 443,
      net: (q.type || 'tcp').toLowerCase(), tls: (q.security || '').toLowerCase(),
      sni: q.sni || q.peer || '', fp: q.fp || '', alpn: q.alpn || '',
      path: q.path || q.servicename || '', hostHeader: q.host || '',
      insecure: truthy(q.allowinsecure) || truthy(q.insecure) || truthy(q.allow_insecure),
      params: q,
    };
  }
  function parseVmess(raw) {
    try {
      const j = JSON.parse(b64ToUtf8(raw.slice(8)));
      if (!j.add) return null;
      return { proto: 'vmess', name: j.ps || j.remarks || j.add, host: String(j.add), port: +j.port || 443,
        net: (j.net || 'tcp').toLowerCase(), tls: j.tls === 'tls' ? 'tls' : 'none',
        sni: j.sni || j.host || '', fp: j.fp || '', alpn: j.alpn || '', path: j.path || '',
        hostHeader: j.host || '', uuid: j.id || '', aid: j.aid ?? 0, scy: j.scy || 'auto',
        insecure: truthy(j.allowInsecure), params: {}, raw };
    } catch (e) { return null; }
  }
  function parseVless(raw) {
    const p = urlParts(raw); if (!p || !p.host) return null; const q = p.q;
    return { proto: 'vless', ...common(p), tls: common(p).tls || 'none', uuid: p.user,
      flow: q.flow || '', pbk: q.pbk || '', sid: q.sid || '', spx: q.spx || '',
      encryption: q.encryption || 'none', packetEncoding: q.packetencoding || q.packet_encoding || '', raw };
  }
  function parseTrojan(raw) {
    const p = urlParts(raw); if (!p || !p.host) return null;
    const c = common(p);
    return { proto: 'trojan', ...c, tls: c.tls || 'tls', password: p.user, raw };
  }
  function parseHy2(raw) {
    const p = urlParts(raw); if (!p || !p.host) return null; const q = p.q;
    return { proto: 'hy2', name: p.name, host: p.host, port: p.port || 443, net: 'udp', tls: 'tls',
      sni: q.sni || '', fp: '', alpn: q.alpn || '', path: '', hostHeader: '',
      insecure: truthy(q.insecure) || truthy(q.allowinsecure),
      auth: p.user && p.pass ? p.user + ':' + p.pass : (p.user || p.pass || ''),
      obfs: q.obfs || '', obfsPassword: q['obfs-password'] || q.obfspassword || '',
      upMbps: +q.upmbps || +q.up || 0, downMbps: +q.downmbps || +q.down || 0,
      hopPorts: q.mport || q.ports || '', params: q, raw };
  }
  function parseTuic(raw) {
    const p = urlParts(raw); if (!p || !p.host) return null; const q = p.q;
    return { proto: 'tuic', name: p.name, host: p.host, port: p.port || 443, net: 'udp', tls: 'tls',
      sni: q.sni || '', fp: '', alpn: q.alpn || 'h3', path: '', hostHeader: '',
      insecure: truthy(q.allow_insecure) || truthy(q.insecure),
      uuid: p.user, password: p.pass,
      congestion: q.congestion_control || q.congestion || 'bbr',
      udpRelayMode: q.udp_relay_mode || 'native', params: q, raw };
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
      const qp = new URLSearchParams(query);
      return { proto: 'ss', name: name || host, host, port: +port || 443, method, pass,
        net: 'tcp', tls: 'none', sni: '', fp: '', alpn: '', path: '', hostHeader: '', insecure: false,
        plugin: qp.get('plugin') || '', params: Object.fromEntries(qp), raw };
    } catch (e) { return null; }
  }
  function parseLink(raw) {
    raw = String(raw || '').trim();
    if (raw.startsWith('vmess://')) return parseVmess(raw);
    if (raw.startsWith('vless://')) return parseVless(raw);
    if (raw.startsWith('trojan://')) return parseTrojan(raw);
    if (raw.startsWith('ss://')) return parseSS(raw);
    if (raw.startsWith('hysteria2://') || raw.startsWith('hy2://')) return parseHy2(raw);
    if (raw.startsWith('tuic://')) return parseTuic(raw);
    return null;
  }
  function extractLinks(text) {
    text = String(text || '').trim();
    if (looksB64(text)) {
      try { const dec = b64ToUtf8(text); if (dec.includes('://')) text = dec; } catch (e) {}
    }
    return text.split(/[\r\n\s]+/).map(l => l.trim()).filter(Boolean);
  }
  function parseSubscriptionText(text) {
    return extractLinks(text).map(parseLink).filter(Boolean);
  }

  /* ---------- sing-box outbound generation ---------- */
  function transportOf(n) {
    const net = (n.net || 'tcp').toLowerCase();
    const path = n.path ? decodeURIComponentSafe(n.path) : '/';
    if (net === 'ws') {
      const t = { type: 'ws', path };
      if (n.hostHeader) t.headers = { Host: n.hostHeader };
      return t;
    }
    if (net === 'grpc') return { type: 'grpc', service_name: (n.path || '').replace(/^\//, '') };
    if (net === 'httpupgrade') {
      const t = { type: 'httpupgrade', path };
      if (n.hostHeader) t.host = n.hostHeader;
      return t;
    }
    if (net === 'http' || net === 'h2') {
      const t = { type: 'http', path };
      if (n.hostHeader) t.host = n.hostHeader.split(',');
      return t;
    }
    if (net === 'quic') return { type: 'quic' };
    return null; // tcp / udp / raw
  }
  function decodeURIComponentSafe(s) { try { return decodeURIComponent(s); } catch (e) { return s; } }
  function tlsOf(n) {
    const sec = (n.tls || '').toLowerCase();
    const needs = sec === 'tls' || sec === 'reality' || n.proto === 'trojan' || n.proto === 'hy2' || n.proto === 'tuic';
    if (!needs) return null;
    const tls = { enabled: true, server_name: n.sni || n.hostHeader || n.host };
    if (n.insecure) tls.insecure = true;
    if (n.alpn) tls.alpn = String(n.alpn).split(',').map(s => s.trim()).filter(Boolean);
    if (n.fp) tls.utls = { enabled: true, fingerprint: n.fp };
    if (sec === 'reality') {
      tls.reality = { enabled: true, public_key: n.pbk || '', short_id: n.sid || '' };
      if (!tls.utls) tls.utls = { enabled: true, fingerprint: n.fp || 'chrome' };
    }
    return tls;
  }
  function nodeToOutbound(n, tag) {
    const base = { tag: tag || n.name || n.proto, server: n.host, server_port: +n.port || 443 };
    const transport = transportOf(n);
    const tls = tlsOf(n);
    let o;
    switch (n.proto) {
      case 'vmess':
        o = { type: 'vmess', ...base, uuid: n.uuid, security: n.scy || 'auto', alter_id: +n.aid || 0 };
        break;
      case 'vless':
        o = { type: 'vless', ...base, uuid: n.uuid };
        if (n.flow) o.flow = n.flow;
        if (n.packetEncoding) o.packet_encoding = n.packetEncoding;
        break;
      case 'trojan':
        o = { type: 'trojan', ...base, password: n.password };
        break;
      case 'ss': {
        o = { type: 'shadowsocks', ...base, method: n.method, password: n.pass };
        if (n.plugin) {
          const [pname, ...rest] = String(n.plugin).split(';');
          o.plugin = pname;
          if (rest.length) o.plugin_opts = rest.join(';');
        }
        break;
      }
      case 'hy2':
        o = { type: 'hysteria2', ...base, password: n.auth };
        if (n.obfs) o.obfs = { type: n.obfs, password: n.obfsPassword || '' };
        if (n.upMbps) o.up_mbps = n.upMbps;
        if (n.downMbps) o.down_mbps = n.downMbps;
        if (n.hopPorts) o.server_ports = String(n.hopPorts).split(',').map(s => s.trim()).filter(Boolean);
        break;
      case 'tuic':
        o = { type: 'tuic', ...base, uuid: n.uuid, password: n.password,
          congestion_control: n.congestion || 'bbr', udp_relay_mode: n.udpRelayMode || 'native' };
        break;
      default:
        return null;
    }
    if (transport && !['hy2', 'tuic', 'ss'].includes(n.proto)) o.transport = transport;
    if (tls) o.tls = tls;
    return o;
  }

  function uniqueTags(nodes) {
    const seen = new Map();
    return nodes.map((n, i) => {
      let tag = String(n.name || n.proto || ('node-' + (i + 1))).trim() || ('node-' + (i + 1));
      if (['proxy', 'auto', 'direct', 'block'].includes(tag)) tag = tag + ' node';
      const count = seen.get(tag) || 0;
      seen.set(tag, count + 1);
      return count ? `${tag} (${count + 1})` : tag;
    });
  }

  const IRAN_SUFFIXES = ['ir'];
  function buildSingBoxConfig(nodes, options) {
    const opts = Object.assign({
      mode: 'system-proxy',          // 'system-proxy' | 'tun'
      routing: 'rule',               // 'global' | 'rule' | 'direct'
      selectedIndex: 0,
      autoSelect: false,
      mixedPort: 2080,
      clashPort: 19090,
      clashSecret: 'zeusvpn-local',
      enableClashApi: true,
      logLevel: 'info',
      dnsRemote: '1.1.1.1',
      dnsLocal: '223.5.5.5',
      tunStack: 'mixed',
      platform: 'desktop',           // 'desktop' | 'android'
    }, options || {});
    const list = (nodes || []).filter(n => n && n.host);
    if (!list.length) throw new Error('No nodes to build config from');
    const tags = uniqueTags(list);
    const nodeOutbounds = list.map((n, i) => nodeToOutbound(n, tags[i])).filter(Boolean);
    nodeOutbounds.forEach(o => { o.domain_resolver = 'dns-local'; });
    if (!nodeOutbounds.length) throw new Error('No supported nodes');
    const nodeTags = nodeOutbounds.map(o => o.tag);
    const selected = nodeTags[Math.min(Math.max(opts.selectedIndex || 0, 0), nodeTags.length - 1)];

    const inbounds = [{
      type: 'mixed', tag: 'mixed-in', listen: '127.0.0.1', listen_port: opts.mixedPort,
    }];
    if (opts.mode === 'tun') {
      inbounds.push({
        type: 'tun', tag: 'tun-in',
        address: ['172.19.0.1/30', 'fdfe:dcba:9876::1/126'],
        mtu: 9000, auto_route: true, strict_route: true, stack: opts.tunStack,
      });
    }

    const rules = [
      { action: 'sniff' },
      { protocol: 'dns', action: 'hijack-dns' },
      { ip_is_private: true, outbound: 'direct' },
    ];
    if (opts.routing === 'rule') {
      rules.push({ domain_suffix: IRAN_SUFFIXES, outbound: 'direct' });
    }

    const config = {
      log: { level: opts.logLevel, timestamp: true },
      dns: {
        servers: [
          { type: 'udp', tag: 'dns-remote', server: opts.dnsRemote, detour: 'proxy' },
          { type: 'udp', tag: 'dns-local', server: opts.dnsLocal },
        ],
        rules: [
          { domain_suffix: IRAN_SUFFIXES, server: 'dns-local' },
        ],
        final: opts.routing === 'direct' ? 'dns-local' : 'dns-remote',
        strategy: 'prefer_ipv4',
      },
      inbounds,
      outbounds: [
        { type: 'selector', tag: 'proxy', outbounds: ['auto', ...nodeTags], default: opts.autoSelect ? 'auto' : selected },
        { type: 'urltest', tag: 'auto', outbounds: nodeTags,
          url: 'https://www.gstatic.com/generate_204', interval: '3m', tolerance: 50 },
        ...nodeOutbounds,
        { type: 'direct', tag: 'direct' },
        { type: 'block', tag: 'block' },
      ],
      route: {
        rules,
        final: opts.routing === 'direct' ? 'direct' : 'proxy',
        auto_detect_interface: true,
        default_domain_resolver: 'dns-local',
      },
      experimental: {
        cache_file: { enabled: true },
      },
    };
    if (opts.enableClashApi) {
      config.experimental.clash_api = {
        external_controller: '127.0.0.1:' + opts.clashPort,
        secret: opts.clashSecret,
        default_mode: opts.routing === 'direct' ? 'direct' : 'rule',
      };
    }
    return config;
  }

  return {
    b64ToUtf8, utf8ToB64, looksB64,
    parseLink, parseVmess, parseVless, parseTrojan, parseSS, parseHy2, parseTuic,
    extractLinks, parseSubscriptionText,
    nodeToOutbound, uniqueTags, buildSingBoxConfig,
    VERSION: '2.0.0',
  };
});
