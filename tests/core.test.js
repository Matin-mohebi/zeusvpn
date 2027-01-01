'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const core = require('../core.js');

const UUID = '11111111-2222-3333-4444-555555555555';
const vmess = 'vmess://' + Buffer.from(JSON.stringify({
  v: '2', ps: 'VM Node', add: 'vm.example.com', port: '443', id: UUID, aid: '0',
  scy: 'auto', net: 'ws', type: 'none', host: 'cdn.example.com', path: '/ws', tls: 'tls', sni: 'vm.example.com', fp: 'chrome',
})).toString('base64');
const vlessReality = `vless://${UUID}@vl.example.com:443?encryption=none&security=reality&sni=www.microsoft.com&fp=chrome&pbk=PUBLICKEY123&sid=abcd&spx=%2F&flow=xtls-rprx-vision&type=tcp#VL%20Reality`;
const vlessWs = `vless://${UUID}@ws.example.com:8443?security=tls&sni=ws.example.com&type=ws&host=cdn.example.com&path=%2Fray#VL%20WS`;
const vlessGrpc = `vless://${UUID}@grpc.example.com:443?security=tls&type=grpc&serviceName=GunService&sni=grpc.example.com#VL%20gRPC`;
const trojan = 'trojan://secretpass@tr.example.com:443?security=tls&sni=tr.example.com&type=ws&host=cdn.example.com&path=%2Ftj#Trojan%20Node';
const ssPlain = 'ss://' + Buffer.from('aes-256-gcm:sspassword').toString('base64') + '@ss.example.com:8388#SS%20Node';
const ssLegacy = 'ss://' + Buffer.from('chacha20-ietf-poly1305:pw@ss2.example.com:443').toString('base64') + '#SS%20Legacy';
const hy2 = 'hysteria2://hy2pass@hy.example.com:443?sni=hy.example.com&obfs=salamander&obfs-password=obfspw&insecure=1#HY2%20Node';
const tuic = `tuic://${UUID}:tuicpass@tuic.example.com:443?sni=tuic.example.com&congestion_control=bbr&udp_relay_mode=native&alpn=h3#TUIC%20Node`;

test('parses vmess ws+tls', () => {
  const n = core.parseLink(vmess);
  assert.equal(n.proto, 'vmess'); assert.equal(n.host, 'vm.example.com'); assert.equal(n.net, 'ws');
  const o = core.nodeToOutbound(n, 'x');
  assert.equal(o.type, 'vmess'); assert.equal(o.transport.type, 'ws');
  assert.equal(o.transport.headers.Host, 'cdn.example.com');
  assert.equal(o.tls.server_name, 'vm.example.com'); assert.equal(o.tls.utls.fingerprint, 'chrome');
});

test('parses vless reality with flow', () => {
  const n = core.parseLink(vlessReality);
  assert.equal(n.tls, 'reality'); assert.equal(n.pbk, 'PUBLICKEY123'); assert.equal(n.flow, 'xtls-rprx-vision');
  const o = core.nodeToOutbound(n, 'x');
  assert.equal(o.type, 'vless'); assert.equal(o.flow, 'xtls-rprx-vision');
  assert.equal(o.tls.reality.enabled, true); assert.equal(o.tls.reality.public_key, 'PUBLICKEY123');
  assert.equal(o.tls.reality.short_id, 'abcd'); assert.equal(o.transport, undefined);
});

test('parses vless ws and grpc transports', () => {
  const ws = core.nodeToOutbound(core.parseLink(vlessWs), 'x');
  assert.equal(ws.transport.type, 'ws'); assert.equal(ws.transport.path, '/ray');
  const grpcNode = core.parseLink(vlessGrpc);
  // serviceName arrives via params; path may be empty in share links
  const grpc = core.nodeToOutbound({ ...grpcNode, path: grpcNode.params.servicename || '' }, 'x');
  assert.equal(grpc.transport.type, 'grpc'); assert.equal(grpc.transport.service_name, 'GunService');
});

test('parses trojan, ss (both forms), hy2, tuic', () => {
  assert.equal(core.parseLink(trojan).password, 'secretpass');
  const ss = core.parseLink(ssPlain);
  assert.equal(ss.method, 'aes-256-gcm'); assert.equal(ss.host, 'ss.example.com'); assert.equal(ss.port, 8388);
  const legacy = core.parseLink(ssLegacy);
  assert.equal(legacy.method, 'chacha20-ietf-poly1305'); assert.equal(legacy.port, 443);
  const h = core.parseLink(hy2);
  assert.equal(h.auth, 'hy2pass'); assert.equal(h.obfs, 'salamander'); assert.equal(h.insecure, true);
  const ho = core.nodeToOutbound(h, 'x');
  assert.equal(ho.type, 'hysteria2'); assert.equal(ho.obfs.type, 'salamander'); assert.equal(ho.tls.insecure, true);
  const t = core.parseLink(tuic);
  assert.equal(t.uuid, UUID); assert.equal(t.password, 'tuicpass');
  const to = core.nodeToOutbound(t, 'x');
  assert.equal(to.type, 'tuic'); assert.equal(to.congestion_control, 'bbr');
});

test('subscription decoding: plain, base64, junk lines', () => {
  const plain = [vlessReality, trojan, 'not-a-link', 'https://example.com/sub'].join('\n');
  assert.equal(core.parseSubscriptionText(plain).length, 2);
  const b64 = Buffer.from([vmess, hy2, tuic].join('\n')).toString('base64');
  assert.equal(core.parseSubscriptionText(b64).length, 3);
});

test('buildSingBoxConfig: system-proxy + rule routing', () => {
  const nodes = core.parseSubscriptionText([vlessReality, trojan, hy2].join('\n'));
  const cfg = core.buildSingBoxConfig(nodes, { mode: 'system-proxy', routing: 'rule', selectedIndex: 1 });
  assert.equal(cfg.inbounds.length, 1);
  assert.equal(cfg.inbounds[0].type, 'mixed'); assert.equal(cfg.inbounds[0].listen_port, 2080);
  const tags = cfg.outbounds.map(o => o.tag);
  assert.ok(tags.includes('proxy') && tags.includes('auto') && tags.includes('direct') && tags.includes('block'));
  const selector = cfg.outbounds.find(o => o.tag === 'proxy');
  assert.equal(selector.default, nodes[1].name);
  assert.equal(cfg.route.final, 'proxy');
  assert.ok(cfg.route.rules.some(r => r.action === 'hijack-dns'));
  assert.ok(cfg.route.rules.some(r => (r.domain_suffix || []).includes('ir') && r.outbound === 'direct'));
  assert.equal(cfg.experimental.clash_api.external_controller, '127.0.0.1:19090');
  JSON.parse(JSON.stringify(cfg)); // serializable
});

test('buildSingBoxConfig: tun + global + autoSelect, duplicate names', () => {
  const nodes = core.parseSubscriptionText([vlessWs, vlessWs.replace('ws.example.com', 'ws2.example.com')].join('\n'));
  const cfg = core.buildSingBoxConfig(nodes, { mode: 'tun', routing: 'global', autoSelect: true });
  assert.ok(cfg.inbounds.some(i => i.type === 'tun' && i.auto_route));
  assert.equal(cfg.outbounds.find(o => o.tag === 'proxy').default, 'auto');
  const nodeTags = cfg.outbounds.filter(o => o.type === 'vless').map(o => o.tag);
  assert.equal(new Set(nodeTags).size, 2);
  assert.ok(!cfg.route.rules.some(r => (r.domain_suffix || []).includes('ir')));
});

test('buildSingBoxConfig: direct routing and empty input', () => {
  const nodes = core.parseSubscriptionText(trojan);
  const cfg = core.buildSingBoxConfig(nodes, { routing: 'direct', enableClashApi: false });
  assert.equal(cfg.route.final, 'direct');
  assert.equal(cfg.experimental.clash_api, undefined);
  assert.throws(() => core.buildSingBoxConfig([]), /No nodes/);
});

test('buildSingBoxConfig: android uses TUN inbound + loopback clash api for traffic', () => {
  const nodes = core.parseSubscriptionText([vlessReality, hy2].join('\n'));
  const cfg = core.buildSingBoxConfig(nodes, {
    mode: 'tun', platform: 'android', routing: 'rule', enableClashApi: true,
  });
  const tun = cfg.inbounds.find(i => i.type === 'tun');
  assert.ok(tun, 'android config must contain a TUN inbound');
  assert.equal(tun.auto_route, true);
  assert.ok(Array.isArray(tun.address) && tun.address.length >= 1);
  // Native Android service reads live traffic from the loopback Clash API.
  assert.equal(cfg.experimental.clash_api.external_controller, '127.0.0.1:19090');
  assert.ok(cfg.experimental.clash_api.secret);
  assert.equal(cfg.route.auto_detect_interface, true);
});
