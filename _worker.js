/**
 * WarpGate v1.3.0 — Industrial Production Edition
 * (Unified WARP + OpenGate Dual-Hop · OpenVPN Handshake Probe · Graceful WARP-Only Fallback · Arcade Runner)
 *
 * 必需绑定：
 *   - KV Namespace: KV
 *   - Secret / Env: ADMIN (后台强密码，强制 >= 8 位)
 * 可选环境变量 / 绑定：
 *   - Env: ADMIN_PATH (自定义后台路径，默认 /admin；设置后前台源码不暴露任何线索)
 *   - Env: WARP_REG_EXTRA (自定义 WARP 注册端点/反代，逗号分隔)
 *   - Env: VPNGATE_MIRROR_URL (备用 VPN Gate CSV 镜像，逗号分隔)
 *   - Send Email Binding: EMAIL + Env ALERT_FROM + Env ALERT_TO
 * 可选触发器 / 建议：
 *   - Cron Trigger: "0 *\/3 * * *"
 *   - Email Routing Rule: warpgate@yourdomain.com -> Send to this Worker
 *   - Compatibility Date: >= 2024-09-01
 *   - Cloudflare WAF Rate Limiting: 对 /api/* 设置 10s 内超过 10 次拦截
 */

const APP_NAME = 'WarpGate';
const APP_VERSION = '1.3.0';
const DEFAULT_ADMIN_PATH = '/admin';
const VPNGATE_API = 'https://www.vpngate.net/api/iphone/';

// 保留 2026 年实测有效的 5 条黄金注册端点，优先最新统一域名并按新到旧降级
const REG_ENDPOINTS = [
  { base: 'https://api.cloudflareclient.com', ver: 'v0a5641', clientVer: 'a-6.38.9-5641', ua: '1.1.1.1/6.38.9-5641 (Android 16.0.0)' },
  { base: 'https://api.devices.cloudflare.com', ver: 'v0a5641', clientVer: 'a-6.38.9-5641', ua: '1.1.1.1/6.38.9-5641 (Android 16.0.0)' },
  { base: 'https://api.cloudflareclient.com', ver: 'v0a4471', clientVer: 'a-6.35-4471', ua: 'WARP for Android' },
  { base: 'https://api.cloudflareclient.com', ver: 'v0a4005', clientVer: 'a-6.30-3596', ua: 'okhttp/3.12.1' },
  { base: 'https://api.cloudflareclient.com', ver: 'v0a2158', clientVer: 'a-6.10-2158', ua: 'okhttp/3.12.1' },
];

const WG_CIDRS = ['162.159.192', '162.159.193', '162.159.195', '162.159.204', '188.114.96', '188.114.97', '188.114.98', '188.114.99'];
const WG_IPV6_PREFIXES = ['2606:4700:100::'];
const WG_PORTS_PRIORITY = [2408, 4500];
const WG_PORTS_SECONDARY = [500, 1701];

const MASQUE_IPS = ['162.159.198.1', '162.159.198.2', '162.159.199.1', '162.159.199.2', '162.159.197.1', '162.159.197.2', '162.159.192.1', '162.159.192.2'];
const MASQUE_H2_CIDRS = ['162.159.198', '162.159.199'];
const MASQUE_IPV6_PREFIXES = ['2606:4700:103::', '2606:4700:104::'];
const MASQUE_PORTS_PRIORITY = [443, 8443, 4443, 4500];
const MASQUE_PORTS_SECONDARY = [500, 1701, 8095];
const MASQUE_URI = 'https://cloudflareaccess.com';
const MASQUE_SNIS = [
  'www.shopify.com', 'www.notion.so', 'www.canva.com',
  'www.gitlab.com', 'www.npmjs.com', 'www.medium.com',
];

const KV_KEYS = {
  WG: 'wg:warp:wg:v1',
  MASQUE: 'wg:warp:masque:v1',
  POOL: 'wg:gate:pool:v1',
  LAST_GOOD: 'wg:gate:lastGood:v1',
  PUBLIC_STATS: 'wg:gate:publicStats:v1',
  REFRESH_BACKOFF: 'wg:gate:backoff:v1',
  BAN_LIST: 'wg:cfg:banList:v1',
  PIN_LIST: 'wg:cfg:pinList:v1',
  SUB_TOKEN: 'wg:auth:subToken',
  SESSION_VER: 'wg:auth:sessionVer:v1',
  SETTINGS: 'wg:cfg:settings:v1',
  AUDIT: 'wg:obs:lastSub:v1',
  WEEKLY: 'wg:obs:weekly:v1',
  LAST_BACKUP_MAIL: 'wg:obs:lastBackupMail:v1',
  LAST_ALERT_MAIL: 'wg:obs:lastCronAlert:v1',
  REFRESH_META: 'wg:obs:refreshMeta:v1',
  FAIL_PREFIX: 'wg:auth:fail:',
};

const COOKIE_NAME = 'wgate_sid';
const SESSION_TTL_SEC = 86400 * 7;
const MAX_FAILS = 5;
const LOCK_TTL_SEC = 900;
const AUDIT_THROTTLE_MS = 3600 * 1000;
const POOL_REFRESH_MS = 3 * 3600 * 1000;
const POOL_STALE_MS = 12 * 3600 * 1000;
const REFRESH_BACKOFF_SEC = 900;
const PUBLIC_STATS_TTL_MS = 5 * 60 * 1000;
const BACKUP_INTERVAL_MS = 7 * 86400 * 1000;
const CRON_ALERT_THROTTLE_MS = 86400 * 1000;
const ROTATE_BUCKET_MS = 6 * 3600 * 1000;
const FETCH_TIMEOUT_MS = 12000;
const MAX_CSV_BYTES = 8 * 1024 * 1024;
const MAX_CSV_LINE_CHARS = 65536;
const MAX_JSON_BYTES = 65536;
const MAX_STORED_CANDIDATES = 48;
const TCP_PROBE_LIMIT = 28;
const TCP_PROBE_CONCURRENCY = 4;
const TCP_PROBE_TIMEOUT_MS = 2500;
const TCP_PROBE_EARLY_STOP = 16;
const TCP_REUSE_MS = 6 * 3600 * 1000;
const TCP_FAIL_COOLDOWN_MS = 2 * 3600 * 1000;
const MAX_PRE_CANDIDATES = 64;
const MAX_PRE_PER_CC = 10;
const CFG_CACHE_TTL_MS = 60 * 1000;
const WEEKLY_ALERT_COOLDOWN_MS = 5 * 60 * 1000;
const MAX_BANS = 200;
const MAX_PINS = 24;
const MIN_ADMIN_LEN = 8;
const DEFAULT_WG_PEER_PUB = 'bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=';
const DEFAULT_MASQUE_PEER_PUB = 'MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEIaU7MToJm9NKp8YfGxR6r+/h4mcG7SxI8tsW8OR1A5tv/zCzVbCRRh2t87/kxnP6lAy0lkr7qYwu+ox+k3dr6w==';
const DEFAULT_PROBE_URL = 'http://www.gstatic.com/generate_204';
const DEFAULT_PREF_CCS = ['JP', 'KR', 'US', 'SG', 'TW', 'DE', 'GB', 'CA'];
const VALID_AWG_MODES = ['balanced', 'strong', 'off'];
const PRIVATE_V4_CIDRS = ['127.0.0.0/8', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '169.254.0.0/16', '100.64.0.0/10', '0.0.0.0/8'];

function ipv4ToInt(host) {
  const s = String(host || '').indexOf(':') !== -1 ? String(host).split(':')[0] : String(host);
  const p = s.split('.');
  if (p.length !== 4) return null;
  let n = 0;
  for (let i = 0; i < 4; i++) {
    if (!/^\d{1,3}$/.test(p[i])) return null;
    const v = parseInt(p[i], 10);
    if (v > 255) return null;
    n = ((n << 8) | v) >>> 0;
  }
  return n;
}

const PRIVATE_V4_COMPILED = PRIVATE_V4_CIDRS.map((c) => {
  const cp = c.split('/');
  const net = ipv4ToInt(cp[0]);
  const bits = parseInt(cp[1], 10);
  const mask = bits === 0 ? 0 : ((~0 << (32 - bits)) >>> 0);
  return { net: ((net & mask) >>> 0), mask };
}).filter((x) => x.net !== null);

const WEAK_PASSWORDS = new Set(['12345678', '123456789', '1234567890', 'password', 'password123', 'admin123', 'admin1234', 'qwerty123', 'letmein123', 'changeme']);

const SEC_HEADERS = {
  'x-content-type-options': 'nosniff', 'x-frame-options': 'DENY', 'referrer-policy': 'no-referrer',
  'strict-transport-security': 'max-age=31536000; includeSubDomains',
  'permissions-policy': 'camera=(), microphone=(), geolocation=()',
  'cross-origin-opener-policy': 'same-origin', 'cross-origin-resource-policy': 'same-origin',
};
const HTML_CSP = "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src 'self' data:; form-action 'self'; base-uri 'none'; frame-ancestors 'none'";

const PENDING_MAP = new WeakMap();
function getPending(env) {
  let p = PENDING_MAP.get(env.KV);
  if (!p) { p = { wg: null, masque: null, refresh: null }; PENDING_MAP.set(env.KV, p); }
  return p;
}
let PUBLIC_STATS_CACHE = { ts: 0, data: null };
const CFG_CACHE = new WeakMap();
const WEEKLY_COOLDOWN = { alerts: 0, subTicks: 0 };
function getKvCache(env) {
  let c = CFG_CACHE.get(env.KV);
  if (!c) { c = { settings: new Map(), lists: new Map(), creds: new Map(), subToken: { ts: 0, value: null } }; CFG_CACHE.set(env.KV, c); }
  return c;
}
function invalidateCfgCache(env, key) {
  const c = env?.KV ? CFG_CACHE.get(env.KV) : null;
  if (!c) return;
  if (!key || key === 'settings') c.settings.clear();
  if (!key) { c.lists.clear(); c.creds.clear(); c.subToken = { ts: 0, value: null }; }
  else if (key !== 'settings') { c.lists.delete(key); c.creds.delete(key); if (key === KV_KEYS.SUB_TOKEN) c.subToken = { ts: 0, value: null }; }
}
async function getKvCredCached(env, key) {
  const c = getKvCache(env), now = Date.now(), cached = c.creds.get(key);
  if (cached && now - cached.ts < CFG_CACHE_TTL_MS) return cached.data;
  const data = await env.KV.get(key, 'json');
  c.creds.set(key, { ts: now, data });
  return data;
}
async function putKvCredCached(env, key, data) {
  await env.KV.put(key, JSON.stringify(data));
  getKvCache(env).creds.set(key, { ts: Date.now(), data });
}
async function getSubTokenCached(env) {
  const c = getKvCache(env), now = Date.now();
  if (c.subToken.value && now - c.subToken.ts < CFG_CACHE_TTL_MS) return c.subToken.value;
  const val = await env.KV.get(KV_KEYS.SUB_TOKEN);
  if (val) c.subToken = { ts: now, value: val };
  return val;
}
async function putSubTokenCached(env, token) {
  await env.KV.put(KV_KEYS.SUB_TOKEN, token);
  getKvCache(env).subToken = { ts: Date.now(), value: token };
}

/* ============================================================================
 *  统一内核层（17 个共享纯函数，同时驱动后端订阅核心与前台小游戏）
 * ============================================================================ */

function fnv1a32(str) {
  let h = 0x811c9dc5;
  for (let i = 0; i < str.length; i++) { h ^= str.charCodeAt(i); h = Math.imul(h, 0x01000193); }
  return h >>> 0;
}
function mulberry32(seed) {
  let a = seed >>> 0;
  return function () {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
function randInt(min, max, rng) {
  if (typeof rng === 'function') { const val = min + Math.floor(rng() * (max - min + 1)); return val > max ? max : val; }
  const arr = new Uint32Array(1); crypto.getRandomValues(arr); return min + (arr[0] % (max - min + 1));
}
function shuffle(arr, rng) {
  for (let i = arr.length - 1; i > 0; i--) { const j = randInt(0, i, rng), tmp = arr[i]; arr[i] = arr[j]; arr[j] = tmp; }
  return arr;
}
function bytesToHex(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i++) { const h = bytes[i].toString(16); out += h.length === 1 ? '0' + h : h; }
  return out;
}
function pickStratifiedWgSlots(cidrsIn, prioIn, secIn, targetCount, rng) {
  const cidrs = shuffle(cidrsIn.slice(), rng), prioPorts = shuffle(prioIn.slice(), rng), secPorts = shuffle(secIn.slice(), rng);
  const selected = [], used = {};
  for (let i = 0; i < cidrs.length && selected.length < targetCount; i++) { const c = cidrs[i], p = prioPorts[i % prioPorts.length]; selected.push({ host: c + '.' + randInt(1, 254, rng), port: p, tier: 'priority', proto: 'AWG' }); used[c + ':' + p] = true; }
  for (let i = 0; i < cidrs.length && selected.length < targetCount; i++) { const c = cidrs[i], p = secPorts[i % secPorts.length]; selected.push({ host: c + '.' + randInt(1, 254, rng), port: p, tier: 'secondary', proto: 'AWG' }); used[c + ':' + p] = true; }
  if (selected.length < targetCount) {
    const rest = [], allPorts = prioIn.concat(secIn);
    for (let ci = 0; ci < cidrsIn.length; ci++) for (let pi = 0; pi < allPorts.length; pi++) { const c = cidrsIn[ci], p = allPorts[pi]; if (!used[c + ':' + p]) rest.push({ cidr: c, port: p, tier: prioIn.indexOf(p) !== -1 ? 'priority' : 'secondary' }); }
    shuffle(rest, rng);
    for (let k = 0; k < rest.length && selected.length < targetCount; k++) selected.push({ host: rest[k].cidr + '.' + randInt(1, 254, rng), port: rest[k].port, tier: rest[k].tier, proto: 'AWG' });
  }
  return selected;
}
function pickStratifiedMasqueSlots(ipsIn, prioIn, secIn, targetCount, rng) {
  const ips = shuffle(ipsIn.slice(), rng), prioPorts = [prioIn[0]].concat(shuffle(prioIn.slice(1), rng)), secPorts = shuffle(secIn.slice(), rng);
  const selected = [], used = {};
  for (let i = 0; i < ips.length && selected.length < targetCount; i++) { const h = ips[i], p = prioPorts[i % prioPorts.length]; selected.push({ host: h, port: p, tier: 'priority', proto: 'MASQUE' }); used[h + ':' + p] = true; }
  for (let i = 0; i < secPorts.length && selected.length < targetCount; i++) { const h = ips[i % ips.length], p = secPorts[i]; selected.push({ host: h, port: p, tier: 'secondary', proto: 'MASQUE' }); used[h + ':' + p] = true; }
  if (selected.length < targetCount && ips.length > 3) {
    const fourth = ips[3], cands = shuffle(prioIn.filter(function (p) { return !used[fourth + ':' + p]; }), rng);
    if (cands.length) { selected.push({ host: fourth, port: cands[0], tier: 'priority', proto: 'MASQUE' }); used[fourth + ':' + cands[0]] = true; }
  }
  if (selected.length < targetCount) {
    const restPrio = [], restSec = [];
    for (let ii = 0; ii < ipsIn.length; ii++) {
      const h = ipsIn[ii];
      for (let pi = 0; pi < prioIn.length; pi++) if (!used[h + ':' + prioIn[pi]]) restPrio.push({ host: h, port: prioIn[pi], tier: 'priority', proto: 'MASQUE' });
      for (let si = 0; si < secIn.length; si++) if (!used[h + ':' + secIn[si]]) restSec.push({ host: h, port: secIn[si], tier: 'secondary', proto: 'MASQUE' });
    }
    shuffle(restPrio, rng); shuffle(restSec, rng);
    const tail = restPrio.concat(restSec);
    for (let k = 0; k < tail.length && selected.length < targetCount; k++) selected.push(tail[k]);
  }
  return selected;
}
function computeAwgParams(b, awgMode) {
  if (awgMode === 'off') return null;
  if (awgMode === 'strong') { const jc = 6 + (b[0] % 5), jmin = 40 + (b[1] % 51); return { jc, jmin, jmax: jmin + 40 + (b[2] % 81), s1: 0, s2: 0, h1: 1, h2: 2, h3: 3, h4: 4 }; }
  const jc = 4 + (b[0] % 3), jmin = 10 + (b[1] % 41); return { jc, jmin, jmax: jmin + 20 + (b[2] % 61), s1: 0, s2: 0, h1: 1, h2: 2, h3: 3, h4: 4 };
}
function scoreNode(n) {
  const s = Number(n.score) || 0, spd = Number(n.speedMbps) || 0, ping = Number(n.pingMs) > 0 ? Number(n.pingMs) : 250;
  const sess = Number(n.sessions) || 0, uptimeH = Number(n.uptimeHours) || 0, seen = Number(n.seenCount) || 0;
  const base = Math.min(45, s / 25000), spdPts = Math.min(35, spd * 0.16), pingPts = Math.max(0, 20 - ping * 0.08);
  const uptimePts = Math.min(12, Math.log1p(uptimeH) * 2.2), survivalPts = Math.min(15, seen * 3);
  const tcpRtt = Number(n.tcpRttMs), tcpPts = n.tcpOk === true ? Math.max(0, 12 - (Number.isFinite(tcpRtt) ? tcpRtt * 0.02 : 0)) : 0;
  const protoPts = n.proto === 'tcp' ? 6 : 0, loadPenalty = Math.min(10, sess * 0.04);
  return Math.max(0, Math.round((base + spdPts + pingPts + uptimePts + survivalPts + tcpPts + protoPts - loadPenalty) * 10) / 10);
}
function selectBalancedNodes(nodes, preferredCcs, maxNodes, protoFilter) {
  const pf = String(protoFilter || 'all').toLowerCase(), filtered = [];
  for (let i = 0; i < nodes.length; i++) { if (pf !== 'all' && nodes[i].proto !== pf) continue; filtered.push(nodes[i]); }
  const byCc = {};
  for (let i = 0; i < filtered.length; i++) { const cc = String(filtered[i].cc || 'XX').toUpperCase(); if (!byCc[cc]) byCc[cc] = []; byCc[cc].push(filtered[i]); }
  const allCcs = Object.keys(byCc);
  for (let ci = 0; ci < allCcs.length; ci++) {
    byCc[allCcs[ci]].sort(function (a, b) { const ds = (Number(b.rank) || 0) - (Number(a.rank) || 0); return ds !== 0 ? ds : (Number(a.pingMs) || 999) - (Number(b.pingMs) || 999); });
  }
  const orderedCcs = [], seenCc = {};
  for (let i = 0; i < preferredCcs.length; i++) { const c = String(preferredCcs[i]).toUpperCase(); if (byCc[c] && !seenCc[c]) { orderedCcs.push(c); seenCc[c] = true; } }
  const restCcs = allCcs.filter(function (c) { return !seenCc[c]; });
  restCcs.sort(function (a, b) { return (byCc[b][0].rank || 0) - (byCc[a][0].rank || 0); });
  for (let i = 0; i < restCcs.length; i++) orderedCcs.push(restCcs[i]);
  const picked = []; let round = 0, added = true;
  while (picked.length < maxNodes && added) {
    added = false;
    for (let i = 0; i < orderedCcs.length && picked.length < maxNodes; i++) { const bucket = byCc[orderedCcs[i]]; if (round < bucket.length) { picked.push(bucket[round]); added = true; } }
    round++;
  }
  return picked;
}
function parseCsvLine(line) {
  const out = []; let cur = '', inQuote = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (inQuote) { if (ch === '"' && line[i + 1] === '"') { cur += '"'; i++; } else if (ch === '"') inQuote = false; else cur += ch; }
    else { if (ch === '"') inQuote = true; else if (ch === ',') { out.push(cur); cur = ''; } else cur += ch; }
  }
  out.push(cur); return out;
}
function extractTagBlock(text, tag) {
  const open = '<' + tag + '>';
  const close = '</' + tag + '>';
  const i1 = text.indexOf(open);
  if (i1 === -1) return '';
  const i2 = text.indexOf(close, i1 + open.length);
  if (i2 === -1) return '';
  return text.slice(i1 + open.length, i2).trim();
}
function parseOvpn(ovpnText, fallbackIp) {
  const t = ovpnText.replace(/\r\n/g, '\n'), rm = t.match(/^\s*remote\s+([^\s]+)\s+(\d+)/m);
  const server = rm ? rm[1].trim() : fallbackIp, port = rm ? parseInt(rm[2], 10) : 0;
  if (!server || !Number.isFinite(port) || port < 1 || port > 65535) return null;
  const pm = t.match(/^\s*proto\s+([^\s#;]+)/m), proto = (pm ? pm[1] : 'tcp').toLowerCase().indexOf('udp') === 0 ? 'udp' : 'tcp';
  const ca = extractTagBlock(t, 'ca'), cert = extractTagBlock(t, 'cert'), key = extractTagBlock(t, 'key');
  if (ca.indexOf('BEGIN CERTIFICATE') === -1 || !cert || !key) return null;
  const tlsAuth = extractTagBlock(t, 'tls-auth'), tlsCrypt = extractTagBlock(t, 'tls-crypt'), tlsCryptV2 = extractTagBlock(t, 'tls-crypt-v2');
  const kdMatch = t.match(/^\s*key-direction\s+([01])/m), cipherMatch = t.match(/^\s*cipher\s+([^\s#;]+)/m);
  const dcMatch = t.match(/^\s*data-ciphers\s+([^\r\n#;]+)/m), dcfMatch = t.match(/^\s*data-ciphers-fallback\s+([^\s#;]+)/m);
  const authMatch = t.match(/^\s*auth\s+([^\s#;]+)/m), compMatch = t.match(/^\s*comp-lzo(?:\s+([^\s#;]+))?/m);
  const cipher = cipherMatch ? cipherMatch[1].trim().toUpperCase() : 'AES-128-CBC', isCbc = cipher.indexOf('CBC') !== -1;
  const auth = authMatch ? authMatch[1].trim().toUpperCase() : (isCbc ? 'SHA1' : 'SHA256');
  const dataCiphers = dcMatch ? dcMatch[1].trim().split(/[:\s,]+/).filter(Boolean).map(function (s) { return s.toUpperCase(); }) : (cipher ? [cipher] : []);
  const dataCiphersFallback = dcfMatch ? dcfMatch[1].trim().toUpperCase() : (isCbc ? cipher : '');
  const compLzo = compMatch ? (compMatch[1] ? compMatch[1].trim().toLowerCase() : 'yes') : '';
  return { server, port, proto, cipher, auth, dataCiphers, dataCiphersFallback, compLzo, keyDirection: kdMatch ? kdMatch[1] : '', ca, cert, key, tlsAuth, tlsCrypt, tlsCryptV2 };
}
function internBlob(dict, prefix, value, memo) {
  if (!value) return '';
  if (memo && memo.has(value)) return memo.get(value);
  const h = fnv1a32(value);
  const id = prefix + '_' + bytesToHex(new Uint8Array([(h >>> 24) & 255, (h >>> 16) & 255, (h >>> 8) & 255, h & 255, value.length & 255]));
  if (!dict[id]) dict[id] = value;
  if (memo) memo.set(value, id);
  return id;
}
function matchIpv4Cidr(host, cidr) {
  const ip = ipv4ToInt(host);
  if (ip === null) return false;
  const cp = String(cidr || '').split('/');
  if (cp.length !== 2) return false;
  const net = ipv4ToInt(cp[0]);
  const bits = parseInt(cp[1], 10);
  if (net === null || !Number.isFinite(bits) || bits < 0 || bits > 32) return false;
  const mask = bits === 0 ? 0 : ((~0 << (32 - bits)) >>> 0);
  return ((ip & mask) >>> 0) === ((net & mask) >>> 0);
}
function buildRuleSet(rulesMode, adBlock, splitMode) {
  const lan = ['IP-CIDR,127.0.0.0/8,DIRECT,no-resolve', 'IP-CIDR,10.0.0.0/8,DIRECT,no-resolve', 'IP-CIDR,172.16.0.0/12,DIRECT,no-resolve', 'IP-CIDR,192.168.0.0/16,DIRECT,no-resolve', 'IP-CIDR,169.254.0.0/16,DIRECT,no-resolve', 'IP-CIDR,100.64.0.0/10,DIRECT,no-resolve', 'IP-CIDR6,::1/128,DIRECT,no-resolve', 'IP-CIDR6,fc00::/7,DIRECT,no-resolve', 'IP-CIDR6,fe80::/10,DIRECT,no-resolve'];
  if (rulesMode === 'minimal') return lan.concat(['MATCH,节点选择']);
  const out = ['GEOSITE,private,DIRECT'].concat(lan);
  if (adBlock) out.push('GEOSITE,category-ads-all,🛡️ 广告拦截');
  if (splitMode) {
    out.push(
      'GEOSITE,openai,节点选择',
      'GEOSITE,category-ai-!cn,节点选择',
      'GEOSITE,youtube,WARP直连',
      'GEOSITE,github,WARP直连',
      'GEOSITE,onedrive,WARP直连',
      'GEOSITE,steam,WARP直连',
      'GEOSITE,spotify,WARP直连'
    );
  }
  out.push('GEOSITE,geolocation-!cn,节点选择', 'GEOSITE,cn,DIRECT', 'GEOIP,CN,DIRECT,no-resolve', 'MATCH,节点选择');
  return out;
}

/* ========================= 脱敏统计与周报计数 ========================= */

function sanitizePublicStatsForView(raw) {
  if (!raw || typeof raw !== 'object') return null;
  const safeCc = {}, src = raw.countries && typeof raw.countries === 'object' ? raw.countries : {};
  for (const cc of Object.keys(src)) {
    if (!/^[A-Z]{2}$/.test(cc)) continue;
    const b = src[cc] || {};
    safeCc[cc] = { count: Number(b.count) || 0, avgMbps: Number(b.avgMbps) || 0, avgPing: Number(b.avgPing) || 0, avgUptimeH: Number(b.avgUptimeH) || 0, tcpAliveRate: typeof b.tcpAliveRate === 'number' ? b.tcpAliveRate : null };
  }
  return { updatedAt: typeof raw.updatedAt === 'string' ? raw.updatedAt : null, poolCount: Number(raw.poolCount) || 0, totalParsed: Number(raw.totalParsed) || 0, tcpProbed: Number(raw.tcpProbed) || 0, tcpAlive: Number(raw.tcpAlive) || 0, blobDedupPct: Number(raw.blobDedupPct) || 0, countries: safeCc };
}
async function getPublicStatsCached(env) {
  const now = Date.now();
  if (PUBLIC_STATS_CACHE.data && now - PUBLIC_STATS_CACHE.ts < PUBLIC_STATS_TTL_MS) return PUBLIC_STATS_CACHE.data;
  try { const clean = sanitizePublicStatsForView(await env.KV.get(KV_KEYS.PUBLIC_STATS, 'json')); PUBLIC_STATS_CACHE = { ts: now, data: clean }; return clean; }
  catch (e) { console.error('[WarpGate publicStats]', e?.message || e); return PUBLIC_STATS_CACHE.data || null; }
}
async function bumpWeekly(env, field) {
  if (field === 'alerts' || field === 'subTicks') {
    const now = Date.now();
    if (now - (WEEKLY_COOLDOWN[field] || 0) < WEEKLY_ALERT_COOLDOWN_MS) return;
    WEEKLY_COOLDOWN[field] = now;
  }
  try {
    const cur = (await env.KV.get(KV_KEYS.WEEKLY, 'json')) || { since: new Date().toISOString(), refreshOk: 0, refreshFail: 0, alerts: 0, subTicks: 0 };
    cur[field] = (Number(cur[field]) || 0) + 1;
    await env.KV.put(KV_KEYS.WEEKLY, JSON.stringify(cur));
  } catch (e) { console.error('[WarpGate weekly]', e?.message || e); }
}

/* ========================= Worker 入口 ========================= */

function normalizeAdminPath(raw) {
  let p = String(raw || DEFAULT_ADMIN_PATH).trim();
  if (!p.startsWith('/')) p = '/' + p;
  if (p.length > 1 && p.endsWith('/')) p = p.slice(0, -1);
  if (p === '/' || p === '/api' || p.startsWith('/api/') || p === '/sub' || p === '/health') return DEFAULT_ADMIN_PATH;
  return p;
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url), path = url.pathname, method = request.method;
    const adminPath = normalizeAdminPath(env.ADMIN_PATH), isCustomAdminPath = adminPath !== DEFAULT_ADMIN_PATH;

    if (!env.KV) return textResp('Misconfigured: Missing KV binding named "KV".', 500);
    const adminPwd = String(env.ADMIN || '');
    if (adminPwd.length < MIN_ADMIN_LEN || WEAK_PASSWORDS.has(adminPwd.toLowerCase())) {
      return textResp(`Misconfigured: ADMIN secret must be at least ${MIN_ADMIN_LEN} chars and not a common weak password.`, 500);
    }

    try {
      if (path === '/' || path === '/index.html') {
        if (method !== 'GET' && method !== 'HEAD') return textResp('Method Not Allowed', 405);
        const headers = { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-cache', 'content-security-policy': HTML_CSP, ...SEC_HEADERS };
        if (method === 'HEAD') return new Response(null, { status: 200, headers });
        return new Response(buildGameHtml('wgate-' + Math.floor(Date.now() / ROTATE_BUCKET_MS), isCustomAdminPath, await getPublicStatsCached(env)), { headers });
      }
      if (path === adminPath || path === adminPath + '/') {
        if (method !== 'GET' && method !== 'HEAD') return textResp('Method Not Allowed', 405);
        const headers = { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store', 'content-security-policy': HTML_CSP, ...SEC_HEADERS };
        if (method === 'HEAD') return new Response(null, { status: 200, headers });
        return new Response(buildAdminHtml(adminPath), { headers });
      }
      if (path === '/health') {
        if (method !== 'GET' && method !== 'HEAD') return textResp('Method Not Allowed', 405);
        const [wg, mq, pool, lastRefresh] = await Promise.all([getKvCredCached(env, KV_KEYS.WG), getKvCredCached(env, KV_KEYS.MASQUE), env.KV.get(KV_KEYS.POOL, 'json'), env.KV.get(KV_KEYS.REFRESH_META, 'json')]);
        const wgReady = isValidWgCred(wg), mqReady = isValidMasqueCred(mq);
        const poolCount = Array.isArray(pool?.nodes) ? pool.nodes.length : 0;
        const poolAgeMin = pool?.ts ? Math.round((Date.now() - pool.ts) / 60000) : null;
        const healthy = (wgReady || mqReady) && poolCount >= 4 && (poolAgeMin !== null && poolAgeMin <= POOL_STALE_MS / 60000);
        const status = url.searchParams.get('strict') === '1' && !healthy ? 503 : 200;
        if (method === 'HEAD') return new Response(null, { status, headers: { 'cache-control': 'no-store', ...SEC_HEADERS } });
        return jsonResp({ ok: true, healthy, app: APP_NAME, version: APP_VERSION, wgReady, masqueReady: mqReady, poolCount, poolAgeMin, tcpProbed: pool?.tcpProbed || 0, tcpAlive: pool?.tcpAlive || 0, lastRefresh: lastRefresh || null, emailReady: isEmailConfigured(env), ts: new Date().toISOString() }, status);
      }
      if (path === '/sub') {
        if (method !== 'GET' && method !== 'HEAD') return textResp('Method Not Allowed', 405);
        return await handleSub(request, env, url, ctx);
      }
      if (path === '/api/login') {
        if (method !== 'POST') return jsonResp({ error: 'Method Not Allowed' }, 405);
        if (!checkSameOrigin(request, url)) return jsonResp({ error: 'Forbidden (Origin mismatch)' }, 403);
        return await handleLogin(request, env, ctx);
      }
      if (path === '/api/logout') {
        if (method !== 'POST') return jsonResp({ error: 'Method Not Allowed' }, 405);
        if (!checkSameOrigin(request, url)) return jsonResp({ error: 'Forbidden (Origin mismatch)' }, 403);
        return jsonResp({ ok: true, scope: 'current' }, 200, { 'set-cookie': `${COOKIE_NAME}=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0` });
      }
      if (path.startsWith('/api/')) {
        const auth = await verifySession(request, env, ctx);
        if (!auth.ok) return jsonResp({ error: auth.locked ? 'Too Many Requests' : 'Unauthorized' }, auth.locked ? 429 : 401);
        if (method === 'POST' && auth.mode === 'cookie' && !checkSameOrigin(request, url)) return jsonResp({ error: 'Forbidden (Origin mismatch)' }, 403);

        if (path === '/api/status' && method === 'GET') return await handleStatus(env, url, adminPath);
        if (path === '/api/sub/preview' && method === 'GET') return await handleSubPreview(env, url);
        if (path === '/api/diag' && method === 'GET') return await handleDiag(request, env, url.hostname);
        if (path === '/api/sessions/revoke' && method === 'POST') {
          const ver = await bumpSessionVersion(env);
          ctx.waitUntil(sendSecurityAlert(env, request, '已全部踢下线', `会话版本递增至 v${ver}，所有旧 Cookie 已作废。`));
          return jsonResp({ ok: true, sessionVer: ver }, 200, { 'set-cookie': `${COOKIE_NAME}=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0` });
        }
        if (path === '/api/warp/register' && method === 'POST') {
          const body = await safeJson(request); if (body === null) return jsonResp({ error: 'Invalid or oversized JSON' }, 400);
          const type = ['all', 'wg', 'masque'].includes(body?.type) ? body.type : 'all';
          const resp = await handleWarpRegister(env, type);
          ctx.waitUntil(sendSecurityAlert(env, request, 'WARP 载体凭证重新注册', `类型：${type}`));
          return resp;
        }
        if (path === '/api/pool/refresh' && method === 'POST') {
          const pool = await refreshPool(env);
          ctx.waitUntil(sendSecurityAlert(env, request, 'OpenGate 节点池已手动刷新', `缓存 ${pool.nodes.length} 节点（存活 ${pool.tcpAlive}/${pool.tcpProbed}）。`));
          return jsonResp({ ok: true, count: pool.nodes.length, tcpProbed: pool.tcpProbed, tcpAlive: pool.tcpAlive, countries: pool.countries, updatedAt: pool.updatedAt });
        }
        if (path === '/api/bans/add' && method === 'POST') return await handleListMutate(request, env, KV_KEYS.BAN_LIST, 'bans', MAX_BANS, 'add');
        if (path === '/api/bans/remove' && method === 'POST') return await handleListMutate(request, env, KV_KEYS.BAN_LIST, 'bans', MAX_BANS, 'remove');
        if (path === '/api/pins/add' && method === 'POST') return await handleListMutate(request, env, KV_KEYS.PIN_LIST, 'pins', MAX_PINS, 'add');
        if (path === '/api/pins/remove' && method === 'POST') return await handleListMutate(request, env, KV_KEYS.PIN_LIST, 'pins', MAX_PINS, 'remove');
        if (path === '/api/settings' && method === 'GET') return jsonResp({ ok: true, settings: await getSettings(env, url.hostname) });
        if (path === '/api/settings' && method === 'POST') {
          const body = await safeJson(request); if (body === null) return jsonResp({ error: 'Invalid or oversized JSON' }, 400);
          const current = await getSettings(env, url.hostname);
          const settings = sanitizeSettings({ ...body, seedEpoch: current.seedEpoch }, url.hostname);
          await env.KV.put(KV_KEYS.SETTINGS, JSON.stringify(settings));
          invalidateCfgCache(env, 'settings');
          return jsonResp({ ok: true, settings });
        }
        if (path === '/api/seed/rotate' && method === 'POST') {
          const current = await getSettings(env, url.hostname), next = { ...current, seedEpoch: current.seedEpoch + 1 };
          await env.KV.put(KV_KEYS.SETTINGS, JSON.stringify(next));
          invalidateCfgCache(env, 'settings');
          return jsonResp({ ok: true, seedEpoch: next.seedEpoch, settings: next });
        }
        if (path === '/api/token/reset' && method === 'POST') {
          const subToken = await resetSubToken(env);
          ctx.waitUntil(sendSecurityAlert(env, request, '订阅 Token 已重置', '旧订阅链接已失效，请更新客户端。'));
          return jsonResp({ ok: true, subToken });
        }
        if (path === '/api/keys/export' && method === 'GET') return jsonResp({ ok: true, backup: await buildBackupObject(env, url.hostname) });
        if (path === '/api/keys/import' && method === 'POST') {
          const out = await handleImport(request, env, url.hostname);
          if (out.ok) ctx.waitUntil(sendSecurityAlert(env, request, '备份已导入覆盖 KV', '管理员刚刚导入了配置/凭证备份。'));
          return out;
        }
        if (path === '/api/email/test' && method === 'POST') {
          if (!isEmailConfigured(env)) return jsonResp({ error: '未配置 EMAIL / ALERT_FROM / ALERT_TO' }, 400);
          const r = await sendMail(env, { subject: `[${APP_NAME}] 测试邮件`, text: `来自 ${APP_NAME} v${APP_VERSION} (${url.origin}) 的测试邮件。\n时间：${new Date().toISOString()}` });
          return jsonResp({ ok: true, messageId: r?.messageId || '' });
        }
        if (path === '/api/email/backup' && method === 'POST') {
          if (!isEmailConfigured(env)) return jsonResp({ error: '未配置 EMAIL / ALERT_FROM / ALERT_TO' }, 400);
          const r = await sendBackupEmail(env, url.hostname, '手动触发周报与备份');
          return jsonResp({ ok: true, messageId: r.messageId, sentAt: r.sentAt });
        }
        return jsonResp({ error: 'Not found' }, 404);
      }
      return textResp('Not Found', 404);
    } catch (err) {
      console.error('[WarpGate fetch]', err?.message || err);
      return jsonResp({ error: err?.message || 'Internal Server Error' }, 500);
    }
  },

  async scheduled(_event, env, ctx) {
    if (!env.KV) return;
    ctx.waitUntil((async () => {
      const notes = []; let hadError = false;
      try {
        const [wg, mq] = await Promise.all([getKvCredCached(env, KV_KEYS.WG), getKvCredCached(env, KV_KEYS.MASQUE)]);
        if (!isValidWgCred(wg)) {
          try { await putKvCredCached(env, KV_KEYS.WG, await registerWireGuard(env)); notes.push('WireGuard 凭证缺失，已自动补注册。'); }
          catch (e) { hadError = true; notes.push(`WG 补注册失败: ${e.message}`); console.error('[WarpGate cron wg]', e?.message || e); }
        }
        if (!isValidMasqueCred(mq)) {
          try { await putKvCredCached(env, KV_KEYS.MASQUE, await registerMasque(env)); notes.push('MASQUE 凭证缺失，已自动补注册。'); }
          catch (e) { hadError = true; notes.push(`MASQUE 补注册失败: ${e.message}`); console.error('[WarpGate cron mq]', e?.message || e); }
        }
        try { await refreshPool(env); }
        catch (e) { hadError = true; notes.push(`OpenGate 刷新失败(保留旧缓存): ${e.message}`); console.error('[WarpGate cron pool]', e?.message || e); }
        if (notes.length && isEmailConfigured(env) && (!hadError || (await canSendCronAlert(env)))) {
          await sendMail(env, { subject: `[${APP_NAME}] ${hadError ? '巡检异常告警' : '自愈通知'}`, text: `${APP_NAME} v${APP_VERSION}\n时间：${new Date().toISOString()}\n\n${notes.join('\n')}` }).catch((e) => console.error('[WarpGate cron mail]', e?.message || e));
          if (hadError) await env.KV.put(KV_KEYS.LAST_ALERT_MAIL, JSON.stringify({ ts: Date.now() }));
        }
        if (isEmailConfigured(env)) {
          const last = await env.KV.get(KV_KEYS.LAST_BACKUP_MAIL, 'json');
          if (!last?.ts || Date.now() - last.ts >= BACKUP_INTERVAL_MS) {
            await sendBackupEmail(env, '', '每周定时健康周报与备份').catch((e) => console.error('[WarpGate cron backup]', e?.message || e));
          }
        }
      } catch (e) { console.error('[WarpGate cron]', e?.message || e); }
    })());
  },

  async email(message, env, ctx) {
    if (!env.KV || !isEmailConfigured(env)) return;
    const autoSubmitted = (message.headers.get('auto-submitted') || '').toLowerCase();
    const precedence = (message.headers.get('precedence') || '').toLowerCase();
    if ((autoSubmitted && autoSubmitted !== 'no') || ['bulk', 'list', 'junk'].includes(precedence)) return;
    const from = String(message.from || '').trim().toLowerCase();
    if (!from || from !== String(env.ALERT_TO || '').trim().toLowerCase() || from === String(env.ALERT_FROM || '').trim().toLowerCase()) return;
    const authResults = String(message.headers.get('authentication-results') || '').toLowerCase();
    if (!/\bdmarc=pass\b/.test(authResults) && !(/\bspf=pass\b/.test(authResults) && /\bdkim=pass\b/.test(authResults))) return;

    const cmd = String(message.headers.get('subject') || '').trim().toLowerCase().split(/\s+/)[0] || '';
    ctx.waitUntil((async () => {
      try {
        if (cmd === 'status') {
          const [wg, mq, pool, settings, audit] = await Promise.all([getKvCredCached(env, KV_KEYS.WG), getKvCredCached(env, KV_KEYS.MASQUE), env.KV.get(KV_KEYS.POOL, 'json'), getSettings(env, ''), env.KV.get(KV_KEYS.AUDIT, 'json')]);
          await sendMail(env, {
            subject: `[${APP_NAME}] 状态回复`,
            text: [`${APP_NAME} v${APP_VERSION}`, `时间：${new Date().toISOString()}`, `WARP 载体：WG=${isValidWgCred(wg) ? '就绪' : '缺'} | MASQUE=${isValidMasqueCred(mq) ? '就绪' : '缺'} | 批次 #${settings.seedEpoch}`, `OpenGate 池：${Array.isArray(pool?.nodes) ? pool.nodes.length : 0} 节点 (存活 ${pool?.tcpAlive || 0}/${pool?.tcpProbed || 0})`, `最近拉取：${audit ? `${audit.time} | ${audit.ip} | ${audit.ua}` : '暂无'}`].join('\n'),
          });
        } else if (cmd === 'refresh') {
          const pool = await refreshPool(env);
          await sendMail(env, { subject: `[${APP_NAME}] 已刷新落地池 (${pool.nodes.length})`, text: `存活 ${pool.tcpAlive}/${pool.tcpProbed} · 国家：${pool.countries.join(', ')}` });
        } else if (cmd === 'rotate') {
          const cur = await getSettings(env, ''), next = { ...cur, seedEpoch: cur.seedEpoch + 1 };
          await env.KV.put(KV_KEYS.SETTINGS, JSON.stringify(next));
          invalidateCfgCache(env, 'settings');
          await sendMail(env, { subject: `[${APP_NAME}] WARP 批次已切换 #${next.seedEpoch}`, text: `新批次 #${next.seedEpoch} 已生效。` });
        } else if (cmd === 'backup') {
          await sendBackupEmail(env, '', '邮件指令触发周报与备份');
        }
      } catch (e) { console.error('[WarpGate email]', e?.message || e); }
    })());
  },
};

/* ========================= WARP 凭证注册 & SEC1 转换 ========================= */

function normalizePemKey(k) { return String(k || '').replace(/-----BEGIN [A-Z ]+-----/g, '').replace(/-----END [A-Z ]+-----/g, '').replace(/\s+/g, ''); }
function derReadLen(b, pos) { let l = b[pos++]; if (l < 0x80) return [l, pos]; const n = l & 0x7f; let val = 0; for (let i = 0; i < n; i++) val = (val << 8) | b[pos++]; return [val, pos]; }
function derReadTlv(b, pos) { const tag = b[pos], [len, start] = derReadLen(b, pos + 1); return { tag, start, end: start + len }; }
function derEncodeLen(n) { if (n < 0x80) return [n]; const bytes = []; for (let v = n; v > 0; v >>= 8) bytes.unshift(v & 0xff); return [0x80 | bytes.length, ...bytes]; }
function derWrap(tag, content) { const lb = derEncodeLen(content.length), out = new Uint8Array(1 + lb.length + content.length); out[0] = tag; out.set(lb, 1); out.set(content, 1 + lb.length); return out; }
function ensureSec1P256(keyB64) {
  const clean = normalizePemKey(keyB64);
  try {
    const raw = b64ToBytes(clean), outer = derReadTlv(raw, 0); if (outer.tag !== 0x30) return clean;
    const f1 = derReadTlv(raw, outer.start), f2 = derReadTlv(raw, f1.end);
    let sec1 = f2.tag === 0x04 ? raw : null;
    if (!sec1) { if (f2.tag !== 0x30) return clean; const f3 = derReadTlv(raw, f2.end); if (f3.tag !== 0x04) return clean; sec1 = raw.slice(f3.start, f3.end); }
    const inner = derReadTlv(sec1, 0); if (inner.tag !== 0x30) return clean;
    const iv = derReadTlv(sec1, inner.start), ik = derReadTlv(sec1, iv.end);
    if (iv.tag !== 0x02 || ik.tag !== 0x04) return clean;
    let hasCurve = false, pos = ik.end;
    while (pos < inner.end) { const ft = derReadTlv(sec1, pos); if (ft.tag === 0xa0) hasCurve = true; pos = ft.end; }
    if (hasCurve) return bytesToB64(sec1);
    const params = derWrap(0xa0, new Uint8Array([0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]));
    const ver = new Uint8Array([0x02, 0x01, 0x01]), keyTlv = derWrap(0x04, sec1.slice(ik.start, ik.end)), rest = sec1.slice(ik.end, inner.end);
    const body = new Uint8Array(ver.length + keyTlv.length + params.length + rest.length);
    let off = 0; body.set(ver, off); off += ver.length; body.set(keyTlv, off); off += keyTlv.length; body.set(params, off); off += params.length; body.set(rest, off);
    return bytesToB64(derWrap(0x30, body));
  } catch { return clean; }
}
function b64ByteLen(s) {
  if (typeof s !== 'string' || s.length < 16) return -1;
  try { return atob(s.trim()).length; } catch { return -1; }
}
function isValidB64(s) { return b64ByteLen(s) > 0; }
function wgCredError(c) {
  if (!c || typeof c !== 'object') return 'WireGuard 凭证为空';
  const privLen = b64ByteLen(c.privateKey);
  if (privLen !== 32) return privLen === 121 ? 'WireGuard 私钥误填为 121 字节 MASQUE P-256 私钥' : `WireGuard 私钥必须是 32 字节 base64（当前 ${privLen < 0 ? '非法' : privLen + ' 字节'}）`;
  if (!isValidB64(c.peerPublicKey)) return 'WireGuard 服务端公钥无效';
  if (typeof c.ipv4 !== 'string' || !c.ipv4.includes('.')) return 'WireGuard IPv4 地址无效';
  return '';
}
function isValidWgCred(c) { return !wgCredError(c); }
function isValidMasqueCred(c) {
  const pub = normalizePemKey(c?.peerPublicKey);
  return Boolean(c && typeof c.privateKey === 'string' && normalizePemKey(c.privateKey).length > 32 && pub.length > 32 && pub !== DEFAULT_WG_PEER_PUB && typeof c.ipv4 === 'string' && c.ipv4.includes('.'));
}
async function generateX25519Pair() {
  try {
    const kp = /** @type {CryptoKeyPair} */ (await crypto.subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']));
    const privBuf = /** @type {ArrayBuffer} */ (await crypto.subtle.exportKey('pkcs8', kp.privateKey));
    const pubBuf = /** @type {ArrayBuffer} */ (await crypto.subtle.exportKey('raw', kp.publicKey));
    return { privateKey: bytesToB64(new Uint8Array(privBuf).slice(-32)), publicKey: bytesToB64(new Uint8Array(pubBuf)) };
  } catch (e) { throw new Error(`当前运行时不支持 X25519，请将 compatibility_date 设 >= 2024-09-01 (${e.message})`); }
}
async function generateP256Pair() {
  const kp = /** @type {CryptoKeyPair} */ (await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']));
  const privBuf = /** @type {ArrayBuffer} */ (await crypto.subtle.exportKey('pkcs8', kp.privateKey));
  const pubBuf = /** @type {ArrayBuffer} */ (await crypto.subtle.exportKey('spki', kp.publicKey));
  return { privateKey: ensureSec1P256(bytesToB64(new Uint8Array(privBuf))), publicKey: bytesToB64(new Uint8Array(pubBuf)) };
}
async function cfRegPost(bodyObj, env) {
  const extra = String(env?.WARP_REG_EXTRA || '').split(/[,\s]+/).map((s) => s.trim()).filter((s) => /^https?:\/\//i.test(s)).map((u) => {
    const clean = u.replace(/\/+$/, ''), m = clean.match(/^(https?:\/\/[^/]+)(?:\/(v0[ai]\w+))?/i);
    return m ? { base: m[1], ver: m[2] || 'v0a5641', clientVer: 'a-6.38.9-5641', ua: '1.1.1.1/6.38.9-5641 (Android 16.0.0)' } : null;
  }).filter(Boolean);
  const order = [...extra, ...REG_ENDPOINTS];
  const rateLimitedBases = new Map();
  let lastErr = '';
  for (const ep of order) {
    if ((rateLimitedBases.get(ep.base) || 0) >= 2) continue;
    try {
      const headers = { 'User-Agent': ep.ua, 'Content-Type': 'application/json; charset=UTF-8' };
      if (ep.clientVer) headers['CF-Client-Version'] = ep.clientVer;
      const res = await fetchWithTimeout(`${ep.base}/${ep.ver}/reg`, { method: 'POST', headers, body: JSON.stringify(bodyObj) });
      if (!res.ok) {
        if (res.status === 429) {
          rateLimitedBases.set(ep.base, (rateLimitedBases.get(ep.base) || 0) + 1);
          lastErr = `[429 限流] ${ep.ver} HTTP 429`;
        } else if (res.status >= 500) {
          lastErr = `[5xx 上游异常] ${ep.ver} HTTP ${res.status}`;
        } else {
          lastErr = `[HTTP 错误] ${ep.ver} HTTP ${res.status}`;
        }
        if (res.status === 429 || res.status >= 500) {
          if ((rateLimitedBases.get(ep.base) || 0) >= 2) continue;
          const ra = parseInt(res.headers.get('Retry-After') || '0', 10);
          await new Promise((r) => setTimeout(r, Number.isFinite(ra) && ra > 0 ? Math.min(2000, ra * 1000) : 350));
        }
        continue;
      }
      const data = await res.json(), obj = data.result || data;
      if (obj?.id && obj?.token) return { obj, ep };
      lastErr = `[协议异常] ${ep.ver} invalid response`;
    } catch (e) {
      const msg = String(e?.message || e);
      lastErr = `${e?.name === 'AbortError' || /abort|timeout/i.test(msg) ? '[超时]' : '[网络异常]'} ${ep.ver} ${msg}`;
    }
  }
  throw new Error(`WARP 注册失败（或可导入 ZeroWARP JSON）：${lastErr}`);
}
async function registerWireGuard(env) {
  const keys = await generateX25519Pair();
  const { obj, ep } = await cfRegPost({ key: keys.publicKey, key_type: 'curve25519', tunnel_type: 'wireguard', fcm_token: '', install_id: '', locale: 'en_US', model: 'PC', os_version: '', serial_number: bytesToHex(crypto.getRandomValues(new Uint8Array(8))), tos: new Date().toISOString() }, env);
  if (!obj.warp_enabled && obj.id && obj.token) {
    try {
      const headers = { 'User-Agent': ep.ua, 'Content-Type': 'application/json; charset=UTF-8', Authorization: `Bearer ${obj.token}` };
      if (ep.clientVer) headers['CF-Client-Version'] = ep.clientVer;
      await fetchWithTimeout(`${ep.base}/${ep.ver}/reg/${obj.id}`, { method: 'PATCH', headers, body: JSON.stringify({ warp_enabled: true }) });
    } catch { }
  }
  const peer = obj?.config?.peers?.[0] || {}, addrs = obj?.config?.interface?.addresses || {};
  let resArr = [0, 0, 0]; try { const b = b64ToBytes(obj?.config?.client_id || ''); if (b.length >= 3) resArr = [b[0], b[1], b[2]]; } catch { }
  const cred = { deviceId: obj.id, token: obj.token, privateKey: keys.privateKey, publicKey: keys.publicKey, peerPublicKey: peer.public_key || DEFAULT_WG_PEER_PUB, ipv4: addrs.v4 || '172.16.0.2', ipv6: addrs.v6 || '2606:4700:110:8a36:df95:1040:59f4:597c', reserved: resArr, updatedAt: new Date().toISOString() };
  const wgErr = wgCredError(cred);
  if (wgErr) throw new Error(`注册返回的 WireGuard 凭证不完整：${wgErr}`);
  return cred;
}
async function registerMasque(env) {
  const dummyWg = await generateX25519Pair();
  const { obj, ep } = await cfRegPost({ key: dummyWg.publicKey, key_type: 'curve25519', tunnel_type: 'wireguard', fcm_token: '', install_id: '', locale: 'en_US', model: 'PC', os_version: '', serial_number: bytesToHex(crypto.getRandomValues(new Uint8Array(8))), tos: new Date().toISOString() }, env);
  const ec = await generateP256Pair();
  const patchHeaders = { 'User-Agent': ep.ua, 'Content-Type': 'application/json; charset=UTF-8', Authorization: `Bearer ${obj.token}` };
  if (ep.clientVer) patchHeaders['CF-Client-Version'] = ep.clientVer;
  let patchRes = null;
  for (let i = 0; i < 2; i++) {
    patchRes = await fetchWithTimeout(`${ep.base}/${ep.ver}/reg/${obj.id}`, { method: 'PATCH', headers: patchHeaders, body: JSON.stringify({ key: ec.publicKey, key_type: 'secp256r1', tunnel_type: 'masque' }) });
    if (patchRes.ok || (patchRes.status !== 429 && patchRes.status < 500)) break;
    if (i === 0) {
      const ra = parseInt(patchRes?.headers?.get('Retry-After') || '0', 10);
      await new Promise((r) => setTimeout(r, Number.isFinite(ra) && ra > 0 ? Math.min(2000, ra * 1000) : 400));
    }
  }
  if (!patchRes || !patchRes.ok) throw new Error(`MASQUE 升级失败 HTTP ${patchRes ? patchRes.status : 'unknown'}`);
  const patchJson = await patchRes.json(), resObj = patchJson.result || patchJson, peer = resObj?.config?.peers?.[0] || {}, addrs = resObj?.config?.interface?.addresses || {};
  const cred = { deviceId: obj.id, token: obj.token, privateKey: ec.privateKey, publicKey: normalizePemKey(ec.publicKey), peerPublicKey: normalizePemKey(peer.public_key || DEFAULT_MASQUE_PEER_PUB), ipv4: addrs.v4 || '172.16.0.2', ipv6: addrs.v6 || '2606:4700:110:8a36:df95:1040:59f4:597c', updatedAt: new Date().toISOString() };
  if (!isValidMasqueCred(cred)) throw new Error('注册返回的 MASQUE 凭证缺少有效的服务端公钥');
  return cred;
}
async function handleWarpRegister(env, type) {
  const result = {}, pending = getPending(env);
  if (type === 'all' || type === 'wg') { if (!pending.wg) pending.wg = registerWireGuard(env).finally(() => { pending.wg = null; }); const wg = await pending.wg; await putKvCredCached(env, KV_KEYS.WG, wg); result.wg = { deviceId: wg.deviceId.slice(0, 8), ipv4: wg.ipv4 }; }
  if (type === 'all' || type === 'masque') { if (!pending.masque) pending.masque = registerMasque(env).finally(() => { pending.masque = null; }); const mq = await pending.masque; await putKvCredCached(env, KV_KEYS.MASQUE, mq); result.masque = { deviceId: mq.deviceId.slice(0, 8), ipv4: mq.ipv4 }; }
  return jsonResp({ ok: true, result });
}

/* ========================= 黑名单 / 置顶列表 / OpenVPN 握手拨测 / 节点池 ========================= */

function expandIpv6(addr) {
  let s = String(addr || '').trim().toLowerCase().replace(/^\[|\]$/g, '').split('%')[0];
  if (!s || !s.includes(':')) return null;
  const lastColon = s.lastIndexOf(':');
  const tail = s.slice(lastColon + 1);
  if (tail.includes('.')) {
    const v4 = ipv4ToInt(tail);
    if (v4 === null) return null;
    s = s.slice(0, lastColon + 1) + ((v4 >>> 16) & 0xffff).toString(16) + ':' + (v4 & 0xffff).toString(16);
  }
  const halves = s.split('::');
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const missing = 8 - (left.length + right.length);
  if (halves.length === 2 ? missing < 1 : missing !== 0) return null;
  const groups = halves.length === 2 ? left.concat(new Array(missing).fill('0'), right) : left;
  if (groups.length !== 8) return null;
  const out = new Array(8);
  for (let i = 0; i < 8; i++) {
    if (!/^[0-9a-f]{1,4}$/.test(groups[i])) return null;
    out[i] = groups[i].padStart(4, '0');
  }
  return out;
}
function isPrivateV4Int(ip) {
  for (let i = 0; i < PRIVATE_V4_COMPILED.length; i++) {
    if (((ip & PRIVATE_V4_COMPILED[i].mask) >>> 0) === PRIVATE_V4_COMPILED[i].net) return true;
  }
  return false;
}
function isPrivateOrLocalServer(server) {
  const s = String(server || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!s || s === 'localhost') return true;
  if (s.includes(':')) {
    const g = expandIpv6(s);
    if (!g) return /^f[cd][0-9a-f]{2}:/.test(s) || /^fe[89ab][0-9a-f]:/.test(s);
    const first = parseInt(g[0], 16);
    if (g[0] === '0000' && g[1] === '0000' && g[2] === '0000' && g[3] === '0000' && g[4] === '0000' && g[5] === '0000' && g[6] === '0000' && (g[7] === '0000' || g[7] === '0001')) return true;
    if ((first & 0xfe00) === 0xfc00 || (first & 0xffc0) === 0xfe80) return true;
    if (g[0] === '0000' && g[1] === '0000' && g[2] === '0000' && g[3] === '0000' && g[4] === '0000' && g[5] === 'ffff') {
      const mapped = (((parseInt(g[6], 16) << 16) | parseInt(g[7], 16)) >>> 0);
      return isPrivateV4Int(mapped);
    }
    return false;
  }
  const ip = ipv4ToInt(s);
  return ip !== null ? isPrivateV4Int(ip) : false;
}
function sanitizePemText(pem) {
  return String(pem || '').replace(/[\r\u2028\u2029]+/g, '\n').trim().split('\n').map((l) => l.trim()).filter((l) => l && /^[A-Za-z0-9+/= \-:._#]+$/.test(l)).join('\n');
}
function normalizeListEntry(raw) {
  const s = String(raw || '').trim().toLowerCase();
  return (!s || s.length > 120 || /\s/.test(s) || !/^[a-z0-9._:\-\[\]]+$/.test(s)) ? '' : s;
}
function isNodeInSet(node, set) {
  if (!set || !set.size) return false;
  return set.has(`${node.server}:${node.port}`.toLowerCase()) || set.has(String(node.server || '').toLowerCase()) || Boolean(node.hostName && set.has(String(node.hostName).toLowerCase()));
}
async function getList(env, key) {
  const c = getKvCache(env), now = Date.now(), cached = c.lists.get(key);
  if (cached && now - cached.ts < CFG_CACHE_TTL_MS) return cached.data.slice();
  const raw = await env.KV.get(key, 'json');
  const data = Array.isArray(raw) ? raw.map(normalizeListEntry).filter(Boolean) : [];
  c.lists.set(key, { ts: now, data });
  return data.slice();
}
async function handleListMutate(request, env, kvKey, respField, maxLen, op) {
  const body = await safeJson(request);
  const entry = normalizeListEntry(body?.entry);
  if (!entry) return jsonResp({ error: '无效条目（支持 server:port 或 hostName）' }, 400);
  let list = await getList(env, kvKey);
  if (op === 'add') {
    if (!list.includes(entry)) {
      if (list.length >= maxLen) return jsonResp({ error: `列表已达上限 (${maxLen})` }, 400);
      list.push(entry);
    }
  } else { list = list.filter((x) => x !== entry); }
  await env.KV.put(kvKey, JSON.stringify(list));
  invalidateCfgCache(env, kvKey);
  return jsonResp({ ok: true, [respField]: list });
}

function applyPinsFirst(nodes, pinSet, maxCount, preferredCcs, protoFilter) {
  const pf = String(protoFilter || 'all').toLowerCase(), pinned = [], rest = [];
  for (const n of nodes) {
    if (pf !== 'all' && n.proto !== pf) continue;
    if (isNodeInSet(n, pinSet)) pinned.push(n);
    else rest.push(n);
  }
  pinned.sort((a, b) => (Number(b.rank) || 0) - (Number(a.rank) || 0));
  const out = pinned.slice(0, maxCount);
  if (out.length < maxCount) out.push(...selectBalancedNodes(rest, preferredCcs, maxCount - out.length, 'all'));
  return out;
}

async function loadSocketConnect() {
  try {
    // @ts-ignore — Workers 内置模块，Node.js CI 下自动捕获跳过
    const mod = await import('cloudflare:sockets');
    return typeof mod?.connect === 'function' ? mod.connect : null;
  } catch { return null; }
}

/**
 * 真实探测：TCP 握手 + 无 tls-auth/tls-crypt 节点发送 16B OpenVPN HARD_RESET_CLIENT_V2 验真
 */
async function probeTcpOne(connectFn, host, port, hasTlsWrap) {
  if (!connectFn || !host || port === 25 || port < 1 || port > 65535) return { tcpOk: null, tcpRttMs: null };
  let socket = null, reader = null, writer = null, timer = null; const t0 = Date.now();
  try {
    socket = connectFn({ hostname: host, port });
    const timeoutP = new Promise((_, rej) => { timer = setTimeout(() => rej(new Error('timeout')), TCP_PROBE_TIMEOUT_MS); });
    await Promise.race([socket.opened, timeoutP]);
    if (!hasTlsWrap && socket.writable && socket.readable) {
      const pkt = new Uint8Array(16);
      pkt[0] = 0x00; pkt[1] = 0x0e; pkt[2] = 0x38;
      crypto.getRandomValues(pkt.subarray(3, 11));
      writer = socket.writable.getWriter();
      await Promise.race([writer.write(pkt), timeoutP]);
      try { writer.releaseLock(); } catch { } writer = null;
      reader = socket.readable.getReader();
      let acc = new Uint8Array(0);
      for (let k = 0; k < 6 && acc.length < 3; k++) {
        const { value, done } = await Promise.race([reader.read(), timeoutP]);
        if (done || !value) break;
        const merged = new Uint8Array(acc.length + value.length);
        merged.set(acc); merged.set(value, acc.length); acc = merged;
      }
      try { await reader.cancel(); } catch { }
      try { reader.releaseLock(); } catch { } reader = null;
      if (acc.length < 3 || (acc[2] & 0xf8) !== 0x40) return { tcpOk: false, tcpRttMs: null };
    }
    return { tcpOk: true, tcpRttMs: Math.max(1, Date.now() - t0) };
  } catch { return { tcpOk: false, tcpRttMs: null }; }
  finally {
    if (timer) clearTimeout(timer);
    if (reader) { try { reader.cancel().catch(() => { }); } catch { } try { reader.releaseLock(); } catch { } }
    if (writer) { try { writer.abort().catch(() => { }); } catch { } try { writer.releaseLock(); } catch { } }
    if (socket) { try { socket.close().catch(() => { }); } catch { } }
  }
}

async function probePoolTcp(nodes, prevPool) {
  const connectFn = await loadSocketConnect();
  if (!connectFn) return { nodes, probed: 0, alive: 0, skipped: true, badEps: {} };
  const now = Date.now();
  const prevFresh = Boolean(prevPool?.ts && (now - prevPool.ts < TCP_REUSE_MS));
  const prevAlive = new Map();
  if (prevFresh && Array.isArray(prevPool.nodes)) {
    for (const pn of prevPool.nodes) {
      if (pn.tcpOk === true && pn.proto === 'tcp') prevAlive.set(`${pn.server}:${pn.port}`, pn.tcpRttMs);
    }
  }
  const badEps = {};
  if (prevPool?.badEps && typeof prevPool.badEps === 'object') {
    for (const [k, ts] of Object.entries(prevPool.badEps)) {
      if (typeof ts === 'number' && now - ts < TCP_FAIL_COOLDOWN_MS) badEps[k] = ts;
    }
  }
  const poolForPick = nodes.filter((n) => n.proto !== 'tcp' || !badEps[`${n.server}:${n.port}`]);
  const pickSource = poolForPick.filter((n) => n.proto === 'tcp').length >= 8 ? poolForPick : nodes;
  const tcpCandidates = selectBalancedNodes(pickSource, DEFAULT_PREF_CCS, TCP_PROBE_LIMIT, 'tcp');
  const toProbe = [], aliveCcs = new Set();
  let reused = 0, alive = 0;
  for (const n of tcpCandidates) {
    const k = `${n.server}:${n.port}`;
    if (prevAlive.has(k)) {
      n.tcpOk = true; n.tcpRttMs = prevAlive.get(k); n.rank = scoreNode(n);
      reused++; alive++; aliveCcs.add(n.cc);
    } else {
      toProbe.push(n);
    }
  }
  let probed = 0;
  const ccTarget = Math.min(4, new Set(tcpCandidates.map((n) => n.cc)).size);
  for (let i = 0; i < toProbe.length; i += TCP_PROBE_CONCURRENCY) {
    if (alive >= TCP_PROBE_EARLY_STOP && aliveCcs.size >= ccTarget) break;
    const batch = toProbe.slice(i, i + TCP_PROBE_CONCURRENCY);
    const results = await Promise.all(batch.map((n) => probeTcpOne(connectFn, n.server, n.port, Boolean(n.taRef || n.tcRef || n.tcv2Ref))));
    for (let j = 0; j < batch.length; j++) {
      const r = results[j]; if (r.tcpOk === null) continue;
      probed++; batch[j].tcpOk = r.tcpOk; batch[j].tcpRttMs = r.tcpRttMs;
      const k = `${batch[j].server}:${batch[j].port}`;
      if (r.tcpOk) { alive++; aliveCcs.add(batch[j].cc); delete badEps[k]; }
      else { badEps[k] = now; }
      batch[j].rank = scoreNode(batch[j]);
    }
  }
  const badEntries = Object.entries(badEps).sort((a, b) => b[1] - a[1]).slice(0, 120);
  const prunedBad = Object.fromEntries(badEntries);
  const filtered = nodes.filter((n) => n.tcpOk !== false);
  return { nodes: filtered.length >= 8 ? filtered : nodes, probed: probed + reused, alive, skipped: false, badEps: prunedBad };
}

function buildPublicStats(pool) {
  const byCc = {};
  for (const n of (pool.nodes || [])) {
    if (!byCc[n.cc]) byCc[n.cc] = { count: 0, spd: 0, ping: 0, up: 0, tcpTot: 0, tcpOk: 0 };
    const b = byCc[n.cc]; b.count++; b.spd += n.speedMbps || 0; b.ping += n.pingMs || 0; b.up += n.uptimeHours || 0;
    if (typeof n.tcpOk === 'boolean') { b.tcpTot++; if (n.tcpOk) b.tcpOk++; }
  }
  const countries = {};
  for (const cc of Object.keys(byCc)) {
    const b = byCc[cc];
    countries[cc] = { count: b.count, avgMbps: Math.round(b.spd / b.count), avgPing: Math.round(b.ping / b.count), avgUptimeH: Math.round(b.up / b.count), tcpAliveRate: b.tcpTot ? Math.round((b.tcpOk / b.tcpTot) * 100) / 100 : null };
  }
  const rawBlobEst = (pool.nodes || []).length * 3, storedBlobs = Object.keys(pool.blobs || {}).length;
  return { version: 1, updatedAt: pool.updatedAt, poolCount: (pool.nodes || []).length, totalParsed: pool.totalParsed || 0, tcpProbed: pool.tcpProbed || 0, tcpAlive: pool.tcpAlive || 0, blobDedupPct: rawBlobEst > 0 ? Math.max(0, Math.round((1 - storedBlobs / rawBlobEst) * 100)) : 0, countries };
}

async function fetchWithTimeout(url, options = {}, timeoutMs = FETCH_TIMEOUT_MS) {
  const ctrl = new AbortController(), timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try { return await fetch(url, { ...options, signal: ctrl.signal }); } finally { clearTimeout(timer); }
}

async function fetchAndSelectCsvCandidates(sources, banSet, pinSet) {
  let lastErr = 'no sources';
  for (const src of sources) {
    for (let attempt = 0; attempt < 2; attempt++) {
      try {
        const res = await fetchWithTimeout(src, { method: 'GET', headers: { 'User-Agent': `${APP_NAME}/${APP_VERSION}`, Accept: 'text/plain,text/csv,*/*' } });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const cl = parseInt(res.headers.get('content-length') || '0', 10);
        if (cl > MAX_CSV_BYTES) throw new Error('CSV 体积异常超出 8MB 上限');

        const seenIps = new Set(), topCandidates = [], ccCounts = Object.create(null);
        let totalParsed = 0, totalBytes = 0, validHeader = false, checkedStart = false;

        const insertCandidate = (item, pinned) => {
          const cc = item.cc;
          if (!pinned) {
            if ((ccCounts[cc] || 0) >= MAX_PRE_PER_CC) {
              // 同国已满上限：仅替换同国最低分非置顶项
              let minIdx = -1, minRank = item.preRank;
              for (let i = 0; i < topCandidates.length; i++) {
                const c = topCandidates[i];
                if (!c.pinned && c.cc === cc && c.preRank < minRank) { minRank = c.preRank; minIdx = i; }
              }
              if (minIdx !== -1) topCandidates[minIdx] = item;
              return;
            }
          }
          if (topCandidates.length < MAX_PRE_CANDIDATES) {
            topCandidates.push(item);
            if (!pinned) ccCounts[cc] = (ccCounts[cc] || 0) + 1;
            return;
          }
          let minIdx = -1, minRank = pinned ? Infinity : item.preRank;
          for (let i = 0; i < topCandidates.length; i++) {
            const c = topCandidates[i];
            if (!c.pinned && c.preRank < minRank) { minRank = c.preRank; minIdx = i; }
          }
          if (minIdx !== -1) {
            const dropped = topCandidates[minIdx];
            if (!dropped.pinned) ccCounts[dropped.cc] = Math.max(0, (ccCounts[dropped.cc] || 1) - 1);
            topCandidates[minIdx] = item;
            if (!pinned) ccCounts[cc] = (ccCounts[cc] || 0) + 1;
          }
        };

        const processLine = (rawLine) => {
          const line = rawLine.trim();
          if (!line) return;
          if (!checkedStart) {
            checkedStart = true;
            if (line.startsWith('<')) throw new Error('非有效 CSV');
          }
          if (line.includes('OpenVPN_ConfigData_Base64')) { validHeader = true; return; }
          if (line[0] === '*' || line[0] === '#') return;
          totalParsed++;

          const lastComma = line.lastIndexOf(',');
          if (lastComma === -1) return;
          const b64 = line.slice(lastComma + 1).trim();
          if (b64.length < 100) return;

          const meta = line.slice(0, lastComma);
          const cols = meta.indexOf('"') === -1 ? meta.split(',') : parseCsvLine(meta);
          if (cols.length < 9) return;

          const hostName = cols[0].trim();
          const ip = cols[1].trim();
          if (!ip || seenIps.has(ip) || isPrivateOrLocalServer(ip)) return;

          const ipLow = ip.toLowerCase(), hostLow = hostName.toLowerCase();
          if (banSet && banSet.size && (banSet.has(ipLow) || (hostLow && banSet.has(hostLow)))) return;
          const pinned = Boolean(pinSet && pinSet.size && (pinSet.has(ipLow) || (hostLow && pinSet.has(hostLow))));

          const score = parseInt(cols[2], 10) || 0;
          const pingMs = parseInt(cols[3], 10);
          const speedBps = parseInt(cols[4], 10) || 0;
          const rawCc = (cols[6]?.trim() || 'XX').toUpperCase();
          const sessions = parseInt(cols[7], 10) || 0;
          const uptimeMs = parseInt(cols[8], 10) || 0;
          const speedMbps = Math.round((speedBps / 1000000) * 10) / 10;
          const uptimeHours = Math.round((uptimeMs / 3600000) * 10) / 10;

          if (!pinned && speedMbps < 2 && score < 100000) return;
          seenIps.add(ip);

          const preItem = {
            hostName, ip, score, cc: /^[A-Z]{2}$/.test(rawCc) ? rawCc : 'XX',
            pingMs: Number.isFinite(pingMs) && pingMs > 0 ? pingMs : 250,
            speedMbps, sessions, uptimeHours, b64, pinned,
          };
          preItem.preRank = scoreNode(preItem);
          insertCandidate(preItem, pinned);
        };

        if (res.body && typeof res.body.getReader === 'function') {
          const reader = res.body.getReader();
          const decoder = new TextDecoder('utf-8');
          let remainder = '';
          while (true) {
            const { value, done } = await reader.read();
            if (done) break;
            totalBytes += value.byteLength;
            if (totalBytes > MAX_CSV_BYTES) {
              try { await reader.cancel(); } catch { }
              throw new Error('CSV 实际体积超出 8MB 上限');
            }
            const chunk = remainder + decoder.decode(value, { stream: true });
            let start = 0, nl;
            while ((nl = chunk.indexOf('\n', start)) !== -1) {
              processLine(chunk.slice(start, nl));
              start = nl + 1;
            }
            remainder = chunk.slice(start);
            if (remainder.length > MAX_CSV_LINE_CHARS) {
              try { await reader.cancel(); } catch { }
              throw new Error('非有效 CSV（单行超出 64KB 上限）');
            }
          }
          remainder += decoder.decode();
          if (remainder) processLine(remainder);
        } else {
          const text = await res.text();
          if (text.length > MAX_CSV_BYTES) throw new Error('CSV 实际体积超出 8MB 上限');
          let start = 0, nl;
          while ((nl = text.indexOf('\n', start)) !== -1) {
            processLine(text.slice(start, nl));
            start = nl + 1;
          }
          if (start < text.length) processLine(text.slice(start));
        }

        if (!validHeader) throw new Error('非有效 CSV');
        topCandidates.sort((a, b) => (b.pinned - a.pinned) || ((b.preRank || 0) - (a.preRank || 0)));
        return { topCandidates, totalParsed, source: src };
      } catch (e) {
        const msg = String(e?.message || e);
        lastErr = `${src} (#${attempt + 1}): ${msg}`;
        const nonRetryable = /^HTTP 4(?!29)\d\d/.test(msg) || msg.includes('超出 8MB 上限') || msg.includes('非有效 CSV');
        if (nonRetryable || attempt > 0) break;
        await new Promise((r) => setTimeout(r, 1200));
      }
    }
  }
  throw new Error(`VPN Gate 上游不可用：${lastErr}`);
}

async function fetchAndParseVpnGate(env, prevPool, banSet, pinSet) {
  const extra = String(env?.VPNGATE_MIRROR_URL || '').split(/[,\s]+/).map((s) => s.trim()).filter((s) => /^https?:\/\//i.test(s));
  const { topCandidates, totalParsed, source } = await fetchAndSelectCsvCandidates([VPNGATE_API, ...extra], banSet, pinSet);
  if (!topCandidates.length) throw new Error('未能从 VPN Gate 解析出有效候选节点');
  const prevSeen = {}; for (const pn of (prevPool?.nodes || [])) prevSeen[`${pn.server}:${pn.port}:${pn.proto}`] = Number(pn.seenCount) || 1;

  // 第二阶段：仅对流式 Top-K 精选候选节点执行 Base64 解码与快速标签提取
  const blobs = {}, blobMemo = new Map(), rawNodes = [], seenEndpoints = new Set();
  for (const item of topCandidates) {
    let ovpnText = '';
    try { ovpnText = new TextDecoder().decode(b64ToBytes(item.b64)); } catch { continue; }
    const cfg = parseOvpn(ovpnText, item.ip);
    if (!cfg) continue;

    const server = (cfg.server.toLowerCase().endsWith('.opengw.net') && /^\d{1,3}(\.\d{1,3}){3}$/.test(item.ip)) ? item.ip : cfg.server;
    if (isPrivateOrLocalServer(server)) continue;

    const epKey = `${server}:${cfg.port}:${cfg.proto}`;
    if (seenEndpoints.has(epKey)) continue;
    seenEndpoints.add(epKey);

    const node = {
      hostName: item.hostName, server, port: cfg.port, proto: cfg.proto, cc: item.cc, score: item.score,
      pingMs: item.pingMs, speedMbps: item.speedMbps, sessions: item.sessions, uptimeHours: item.uptimeHours,
      seenCount: (prevSeen[epKey] || 0) + 1,
      cipher: cfg.cipher, auth: cfg.auth, dataCiphers: cfg.dataCiphers, dataCiphersFallback: cfg.dataCiphersFallback, compLzo: cfg.compLzo, keyDirection: cfg.keyDirection,
      caRef: internBlob(blobs, 'ca', sanitizePemText(cfg.ca), blobMemo), certRef: internBlob(blobs, 'ct', sanitizePemText(cfg.cert), blobMemo),
      keyRef: internBlob(blobs, 'ky', sanitizePemText(cfg.key), blobMemo), taRef: internBlob(blobs, 'ta', sanitizePemText(cfg.tlsAuth), blobMemo),
      tcRef: internBlob(blobs, 'tc', sanitizePemText(cfg.tlsCrypt), blobMemo), tcv2Ref: internBlob(blobs, 't2', sanitizePemText(cfg.tlsCryptV2), blobMemo),
    };
    if (isNodeInSet(node, banSet)) continue;
    node.rank = scoreNode(node);
    rawNodes.push(node);
  }
  if (!rawNodes.length) throw new Error('未能从 VPN Gate 解析出有效未拉黑节点');
  let quality = rawNodes.filter((n) => isNodeInSet(n, pinSet) || (n.speedMbps >= 10 && n.pingMs <= 250 && n.uptimeHours >= 1));
  if (quality.length < 16) quality = rawNodes.filter((n) => isNodeInSet(n, pinSet) || (n.speedMbps >= 2 && n.pingMs <= 400));
  if (quality.length < 8) quality = rawNodes;
  const picked = applyPinsFirst(quality, pinSet, MAX_STORED_CANDIDATES, DEFAULT_PREF_CCS, 'all');
  const prevCount = Array.isArray(prevPool?.nodes) ? prevPool.nodes.length : 0;
  if (prevCount >= 10 && picked.length < Math.max(4, Math.floor(prevCount * 0.25))) throw new Error(`上游返回节点骤降（${picked.length} vs ${prevCount}），已拒绝覆盖`);
  const usedBlobs = {};
  for (const n of picked) for (const rk of ['caRef', 'certRef', 'keyRef', 'taRef', 'tcRef', 'tcv2Ref']) if (n[rk] && blobs[n[rk]]) usedBlobs[n[rk]] = blobs[n[rk]];
  return { version: 2, source, updatedAt: new Date().toISOString(), ts: Date.now(), totalParsed, decodedCount: rawNodes.length, qualifiedCount: quality.length, countries: [...new Set(picked.map((n) => n.cc))].sort(), blobs: usedBlobs, nodes: picked };
}

/**
 * @param {any} env
 * @param {{ skipProbe?: boolean }} [opts]
 */
async function refreshPool(env, opts = {}) {
  const skipProbe = Boolean(opts.skipProbe), pending = getPending(env);
  if (!pending.refresh) {
    pending.refresh = (async () => {
      const t0 = Date.now();
      let stage = 'fetch';
      const [prevPool, bans, pins] = await Promise.all([env.KV.get(KV_KEYS.POOL, 'json'), getList(env, KV_KEYS.BAN_LIST), getList(env, KV_KEYS.PIN_LIST)]);
      const banSet = new Set(bans), pinSet = new Set(pins);
      try {
        const pool = await fetchAndParseVpnGate(env, prevPool, banSet, pinSet);
        stage = 'probe';
        const probed = skipProbe ? { nodes: pool.nodes, probed: 0, alive: 0, skipped: true, badEps: prevPool?.badEps || {} } : await probePoolTcp(pool.nodes, prevPool);
        pool.nodes = applyPinsFirst(probed.nodes, pinSet, MAX_STORED_CANDIDATES, DEFAULT_PREF_CCS, 'all');
        pool.countries = [...new Set(pool.nodes.map((n) => n.cc))].sort();
        pool.tcpProbed = probed.probed; pool.tcpAlive = probed.alive; pool.tcpSkipped = probed.skipped;
        pool.badEps = probed.badEps || {};
        const usedBlobs = {};
        for (const n of pool.nodes) for (const rk of ['caRef', 'certRef', 'keyRef', 'taRef', 'tcRef', 'tcv2Ref']) if (n[rk] && pool.blobs[n[rk]]) usedBlobs[n[rk]] = pool.blobs[n[rk]];
        pool.blobs = usedBlobs;
        const stats = buildPublicStats(pool);
        stage = 'save';
        const meta = { ok: true, stage: 'ok', durationMs: Date.now() - t0, nodes: pool.nodes.length, totalParsed: pool.totalParsed || 0, tcpProbed: probed.probed, tcpAlive: probed.alive, error: null, ts: Date.now(), time: new Date().toISOString() };
        await Promise.all([env.KV.put(KV_KEYS.POOL, JSON.stringify(pool)), env.KV.put(KV_KEYS.PUBLIC_STATS, JSON.stringify(stats)), env.KV.put(KV_KEYS.REFRESH_META, JSON.stringify(meta)), env.KV.delete(KV_KEYS.REFRESH_BACKOFF)]);
        PUBLIC_STATS_CACHE = { ts: Date.now(), data: sanitizePublicStatsForView(stats) };
        const shouldSaveLastGood = pool.nodes.length >= 6 && (probed.skipped || probed.alive >= Math.min(6, probed.probed)) && (!prevPool?.ts || Date.now() - prevPool.ts >= TCP_REUSE_MS || pool.nodes.length >= (prevPool.nodes?.length || 0));
        if (shouldSaveLastGood) await env.KV.put(KV_KEYS.LAST_GOOD, JSON.stringify(pool));
        await bumpWeekly(env, 'refreshOk');
        return pool;
      } catch (e) {
        const meta = { ok: false, stage, durationMs: Date.now() - t0, nodes: Array.isArray(prevPool?.nodes) ? prevPool.nodes.length : 0, totalParsed: 0, tcpProbed: 0, tcpAlive: 0, error: String(e?.message || e).slice(0, 200), ts: Date.now(), time: new Date().toISOString() };
        await Promise.all([env.KV.put(KV_KEYS.REFRESH_BACKOFF, '1', { expirationTtl: REFRESH_BACKOFF_SEC }).catch(() => { }), env.KV.put(KV_KEYS.REFRESH_META, JSON.stringify(meta)).catch(() => { }), bumpWeekly(env, 'refreshFail')]);
        throw e;
      }
    })().finally(() => { pending.refresh = null; });
  }
  return await pending.refresh;
}

/* ========================= 邮件健康周报、鉴权与状态 ========================= */

function isEmailConfigured(env) { return Boolean(env.EMAIL && typeof env.EMAIL.send === 'function' && env.ALERT_FROM && env.ALERT_TO); }
function maskEmail(addr) { const s = String(addr || ''), idx = s.indexOf('@'); if (idx <= 0) return ''; const l = s.slice(0, idx); return `${l.length <= 2 ? l[0] : l.slice(0, 2)}***${s.slice(idx)}`; }
/**
 * @param {any} env
 * @param {{ subject: string, text: string, attachments?: any[] }} opts
 */
async function sendMail(env, { subject, text, attachments = [] }) {
  return await env.EMAIL.send({ from: { email: String(env.ALERT_FROM).trim(), name: APP_NAME }, to: String(env.ALERT_TO).trim(), subject, text, ...(Array.isArray(attachments) && attachments.length ? { attachments } : {}) });
}
async function sendSecurityAlert(env, request, title, detail) {
  await bumpWeekly(env, 'alerts');
  if (!isEmailConfigured(env)) return;
  try {
    const ip = request?.headers?.get('CF-Connecting-IP') || 'unknown', ua = String(request?.headers?.get('User-Agent') || 'unknown').slice(0, 120);
    await sendMail(env, { subject: `[${APP_NAME} 安全告警] ${title}`, text: [`事件：${title}`, `详情：${detail}`, `时间：${new Date().toISOString()}`, `来源 IP：${ip}`, `UA：${ua}`].join('\n') });
  } catch (e) { console.error('[WarpGate alert]', e?.message || e); }
}
async function canSendCronAlert(env) { const prev = await env.KV.get(KV_KEYS.LAST_ALERT_MAIL, 'json'); return !prev?.ts || Date.now() - prev.ts >= CRON_ALERT_THROTTLE_MS; }

async function buildBackupObject(env, selfHost) {
  const [wg, masque, settings, subToken, bans, pins] = await Promise.all([
    getKvCredCached(env, KV_KEYS.WG), getKvCredCached(env, KV_KEYS.MASQUE),
    getSettings(env, selfHost), getOrCreateSubToken(env),
    getList(env, KV_KEYS.BAN_LIST), getList(env, KV_KEYS.PIN_LIST),
  ]);
  return { app: APP_NAME, version: 3, appVersion: APP_VERSION, exportedAt: new Date().toISOString(), wg, masque, settings, subToken, bans, pins };
}

async function sendBackupEmail(env, selfHost, reason) {
  const [backup, pool, stats, weekly] = await Promise.all([buildBackupObject(env, selfHost), env.KV.get(KV_KEYS.POOL, 'json'), env.KV.get(KV_KEYS.PUBLIC_STATS, 'json'), env.KV.get(KV_KEYS.WEEKLY, 'json')]);
  const dateStr = new Date().toISOString().slice(0, 10);
  const top3 = (Array.isArray(pool?.nodes) ? [...pool.nodes] : []).sort((a, b) => (b.rank || 0) - (a.rank || 0)).slice(0, 3).map((n, i) => `  ${i + 1}. ${n.cc} ${n.proto.toUpperCase()} ${n.speedMbps}M / ${n.pingMs}ms / 活${n.seenCount || 1}轮 (分 ${n.rank})`);
  const ccSummary = Object.keys(stats?.countries || {}).map((cc) => { const b = stats.countries[cc]; return `  - ${cc}: ${b.count} 节点 · 均速 ${b.avgMbps}M · 均延 ${b.avgPing}ms${typeof b.tcpAliveRate === 'number' ? ` · 存活 ${Math.round(b.tcpAliveRate * 100)}%` : ''}`; });
  const w = weekly || { since: dateStr, refreshOk: 0, refreshFail: 0, alerts: 0, subTicks: 0 };
  const textLines = [
    `=== ${APP_NAME} v${APP_VERSION} 健康周报与全量备份 ===`, `原因：${reason}`, `时间：${backup.exportedAt}`, '',
    '【凭证与池概况】',
    `  WARP 载体：WG=${isValidWgCred(backup.wg) ? '就绪' : '缺'} | MASQUE=${isValidMasqueCred(backup.masque) ? '就绪' : '缺'}`,
    `  OpenGate 池：${Array.isArray(pool?.nodes) ? pool.nodes.length : 0} 节点 (存活 ${pool?.tcpAlive || 0}/${pool?.tcpProbed || 0}) · 去重省流 ${stats?.blobDedupPct || 0}%`,
    `  置顶：${backup.pins.length} 条 | 黑名单：${backup.bans.length} 条`, '',
    '【本周运行计数】',
    `  刷新成功：${w.refreshOk || 0} | 刷新失败：${w.refreshFail || 0} | 安全告警：${w.alerts || 0} | 活跃拉取周期：${w.subTicks || 0}`,
    ...(top3.length ? ['', '【当前最稳 Top 3 落地】', ...top3] : []),
    ...(ccSummary.length ? ['', '【各国节点健康均值】', ...ccSummary] : []),
    '', '附件包含完整配置、WARP 私钥、订阅 Token、置顶与黑名单，请妥善保管。',
  ];
  const res = await sendMail(env, {
    subject: `[${APP_NAME}] 健康周报与配置备份 (${dateStr})`, text: textLines.join('\n'),
    attachments: [{ content: bytesToB64(new TextEncoder().encode(JSON.stringify(backup, null, 2))), filename: `warpgate-backup-${dateStr}.json`, type: 'application/json', disposition: 'attachment' }],
  });
  const sentAt = new Date().toISOString();
  await Promise.all([env.KV.put(KV_KEYS.LAST_BACKUP_MAIL, JSON.stringify({ ts: Date.now(), time: sentAt })), env.KV.put(KV_KEYS.WEEKLY, JSON.stringify({ since: sentAt, refreshOk: 0, refreshFail: 0, alerts: 0, subTicks: 0 }))]);
  return { messageId: res?.messageId || '', sentAt };
}

function getRateLimitKey(request) {
  const raw = String(request.headers.get('CF-Connecting-IP') || 'unknown').trim().toLowerCase();
  if (!raw.includes(':')) return KV_KEYS.FAIL_PREFIX + raw;
  const g = expandIpv6(raw);
  return KV_KEYS.FAIL_PREFIX + 'v6:' + (g ? g.slice(0, 4).join(':') : raw.split(':').slice(0, 4).join(':'));
}
function checkSameOrigin(request, url) {
  const origin = request.headers.get('Origin'); if (origin) return origin === url.origin;
  const referer = request.headers.get('Referer'); if (referer) { try { return new URL(referer).origin === url.origin; } catch { return false; } }
  return false;
}
/**
 * @param {string} a
 * @param {string} b
 */
async function timingSafeEqualStr(a, b) {
  const enc = new TextEncoder();
  const [ha, hb] = await Promise.all([crypto.subtle.digest('SHA-256', enc.encode(String(a))), crypto.subtle.digest('SHA-256', enc.encode(String(b)))]);
  const ba = new Uint8Array(ha), bb = new Uint8Array(hb), subtle = /** @type {any} */ (crypto.subtle);
  if (typeof subtle.timingSafeEqual === 'function') return subtle.timingSafeEqual(ba, bb);
  let diff = 0; for (let i = 0; i < ba.length; i++) diff |= ba[i] ^ bb[i]; return diff === 0;
}
async function getSessionVersion(env) { const v = parseInt((await env.KV.get(KV_KEYS.SESSION_VER)) || '1', 10); return Number.isFinite(v) && v >= 1 ? v : 1; }
async function bumpSessionVersion(env) { const next = (await getSessionVersion(env)) + 1; await env.KV.put(KV_KEYS.SESSION_VER, String(next)); return next; }
async function handleLogin(request, env, ctx) {
  const failKey = getRateLimitKey(request), fails = parseInt((await env.KV.get(failKey)) || '0', 10);
  if (fails >= MAX_FAILS) return jsonResp({ error: '尝试次数过多，请 15 分钟后再试' }, 429);
  const body = await safeJson(request); if (body === null) return jsonResp({ error: '请求体无效' }, 400);
  if (!(await timingSafeEqualStr(String(body?.password || ''), String(env.ADMIN)))) {
    const nextFails = fails + 1; await env.KV.put(failKey, String(nextFails), { expirationTtl: LOCK_TTL_SEC });
    if (nextFails >= MAX_FAILS) ctx.waitUntil(sendSecurityAlert(env, request, '后台触发防爆破锁定', `连续失败 ${nextFails} 次，锁定 15 分钟。`));
    return jsonResp({ error: `密码错误（剩余次数：${Math.max(0, MAX_FAILS - nextFails)}）` }, 401);
  }
  if (fails > 0) await env.KV.delete(failKey);
  const ver = await getSessionVersion(env), exp = Math.floor(Date.now() / 1000) + SESSION_TTL_SEC, sig = await hmacSign(`${ver}.${exp}`, env.ADMIN);
  return jsonResp({ ok: true }, 200, { 'set-cookie': `${COOKIE_NAME}=${ver}.${exp}.${sig}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${SESSION_TTL_SEC}` });
}
/**
 * @param {Request} request
 * @param {any} env
 * @param {any} ctx
 */
async function verifySession(request, env, ctx) {
  const authHeader = request.headers.get('Authorization') || '';
  if (authHeader.startsWith('Bearer ')) {
    const failKey = getRateLimitKey(request), fails = parseInt((await env.KV.get(failKey)) || '0', 10);
    if (fails >= MAX_FAILS) return { ok: false, locked: true };
    if (await timingSafeEqualStr(authHeader.slice(7), String(env.ADMIN))) { if (fails > 0) await env.KV.delete(failKey); return { ok: true, mode: 'bearer' }; }
    const nextFails = fails + 1; await env.KV.put(failKey, String(nextFails), { expirationTtl: LOCK_TTL_SEC });
    if (nextFails >= MAX_FAILS && ctx) ctx.waitUntil(sendSecurityAlert(env, request, 'API Bearer 触发防爆破锁定', `连续失败 ${nextFails} 次，锁定 15 分钟。`));
    return { ok: false, locked: false };
  }
  const cookieHeader = request.headers.get('Cookie') || '', m = cookieHeader.match(new RegExp(`(?:^|;\\s*)${COOKIE_NAME}=([^;]+)`));
  if (!m) return { ok: false, locked: false };
  const parts = m[1].split('.'); if (parts.length !== 3) return { ok: false, locked: false };
  const ver = parseInt(parts[0], 10), exp = parseInt(parts[1], 10);
  if (!Number.isFinite(ver) || !Number.isFinite(exp) || exp < Math.floor(Date.now() / 1000) || ver !== (await getSessionVersion(env))) return { ok: false, locked: false };
  return (await timingSafeEqualStr(parts[2], await hmacSign(`${parts[0]}.${parts[1]}`, env.ADMIN))) ? { ok: true, mode: 'cookie' } : { ok: false, locked: false };
}
async function hmacSign(message, secret) { const enc = new TextEncoder(), key = await crypto.subtle.importKey('raw', enc.encode(String(secret)), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']); return bytesToHex(new Uint8Array(await crypto.subtle.sign('HMAC', key, enc.encode(message)))); }

async function handleStatus(env, url, adminPath) {
  const [wg, masque, pool, settings, subToken, audit, lastBackup, lastRefresh, weekly, bans, pins] = await Promise.all([
    getKvCredCached(env, KV_KEYS.WG), getKvCredCached(env, KV_KEYS.MASQUE), env.KV.get(KV_KEYS.POOL, 'json'),
    getSettings(env, url.hostname), getOrCreateSubToken(env), env.KV.get(KV_KEYS.AUDIT, 'json'),
    env.KV.get(KV_KEYS.LAST_BACKUP_MAIL, 'json'), env.KV.get(KV_KEYS.REFRESH_META, 'json'),
    env.KV.get(KV_KEYS.WEEKLY, 'json'),
    getList(env, KV_KEYS.BAN_LIST), getList(env, KV_KEYS.PIN_LIST),
  ]);
  const banSet = new Set(bans), pinSet = new Set(pins), baseSub = `${url.origin}/sub?token=${subToken}`;
  const rawNodes = (Array.isArray(pool?.nodes) ? pool.nodes : []).filter((n) => !isNodeInSet(n, banSet));
  const mapRow = (n) => ({ cc: n.cc, server: n.server, port: n.port, proto: n.proto, speedMbps: n.speedMbps, pingMs: n.pingMs, uptimeHours: n.uptimeHours || 0, seenCount: n.seenCount || 1, tcpOk: typeof n.tcpOk === 'boolean' ? n.tcpOk : null, tcpRttMs: n.tcpRttMs || null, rank: n.rank, pinned: isNodeInSet(n, pinSet) });
  const allNodes = rawNodes.map(mapRow).sort((a, b) => (b.pinned - a.pinned) || ((b.rank || 0) - (a.rank || 0)));
  return jsonResp({
    ok: true, app: APP_NAME, version: APP_VERSION, adminPath,
    wg: isValidWgCred(wg) ? { deviceId: String(wg.deviceId || '').slice(0, 8), ipv4: wg.ipv4, updatedAt: wg.updatedAt } : null,
    masque: isValidMasqueCred(masque) ? { deviceId: String(masque.deviceId || '').slice(0, 8), ipv4: masque.ipv4, updatedAt: masque.updatedAt } : null,
    pool: pool ? { source: pool.source || 'vpngate', count: rawNodes.length, totalParsed: pool.totalParsed || rawNodes.length, tcpProbed: pool.tcpProbed || 0, tcpAlive: pool.tcpAlive || 0, countries: pool.countries || [], blobCount: Object.keys(pool.blobs || {}).length, updatedAt: pool.updatedAt || null, lastRefresh: lastRefresh || null, preview: applyPinsFirst(rawNodes, pinSet, 8, settings.preferredCcs, settings.protoFilter).map(mapRow), allNodes } : null,
    bans, pins, settings, audit: audit || null, lastRefresh: lastRefresh || null, weekly: weekly || null,
    email: { configured: isEmailConfigured(env), from: env.ALERT_FROM ? maskEmail(env.ALERT_FROM) : '', to: env.ALERT_TO ? maskEmail(env.ALERT_TO) : '', lastBackupAt: lastBackup?.time || null },
    subToken, urls: { default: baseSub, directWarp: `${baseSub}&chain=0`, minimal: `${baseSub}&rules=minimal` },
  });
}

/**
 * @param {Request} request
 * @param {any} env
 * @param {string} selfHost
 */
async function handleDiag(request, env, selfHost) {
  const cf = /** @type {any} */ (request).cf || {}, checks = [];
  try { const t0 = Date.now(); await Promise.all([generateX25519Pair(), generateP256Pair()]); checks.push({ name: 'Web Crypto (X25519 + P-256)', ok: true, detail: `支持正常 (${Date.now() - t0} ms)` }); } catch (e) { checks.push({ name: 'Web Crypto (X25519 + P-256)', ok: false, detail: e.message }); }
  try { const t0 = Date.now(), val = String(Date.now()); await env.KV.put('obs:diag:ping', val, { expirationTtl: 60 }); const got = await env.KV.get('obs:diag:ping'); checks.push({ name: 'KV 读写与延迟', ok: got === val, detail: got === val ? `读写一致 (${Date.now() - t0} ms)` : '读取不一致' }); } catch (e) { checks.push({ name: 'KV 读写与延迟', ok: false, detail: e.message }); }
  const [wg, mq, pool, pins, bans] = await Promise.all([getKvCredCached(env, KV_KEYS.WG), getKvCredCached(env, KV_KEYS.MASQUE), env.KV.get(KV_KEYS.POOL, 'json'), getList(env, KV_KEYS.PIN_LIST), getList(env, KV_KEYS.BAN_LIST)]);
  checks.push({ name: 'WARP 载体凭证', ok: isValidWgCred(wg) || isValidMasqueCred(mq), detail: `WG=${isValidWgCred(wg) ? '就绪' : '缺'} · MASQUE=${isValidMasqueCred(mq) ? '就绪' : '缺'}` });
  const pLen = Array.isArray(pool?.nodes) ? pool.nodes.length : 0;
  checks.push({ name: 'OpenGate 落地池', ok: pLen > 0, detail: pLen > 0 ? `${pLen} 节点 · 来源=${pool.source || 'worker'} · 存活 ${pool.tcpAlive || 0}/${pool.tcpProbed || 0} · 置顶${pins.length}/拉黑${bans.length}` : '缓存为空（启用自动降级 WARP-only）' });
  const sock = await loadSocketConnect();
  checks.push({ name: 'OpenVPN 握手拨测 (sockets)', ok: Boolean(sock), detail: sock ? '已启用' : '当前运行时不支持（自动降级）' });
  const s = await getSettings(env, selfHost);
  const mqModes = [s.masqueQuic ? 'QUIC' : '', s.masqueH2 ? 'H2' : ''].filter(Boolean).join('+') || 'OFF';
  checks.push({ name: '两跳与载体配额', ok: true, detail: `两跳=${s.chainMode ? 'ON' : 'OFF'} · WG=${s.wgCount} / MASQUE=${s.masqueCount}[${mqModes}] / Gate=${s.gateCount} · 兼容=${s.compatMode}` });
  checks.push({ name: '邮件告警与健康周报', ok: isEmailConfigured(env), detail: isEmailConfigured(env) ? '已启用' : '未配置（可选）' });
  return jsonResp({ ok: true, allOk: checks.slice(0, 3).every((c) => c.ok), edge: { colo: cf.colo || '-', country: cf.country || '-', asOrganization: cf.asOrganization || '-', httpProtocol: cf.httpProtocol || '-', tlsVersion: cf.tlsVersion || '-' }, checks, ts: new Date().toISOString() });
}

async function handleImport(request, env, selfHost) {
  const body = await safeJson(request); if (body === null) return jsonResp({ error: '无效或过大的 JSON' }, 400);
  const data = body?.backup || body; if (!data || typeof data !== 'object') return jsonResp({ error: '无效的 JSON 对象' }, 400);
  const imported = [];
  if (data.wg !== undefined && data.wg !== null) { const wgErr = wgCredError(data.wg); if (wgErr) return jsonResp({ error: wgErr }, 400); await putKvCredCached(env, KV_KEYS.WG, data.wg); imported.push('wg'); }
  if (data.masque !== undefined && data.masque !== null) { const cleanMq = { ...data.masque, privateKey: ensureSec1P256(data.masque.privateKey), peerPublicKey: normalizePemKey(data.masque.peerPublicKey || DEFAULT_MASQUE_PEER_PUB) }; if (!isValidMasqueCred(cleanMq)) return jsonResp({ error: 'MASQUE 凭证校验失败' }, 400); await putKvCredCached(env, KV_KEYS.MASQUE, cleanMq); imported.push('masque'); }
  if (data.settings && typeof data.settings === 'object') { await env.KV.put(KV_KEYS.SETTINGS, JSON.stringify(sanitizeSettings(data.settings, selfHost))); invalidateCfgCache(env, 'settings'); imported.push('settings'); }
  if (typeof data.subToken === 'string' && /^[a-f0-9]{16,64}$/i.test(data.subToken)) { await putSubTokenCached(env, data.subToken); imported.push('subToken'); }
  if (Array.isArray(data.bans)) { await env.KV.put(KV_KEYS.BAN_LIST, JSON.stringify([...new Set(data.bans.map(normalizeListEntry).filter(Boolean))].slice(0, MAX_BANS))); invalidateCfgCache(env, KV_KEYS.BAN_LIST); imported.push('bans'); }
  if (Array.isArray(data.pins)) { await env.KV.put(KV_KEYS.PIN_LIST, JSON.stringify([...new Set(data.pins.map(normalizeListEntry).filter(Boolean))].slice(0, MAX_PINS))); invalidateCfgCache(env, KV_KEYS.PIN_LIST); imported.push('pins'); }
  if (!imported.length) return jsonResp({ error: '未检测到有效导入字段' }, 400);
  return jsonResp({ ok: true, imported });
}

function parseCcList(input) {
  const raw = Array.isArray(input) ? input.join(',') : String(input || '');
  const list = raw.toUpperCase().split(/[\s,;]+/).map((s) => s.trim()).filter((s) => /^[A-Z]{2}$/.test(s));
  return list.length ? [...new Set(list)] : [...DEFAULT_PREF_CCS];
}
function parseSniList(input) {
  const raw = Array.isArray(input) ? input.join(',') : String(input || '');
  const re = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i;
  const list = raw.split(/[\s,;]+/).map((s) => s.trim().toLowerCase()).filter((s) => s.length <= 120 && re.test(s));
  return [...new Set(list)].slice(0, 32);
}
function sanitizeSettings(body, selfHost) {
  const pf = String(body?.protoFilter || 'all').toLowerCase(), am = String(body?.awgMode || 'balanced').toLowerCase();
  let wgCount = clampInt(body?.wgCount, 0, 24, 8);
  const masqueCount = clampInt(body?.masqueCount, 0, 16, 4);
  const masqueQuic = body?.masqueQuic !== false && body?.masqueQuic !== '0';
  const masqueH2 = body?.masqueH2 === true || body?.masqueH2 === '1';
  if (wgCount === 0 && (masqueCount === 0 || (!masqueQuic && !masqueH2))) wgCount = 8;
  return {
    wgCount, masqueCount, masqueQuic, masqueH2, masqueSnis: parseSniList(body?.masqueSnis), gateCount: clampInt(body?.gateCount, 2, 32, 16),
    awgMode: VALID_AWG_MODES.includes(am) ? am : 'balanced',
    autoRotate: body?.autoRotate !== false && body?.autoRotate !== '0',
    seedEpoch: clampInt(body?.seedEpoch, 1, 999999999, 1),
    preferredCcs: parseCcList(body?.preferredCcs),
    protoFilter: ['all', 'tcp', 'udp'].includes(pf) ? pf : 'all',
    chainMode: body?.chainMode !== false && body?.chainMode !== '0',
    compatMode: body?.compatMode === 'strict' ? 'strict' : 'standard',
    autoGroup: body?.autoGroup === true || body?.autoGroup === '1',
    rulesMode: body?.rulesMode === 'minimal' ? 'minimal' : 'cn',
    adBlock: body?.adBlock !== false && body?.adBlock !== '0',
    splitMode: body?.splitMode !== false && body?.splitMode !== '0',
    enableIpv6: body?.enableIpv6 !== false && body?.enableIpv6 !== '0',
    probeUrl: sanitizeProbeUrl(String(body?.probeUrl || '').trim(), selfHost || ''),
  };
}
function sanitizeProbeUrl(raw, selfHost) {
  if (!raw) return DEFAULT_PROBE_URL;
  try {
    const u = new URL(raw); if (u.protocol !== 'http:' && u.protocol !== 'https:') return DEFAULT_PROBE_URL;
    const h = u.hostname.toLowerCase().replace(/^\[|\]$/g, '');
    if (h === 'localhost' || (selfHost && h === selfHost.toLowerCase()) || isPrivateOrLocalServer(h)) return DEFAULT_PROBE_URL;
    return u.toString();
  } catch { return DEFAULT_PROBE_URL; }
}
async function getOrCreateSubToken(env) { let t = await getSubTokenCached(env); if (!t) t = await resetSubToken(env); return t; }
async function resetSubToken(env) { const t = bytesToHex(crypto.getRandomValues(new Uint8Array(24))); await putSubTokenCached(env, t); return t; }
async function getSettings(env, selfHost) {
  const c = getKvCache(env), key = String(selfHost || ''), now = Date.now(), cached = c.settings.get(key);
  if (cached && now - cached.ts < CFG_CACHE_TTL_MS) return cached.data;
  const data = sanitizeSettings((await env.KV.get(KV_KEYS.SETTINGS, 'json')) || {}, selfHost);
  c.settings.set(key, { ts: now, data });
  return data;
}

/* ========================= 订阅编译、降级兜底与脱敏结构预览 ========================= */

function etagMatches(ifNoneMatch, etag) { if (!ifNoneMatch) return false; return ifNoneMatch.split(',').some((raw) => { const t = raw.trim().replace(/^W\//i, ''); return t === '*' || t === etag; }); }
function yamlPem(keyName, pem) { const cl = sanitizePemText(pem); return cl ? [`    ${keyName}: |`, ...cl.split('\n').map((l) => `      ${l}`)] : []; }
function ccFlag(cc) { return /^[A-Z]{2}$/.test(cc) ? String.fromCodePoint(cc.charCodeAt(0) + 127397, cc.charCodeAt(1) + 127397) : '🌐'; }

async function buildSubscriptionPlan(env, url, opts = {}) {
  let [wg, masque, pool, settings, bans, pins] = await Promise.all([
    getKvCredCached(env, KV_KEYS.WG), getKvCredCached(env, KV_KEYS.MASQUE),
    env.KV.get(KV_KEYS.POOL, 'json'), getSettings(env, url.hostname),
    getList(env, KV_KEYS.BAN_LIST), getList(env, KV_KEYS.PIN_LIST),
  ]);
  const wgReady = isValidWgCred(wg), mqReady = isValidMasqueCred(masque);
  const wgVer = wgReady ? (wg.updatedAt || wg.deviceId || '1') : '0';
  const mqVer = mqReady ? (masque.updatedAt || masque.deviceId || '1') : '0';
  const chainParam = url.searchParams.get('chain');
  const chainMode = (chainParam !== null ? chainParam !== '0' : settings.chainMode) && (wgReady || mqReady);

  if (!Array.isArray(pool?.nodes) || !pool.nodes.length) {
    const lastGood = await env.KV.get(KV_KEYS.LAST_GOOD, 'json');
    if (Array.isArray(lastGood?.nodes) && lastGood.nodes.length) {
      pool = lastGood;
    } else if (opts.allowFetch) {
      try { pool = await refreshPool(env, { skipProbe: true }); }
      catch (e) {
        if (!wgReady && !mqReady) throw e;
        pool = { nodes: [], blobs: {}, updatedAt: null }; // OpenGate 异常但 WARP 就绪，触发 WARP-only 降级
      }
    } else {
      pool = { nodes: [], blobs: {}, updatedAt: null };
    }
  }

  const forceRefresh = url.searchParams.get('refresh') === '1';
  const ccParam = url.searchParams.get('cc'), preferredCcs = ccParam ? parseCcList(ccParam) : settings.preferredCcs, strictCc = Boolean(ccParam);
  const gateCount = url.searchParams.has('max') ? clampInt(url.searchParams.get('max'), 1, 32, 16) : settings.gateCount;
  const protoParam = (url.searchParams.get('proto') || '').toLowerCase(), protoFilter = ['all', 'tcp', 'udp'].includes(protoParam) ? protoParam : settings.protoFilter;
  const awgParam = (url.searchParams.get('awg') || '').toLowerCase(), awgMode = VALID_AWG_MODES.includes(awgParam) ? awgParam : settings.awgMode;
  const rulesParam = url.searchParams.get('rules'), rulesMode = rulesParam ? (rulesParam.toLowerCase() === 'minimal' ? 'minimal' : 'cn') : settings.rulesMode;
  const compatParam = (url.searchParams.get('compat') || '').toLowerCase(), compatMode = (compatParam === 'strict' || compatParam === 'standard') ? compatParam : settings.compatMode;
  const adsParam = url.searchParams.get('ads'), adBlock = adsParam !== null ? adsParam !== '0' : settings.adBlock;
  const splitParam = url.searchParams.get('split'), splitMode = splitParam !== null ? splitParam !== '0' : settings.splitMode;
  const ipv6Param = url.searchParams.get('ipv6'), enableIpv6 = ipv6Param !== null ? ipv6Param !== '0' : settings.enableIpv6;
  const autoParam = url.searchParams.get('auto'), autoGroup = autoParam !== null ? autoParam !== '0' : settings.autoGroup;
  const probeParam = url.searchParams.get('probe'), probeUrl = probeParam ? sanitizeProbeUrl(probeParam, url.hostname) : settings.probeUrl;
  const wgCount = url.searchParams.has('wgc') ? clampInt(url.searchParams.get('wgc'), 0, 24, settings.wgCount) : settings.wgCount;
  const masqueCount = url.searchParams.has('mqc') ? clampInt(url.searchParams.get('mqc'), 0, 16, settings.masqueCount) : settings.masqueCount;
  const mqh3Param = url.searchParams.get('mqh3'), masqueQuic = mqh3Param !== null ? mqh3Param !== '0' : settings.masqueQuic;
  const mqh2Param = url.searchParams.get('mqh2'), masqueH2 = mqh2Param !== null ? mqh2Param !== '0' : settings.masqueH2;
  const sniParam = url.searchParams.get('sni');
  const paramSnis = sniParam ? parseSniList(sniParam) : [];
  const envSnis = parseSniList(env?.MASQUE_SNI_LIST);
  const activeSnis = paramSnis.length ? paramSnis : (settings.masqueSnis.length ? settings.masqueSnis : (envSnis.length ? envSnis : MASQUE_SNIS));

  const bucket = Math.floor(Date.now() / ROTATE_BUCKET_MS);
  const effectiveSeed = forceRefresh ? `${Date.now()}-${randInt(1, 999999)}` : (settings.autoRotate ? `e${settings.seedEpoch}:b${bucket}` : `e${settings.seedEpoch}:locked`);
  const rng = forceRefresh ? null : mulberry32(fnv1a32(effectiveSeed));

  const warpNodes = [];
  if (wgReady && wgCount > 0) {
    const wgSlots = pickStratifiedWgSlots(WG_CIDRS, WG_PORTS_PRIORITY, WG_PORTS_SECONDARY, wgCount, rng);
    for (let i = 0; i < wgSlots.length; i++) {
      const ep = wgSlots[i];
      let awgOpt = null;
      if (awgMode !== 'off') {
        const awgRng = mulberry32(fnv1a32(`${wg.privateKey}|${ep.host}:${ep.port}|${awgMode}`));
        awgOpt = computeAwgParams([Math.floor(awgRng() * 256), Math.floor(awgRng() * 256), Math.floor(awgRng() * 256)], awgMode);
      }
      warpNodes.push({ proto: 'awg', name: `WARP-AWG-${ep.host.split('.').slice(-2).join('.')}-${ep.port}`, server: ep.host, port: ep.port, privateKey: wg.privateKey, peerPublicKey: wg.peerPublicKey, ipv4: wg.ipv4, ipv6: wg.ipv6, reserved: Array.isArray(wg.reserved) && wg.reserved.length === 3 ? wg.reserved : [0, 0, 0], awgOpt });
    }
    if (enableIpv6 && WG_IPV6_PREFIXES.length) {
      const v6Host = `${WG_IPV6_PREFIXES[0]}${randInt(1, 0xffff, rng).toString(16)}`;
      const v6Port = WG_PORTS_PRIORITY[randInt(0, WG_PORTS_PRIORITY.length - 1, rng)];
      let awgOpt = null;
      if (awgMode !== 'off') {
        const awgRng = mulberry32(fnv1a32(`${wg.privateKey}|${v6Host}:${v6Port}|${awgMode}`));
        awgOpt = computeAwgParams([Math.floor(awgRng() * 256), Math.floor(awgRng() * 256), Math.floor(awgRng() * 256)], awgMode);
      }
      warpNodes.push({ proto: 'awg', name: `WARP-AWG-V6-${v6Port}`, server: v6Host, port: v6Port, privateKey: wg.privateKey, peerPublicKey: wg.peerPublicKey, ipv4: wg.ipv4, ipv6: wg.ipv6, reserved: Array.isArray(wg.reserved) && wg.reserved.length === 3 ? wg.reserved : [0, 0, 0], awgOpt });
    }
  }
  if (mqReady && masqueCount > 0 && (masqueQuic || masqueH2)) {
    const mqPriv = ensureSec1P256(masque.privateKey), mqPub = normalizePemKey(masque.peerPublicKey);
    const usedH2Hosts = new Set();
    const mqNets = [];
    if (masqueQuic) mqNets.push('h3');
    if (masqueH2) mqNets.push('h2');
    for (const net of mqNets) {
      const mqSlots = pickStratifiedMasqueSlots(MASQUE_IPS, MASQUE_PORTS_PRIORITY, MASQUE_PORTS_SECONDARY, masqueCount, rng);
      for (const ep of mqSlots) {
        let host = ep.host;
        // H2 (TCP)：仅在 162.159.198/199.2–254 区段随机去重（避开实测易断的 .1）
        if (net === 'h2') {
          const parts = ep.host.split('.');
          const baseCidr = MASQUE_H2_CIDRS.includes(parts.slice(0, 3).join('.')) ? parts.slice(0, 3).join('.') : MASQUE_H2_CIDRS[randInt(0, MASQUE_H2_CIDRS.length - 1, rng)];
          if (usedH2Hosts.size === 0) {
            host = `${baseCidr}.2`;
          } else {
            let oct = randInt(2, 254, rng);
            while (usedH2Hosts.has(`${baseCidr}.${oct}`) && usedH2Hosts.size < MASQUE_H2_CIDRS.length * 253) oct = oct >= 254 ? 2 : oct + 1;
            host = `${baseCidr}.${oct}`;
          }
          usedH2Hosts.add(host);
        }
        warpNodes.push({ proto: net, name: `WARP-${net === 'h2' ? 'H2' : 'QUIC'}-${host.split('.').slice(-2).join('.')}-${ep.port}`, server: host, port: ep.port, privateKey: mqPriv, peerPublicKey: mqPub, ipv4: masque.ipv4, ipv6: masque.ipv6, sni: activeSnis[randInt(0, activeSnis.length - 1, rng)], network: net });
      }
    }
    if (enableIpv6 && masqueQuic && MASQUE_IPV6_PREFIXES.length) {
      const v6Host = `${MASQUE_IPV6_PREFIXES[0]}${randInt(1, 0xffff, rng).toString(16)}`;
      const v6Port = MASQUE_PORTS_PRIORITY[randInt(0, MASQUE_PORTS_PRIORITY.length - 1, rng)];
      warpNodes.push({ proto: 'h3', name: `WARP-QUIC-V6-${v6Port}`, server: v6Host, port: v6Port, privateKey: mqPriv, peerPublicKey: mqPub, ipv4: masque.ipv4, ipv6: masque.ipv6, sni: activeSnis[randInt(0, activeSnis.length - 1, rng)], network: 'h3' });
    }
  }

  const banSet = new Set(bans), pinSet = new Set(pins);
  const publicPoolNodes = (Array.isArray(pool?.nodes) ? pool.nodes : []).filter((n) => !isPrivateOrLocalServer(n.server));
  let sourceNodes = publicPoolNodes.filter((n) => !isNodeInSet(n, banSet));
  let banFallback = false;
  if (!sourceNodes.length && publicPoolNodes.length > 0) { sourceNodes = publicPoolNodes; banFallback = true; }
  const stalePool = Boolean(pool?.ts && Date.now() - pool.ts > POOL_STALE_MS);
  if (strictCc) { const ccSet = new Set(preferredCcs), narrowed = sourceNodes.filter((n) => ccSet.has(n.cc)); if (narrowed.length) sourceNodes = narrowed; }
  const gateNodes = applyPinsFirst(sourceNodes, pinSet, gateCount, preferredCcs, protoFilter);

  return { pool, wgReady, mqReady, wgVer, mqVer, forceRefresh, effectiveSeed, chainMode, preferredCcs, strictCc, gateCount, protoFilter, awgMode, rulesMode, compatMode, adBlock, splitMode, enableIpv6, autoGroup, probeUrl, wgCount, masqueCount, masqueQuic, masqueH2, activeSnis, bans, pins, pinSet, warpNodes, gateNodes, banFallback, stalePool };
}

async function handleSubPreview(env, url) {
  const plan = await buildSubscriptionPlan(env, url, { allowFetch: false });
  const built = renderMihomoYaml(plan.warpNodes, plan.gateNodes, plan.pool?.blobs || {}, plan.probeUrl, plan.rulesMode, plan.enableIpv6, plan.adBlock, plan.autoGroup, plan.chainMode, plan.compatMode, plan.splitMode);
  return jsonResp({
    ok: true,
    summary: { degraded: plan.gateNodes.length === 0, banFallback: plan.banFallback, stalePool: plan.stalePool, chainMode: plan.chainMode, splitMode: plan.splitMode, compatMode: plan.compatMode, rulesMode: plan.rulesMode, adBlock: plan.adBlock, enableIpv6: plan.enableIpv6, awgMode: plan.awgMode, yamlBytes: new TextEncoder().encode(built.yaml).byteLength, ruleCount: built.ruleCount, groups: built.groupNames },
    warpNodes: plan.warpNodes.map((n) => ({ name: n.name, proto: n.proto, server: n.server, port: n.port })),
    gateNodes: plan.gateNodes.map((n) => ({ cc: n.cc, proto: n.proto, server: n.server, port: n.port, speedMbps: n.speedMbps, pingMs: n.pingMs, pinned: isNodeInSet(n, plan.pinSet) })),
  });
}

async function handleSub(request, env, url, ctx) {
  const token = url.searchParams.get('token') || '';
  if (!/^[a-f0-9]{16,64}$/i.test(token)) return textResp('Not Found', 404);
  const storedToken = await getSubTokenCached(env);
  if (!storedToken || !(await timingSafeEqualStr(token, storedToken))) return textResp('Not Found', 404);

  let plan;
  try { plan = await buildSubscriptionPlan(env, url, { allowFetch: true }); }
  catch (e) { return textResp('WarpGate pool unavailable: ' + e.message, 503); }

  const degraded = plan.gateNodes.length === 0;
  if (degraded && !plan.warpNodes.length) return textResp('No nodes available.', 503);

  if (plan.pool?.ts && Date.now() - plan.pool.ts > POOL_REFRESH_MS) {
    ctx.waitUntil((async () => { if (!(await env.KV.get(KV_KEYS.REFRESH_BACKOFF))) await refreshPool(env); })().catch((e) => console.error('[WarpGate swr]', e?.message || e)));
  }

  let etag = null;
  if (!plan.forceRefresh) {
    const etagInput = [APP_VERSION, plan.effectiveSeed, plan.wgVer, plan.mqVer, plan.pool?.updatedAt || plan.pool?.ts || '', plan.chainMode ? '1' : '0', plan.splitMode ? '1' : '0', plan.preferredCcs.join(','), plan.strictCc ? '1' : '0', plan.gateCount, plan.protoFilter, plan.awgMode, plan.rulesMode, plan.compatMode, plan.adBlock ? '1' : '0', plan.enableIpv6 ? '1' : '0', plan.autoGroup ? '1' : '0', plan.probeUrl, plan.wgCount, plan.masqueCount, plan.masqueQuic ? '1' : '0', plan.masqueH2 ? '1' : '0', plan.activeSnis.join(','), plan.bans.join(','), plan.pins.join(',')].join('|');
    const hashBuf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(etagInput));
    etag = `"wgate-${bytesToHex(new Uint8Array(hashBuf).slice(0, 12))}"`;
  }
  const degradedFlags = [];
  if (degraded) degradedFlags.push('warp-only');
  if (plan.stalePool) degradedFlags.push('stale-pool');
  if (plan.banFallback) degradedFlags.push('ban-fallback');
  const subHeaders = {
    'content-type': 'text/yaml; charset=utf-8',
    'cache-control': plan.forceRefresh ? 'no-store' : 'private, no-cache, must-revalidate',
    'profile-title': APP_NAME, 'profile-update-interval': '3',
    'content-disposition': `attachment; filename="${APP_NAME}.yaml"`,
    'x-warpgate-nodes': `warp=${plan.warpNodes.length},gate=${plan.gateNodes.length}`,
    ...(degradedFlags.length ? { 'x-warpgate-degraded': degradedFlags.join(',') } : {}),
    ...(etag ? { etag } : {}), ...SEC_HEADERS,
  };
  if (etag && etagMatches(request.headers.get('If-None-Match'), etag)) return new Response(null, { status: 304, headers: subHeaders });
  if (request.method === 'HEAD') return new Response(null, { status: 200, headers: subHeaders });

  ctx.waitUntil(recordAuditThrottled(env, request, url));
  const built = renderMihomoYaml(plan.warpNodes, plan.gateNodes, plan.pool?.blobs || {}, plan.probeUrl, plan.rulesMode, plan.enableIpv6, plan.adBlock, plan.autoGroup, plan.chainMode, plan.compatMode, plan.splitMode);
  return new Response(built.yaml, { headers: subHeaders });
}

async function recordAuditThrottled(env, request, url) {
  try {
    const prev = await env.KV.get(KV_KEYS.AUDIT, 'json'), now = Date.now();
    if (prev?.ts && now - prev.ts < AUDIT_THROTTLE_MS) return;
    const rawIp = request.headers.get('CF-Connecting-IP') || 'unknown';
    const ipMasked = rawIp.includes('.') ? rawIp.split('.').slice(0, 3).join('.') + '.*' : rawIp.split(':').slice(0, 3).join(':') + ':*';
    await Promise.all([
      env.KV.put(KV_KEYS.AUDIT, JSON.stringify({ ts: now, time: new Date(now).toISOString(), ip: ipMasked, ua: String(request.headers.get('User-Agent') || '').slice(0, 80), query: url.search.replace(/token=[^&]+/, 'token=***') })),
      bumpWeekly(env, 'subTicks'),
    ]);
  } catch (e) { console.error('[WarpGate audit]', e?.message || e); }
}

function renderMihomoYaml(warpNodes, gateNodes, blobs, probeUrl, rulesMode, enableIpv6, adBlock, autoGroup, chainMode, compatMode, splitMode) {
  const strictCompat = compatMode === 'strict';
  const nameCounts = new Map(), usedNames = new Set();
  const uniq = (raw) => {
    const base = String(raw || 'node').trim() || 'node';
    if (!usedNames.has(base)) { usedNames.add(base); nameCounts.set(base, 1); return base; }
    let n = (nameCounts.get(base) || 1) + 1;
    while (usedNames.has(`${base}-${n}`)) n++;
    nameCounts.set(base, n);
    const next = `${base}-${n}`;
    usedNames.add(next);
    return next;
  };
  const proxyLines = [], warpNames = [], hasWarp = warpNodes.length > 0, hasGate = gateNodes.length > 0;
  for (const n of warpNodes) {
    n.name = uniq(n.name); warpNames.push(n.name);
    if (n.proto === 'awg') {
      proxyLines.push(`  - name: ${yq(n.name)}`, `    type: wireguard`, `    server: ${yq(n.server)}`, `    port: ${n.port}`, `    ip: ${yq(n.ipv4)}`, `    ipv6: ${yq(n.ipv6)}`, `    public-key: ${yq(n.peerPublicKey)}`, `    private-key: ${yq(n.privateKey)}`, `    reserved: [${n.reserved.join(', ')}]`, `    allowed-ips: ['0.0.0.0/0', '::/0']`, `    udp: true`, `    mtu: 1280`, `    persistent-keepalive: 25`, ...(!strictCompat ? [`    ip-stack:`, `      mode: auto`, `      congestion-controller: bbr`] : []), `    remote-dns-resolve: true`, `    dns: [1.1.1.1, 8.8.8.8]`);
      if (n.awgOpt) proxyLines.push(`    amnezia-wg-option:`, `      jc: ${n.awgOpt.jc}`, `      jmin: ${n.awgOpt.jmin}`, `      jmax: ${n.awgOpt.jmax}`, `      s1: 0`, `      s2: 0`, `      h1: 1`, `      h2: 2`, `      h3: 3`, `      h4: 4`);
    } else {
      const bareV4 = String(n.ipv4 || '').split('/')[0].trim() || '172.16.0.2';
      const bareV6 = String(n.ipv6 || '').split('/')[0].trim();
      proxyLines.push(`  - name: ${yq(n.name)}`, `    type: masque`, `    server: ${yq(n.server)}`, `    port: ${n.port}`, ...(n.network === 'h2' ? [`    network: h2`] : []), `    uri: ${yq(MASQUE_URI)}`, `    sni: ${yq(n.sni)}`, `    private-key: ${yq(n.privateKey)}`, `    public-key: ${yq(n.peerPublicKey)}`, `    ip: ${yq(bareV4)}`, ...(bareV6 ? [`    ipv6: ${yq(bareV6)}`] : []), `    mtu: 1280`, `    udp: true`, `    handshake-timeout: 5`, ...(!strictCompat ? [`    ip-stack:`, `      mode: auto`, `      congestion-controller: bbr`] : []), `    remote-dns-resolve: true`, `    dns: [1.1.1.1, 8.8.8.8]`);
    }
  }
  const ccCounter = {}, byCc = {}, gateNames = [], pemCache = new Map();
  const yamlPemRef = (keyName, ref) => {
    if (!ref || !blobs[ref]) return [];
    const cacheKey = keyName + ':' + ref;
    let lines = pemCache.get(cacheKey);
    if (!lines) { lines = yamlPem(keyName, blobs[ref]); pemCache.set(cacheKey, lines); }
    return lines;
  };
  for (const n of gateNodes) {
    ccCounter[n.cc] = (ccCounter[n.cc] || 0) + 1;
    const name = uniq(`${ccFlag(n.cc)} ${n.cc}-${ccCounter[n.cc]}-${n.proto.toUpperCase()}-${Math.round(n.speedMbps)}M`);
    gateNames.push(name); if (!byCc[n.cc]) byCc[n.cc] = []; byCc[n.cc].push(name);
    proxyLines.push(`  - name: ${yq(name)}`, `    type: openvpn`, `    server: ${yq(n.server)}`, `    port: ${n.port}`, `    proto: ${n.proto}`, ...yamlPemRef('ca', n.caRef), ...yamlPemRef('cert', n.certRef), ...yamlPemRef('key', n.keyRef));
    if (n.tcRef && blobs[n.tcRef]) proxyLines.push(...yamlPemRef('tls-crypt', n.tcRef));
    else if (n.tcv2Ref && blobs[n.tcv2Ref]) proxyLines.push(...yamlPemRef('tls-crypt-v2', n.tcv2Ref));
    else if (n.taRef && blobs[n.taRef]) { proxyLines.push(...yamlPemRef('tls-auth', n.taRef)); if (n.keyDirection === '0' || n.keyDirection === '1') proxyLines.push(`    key-direction: ${yq(n.keyDirection)}`); }
    if (n.cipher) proxyLines.push(`    cipher: ${yq(n.cipher)}`);
    if (Array.isArray(n.dataCiphers) && n.dataCiphers.length) proxyLines.push(`    data-ciphers: [${n.dataCiphers.map(yq).join(', ')}]`);
    if (n.dataCiphersFallback) proxyLines.push(`    data-ciphers-fallback: ${yq(n.dataCiphersFallback)}`);
    if (n.auth) proxyLines.push(`    auth: ${yq(n.auth)}`);
    if (n.compLzo) proxyLines.push(`    comp-lzo: ${yq(n.compLzo)}`);
    proxyLines.push(`    handshake-timeout: 12`, `    ping: 15`, `    ping-restart: 60`, `    udp: true`, ...(chainMode && hasWarp ? [`    dialer-proxy: "WARP直连"`] : []), ...(!strictCompat ? [`    ip-stack:`, `      mode: auto`, `      congestion-controller: bbr`] : []), `    remote-dns-resolve: true`, `    dns: [1.1.1.1, 8.8.8.8]`);
  }
  const useCnRules = rulesMode !== 'minimal', useAdBlock = useCnRules && adBlock, useSplit = useCnRules && Boolean(splitMode) && hasWarp && hasGate;
  const useAuto = Boolean(autoGroup);
  const mainGroupItems = [...(hasGate ? ['落地选择'] : []), ...(hasWarp ? ['WARP直连'] : []), 'DIRECT'];
  const groupNames = ['节点选择', ...(hasWarp ? ['WARP直连', ...(useAuto ? ['WARP自动'] : [])] : []), ...(hasGate ? ['落地选择', ...(useAuto ? ['落地自动'] : [])] : []), ...(useAdBlock ? ['🛡️ 广告拦截'] : [])];
  const groups = [`  - name: "节点选择"`, `    type: select`, `    proxies:`, ...mainGroupItems.map((x) => `      - ${yq(x)}`)];
  if (hasWarp) {
    groups.push(`  - name: "WARP直连"`, `    type: select`, `    proxies:`, ...warpNames.map((x) => `      - ${yq(x)}`), ...(useAuto ? [`      - "WARP自动"`] : []));
    if (useAuto) groups.push(`  - name: "WARP自动"`, `    type: url-test`, `    url: ${yq(probeUrl)}`, `    expected-status: 204`, `    interval: 240`, `    timeout: 4500`, `    max-failed-times: 3`, `    tolerance: 80`, `    lazy: false`, `    proxies:`, ...warpNames.map((x) => `      - ${yq(x)}`));
  }
  if (hasGate) {
    groups.push(`  - name: "落地选择"`, `    type: select`, `    proxies:`, ...gateNames.map((x) => `      - ${yq(x)}`), ...(useAuto ? [`      - "落地自动"`] : []));
    if (useAuto) groups.push(`  - name: "落地自动"`, `    type: url-test`, `    url: ${yq(probeUrl)}`, `    expected-status: 204`, `    interval: 240`, `    timeout: 10000`, `    max-failed-times: 2`, `    tolerance: 100`, `    lazy: true`, `    proxies:`, ...gateNames.map((x) => `      - ${yq(x)}`));
  }
  if (useAdBlock) groups.push(`  - name: "🛡️ 广告拦截"`, `    type: select`, `    proxies:`, `      - REJECT`, `      - DIRECT`);
  const rawRules = buildRuleSet(rulesMode, useAdBlock, useSplit), rules = rawRules.map((line) => `  - ${line}`);
  const dnsPolicy = useCnRules ? [`  nameserver-policy:`, `    "geosite:private,cn":`, `      - https://223.5.5.5/dns-query`, `      - https://doh.pub/dns-query`, `    "+.msftconnecttest.com,+.msftncsi.com,+.ntp.org,+.pool.ntp.org":`, `      - https://223.5.5.5/dns-query`, `      - https://doh.pub/dns-query`] : [];
  const yaml = [
    `mixed-port: 7890`, `allow-lan: false`, `mode: rule`, `log-level: warning`, `ipv6: ${enableIpv6}`,
    `unified-delay: true`, `tcp-concurrent: true`, `keep-alive-idle: 600`, `keep-alive-interval: 30`, `find-process-mode: strict`,
    `profile:`, `  store-selected: true`, `  store-fake-ip: true`,
    `sniffer:`, `  enable: true`, `  parse-pure-ip: true`, `  override-destination: true`,
    `  sniff:`, `    HTTP:`, `      ports: [80, 8080-8880]`, `      override-destination: true`, `    TLS:`, `      ports: [443, 8443]`, `    QUIC:`, `      ports: [443, 8443]`,
    `  skip-domain:`, `    - "Mijia Cloud"`, `    - "+.push.apple.com"`,
    ...(!strictCompat ? [`  skip-dst-address:`, `    - 127.0.0.0/8`, `    - 10.0.0.0/8`, `    - 172.16.0.0/12`, `    - 192.168.0.0/16`, `    - 100.64.0.0/10`, `    - fc00::/7`, `    - fe80::/10`] : []),
    `dns:`, `  enable: true`, `  ipv6: ${enableIpv6}`, ...(!strictCompat ? [`  cache-algorithm: arc`] : []),
    `  enhanced-mode: fake-ip`, `  fake-ip-range: 198.18.0.1/16`,
    `  fake-ip-filter:`, `    - "*.lan"`, `    - "+.local"`, `    - "localhost.ptlogin2.qq.com"`, `    - "+.home.arpa"`, `    - "+.push.apple.com"`, `    - "+.stun.*.*"`, `    - "+.msftconnecttest.com"`, `    - "+.msftncsi.com"`, `    - "time.*.com"`, `    - "ntp.*.com"`, `    - "+.ntp.org"`, `    - "+.pool.ntp.org"`, ...(useCnRules ? [`    - "geosite:private"`] : []),
    `  respect-rules: true`,
    `  default-nameserver:`, `    - 223.5.5.5`, `    - 119.29.29.29`,
    `  proxy-server-nameserver:`, `    - https://223.5.5.5/dns-query`, `    - https://doh.pub/dns-query`,
    `  direct-nameserver:`, `    - https://223.5.5.5/dns-query`, `    - https://doh.pub/dns-query`,
    `  nameserver:`, `    - https://1.1.1.1/dns-query`, `    - https://8.8.8.8/dns-query`,
    ...dnsPolicy, `proxies:`, ...proxyLines, `proxy-groups:`, ...groups, `rules:`, ...rules, ``,
  ].join('\n');
  return { yaml, groupNames, ruleCount: rawRules.length };
}

/* ========================= 通用工具 ========================= */

function yq(s) { return JSON.stringify(String(s ?? '')); }
function escHtml(s) { return String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])); }
function clampInt(v, min, max, fallback) { const n = parseInt(v, 10); return Number.isFinite(n) ? Math.max(min, Math.min(max, n)) : fallback; }
function bytesToB64(bytes) { let bin = ''; for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]); return btoa(bin); }
function b64ToBytes(b64) { const bin = atob(b64); const out = new Uint8Array(bin.length); for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i); return out; }
async function safeJson(req, maxBytes = MAX_JSON_BYTES) {
  try { const cl = parseInt(req.headers.get('content-length') || '0', 10); if (cl > maxBytes) return null; const text = await req.text(); if (new TextEncoder().encode(text).byteLength > maxBytes) return null; return JSON.parse(text); } catch { return null; }
}
function textResp(body, status = 200) { return new Response(body, { status, headers: { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store', ...SEC_HEADERS } }); }
function jsonResp(obj, status = 200, extraHeaders = {}) { return new Response(JSON.stringify(obj), { status, headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...SEC_HEADERS, ...extraHeaders } }); }

/* ============================================================================
 *  前台公开页面：WarpGate · 光纤跃迁（单模式 · 17 核心函数全融合）
 * ============================================================================ */

function buildGameHtml(publicSeed, isCustomAdminPath, publicStats) {
  const sharedEngineSrc = [fnv1a32, mulberry32, randInt, shuffle, bytesToHex, pickStratifiedWgSlots, pickStratifiedMasqueSlots, computeAwgParams, scoreNode, selectBalancedNodes, parseCsvLine, extractTagBlock, parseOvpn, internBlob, ipv4ToInt, matchIpv4Cidr, buildRuleSet].map((f) => f.toString()).join('\n');
  const publicCfgJson = JSON.stringify({ seed: publicSeed, version: APP_VERSION, stats: publicStats || null, wgCidrs: WG_CIDRS, wgPrio: WG_PORTS_PRIORITY, wgSec: WG_PORTS_SECONDARY, mqIps: MASQUE_IPS, mqPrio: MASQUE_PORTS_PRIORITY, mqSec: MASQUE_PORTS_SECONDARY });
  const defaultHintScript = isCustomAdminPath ? '' : `\n(function(){var c=0,t=null;$('verDot').addEventListener('click',function(){c+=1;clearTimeout(t);t=setTimeout(function(){c=0;},900);if(c>=3)window.location.href='/admin';});document.addEventListener('keydown',function(e){if((e.ctrlKey||e.metaKey)&&e.shiftKey&&e.key.toLowerCase()==='l'){e.preventDefault();window.location.href='/admin';}});})();`;
  return `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1,user-scalable=no">
<title>WarpGate · 光纤跃迁</title>
<style>
  :root{--bg:#060914;--line:rgba(148,163,184,0.18);--text:#f1f5f9;--muted:#94a3b8;--dim:#64748b;--cyan:#38bdf8;--teal:#2dd4bf;--amber:#f59e0b;--rose:#f43f5e;--green:#22c55e}
  *{box-sizing:border-box;-webkit-tap-highlight-color:transparent}
  html,body{margin:0;min-height:100%;font-family:system-ui,-apple-system,"Segoe UI",Roboto,"PingFang SC",sans-serif;color:var(--text);background:radial-gradient(960px 520px at 14% -12%,rgba(56,189,248,0.16),transparent 60%),radial-gradient(820px 460px at 88% 0%,rgba(45,212,191,0.14),transparent 55%),var(--bg)}
  .wrap{max-width:940px;margin:0 auto;padding:18px 14px 34px}
  .top{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:10px;flex-wrap:wrap}
  .brand{display:flex;align-items:center;gap:12px}
  .logo{width:40px;height:40px;border-radius:12px;display:flex;align-items:center;justify-content:center;background:linear-gradient(135deg,var(--cyan),var(--teal));color:#04151c}
  h1{font-size:20px;margin:0} .sub{font-size:12px;color:var(--muted)}
  .pill{font-family:ui-monospace,monospace;font-size:11px;padding:4px 10px;border-radius:999px;background:rgba(14,22,41,0.88);border:1px solid var(--line);color:var(--muted)} .pill strong{color:var(--cyan)}
  .live-bar{font-family:ui-monospace,monospace;font-size:11px;padding:7px 12px;border-radius:10px;margin-bottom:12px;background:rgba(56,189,248,0.08);border:1px solid rgba(56,189,248,0.24);color:#bae6fd}
  .panel{background:linear-gradient(180deg,rgba(20,30,54,0.78),rgba(14,22,41,0.94));border:1px solid var(--line);border-radius:16px;padding:16px}
  .hud{display:grid;grid-template-columns:repeat(5,1fr);gap:8px;margin-bottom:12px}
  .kpi{background:rgba(6,9,20,0.62);border:1px solid var(--line);border-radius:10px;padding:8px 6px;text-align:center}
  .kpi .k{font-size:10px;color:var(--dim)} .kpi .v{font-family:ui-monospace,monospace;font-size:16px;font-weight:800;margin-top:1px}
  .stage{position:relative;border-radius:14px;overflow:hidden;border:1px solid var(--line);background:#070c1a;margin-bottom:10px;touch-action:none;cursor:pointer}
  canvas{display:block;width:100%;height:310px}
  .overlay{position:absolute;inset:0;display:flex;flex-direction:column;align-items:center;justify-content:center;padding:22px;text-align:center;background:rgba(6,9,20,0.84);backdrop-filter:blur(5px)}
  .overlay h2{margin:0 0 8px;font-size:24px;background:linear-gradient(90deg,var(--cyan),var(--teal));-webkit-background-clip:text;background-clip:text;color:transparent}
  .overlay p{margin:0 0 14px;font-size:13px;color:var(--muted)}
  .legend{display:flex;gap:8px;flex-wrap:wrap;justify-content:center;margin-bottom:16px;font-size:12px}
  .lg{padding:4px 10px;border-radius:999px;border:1px solid var(--line);background:rgba(14,22,41,0.88)}
  .ov-stats{font-family:ui-monospace,monospace;font-size:12px;color:#cbd5e1;background:rgba(14,22,41,0.9);border:1px solid var(--line);border-radius:10px;padding:10px 14px;margin-bottom:14px;white-space:pre-line}
  .btn-start{background:linear-gradient(135deg,var(--cyan),var(--teal));color:#04151c;border:0;border-radius:12px;padding:12px 30px;font-size:15px;font-weight:800;cursor:pointer}
  .btn-icon{background:rgba(14,22,41,0.88);color:var(--text);border:1px solid var(--line);padding:5px 10px;border-radius:999px;font-size:12px;cursor:pointer}
  .feed{font-family:ui-monospace,monospace;font-size:12px;padding:8px 12px;border-radius:10px;background:rgba(6,9,20,0.58);border:1px solid var(--line);color:var(--muted);min-height:34px}
  .engine-bar{font-family:ui-monospace,monospace;font-size:10.5px;margin-top:8px;padding:6px 10px;border-radius:8px;background:rgba(6,9,20,0.46);border:1px dashed var(--line);color:var(--dim)}
  .footer{margin-top:14px;text-align:center;font-size:11px;color:var(--dim);user-select:none} .hide{display:none!important}
  @media (max-width:680px){.hud{grid-template-columns:repeat(3,1fr)}canvas{height:260px}}
</style>
</head>
<body>
<div class="wrap">
  <header class="top">
    <div class="brand"><div class="logo"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><path d="M5 12h14"/><path d="m12 5 7 7-7 7"/></svg></div><div><h1>WarpGate · 光纤跃迁</h1><div class="sub">上下切道 · 撞绿门加速 · 躲红球 · 17 核心函数全融合</div></div></div>
    <div style="display:flex;gap:8px;align-items:center"><span class="pill">SEED <strong id="seedLabel">-</strong></span><button id="btnSound" class="btn-icon" onclick="toggleSound()">🔊 音效开</button></div>
  </header>
  <div id="liveBanner" class="live-bar">正在同步脱敏节点世界...</div>
  <section class="panel">
    <div class="hud">
      <div class="kpi"><div class="k">得分</div><div class="v" id="hScore" style="color:var(--cyan)">0</div></div>
      <div class="kpi"><div class="k">最高</div><div class="v" id="hBest">0</div></div>
      <div class="kpi"><div class="k">护盾</div><div class="v" id="hShield" style="color:var(--amber)">0</div></div>
      <div class="kpi"><div class="k">去重省流</div><div class="v" id="hDedup" style="color:var(--teal)">0%</div></div>
      <div class="kpi"><div class="k">生命</div><div class="v" id="hLife" style="color:var(--rose)">♥♥♥</div></div>
    </div>
    <div id="stage" class="stage"><canvas id="cv" width="920" height="310"></canvas>
      <div id="overlay" class="overlay">
        <h2 id="ovTitle">光纤跑道就绪</h2>
        <p id="ovDesc">按 <strong>↑ / ↓</strong>（或 <strong>W / S</strong>、<strong>直接点击跑道</strong>）切换 3 条光纤跑道：</p>
        <div class="legend"><span class="lg" style="border-color:rgba(34,197,94,0.5);color:#86efac">🟢 跃迁门：撞进去加分</span><span class="lg" style="border-color:rgba(245,158,11,0.5);color:#fcd34d">🟡 护盾：自动撞碎红球</span><span class="lg" style="border-color:rgba(244,63,94,0.5);color:#fda4af">🔴 坏包：注意躲开</span></div>
        <div id="ovStats" class="ov-stats hide"></div>
        <button id="ovBtn" class="btn-start" onclick="startGame()">开始冲刺</button>
      </div>
    </div>
    <div id="feed" class="feed">键盘 ↑/↓、W/S、1/2/3，或直接点选三条跑道移动</div>
    <div id="engineTag" class="engine-bar">17 核心函数就绪</div>
  </section>
  <div class="footer">WarpGate <span id="verDot">v${APP_VERSION}</span> · Zero External Assets · 100% Core-Fused Arcade</div>
</div>
<script>
${sharedEngineSrc}
var NL = String.fromCharCode(10), PUB = ${publicCfgJson}, $ = function(id){ return document.getElementById(id); }, cv = $('cv'), ctx = cv.getContext('2d');
var W = 920, H = 310, DPR = 1;
function resizeCanvas(){ DPR = Math.min(2, window.devicePixelRatio || 1); cv.width = W * DPR; cv.height = H * DPR; ctx.setTransform(DPR, 0, 0, DPR, 0, 0); }
resizeCanvas(); window.addEventListener('resize', resizeCanvas);
var LANES = [62, 155, 248], HUB_FLAGS = { JP:'🇯🇵',KR:'🇰🇷',SG:'🇸🇬',TW:'🇹🇼',HK:'🇭🇰',US:'🇺🇸',CA:'🇨🇦',GB:'🇬🇧',DE:'🇩🇪',NL:'🇳🇱',FR:'🇫🇷',AU:'🇦🇺' };
var SAMPLE_CA = ['-----BEGIN CERTIFICATE-----','CA-DEMO-CERT-BLOCK','-----END CERTIFICATE-----'].join(NL);
var SAMPLE_CT = ['-----BEGIN CERTIFICATE-----','CERT-DEMO-RELAY-BLOCK','-----END CERTIFICATE-----'].join(NL);
var SAMPLE_KY = ['-----BEGIN PRIVATE KEY-----','KEY-DEMO-RELAY-BLOCK','-----END PRIVATE KEY-----'].join(NL);
var store = { best: 0, sound: true }; try { var sv = JSON.parse(localStorage.getItem('wg_runner_v1') || '{}'); if (sv && typeof sv === 'object') { store.best = Number(sv.best) || 0; if (typeof sv.sound === 'boolean') store.sound = sv.sound; } } catch(e) {}
function saveStore(){ try { localStorage.setItem('wg_runner_v1', JSON.stringify(store)); } catch(e) {} }
var audioCtx = null;
function beep(f, d, t, v, ef){ if(!store.sound)return; if(!audioCtx){var AC=window.AudioContext||window.webkitAudioContext;if(AC)audioCtx=new AC();} if(!audioCtx)return; if(audioCtx.state==='suspended')audioCtx.resume(); var n=audioCtx.currentTime,o=audioCtx.createOscillator(),g=audioCtx.createGain(); o.type=t||'sine';o.frequency.setValueAtTime(f,n);if(ef)o.frequency.exponentialRampToValueAtTime(ef,n+d);g.gain.setValueAtTime(v||0.06,n);g.gain.exponentialRampToValueAtTime(0.001,n+d);o.connect(g);g.connect(audioCtx.destination);o.start(n);o.stop(n+d+0.02); }
function toggleSound(){ store.sound = !store.sound; saveStore(); $('btnSound').textContent = store.sound ? '🔊 音效开' : '🔇 已静音'; }
var G = { running:false,paused:false,score:0,combo:0,lives:3,lane:1,py:LANES[1],shield:1,maxShield:5,rng:null,speed:250,dashOff:0,spawnIn:0.6,invuln:0,shake:0,warpSlots:[],gateHubs:[],rules:[],blobDict:{},totalRefs:0,items:[],parts:[],floats:[],trail:[],lastTs:0,raf:0,waveIdx:0 };
function buildWorldFromCore(){
  var h = fnv1a32(PUB.seed); G.rng = mulberry32(h); G.rules = buildRuleSet('cn', true, true);
  var awg = computeAwgParams([h&255,(h>>>8)&255,(h>>>16)&255],'balanced'); G.maxShield = awg?awg.jc:4; G.shield = Math.min(2, G.maxShield);
  G.warpSlots = shuffle(pickStratifiedWgSlots(PUB.wgCidrs,PUB.wgPrio,PUB.wgSec,6,G.rng).concat(pickStratifiedMasqueSlots(PUB.mqIps,PUB.mqPrio,PUB.mqSec,6,G.rng)), G.rng);
  var rawHubs = [], st = PUB.stats;
  if (st && st.countries) Object.keys(st.countries).forEach(function(cc){ var b=st.countries[cc],n={cc:cc,proto:'tcp',speedMbps:b.avgMbps||90,pingMs:b.avgPing||90,uptimeHours:b.avgUptimeH||24,seenCount:2,sessions:30,score:700000,tcpOk:(b.tcpAliveRate||0)>=0.5,tcpRttMs:b.avgPing||90}; n.rank=scoreNode(n); rawHubs.push(n); });
  if (rawHubs.length < 4) ['JP','KR','SG','US','DE','GB'].forEach(function(cc,i){ var n={cc:cc,proto:'tcp',speedMbps:120+i*20,pingMs:45+i*18,uptimeHours:36,seenCount:3,sessions:20,score:800000,tcpOk:true,tcpRttMs:55+i*18}; n.rank=scoreNode(n); rawHubs.push(n); });
  G.gateHubs = selectBalancedNodes(rawHubs, ['JP','KR','SG','US','DE','GB'], 8, 'all');
  $('seedLabel').textContent = PUB.seed.slice(-6) + ' · ' + h.toString(16).slice(0, 6);
  $('liveBanner').textContent = (st && st.poolCount > 0) ? ('🟢 实时同步：' + st.poolCount + ' 落地 / ' + Object.keys(st.countries||{}).length + ' 国 · 证书去重省 ' + st.blobDedupPct + '% · 护盾上限 jc=' + G.maxShield) : '🟡 演示节点世界就绪（刷新节点池后自动同步）';
}
function makeBadObstacle(){
  var r = randInt(0, 2, G.rng);
  if (r === 0) { var row = parseCsvLine('bad-relay,198.51.100.1,0,999,0,X,XX,0,0,0,0,2wk,op,"<html>502",bad'); var p = parseOvpn('remote '+row[1]+' 99999'+NL+'proto tcp', row[1]); return { kind:'bad', label:p?'OK':'破损包裹', sub:'parseOvpn=null' }; }
  if (r === 1) { var ip = '172.'+randInt(16,31,G.rng)+'.'+randInt(1,250,G.rng)+'.1'; return { kind:'bad', label:matchIpv4Cidr(ip,'172.16.0.0/12')?'内网拦截':'异常', sub:ip }; }
  return { kind:'bad', label:'广告追踪', sub:'ads · REJECT' };
}
function makeGoodGate(){
  if (randInt(0, 1, G.rng) === 0) { var s = G.warpSlots[randInt(0, G.warpSlots.length-1, G.rng)]; return { kind:'gate', prio:s.tier==='priority', label:s.proto+' :'+s.port, sub:s.tier==='priority'?'PRIORITY +25':'RELAY +15' }; }
  var g = G.gateHubs[randInt(0, G.gateHubs.length-1, G.rng)]; return { kind:'gate', prio:g.rank>=75, label:(HUB_FLAGS[g.cc]||'🌐')+' '+g.cc+' '+g.speedMbps+'M', sub:'score '+g.rank };
}
function spawnWave(){
  G.waveIdx += 1; var lanes = shuffle([0,1,2], G.rng), badCount = G.score > 120 && randInt(0,2,G.rng) === 0 ? 2 : 1, x = W + 60;
  for (var i = 0; i < badCount; i++) { var ob = makeBadObstacle(); G.items.push({ x:x, lane:lanes[i], kind:'bad', label:ob.label, sub:ob.sub, hit:false }); }
  if (G.waveIdx % 5 === 0) G.items.push({ x:x, lane:lanes[badCount], kind:'shield', label:'🛡️ 护盾', sub:'jc='+G.maxShield, hit:false });
  else { var gt = makeGoodGate(); G.items.push({ x:x, lane:lanes[badCount], kind:'gate', prio:gt.prio, label:gt.label, sub:gt.sub, hit:false }); }
}
function updateHud(){ $('hScore').textContent=String(G.score); $('hBest').textContent=String(store.best); $('hShield').textContent=G.shield+'/'+G.maxShield; var sc=Object.keys(G.blobDict).length; $('hDedup').textContent=(G.totalRefs>0?Math.max(0,Math.round((1-sc/G.totalRefs)*100)):0)+'%'; $('hLife').textContent=G.lives>0?Array(G.lives+1).join('♥'):'0'; }
function togglePause(){
  if (!G.running) return;
  G.paused = !G.paused;
  if (G.paused) { cancelAnimationFrame(G.raf); draw(); $('feed').textContent='⏸ 已暂停（按 P / Esc 继续）'; }
  else { G.lastTs = performance.now(); $('feed').textContent='▶ 继续冲刺'; G.raf = requestAnimationFrame(loop); }
}
function startGame(){ buildWorldFromCore(); G.running=true;G.paused=false;G.score=0;G.combo=0;G.lives=3;G.lane=1;G.py=LANES[1];G.speed=250;G.dashOff=0;G.spawnIn=0.35;G.invuln=0;G.shake=0;G.waveIdx=0;G.blobDict={};G.totalRefs=0;G.items=[];G.parts=[];G.floats=[];G.trail=[]; $('overlay').classList.add('hide');$('ovStats').classList.add('hide'); updateHud();beep(440,0.08,'sine',0.06,660);G.lastTs=performance.now();cancelAnimationFrame(G.raf);G.raf=requestAnimationFrame(loop); }
function moveLane(nl){ if(G.running&&!G.paused) G.lane = Math.max(0, Math.min(2, nl)); }
function burst(x,y,c,n){ for(var i=0;i<n;i++){var a=Math.random()*Math.PI*2,s=40+Math.random()*140;G.parts.push({x:x,y:y,vx:Math.cos(a)*s,vy:Math.sin(a)*s,col:c,life:1,r:2+Math.random()*2.5});} }
function addFloat(x,y,t,c){ G.floats.push({x:x,y:y,txt:t,col:c,life:1}); }
function loop(ts){
  if(!G.running||G.paused)return; var dt=Math.min(0.05,(ts-G.lastTs)/1000);G.lastTs=ts;
  G.py+=(LANES[G.lane]-G.py)*Math.min(1,20*dt); if(G.invuln>0)G.invuln=Math.max(0,G.invuln-dt); G.speed=Math.min(480,250+G.score*0.35);
  G.dashOff=(G.dashOff+G.speed*dt)%48;
  G.trail.push({x:115,y:G.py,life:1}); if(G.trail.length>12)G.trail.shift();
  for(var ti=G.trail.length-1;ti>=0;ti--){G.trail[ti].x-=G.speed*dt*0.42;G.trail[ti].life-=3.4*dt;if(G.trail[ti].life<=0)G.trail.splice(ti,1);}
  G.spawnIn-=dt; if(G.spawnIn<=0){spawnWave();G.spawnIn=Math.max(0.85,1.55-(G.speed-250)/550);}
  for(var i=G.items.length-1;i>=0;i--){
    var it=G.items[i]; it.x-=G.speed*dt;
    if(!it.hit&&Math.abs(it.x-115)<30&&Math.abs(LANES[it.lane]-G.py)<28){
      it.hit=true;
      if(it.kind==='gate'){ internBlob(G.blobDict,'ca',SAMPLE_CA);internBlob(G.blobDict,'ct',SAMPLE_CT);internBlob(G.blobDict,'ky',SAMPLE_KY);G.totalRefs+=3;G.combo+=1;var pts=(it.prio?25:15)+Math.min(20,G.combo*2);G.score+=pts;if(G.score>store.best){store.best=G.score;saveStore();}beep(380+Math.min(420,G.combo*25),0.08,'sine',0.06,540+Math.min(420,G.combo*25));burst(115,G.py,it.prio?'#2dd4bf':'#22c55e',14);addFloat(130,G.py-18,'+'+pts,it.prio?'#2dd4bf':'#86efac');$('feed').textContent='✓ 通过 '+it.label;$('feed').style.color='var(--green)';$('engineTag').textContent='实时调用：'+(it.sub.indexOf('score')===0?'scoreNode()':'pickStratified()')+' + internBlob()';updateHud(); }
      else if(it.kind==='shield'){ if(G.shield<G.maxShield)G.shield+=1;G.score+=10;if(G.score>store.best){store.best=G.score;saveStore();}beep(600,0.12,'triangle',0.07,860);burst(115,G.py,'#f59e0b',14);addFloat(130,G.py-18,'+1 护盾','#fcd34d');$('engineTag').textContent='实时调用：computeAwgParams()';updateHud(); }
      else if(G.invuln<=0){
        var badFn = it.sub.indexOf('parseOvpn')===0?'parseOvpn()':(it.sub.indexOf('ads')===0?'buildRuleSet()':'matchIpv4Cidr()');
        if(G.shield>0){G.shield-=1;G.score+=10;if(G.score>store.best){store.best=G.score;saveStore();}beep(520,0.14,'triangle',0.07,240);burst(115,G.py,'#f59e0b',16);addFloat(130,G.py-18,'弹飞 +10','#fcd34d');$('feed').textContent='🛡️ 护盾撞碎：'+it.label;$('feed').style.color='var(--amber)';$('engineTag').textContent='实时调用：'+badFn+' (护盾拦截)';updateHud();}
        else{G.combo=0;G.lives-=1;G.invuln=1;G.shake=10;beep(190,0.18,'sawtooth',0.07,90);burst(115,G.py,'#f43f5e',16);addFloat(130,G.py-18,'-1 ♥','#fda4af');$('feed').textContent='✗ 撞上坏包：'+it.label;$('feed').style.color='var(--rose)';$('engineTag').textContent='实时调用：'+badFn;updateHud();if(G.lives<=0){endGame();return;}}
      }
      G.items.splice(i,1);continue;
    }
    if(it.x<-90){ if(it.kind==='bad'&&!it.hit){G.score+=2;if(G.score>store.best){store.best=G.score;saveStore();}updateHud();} G.items.splice(i,1); }
  }
  for(var pi=G.parts.length-1;pi>=0;pi--){var pt=G.parts[pi];pt.x+=pt.vx*dt;pt.y+=pt.vy*dt;pt.life-=2.2*dt;if(pt.life<=0)G.parts.splice(pi,1);}
  for(var fi=G.floats.length-1;fi>=0;fi--){var fl=G.floats[fi];fl.y-=42*dt;fl.life-=1.4*dt;if(fl.life<=0)G.floats.splice(fi,1);}
  draw(); if(G.running&&!G.paused) G.raf = requestAnimationFrame(loop);
}
function endGame(){ G.running=false;G.paused=false;cancelAnimationFrame(G.raf);var sc=Object.keys(G.blobDict).length,pct=G.totalRefs>0?Math.max(0,Math.round((1-sc/G.totalRefs)*100)):0;$('ovTitle').textContent='跃迁结束';$('ovDesc').textContent='与 WarpGate 17 个核心纯函数完全同源运行';$('ovStats').textContent='本局得分: '+G.score+'  |  最高: '+store.best+NL+'internBlob() 去重省流: '+pct+'%';$('ovStats').classList.remove('hide');$('ovBtn').textContent='再来一局';$('overlay').classList.remove('hide'); }
function rRect(x,y,w,h,r){ ctx.beginPath();ctx.moveTo(x+r,y);ctx.arcTo(x+w,y,x+w,y+h,r);ctx.arcTo(x+w,y+h,x,y+h,r);ctx.arcTo(x,y+h,x,y,r);ctx.arcTo(x,y,x+w,y,r);ctx.closePath(); }
function draw(){
  ctx.clearRect(0,0,W,H);
  ctx.save();
  if(G.shake>0){ctx.translate((Math.random()-0.5)*G.shake,(Math.random()-0.5)*G.shake);G.shake*=0.8;if(G.shake<0.4)G.shake=0;}
  for(var l=0;l<3;l++){
    var ly=LANES[l],active=l===G.lane&&G.running;
    ctx.strokeStyle=active?'rgba(56,189,248,0.34)':'rgba(148,163,184,0.14)';ctx.lineWidth=active?2.5:1.2;
    ctx.beginPath();ctx.moveTo(0,ly);ctx.lineTo(W,ly);ctx.stroke();
    ctx.save();ctx.setLineDash([14,34]);ctx.lineDashOffset=G.dashOff*(active?1.2:0.9);ctx.strokeStyle=active?'rgba(45,212,191,0.45)':'rgba(56,189,248,0.16)';ctx.lineWidth=active?2:1;ctx.beginPath();ctx.moveTo(0,ly);ctx.lineTo(W,ly);ctx.stroke();ctx.restore();
  }
  for(var ti=0;ti<G.trail.length;ti++){var tr=G.trail[ti];ctx.globalAlpha=Math.max(0,tr.life*0.42);ctx.fillStyle='#38bdf8';ctx.beginPath();ctx.arc(tr.x,tr.y,Math.max(2,10*tr.life),0,Math.PI*2);ctx.fill();}
  ctx.globalAlpha=1;
  for(var i=0;i<G.items.length;i++){var it=G.items[i],iy=LANES[it.lane],col=it.kind==='bad'?'#f43f5e':(it.kind==='shield'?'#f59e0b':(it.prio?'#2dd4bf':'#22c55e')),bg=it.kind==='bad'?'rgba(244,63,94,0.2)':(it.kind==='shield'?'rgba(245,158,11,0.2)':'rgba(34,197,94,0.18)');ctx.fillStyle=bg;ctx.strokeStyle=col;ctx.lineWidth=it.prio?2.4:1.8;rRect(it.x-56,iy-24,112,48,12);ctx.fill();ctx.stroke();ctx.textAlign='center';ctx.fillStyle='#f8fafc';ctx.font='bold 12px system-ui,sans-serif';ctx.fillText(it.label,it.x,iy-3);ctx.fillStyle=col;ctx.font='10px ui-monospace,monospace';ctx.fillText(it.sub,it.x,iy+14);}
  if(G.invuln<=0||Math.floor(G.invuln*16)%2===0){ctx.save();if(G.shield>0){ctx.strokeStyle='rgba(245,158,11,0.75)';ctx.lineWidth=2.5;ctx.beginPath();ctx.arc(115,G.py,22,0,Math.PI*2);ctx.stroke();}ctx.fillStyle='#38bdf8';ctx.shadowColor='#38bdf8';ctx.shadowBlur=16;ctx.beginPath();ctx.arc(115,G.py,14,0,Math.PI*2);ctx.fill();ctx.fillStyle='#e0f2fe';ctx.beginPath();ctx.arc(115,G.py,6,0,Math.PI*2);ctx.fill();ctx.restore();}
  for(var pi=0;pi<G.parts.length;pi++){var pt=G.parts[pi];ctx.globalAlpha=Math.max(0,pt.life);ctx.fillStyle=pt.col;ctx.beginPath();ctx.arc(pt.x,pt.y,pt.r,0,Math.PI*2);ctx.fill();}
  ctx.globalAlpha=1;for(var fi=0;fi<G.floats.length;fi++){var fl=G.floats[fi];ctx.globalAlpha=Math.max(0,fl.life);ctx.fillStyle=fl.col;ctx.font='bold 13px ui-monospace,monospace';ctx.textAlign='center';ctx.fillText(fl.txt,fl.x,fl.y);}
  ctx.globalAlpha=1;
  if(G.running){
    ctx.textAlign='right';ctx.font='bold 11px ui-monospace,monospace';ctx.fillStyle='rgba(148,163,184,0.85)';
    var spdMul=(G.speed/250).toFixed(1)+'x';
    ctx.fillText((G.paused?'PAUSED · ':'')+spdMul+(G.combo>=3?' · x'+G.combo+' 连击':''),W-14,20);
  }
  ctx.restore();
}
function tapStage(cy){ if(!G.running||G.paused)return; var r=cv.getBoundingClientRect(),ratio=(cy-r.top)/r.height; moveLane(ratio<0.34?0:(ratio>0.66?2:1)); }
var touchStartY = null;
$('stage').addEventListener('mousedown',function(e){tapStage(e.clientY);});
$('stage').addEventListener('touchstart',function(e){if(e.touches.length){touchStartY=e.touches[0].clientY;tapStage(e.touches[0].clientY);}},{passive:true});
$('stage').addEventListener('touchmove',function(e){if(!G.running||G.paused||touchStartY===null||!e.touches.length)return;var dy=e.touches[0].clientY-touchStartY;if(Math.abs(dy)>28){moveLane(G.lane+(dy>0?1:-1));touchStartY=e.touches[0].clientY;}},{passive:true});
$('stage').addEventListener('touchend',function(){touchStartY=null;},{passive:true});
document.addEventListener('visibilitychange',function(){if(document.hidden&&G.running&&!G.paused)togglePause();});
document.addEventListener('keydown',function(e){ if(!G.running){if(e.key==='Enter'||e.key===' '){e.preventDefault();startGame();}return;} var k=e.key.toLowerCase(); if(k==='p'||k==='escape'){e.preventDefault();togglePause();return;} if(k==='arrowup'||k==='w'){e.preventDefault();moveLane(G.lane-1);}else if(k==='arrowdown'||k==='s'){e.preventDefault();moveLane(G.lane+1);}else if(k==='1')moveLane(0);else if(k==='2')moveLane(1);else if(k==='3')moveLane(2); });
${defaultHintScript}
buildWorldFromCore(); $('btnSound').textContent = store.sound ? '🔊 音效开' : '🔇 已静音'; updateHud(); draw();
</script>
</body>
</html>`;
}

/* ============================================================================
 *  隐藏后台管理面板（WarpGate v1.3.0）
 * ============================================================================ */

function buildAdminHtml(adminPath) {
  return `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>WarpGate · 管理控制台</title>
<style>
  :root{--bg:#060914;--surface:#0e1629;--line:rgba(148,163,184,0.16);--line-strong:rgba(148,163,184,0.28);--text:#f1f5f9;--muted:#94a3b8;--dim:#64748b;--accent:#38bdf8;--accent-2:#2dd4bf;--ok:#22c55e;--ok-bg:rgba(34,197,94,0.12);--warn:#f59e0b;--warn-bg:rgba(245,158,11,0.14);--err:#ef4444;--err-bg:rgba(239,68,68,0.12);--radius:14px;--shadow:0 18px 48px rgba(0,0,0,0.42)}
  *{box-sizing:border-box} html,body{height:100%}
  body{margin:0;font-family:system-ui,-apple-system,"Segoe UI",Roboto,"PingFang SC",sans-serif;background:radial-gradient(900px 480px at 15% -10%,rgba(56,189,248,0.14),transparent 60%),radial-gradient(760px 420px at 88% 0%,rgba(45,212,191,0.12),transparent 55%),var(--bg);color:var(--text);line-height:1.5;padding:24px 16px 48px}
  .wrap{max-width:980px;margin:0 auto} .hide{display:none!important}
  .login-wrap{min-height:calc(100vh - 96px);display:flex;align-items:center;justify-content:center}
  .login-card{width:100%;max-width:400px;background:linear-gradient(180deg,rgba(20,30,54,0.92),rgba(14,22,41,0.96));border:1px solid var(--line-strong);border-radius:18px;padding:32px 28px;box-shadow:var(--shadow)}
  .brand-mark{width:44px;height:44px;border-radius:12px;display:inline-flex;align-items:center;justify-content:center;background:linear-gradient(135deg,var(--accent),var(--accent-2));color:#04151c;margin-bottom:14px}
  .brand-mark.sm{width:34px;height:34px;border-radius:10px;margin-bottom:0}
  .topbar{display:flex;align-items:center;justify-content:space-between;gap:12px;padding:12px 4px 20px;flex-wrap:wrap}
  .topbar-left{display:flex;align-items:center;gap:12px} .topbar h1{font-size:18px;margin:0;display:flex;align-items:center;gap:8px}
  .ver-tag{font-size:11px;font-weight:600;padding:2px 7px;border-radius:999px;background:rgba(56,189,248,0.14);color:var(--accent)}
  .sub-brand{font-size:12px;color:var(--muted)}
  .card{background:linear-gradient(180deg,rgba(20,30,54,0.72),rgba(14,22,41,0.9));border:1px solid var(--line);border-radius:var(--radius);padding:20px;margin-bottom:16px}
  .card-head{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:14px;flex-wrap:wrap}
  .card-title{font-size:14px;font-weight:600;display:flex;align-items:center;gap:8px;flex-wrap:wrap}
  .stat-grid{display:grid;grid-template-columns:1fr 1fr;gap:12px;margin-bottom:12px}
  .stat{background:rgba(6,9,20,0.55);border:1px solid var(--line);border-radius:12px;padding:14px}
  .stat-top{display:flex;align-items:center;justify-content:space-between;margin-bottom:8px;font-size:13px;font-weight:600}
  .badge{display:inline-flex;align-items:center;gap:6px;font-size:11px;font-weight:600;padding:3px 9px;border-radius:999px;border:1px solid var(--line);color:var(--muted);background:rgba(14,22,41,0.8)}
  .badge .dot{width:6px;height:6px;border-radius:50%;background:var(--dim)}
  .badge.ok{color:var(--ok);border-color:rgba(34,197,94,0.35);background:var(--ok-bg)} .badge.ok .dot{background:var(--ok)}
  .badge.warn{color:var(--warn);border-color:rgba(245,158,11,0.4);background:var(--warn-bg)} .badge.warn .dot{background:var(--warn)}
  .badge.err{color:var(--err);border-color:rgba(239,68,68,0.35);background:var(--err-bg)} .badge.err .dot{background:var(--err)}
  .stat-meta{font-family:ui-monospace,monospace;font-size:12px;color:var(--muted);line-height:1.65;white-space:pre-line;word-break:break-all}
  .row{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
  .input-group{display:flex;gap:8px;align-items:stretch;width:100%;margin-bottom:10px} .input-group input{flex:1;min-width:0}
  input[type=text],input[type=password],input[type=url],input[type=number],select,textarea{width:100%;background:rgba(6,9,20,0.75);border:1px solid var(--line-strong);color:var(--text);border-radius:10px;padding:9px 12px;font-family:ui-monospace,monospace;font-size:13px}
  select{font-family:inherit} input[type=number]{width:100px;text-align:center} textarea{min-height:96px;resize:vertical}
  .opt-grid{display:grid;grid-template-columns:1fr 1fr;gap:12px;margin-bottom:12px}
  .opt-box{background:rgba(6,9,20,0.48);border:1px solid var(--line);border-radius:12px;padding:12px 13px}
  .opt-box.full{grid-column:1 / -1}
  .field-label{font-size:12px;color:var(--text);font-weight:600;margin-bottom:6px;display:flex;align-items:center;justify-content:space-between;gap:6px;flex-wrap:wrap}
  .param-tag{font-family:ui-monospace,monospace;font-size:10.5px;font-weight:500;padding:1px 6px;border-radius:6px;background:rgba(56,189,248,0.12);color:var(--accent)}
  .field-hint{font-size:11.5px;color:var(--muted);line-height:1.55;margin-top:6px}
  .check-list{display:flex;flex-direction:column;gap:8px;padding-top:2px}
  .check-row-item{display:flex;align-items:flex-start;gap:8px;font-size:12.5px;cursor:pointer}
  .check-row-item input{width:16px;height:16px;accent-color:var(--accent);margin-top:2px;flex-shrink:0}
  .check-desc{color:var(--muted);font-size:11.5px;display:block;margin-top:1px}
  .sub-box{background:rgba(6,9,20,0.45);border:1px solid var(--line);border-radius:12px;padding:12px 13px;margin-bottom:10px}
  .sub-box.custom{border-color:rgba(45,212,191,0.35);background:rgba(45,212,191,0.04)}
  .preset-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:8px;margin-top:10px}
  .preset-card{background:rgba(6,9,20,0.58);border:1px solid var(--line);border-radius:10px;padding:10px 11px;display:flex;flex-direction:column;gap:4px}
  .preset-head{display:flex;align-items:center;justify-content:space-between;gap:6px;font-size:12.5px;font-weight:600}
  .preset-desc{font-size:11px;color:var(--muted);line-height:1.45}
  .preset-param{font-family:ui-monospace,monospace;font-size:10.5px;color:var(--accent);word-break:break-all}
  .tbl-wrap{overflow-x:auto;margin-top:10px;border:1px solid var(--line);border-radius:10px;background:rgba(6,9,20,0.52)}
  table{width:100%;border-collapse:collapse;font-family:ui-monospace,monospace;font-size:11.5px}
  th,td{padding:7px 9px;text-align:left;border-bottom:1px solid var(--line);white-space:nowrap}
  th{color:var(--dim);font-weight:600;background:rgba(14,22,41,0.75)} tr.pinned-row td{background:rgba(245,158,11,0.08)}
  .act-link{cursor:pointer;text-decoration:none;font-weight:700;margin-right:8px}
  button,.btn-link{display:inline-flex;align-items:center;justify-content:center;gap:6px;background:linear-gradient(135deg,var(--accent),var(--accent-2));color:#04151c;border:0;border-radius:10px;padding:9px 14px;font-size:13px;font-weight:700;cursor:pointer;text-decoration:none;white-space:nowrap}
  button.sm,.btn-link.sm{padding:5px 10px;font-size:11.5px;border-radius:8px}
  button.sec,.btn-link.sec{background:rgba(51,65,85,0.75);color:var(--text);border:1px solid var(--line)}
  button.danger{background:var(--err-bg);color:#fca5a5;border:1px solid rgba(239,68,68,0.35)}
  button:disabled{opacity:0.5;cursor:not-allowed}
  .chips{display:flex;flex-wrap:wrap;gap:6px;margin-top:8px}
  .chip{font-family:ui-monospace,monospace;font-size:11px;color:var(--muted);background:rgba(6,9,20,0.6);border:1px solid var(--line);padding:3px 8px;border-radius:7px}
  .footer{text-align:center;font-size:12px;color:var(--dim);margin-top:20px}
  #toast{position:fixed;right:20px;bottom:20px;z-index:50;padding:11px 15px;border-radius:11px;background:rgba(14,22,41,0.96);border:1px solid var(--line-strong);font-size:13px;opacity:0;transform:translateY(8px);pointer-events:none;transition:all .2s}
  #toast.show{opacity:1;transform:translateY(0)} #toast.ok{border-color:rgba(34,197,94,0.5)} #toast.err{border-color:rgba(239,68,68,0.55);color:#fecaca}
  @media (max-width:680px){.stat-grid,.opt-grid{grid-template-columns:1fr}.input-group{flex-direction:column}}
</style>
</head>
<body>
<div class="wrap">
  <div id="loginView" class="login-wrap">
    <div class="login-card">
      <div class="brand-mark"><svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><path d="M5 12h14"/><path d="m12 5 7 7-7 7"/></svg></div>
      <h1 style="margin:0 0 6px;font-size:20px">WarpGate</h1>
      <p style="margin:0 0 18px;color:var(--muted);font-size:13px">WARP → OpenGate 一体化两跳订阅中心</p>
      <div style="margin-bottom:14px"><input id="pwd" type="password" placeholder="输入 ADMIN 强密码" onkeydown="if(event.key==='Enter')login()"></div>
      <button id="loginBtn" style="width:100%" onclick="login()">安全登录</button>
    </div>
  </div>

  <div id="appView" class="hide">
    <header class="topbar">
      <div class="topbar-left">
        <div class="brand-mark sm"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><path d="M5 12h14"/><path d="m12 5 7 7-7 7"/></svg></div>
        <div><h1>WarpGate <span class="ver-tag">v${APP_VERSION}</span></h1><div class="sub-brand">v0a5641 · OpenVPN 握手探测 · WARP-only 降级 · 工业级两跳</div></div>
      </div>
      <div class="row"><a class="btn-link sec" href="/">前台游戏</a><button class="danger" onclick="revokeAll()">全部踢下线</button><button class="sec" onclick="logout()">退出登录</button></div>
    </header>

    <section class="card">
      <div class="card-head">
        <div class="card-title">1. 第 1 跳：WARP 载体凭证</div>
        <div class="row"><button id="btnRegAll" onclick="regWarp('all')">一键注册全部</button><button id="btnRegWg" class="sec" onclick="regWarp('wg')">仅注册 WG</button><button id="btnRegMq" class="sec" onclick="regWarp('masque')">仅注册 MASQUE</button></div>
      </div>
      <div class="stat-grid">
        <div class="stat"><div class="stat-top"><span>WireGuard / AWG</span><span id="wgBadge" class="badge"><span class="dot"></span>未注册</span></div><div id="wgMeta" class="stat-meta">也可在第 7 步导入 ZeroWARP 备份</div></div>
        <div class="stat"><div class="stat-top"><span>MASQUE (H2 / QUIC)</span><span id="mqBadge" class="badge"><span class="dot"></span>未注册</span></div><div id="mqMeta" class="stat-meta">也可在第 7 步导入 ZeroWARP 备份</div></div>
      </div>
    </section>

    <section class="card">
      <div class="card-head">
        <div class="card-title">2. 第 2 跳：OpenGate 落地健康看板 <span id="poolBadge" class="badge"><span class="dot"></span>未初始化</span></div>
        <div class="row"><button id="btnToggleTable" class="sec" onclick="toggleNodeTable()">展开全部节点</button><button id="btnRefresh" onclick="refreshPool()">立即抓取并拨测</button></div>
      </div>
      <div id="poolMeta" class="stat-meta">点击右上角按钮抓取 VPN Gate 并执行 OpenVPN 握手拨测</div>
      <div id="previewChips" class="chips"></div>
      <div id="pinBox" class="chips" style="margin-top:8px"></div>
      <div id="banBox" class="chips" style="margin-top:6px"></div>
      <div id="nodeTableWrap" class="tbl-wrap hide">
        <div class="row" style="padding:8px 10px;border-bottom:1px solid var(--line);background:rgba(14,22,41,0.55)">
          <input id="tblFilterCc" type="text" placeholder="筛选国家或地址 (如 JP)" style="width:180px;padding:6px 10px;font-size:12px" oninput="applyNodeFilter()">
          <select id="tblFilterProto" style="width:110px;padding:6px 8px;font-size:12px" onchange="applyNodeFilter()"><option value="all">全部协议</option><option value="tcp">仅 TCP</option><option value="udp">仅 UDP</option></select>
          <select id="tblFilterState" style="width:110px;padding:6px 8px;font-size:12px" onchange="applyNodeFilter()"><option value="all">全部状态</option><option value="pinned">仅置顶</option><option value="alive">仅握手存活</option></select>
          <select id="tblSort" style="width:130px;padding:6px 8px;font-size:12px" onchange="applyNodeFilter()"><option value="rank">按综合分</option><option value="speed">按带宽</option><option value="ping">按 Ping</option><option value="rtt">按握手 RTT</option></select>
          <span id="tblCountMeta" class="field-hint" style="margin:0 0 0 auto"></span>
        </div>
        <table>
          <thead><tr><th>国家</th><th>地址:端口</th><th>协议</th><th>带宽</th><th>Ping</th><th>握手RTT</th><th>时长</th><th>存活轮</th><th>综合分</th><th>操作</th></tr></thead>
          <tbody id="nodeTableBody"></tbody>
        </table>
      </div>
      <div id="auditBar" class="stat-meta" style="margin-top:10px;opacity:0.85">最近拉取：暂无记录</div>
    </section>

    <section class="card">
      <div class="card-head">
        <div class="card-title">3. 统一订阅链接与结构预览</div>
        <div class="row">
          <button id="btnPreviewSub" class="sec" onclick="previewSub()">预览本次订阅结构</button>
          <button id="btnRotate" class="sec" onclick="rotateSeed()">换一批 WARP IP</button>
          <button id="btnReset" class="danger" onclick="resetToken()">重置 Token</button>
        </div>
      </div>
      <div class="sub-box">
        <div class="field-label">默认主订阅链接 <span class="param-tag">随「保存配置」生效</span></div>
        <div class="input-group" style="margin-bottom:6px"><input id="subUrl" type="text" readonly><button onclick="copyUrl('subUrl')">复制主链接</button></div>
        <div class="row"><a id="openClash" class="btn-link sm" href="#">一键导入 Clash / FlClash</a><a id="openClashMeta" class="btn-link sec sm" href="#">唤起 Clash Meta (安卓)</a></div>
      </div>
      <div class="sub-box custom">
        <div class="field-label">当前参数专属链接（实时联动第 4 步） <span class="param-tag">独立于默认值</span></div>
        <div class="input-group" style="margin-bottom:6px"><input id="subCustom" type="text" readonly><button class="sec" onclick="copyUrl('subCustom')">复制专属链接</button></div>
        <div class="row"><a id="openCustomClash" class="btn-link sm" href="#">导入此专属配置</a><span class="field-hint" style="margin:0">调整第 4 步任意选项即时更新；点「保存配置」即可设为全局默认。</span></div>
      </div>
      <div id="previewSubBox" class="stat hide" style="margin-bottom:10px"><div id="previewSubOut" class="stat-meta"></div></div>
      <div class="field-label" style="margin-top:10px">常用场景快捷订阅</div>
      <div id="presetGrid" class="preset-grid"></div>
    </section>

    <section class="card">
      <div class="card-head">
        <div class="card-title">4. 默认订阅参数 <span id="dirtyBadge" class="badge ok"><span class="dot"></span>已保存</span></div>
        <div class="row"><button type="button" class="sec" onclick="resetDefaultSettings()">重置为默认</button><button id="btnSave" onclick="saveSettings()">保存配置</button></div>
      </div>
      <div class="opt-grid">
        <div class="opt-box"><label class="field-label" for="preferredCcs">优先落地国家 <span class="param-tag">&amp;cc=</span></label><input id="preferredCcs" type="text" placeholder="JP,KR,US,SG,TW,DE,GB,CA" oninput="onParamChange()"><div class="field-hint">后台保存为<b>优先顺序</b>；URL 传 <code>&amp;cc=JP,KR</code> 时为<b>严格筛选</b>。</div></div>
        <div class="opt-box"><label class="field-label" for="gateCount">OpenGate 落地数 (2-32) <span class="param-tag">&amp;max=</span></label><input id="gateCount" type="number" min="2" max="32" oninput="onParamChange()"><div class="field-hint">手机推荐 <b>8-12</b>，桌面主力推荐 <b>16-24</b>，置顶节点优先占席。</div></div>
        <div class="opt-box"><label class="field-label" for="compatMode">内核兼容模式 <span class="param-tag">&amp;compat=</span></label><select id="compatMode" onchange="onParamChange()"><option value="standard">standard · 标准优化（推荐 mihomo）</option><option value="strict">strict · 严格兼容（适用 concord / 旧内核）</option></select><div class="field-hint"><b>strict</b> 去掉 <code>ip-stack</code> / <code>bbr-profile</code> / <code>arc</code> / <code>skip-dst-address</code>。</div></div>
        <div class="opt-box"><label class="field-label" for="awgMode">WARP 混淆档位 <span class="param-tag">&amp;awg=</span></label><select id="awgMode" onchange="onParamChange()"><option value="balanced">balanced · AmneziaWG 均衡</option><option value="strong">strong · AmneziaWG 增强</option><option value="off">off · 纯 WireGuard（无混淆）</option></select><div class="field-hint">三档<b>加密安全性相同</b>；老路由器丢包切 <b>off</b>，强干扰切 <b>strong</b>。</div></div>
        <div class="opt-box"><label class="field-label" for="protoFilter">OpenVPN 协议筛选 <span class="param-tag">&amp;proto=</span></label><select id="protoFilter" onchange="onParamChange()"><option value="all">all · 全部（TCP +6 加权优先）</option><option value="tcp">tcp · 仅 TCP（两跳最稳无分片）</option><option value="udp">udp · 仅 UDP（节点较少）</option></select><div class="field-hint">两跳内跑 TCP 可避免双层 UDP MTU 1280 分片丢包。</div></div>
        <div class="opt-box"><label class="field-label" for="rulesMode">默认分流规则 <span class="param-tag">&amp;rules=</span></label><select id="rulesMode" onchange="onParamChange()"><option value="cn">cn · 完整分流（国内直连 + 零泄漏）</option><option value="minimal">minimal · 极简规则（免 Geo 库）</option></select><div class="field-hint">GUI 客户端选 <b>cn</b>；纯离线无 Geo 库内核选 <b>minimal</b>。</div></div>
        <div class="opt-box"><label class="field-label" for="wgCount">WARP AWG 数量 (0-24) <span class="param-tag">&amp;wgc=</span></label><input id="wgCount" type="number" min="0" max="24" oninput="onParamChange()"><div class="field-hint">填 <b>0</b> 可停用 AWG（切纯 MASQUE），不可与 MASQUE 同时为 0。</div></div>
        <div class="opt-box"><label class="field-label" for="masqueCount">MASQUE 每协议数量 (0-16) <span class="param-tag">&amp;mqc=</span></label><input id="masqueCount" type="number" min="0" max="16" oninput="onParamChange()"><div class="field-hint">下方可独立开关 <b>QUIC</b> 与 <b>H2</b>；填 <b>0</b> 可彻底停用 MASQUE。</div></div>
        <div class="opt-box full"><label class="field-label" for="masqueSnis">自定义 MASQUE SNI 列表（可选） <span class="param-tag">&amp;sni=</span></label><input id="masqueSnis" type="text" placeholder="留空使用多元默认预设或环境变量 MASQUE_SNI_LIST" oninput="onParamChange()"><div class="field-hint">多个域名用逗号分隔；优先使用此处填写的值，留空则回退环境变量 <code>MASQUE_SNI_LIST</code> 或内置多元 Cloudflare 托管域名。</div></div>
        <div class="opt-box full"><label class="field-label" for="probeUrl">默认测速地址 <span class="param-tag">&amp;probe=</span></label><input id="probeUrl" type="url" placeholder="http://www.gstatic.com/generate_204" oninput="onParamChange()"><div class="field-hint">切勿填本 Worker 域名或内网 IP（后端自动拦截防回环）。</div></div>
        <div class="opt-box full"><div class="check-list">
          <label class="check-row-item"><input id="chainMode" type="checkbox" onchange="onParamChange()"><span><b>启用两跳（WARP → OpenGate）</b> <span class="param-tag">&amp;chain=1|0</span><span class="check-desc">国内宽带强烈推荐勾选；取消则直连 OpenVPN。</span></span></label>
          <label class="check-row-item"><input id="masqueQuic" type="checkbox" onchange="onParamChange()"><span><b>启用 MASQUE QUIC (HTTP/3)</b> <span class="param-tag">&amp;mqh3=1|0</span><span class="check-desc">Cloudflare 主力 MASQUE 传输，兼容 mihomo（推荐开启）。</span></span></label>
          <label class="check-row-item"><input id="masqueH2" type="checkbox" onchange="onParamChange()"><span><b>启用 MASQUE H2 (TCP/HTTP/2)</b> <span class="param-tag">&amp;mqh2=1|0</span><span class="check-desc">部分内核/网络下易断开或不支持，默认关闭，按需开启。</span></span></label>
          <label class="check-row-item"><input id="splitMode" type="checkbox" onchange="onParamChange()"><span><b>双轨智能分流（YouTube / GitHub 等走 WARP 满速）</b> <span class="param-tag">&amp;split=1|0</span><span class="check-desc">仅 <code>cn</code> 规则生效：大流量开发/视频走「WARP直连」，AI 与其余外网走「节点选择」，零手动维护规则。</span></span></label>
          <label class="check-row-item"><input id="autoGroup" type="checkbox" onchange="onParamChange()"><span><b>附带自动测速选项（WARP自动 / 落地自动）</b> <span class="param-tag">&amp;auto=1|0</span><span class="check-desc">默认关闭以保持 3 个纯手动分组；开启后在末尾追加 <code>url-test</code> 自动优选子项，手动仍为默认。</span></span></label>
          <label class="check-row-item"><input id="adBlock" type="checkbox" onchange="onParamChange()"><span><b>默认开启去广告</b> <span class="param-tag">&amp;ads=1|0</span><span class="check-desc">生成「🛡️ 广告拦截」策略组（默认 REJECT，误杀一键切 DIRECT）。</span></span></label>
          <label class="check-row-item"><input id="enableIpv6" type="checkbox" onchange="onParamChange()"><span><b>启用 IPv6 双栈</b> <span class="param-tag">&amp;ipv6=1|0</span><span class="check-desc">宽带 IPv6 不稳时可取消勾选。</span></span></label>
          <label class="check-row-item"><input id="autoRotate" type="checkbox" onchange="onParamChange()"><span><b>每 6 小时自动轮换 WARP IP</b><span class="check-desc">取消则锁定当前批次，直到手动点击「换一批 WARP IP」。</span></span></label>
        </div></div>
      </div>
    </section>

    <section class="card">
      <div class="card-head"><div class="card-title">5. 联合深度体检 <span id="diagBadge" class="badge"><span class="dot"></span>未检测</span></div><button id="btnDiag" class="sec" onclick="runDiag()">一键深度体检</button></div>
      <div id="diagOut" class="stat-meta">点击检测 Web Crypto、KV、WARP 凭证、OpenGate 缓存与握手拨测能力</div>
    </section>

    <section class="card">
      <div class="card-head"><div class="card-title">6. 邮件告警与健康周报灾备 <span id="mailBadge" class="badge"><span class="dot"></span>未配置</span></div><div class="row"><button id="btnTestMail" class="sec" onclick="testMail()">测试邮件</button><button id="btnMailBackup" class="sec" onclick="mailBackup()">立即发送周报备份</button></div></div>
      <div id="mailMeta" class="stat-meta">绑定 EMAIL 并设置环境变量 ALERT_FROM / ALERT_TO 后启用</div>
      <div id="weeklyBox" class="chips" style="margin-top:8px"></div>
      <div class="chips"><span class="chip">每 7 天自动发送：运行周报 + 完整 JSON 备份附件</span><span class="chip">入站指令：status / refresh / rotate / backup</span></div>
    </section>

    <section class="card">
      <div class="card-head"><div class="card-title">7. 备份 / 迁移导入（兼容 ZeroWARP / ZeroGate / WarpGate v1–v3）</div><div class="row"><input id="backupFile" type="file" accept=".json,application/json" class="hide" onchange="loadBackupFile(this)"><button class="sec" onclick="$('backupFile').click()">选择 JSON 文件</button><button class="sec" onclick="exportBackup()">读取</button><button class="sec" onclick="downloadBackup()">下载 JSON</button><button class="sec" onclick="importBackup()">导入覆盖</button></div></div>
      <textarea id="backupJson" placeholder="包含 WARP 凭证、设置、Token、黑名单与置顶列表"></textarea>
    </section>

    <div class="footer">WarpGate v${APP_VERSION} · 管理入口 ${escHtml(adminPath)} · 监控探针 /health?strict=1</div>
  </div>
</div>
<div id="toast"></div>

<script>
var $ = function(id){ return document.getElementById(id); }, tt = null, BASE_SUB = '', ALL_NODES = [];
var PRESETS = [
  { name: '严格兼容版 (concord)', qs: '&compat=strict', desc: '去掉 ip-stack / BBR / arc 等扩展字段，防严格内核告警隔离。' },
  { name: '纯 OpenGate 直连版', qs: '&chain=0', desc: '不经 WARP 第 1 跳，适合海外或直连 OpenVPN 畅通网络。' },
  { name: '纯 MASQUE 载体版', qs: '&wgc=0&mqc=4&mqh3=1&mqh2=0', desc: '彻底停用 WireGuard/AWG，仅用 MASQUE QUIC (HTTP/3)。' },
  { name: '纯 AWG 载体版', qs: '&mqc=0', desc: '停用 MASQUE，仅用 WireGuard / AmneziaWG 载体。' },
  { name: '双轨分流严选 TCP 版', qs: '&split=1&proto=tcp', desc: '大流量走 WARP 直出，两跳仅选 TCP 稳连落地。' },
  { name: '纯 TCP 稳连日韩 (8个)', qs: '&cc=JP,KR&proto=tcp&max=8', desc: '轻量低延迟，手机端或日韩出口首选。' },
  { name: '离线极简规则版', qs: '&rules=minimal', desc: '免 geosite/geoip 数据库文件，开箱即用。' }
];
function toast(m, k){ var el=$('toast'); el.textContent=m; el.className='show'+(k?' '+k:''); clearTimeout(tt); tt=setTimeout(function(){ el.className=''; },3200); }
function setBusy(b, on, txt){ if(!b)return; if(on){ b.dataset.o=b.textContent; b.textContent=txt||'处理中...'; b.disabled=true; } else { b.textContent=b.dataset.o||b.textContent; b.disabled=false; } }
function fmtTime(i){ if(!i)return '未知'; try{ return new Date(i).toLocaleString(); }catch(e){ return i; } }
function setBadge(el, kind, txt){ el.className='badge '+(kind===true?'ok':(kind===false?'err':kind)); el.textContent=''; var d=document.createElement('span'); d.className='dot'; el.appendChild(d); el.appendChild(document.createTextNode(txt)); }
async function api(p, o){ var opts=o||{}; opts.headers=Object.assign({'content-type':'application/json'},opts.headers||{}); var r=await fetch(p,opts); var d=await r.json().catch(function(){return{};}); if(!r.ok)throw new Error(d.error||('HTTP '+r.status)); return d; }
function setDirty(dirty){ setBadge($('dirtyBadge'), dirty ? 'warn' : 'ok', dirty ? '有未保存修改' : '已保存'); }
function currentQueryParams(){
  var wgc = Math.max(0, Math.min(24, parseInt($('wgCount').value, 10) || 0)), mqc = Math.max(0, Math.min(16, parseInt($('masqueCount').value, 10) || 0));
  var parts = ['chain='+($('chainMode').checked?'1':'0'), 'compat='+encodeURIComponent($('compatMode').value), 'awg='+encodeURIComponent($('awgMode').value), 'proto='+encodeURIComponent($('protoFilter').value), 'rules='+encodeURIComponent($('rulesMode').value), 'max='+encodeURIComponent(String(Math.max(2,Math.min(32,parseInt($('gateCount').value,10)||16)))), 'wgc='+wgc, 'mqc='+mqc, 'mqh3='+($('masqueQuic').checked?'1':'0'), 'mqh2='+($('masqueH2').checked?'1':'0'), 'auto='+($('autoGroup').checked?'1':'0'), 'split='+($('splitMode').checked?'1':'0'), 'ads='+($('adBlock').checked?'1':'0'), 'ipv6='+($('enableIpv6').checked?'1':'0')];
  var cc = $('preferredCcs').value.trim().toUpperCase().replace(/\s+/g, ''); if (cc) parts.push('cc=' + encodeURIComponent(cc));
  var pr = $('probeUrl').value.trim(); if (pr) parts.push('probe=' + encodeURIComponent(pr));
  var sn = $('masqueSnis').value.trim().replace(/\s+/g, ''); if (sn) parts.push('sni=' + encodeURIComponent(sn));
  return parts.join('&');
}
function rebuildLinks(){
  if (!BASE_SUB) return;
  var customUrl = BASE_SUB + '&' + currentQueryParams();
  $('subCustom').value = customUrl;
  $('openCustomClash').href = 'clash://install-config?url=' + encodeURIComponent(customUrl) + '&name=WarpGate-Custom';
  var pg = $('presetGrid'); pg.textContent = '';
  PRESETS.forEach(function(item){
    var url = BASE_SUB + item.qs, box = document.createElement('div'); box.className = 'preset-card';
    var hd = document.createElement('div'); hd.className = 'preset-head';
    var nm = document.createElement('span'); nm.textContent = item.name;
    var btn = document.createElement('button'); btn.className = 'sec sm'; btn.textContent = '复制';
    btn.onclick = function(){ copyText(url, item.name + ' 已复制'); };
    hd.appendChild(nm); hd.appendChild(btn);
    var ds = document.createElement('div'); ds.className = 'preset-desc'; ds.textContent = item.desc;
    var pm = document.createElement('div'); pm.className = 'preset-param'; pm.textContent = item.qs;
    box.appendChild(hd); box.appendChild(ds); box.appendChild(pm); pg.appendChild(box);
  });
}
function onParamChange(){
  var w = parseInt($('wgCount').value, 10) || 0, m = parseInt($('masqueCount').value, 10) || 0, mqOn = $('masqueQuic').checked || $('masqueH2').checked;
  if (w === 0 && (m === 0 || !mqOn)) toast('提示：WG 与 MASQUE 不能同时为 0/全关，保存时将自动恢复 WG=8', 'err');
  setDirty(true); rebuildLinks();
}
function toggleNodeTable(){ var w=$('nodeTableWrap'),hidden=w.classList.contains('hide'); w.classList.toggle('hide',!hidden); $('btnToggleTable').textContent=hidden?'收起节点表':('展开全部 '+ALL_NODES.length+' 节点'); if(hidden) applyNodeFilter(); }
function applyNodeFilter(){
  var kw = ($('tblFilterCc').value || '').trim().toLowerCase();
  var pf = $('tblFilterProto').value || 'all';
  var sf = $('tblFilterState').value || 'all';
  var sortBy = $('tblSort').value || 'rank';
  var list = ALL_NODES.filter(function(n){
    if (pf !== 'all' && n.proto !== pf) return false;
    if (sf === 'pinned' && !n.pinned) return false;
    if (sf === 'alive' && n.tcpOk !== true) return false;
    if (kw && (String(n.cc||'').toLowerCase().indexOf(kw)===-1 && (n.server+':'+n.port).toLowerCase().indexOf(kw)===-1)) return false;
    return true;
  });
  list.sort(function(a, b){
    if (b.pinned !== a.pinned) return b.pinned - a.pinned;
    if (sortBy === 'speed') return (Number(b.speedMbps)||0) - (Number(a.speedMbps)||0);
    if (sortBy === 'ping') return (Number(a.pingMs)||9999) - (Number(b.pingMs)||9999);
    if (sortBy === 'rtt') return (a.tcpOk===true?Number(a.tcpRttMs)||9999:99999) - (b.tcpOk===true?Number(b.tcpRttMs)||9999:99999);
    return (Number(b.rank)||0) - (Number(a.rank)||0);
  });
  $('tblCountMeta').textContent = '显示 ' + list.length + ' / ' + ALL_NODES.length + ' 个';
  renderNodeTable(list);
}
function resetDefaultSettings(){
  $('preferredCcs').value = 'JP,KR,US,SG,TW,DE,GB,CA';
  $('compatMode').value = 'standard';
  $('awgMode').value = 'balanced';
  $('protoFilter').value = 'all';
  $('rulesMode').value = 'cn';
  $('wgCount').value = 8;
  $('masqueCount').value = 4;
  $('masqueQuic').checked = true;
  $('masqueH2').checked = false;
  $('gateCount').value = 16;
  $('masqueSnis').value = '';
  $('probeUrl').value = 'http://www.gstatic.com/generate_204';
  $('chainMode').checked = true;
  $('splitMode').checked = true;
  $('autoGroup').checked = false;
  $('adBlock').checked = true;
  $('enableIpv6').checked = true;
  $('autoRotate').checked = true;
  setDirty(true); rebuildLinks();
  toast('已填回推荐默认值（点击“保存配置”生效）', 'ok');
}
function loadBackupFile(input){
  var file = input && input.files && input.files[0];
  if (!file) return;
  if (file.size > 524288) { toast('文件过大（超过 512KB）', 'err'); input.value = ''; return; }
  var reader = new FileReader();
  reader.onload = function(){ $('backupJson').value = String(reader.result || ''); toast('已加载文件：' + file.name + '，确认后点「导入覆盖」', 'ok'); input.value = ''; };
  reader.onerror = function(){ toast('读取文件失败', 'err'); input.value = ''; };
  reader.readAsText(file);
}
function renderNodeTable(nodes){
  var tb = $('nodeTableBody'); tb.textContent = '';
  nodes.forEach(function(n){
    var tr = document.createElement('tr'); if (n.pinned) tr.className = 'pinned-row';
    var ep = n.server + ':' + n.port;
    [n.cc, ep, n.proto.toUpperCase(), n.speedMbps+'M', n.pingMs+'ms', n.tcpOk===true?(n.tcpRttMs+'ms'):(n.tcpOk===false?'FAIL':'-'), n.uptimeHours+'h', n.seenCount+'轮', String(n.rank)].forEach(function(val){ var td=document.createElement('td'); td.textContent=val; tr.appendChild(td); });
    var act = document.createElement('td');
    var pBtn = document.createElement('a'); pBtn.href='#'; pBtn.className='act-link'; pBtn.style.color=n.pinned?'#fcd34d':'#7dd3fc'; pBtn.textContent=n.pinned?'取消置顶':'📌 置顶';
    pBtn.onclick=function(ev){ev.preventDefault(); n.pinned?unpinNode(ep):pinNode(ep);};
    var bBtn = document.createElement('a'); bBtn.href='#'; bBtn.className='act-link'; bBtn.style.color='#fca5a5'; bBtn.textContent='拉黑';
    bBtn.onclick=function(ev){ev.preventDefault(); banNode(ep);};
    act.appendChild(pBtn); act.appendChild(bBtn); tr.appendChild(act); tb.appendChild(tr);
  });
}
function renderWarpCred(bId, mId, c){
  if (c) { setBadge($(bId), true, '已就绪'); $(mId).textContent = 'ID: ' + c.deviceId + '... | IPv4: ' + c.ipv4 + '\\n更新: ' + fmtTime(c.updatedAt); }
  else { setBadge($(bId), false, '未注册'); $(mId).textContent = '可点右上角注册，或在第 7 步导入 ZeroWARP 备份'; }
}
async function loadStatus(){
  try {
    var d = await api('/api/status');
    $('loginView').classList.add('hide'); $('appView').classList.remove('hide');
    renderWarpCred('wgBadge', 'wgMeta', d.wg); renderWarpCred('mqBadge', 'mqMeta', d.masque);
    ALL_NODES = (d.pool && Array.isArray(d.pool.allNodes)) ? d.pool.allNodes : [];
    $('btnToggleTable').textContent = $('nodeTableWrap').classList.contains('hide') ? ('展开全部 ' + ALL_NODES.length + ' 节点') : '收起节点表';
    var lr = (d.pool && d.pool.lastRefresh) || d.lastRefresh;
    var lrTxt = lr ? ('\\n最近刷新: ' + (lr.ok ? '成功' : ('失败[' + lr.stage + ': ' + (lr.error || '') + ']')) + ' · 耗时 ' + lr.durationMs + 'ms (' + fmtTime(lr.time) + ')') : '';
    if (d.pool && d.pool.count > 0) {
      setBadge($('poolBadge'), true, d.pool.count + ' 个节点');
      var tcpTxt = d.pool.tcpProbed ? (' | 握手存活 ' + d.pool.tcpAlive + '/' + d.pool.tcpProbed) : '';
      $('poolMeta').textContent = '来源: ' + d.pool.source + ' | 解析: ' + d.pool.totalParsed + ' | 缓存: ' + d.pool.count + tcpTxt + ' | 国家: ' + (d.pool.countries || []).join(', ') + '\\n去重证书: ' + d.pool.blobCount + ' 条 | 更新: ' + fmtTime(d.pool.updatedAt) + lrTxt;
      var pc = $('previewChips'); pc.textContent = '';
      (d.pool.preview || []).forEach(function(n){
        var c = document.createElement('span'); c.className = 'chip'; if (n.pinned) c.style.borderColor = 'rgba(245,158,11,0.5)';
        c.appendChild(document.createTextNode((n.pinned?'📌 ':'')+n.cc+' '+n.proto.toUpperCase()+' '+n.speedMbps+'M/'+n.pingMs+'ms'+(n.tcpOk===true?' · RTT '+n.tcpRttMs+'ms':'')+' ('+n.rank+') '));
        var x = document.createElement('a'); x.href='#'; x.textContent='×'; x.style.cssText='color:#fca5a5;margin-left:4px;text-decoration:none;font-weight:700';
        x.onclick=function(ev){ev.preventDefault();banNode(n.server+':'+n.port);};
        c.appendChild(x); pc.appendChild(c);
      });
      applyNodeFilter();
    } else {
      setBadge($('poolBadge'), false, '未初始化');
      $('poolMeta').textContent = '请点击右上角“立即抓取并拨测”' + lrTxt;
      $('previewChips').textContent = '';
      applyNodeFilter();
    }
    var pb = $('pinBox'); pb.textContent = '';
    (d.pins || []).forEach(function(entry){
      var c=document.createElement('span'); c.className='chip'; c.style.borderColor='rgba(245,158,11,0.45)';
      c.appendChild(document.createTextNode('📌 置顶: '+entry+' '));
      var u=document.createElement('a'); u.href='#'; u.textContent='取消'; u.style.cssText='color:#fcd34d;margin-left:4px;text-decoration:none';
      u.onclick=function(ev){ev.preventDefault();unpinNode(entry);}; c.appendChild(u); pb.appendChild(c);
    });
    var bb = $('banBox'); bb.textContent = '';
    (d.bans || []).forEach(function(entry){
      var c=document.createElement('span'); c.className='chip'; c.style.borderColor='rgba(239,68,68,0.4)';
      c.appendChild(document.createTextNode('已拉黑: '+entry+' '));
      var u=document.createElement('a'); u.href='#'; u.textContent='恢复'; u.style.cssText='color:#86efac;margin-left:4px;text-decoration:none';
      u.onclick=function(ev){ev.preventDefault();unbanNode(entry);}; c.appendChild(u); bb.appendChild(c);
    });
    $('auditBar').textContent = d.audit ? ('最近拉取：' + fmtTime(d.audit.time) + ' | ' + d.audit.ip + ' | ' + d.audit.ua) : '最近拉取：暂无记录';
    BASE_SUB = d.urls.default; $('subUrl').value = BASE_SUB;
    $('openClash').href = 'clash://install-config?url=' + encodeURIComponent(BASE_SUB) + '&name=WarpGate';
    $('openClashMeta').href = 'clashmeta://install-config?url=' + encodeURIComponent(BASE_SUB) + '&name=WarpGate';
    var s = d.settings || {};
    $('preferredCcs').value = (s.preferredCcs || []).join(',');
    $('compatMode').value = s.compatMode === 'strict' ? 'strict' : 'standard';
    $('awgMode').value = s.awgMode || 'balanced';
    $('protoFilter').value = s.protoFilter || 'all';
    $('rulesMode').value = s.rulesMode || 'cn';
    $('wgCount').value = s.wgCount !== undefined ? s.wgCount : 8;
    $('masqueCount').value = s.masqueCount !== undefined ? s.masqueCount : 4;
    $('masqueQuic').checked = s.masqueQuic !== false;
    $('masqueH2').checked = s.masqueH2 === true;
    $('gateCount').value = s.gateCount || 16;
    $('masqueSnis').value = (s.masqueSnis || []).join(',');
    $('probeUrl').value = s.probeUrl || '';
    $('chainMode').checked = s.chainMode !== false;
    $('autoGroup').checked = s.autoGroup === true;
    $('adBlock').checked = s.adBlock !== false;
    $('splitMode').checked = s.splitMode !== false;
    $('enableIpv6').checked = s.enableIpv6 !== false;
    $('autoRotate').checked = s.autoRotate !== false;
    setDirty(false); rebuildLinks();
    var em = d.email || {}; setBadge($('mailBadge'), em.configured, em.configured ? '已启用' : '未配置');
    $('mailMeta').textContent = em.configured ? ('发件: ' + em.from + ' → 收件: ' + em.to + '\\n上次周报备份: ' + (em.lastBackupAt ? fmtTime(em.lastBackupAt) : '尚未发送')) : '绑定 EMAIL 并设置环境变量 ALERT_FROM / ALERT_TO 后启用';
    $('btnTestMail').disabled = !em.configured; $('btnMailBackup').disabled = !em.configured;
    var wb = $('weeklyBox'); wb.textContent = '';
    var wk = d.weekly || { refreshOk: 0, refreshFail: 0, alerts: 0, subTicks: 0, since: null };
    [
      '本周刷新成功: ' + (wk.refreshOk || 0),
      '刷新失败: ' + (wk.refreshFail || 0),
      '安全告警: ' + (wk.alerts || 0),
      '活跃拉取周期: ' + (wk.subTicks || 0),
      wk.since ? ('统计自: ' + fmtTime(wk.since)) : ''
    ].filter(Boolean).forEach(function(txt){ var c=document.createElement('span'); c.className='chip'; c.textContent=txt; wb.appendChild(c); });
  } catch (e) { $('loginView').classList.remove('hide'); $('appView').classList.add('hide'); }
}
async function previewSub(){
  var b = $('btnPreviewSub'); setBusy(b, true, '预览中...');
  try {
    var d = await api('/api/sub/preview?' + currentQueryParams()), kb = (d.summary.yamlBytes / 1024).toFixed(1);
    var flags = [];
    if (d.summary.degraded) flags.push('WARP-only 降级');
    if (d.summary.stalePool) flags.push('节点池过期(>12h)');
    if (d.summary.banFallback) flags.push('已触发黑名单回退');
    var lines = [
      '配置体积: ' + kb + ' KB | 规则数: ' + d.summary.ruleCount + (flags.length ? (' | ⚠️ ' + flags.join(' · ')) : (' | 两跳: ' + (d.summary.chainMode ? 'ON' : 'OFF'))) + ' | 兼容: ' + d.summary.compatMode,
      '策略组 (' + d.summary.groups.length + '): ' + d.summary.groups.join(' · '),
      'WARP 载体 (' + d.warpNodes.length + '): ' + (d.warpNodes.map(function(n){ return n.name; }).join(', ') || '无'),
      'OpenGate 落地 (' + d.gateNodes.length + '): ' + (d.gateNodes.map(function(n){ return (n.pinned ? '📌' : '') + n.cc + ':' + n.proto.toUpperCase() + '(' + n.speedMbps + 'M)'; }).join(', ') || '无（自动降级 WARP 直出）'),
      '（已脱敏，不含任何私钥 / Token / 证书正文）'
    ];
    $('previewSubOut').textContent = lines.join('\\n'); $('previewSubBox').classList.remove('hide');
  } catch(e) { toast('预览失败：' + e.message, 'err'); } finally { setBusy(b, false); }
}
async function login(){ var b=$('loginBtn'); setBusy(b,true,'验证中...'); try{ await api('/api/login',{method:'POST',body:JSON.stringify({password:$('pwd').value})}); $('pwd').value=''; toast('登录成功','ok'); await loadStatus(); }catch(e){ toast(e.message,'err'); }finally{ setBusy(b,false); } }
async function logout(){ try{ await api('/api/logout',{method:'POST'}); }catch(e){} await loadStatus(); }
async function revokeAll(){ if(!confirm('确定吊销全部已登录会话？'))return; try{ await api('/api/sessions/revoke',{method:'POST'}); toast('已全部踢下线','ok'); await loadStatus(); }catch(e){ toast(e.message,'err'); } }
async function regWarp(type){ var map={all:'btnRegAll',wg:'btnRegWg',masque:'btnRegMq'}, b=$(map[type]); setBusy(b,true,'注册中...'); try{ await api('/api/warp/register',{method:'POST',body:JSON.stringify({type:type})}); toast('WARP 凭证注册成功','ok'); await loadStatus(); }catch(e){ toast(e.message,'err'); }finally{ setBusy(b,false); } }
async function refreshPool(){ var b=$('btnRefresh'); setBusy(b,true,'抓取并拨测中...'); try{ var d=await api('/api/pool/refresh',{method:'POST'}); toast('已刷新 '+d.count+' 落地节点 ('+d.countries.length+' 国)','ok'); await loadStatus(); }catch(e){ toast(e.message,'err'); await loadStatus(); }finally{ setBusy(b,false); } }
async function rotateSeed(){ var b=$('btnRotate'); setBusy(b,true,'切换中...'); try{ var d=await api('/api/seed/rotate',{method:'POST'}); toast('WARP 已切至批次 #'+d.seedEpoch,'ok'); }catch(e){ toast(e.message,'err'); }finally{ setBusy(b,false); } }
async function pinNode(entry){ try{ await api('/api/pins/add',{method:'POST',body:JSON.stringify({entry:entry})}); toast('已置顶 '+entry,'ok'); await loadStatus(); }catch(e){ toast(e.message,'err'); } }
async function unpinNode(entry){ try{ await api('/api/pins/remove',{method:'POST',body:JSON.stringify({entry:entry})}); toast('已取消置顶 '+entry,'ok'); await loadStatus(); }catch(e){ toast(e.message,'err'); } }
async function banNode(entry){ if(!confirm('确定拉黑 '+entry+'？'))return; try{ await api('/api/bans/add',{method:'POST',body:JSON.stringify({entry:entry})}); toast('已拉黑 '+entry,'ok'); await loadStatus(); }catch(e){ toast(e.message,'err'); } }
async function unbanNode(entry){ try{ await api('/api/bans/remove',{method:'POST',body:JSON.stringify({entry:entry})}); toast('已恢复 '+entry,'ok'); await loadStatus(); }catch(e){ toast(e.message,'err'); } }
async function saveSettings(){
  var b=$('btnSave'); setBusy(b,true,'保存中...');
  try{
    var d=await api('/api/settings',{method:'POST',body:JSON.stringify({
      preferredCcs:$('preferredCcs').value, compatMode:$('compatMode').value, awgMode:$('awgMode').value, protoFilter:$('protoFilter').value, rulesMode:$('rulesMode').value,
      wgCount:$('wgCount').value, masqueCount:$('masqueCount').value, masqueQuic:$('masqueQuic').checked, masqueH2:$('masqueH2').checked, masqueSnis:$('masqueSnis').value, gateCount:$('gateCount').value, probeUrl:$('probeUrl').value.trim(),
      chainMode:$('chainMode').checked, splitMode:$('splitMode').checked, autoGroup:$('autoGroup').checked, adBlock:$('adBlock').checked, enableIpv6:$('enableIpv6').checked, autoRotate:$('autoRotate').checked
    })});
    $('preferredCcs').value=(d.settings.preferredCcs||[]).join(','); $('wgCount').value=d.settings.wgCount; $('masqueCount').value=d.settings.masqueCount; $('masqueSnis').value=(d.settings.masqueSnis||[]).join(','); $('probeUrl').value=d.settings.probeUrl||'';
    setDirty(false); rebuildLinks(); toast('已保存为默认主链接配置','ok');
  }catch(e){ toast(e.message,'err'); }finally{ setBusy(b,false); }
}
async function resetToken(){ if(!confirm('重置后旧订阅失效，确定吗？'))return; try{ await api('/api/token/reset',{method:'POST'}); toast('Token 已重置','ok'); await loadStatus(); }catch(e){ toast(e.message,'err'); } }
async function runDiag(){ var b=$('btnDiag'); setBusy(b,true,'体检中...'); try{ var d=await api('/api/diag'); setBadge($('diagBadge'),d.allOk,d.allOk?'全部健康':'存在异常'); var lines=['边缘机房: '+d.edge.colo+' ('+d.edge.country+') | '+d.edge.asOrganization+' | '+d.edge.httpProtocol+' / '+d.edge.tlsVersion,'']; d.checks.forEach(function(c){ lines.push((c.ok?'[✓] ':'[✗] ')+c.name+' — '+c.detail); }); $('diagOut').textContent=lines.join('\\n'); }catch(e){ toast(e.message,'err'); }finally{ setBusy(b,false); } }
async function testMail(){ try{ await api('/api/email/test',{method:'POST'}); toast('测试邮件已发出','ok'); }catch(e){ toast(e.message,'err'); } }
async function mailBackup(){ try{ await api('/api/email/backup',{method:'POST'}); toast('健康周报与备份邮件已发出','ok'); await loadStatus(); }catch(e){ toast(e.message,'err'); } }
async function exportBackup(){ try{ var d=await api('/api/keys/export'); $('backupJson').value=JSON.stringify(d.backup,null,2); toast('已读取','ok'); }catch(e){ toast(e.message,'err'); } }
async function downloadBackup(){ try{ var d=await api('/api/keys/export'), c=JSON.stringify(d.backup,null,2); $('backupJson').value=c; var a=document.createElement('a'); a.href=URL.createObjectURL(new Blob([c],{type:'application/json'})); a.download='warpgate-backup-'+new Date().toISOString().slice(0,10)+'.json'; document.body.appendChild(a); a.click(); document.body.removeChild(a); setTimeout(function(){ URL.revokeObjectURL(a.href); },1000); toast('开始下载','ok'); }catch(e){ toast(e.message,'err'); } }
async function importBackup(){ var raw=$('backupJson').value.trim(); if(!raw)return toast('请先粘贴 JSON','err'); try{ var d=await api('/api/keys/import',{method:'POST',body:JSON.stringify(JSON.parse(raw))}); toast('导入成功: '+d.imported.join(', '),'ok'); await loadStatus(); }catch(e){ toast('导入失败: '+e.message,'err'); } }
async function copyText(t, m){ try{ await navigator.clipboard.writeText(t); toast(m||'已复制','ok'); }catch(e){ toast('请手动复制：'+t,'err'); } }
async function copyUrl(id){ try{ await navigator.clipboard.writeText($(id).value); toast('已复制','ok'); }catch(e){ $(id).select(); toast('请按 Ctrl/Cmd+C 复制','err'); } }
loadStatus();
</script>
</body>
</html>`;
}