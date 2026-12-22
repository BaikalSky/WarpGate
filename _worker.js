/**
 * WarpGate v1.0.0 — Unified WARP + VPN Gate Chained Subscription & Arcade Engine
 * Single-file Cloudflare Worker (_worker.js)
 *
 * 主链路：client -> 🛟 WARP载体 (AWG/MASQUE) -> OpenGate (OpenVPN) -> target
 * 备选直出：🚀 节点选择 -> 🛟 仅用WARP高速直出
 *
 * 必需绑定：
 *   - KV Namespace: KV
 *   - Secret / Env: ADMIN (后台强密码，强制 >= 8 位)
 * 可选绑定 / 环境变量：
 *   - Env: ADMIN_PATH (自定义后台路径，默认 /admin；设置后前台不暴露任何线索)
 *   - Env: VPNGATE_MIRROR_URL (可选备用 CSV 镜像，逗号分隔)
 *   - Send Email Binding: EMAIL
 *   - Env: ALERT_FROM / ALERT_TO
 * 可选触发器 / 建议：
 *   - Cron Trigger: "0 *\/3 * * *"（校验 WARP 凭证 + 刷新 OpenVPN 池 + 每 7 天自动邮件备份）
 *   - Email Routing Rule: warpgate@yourdomain.com -> Send to this Worker
 *   - Compatibility Date: >= 2024-09-01
 *   - Cloudflare WAF Rate Limiting: 对 /api/* 设置 10s 内超过 10 次拦截
 */

const APP_NAME = 'WarpGate';
const APP_VERSION = '1.0.0';
const DEFAULT_ADMIN_PATH = '/admin';
const VPNGATE_API = 'https://www.vpngate.net/api/iphone/';

const REG_ENDPOINTS = [
    { base: 'https://api.cloudflareclient.com', ver: 'v0a4471', clientVer: 'a-6.35-4471', ua: 'WARP for Android' },
    { base: 'https://api.cloudflareclient.com', ver: 'v0a2158', clientVer: 'a-6.30-2158', ua: 'WARP for Android' },
    { base: 'https://api.cloudflareclient.com', ver: 'v0a1922', clientVer: 'a-6.24-1922', ua: 'WARP for Android' },
    { base: 'https://api.cloudflareclient.com', ver: 'v0i1909051800', clientVer: 'i-1.0-1909051800', ua: 'okhttp/3.12.1' },
];

const WG_CIDRS = [
    '162.159.192', '162.159.193', '162.159.195', '162.159.204',
    '188.114.96', '188.114.97', '188.114.98', '188.114.99',
];
const WG_PORTS_PRIORITY = [2408, 4500];
const WG_PORTS_SECONDARY = [500, 1701];

const MASQUE_IPS = ['162.159.198.1', '162.159.198.2', '162.159.199.1', '162.159.199.2'];
const MASQUE_PORTS_PRIORITY = [443, 8443, 4443, 4500];
const MASQUE_PORTS_SECONDARY = [500, 1701, 8095];
const MASQUE_SNIS = ['consumer-masque.cloudflareclient.com'];

const KV_KEYS = {
    WG: 'wg:warp:wg:v1',
    MASQUE: 'wg:warp:masque:v1',
    POOL: 'wg:gate:pool:v1',
    LAST_GOOD: 'wg:gate:lastGood:v1',
    PUBLIC_STATS: 'wg:gate:publicStats:v1',
    REFRESH_BACKOFF: 'wg:gate:backoff:v1',
    BAN_LIST: 'wg:cfg:banList:v1',
    SUB_TOKEN: 'wg:auth:subToken',
    SETTINGS: 'wg:cfg:settings:v1',
    AUDIT: 'wg:obs:lastSub:v1',
    LAST_BACKUP_MAIL: 'wg:obs:lastBackupMail:v1',
    LAST_ALERT_MAIL: 'wg:obs:lastCronAlert:v1',
    FAIL_PREFIX: 'wg:auth:fail:',
};

const COOKIE_NAME = 'wgate_sid';
const SESSION_TTL_SEC = 86400 * 7;
const MAX_FAILS = 5;
const LOCK_TTL_SEC = 900;
const AUDIT_THROTTLE_MS = 3600 * 1000;
const POOL_REFRESH_MS = 3 * 3600 * 1000;
const REFRESH_BACKOFF_SEC = 900;
const PUBLIC_STATS_TTL_MS = 5 * 60 * 1000;
const BACKUP_INTERVAL_MS = 7 * 86400 * 1000;
const CRON_ALERT_THROTTLE_MS = 86400 * 1000;
const ROTATE_BUCKET_MS = 6 * 3600 * 1000;
const FETCH_TIMEOUT_MS = 12000;
const MAX_JSON_BYTES = 65536;
const MAX_STORED_CANDIDATES = 48;
const TCP_PROBE_LIMIT = 28;
const TCP_PROBE_CONCURRENCY = 4;
const TCP_PROBE_TIMEOUT_MS = 2500;
const MAX_BANS = 200;
const MIN_ADMIN_LEN = 8;
const DEFAULT_WG_PEER_PUB = 'bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=';
const DEFAULT_PROBE_URL = 'http://www.gstatic.com/generate_204';
const DEFAULT_PREF_CCS = ['JP', 'KR', 'US', 'SG', 'TW', 'DE', 'GB', 'CA'];
const VALID_AWG_MODES = ['balanced', 'strong', 'off'];

const WEAK_PASSWORDS = new Set([
    '12345678', '123456789', '1234567890', 'password', 'password123',
    'admin123', 'admin1234', 'qwerty123', 'letmein123', 'changeme',
]);

const SEC_HEADERS = {
    'x-content-type-options': 'nosniff',
    'x-frame-options': 'DENY',
    'referrer-policy': 'no-referrer',
    'strict-transport-security': 'max-age=31536000; includeSubDomains',
    'permissions-policy': 'camera=(), microphone=(), geolocation=()',
    'cross-origin-opener-policy': 'same-origin',
    'cross-origin-resource-policy': 'same-origin',
};

const HTML_CSP = "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src 'self' data:; form-action 'self'; base-uri 'none'; frame-ancestors 'none'";

const PENDING = { wg: null, masque: null, refresh: null };
let PUBLIC_STATS_CACHE = { ts: 0, data: null };

/* ============================================================================
 *  统一内核层（Unified WarpGate Engine — 16 个共享纯函数）
 *  无外部闭包依赖，同时驱动后端两跳订阅生成与前台「星际跃迁门」小游戏
 * ============================================================================ */

function fnv1a32(str) {
    let h = 0x811c9dc5;
    for (let i = 0; i < str.length; i++) {
        h ^= str.charCodeAt(i);
        h = Math.imul(h, 0x01000193);
    }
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
    if (typeof rng === 'function') {
        const val = min + Math.floor(rng() * (max - min + 1));
        return val > max ? max : val;
    }
    const arr = new Uint32Array(1);
    crypto.getRandomValues(arr);
    return min + (arr[0] % (max - min + 1));
}

function shuffle(arr, rng) {
    for (let i = arr.length - 1; i > 0; i--) {
        const j = randInt(0, i, rng);
        const tmp = arr[i];
        arr[i] = arr[j];
        arr[j] = tmp;
    }
    return arr;
}

function bytesToHex(bytes) {
    let out = '';
    for (let i = 0; i < bytes.length; i++) {
        const h = bytes[i].toString(16);
        out += h.length === 1 ? '0' + h : h;
    }
    return out;
}

function pickStratifiedWgSlots(cidrsIn, prioIn, secIn, targetCount, rng) {
    const cidrs = shuffle(cidrsIn.slice(), rng);
    const prioPorts = shuffle(prioIn.slice(), rng);
    const secPorts = shuffle(secIn.slice(), rng);
    const selected = [];
    const used = {};
    for (let i = 0; i < cidrs.length && selected.length < targetCount; i++) {
        const c = cidrs[i], p = prioPorts[i % prioPorts.length];
        selected.push({ host: c + '.' + randInt(1, 254, rng), port: p, tier: 'priority', proto: 'AWG' });
        used[c + ':' + p] = true;
    }
    for (let i = 0; i < cidrs.length && selected.length < targetCount; i++) {
        const c = cidrs[i], p = secPorts[i % secPorts.length];
        selected.push({ host: c + '.' + randInt(1, 254, rng), port: p, tier: 'secondary', proto: 'AWG' });
        used[c + ':' + p] = true;
    }
    if (selected.length < targetCount) {
        const rest = [], allPorts = prioIn.concat(secIn);
        for (let ci = 0; ci < cidrsIn.length; ci++) {
            for (let pi = 0; pi < allPorts.length; pi++) {
                const c = cidrsIn[ci], p = allPorts[pi];
                if (!used[c + ':' + p]) rest.push({ cidr: c, port: p, tier: prioIn.indexOf(p) !== -1 ? 'priority' : 'secondary' });
            }
        }
        shuffle(rest, rng);
        for (let k = 0; k < rest.length && selected.length < targetCount; k++) {
            selected.push({ host: rest[k].cidr + '.' + randInt(1, 254, rng), port: rest[k].port, tier: rest[k].tier, proto: 'AWG' });
        }
    }
    return selected;
}

function pickStratifiedMasqueSlots(ipsIn, prioIn, secIn, targetCount, rng) {
    const ips = shuffle(ipsIn.slice(), rng);
    const prioPorts = [prioIn[0]].concat(shuffle(prioIn.slice(1), rng));
    const secPorts = shuffle(secIn.slice(), rng);
    const selected = [];
    const used = {};
    for (let i = 0; i < ips.length && selected.length < targetCount; i++) {
        const h = ips[i], p = prioPorts[i % prioPorts.length];
        selected.push({ host: h, port: p, tier: 'priority', proto: 'MASQUE' });
        used[h + ':' + p] = true;
    }
    for (let i = 0; i < secPorts.length && selected.length < targetCount; i++) {
        const h = ips[i % ips.length], p = secPorts[i];
        selected.push({ host: h, port: p, tier: 'secondary', proto: 'MASQUE' });
        used[h + ':' + p] = true;
    }
    if (selected.length < targetCount && ips.length > 3) {
        const fourth = ips[3];
        const cands = shuffle(prioIn.filter(function (p) { return !used[fourth + ':' + p]; }), rng);
        if (cands.length) {
            selected.push({ host: fourth, port: cands[0], tier: 'priority', proto: 'MASQUE' });
            used[fourth + ':' + cands[0]] = true;
        }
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
    if (awgMode === 'strong') {
        const jc = 6 + (b[0] % 5), jmin = 40 + (b[1] % 51);
        return { jc, jmin, jmax: jmin + 40 + (b[2] % 81), s1: 0, s2: 0, h1: 1, h2: 2, h3: 3, h4: 4 };
    }
    const jc = 4 + (b[0] % 3), jmin = 10 + (b[1] % 41);
    return { jc, jmin, jmax: jmin + 20 + (b[2] % 61), s1: 0, s2: 0, h1: 1, h2: 2, h3: 3, h4: 4 };
}

function scoreNode(n) {
    const s = Number(n.score) || 0;
    const spd = Number(n.speedMbps) || 0;
    const ping = Number(n.pingMs) > 0 ? Number(n.pingMs) : 250;
    const sess = Number(n.sessions) || 0;
    const uptimeH = Number(n.uptimeHours) || 0;
    const seen = Number(n.seenCount) || 0;
    const base = Math.min(45, s / 25000);
    const spdPts = Math.min(35, spd * 0.16);
    const pingPts = Math.max(0, 20 - ping * 0.08);
    const uptimePts = Math.min(12, Math.log1p(uptimeH) * 2.2);
    const survivalPts = Math.min(15, seen * 3);
    const tcpRtt = Number(n.tcpRttMs);
    const tcpPts = n.tcpOk === true ? Math.max(0, 12 - (Number.isFinite(tcpRtt) ? tcpRtt * 0.02 : 0)) : 0;
    const loadPenalty = Math.min(10, sess * 0.04);
    return Math.max(0, Math.round((base + spdPts + pingPts + uptimePts + survivalPts + tcpPts - loadPenalty) * 10) / 10);
}

function selectBalancedNodes(nodes, preferredCcs, maxNodes, protoFilter) {
    const pf = String(protoFilter || 'all').toLowerCase();
    const filtered = [];
    for (let i = 0; i < nodes.length; i++) {
        if (pf !== 'all' && nodes[i].proto !== pf) continue;
        filtered.push(nodes[i]);
    }
    const byCc = {};
    for (let i = 0; i < filtered.length; i++) {
        const cc = String(filtered[i].cc || 'XX').toUpperCase();
        if (!byCc[cc]) byCc[cc] = [];
        byCc[cc].push(filtered[i]);
    }
    const allCcs = Object.keys(byCc);
    for (let ci = 0; ci < allCcs.length; ci++) {
        byCc[allCcs[ci]].sort(function (a, b) {
            const ds = (Number(b.rank) || 0) - (Number(a.rank) || 0);
            if (ds !== 0) return ds;
            return (Number(a.pingMs) || 999) - (Number(b.pingMs) || 999);
        });
    }
    const orderedCcs = [], seenCc = {};
    for (let i = 0; i < preferredCcs.length; i++) {
        const c = String(preferredCcs[i]).toUpperCase();
        if (byCc[c] && !seenCc[c]) { orderedCcs.push(c); seenCc[c] = true; }
    }
    const restCcs = allCcs.filter(function (c) { return !seenCc[c]; });
    restCcs.sort(function (a, b) { return (byCc[b][0].rank || 0) - (byCc[a][0].rank || 0); });
    for (let i = 0; i < restCcs.length; i++) orderedCcs.push(restCcs[i]);

    const picked = [];
    let round = 0, added = true;
    while (picked.length < maxNodes && added) {
        added = false;
        for (let i = 0; i < orderedCcs.length && picked.length < maxNodes; i++) {
            const bucket = byCc[orderedCcs[i]];
            if (round < bucket.length) { picked.push(bucket[round]); added = true; }
        }
        round++;
    }
    return picked;
}

function parseCsvLine(line) {
    const out = [];
    let cur = '', inQuote = false;
    for (let i = 0; i < line.length; i++) {
        const ch = line[i];
        if (inQuote) {
            if (ch === '"' && line[i + 1] === '"') { cur += '"'; i++; }
            else if (ch === '"') inQuote = false;
            else cur += ch;
        } else {
            if (ch === '"') inQuote = true;
            else if (ch === ',') { out.push(cur); cur = ''; }
            else cur += ch;
        }
    }
    out.push(cur);
    return out;
}

function extractTagBlock(text, tag) {
    const re = new RegExp('<' + tag + '>([\\s\\S]*?)</' + tag + '>', 'i');
    const m = text.match(re);
    return m ? m[1].replace(/\r\n/g, '\n').trim() : '';
}

function parseOvpn(ovpnText, fallbackIp) {
    const t = ovpnText.replace(/\r\n/g, '\n');
    const rm = t.match(/^\s*remote\s+([^\s]+)\s+(\d+)/m);
    const server = rm ? rm[1].trim() : fallbackIp;
    const port = rm ? parseInt(rm[2], 10) : 0;
    if (!server || !Number.isFinite(port) || port < 1 || port > 65535) return null;

    const pm = t.match(/^\s*proto\s+([^\s#;]+)/m);
    const proto = (pm ? pm[1] : 'tcp').toLowerCase().indexOf('udp') === 0 ? 'udp' : 'tcp';
    const ca = extractTagBlock(t, 'ca'), cert = extractTagBlock(t, 'cert'), key = extractTagBlock(t, 'key');
    if (ca.indexOf('BEGIN CERTIFICATE') === -1 || !cert || !key) return null;

    const tlsAuth = extractTagBlock(t, 'tls-auth'), tlsCrypt = extractTagBlock(t, 'tls-crypt'), tlsCryptV2 = extractTagBlock(t, 'tls-crypt-v2');
    const kdMatch = t.match(/^\s*key-direction\s+([01])/m);
    const cipherMatch = t.match(/^\s*cipher\s+([^\s#;]+)/m);
    const dcMatch = t.match(/^\s*data-ciphers\s+([^\r\n#;]+)/m);
    const dcfMatch = t.match(/^\s*data-ciphers-fallback\s+([^\s#;]+)/m);
    const authMatch = t.match(/^\s*auth\s+([^\s#;]+)/m);
    const compMatch = t.match(/^\s*comp-lzo(?:\s+([^\s#;]+))?/m);

    const cipher = cipherMatch ? cipherMatch[1].trim().toUpperCase() : 'AES-128-CBC';
    const isCbc = cipher.indexOf('CBC') !== -1;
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
    const ipStr = /^\d{1,3}(\.\d{1,3}){3}(:\d+)?$/.test(host) ? host.split(':')[0] : host;
    const parts = ipStr.split('.');
    if (parts.length !== 4) return false;
    let ip = 0;
    for (let i = 0; i < 4; i++) {
        if (!/^\d{1,3}$/.test(parts[i])) return false;
        const n = parseInt(parts[i], 10);
        if (n > 255) return false;
        ip = ((ip << 8) | n) >>> 0;
    }
    const cp = cidr.split('/');
    if (cp.length !== 2) return false;
    const np = cp[0].split('.'), bits = parseInt(cp[1], 10);
    if (np.length !== 4 || !Number.isFinite(bits) || bits < 0 || bits > 32) return false;
    let net = 0;
    for (let j = 0; j < 4; j++) net = ((net << 8) | parseInt(np[j], 10)) >>> 0;
    const mask = bits === 0 ? 0 : ((~0 << (32 - bits)) >>> 0);
    return ((ip & mask) >>> 0) === ((net & mask) >>> 0);
}

function buildRuleSet(rulesMode, adBlock) {
    const lan = [
        'IP-CIDR,127.0.0.0/8,DIRECT,no-resolve',
        'IP-CIDR,10.0.0.0/8,DIRECT,no-resolve',
        'IP-CIDR,172.16.0.0/12,DIRECT,no-resolve',
        'IP-CIDR,192.168.0.0/16,DIRECT,no-resolve',
        'IP-CIDR,169.254.0.0/16,DIRECT,no-resolve',
        'IP-CIDR,100.64.0.0/10,DIRECT,no-resolve',
        'IP-CIDR6,::1/128,DIRECT,no-resolve',
        'IP-CIDR6,fc00::/7,DIRECT,no-resolve',
        'IP-CIDR6,fe80::/10,DIRECT,no-resolve',
    ];
    if (rulesMode === 'minimal') return lan.concat(['MATCH,🚀 节点选择']);
    const out = ['GEOSITE,private,DIRECT'].concat(lan);
    if (adBlock) out.push('GEOSITE,category-ads-all,🛡️ 广告拦截');
    out.push('GEOSITE,geolocation-!cn,🚀 节点选择', 'GEOSITE,cn,DIRECT', 'GEOIP,CN,DIRECT,no-resolve', 'MATCH,🚀 节点选择');
    return out;
}

/* ========================= 脱敏统计投影热缓存 ========================= */

function sanitizePublicStatsForView(raw) {
    if (!raw || typeof raw !== 'object') return null;
    const safeCc = {};
    const src = raw.countries && typeof raw.countries === 'object' ? raw.countries : {};
    for (const cc of Object.keys(src)) {
        if (!/^[A-Z]{2}$/.test(cc)) continue;
        const b = src[cc] || {};
        safeCc[cc] = {
            count: Number(b.count) || 0, avgMbps: Number(b.avgMbps) || 0,
            avgPing: Number(b.avgPing) || 0, avgUptimeH: Number(b.avgUptimeH) || 0,
            tcpAliveRate: typeof b.tcpAliveRate === 'number' ? b.tcpAliveRate : null,
        };
    }
    return {
        updatedAt: typeof raw.updatedAt === 'string' ? raw.updatedAt : null,
        poolCount: Number(raw.poolCount) || 0, totalParsed: Number(raw.totalParsed) || 0,
        tcpProbed: Number(raw.tcpProbed) || 0, tcpAlive: Number(raw.tcpAlive) || 0,
        blobDedupPct: Number(raw.blobDedupPct) || 0, countries: safeCc,
    };
}

async function getPublicStatsCached(env) {
    const now = Date.now();
    if (PUBLIC_STATS_CACHE.data && now - PUBLIC_STATS_CACHE.ts < PUBLIC_STATS_TTL_MS) return PUBLIC_STATS_CACHE.data;
    try {
        const raw = await env.KV.get(KV_KEYS.PUBLIC_STATS, 'json');
        const clean = sanitizePublicStatsForView(raw);
        PUBLIC_STATS_CACHE = { ts: now, data: clean };
        return clean;
    } catch (e) {
        console.error('[WarpGate publicStats]', e?.message || e);
        return PUBLIC_STATS_CACHE.data || null;
    }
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
        const url = new URL(request.url);
        const path = url.pathname;
        const method = request.method;
        const adminPath = normalizeAdminPath(env.ADMIN_PATH);
        const isCustomAdminPath = adminPath !== DEFAULT_ADMIN_PATH;

        if (!env.KV) return textResp('Misconfigured: Missing KV binding named "KV".', 500);
        const adminPwd = String(env.ADMIN || '');
        if (adminPwd.length < MIN_ADMIN_LEN || WEAK_PASSWORDS.has(adminPwd.toLowerCase())) {
            return textResp(`Misconfigured: ADMIN secret must be at least ${MIN_ADMIN_LEN} chars and not a common weak password.`, 500);
        }

        try {
            // 1. 公开前台：WarpGate · 星际跃迁门（只读脱敏快照 + 5 分钟内存热缓存）
            if (path === '/' || path === '/index.html') {
                if (method !== 'GET' && method !== 'HEAD') return textResp('Method Not Allowed', 405);
                const headers = { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-cache', 'content-security-policy': HTML_CSP, ...SEC_HEADERS };
                if (method === 'HEAD') return new Response(null, { status: 200, headers });
                const publicSeed = 'wgate-' + Math.floor(Date.now() / ROTATE_BUCKET_MS);
                const publicStats = await getPublicStatsCached(env);
                return new Response(buildGameHtml(publicSeed, isCustomAdminPath, publicStats), { headers });
            }

            // 2. 隐藏后台管理面板
            if (path === adminPath || path === adminPath + '/') {
                if (method !== 'GET' && method !== 'HEAD') return textResp('Method Not Allowed', 405);
                const headers = { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store', 'content-security-policy': HTML_CSP, ...SEC_HEADERS };
                if (method === 'HEAD') return new Response(null, { status: 200, headers });
                return new Response(buildAdminHtml(adminPath), { headers });
            }

            // 3. 联合存活探针
            if (path === '/health') {
                if (method !== 'GET' && method !== 'HEAD') return textResp('Method Not Allowed', 405);
                if (method === 'HEAD') return new Response(null, { status: 200, headers: { 'cache-control': 'no-store', ...SEC_HEADERS } });
                const [wg, mq, pool] = await Promise.all([
                    env.KV.get(KV_KEYS.WG, 'json'),
                    env.KV.get(KV_KEYS.MASQUE, 'json'),
                    env.KV.get(KV_KEYS.POOL, 'json'),
                ]);
                return jsonResp({
                    ok: true, app: APP_NAME, version: APP_VERSION,
                    wgReady: isValidWgCred(wg), masqueReady: isValidMasqueCred(mq),
                    poolCount: Array.isArray(pool?.nodes) ? pool.nodes.length : 0,
                    tcpProbed: pool?.tcpProbed || 0, tcpAlive: pool?.tcpAlive || 0,
                    emailReady: isEmailConfigured(env), ts: new Date().toISOString(),
                });
            }

            // 4. 统一两跳 mihomo 订阅端点
            if (path === '/sub') {
                if (method !== 'GET' && method !== 'HEAD') return textResp('Method Not Allowed', 405);
                return await handleSub(request, env, url, ctx);
            }

            // 5. 登录 / 登出
            if (path === '/api/login') {
                if (method !== 'POST') return jsonResp({ error: 'Method Not Allowed' }, 405);
                if (!checkSameOrigin(request, url)) return jsonResp({ error: 'Forbidden (Origin mismatch)' }, 403);
                return await handleLogin(request, env, ctx);
            }
            if (path === '/api/logout') {
                if (method !== 'POST') return jsonResp({ error: 'Method Not Allowed' }, 405);
                if (!checkSameOrigin(request, url)) return jsonResp({ error: 'Forbidden (Origin mismatch)' }, 403);
                return jsonResp({ ok: true }, 200, { 'set-cookie': `${COOKIE_NAME}=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0` });
            }

            // 6. 受保护管理 API
            if (path.startsWith('/api/')) {
                const auth = await verifySession(request, env, ctx);
                if (!auth.ok) return jsonResp({ error: auth.locked ? 'Too Many Requests' : 'Unauthorized' }, auth.locked ? 429 : 401);
                if (method === 'POST' && auth.mode === 'cookie' && !checkSameOrigin(request, url)) {
                    return jsonResp({ error: 'Forbidden (Origin mismatch)' }, 403);
                }

                if (path === '/api/status' && method === 'GET') return await handleStatus(env, url, adminPath);
                if (path === '/api/diag' && method === 'GET') return await handleDiag(request, env, url.hostname);
                if (path === '/api/warp/register' && method === 'POST') {
                    const body = await safeJson(request);
                    if (body === null) return jsonResp({ error: 'Invalid or oversized JSON' }, 400);
                    const type = ['all', 'wg', 'masque'].includes(body?.type) ? body.type : 'all';
                    const resp = await handleWarpRegister(env, type);
                    ctx.waitUntil(sendSecurityAlert(env, request, 'WARP 载体凭证重新注册', `类型：${type}`));
                    return resp;
                }
                if (path === '/api/pool/refresh' && method === 'POST') {
                    const pool = await refreshPool(env);
                    ctx.waitUntil(sendSecurityAlert(env, request, 'OpenGate 节点池已手动刷新', `缓存 ${pool.nodes.length} 节点（TCP 存活 ${pool.tcpAlive}/${pool.tcpProbed}）。`));
                    return jsonResp({ ok: true, count: pool.nodes.length, tcpProbed: pool.tcpProbed, tcpAlive: pool.tcpAlive, countries: pool.countries, updatedAt: pool.updatedAt });
                }
                if (path === '/api/bans/add' && method === 'POST') {
                    const body = await safeJson(request);
                    const entry = normalizeBanEntry(body?.entry);
                    if (!entry) return jsonResp({ error: '无效的黑名单条目' }, 400);
                    const bans = await getBanList(env);
                    if (!bans.includes(entry)) {
                        if (bans.length >= MAX_BANS) return jsonResp({ error: `黑名单已达上限 (${MAX_BANS})` }, 400);
                        bans.push(entry);
                        await env.KV.put(KV_KEYS.BAN_LIST, JSON.stringify(bans));
                    }
                    return jsonResp({ ok: true, bans });
                }
                if (path === '/api/bans/remove' && method === 'POST') {
                    const body = await safeJson(request);
                    const entry = normalizeBanEntry(body?.entry);
                    const bans = (await getBanList(env)).filter((x) => x !== entry);
                    await env.KV.put(KV_KEYS.BAN_LIST, JSON.stringify(bans));
                    return jsonResp({ ok: true, bans });
                }
                if (path === '/api/settings' && method === 'GET') return jsonResp({ ok: true, settings: await getSettings(env, url.hostname) });
                if (path === '/api/settings' && method === 'POST') {
                    const body = await safeJson(request);
                    if (body === null) return jsonResp({ error: 'Invalid or oversized JSON' }, 400);
                    const current = await getSettings(env, url.hostname);
                    const settings = sanitizeSettings({ ...body, seedEpoch: current.seedEpoch }, url.hostname);
                    await env.KV.put(KV_KEYS.SETTINGS, JSON.stringify(settings));
                    return jsonResp({ ok: true, settings });
                }
                if (path === '/api/seed/rotate' && method === 'POST') {
                    const current = await getSettings(env, url.hostname);
                    const next = { ...current, seedEpoch: current.seedEpoch + 1 };
                    await env.KV.put(KV_KEYS.SETTINGS, JSON.stringify(next));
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
                    const r = await sendBackupEmail(env, url.hostname, '手动触发备份');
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

    // Cron：自检 WARP 缺失补全 + 刷新 OpenVPN 节点池 + 每 7 天自动邮件备份
    async scheduled(_event, env, ctx) {
        if (!env.KV) return;
        ctx.waitUntil((async () => {
            const notes = [];
            let hadError = false;
            try {
                const [wg, mq] = await Promise.all([env.KV.get(KV_KEYS.WG, 'json'), env.KV.get(KV_KEYS.MASQUE, 'json')]);
                if (!isValidWgCred(wg)) {
                    try { await env.KV.put(KV_KEYS.WG, JSON.stringify(await registerWireGuard())); notes.push('WireGuard 凭证缺失，已自动补注册。'); }
                    catch (e) { hadError = true; notes.push(`WG 补注册失败: ${e.message}`); console.error('[WarpGate cron wg]', e?.message || e); }
                }
                if (!isValidMasqueCred(mq)) {
                    try { await env.KV.put(KV_KEYS.MASQUE, JSON.stringify(await registerMasque())); notes.push('MASQUE 凭证缺失，已自动补注册。'); }
                    catch (e) { hadError = true; notes.push(`MASQUE 补注册失败: ${e.message}`); console.error('[WarpGate cron mq]', e?.message || e); }
                }
                try { await refreshPool(env); }
                catch (e) { hadError = true; notes.push(`OpenGate 刷新失败(保留旧缓存): ${e.message}`); console.error('[WarpGate cron pool]', e?.message || e); }

                if (notes.length && isEmailConfigured(env)) {
                    const shouldSend = !hadError || (await canSendCronAlert(env));
                    if (shouldSend) {
                        await sendMail(env, {
                            subject: `[${APP_NAME}] ${hadError ? '巡检异常告警' : '自愈通知'}`,
                            text: `${APP_NAME} v${APP_VERSION} 定时巡检\n时间：${new Date().toISOString()}\n\n${notes.join('\n')}`,
                        }).catch((e) => console.error('[WarpGate cron mail]', e?.message || e));
                        if (hadError) await env.KV.put(KV_KEYS.LAST_ALERT_MAIL, JSON.stringify({ ts: Date.now() }));
                    }
                }
                if (isEmailConfigured(env)) {
                    const last = await env.KV.get(KV_KEYS.LAST_BACKUP_MAIL, 'json');
                    if (!last?.ts || Date.now() - last.ts >= BACKUP_INTERVAL_MS) {
                        await sendBackupEmail(env, '', '每周定时自动备份').catch((e) => console.error('[WarpGate cron backup]', e?.message || e));
                    }
                }
            } catch (e) { console.error('[WarpGate cron]', e?.message || e); }
        })());
    },

    // 入站邮件指令：status / refresh / rotate / backup
    async email(message, env, ctx) {
        if (!env.KV || !isEmailConfigured(env)) return;
        const autoSubmitted = (message.headers.get('auto-submitted') || '').toLowerCase();
        const precedence = (message.headers.get('precedence') || '').toLowerCase();
        if ((autoSubmitted && autoSubmitted !== 'no') || ['bulk', 'list', 'junk'].includes(precedence)) return;

        const from = String(message.from || '').trim().toLowerCase();
        const allowed = String(env.ALERT_TO || '').trim().toLowerCase();
        const selfFrom = String(env.ALERT_FROM || '').trim().toLowerCase();
        if (!from || from !== allowed || from === selfFrom) return;

        const authResults = String(message.headers.get('authentication-results') || '').toLowerCase();
        if (!/\bdmarc=pass\b/.test(authResults) && !(/\bspf=pass\b/.test(authResults) && /\bdkim=pass\b/.test(authResults))) return;

        const cmd = String(message.headers.get('subject') || '').trim().toLowerCase().split(/\s+/)[0] || '';
        ctx.waitUntil((async () => {
            try {
                if (cmd === 'status') {
                    const [wg, mq, pool, settings, audit] = await Promise.all([
                        env.KV.get(KV_KEYS.WG, 'json'), env.KV.get(KV_KEYS.MASQUE, 'json'),
                        env.KV.get(KV_KEYS.POOL, 'json'), getSettings(env, ''), env.KV.get(KV_KEYS.AUDIT, 'json'),
                    ]);
                    await sendMail(env, {
                        subject: `[${APP_NAME}] 状态回复`,
                        text: [
                            `${APP_NAME} v${APP_VERSION}`, `时间：${new Date().toISOString()}`,
                            `WARP 载体：WG=${isValidWgCred(wg) ? '就绪' : '缺'} | MASQUE=${isValidMasqueCred(mq) ? '就绪' : '缺'} | 批次 #${settings.seedEpoch}`,
                            `OpenGate 池：${Array.isArray(pool?.nodes) ? pool.nodes.length : 0} 节点 (TCP ${pool?.tcpAlive || 0}/${pool?.tcpProbed || 0})`,
                            `两跳链路：${settings.chainMode ? '开启' : '关闭'} | 去广告：${settings.adBlock ? 'ON' : 'OFF'}`,
                            `最近拉取：${audit ? `${audit.time} | ${audit.ip} | ${audit.ua}` : '暂无'}`,
                        ].join('\n'),
                    });
                } else if (cmd === 'refresh') {
                    const pool = await refreshPool(env);
                    await sendMail(env, { subject: `[${APP_NAME}] 已刷新落地池 (${pool.nodes.length})`, text: `TCP 存活 ${pool.tcpAlive}/${pool.tcpProbed} · 国家：${pool.countries.join(', ')}` });
                } else if (cmd === 'rotate') {
                    const cur = await getSettings(env, '');
                    const next = { ...cur, seedEpoch: cur.seedEpoch + 1 };
                    await env.KV.put(KV_KEYS.SETTINGS, JSON.stringify(next));
                    await sendMail(env, { subject: `[${APP_NAME}] WARP 批次已切换 #${next.seedEpoch}`, text: `新批次 #${next.seedEpoch} 已生效。` });
                } else if (cmd === 'backup') {
                    await sendBackupEmail(env, '', '邮件指令触发备份');
                }
            } catch (e) { console.error('[WarpGate email]', e?.message || e); }
        })());
    },
};

/* ========================= WARP 凭证注册 & SEC1 转换 ========================= */

function normalizePemKey(k) {
    return String(k || '').replace(/-----BEGIN [A-Z ]+-----/g, '').replace(/-----END [A-Z ]+-----/g, '').replace(/\s+/g, '');
}
function derReadLen(b, pos) {
    let l = b[pos++]; if (l < 0x80) return [l, pos];
    const n = l & 0x7f; let val = 0;
    for (let i = 0; i < n; i++) val = (val << 8) | b[pos++];
    return [val, pos];
}
function derReadTlv(b, pos) { const tag = b[pos], [len, start] = derReadLen(b, pos + 1); return { tag, start, end: start + len }; }
function derEncodeLen(n) { if (n < 0x80) return [n]; const bytes = []; for (let v = n; v > 0; v >>= 8) bytes.unshift(v & 0xff); return [0x80 | bytes.length, ...bytes]; }
function derWrap(tag, content) { const lb = derEncodeLen(content.length), out = new Uint8Array(1 + lb.length + content.length); out[0] = tag; out.set(lb, 1); out.set(content, 1 + lb.length); return out; }

function ensureSec1P256(keyB64) {
    const clean = normalizePemKey(keyB64);
    try {
        const raw = b64ToBytes(clean), outer = derReadTlv(raw, 0);
        if (outer.tag !== 0x30) return clean;
        const f1 = derReadTlv(raw, outer.start), f2 = derReadTlv(raw, f1.end);
        let sec1 = f2.tag === 0x04 ? raw : null;
        if (!sec1) {
            if (f2.tag !== 0x30) return clean;
            const f3 = derReadTlv(raw, f2.end);
            if (f3.tag !== 0x04) return clean;
            sec1 = raw.slice(f3.start, f3.end);
        }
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

function isValidB64(s) { if (typeof s !== 'string' || s.length < 16) return false; try { atob(s); return true; } catch { return false; } }
function isValidWgCred(c) { return Boolean(c && isValidB64(c.privateKey) && isValidB64(c.peerPublicKey) && typeof c.ipv4 === 'string' && c.ipv4.includes('.')); }
function isValidMasqueCred(c) { return Boolean(c && typeof c.privateKey === 'string' && normalizePemKey(c.privateKey).length > 32 && typeof c.peerPublicKey === 'string' && normalizePemKey(c.peerPublicKey).length > 32 && typeof c.ipv4 === 'string' && c.ipv4.includes('.')); }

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

async function cfRegPost(bodyObj) {
    const order = shuffle([...REG_ENDPOINTS]);
    let lastErr = '';
    for (const ep of order) {
        try {
            const res = await fetchWithTimeout(`${ep.base}/${ep.ver}/reg`, {
                method: 'POST', headers: { 'User-Agent': ep.ua, 'CF-Client-Version': ep.clientVer, 'Content-Type': 'application/json; charset=UTF-8' },
                body: JSON.stringify(bodyObj),
            });
            if (!res.ok) { lastErr = `${ep.ver} HTTP ${res.status}`; continue; }
            const data = await res.json(), obj = data.result || data;
            if (obj?.id && obj?.token) return { obj, ep };
            lastErr = `${ep.ver} invalid response`;
        } catch (e) { lastErr = `${ep.ver} ${e.message}`; }
    }
    throw new Error(`WARP 注册失败（或可从 ZeroWARP 导出 JSON 直接导入）：${lastErr}`);
}

async function registerWireGuard() {
    const keys = await generateX25519Pair();
    const { obj } = await cfRegPost({
        key: keys.publicKey, key_type: 'curve25519', tunnel_type: 'wireguard',
        fcm_token: '', install_id: '', locale: 'en_US', model: 'PC', os_version: '',
        serial_number: bytesToHex(crypto.getRandomValues(new Uint8Array(8))), tos: new Date().toISOString(),
    });
    const peer = obj?.config?.peers?.[0] || {}, addrs = obj?.config?.interface?.addresses || {};
    let resArr = [0, 0, 0];
    try { const b = b64ToBytes(obj?.config?.client_id || ''); if (b.length >= 3) resArr = [b[0], b[1], b[2]]; } catch { }
    const cred = {
        deviceId: obj.id, token: obj.token, privateKey: keys.privateKey, publicKey: keys.publicKey,
        peerPublicKey: peer.public_key || DEFAULT_WG_PEER_PUB,
        ipv4: addrs.v4 || '172.16.0.2', ipv6: addrs.v6 || '2606:4700:110:8a36:df95:1040:59f4:597c',
        reserved: resArr, updatedAt: new Date().toISOString(),
    };
    if (!isValidWgCred(cred)) throw new Error('注册返回的 WireGuard 凭证不完整');
    return cred;
}

async function registerMasque() {
    const dummyWg = await generateX25519Pair();
    const { obj, ep } = await cfRegPost({
        key: dummyWg.publicKey, key_type: 'curve25519', tunnel_type: 'wireguard',
        fcm_token: '', install_id: '', locale: 'en_US', model: 'PC', os_version: '',
        serial_number: bytesToHex(crypto.getRandomValues(new Uint8Array(8))), tos: new Date().toISOString(),
    });
    const ec = await generateP256Pair();
    const patchRes = await fetchWithTimeout(`${ep.base}/${ep.ver}/reg/${obj.id}`, {
        method: 'PATCH',
        headers: { 'User-Agent': ep.ua, 'CF-Client-Version': ep.clientVer, 'Content-Type': 'application/json; charset=UTF-8', Authorization: `Bearer ${obj.token}` },
        body: JSON.stringify({ key: ec.publicKey, key_type: 'secp256r1', tunnel_type: 'masque' }),
    });
    if (!patchRes.ok) throw new Error(`MASQUE 升级失败 HTTP ${patchRes.status}`);
    const patchJson = await patchRes.json(), resObj = patchJson.result || patchJson;
    const peer = resObj?.config?.peers?.[0] || {}, addrs = resObj?.config?.interface?.addresses || {};
    const cred = {
        deviceId: obj.id, token: obj.token, privateKey: ec.privateKey,
        publicKey: normalizePemKey(ec.publicKey), peerPublicKey: normalizePemKey(peer.public_key || ''),
        ipv4: addrs.v4 || '172.16.0.2', ipv6: addrs.v6 || '2606:4700:110:8a36:df95:1040:59f4:597c',
        updatedAt: new Date().toISOString(),
    };
    if (!isValidMasqueCred(cred)) throw new Error('注册返回的 MASQUE 凭证缺少 peerPublicKey');
    return cred;
}

async function handleWarpRegister(env, type) {
    const result = {};
    if (type === 'all' || type === 'wg') {
        if (!PENDING.wg) PENDING.wg = registerWireGuard().finally(() => { PENDING.wg = null; });
        const wg = await PENDING.wg;
        await env.KV.put(KV_KEYS.WG, JSON.stringify(wg));
        result.wg = { deviceId: wg.deviceId.slice(0, 8), ipv4: wg.ipv4 };
    }
    if (type === 'all' || type === 'masque') {
        if (!PENDING.masque) PENDING.masque = registerMasque().finally(() => { PENDING.masque = null; });
        const mq = await PENDING.masque;
        await env.KV.put(KV_KEYS.MASQUE, JSON.stringify(mq));
        result.masque = { deviceId: mq.deviceId.slice(0, 8), ipv4: mq.ipv4 };
    }
    return jsonResp({ ok: true, result });
}

/* ========================= VPN Gate 池抓取、TCP 拨测与黑名单 ========================= */

function normalizeBanEntry(raw) {
    const s = String(raw || '').trim().toLowerCase();
    if (!s || s.length > 120 || /\s/.test(s)) return '';
    return /^[a-z0-9._:\-\[\]]+$/.test(s) ? s : '';
}
function isNodeBanned(node, banSet) {
    if (!banSet || !banSet.size) return false;
    return banSet.has(`${node.server}:${node.port}`.toLowerCase()) || banSet.has(String(node.server || '').toLowerCase()) || (node.hostName && banSet.has(String(node.hostName).toLowerCase()));
}
async function getBanList(env) {
    const raw = await env.KV.get(KV_KEYS.BAN_LIST, 'json');
    return Array.isArray(raw) ? raw.map(normalizeBanEntry).filter(Boolean) : [];
}

async function loadSocketConnect() {
    try {
        // @ts-ignore — Workers 内置模块，Node.js CI 下自动捕获并跳过
        const mod = await import('cloudflare:sockets');
        return typeof mod?.connect === 'function' ? mod.connect : null;
    } catch { return null; }
}

async function probeTcpOne(connectFn, host, port) {
    if (!connectFn || !host || port === 25 || port < 1 || port > 65535) return { tcpOk: null, tcpRttMs: null };
    let socket = null, timer = null;
    const t0 = Date.now();
    try {
        socket = connectFn({ hostname: host, port });
        await Promise.race([socket.opened, new Promise((_, rej) => { timer = setTimeout(() => rej(new Error('timeout')), TCP_PROBE_TIMEOUT_MS); })]);
        return { tcpOk: true, tcpRttMs: Math.max(1, Date.now() - t0) };
    } catch { return { tcpOk: false, tcpRttMs: null }; }
    finally {
        if (timer) clearTimeout(timer);
        if (socket) { try { socket.close().catch(() => { }); } catch { } }
    }
}

async function probePoolTcp(nodes) {
    const connectFn = await loadSocketConnect();
    if (!connectFn) return { nodes, probed: 0, alive: 0, skipped: true };
    const tcpTargets = selectBalancedNodes(nodes, DEFAULT_PREF_CCS, TCP_PROBE_LIMIT, 'tcp');
    let probed = 0, alive = 0;
    for (let i = 0; i < tcpTargets.length; i += TCP_PROBE_CONCURRENCY) {
        const batch = tcpTargets.slice(i, i + TCP_PROBE_CONCURRENCY);
        const results = await Promise.all(batch.map((n) => probeTcpOne(connectFn, n.server, n.port)));
        for (let j = 0; j < batch.length; j++) {
            const r = results[j]; if (r.tcpOk === null) continue;
            probed++; batch[j].tcpOk = r.tcpOk; batch[j].tcpRttMs = r.tcpRttMs;
            if (r.tcpOk) alive++;
            batch[j].rank = scoreNode(batch[j]);
        }
    }
    const filtered = nodes.filter((n) => n.tcpOk !== false);
    return { nodes: filtered.length >= 8 ? filtered : nodes, probed, alive, skipped: false };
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
        countries[cc] = {
            count: b.count, avgMbps: Math.round(b.spd / b.count), avgPing: Math.round(b.ping / b.count),
            avgUptimeH: Math.round(b.up / b.count), tcpAliveRate: b.tcpTot ? Math.round((b.tcpOk / b.tcpTot) * 100) / 100 : null,
        };
    }
    const rawBlobEst = (pool.nodes || []).length * 3, storedBlobs = Object.keys(pool.blobs || {}).length;
    return {
        version: 1, updatedAt: pool.updatedAt, poolCount: (pool.nodes || []).length, totalParsed: pool.totalParsed || 0,
        tcpProbed: pool.tcpProbed || 0, tcpAlive: pool.tcpAlive || 0,
        blobDedupPct: rawBlobEst > 0 ? Math.max(0, Math.round((1 - storedBlobs / rawBlobEst) * 100)) : 0, countries,
    };
}

async function fetchWithTimeout(url, options = {}, timeoutMs = FETCH_TIMEOUT_MS) {
    const ctrl = new AbortController(), timer = setTimeout(() => ctrl.abort(), timeoutMs);
    try { return await fetch(url, { ...options, signal: ctrl.signal }); } finally { clearTimeout(timer); }
}

async function fetchCsvWithRetry(sources) {
    let lastErr = 'no sources';
    for (const src of sources) {
        for (let attempt = 0; attempt < 2; attempt++) {
            try {
                const res = await fetchWithTimeout(src, { method: 'GET', headers: { 'User-Agent': `${APP_NAME}/${APP_VERSION}`, Accept: 'text/plain,text/csv,*/*' } });
                if (!res.ok) throw new Error(`HTTP ${res.status}`);
                const text = await res.text();
                if (!text || !text.includes('OpenVPN_ConfigData_Base64') || text.trim().startsWith('<')) throw new Error('非有效 CSV');
                return { csv: text, source: src };
            } catch (e) {
                lastErr = `${src} (#${attempt + 1}): ${e.message}`;
                if (attempt === 0) await new Promise((r) => setTimeout(r, 1200));
            }
        }
    }
    throw new Error(`VPN Gate 上游不可用：${lastErr}`);
}

async function fetchAndParseVpnGate(env, prevPool, banSet) {
    const extra = String(env?.VPNGATE_MIRROR_URL || '').split(/[,\s]+/).map((s) => s.trim()).filter((s) => /^https?:\/\//i.test(s));
    const { csv, source } = await fetchCsvWithRetry([VPNGATE_API, ...extra]);
    const prevSeen = {};
    for (const pn of (prevPool?.nodes || [])) prevSeen[`${pn.server}:${pn.port}:${pn.proto}`] = Number(pn.seenCount) || 1;

    const lines = csv.split(/\r?\n/), blobs = {}, blobMemo = new Map(), rawNodes = [], seenEndpoints = new Set();
    for (let i = 0; i < lines.length; i++) {
        const line = lines[i].trim();
        if (!line || line.startsWith('*') || line.startsWith('#')) continue;
        const cols = parseCsvLine(line);
        if (cols.length < 15) continue;
        const hostName = cols[0].trim(), ip = cols[1].trim(), score = parseInt(cols[2], 10) || 0;
        const pingMs = parseInt(cols[3], 10), speedBps = parseInt(cols[4], 10) || 0;
        const cc = (cols[6].trim() || 'XX').toUpperCase(), sessions = parseInt(cols[7], 10) || 0;
        const uptimeMs = parseInt(cols[8], 10) || 0, b64 = cols[14].trim();
        if (!b64 || !ip) continue;

        let ovpnText = '';
        try { ovpnText = new TextDecoder().decode(b64ToBytes(b64)); } catch { continue; }
        const cfg = parseOvpn(ovpnText, ip);
        if (!cfg) continue;

        const server = (cfg.server.toLowerCase().endsWith('.opengw.net') && /^\d{1,3}(\.\d{1,3}){3}$/.test(ip)) ? ip : cfg.server;
        const epKey = `${server}:${cfg.port}:${cfg.proto}`;
        if (seenEndpoints.has(epKey)) continue;
        seenEndpoints.add(epKey);

        const node = {
            hostName, server, port: cfg.port, proto: cfg.proto, cc, score,
            pingMs: Number.isFinite(pingMs) && pingMs > 0 ? pingMs : 250,
            speedMbps: Math.round((speedBps / 1000000) * 10) / 10,
            sessions, uptimeHours: Math.round((uptimeMs / 3600000) * 10) / 10,
            seenCount: (prevSeen[epKey] || 0) + 1,
            cipher: cfg.cipher, auth: cfg.auth, dataCiphers: cfg.dataCiphers,
            dataCiphersFallback: cfg.dataCiphersFallback, compLzo: cfg.compLzo, keyDirection: cfg.keyDirection,
            caRef: internBlob(blobs, 'ca', cfg.ca, blobMemo), certRef: internBlob(blobs, 'ct', cfg.cert, blobMemo),
            keyRef: internBlob(blobs, 'ky', cfg.key, blobMemo), taRef: internBlob(blobs, 'ta', cfg.tlsAuth, blobMemo),
            tcRef: internBlob(blobs, 'tc', cfg.tlsCrypt, blobMemo), tcv2Ref: internBlob(blobs, 't2', cfg.tlsCryptV2, blobMemo),
        };
        if (isNodeBanned(node, banSet)) continue;
        node.rank = scoreNode(node);
        rawNodes.push(node);
    }
    if (!rawNodes.length) throw new Error('未能从 VPN Gate 解析出有效未拉黑节点');

    let quality = rawNodes.filter((n) => n.speedMbps >= 10 && n.pingMs <= 250 && n.uptimeHours >= 1);
    if (quality.length < 16) quality = rawNodes.filter((n) => n.speedMbps >= 2 && n.pingMs <= 400);
    if (quality.length < 8) quality = rawNodes;

    const picked = selectBalancedNodes(quality, DEFAULT_PREF_CCS, MAX_STORED_CANDIDATES, 'all');
    const prevCount = Array.isArray(prevPool?.nodes) ? prevPool.nodes.length : 0;
    if (prevCount >= 10 && picked.length < Math.max(4, Math.floor(prevCount * 0.25))) {
        throw new Error(`上游返回节点骤降（${picked.length} vs ${prevCount}），已拒绝覆盖`);
    }
    const usedBlobs = {};
    for (const n of picked) {
        for (const rk of ['caRef', 'certRef', 'keyRef', 'taRef', 'tcRef', 'tcv2Ref']) if (n[rk] && blobs[n[rk]]) usedBlobs[n[rk]] = blobs[n[rk]];
    }
    return {
        version: 2, source, updatedAt: new Date().toISOString(), ts: Date.now(),
        totalParsed: rawNodes.length, qualifiedCount: quality.length,
        countries: [...new Set(picked.map((n) => n.cc))].sort(), blobs: usedBlobs, nodes: picked,
    };
}

/**
 * @param {any} env
 * @param {{ skipProbe?: boolean }} [opts]
 */
async function refreshPool(env, opts = {}) {
    const skipProbe = Boolean(opts.skipProbe);
    if (!PENDING.refresh) {
        PENDING.refresh = (async () => {
            const [prevPool, bans] = await Promise.all([env.KV.get(KV_KEYS.POOL, 'json'), getBanList(env)]);
            const banSet = new Set(bans);
            try {
                const pool = await fetchAndParseVpnGate(env, prevPool, banSet);
                const probed = skipProbe ? { nodes: pool.nodes, probed: 0, alive: 0, skipped: true } : await probePoolTcp(pool.nodes);
                pool.nodes = selectBalancedNodes(probed.nodes, DEFAULT_PREF_CCS, MAX_STORED_CANDIDATES, 'all');
                pool.countries = [...new Set(pool.nodes.map((n) => n.cc))].sort();
                pool.tcpProbed = probed.probed; pool.tcpAlive = probed.alive; pool.tcpSkipped = probed.skipped;
                const usedBlobs = {};
                for (const n of pool.nodes) {
                    for (const rk of ['caRef', 'certRef', 'keyRef', 'taRef', 'tcRef', 'tcv2Ref']) if (n[rk] && pool.blobs[n[rk]]) usedBlobs[n[rk]] = pool.blobs[n[rk]];
                }
                pool.blobs = usedBlobs;
                const stats = buildPublicStats(pool);
                await env.KV.put(KV_KEYS.POOL, JSON.stringify(pool));
                await env.KV.put(KV_KEYS.PUBLIC_STATS, JSON.stringify(stats));
                PUBLIC_STATS_CACHE = { ts: Date.now(), data: sanitizePublicStatsForView(stats) };
                if (pool.nodes.length >= 6 && (probed.skipped || probed.alive >= Math.min(6, probed.probed))) {
                    await env.KV.put(KV_KEYS.LAST_GOOD, JSON.stringify(pool));
                }
                await env.KV.delete(KV_KEYS.REFRESH_BACKOFF);
                return pool;
            } catch (e) {
                await env.KV.put(KV_KEYS.REFRESH_BACKOFF, '1', { expirationTtl: REFRESH_BACKOFF_SEC }).catch(() => { });
                throw e;
            }
        })().finally(() => { PENDING.refresh = null; });
    }
    return await PENDING.refresh;
}

/* ========================= 邮件、鉴权与状态 ========================= */

function isEmailConfigured(env) { return Boolean(env.EMAIL && typeof env.EMAIL.send === 'function' && env.ALERT_FROM && env.ALERT_TO); }
function maskEmail(addr) { const s = String(addr || ''), idx = s.indexOf('@'); if (idx <= 0) return ''; const l = s.slice(0, idx); return `${l.length <= 2 ? l[0] : l.slice(0, 2)}***${s.slice(idx)}`; }
/**
 * @param {any} env
 * @param {{ subject: string, text: string, attachments?: any[] }} opts
 */
async function sendMail(env, { subject, text, attachments = [] }) {
    return await env.EMAIL.send({
        from: { email: String(env.ALERT_FROM).trim(), name: APP_NAME },
        to: String(env.ALERT_TO).trim(),
        subject, text,
        ...(Array.isArray(attachments) && attachments.length ? { attachments } : {}),
    });
}
async function sendSecurityAlert(env, request, title, detail) {
    if (!isEmailConfigured(env)) return;
    try {
        const ip = request?.headers?.get('CF-Connecting-IP') || 'unknown';
        const ua = String(request?.headers?.get('User-Agent') || 'unknown').slice(0, 120);
        await sendMail(env, { subject: `[${APP_NAME} 安全告警] ${title}`, text: [`事件：${title}`, `详情：${detail}`, `时间：${new Date().toISOString()}`, `来源 IP：${ip}`, `UA：${ua}`].join('\n') });
    } catch (e) { console.error('[WarpGate alert]', e?.message || e); }
}
async function canSendCronAlert(env) { const prev = await env.KV.get(KV_KEYS.LAST_ALERT_MAIL, 'json'); return !prev?.ts || Date.now() - prev.ts >= CRON_ALERT_THROTTLE_MS; }

async function buildBackupObject(env, selfHost) {
    const [wg, masque, settings, subToken, bans] = await Promise.all([
        env.KV.get(KV_KEYS.WG, 'json'), env.KV.get(KV_KEYS.MASQUE, 'json'),
        getSettings(env, selfHost), getOrCreateSubToken(env), getBanList(env),
    ]);
    return { app: APP_NAME, version: 1, appVersion: APP_VERSION, exportedAt: new Date().toISOString(), wg, masque, settings, subToken, bans };
}

async function sendBackupEmail(env, selfHost, reason) {
    const backup = await buildBackupObject(env, selfHost), dateStr = new Date().toISOString().slice(0, 10);
    const res = await sendMail(env, {
        subject: `[${APP_NAME}] 全量配置备份 (${dateStr})`,
        text: [`原因：${reason}`, `版本：${APP_NAME} v${APP_VERSION}`, `时间：${backup.exportedAt}`, `WG：${isValidWgCred(backup.wg) ? '有' : '空'} | MASQUE：${isValidMasqueCred(backup.masque) ? '有' : '空'} | 黑名单：${backup.bans.length}`].join('\n'),
        attachments: [{ content: bytesToB64(new TextEncoder().encode(JSON.stringify(backup, null, 2))), filename: `warpgate-backup-${dateStr}.json`, type: 'application/json', disposition: 'attachment' }],
    });
    const sentAt = new Date().toISOString();
    await env.KV.put(KV_KEYS.LAST_BACKUP_MAIL, JSON.stringify({ ts: Date.now(), time: sentAt }));
    return { messageId: res?.messageId || '', sentAt };
}

function getRateLimitKey(request) {
    const raw = request.headers.get('CF-Connecting-IP') || 'unknown';
    return raw.includes(':') ? (KV_KEYS.FAIL_PREFIX + 'v6:' + raw.split(':').slice(0, 4).join(':')) : (KV_KEYS.FAIL_PREFIX + raw);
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
    const ba = new Uint8Array(ha), bb = new Uint8Array(hb);
    const subtle = /** @type {any} */ (crypto.subtle);
    if (typeof subtle.timingSafeEqual === 'function') return subtle.timingSafeEqual(ba, bb);
    let diff = 0; for (let i = 0; i < ba.length; i++) diff |= ba[i] ^ bb[i]; return diff === 0;
}
async function handleLogin(request, env, ctx) {
    const failKey = getRateLimitKey(request), fails = parseInt((await env.KV.get(failKey)) || '0', 10);
    if (fails >= MAX_FAILS) return jsonResp({ error: '尝试次数过多，请 15 分钟后再试' }, 429);
    const body = await safeJson(request); if (body === null) return jsonResp({ error: '请求体无效' }, 400);
    if (!(await timingSafeEqualStr(String(body?.password || ''), String(env.ADMIN)))) {
        const nextFails = fails + 1;
        await env.KV.put(failKey, String(nextFails), { expirationTtl: LOCK_TTL_SEC });
        if (nextFails >= MAX_FAILS) ctx.waitUntil(sendSecurityAlert(env, request, '后台触发防爆破锁定', `连续失败 ${nextFails} 次，锁定 15 分钟。`));
        return jsonResp({ error: `密码错误（剩余次数：${Math.max(0, MAX_FAILS - nextFails)}）` }, 401);
    }
    if (fails > 0) await env.KV.delete(failKey);
    const exp = Math.floor(Date.now() / 1000) + SESSION_TTL_SEC, sig = await hmacSign(`${exp}`, env.ADMIN);
    return jsonResp({ ok: true }, 200, { 'set-cookie': `${COOKIE_NAME}=${exp}.${sig}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${SESSION_TTL_SEC}` });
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
        const nextFails = fails + 1;
        await env.KV.put(failKey, String(nextFails), { expirationTtl: LOCK_TTL_SEC });
        if (nextFails >= MAX_FAILS && ctx) ctx.waitUntil(sendSecurityAlert(env, request, 'API Bearer 触发防爆破锁定', `连续失败 ${nextFails} 次，锁定 15 分钟。`));
        return { ok: false, locked: false };
    }
    const cookieHeader = request.headers.get('Cookie') || '';
    const m = cookieHeader.match(new RegExp(`(?:^|;\\s*)${COOKIE_NAME}=([^;]+)`));
    if (!m) return { ok: false, locked: false };
    const parts = m[1].split('.'); if (parts.length !== 2) return { ok: false, locked: false };
    const exp = parseInt(parts[0], 10); if (!Number.isFinite(exp) || exp < Math.floor(Date.now() / 1000)) return { ok: false, locked: false };
    return (await timingSafeEqualStr(parts[1], await hmacSign(parts[0], env.ADMIN))) ? { ok: true, mode: 'cookie' } : { ok: false, locked: false };
}
async function hmacSign(message, secret) {
    const enc = new TextEncoder(), key = await crypto.subtle.importKey('raw', enc.encode(String(secret)), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    return bytesToHex(new Uint8Array(await crypto.subtle.sign('HMAC', key, enc.encode(message))));
}

async function handleStatus(env, url, adminPath) {
    const [wg, masque, pool, settings, subToken, audit, lastBackup, bans] = await Promise.all([
        env.KV.get(KV_KEYS.WG, 'json'), env.KV.get(KV_KEYS.MASQUE, 'json'), env.KV.get(KV_KEYS.POOL, 'json'),
        getSettings(env, url.hostname), getOrCreateSubToken(env), env.KV.get(KV_KEYS.AUDIT, 'json'),
        env.KV.get(KV_KEYS.LAST_BACKUP_MAIL, 'json'), getBanList(env),
    ]);
    const banSet = new Set(bans), baseSub = `${url.origin}/sub?token=${subToken}`;
    const nodes = (Array.isArray(pool?.nodes) ? pool.nodes : []).filter((n) => !isNodeBanned(n, banSet));
    return jsonResp({
        ok: true, app: APP_NAME, version: APP_VERSION, adminPath,
        wg: isValidWgCred(wg) ? { deviceId: String(wg.deviceId || '').slice(0, 8), ipv4: wg.ipv4, updatedAt: wg.updatedAt } : null,
        masque: isValidMasqueCred(masque) ? { deviceId: String(masque.deviceId || '').slice(0, 8), ipv4: masque.ipv4, updatedAt: masque.updatedAt } : null,
        pool: pool ? {
            count: nodes.length, totalParsed: pool.totalParsed || nodes.length, tcpProbed: pool.tcpProbed || 0, tcpAlive: pool.tcpAlive || 0,
            countries: pool.countries || [], blobCount: Object.keys(pool.blobs || {}).length, updatedAt: pool.updatedAt || null,
            preview: selectBalancedNodes(nodes, settings.preferredCcs, 8, settings.protoFilter).map((n) => ({
                cc: n.cc, server: n.server, port: n.port, proto: n.proto, speedMbps: n.speedMbps, pingMs: n.pingMs,
                seenCount: n.seenCount || 1, tcpOk: typeof n.tcpOk === 'boolean' ? n.tcpOk : null, tcpRttMs: n.tcpRttMs || null, rank: n.rank,
            })),
        } : null,
        bans, settings, audit: audit || null,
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
    try {
        const t0 = Date.now(); await Promise.all([generateX25519Pair(), generateP256Pair()]);
        checks.push({ name: 'Web Crypto (X25519 + P-256)', ok: true, detail: `支持正常 (${Date.now() - t0} ms)` });
    } catch (e) { checks.push({ name: 'Web Crypto (X25519 + P-256)', ok: false, detail: e.message }); }

    try {
        const t0 = Date.now(), val = String(Date.now());
        await env.KV.put('obs:diag:ping', val, { expirationTtl: 60 });
        const got = await env.KV.get('obs:diag:ping');
        checks.push({ name: 'KV 读写与延迟', ok: got === val, detail: got === val ? `读写一致 (${Date.now() - t0} ms)` : '读取不一致' });
    } catch (e) { checks.push({ name: 'KV 读写与延迟', ok: false, detail: e.message }); }

    const [wg, mq, pool] = await Promise.all([env.KV.get(KV_KEYS.WG, 'json'), env.KV.get(KV_KEYS.MASQUE, 'json'), env.KV.get(KV_KEYS.POOL, 'json')]);
    checks.push({ name: 'WARP 载体凭证', ok: isValidWgCred(wg) || isValidMasqueCred(mq), detail: `WG=${isValidWgCred(wg) ? '就绪' : '缺'} · MASQUE=${isValidMasqueCred(mq) ? '就绪' : '缺'}` });
    const pLen = Array.isArray(pool?.nodes) ? pool.nodes.length : 0;
    checks.push({ name: 'OpenGate 落地池', ok: pLen > 0, detail: pLen > 0 ? `${pLen} 节点 · TCP ${pool.tcpAlive || 0}/${pool.tcpProbed || 0} 存活` : '缓存为空' });

    const sock = await loadSocketConnect();
    checks.push({ name: 'TCP 拨测 (cloudflare:sockets)', ok: Boolean(sock), detail: sock ? '已启用' : '当前运行时不支持（自动降级）' });
    const s = await getSettings(env, selfHost);
    checks.push({ name: '两跳链路与去广告', ok: true, detail: `两跳=${s.chainMode ? 'ON' : 'OFF'} · WARP=${s.wgCount}+${s.masqueCount}×2 · Gate=${s.gateCount} · 去广告=${s.adBlock ? 'ON' : 'OFF'}` });
    checks.push({ name: '邮件告警与自动备份', ok: isEmailConfigured(env), detail: isEmailConfigured(env) ? '已启用' : '未配置（可选）' });

    return jsonResp({
        ok: true, allOk: checks.slice(0, 4).every((c) => c.ok),
        edge: { colo: cf.colo || '-', country: cf.country || '-', asOrganization: cf.asOrganization || '-', httpProtocol: cf.httpProtocol || '-', tlsVersion: cf.tlsVersion || '-' },
        checks, ts: new Date().toISOString(),
    });
}

async function handleImport(request, env, selfHost) {
    const body = await safeJson(request); if (body === null) return jsonResp({ error: '无效或过大的 JSON' }, 400);
    const data = body?.backup || body; if (!data || typeof data !== 'object') return jsonResp({ error: '无效的 JSON 对象' }, 400);
    const imported = [];
    if (data.wg !== undefined && data.wg !== null) {
        if (!isValidWgCred(data.wg)) return jsonResp({ error: 'WireGuard 凭证校验失败' }, 400);
        await env.KV.put(KV_KEYS.WG, JSON.stringify(data.wg)); imported.push('wg');
    }
    if (data.masque !== undefined && data.masque !== null) {
        const cleanMq = { ...data.masque, privateKey: ensureSec1P256(data.masque.privateKey), peerPublicKey: normalizePemKey(data.masque.peerPublicKey) };
        if (!isValidMasqueCred(cleanMq)) return jsonResp({ error: 'MASQUE 凭证校验失败' }, 400);
        await env.KV.put(KV_KEYS.MASQUE, JSON.stringify(cleanMq)); imported.push('masque');
    }
    if (data.settings && typeof data.settings === 'object') {
        await env.KV.put(KV_KEYS.SETTINGS, JSON.stringify(sanitizeSettings(data.settings, selfHost))); imported.push('settings');
    }
    if (typeof data.subToken === 'string' && /^[a-f0-9]{16,64}$/i.test(data.subToken)) {
        await env.KV.put(KV_KEYS.SUB_TOKEN, data.subToken); imported.push('subToken');
    }
    if (Array.isArray(data.bans)) {
        await env.KV.put(KV_KEYS.BAN_LIST, JSON.stringify([...new Set(data.bans.map(normalizeBanEntry).filter(Boolean))].slice(0, MAX_BANS)));
        imported.push('bans');
    }
    if (!imported.length) return jsonResp({ error: '未检测到有效导入字段（支持导入 ZeroWARP / ZeroGate 备份）' }, 400);
    return jsonResp({ ok: true, imported });
}

function parseCcList(input) {
    const raw = Array.isArray(input) ? input.join(',') : String(input || '');
    const list = raw.toUpperCase().split(/[\s,;]+/).map((s) => s.trim()).filter((s) => /^[A-Z]{2}$/.test(s));
    return list.length ? [...new Set(list)] : [...DEFAULT_PREF_CCS];
}

function sanitizeSettings(body, selfHost) {
    const pf = String(body?.protoFilter || 'all').toLowerCase();
    const am = String(body?.awgMode || 'balanced').toLowerCase();
    return {
        wgCount: clampInt(body?.wgCount, 1, 24, 8),
        masqueCount: clampInt(body?.masqueCount, 0, 16, 4),
        gateCount: clampInt(body?.gateCount, 2, 32, 16),
        awgMode: VALID_AWG_MODES.includes(am) ? am : 'balanced',
        autoRotate: body?.autoRotate !== false && body?.autoRotate !== '0',
        seedEpoch: clampInt(body?.seedEpoch, 1, 999999999, 1),
        preferredCcs: parseCcList(body?.preferredCcs),
        protoFilter: ['all', 'tcp', 'udp'].includes(pf) ? pf : 'all',
        chainMode: body?.chainMode !== false && body?.chainMode !== '0',
        countryGroups: body?.countryGroups !== false && body?.countryGroups !== '0',
        rulesMode: body?.rulesMode === 'minimal' ? 'minimal' : 'cn',
        adBlock: body?.adBlock !== false && body?.adBlock !== '0',
        enableIpv6: body?.enableIpv6 !== false && body?.enableIpv6 !== '0',
        probeUrl: sanitizeProbeUrl(String(body?.probeUrl || '').trim(), selfHost || ''),
    };
}

function sanitizeProbeUrl(raw, selfHost) {
    if (!raw) return DEFAULT_PROBE_URL;
    try {
        const u = new URL(raw); if (u.protocol !== 'http:' && u.protocol !== 'https:') return DEFAULT_PROBE_URL;
        const h = u.hostname.toLowerCase().replace(/^\[|\]$/g, '');
        const priv = ['127.0.0.0/8', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '169.254.0.0/16', '100.64.0.0/10'];
        if (h === 'localhost' || (selfHost && h === selfHost.toLowerCase()) || priv.some((c) => matchIpv4Cidr(h, c)) || h === '::1' || /^f[cd][0-9a-f]{2}:/i.test(h) || /^fe[89ab][0-9a-f]:/i.test(h)) return DEFAULT_PROBE_URL;
        return u.toString();
    } catch { return DEFAULT_PROBE_URL; }
}

async function getOrCreateSubToken(env) { let t = await env.KV.get(KV_KEYS.SUB_TOKEN); if (!t) t = await resetSubToken(env); return t; }
async function resetSubToken(env) { const t = bytesToHex(crypto.getRandomValues(new Uint8Array(24))); await env.KV.put(KV_KEYS.SUB_TOKEN, t); return t; }
async function getSettings(env, selfHost) { return sanitizeSettings((await env.KV.get(KV_KEYS.SETTINGS, 'json')) || {}, selfHost); }

/* ========================= 统一两跳 mihomo 订阅渲染 ========================= */

function etagMatches(ifNoneMatch, etag) {
    if (!ifNoneMatch) return false;
    return ifNoneMatch.split(',').some((raw) => { const t = raw.trim().replace(/^W\//i, ''); return t === '*' || t === etag; });
}
function yamlPem(keyName, pem) {
    const lines = String(pem || '').replace(/\r\n/g, '\n').trim().split('\n').map((l) => l.trim()).filter(Boolean);
    return lines.length ? [`    ${keyName}: |`, ...lines.map((l) => `      ${l}`)] : [];
}
function ccFlag(cc) { return /^[A-Z]{2}$/.test(cc) ? String.fromCodePoint(cc.charCodeAt(0) + 127397, cc.charCodeAt(1) + 127397) : '🌐'; }

async function handleSub(request, env, url, ctx) {
    const token = url.searchParams.get('token') || '';
    if (!/^[a-f0-9]{16,64}$/i.test(token)) return textResp('Not Found', 404);
    const storedToken = await env.KV.get(KV_KEYS.SUB_TOKEN);
    if (!storedToken || !(await timingSafeEqualStr(token, storedToken))) return textResp('Not Found', 404);

    let [wg, masque, pool, settings, bans] = await Promise.all([
        env.KV.get(KV_KEYS.WG, 'json'), env.KV.get(KV_KEYS.MASQUE, 'json'),
        env.KV.get(KV_KEYS.POOL, 'json'), getSettings(env, url.hostname), getBanList(env),
    ]);

    const wgReady = isValidWgCred(wg), mqReady = isValidMasqueCred(masque);
    const chainParam = url.searchParams.get('chain');
    const chainMode = (chainParam !== null ? chainParam !== '0' : settings.chainMode) && (wgReady || mqReady);

    if (!Array.isArray(pool?.nodes) || !pool.nodes.length) {
        const lastGood = await env.KV.get(KV_KEYS.LAST_GOOD, 'json');
        if (Array.isArray(lastGood?.nodes) && lastGood.nodes.length) {
            pool = lastGood;
            ctx.waitUntil(refreshPool(env).catch((e) => console.error('[WarpGate recover]', e?.message || e)));
        } else {
            try {
                pool = await refreshPool(env, { skipProbe: true });
                ctx.waitUntil(refreshPool(env).catch((e) => console.error('[WarpGate warm]', e?.message || e)));
            } catch (e) { return textResp('WarpGate pool unavailable: ' + e.message, 503); }
        }
    } else if (pool.ts && Date.now() - pool.ts > POOL_REFRESH_MS) {
        ctx.waitUntil((async () => { if (!(await env.KV.get(KV_KEYS.REFRESH_BACKOFF))) await refreshPool(env); })().catch((e) => console.error('[WarpGate swr]', e?.message || e)));
    }

    const forceRefresh = url.searchParams.get('refresh') === '1';
    const ccParam = url.searchParams.get('cc');
    const preferredCcs = ccParam ? parseCcList(ccParam) : settings.preferredCcs;
    const strictCc = Boolean(ccParam);
    const gateCount = url.searchParams.has('max') ? clampInt(url.searchParams.get('max'), 1, 32, 16) : settings.gateCount;
    const protoParam = (url.searchParams.get('proto') || '').toLowerCase();
    const protoFilter = ['all', 'tcp', 'udp'].includes(protoParam) ? protoParam : settings.protoFilter;
    const awgParam = (url.searchParams.get('awg') || '').toLowerCase();
    const awgMode = VALID_AWG_MODES.includes(awgParam) ? awgParam : settings.awgMode;
    const rulesParam = url.searchParams.get('rules');
    const rulesMode = rulesParam ? (rulesParam.toLowerCase() === 'minimal' ? 'minimal' : 'cn') : settings.rulesMode;
    const adsParam = url.searchParams.get('ads');
    const adBlock = adsParam !== null ? adsParam !== '0' : settings.adBlock;
    const ipv6Param = url.searchParams.get('ipv6');
    const enableIpv6 = ipv6Param !== null ? ipv6Param !== '0' : settings.enableIpv6;
    const cgParam = url.searchParams.get('country');
    const countryGroups = cgParam !== null ? cgParam !== '0' : settings.countryGroups;
    const probeParam = url.searchParams.get('probe');
    const probeUrl = probeParam ? sanitizeProbeUrl(probeParam, url.hostname) : settings.probeUrl;

    const bucket = Math.floor(Date.now() / ROTATE_BUCKET_MS);
    const effectiveSeed = forceRefresh ? `${Date.now()}-${randInt(1, 999999)}` : (settings.autoRotate ? `e${settings.seedEpoch}:b${bucket}` : `e${settings.seedEpoch}:locked`);

    let etag = null;
    if (!forceRefresh) {
        const etagInput = [
            APP_VERSION, effectiveSeed, wgReady ? wg.updatedAt || wg.deviceId : '', mqReady ? masque.updatedAt || masque.deviceId : '',
            pool.updatedAt || pool.ts, chainMode ? '1' : '0', preferredCcs.join(','), strictCc ? '1' : '0',
            gateCount, protoFilter, awgMode, rulesMode, adBlock ? '1' : '0', enableIpv6 ? '1' : '0',
            countryGroups ? '1' : '0', probeUrl, settings.wgCount, settings.masqueCount, bans.join(','),
        ].join('|');
        const hashBuf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(etagInput));
        etag = `"wgate-${bytesToHex(new Uint8Array(hashBuf).slice(0, 12))}"`;
    }

    const subHeaders = {
        'content-type': 'text/yaml; charset=utf-8',
        'cache-control': forceRefresh ? 'no-store' : 'private, no-cache, must-revalidate',
        'profile-title': APP_NAME, 'profile-update-interval': '3',
        'content-disposition': `attachment; filename="${APP_NAME}.yaml"`,
        ...(etag ? { etag } : {}), ...SEC_HEADERS,
    };

    if (etag && etagMatches(request.headers.get('If-None-Match'), etag)) return new Response(null, { status: 304, headers: subHeaders });
    if (request.method === 'HEAD') return new Response(null, { status: 200, headers: subHeaders });

    const rng = forceRefresh ? null : mulberry32(fnv1a32(effectiveSeed));
    const warpNodes = [];
    if (wgReady) {
        const wgSlots = pickStratifiedWgSlots(WG_CIDRS, WG_PORTS_PRIORITY, WG_PORTS_SECONDARY, settings.wgCount, rng);
        for (const ep of wgSlots) {
            const awgOpt = awgMode === 'off' ? null : computeAwgParams(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(`${wg.privateKey}|${ep.host}:${ep.port}|${awgMode}`))), awgMode);
            warpNodes.push({
                proto: 'awg', name: `WARP-AWG-${ep.host.split('.').slice(-2).join('.')}-${ep.port}`,
                server: ep.host, port: ep.port, privateKey: wg.privateKey, peerPublicKey: wg.peerPublicKey,
                ipv4: wg.ipv4, ipv6: wg.ipv6, reserved: Array.isArray(wg.reserved) && wg.reserved.length === 3 ? wg.reserved : [0, 0, 0], awgOpt,
            });
        }
    }
    if (mqReady && settings.masqueCount > 0) {
        const mqPriv = ensureSec1P256(masque.privateKey), mqPub = normalizePemKey(masque.peerPublicKey);
        for (const net of ['h3', 'h2']) {
            const mqSlots = pickStratifiedMasqueSlots(MASQUE_IPS, MASQUE_PORTS_PRIORITY, MASQUE_PORTS_SECONDARY, settings.masqueCount, rng);
            for (const ep of mqSlots) {
                warpNodes.push({
                    proto: net, name: `WARP-${net === 'h2' ? 'H2' : 'QUIC'}-${ep.host.split('.').slice(-2).join('.')}-${ep.port}`,
                    server: ep.host, port: ep.port, privateKey: mqPriv, peerPublicKey: mqPub,
                    ipv4: masque.ipv4, ipv6: masque.ipv6, sni: MASQUE_SNIS[randInt(0, MASQUE_SNIS.length - 1, rng)], network: net,
                });
            }
        }
    }

    const banSet = new Set(bans);
    let sourceNodes = pool.nodes.filter((n) => !isNodeBanned(n, banSet));
    if (!sourceNodes.length) sourceNodes = pool.nodes;
    if (strictCc) {
        const ccSet = new Set(preferredCcs), narrowed = sourceNodes.filter((n) => ccSet.has(n.cc));
        if (narrowed.length) sourceNodes = narrowed;
    }
    const gateNodes = selectBalancedNodes(sourceNodes, preferredCcs, gateCount, protoFilter);
    if (!gateNodes.length) return textResp('No OpenVPN nodes matched current filter.', 400);

    ctx.waitUntil(recordAuditThrottled(env, request, url));
    return new Response(renderMihomoYaml(warpNodes, gateNodes, pool.blobs || {}, probeUrl, rulesMode, enableIpv6, adBlock, countryGroups, chainMode), { headers: subHeaders });
}

async function recordAuditThrottled(env, request, url) {
    try {
        const prev = await env.KV.get(KV_KEYS.AUDIT, 'json'); const now = Date.now();
        if (prev?.ts && now - prev.ts < AUDIT_THROTTLE_MS) return;
        const rawIp = request.headers.get('CF-Connecting-IP') || 'unknown';
        const ipMasked = rawIp.includes('.') ? rawIp.split('.').slice(0, 3).join('.') + '.*' : rawIp.split(':').slice(0, 3).join(':') + ':*';
        await env.KV.put(KV_KEYS.AUDIT, JSON.stringify({ ts: now, time: new Date(now).toISOString(), ip: ipMasked, ua: String(request.headers.get('User-Agent') || '').slice(0, 80), query: url.search.replace(/token=[^&]+/, 'token=***') }));
    } catch (e) { console.error('[WarpGate audit]', e?.message || e); }
}

function renderMihomoYaml(warpNodes, gateNodes, blobs, probeUrl, rulesMode, enableIpv6, adBlock, countryGroups, chainMode) {
    const usedNames = new Set();
    const uniq = (raw) => {
        const base = String(raw || 'node').trim() || 'node';
        if (!usedNames.has(base)) { usedNames.add(base); return base; }
        let i = 2; while (usedNames.has(`${base}-${i}`)) i++;
        const next = `${base}-${i}`; usedNames.add(next); return next;
    };

    const proxyLines = [];
    const warpNames = [];
    const hasWarp = warpNodes.length > 0;

    // 1. 载体层：WARP 节点（AWG + MASQUE）
    for (const n of warpNodes) {
        n.name = uniq(n.name);
        warpNames.push(n.name);
        if (n.proto === 'awg') {
            proxyLines.push(
                `  - name: ${yq(n.name)}`, `    type: wireguard`, `    server: ${yq(n.server)}`, `    port: ${n.port}`,
                `    ip: ${yq(n.ipv4)}`, `    ipv6: ${yq(n.ipv6)}`, `    public-key: ${yq(n.peerPublicKey)}`,
                `    private-key: ${yq(n.privateKey)}`, `    reserved: [${n.reserved.join(', ')}]`,
                `    allowed-ips: ['0.0.0.0/0', '::/0']`, `    udp: true`, `    mtu: 1280`, `    persistent-keepalive: 25`,
                `    ip-stack:`, `      mode: auto`, `      congestion-controller: bbr`,
                `    remote-dns-resolve: true`, `    dns: [1.1.1.1, 8.8.8.8]`,
            );
            if (n.awgOpt) {
                proxyLines.push(
                    `    amnezia-wg-option:`, `      jc: ${n.awgOpt.jc}`, `      jmin: ${n.awgOpt.jmin}`, `      jmax: ${n.awgOpt.jmax}`,
                    `      s1: 0`, `      s2: 0`, `      h1: 1`, `      h2: 2`, `      h3: 3`, `      h4: 4`,
                );
            }
        } else {
            proxyLines.push(
                `  - name: ${yq(n.name)}`, `    type: masque`, `    server: ${yq(n.server)}`, `    port: ${n.port}`,
                `    private-key: ${yq(n.privateKey)}`, `    public-key: ${yq(n.peerPublicKey)}`,
                `    ip: ${yq(`${n.ipv4}/32`)}`, `    ipv6: ${yq(`${n.ipv6}/128`)}`, `    mtu: 1280`, `    udp: true`,
                `    sni: ${yq(n.sni)}`, `    network: ${n.network === 'h3' ? 'quic' : n.network}`, `    handshake-timeout: 10`,
                `    ip-stack:`, `      mode: auto`, `      congestion-controller: bbr`,
                ...(n.network === 'h3' ? [`    congestion-controller: bbr`, `    bbr-profile: standard`] : []),
                `    remote-dns-resolve: true`, `    dns: [1.1.1.1, 8.8.8.8]`,
            );
        }
    }

    // 2. 落地层：VPN Gate OpenVPN（两跳模式挂载 dialer-proxy: "🛟 WARP载体"）
    const ccCounter = {}, byCc = {}, gateNames = [];
    for (const n of gateNodes) {
        ccCounter[n.cc] = (ccCounter[n.cc] || 0) + 1;
        const name = uniq(`${ccFlag(n.cc)} ${n.cc}-${ccCounter[n.cc]}-${n.proto.toUpperCase()}-${Math.round(n.speedMbps)}M`);
        gateNames.push(name);
        if (!byCc[n.cc]) byCc[n.cc] = [];
        byCc[n.cc].push(name);

        proxyLines.push(
            `  - name: ${yq(name)}`, `    type: openvpn`, `    server: ${yq(n.server)}`, `    port: ${n.port}`, `    proto: ${n.proto}`,
            ...yamlPem('ca', blobs[n.caRef]), ...yamlPem('cert', blobs[n.certRef]), ...yamlPem('key', blobs[n.keyRef]),
        );
        if (n.tcRef && blobs[n.tcRef]) proxyLines.push(...yamlPem('tls-crypt', blobs[n.tcRef]));
        else if (n.tcv2Ref && blobs[n.tcv2Ref]) proxyLines.push(...yamlPem('tls-crypt-v2', blobs[n.tcv2Ref]));
        else if (n.taRef && blobs[n.taRef]) {
            proxyLines.push(...yamlPem('tls-auth', blobs[n.taRef]));
            if (n.keyDirection === '0' || n.keyDirection === '1') proxyLines.push(`    key-direction: ${yq(n.keyDirection)}`);
        }
        if (n.cipher) proxyLines.push(`    cipher: ${yq(n.cipher)}`);
        if (Array.isArray(n.dataCiphers) && n.dataCiphers.length) proxyLines.push(`    data-ciphers: [${n.dataCiphers.map(yq).join(', ')}]`);
        if (n.dataCiphersFallback) proxyLines.push(`    data-ciphers-fallback: ${yq(n.dataCiphersFallback)}`);
        if (n.auth) proxyLines.push(`    auth: ${yq(n.auth)}`);
        if (n.compLzo) proxyLines.push(`    comp-lzo: ${yq(n.compLzo)}`);
        proxyLines.push(
            `    handshake-timeout: 10`, `    ping: 15`, `    ping-restart: 60`, `    udp: true`,
            ...(chainMode && hasWarp ? [`    dialer-proxy: "🛟 WARP载体"`] : []),
            `    ip-stack:`, `      mode: auto`, `      congestion-controller: bbr`,
            `    remote-dns-resolve: true`, `    dns: [1.1.1.1, 8.8.8.8]`,
        );
    }

    const useCnRules = rulesMode !== 'minimal', useAdBlock = useCnRules && adBlock;
    const ccGroupNames = [], ccGroupYaml = [];
    if (countryGroups) {
        for (const cc of Object.keys(byCc)) {
            if (byCc[cc].length < 2) continue;
            const gName = `${ccFlag(cc)} ${cc} 自动`;
            ccGroupNames.push(gName);
            ccGroupYaml.push(
                `  - name: ${yq(gName)}`, `    type: url-test`, `    url: ${yq(probeUrl)}`, `    expected-status: 204`,
                `    interval: 240`, `    timeout: 10000`, `    max-failed-times: 2`, `    tolerance: 100`, `    lazy: true`,
                `    proxies:`, ...byCc[cc].map((x) => `      - ${yq(x)}`),
            );
        }
    }

    const groups = [
        `  - name: "🚀 节点选择"`, `    type: select`, `    proxies:`,
        ...['⚡ 全部落地自动', ...ccGroupNames, ...(hasWarp ? ['🛟 仅用WARP高速直出'] : []), '🛟 落地故障转移', ...gateNames].map((x) => `      - ${yq(x)}`),
        `  - name: "⚡ 全部落地自动"`, `    type: url-test`, `    url: ${yq(probeUrl)}`, `    expected-status: 204`,
        `    interval: 240`, `    timeout: 10000`, `    max-failed-times: 2`, `    tolerance: 100`, `    lazy: true`,
        `    proxies:`, ...gateNames.map((x) => `      - ${yq(x)}`),
        ...ccGroupYaml,
        `  - name: "🛟 落地故障转移"`, `    type: fallback`, `    url: ${yq(probeUrl)}`, `    expected-status: 204`,
        `    interval: 120`, `    timeout: 10000`, `    max-failed-times: 2`, `    lazy: true`,
        `    proxies:`, ...gateNames.map((x) => `      - ${yq(x)}`),
    ];

    if (hasWarp) {
        groups.push(
            `  - name: "🛟 WARP载体"`, `    type: url-test`, `    url: ${yq(probeUrl)}`, `    expected-status: 204`,
            `    interval: 240`, `    timeout: 3500`, `    max-failed-times: 3`, `    tolerance: 80`, `    lazy: false`,
            `    proxies:`, ...warpNames.map((x) => `      - ${yq(x)}`),
            `  - name: "🛟 仅用WARP高速直出"`, `    type: select`, `    proxies:`,
            `      - "🛟 WARP载体"`, ...warpNames.map((x) => `      - ${yq(x)}`),
        );
    }
    if (useAdBlock) groups.push(`  - name: "🛡️ 广告拦截"`, `    type: select`, `    proxies:`, `      - REJECT`, `      - DIRECT`);

    const rules = buildRuleSet(rulesMode, useAdBlock).map((line) => `  - ${line}`);
    const dnsPolicy = useCnRules ? [`  nameserver-policy:`, `    "geosite:private,cn":`, `      - https://223.5.5.5/dns-query`, `      - https://doh.pub/dns-query`] : [];

    return [
        `mixed-port: 7890`, `allow-lan: false`, `mode: rule`, `log-level: warning`, `ipv6: ${enableIpv6}`,
        `unified-delay: true`, `tcp-concurrent: true`, `keep-alive-idle: 600`, `keep-alive-interval: 30`, `find-process-mode: strict`,
        `profile:`, `  store-selected: true`, `  store-fake-ip: true`,
        `sniffer:`, `  enable: true`, `  parse-pure-ip: true`, `  override-destination: true`,
        `  sniff:`, `    HTTP:`, `      ports: [80, 8080-8880]`, `      override-destination: true`,
        `    TLS:`, `      ports: [443, 8443]`, `    QUIC:`, `      ports: [443, 8443]`,
        `  skip-domain:`, `    - "Mijia Cloud"`, `    - "+.push.apple.com"`,
        `  skip-dst-address:`, `    - 127.0.0.0/8`, `    - 10.0.0.0/8`, `    - 172.16.0.0/12`, `    - 192.168.0.0/16`, `    - 100.64.0.0/10`, `    - fc00::/7`, `    - fe80::/10`,
        `dns:`, `  enable: true`, `  ipv6: ${enableIpv6}`, `  cache-algorithm: arc`, `  enhanced-mode: fake-ip`,
        `  fake-ip-range: 198.18.0.1/16`,
        `  fake-ip-filter:`, `    - "*.lan"`, `    - "+.local"`, `    - "localhost.ptlogin2.qq.com"`,
        `    - "+.home.arpa"`, `    - "+.push.apple.com"`, `    - "+.stun.*.*"`,
        `    - "+.msftconnecttest.com"`, `    - "+.msftncsi.com"`, `    - "time.*.com"`, `    - "ntp.*.com"`, `    - "+.ntp.org"`, `    - "+.pool.ntp.org"`,
        ...(useCnRules ? [`    - "geosite:private"`] : []),
        `  respect-rules: true`,
        `  default-nameserver:`, `    - 223.5.5.5`, `    - 119.29.29.29`,
        `  proxy-server-nameserver:`, `    - https://223.5.5.5/dns-query`, `    - https://doh.pub/dns-query`,
        `  direct-nameserver:`, `    - https://223.5.5.5/dns-query`, `    - https://doh.pub/dns-query`,
        `  nameserver:`, `    - https://1.1.1.1/dns-query`, `    - https://8.8.8.8/dns-query`,
        ...dnsPolicy,
        `proxies:`, ...proxyLines, `proxy-groups:`, ...groups, `rules:`, ...rules, ``,
    ].join('\n');
}

/* ========================= 通用工具 ========================= */

function yq(s) { return JSON.stringify(String(s ?? '')); }
function escHtml(s) { return String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])); }
function clampInt(v, min, max, fallback) { const n = parseInt(v, 10); return Number.isFinite(n) ? Math.max(min, Math.min(max, n)) : fallback; }
function bytesToB64(bytes) { let bin = ''; for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]); return btoa(bin); }
function b64ToBytes(b64) { const bin = atob(b64); const out = new Uint8Array(bin.length); for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i); return out; }
async function safeJson(req) {
    try {
        const cl = parseInt(req.headers.get('content-length') || '0', 10); if (cl > MAX_JSON_BYTES) return null;
        const text = await req.text(); if (new TextEncoder().encode(text).byteLength > MAX_JSON_BYTES) return null;
        return JSON.parse(text);
    } catch { return null; }
}
function textResp(body, status = 200) { return new Response(body, { status, headers: { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store', ...SEC_HEADERS } }); }
function jsonResp(obj, status = 200, extraHeaders = {}) { return new Response(JSON.stringify(obj), { status, headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...SEC_HEADERS, ...extraHeaders } }); }

/* ============================================================================
 *  前台公开页面：WarpGate · 星际跃迁门（16 函数共享 · 两跳跃迁玩法）
 * ============================================================================ */

function buildGameHtml(publicSeed, isCustomAdminPath, publicStats) {
    const sharedEngineSrc = [
        fnv1a32.toString(), mulberry32.toString(), randInt.toString(), shuffle.toString(), bytesToHex.toString(),
        pickStratifiedWgSlots.toString(), pickStratifiedMasqueSlots.toString(), computeAwgParams.toString(),
        scoreNode.toString(), selectBalancedNodes.toString(), parseCsvLine.toString(), extractTagBlock.toString(),
        parseOvpn.toString(), internBlob.toString(),
    ].join('\n');

    const publicCfgJson = JSON.stringify({
        seed: publicSeed, version: APP_VERSION, stats: publicStats || null,
        wgCidrs: WG_CIDRS, wgPrio: WG_PORTS_PRIORITY, wgSec: WG_PORTS_SECONDARY,
        mqIps: MASQUE_IPS, mqPrio: MASQUE_PORTS_PRIORITY, mqSec: MASQUE_PORTS_SECONDARY,
    });

    const defaultHintScript = isCustomAdminPath ? '' : `
(function(){
  var clicks = 0, clickT = null;
  $('verDot').addEventListener('click', function(){
    clicks += 1; clearTimeout(clickT); clickT = setTimeout(function(){ clicks = 0; }, 900);
    if (clicks >= 3) window.location.href = '/admin';
  });
  document.addEventListener('keydown', function(e){
    if ((e.ctrlKey || e.metaKey) && e.shiftKey && e.key.toLowerCase() === 'l') { e.preventDefault(); window.location.href = '/admin'; }
  });
})();`;

    return `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1,user-scalable=no">
<title>WarpGate · 星际跃迁门</title>
<style>
  :root{--bg:#060914;--panel:#0e1629;--line:rgba(148,163,184,0.18);--text:#f1f5f9;--muted:#94a3b8;--dim:#64748b;--cyan:#38bdf8;--teal:#2dd4bf;--indigo:#818cf8;--amber:#f59e0b;--rose:#f43f5e;--green:#22c55e}
  *{box-sizing:border-box;-webkit-tap-highlight-color:transparent}
  html,body{margin:0;min-height:100%;font-family:system-ui,-apple-system,"Segoe UI",Roboto,"PingFang SC",sans-serif;color:var(--text);background:radial-gradient(960px 520px at 14% -12%,rgba(56,189,248,0.16),transparent 60%),radial-gradient(820px 460px at 88% 0%,rgba(45,212,191,0.14),transparent 55%),var(--bg)}
  .wrap{max-width:1000px;margin:0 auto;padding:18px 14px 36px}
  .top{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:10px;flex-wrap:wrap}
  .brand{display:flex;align-items:center;gap:12px}
  .logo{width:40px;height:40px;border-radius:12px;display:flex;align-items:center;justify-content:center;background:linear-gradient(135deg,var(--cyan),var(--teal));color:#04151c;box-shadow:0 8px 24px rgba(56,189,248,0.3)}
  h1{font-size:20px;margin:0;letter-spacing:-0.02em} .sub{font-size:12px;color:var(--muted)}
  .pill{font-family:ui-monospace,monospace;font-size:11px;padding:4px 10px;border-radius:999px;background:rgba(14,22,41,0.88);border:1px solid var(--line);color:var(--muted)}
  .pill strong{color:var(--cyan)}
  .live-bar{font-family:ui-monospace,monospace;font-size:11px;padding:7px 12px;border-radius:10px;margin-bottom:12px;background:rgba(56,189,248,0.08);border:1px solid rgba(56,189,248,0.24);color:#bae6fd}
  .panel{background:linear-gradient(180deg,rgba(20,30,54,0.78),rgba(14,22,41,0.94));border:1px solid var(--line);border-radius:16px;padding:16px;box-shadow:0 16px 40px rgba(0,0,0,0.34)}
  .bar-row{display:flex;gap:8px;margin-bottom:12px;flex-wrap:wrap}
  .seg{display:flex;gap:6px;flex:1;min-width:210px} .seg.narrow{flex:0 0 auto;min-width:auto}
  .mode-btn{flex:1;padding:8px 10px;font-size:12px;font-weight:700;border-radius:10px;background:rgba(6,9,20,0.72);color:var(--muted);border:1px solid var(--line);cursor:pointer;white-space:nowrap}
  .mode-btn.active{background:rgba(56,189,248,0.18);color:#e0f2fe;border-color:rgba(56,189,248,0.55)}
  .mode-btn.hard.active{background:rgba(245,158,11,0.2);color:#fde68a;border-color:rgba(245,158,11,0.55)}
  .hud{display:grid;grid-template-columns:repeat(5,1fr);gap:8px;margin-bottom:12px}
  .kpi{background:rgba(6,9,20,0.62);border:1px solid var(--line);border-radius:10px;padding:8px 6px;text-align:center}
  .kpi .k{font-size:10px;color:var(--dim)} .kpi .v{font-family:ui-monospace,monospace;font-size:16px;font-weight:800;margin-top:1px}
  .map-box{position:relative;border-radius:14px;overflow:hidden;border:1px solid var(--line);background:#070c1a;margin-bottom:12px}
  canvas{display:block;width:100%;height:256px}
  .mission{position:absolute;top:12px;left:50%;transform:translateX(-50%);padding:6px 16px;border-radius:999px;font-size:14px;font-weight:800;background:rgba(6,9,20,0.9);border:1.5px solid var(--cyan);color:#f0f9ff;white-space:nowrap;box-shadow:0 8px 24px rgba(0,0,0,0.4)}
  .mission.hop1{border-color:var(--indigo);color:#e0e7ff} .mission.audit{border-color:var(--amber);color:#fef3c7}
  .timer-bar{position:absolute;bottom:0;left:0;height:4px;width:100%;background:linear-gradient(90deg,var(--cyan),var(--teal));transition:width .06s linear}
  .overlay{position:absolute;inset:0;display:flex;flex-direction:column;align-items:center;justify-content:center;padding:22px;text-align:center;background:rgba(6,9,20,0.86);backdrop-filter:blur(5px)}
  .overlay h2{margin:0 0 8px;font-size:23px;background:linear-gradient(90deg,var(--cyan),var(--teal));-webkit-background-clip:text;background-clip:text;color:transparent}
  .overlay p{margin:0 0 14px;font-size:13px;color:var(--muted);max-width:460px;line-height:1.65}
  .ov-stats{font-family:ui-monospace,monospace;font-size:12px;color:#cbd5e1;background:rgba(14,22,41,0.88);border:1px solid var(--line);border-radius:10px;padding:10px 14px;margin-bottom:14px;white-space:pre-line;line-height:1.65}
  .cards{display:grid;grid-template-columns:repeat(3,1fr);gap:10px}
  .gate-card{background:rgba(6,9,20,0.72);border:1.5px solid var(--line);border-radius:14px;padding:13px 12px;text-align:left;cursor:pointer;color:var(--text);transition:transform .08s,border-color .15s,background .15s}
  .gate-card:hover:not(:disabled){border-color:var(--cyan);background:rgba(56,189,248,0.1);transform:translateY(-2px)}
  .gate-card:disabled{opacity:0.45;cursor:not-allowed}
  .gate-card.ok{border-color:var(--green)!important;background:rgba(34,197,94,0.16)!important}
  .gate-card.bad{border-color:var(--rose)!important;background:rgba(244,63,94,0.16)!important}
  .gc-top{display:flex;align-items:center;justify-content:space-between;margin-bottom:6px;font-size:15px;font-weight:800;gap:6px}
  .gc-proto{font-family:ui-monospace,monospace;font-size:10px;padding:2px 6px;border-radius:6px;background:rgba(56,189,248,0.14);color:var(--cyan);white-space:nowrap}
  .gc-metrics{font-family:ui-monospace,monospace;font-size:11.5px;color:var(--muted);line-height:1.65;white-space:pre-line;word-break:break-all}
  .btn-start{background:linear-gradient(135deg,var(--cyan),var(--teal));color:#04151c;border:0;border-radius:12px;padding:11px 28px;font-size:14px;font-weight:800;cursor:pointer}
  .btn-icon{background:rgba(14,22,41,0.88);color:var(--text);border:1px solid var(--line);padding:5px 10px;border-radius:999px;font-size:12px;cursor:pointer}
  .feed{font-family:ui-monospace,monospace;font-size:12px;margin-top:10px;padding:9px 12px;border-radius:10px;background:rgba(6,9,20,0.58);border:1px solid var(--line);color:var(--muted);min-height:36px}
  .engine-bar{font-family:ui-monospace,monospace;font-size:10.5px;margin-top:8px;padding:6px 10px;border-radius:8px;background:rgba(6,9,20,0.46);border:1px dashed var(--line);color:var(--dim)}
  .footer{margin-top:14px;text-align:center;font-size:11px;color:var(--dim);user-select:none}
  .hide{display:none!important}
  @media (max-width:720px){.cards{grid-template-columns:1fr}.hud{grid-template-columns:repeat(3,1fr)}canvas{height:210px}}
</style>
</head>
<body>
<div class="wrap">
  <header class="top">
    <div class="brand">
      <div class="logo"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M5 12h14"/><path d="m12 5 7 7-7 7"/></svg></div>
      <div>
        <h1>WarpGate · 星际跃迁门</h1>
        <div class="sub">两跳接力：第1跳星门入口 → 第2跳全球落地 → 包裹安检</div>
      </div>
    </div>
    <div style="display:flex;gap:8px;align-items:center">
      <span class="pill">SEED <strong id="seedLabel">-</strong></span>
      <button id="btnSound" class="btn-icon" onclick="toggleSound()">🔊 音效开</button>
    </div>
  </header>

  <div id="liveBanner" class="live-bar">正在同步实时脱敏跃迁世界...</div>

  <section class="panel">
    <div class="bar-row">
      <div class="seg">
        <button id="mEndless" class="mode-btn active" onclick="setMode('endless')">🚀 两跳跃迁 (4心)</button>
        <button id="mRush" class="mode-btn" onclick="setMode('rush')">⏱️ 60秒极速</button>
      </div>
      <div class="seg narrow">
        <button id="diffEasy" class="mode-btn active" onclick="setDiff('easy')">🐣 轻松提示</button>
        <button id="diffHard" class="mode-btn hard" onclick="setDiff('hard')">🧠 硬核 ×1.5</button>
      </div>
    </div>

    <div class="hud">
      <div class="kpi"><div class="k">得分</div><div class="v" id="hScore" style="color:var(--cyan)">0</div></div>
      <div class="kpi"><div class="k">最高</div><div class="v" id="hBest">0</div></div>
      <div class="kpi"><div class="k">连击</div><div class="v" id="hCombo" style="color:var(--green)">0</div></div>
      <div class="kpi"><div class="k">去重省流</div><div class="v" id="hDedup" style="color:var(--teal)">0%</div></div>
      <div class="kpi"><div class="k" id="kLife">生命</div><div class="v" id="hLife" style="color:var(--rose)">♥♥♥♥</div></div>
    </div>

    <div class="map-box">
      <canvas id="cv" width="940" height="256"></canvas>
      <div id="mission" class="mission hide">准备跃迁</div>
      <div id="timerBar" class="timer-bar"></div>
      <div id="overlay" class="overlay">
        <h2 id="ovTitle">开启两跳星际跃迁</h2>
        <p id="ovDesc">看清顶部任务提示，点击或按 <strong>1 / 2 / 3</strong> 完成接力：<br>① <strong>第 1 跳</strong>（选最稳优先入口 / 最强护盾）<br>② <strong>第 2 跳</strong>（按实时国家统计选最快/最低延迟落地站）<br>③ <strong>安检关</strong>（<code>parseOvpn()</code> 揪出唯一残缺包裹）</p>
        <div id="ovStats" class="ov-stats hide"></div>
        <button id="ovBtn" class="btn-start" onclick="startGame()">启动跃迁门</button>
      </div>
    </div>

    <div class="cards">
      <button id="c0" class="gate-card" onclick="pick(0)" disabled></button>
      <button id="c1" class="gate-card" onclick="pick(1)" disabled></button>
      <button id="c2" class="gate-card" onclick="pick(2)" disabled></button>
    </div>

    <div id="feed" class="feed">点击卡片或按键盘 1 / 2 / 3（A / S / D）完成两跳接力</div>
    <div id="engineTag" class="engine-bar">已挂载 14 个共享纯函数：pickStratified* · computeAwgParams · scoreNode · selectBalancedNodes · parseOvpn · internBlob</div>
  </section>

  <div class="footer">WarpGate <span id="verDot">v${APP_VERSION}</span> · Zero External Assets · Dual-Hop Unified Engine</div>
</div>

<script>
${sharedEngineSrc}

var NL = String.fromCharCode(10);
var PUB = ${publicCfgJson};
var $ = function(id){ return document.getElementById(id); };
var cv = $('cv'), ctx = cv.getContext('2d');

var HUB_META = {
  JP: { flag: '🇯🇵', city: '东京', x: 0.78, y: 0.36 }, KR: { flag: '🇰🇷', city: '首尔', x: 0.73, y: 0.38 },
  SG: { flag: '🇸🇬', city: '新加坡', x: 0.68, y: 0.62 }, TW: { flag: '🇹🇼', city: '台北', x: 0.74, y: 0.49 },
  HK: { flag: '🇭🇰', city: '香港', x: 0.71, y: 0.51 }, US: { flag: '🇺🇸', city: '美国', x: 0.20, y: 0.38 },
  CA: { flag: '🇨🇦', city: '加拿大', x: 0.29, y: 0.26 }, GB: { flag: '🇬🇧', city: '英国', x: 0.47, y: 0.26 },
  DE: { flag: '🇩🇪', city: '德国', x: 0.53, y: 0.30 }, NL: { flag: '🇳🇱', city: '荷兰', x: 0.49, y: 0.25 },
  FR: { flag: '🇫🇷', city: '法国', x: 0.48, y: 0.33 }, AU: { flag: '🇦🇺', city: '澳洲', x: 0.80, y: 0.76 }
};
var SAMPLE_CA = ['-----BEGIN CERTIFICATE-----', 'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A', '-----END CERTIFICATE-----'].join(NL);
var SAMPLE_CT = ['-----BEGIN CERTIFICATE-----', 'CERT-SHARED-RELAY-NODE-BLOCK', '-----END CERTIFICATE-----'].join(NL);
var SAMPLE_KY = ['-----BEGIN PRIVATE KEY-----', 'KEY-SHARED-RELAY-NODE-BLOCK', '-----END PRIVATE KEY-----'].join(NL);

function fallbackCoords(cc){ var h = fnv1a32('hub-' + cc); return { x: 0.14 + (h % 72) / 100, y: 0.2 + ((h >>> 8) % 58) / 100 }; }
function buildLiveHubs(){
  var st = PUB.stats, out = [];
  if (st && st.countries) {
    Object.keys(st.countries).forEach(function(cc){
      var pos = HUB_META[cc] || fallbackCoords(cc), m = HUB_META[cc] || { flag: '🌐', city: cc, x: pos.x, y: pos.y }, b = st.countries[cc];
      out.push({ cc: cc, flag: m.flag, city: m.city, x: m.x, y: m.y, avgMbps: b.avgMbps || 80, avgPing: b.avgPing || 120, avgUptimeH: b.avgUptimeH || 12, tcpAliveRate: b.tcpAliveRate });
    });
  }
  if (out.length < 4) {
    ['JP','KR','SG','US','GB','DE'].forEach(function(cc, i){
      if (out.some(function(h){ return h.cc === cc; })) return;
      var m = HUB_META[cc]; out.push({ cc: cc, flag: m.flag, city: m.city, x: m.x, y: m.y, avgMbps: 110 + i * 22, avgPing: 45 + i * 20, avgUptimeH: 24 + i * 18, tcpAliveRate: 0.85 });
    });
  }
  return out;
}
var HUBS = buildLiveHubs();

function renderLiveBanner(){
  var st = PUB.stats;
  if (st && st.poolCount > 0) {
    var tcpTxt = st.tcpProbed ? (' · TCP 存活 ' + st.tcpAlive + '/' + st.tcpProbed) : '';
    $('liveBanner').textContent = '🟢 实时两跳世界同步：' + st.poolCount + ' 落地 / ' + Object.keys(st.countries || {}).length + ' 国' + tcpTxt + ' · 证书去重省 ' + st.blobDedupPct + '% · 零敏感泄露';
  } else {
    $('liveBanner').textContent = '🟡 尚未生成后端落地快照，当前使用内置演示世界（刷新节点池后自动同步）';
  }
}

var store = { best: {}, sound: true, diff: 'easy' };
try {
  var sv = JSON.parse(localStorage.getItem('wg_arcade_v1') || '{}');
  if (sv && typeof sv === 'object') { store.best = sv.best || {}; if (typeof sv.sound === 'boolean') store.sound = sv.sound; if (sv.diff === 'hard' || sv.diff === 'easy') store.diff = sv.diff; }
} catch(e) {}
function saveStore(){ try { localStorage.setItem('wg_arcade_v1', JSON.stringify(store)); } catch(e) {} }

var audioCtx = null;
function beep(f, d, t, v, ef){
  if (!store.sound) return;
  if (!audioCtx) { var AC = window.AudioContext || window.webkitAudioContext; if (AC) audioCtx = new AC(); }
  if (!audioCtx) return;
  if (audioCtx.state === 'suspended') audioCtx.resume();
  var now = audioCtx.currentTime, o = audioCtx.createOscillator(), g = audioCtx.createGain();
  o.type = t || 'sine'; o.frequency.setValueAtTime(f, now);
  if (ef) o.frequency.exponentialRampToValueAtTime(ef, now + d);
  g.gain.setValueAtTime(v || 0.07, now); g.gain.exponentialRampToValueAtTime(0.001, now + d);
  o.connect(g); g.connect(audioCtx.destination); o.start(now); o.stop(now + d + 0.02);
}
function toggleSound(){ store.sound = !store.sound; saveStore(); $('btnSound').textContent = store.sound ? '🔊 音效开' : '🔇 已静音'; }

var G = {
  mode: 'endless', diff: store.diff, running: false, score: 0, combo: 0, maxCombo: 0, lives: 4, timeLeft: 60,
  rng: null, roundNo: 0, kindRound: 'hop2', options: [], answerIdx: 0, blobDict: {}, totalRefs: 0,
  roundLimit: 6800, roundLeft: 6800, locked: false, okCount: 0, missCount: 0,
  lastHub: { x: 0.65, y: 0.44 }, arc: null, parts: [], lastTs: 0, raf: 0
};
function bestKey(){ return G.mode + '_' + G.diff; }
function setMode(m){ if(G.running)return; G.mode=m; $('mEndless').classList.toggle('active',m==='endless'); $('mRush').classList.toggle('active',m==='rush'); $('kLife').textContent=m==='rush'?'倒计时':'生命'; updateHud(); }
function setDiff(d){ if(G.running)return; G.diff=d; store.diff=d; saveStore(); $('diffEasy').classList.toggle('active',d==='easy'); $('diffHard').classList.toggle('active',d==='hard'); updateHud(); }
function updateHud(){
  $('hScore').textContent = String(G.score); $('hBest').textContent = String(store.best[bestKey()] || 0); $('hCombo').textContent = String(G.combo);
  var sc = Object.keys(G.blobDict).length;
  $('hDedup').textContent = (G.totalRefs > 0 ? Math.max(0, Math.round((1 - sc / G.totalRefs) * 100)) : 0) + '%';
  $('hLife').textContent = G.mode === 'rush' ? (Math.max(0, Math.ceil(G.timeLeft)) + 's') : (G.lives > 0 ? Array(G.lives + 1).join('♥') : '0');
}

function makeHop1Round(){
  G.kindRound = 'hop1';
  var wg = pickStratifiedWgSlots(PUB.wgCidrs, PUB.wgPrio, PUB.wgSec, 2, G.rng);
  var mq = pickStratifiedMasqueSlots(PUB.mqIps, PUB.mqPrio, PUB.mqSec, 2, G.rng);
  var all = wg.concat(mq);
  var prioList = all.filter(function(x){ return x.tier === 'priority'; });
  var secList = all.filter(function(x){ return x.tier !== 'priority'; });
  var win = prioList[0] || all[0], los1 = secList[0] || all[1], los2 = secList[1] || all[2];
  var raw = shuffle([win, los1, los2], G.rng);
  var bestIdx = 0;
  for (var i = 0; i < 3; i++) {
    var h = fnv1a32(raw[i].host + ':' + raw[i].port);
    var awg = computeAwgParams([h & 255, (h >>> 8) & 255, (h >>> 16) & 255], raw[i].tier === 'priority' ? 'strong' : 'balanced');
    raw[i].jc = awg ? awg.jc : 4;
    if (raw[i] === win) bestIdx = i;
  }
  G.options = raw; G.answerIdx = bestIdx;
  $('mission').textContent = '🛸 第1跳：选「PRIORITY 优先入口」起跳！';
  $('mission').className = 'mission hop1';
  for (var c = 0; c < 3; c++) {
    var o = raw[c], el = $('c' + c); el.className = 'gate-card'; el.disabled = false; el.textContent = '';
    var top = document.createElement('div'); top.className = 'gc-top';
    var nm = document.createElement('span'); nm.textContent = '[' + (c + 1) + '] ' + (o.tier === 'priority' && G.diff === 'easy' ? '⚡ ' : '') + o.proto + ' :' + o.port;
    var pr = document.createElement('span'); pr.className = 'gc-proto'; pr.textContent = o.tier === 'priority' ? 'PRIORITY' : 'BACKUP';
    top.appendChild(nm); top.appendChild(pr);
    var met = document.createElement('div'); met.className = 'gc-metrics';
    met.textContent = '入口: ' + o.host.split('.').slice(-2).join('.') + ':' + o.port + NL + '护盾 jc=' + o.jc + (G.diff === 'easy' ? (o.tier === 'priority' ? ' · 推荐优先端口' : ' · 次级备选') : '');
    el.appendChild(top); el.appendChild(met);
  }
}

function makeFakeOvpn(valid, defectKind, rng){
  var p = valid ? (randInt(0, 1, rng) ? 443 : 1195) : (defectKind === 'port' ? 99999 : 443);
  var lines = ['remote relay-' + randInt(10, 99, rng) + '.example.net ' + p, 'proto ' + (randInt(0, 2, rng) === 0 ? 'udp' : 'tcp-client'), 'cipher AES-128-CBC', 'auth SHA1'];
  if (valid || defectKind !== 'noca') lines.push('<ca>', SAMPLE_CA, '</ca>');
  if (valid || defectKind !== 'nokey') lines.push('<cert>', SAMPLE_CT, '</cert>', '<key>', SAMPLE_KY, '</key>');
  return lines.join(NL);
}

function makeAuditRound(){
  G.kindRound = 'audit';
  var badIdx = randInt(0, 2, G.rng), defects = ['noca', 'port', 'nokey', 'html'], opts = [];
  for (var i = 0; i < 3; i++) {
    var isBad = (i === badIdx), dk = defects[randInt(0, defects.length - 1, G.rng)];
    var rawText = (isBad && dk === 'html') ? '<html>502 Bad Gateway</html>' : makeFakeOvpn(!isBad, dk, G.rng);
    var parsed = rawText.indexOf('<html') === 0 ? null : parseOvpn(rawText, '203.0.113.' + (10 + i));
    var reason = parsed ? '配置完整 · 兼容' : (dk === 'html' ? '假 CSV / 502 网页' : (dk === 'port' ? '端口 99999 越界' : (dk === 'noca' ? '缺少 <ca> 证书' : '缺少客户端私钥')));
    opts.push({ isBad: isBad, parsed: parsed, reason: reason, snippet: rawText.indexOf('<html') === 0 ? '<html>502 Bad Gateway</html>' : rawText.split(NL).slice(0, 3).join(NL), label: parsed ? (parsed.proto.toUpperCase() + ' :' + parsed.port + ' ' + parsed.cipher) : '异常包裹' });
  }
  G.options = opts; G.answerIdx = badIdx;
  $('mission').textContent = '🔍 安检关：揪出唯一的残缺包裹！';
  $('mission').className = 'mission audit';
  for (var c = 0; c < 3; c++) {
    var o = opts[c], el = $('c' + c); el.className = 'gate-card'; el.disabled = false; el.textContent = '';
    var top = document.createElement('div'); top.className = 'gc-top';
    var nm = document.createElement('span'); nm.textContent = '[' + (c + 1) + '] ' + (G.diff === 'easy' ? (o.isBad ? '⚠️ ' : '✅ ') : '📦 ') + '包裹 #' + (c + 1);
    var pr = document.createElement('span'); pr.className = 'gc-proto'; pr.textContent = 'parseOvpn()';
    top.appendChild(nm); top.appendChild(pr);
    var met = document.createElement('div'); met.className = 'gc-metrics';
    met.textContent = G.diff === 'easy' ? (o.reason + NL + o.label) : (o.snippet + (o.parsed ? (NL + 'ca=OK cert=OK key=OK') : (o.snippet.indexOf('<html') === 0 ? '' : (NL + (o.reason === '缺少 <ca> 证书' ? 'ca=MISSING' : (o.reason === '缺少客户端私钥' ? 'key=MISSING' : 'port=INVALID'))))));
    el.appendChild(top); el.appendChild(met);
  }
}

function makeHop2Round(){
  G.kindRound = 'hop2';
  var pool = HUBS.map(function(h){
    var jSpd = Math.max(8, Math.round(h.avgMbps * (0.75 + G.rng() * 0.55)));
    var jPing = Math.max(18, Math.round(h.avgPing * (0.75 + G.rng() * 0.55)));
    var upH = Math.max(1, Math.round(h.avgUptimeH * (0.6 + G.rng() * 0.9)));
    var tcpOk = h.tcpAliveRate === null ? null : (G.rng() < h.tcpAliveRate);
    var n = { cc: h.cc, flag: h.flag, city: h.city, x: h.x, y: h.y, proto: randInt(0, 3, G.rng) === 0 ? 'udp' : 'tcp', speedMbps: jSpd, pingMs: jPing, uptimeHours: upH, seenCount: randInt(1, 8, G.rng), sessions: randInt(8, 180, G.rng), score: randInt(180000, 1200000, G.rng), tcpOk: tcpOk, tcpRttMs: tcpOk ? jPing + randInt(10, 60, G.rng) : null };
    n.rank = scoreNode(n); return n;
  });
  G.options = shuffle(selectBalancedNodes(pool, ['JP','KR','SG','US','DE','GB'], 3, 'all'), G.rng);
  var types = ['ping', 'speed', 'uptime', 'cc', 'rank'], t = types[randInt(0, types.length - 1, G.rng)], bestIdx = 0;
  if (t === 'ping') { for (var i = 1; i < 3; i++) if (G.options[i].pingMs < G.options[bestIdx].pingMs) bestIdx = i; $('mission').textContent = '⚡ 第2跳：选延迟最低落地 (ms)'; }
  else if (t === 'speed') { for (var i = 1; i < 3; i++) if (G.options[i].speedMbps > G.options[bestIdx].speedMbps) bestIdx = i; $('mission').textContent = '🚀 第2跳：选带宽最高落地 (Mbps)'; }
  else if (t === 'uptime') { for (var i = 1; i < 3; i++) if (G.options[i].uptimeHours > G.options[bestIdx].uptimeHours) bestIdx = i; $('mission').textContent = '⏱️ 第2跳：选运行最久老站 (h)'; }
  else if (t === 'cc') { bestIdx = randInt(0, 2, G.rng); $('mission').textContent = '✈️ 第2跳：飞往 ' + G.options[bestIdx].flag + ' ' + G.options[bestIdx].city; }
  else { for (var i = 1; i < 3; i++) if (G.options[i].rank > G.options[bestIdx].rank) bestIdx = i; $('mission').textContent = '🏆 第2跳：选综合评分最高落地'; }
  G.answerIdx = bestIdx; $('mission').className = 'mission';
  for (var c = 0; c < 3; c++) {
    var o = G.options[c], el = $('c' + c); el.className = 'gate-card'; el.disabled = false; el.textContent = '';
    var top = document.createElement('div'); top.className = 'gc-top';
    var nm = document.createElement('span'); nm.textContent = '[' + (c + 1) + '] ' + o.flag + ' ' + o.city;
    var pr = document.createElement('span'); pr.className = 'gc-proto'; pr.textContent = o.proto.toUpperCase() + (o.tcpOk === true ? ' · TCP✓' : '');
    top.appendChild(nm); top.appendChild(pr);
    var met = document.createElement('div'); met.className = 'gc-metrics';
    met.textContent = '延迟 ' + o.pingMs + 'ms · 带宽 ' + o.speedMbps + 'M' + NL + '运行 ' + o.uptimeHours + 'h · 活 ' + o.seenCount + ' 轮' + (G.diff === 'easy' ? (' | 分=' + o.rank) : '');
    el.appendChild(top); el.appendChild(met);
  }
}

function makeRound(){
  G.roundNo += 1;
  if (G.roundNo % 4 === 0) makeAuditRound();
  else if (G.roundNo % 3 === 1) makeHop1Round();
  else makeHop2Round();
  G.roundLimit = Math.max(2800, (G.diff === 'easy' ? 7200 : 5200) - G.combo * 180);
  G.roundLeft = G.roundLimit; G.locked = false;
}

function startGame(){
  var h = fnv1a32(PUB.seed); G.rng = mulberry32(h);
  $('seedLabel').textContent = PUB.seed.slice(-6) + ' · ' + h.toString(16).slice(0, 6);
  G.running = true; G.score = 0; G.combo = 0; G.maxCombo = 0; G.lives = 4; G.timeLeft = 60;
  G.roundNo = 0; G.blobDict = {}; G.totalRefs = 0; G.okCount = 0; G.missCount = 0;
  G.lastHub = { x: 0.65, y: 0.44 }; G.arc = null; G.parts = [];
  $('overlay').classList.add('hide'); $('ovStats').classList.add('hide');
  updateHud(); makeRound(); beep(420, 0.09, 'sine', 0.06, 630);
  G.lastTs = performance.now(); cancelAnimationFrame(G.raf); G.raf = requestAnimationFrame(loop);
}

function pick(idx){
  if (!G.running || G.locked) return;
  G.locked = true;
  var chosen = G.options[idx], right = G.options[G.answerIdx];
  $('c' + G.answerIdx).classList.add('ok');
  if (idx === G.answerIdx) {
    internBlob(G.blobDict, 'ca', SAMPLE_CA); internBlob(G.blobDict, 'ct', SAMPLE_CT); internBlob(G.blobDict, 'ky', SAMPLE_KY);
    G.totalRefs += 3; G.okCount += 1; G.combo += 1; if (G.combo > G.maxCombo) G.maxCombo = G.combo;
    var mult = G.diff === 'hard' ? 1.5 : 1, pts = Math.round((10 + Math.min(24, G.combo * 2) + (G.kindRound === 'audit' ? 12 : 0)) * mult);
    G.score += pts; if (G.score > (store.best[bestKey()] || 0)) { store.best[bestKey()] = G.score; saveStore(); }
    if (G.kindRound === 'hop2') {
      G.arc = { from: { x: G.lastHub.x, y: G.lastHub.y }, to: { x: chosen.x, y: chosen.y }, life: 1, col: '#2dd4bf' };
      G.lastHub = { x: chosen.x, y: chosen.y }; burst(chosen.x * cv.width, chosen.y * cv.height, '#2dd4bf', 12);
    } else { burst(cv.width / 2, cv.height / 2, G.kindRound === 'audit' ? '#f59e0b' : '#818cf8', 14); }
    beep(380 + Math.min(460, G.combo * 26), 0.09, 'sine', 0.06, 520 + Math.min(460, G.combo * 26));
    $('feed').textContent = G.kindRound === 'audit' ? ('✓ 安检拦截 +' + pts + '：' + right.reason) : (G.kindRound === 'hop1' ? ('✓ 第1跳载体锁定 +' + pts + '：' + chosen.proto + ' :' + chosen.port) : ('✓ 第2跳落地 +' + pts + '：' + chosen.flag + ' ' + chosen.city + ' (' + chosen.rank + ')'));
    $('feed').style.color = 'var(--green)';
    $('engineTag').textContent = '刚刚调用：' + (G.kindRound === 'audit' ? 'parseOvpn()' : (G.kindRound === 'hop1' ? 'pickStratified() + computeAwgParams()' : 'scoreNode() + selectBalancedNodes()')) + ' + internBlob()';
    updateHud(); setTimeout(function(){ if (G.running) makeRound(); }, 280);
  } else {
    if (idx >= 0) $('c' + idx).classList.add('bad');
    G.combo = 0; G.missCount += 1; beep(200, 0.16, 'sawtooth', 0.06, 95);
    $('feed').textContent = '✗ ' + (idx < 0 ? '超时' : '选错') + '！正确答案：#' + (G.answerIdx + 1);
    $('feed').style.color = 'var(--rose)';
    if (G.mode === 'rush') { G.timeLeft = Math.max(0, G.timeLeft - 3); updateHud(); if (G.timeLeft <= 0) { endGame(); return; } }
    else { G.lives -= 1; updateHud(); if (G.lives <= 0) { endGame(); return; } }
    setTimeout(function(){ if (G.running) makeRound(); }, 650);
  }
}

function endGame(){
  G.running = false; cancelAnimationFrame(G.raf); $('mission').classList.add('hide');
  for (var c = 0; c < 3; c++) $('c' + c).disabled = true;
  var tot = G.okCount + G.missCount, acc = tot ? Math.round((G.okCount / tot) * 100) : 0;
  var savedPct = G.totalRefs > 0 ? Math.max(0, Math.round((1 - Object.keys(G.blobDict).length / G.totalRefs) * 100)) : 0;
  $('ovTitle').textContent = G.mode === 'rush' ? '极速结束！' : '跃迁结算';
  $('ovDesc').textContent = (G.diff === 'hard' ? '硬核 ×1.5' : '轻松提示') + ' · 本局与 WarpGate 14 个共享纯函数实时同步';
  $('ovStats').textContent = '得分: ' + G.score + '  |  最高: ' + (store.best[bestKey()] || 0) + NL + '命中: ' + G.okCount + '/' + tot + ' (' + acc + '%)  |  最高连击: ' + G.maxCombo + NL + 'internBlob() 证书去重省流: ' + savedPct + '%';
  $('ovStats').classList.remove('hide'); $('ovBtn').textContent = '再来一趟'; $('overlay').classList.remove('hide');
}
function burst(x, y, col, cnt){ for (var i = 0; i < cnt; i++) { var a = Math.random() * Math.PI * 2, s = 35 + Math.random() * 110; G.parts.push({ x: x, y: y, vx: Math.cos(a) * s, vy: Math.sin(a) * s, col: col, life: 1, r: 2 + Math.random() * 2.5 }); } }
function loop(ts){
  if (!G.running) return;
  var dt = Math.min(0.05, (ts - G.lastTs) / 1000); G.lastTs = ts;
  if (G.mode === 'rush') { G.timeLeft -= dt; if (G.timeLeft <= 0) { updateHud(); endGame(); return; } updateHud(); }
  if (!G.locked) { G.roundLeft -= dt * 1000; $('timerBar').style.width = Math.max(0, (G.roundLeft / G.roundLimit) * 100) + '%'; if (G.roundLeft <= 0) pick(-1); }
  for (var pi = G.parts.length - 1; pi >= 0; pi--) { var pt = G.parts[pi]; pt.x += pt.vx * dt; pt.y += pt.vy * dt; pt.life -= 2.2 * dt; if (pt.life <= 0) G.parts.splice(pi, 1); }
  draw(); if (G.running) G.raf = requestAnimationFrame(loop);
}
function draw(){
  var w = cv.width, h = cv.height; ctx.clearRect(0, 0, w, h);
  ctx.strokeStyle = 'rgba(148,163,184,0.08)'; ctx.lineWidth = 1;
  for (var x = 0; x < w; x += 60) { ctx.beginPath(); ctx.moveTo(x, 0); ctx.lineTo(x, h); ctx.stroke(); }
  for (var y = 0; y < h; y += 52) { ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(w, y); ctx.stroke(); }
  for (var i = 0; i < HUBS.length; i++) {
    var hb = HUBS[i], isOpt = G.kindRound === 'hop2' && G.options.some(function(o){ return o.cc === hb.cc; });
    var isCur = Math.abs(hb.x - G.lastHub.x) < 0.01 && Math.abs(hb.y - G.lastHub.y) < 0.01;
    var px = hb.x * w, py = hb.y * h;
    ctx.beginPath(); ctx.arc(px, py, isCur ? 8 : (isOpt ? 6 : 3.5), 0, Math.PI * 2);
    ctx.fillStyle = isCur ? '#22c55e' : (isOpt ? '#38bdf8' : 'rgba(148,163,184,0.35)'); ctx.fill();
    if (isOpt || isCur) { ctx.fillStyle = '#e2e8f0'; ctx.font = 'bold 12px system-ui,sans-serif'; ctx.textAlign = 'center'; ctx.fillText(hb.flag + ' ' + hb.city, px, py - 12); }
  }
  if (G.arc && G.arc.life > 0) {
    var fx = G.arc.from.x * w, fy = G.arc.from.y * h, tx = G.arc.to.x * w, ty = G.arc.to.y * h;
    ctx.save(); ctx.globalAlpha = G.arc.life; ctx.strokeStyle = G.arc.col; ctx.lineWidth = 3;
    ctx.beginPath(); ctx.moveTo(fx, fy); ctx.quadraticCurveTo((fx + tx) / 2, Math.min(fy, ty) - 46, tx, ty); ctx.stroke();
    ctx.restore(); G.arc.life -= 0.035;
  }
  for (var pi = 0; pi < G.parts.length; pi++) { var pt = G.parts[pi]; ctx.globalAlpha = Math.max(0, pt.life); ctx.fillStyle = pt.col; ctx.beginPath(); ctx.arc(pt.x, pt.y, pt.r, 0, Math.PI * 2); ctx.fill(); }
  ctx.globalAlpha = 1;
}
document.addEventListener('keydown', function(e){
  if (!G.running) { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); startGame(); } return; }
  var k = e.key.toLowerCase();
  if (k === '1' || k === 'a' || e.key === 'ArrowLeft') pick(0);
  else if (k === '2' || k === 's' || e.key === 'ArrowDown') pick(1);
  else if (k === '3' || k === 'd' || e.key === 'ArrowRight') pick(2);
});
${defaultHintScript}
$('seedLabel').textContent = PUB.seed.slice(-6); $('btnSound').textContent = store.sound ? '🔊 音效开' : '🔇 已静音';
$('diffEasy').classList.toggle('active', G.diff === 'easy'); $('diffHard').classList.toggle('active', G.diff === 'hard');
renderLiveBanner(); draw();
</script>
</body>
</html>`;
}

/* ============================================================================
 *  隐藏后台管理面板（/admin 或 env.ADMIN_PATH）
 * ============================================================================ */

function buildAdminHtml(adminPath) {
    return `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>WarpGate · 管理控制台</title>
<style>
  :root{--bg:#060914;--surface:#0e1629;--line:rgba(148,163,184,0.16);--line-strong:rgba(148,163,184,0.28);--text:#f1f5f9;--muted:#94a3b8;--dim:#64748b;--accent:#38bdf8;--accent-2:#2dd4bf;--ok:#22c55e;--ok-bg:rgba(34,197,94,0.12);--err:#ef4444;--err-bg:rgba(239,68,68,0.12);--radius:14px;--shadow:0 18px 48px rgba(0,0,0,0.42)}
  *{box-sizing:border-box} html,body{height:100%}
  body{margin:0;font-family:system-ui,-apple-system,"Segoe UI",Roboto,"PingFang SC",sans-serif;background:radial-gradient(900px 480px at 15% -10%,rgba(56,189,248,0.14),transparent 60%),radial-gradient(760px 420px at 88% 0%,rgba(45,212,191,0.12),transparent 55%),var(--bg);color:var(--text);line-height:1.5;padding:24px 16px 48px}
  .wrap{max-width:940px;margin:0 auto} .hide{display:none!important}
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
  .card-title{font-size:14px;font-weight:600;display:flex;align-items:center;gap:8px}
  .stat-grid{display:grid;grid-template-columns:1fr 1fr;gap:12px;margin-bottom:12px}
  .stat{background:rgba(6,9,20,0.55);border:1px solid var(--line);border-radius:12px;padding:14px}
  .stat-top{display:flex;align-items:center;justify-content:space-between;margin-bottom:8px;font-size:13px;font-weight:600}
  .badge{display:inline-flex;align-items:center;gap:6px;font-size:11px;font-weight:600;padding:3px 9px;border-radius:999px;border:1px solid var(--line);color:var(--muted);background:rgba(14,22,41,0.8)}
  .badge .dot{width:6px;height:6px;border-radius:50%;background:var(--dim)}
  .badge.ok{color:var(--ok);border-color:rgba(34,197,94,0.35);background:var(--ok-bg)} .badge.ok .dot{background:var(--ok)}
  .badge.err{color:var(--err);border-color:rgba(239,68,68,0.35);background:var(--err-bg)} .badge.err .dot{background:var(--err)}
  .stat-meta{font-family:ui-monospace,monospace;font-size:12px;color:var(--muted);line-height:1.65;white-space:pre-line;word-break:break-all}
  .row{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
  .input-group{display:flex;gap:8px;align-items:stretch;width:100%;margin-bottom:10px} .input-group input{flex:1;min-width:0}
  input[type=text],input[type=password],input[type=url],input[type=number],select,textarea{width:100%;background:rgba(6,9,20,0.75);border:1px solid var(--line-strong);color:var(--text);border-radius:10px;padding:9px 12px;font-family:ui-monospace,monospace;font-size:13px}
  select{font-family:inherit} input[type=number]{width:88px;text-align:center} textarea{min-height:96px;resize:vertical}
  .opt-grid{display:grid;grid-template-columns:1fr 1fr;gap:12px;margin-bottom:12px}
  .opt-box{background:rgba(6,9,20,0.48);border:1px solid var(--line);border-radius:12px;padding:12px}
  .opt-box.full{grid-column:1 / -1}
  .field-label{font-size:12px;color:var(--muted);margin-bottom:6px;display:block}
  .check-row{display:flex;gap:14px;flex-wrap:wrap;align-items:center;padding-top:4px}
  .check-item{display:inline-flex;align-items:center;gap:6px;font-size:13px;cursor:pointer}
  .check-item input{width:16px;height:16px;accent-color:var(--accent)}
  button,.btn-link{display:inline-flex;align-items:center;justify-content:center;gap:6px;background:linear-gradient(135deg,var(--accent),var(--accent-2));color:#04151c;border:0;border-radius:10px;padding:9px 14px;font-size:13px;font-weight:700;cursor:pointer;text-decoration:none;white-space:nowrap}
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
        <div>
          <h1>WarpGate <span class="ver-tag">v${APP_VERSION}</span></h1>
          <div class="sub-brand">client → WARP载体 → OpenGate → target · 单订阅全自动两跳</div>
        </div>
      </div>
      <div class="row"><a class="btn-link sec" href="/">返回前台小游戏</a><button class="sec" onclick="logout()">退出登录</button></div>
    </header>

    <section class="card">
      <div class="card-head">
        <div class="card-title">1. 第 1 跳：WARP 载体凭证</div>
        <div class="row">
          <button id="btnRegAll" onclick="regWarp('all')">一键注册全部</button>
          <button id="btnRegWg" class="sec" onclick="regWarp('wg')">仅注册 WG</button>
          <button id="btnRegMq" class="sec" onclick="regWarp('masque')">仅注册 MASQUE</button>
        </div>
      </div>
      <div class="stat-grid">
        <div class="stat"><div class="stat-top"><span>WireGuard / AWG</span><span id="wgBadge" class="badge"><span class="dot"></span>未注册</span></div><div id="wgMeta" class="stat-meta">也可直接在最下方导入 ZeroWARP 备份 JSON</div></div>
        <div class="stat"><div class="stat-top"><span>MASQUE (H2 / QUIC)</span><span id="mqBadge" class="badge"><span class="dot"></span>未注册</span></div><div id="mqMeta" class="stat-meta">也可直接在最下方导入 ZeroWARP 备份 JSON</div></div>
      </div>
    </section>

    <section class="card">
      <div class="card-head">
        <div class="card-title">2. 第 2 跳：OpenGate 落地池 <span id="poolBadge" class="badge"><span class="dot"></span>未初始化</span></div>
        <button id="btnRefresh" onclick="refreshPool()">立即抓取并拨测节点池</button>
      </div>
      <div id="poolMeta" class="stat-meta">点击右上角按钮抓取 VPN Gate 并执行 TCP 拨测过滤</div>
      <div id="previewChips" class="chips"></div>
      <div id="banBox" class="chips" style="margin-top:8px"></div>
      <div id="auditBar" class="stat-meta" style="margin-top:10px;opacity:0.85">最近订阅拉取：暂无记录</div>
    </section>

    <section class="card">
      <div class="card-head">
        <div class="card-title">3. 统一 mihomo 订阅链接</div>
        <div class="row">
          <button id="btnRotate" class="sec" onclick="rotateSeed()">换一批 WARP IP</button>
          <button id="btnReset" class="danger" onclick="resetToken()">重置 Token</button>
        </div>
      </div>
      <span class="field-label">主订阅链接（默认两跳 + 国家分组 + 去广告 + 备选纯WARP直出 · profile-title: WarpGate）</span>
      <div class="input-group"><input id="subUrl" type="text" readonly><button onclick="copyUrl('subUrl')">复制主链接</button></div>
      <div class="row" style="margin-bottom:10px">
        <a id="openClash" class="btn-link" href="#">一键导入 Clash / FlClash</a>
        <a id="openClashMeta" class="btn-link sec" href="#">唤起 Clash Meta (安卓)</a>
      </div>
      <span class="field-label">极简规则备用链接（&amp;rules=minimal，无 Geo 库环境使用）</span>
      <div class="input-group"><input id="subMinimal" type="text" readonly><button class="sec" onclick="copyUrl('subMinimal')">复制备用</button></div>
      <div class="chips"><span class="chip">&amp;chain=0|1</span><span class="chip">&amp;cc=JP,KR,US</span><span class="chip">&amp;max=16</span><span class="chip">&amp;awg=balanced|strong|off</span><span class="chip">&amp;ads=0|1</span></div>
    </section>

    <section class="card">
      <div class="card-head"><div class="card-title">4. 默认订阅参数</div><button id="btnSave" onclick="saveSettings()">保存配置</button></div>
      <div class="opt-grid">
        <div class="opt-box"><label class="field-label" for="preferredCcs">优先落地国家（逗号分隔）</label><input id="preferredCcs" type="text" placeholder="JP,KR,US,SG,TW,DE,GB,CA"></div>
        <div class="opt-box"><label class="field-label" for="awgMode">WARP 混淆档位</label><select id="awgMode"><option value="balanced">AmneziaWG 均衡</option><option value="strong">AmneziaWG 增强</option><option value="off">纯 WireGuard</option></select></div>
        <div class="opt-box"><label class="field-label" for="protoFilter">OpenVPN 协议</label><select id="protoFilter"><option value="all">全部（TCP + UDP）</option><option value="tcp">仅 TCP</option><option value="udp">仅 UDP</option></select></div>
        <div class="opt-box"><label class="field-label" for="rulesMode">默认分流规则</label><select id="rulesMode"><option value="cn">完整分流（零 DNS 泄漏）</option><option value="minimal">极简规则（免 Geo 库）</option></select></div>
        <div class="opt-box"><label class="field-label" for="wgCount">WARP AWG 数量 (1-24)</label><input id="wgCount" type="number" min="1" max="24"></div>
        <div class="opt-box"><label class="field-label" for="masqueCount">MASQUE H2/QUIC 各 (0-16)</label><input id="masqueCount" type="number" min="0" max="16"></div>
        <div class="opt-box"><label class="field-label" for="gateCount">OpenGate 落地数 (2-32)</label><input id="gateCount" type="number" min="2" max="32"></div>
        <div class="opt-box"><label class="field-label" for="probeUrl">测速地址（勿填本域名）</label><input id="probeUrl" type="url" placeholder="http://www.gstatic.com/generate_204"></div>
        <div class="opt-box full"><div class="check-row">
          <label class="check-item"><input id="chainMode" type="checkbox">启用两跳 (WARP→OpenGate)</label>
          <label class="check-item"><input id="countryGroups" type="checkbox">按国家建自动分组</label>
          <label class="check-item"><input id="adBlock" type="checkbox">默认去广告</label>
          <label class="check-item"><input id="enableIpv6" type="checkbox">IPv6 双栈</label>
          <label class="check-item"><input id="autoRotate" type="checkbox">6h 自动换 WARP IP</label>
        </div></div>
      </div>
    </section>

    <section class="card">
      <div class="card-head"><div class="card-title">5. 联合深度体检 <span id="diagBadge" class="badge"><span class="dot"></span>未检测</span></div><button id="btnDiag" class="sec" onclick="runDiag()">一键深度体检</button></div>
      <div id="diagOut" class="stat-meta">点击“一键深度体检”检测 Web Crypto、KV、WARP 凭证、OpenGate 缓存与 TCP 拨测能力</div>
    </section>

    <section class="card">
      <div class="card-head"><div class="card-title">6. 邮件告警与自动灾备 <span id="mailBadge" class="badge"><span class="dot"></span>未配置</span></div><div class="row"><button id="btnTestMail" class="sec" onclick="testMail()">测试邮件</button><button id="btnMailBackup" class="sec" onclick="mailBackup()">发送备份</button></div></div>
      <div id="mailMeta" class="stat-meta">绑定 EMAIL 并设置环境变量 ALERT_FROM / ALERT_TO 后启用</div>
      <div class="chips"><span class="chip">入站指令：status</span><span class="chip">refresh</span><span class="chip">rotate</span><span class="chip">backup</span></div>
    </section>

    <section class="card">
      <div class="card-head"><div class="card-title">7. 备份 / 迁移导入（兼容 ZeroWARP / ZeroGate 备份 JSON）</div><div class="row"><button class="sec" onclick="exportBackup()">读取</button><button class="sec" onclick="downloadBackup()">下载 JSON</button><button class="sec" onclick="importBackup()">导入覆盖</button></div></div>
      <textarea id="backupJson" placeholder="可直接粘贴你之前从 ZeroWARP 导出的 JSON（自动迁移 WG + MASQUE 私钥并转为 SEC1）"></textarea>
    </section>

    <div class="footer">WarpGate v${APP_VERSION} · 管理入口 ${escHtml(adminPath)} · 凭证与配置仅存于私有 KV</div>
  </div>
</div>
<div id="toast"></div>

<script>
var $ = function(id){ return document.getElementById(id); };
var tt = null;
function toast(m, k){ var el=$('toast'); el.textContent=m; el.className='show'+(k?' '+k:''); clearTimeout(tt); tt=setTimeout(function(){ el.className=''; },3200); }
function setBusy(b, on, txt){ if(!b)return; if(on){ b.dataset.o=b.textContent; b.textContent=txt||'处理中...'; b.disabled=true; } else { b.textContent=b.dataset.o||b.textContent; b.disabled=false; } }
function fmtTime(i){ if(!i)return '未知'; try{ return new Date(i).toLocaleString(); }catch(e){ return i; } }
function setBadge(el, ok, txt){ el.className='badge '+(ok?'ok':'err'); el.textContent=''; var d=document.createElement('span'); d.className='dot'; el.appendChild(d); el.appendChild(document.createTextNode(txt)); }
async function api(p, o){
  var opts = o || {}; opts.headers = Object.assign({'content-type':'application/json'}, opts.headers || {});
  var r = await fetch(p, opts); var d = await r.json().catch(function(){ return {}; });
  if (!r.ok) throw new Error(d.error || ('HTTP ' + r.status)); return d;
}
function renderWarpCred(bId, mId, c){
  if (c) { setBadge($(bId), true, '已就绪'); $(mId).textContent = 'ID: ' + c.deviceId + '... | IPv4: ' + c.ipv4 + '\\n更新: ' + fmtTime(c.updatedAt); }
  else { setBadge($(bId), false, '未注册'); $(mId).textContent = '可点右上角注册，或直接在第 7 步导入 ZeroWARP 备份'; }
}
async function loadStatus(){
  try {
    var d = await api('/api/status');
    $('loginView').classList.add('hide'); $('appView').classList.remove('hide');
    renderWarpCred('wgBadge', 'wgMeta', d.wg); renderWarpCred('mqBadge', 'mqMeta', d.masque);
    if (d.pool && d.pool.count > 0) {
      setBadge($('poolBadge'), true, d.pool.count + ' 个节点');
      var tcpTxt = d.pool.tcpProbed ? (' | TCP 拨测 ' + d.pool.tcpAlive + '/' + d.pool.tcpProbed) : '';
      $('poolMeta').textContent = '解析: ' + d.pool.totalParsed + ' | 缓存: ' + d.pool.count + tcpTxt + ' | 国家: ' + (d.pool.countries || []).join(', ') + '\\n去重证书: ' + d.pool.blobCount + ' 条 | 更新: ' + fmtTime(d.pool.updatedAt);
      var pc = $('previewChips'); pc.textContent = '';
      (d.pool.preview || []).forEach(function(n){
        var c=document.createElement('span'); c.className='chip';
        c.appendChild(document.createTextNode(n.cc+' '+n.proto.toUpperCase()+' '+n.speedMbps+'M/'+n.pingMs+'ms'+(n.tcpOk===true?' · TCP '+n.tcpRttMs+'ms':'')+' ('+n.rank+') '));
        var x=document.createElement('a'); x.href='#'; x.textContent='×'; x.style.cssText='color:#fca5a5;margin-left:4px;text-decoration:none;font-weight:700';
        x.onclick=function(ev){ ev.preventDefault(); banNode(n.server+':'+n.port); };
        c.appendChild(x); pc.appendChild(c);
      });
    } else { setBadge($('poolBadge'), false, '未初始化'); $('poolMeta').textContent = '请点击右上角“立即抓取并拨测节点池”'; }
    var bb = $('banBox'); bb.textContent = '';
    (d.bans || []).forEach(function(entry){
      var c=document.createElement('span'); c.className='chip'; c.style.borderColor='rgba(239,68,68,0.4)';
      c.appendChild(document.createTextNode('已拉黑: ' + entry + ' '));
      var u=document.createElement('a'); u.href='#'; u.textContent='恢复'; u.style.cssText='color:#86efac;margin-left:4px;text-decoration:none';
      u.onclick=function(ev){ ev.preventDefault(); unbanNode(entry); }; c.appendChild(u); bb.appendChild(c);
    });
    $('auditBar').textContent = d.audit ? ('最近拉取：' + fmtTime(d.audit.time) + ' | ' + d.audit.ip + ' | ' + d.audit.ua) : '最近拉取：暂无记录';
    $('subUrl').value = d.urls.default; $('subMinimal').value = d.urls.minimal;
    $('openClash').href = 'clash://install-config?url=' + encodeURIComponent(d.urls.default) + '&name=WarpGate';
    $('openClashMeta').href = 'clashmeta://install-config?url=' + encodeURIComponent(d.urls.default) + '&name=WarpGate';
    var s = d.settings || {};
    $('preferredCcs').value = (s.preferredCcs || []).join(',');
    $('awgMode').value = s.awgMode || 'balanced';
    $('protoFilter').value = s.protoFilter || 'all';
    $('rulesMode').value = s.rulesMode || 'cn';
    $('wgCount').value = s.wgCount || 8;
    $('masqueCount').value = s.masqueCount !== undefined ? s.masqueCount : 4;
    $('gateCount').value = s.gateCount || 16;
    $('probeUrl').value = s.probeUrl || '';
    $('chainMode').checked = s.chainMode !== false;
    $('countryGroups').checked = s.countryGroups !== false;
    $('adBlock').checked = s.adBlock !== false;
    $('enableIpv6').checked = s.enableIpv6 !== false;
    $('autoRotate').checked = s.autoRotate !== false;
    var em = d.email || {};
    setBadge($('mailBadge'), em.configured, em.configured ? '已启用' : '未配置');
    $('mailMeta').textContent = em.configured ? ('发件: ' + em.from + ' → 收件: ' + em.to + '\\n上次备份: ' + (em.lastBackupAt ? fmtTime(em.lastBackupAt) : '尚未发送')) : '绑定 EMAIL 并设置环境变量 ALERT_FROM / ALERT_TO 后启用';
    $('btnTestMail').disabled = !em.configured; $('btnMailBackup').disabled = !em.configured;
  } catch (e) { $('loginView').classList.remove('hide'); $('appView').classList.add('hide'); }
}
async function login(){ var b=$('loginBtn'); setBusy(b,true,'验证中...'); try{ await api('/api/login',{method:'POST',body:JSON.stringify({password:$('pwd').value})}); $('pwd').value=''; toast('登录成功','ok'); await loadStatus(); }catch(e){ toast(e.message,'err'); }finally{ setBusy(b,false); } }
async function logout(){ try{ await api('/api/logout',{method:'POST'}); }catch(e){} await loadStatus(); }
async function regWarp(type){
  var map={all:'btnRegAll',wg:'btnRegWg',masque:'btnRegMq'}, b=$(map[type]); setBusy(b,true,'注册中...');
  try{ await api('/api/warp/register',{method:'POST',body:JSON.stringify({type:type})}); toast('WARP 凭证注册成功','ok'); await loadStatus(); }
  catch(e){ toast(e.message,'err'); }finally{ setBusy(b,false); }
}
async function refreshPool(){ var b=$('btnRefresh'); setBusy(b,true,'抓取并拨测中...'); try{ var d=await api('/api/pool/refresh',{method:'POST'}); toast('已刷新 '+d.count+' 落地节点 ('+d.countries.length+' 国)','ok'); await loadStatus(); }catch(e){ toast(e.message,'err'); }finally{ setBusy(b,false); } }
async function rotateSeed(){ var b=$('btnRotate'); setBusy(b,true,'切换中...'); try{ var d=await api('/api/seed/rotate',{method:'POST'}); toast('WARP 已切至批次 #'+d.seedEpoch,'ok'); }catch(e){ toast(e.message,'err'); }finally{ setBusy(b,false); } }
async function banNode(entry){ if(!confirm('确定拉黑 '+entry+'？'))return; try{ await api('/api/bans/add',{method:'POST',body:JSON.stringify({entry:entry})}); toast('已拉黑 '+entry,'ok'); await loadStatus(); }catch(e){ toast(e.message,'err'); } }
async function unbanNode(entry){ try{ await api('/api/bans/remove',{method:'POST',body:JSON.stringify({entry:entry})}); toast('已恢复 '+entry,'ok'); await loadStatus(); }catch(e){ toast(e.message,'err'); } }
async function saveSettings(){
  var b=$('btnSave'); setBusy(b,true,'保存中...');
  try{
    var d=await api('/api/settings',{method:'POST',body:JSON.stringify({
      preferredCcs:$('preferredCcs').value, awgMode:$('awgMode').value, protoFilter:$('protoFilter').value, rulesMode:$('rulesMode').value,
      wgCount:$('wgCount').value, masqueCount:$('masqueCount').value, gateCount:$('gateCount').value, probeUrl:$('probeUrl').value.trim(),
      chainMode:$('chainMode').checked, countryGroups:$('countryGroups').checked, adBlock:$('adBlock').checked,
      enableIpv6:$('enableIpv6').checked, autoRotate:$('autoRotate').checked
    })});
    $('preferredCcs').value=(d.settings.preferredCcs||[]).join(','); $('probeUrl').value=d.settings.probeUrl||''; toast('配置已保存','ok');
  }catch(e){ toast(e.message,'err'); }finally{ setBusy(b,false); }
}
async function resetToken(){ if(!confirm('重置后旧订阅失效，确定吗？'))return; try{ await api('/api/token/reset',{method:'POST'}); toast('Token 已重置','ok'); await loadStatus(); }catch(e){ toast(e.message,'err'); } }
async function runDiag(){
  var b=$('btnDiag'); setBusy(b,true,'体检中...');
  try{
    var d=await api('/api/diag'); setBadge($('diagBadge'),d.allOk,d.allOk?'全部健康':'存在异常');
    var lines=['边缘机房: '+d.edge.colo+' ('+d.edge.country+') | '+d.edge.asOrganization+' | '+d.edge.httpProtocol+' / '+d.edge.tlsVersion,''];
    d.checks.forEach(function(c){ lines.push((c.ok?'[✓] ':'[✗] ')+c.name+' — '+c.detail); });
    $('diagOut').textContent=lines.join('\\n');
  }catch(e){ toast(e.message,'err'); }finally{ setBusy(b,false); }
}
async function testMail(){ try{ await api('/api/email/test',{method:'POST'}); toast('测试邮件已发出','ok'); }catch(e){ toast(e.message,'err'); } }
async function mailBackup(){ try{ await api('/api/email/backup',{method:'POST'}); toast('备份邮件已发出','ok'); await loadStatus(); }catch(e){ toast(e.message,'err'); } }
async function exportBackup(){ try{ var d=await api('/api/keys/export'); $('backupJson').value=JSON.stringify(d.backup,null,2); toast('已读取','ok'); }catch(e){ toast(e.message,'err'); } }
async function downloadBackup(){
  try{
    var d=await api('/api/keys/export'), c=JSON.stringify(d.backup,null,2); $('backupJson').value=c;
    var a=document.createElement('a'); a.href=URL.createObjectURL(new Blob([c],{type:'application/json'}));
    a.download='warpgate-backup-'+new Date().toISOString().slice(0,10)+'.json';
    document.body.appendChild(a); a.click(); document.body.removeChild(a);
    setTimeout(function(){ URL.revokeObjectURL(a.href); },1000); toast('开始下载','ok');
  }catch(e){ toast(e.message,'err'); }
}
async function importBackup(){
  var raw=$('backupJson').value.trim(); if(!raw)return toast('请先粘贴 JSON','err');
  try{ var d=await api('/api/keys/import',{method:'POST',body:JSON.stringify(JSON.parse(raw))}); toast('导入成功: '+d.imported.join(', '),'ok'); await loadStatus(); }
  catch(e){ toast('导入失败: '+e.message,'err'); }
}
async function copyUrl(id){ try{ await navigator.clipboard.writeText($(id).value); toast('已复制','ok'); }catch(e){ $(id).select(); toast('请按 Ctrl/Cmd+C 复制','err'); } }
loadStatus();
</script>
</body>
</html>`;
}