/* =============================================================================
 * WARP訂閱管理面板 — WARP -> 訂閱生成（Cloudflare Workers / Pages 單檔後端）
 * 合併版：你的版本（保留全部修復）+ 別人的 KV 內存緩存層 + 內存登錄限流
 * ========================================================================== */

/* ------------------------------ 1. 常數 ------------------------------ */

const DEFAULT_RAW_BASE =
    "https://warp.ifanr.dedyn.io/admin";

const REG_PROXIES = [
    "https://api-cloudflareclient-com.cmliussss.net",
    "https://api-cloudflareclient-com.cmliussss.com",
    "https://g-api-cloudflareclient-com.090227.xyz",
    "https://f-api-cloudflareclient-com.090227.xyz",
];

const REG_ENDPOINTS = [
    { path: "/v0a4471", ver: "a-6.35-4471", ua: "WARP for Android" },
    { path: "/v0a2158", ver: "a-6.11-2223", ua: "okhttp/3.12.1" },
    { path: "/v0a1922", ver: "a-6.10-1922", ua: "okhttp/3.12.1" },
    { path: "/v0i1909051800", ver: "a-6.5-1909", ua: "okhttp/3.12.1" },
];

const EDGE_SNI = "consumer-masque.cloudflareclient.com";
const EDGE_URI = "https://cloudflareaccess.com";
const WG_SERVER_PUBLIC_KEY = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=";
const EDGE_PUBLIC_KEY_FALLBACK =
    "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEIaU7MToJm9NKp8YfGxR6r+/h4mcG7SxI8tsW8OR1A5tv/zCzVbCRRh2t87/kxnP6lAy0lkr7qYwu+ox+k3dr6w==";

const KV_WG = "warp:wg:v1";
const KV_MASQUE = "warp:masque:v1";
const KV_SUB_TOKEN = "auth:subToken";
const KV_VPNGATE = "vpngate:pool:v2";
// 註：KV_AUTH_FAIL 已廢棄，登錄失敗計數改為 isolate 級內存 Map（見第 11.1 節），
// 本版本對 auth:fail:* 不再有任何讀 / 寫 / 刪操作。

const COOKIE_NAME = "warp_auth";
const COOKIE_MAX_AGE = 2592000;          // 30 天
const LOGIN_FAIL_LIMIT = 5;              // 同一 IP 連續失敗上限（isolate 級內存計數）
const LOGIN_FAIL_TTL = 600;              // 失敗計數窗口（秒，滑動）
const LOGIN_FAIL_STORE_MAX = 4096;       // 內存計數條目上限，防偽造 IP 打爆內存

const JSON_HEADERS = { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" };
const TEXT_HEADERS = { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" };
const HTML_HEADERS = { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" };
const LOGIN_REDIRECT_HEADERS = { location: "/admin/", "cache-control": "no-store" };

const te = new TextEncoder();

/* ------------------------------ 2. MD5 ------------------------------ */

const MD5_S = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
    5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
    4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
    6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];

const MD5_K = [
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee,
    0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be,
    0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa,
    0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
    0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c,
    0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05,
    0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039,
    0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1,
    0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
];

function hexLE(v) {
    let out = "";
    for (let i = 0; i < 4; i++) out += ((v >>> (i * 8)) & 0xff).toString(16).padStart(2, "0");
    return out;
}

function md5(input) {
    const bytes = te.encode(String(input === null || input === undefined ? "" : input));
    const len = bytes.length;
    const total = ((len + 8) >> 6) * 64 + 64;
    const buf = new Uint8Array(total);
    buf.set(bytes, 0);
    buf[len] = 0x80;
    const view = new DataView(buf.buffer);
    const bits = len * 8;
    view.setUint32(total - 8, bits >>> 0, true);
    view.setUint32(total - 4, Math.floor(bits / 4294967296), true);

    let a0 = 0x67452301, b0 = 0xefcdab89, c0 = 0x98badcfe, d0 = 0x10325476;
    const M = new Uint32Array(16);
    for (let off = 0; off < total; off += 64) {
        for (let i = 0; i < 16; i++) M[i] = view.getUint32(off + i * 4, true);
        let A = a0, B = b0, C = c0, D = d0;
        for (let i = 0; i < 64; i++) {
            let F, g;
            if (i < 16) { F = (B & C) | (~B & D); g = i; }
            else if (i < 32) { F = (D & B) | (~D & C); g = (5 * i + 1) % 16; }
            else if (i < 48) { F = B ^ C ^ D; g = (3 * i + 5) % 16; }
            else { F = C ^ (B | ~D); g = (7 * i) % 16; }
            F = (F + A + MD5_K[i] + M[g]) >>> 0;
            A = D; D = C; C = B;
            const s = MD5_S[i];
            B = (B + (((F << s) | (F >>> (32 - s))) >>> 0)) >>> 0;
        }
        a0 = (a0 + A) >>> 0; b0 = (b0 + B) >>> 0; c0 = (c0 + C) >>> 0; d0 = (d0 + D) >>> 0;
    }
    return hexLE(a0) + hexLE(b0) + hexLE(c0) + hexLE(d0);
}

/* ------------------------------ 3. 小工具 ------------------------------ */

const b64 = (u8) => {
    const CHUNK = 0x8000;
    let bin = "";
    for (let i = 0; i < u8.length; i += CHUNK) {
        bin += String.fromCharCode.apply(null, u8.subarray(i, i + CHUNK));
    }
    return btoa(bin);
};
const ub64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const b64url = (s) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));

function json(data, status = 200) {
    return new Response(JSON.stringify(data), { status, headers: JSON_HEADERS });
}
function text(body, status = 200) {
    return new Response(body, { status, headers: TEXT_HEADERS });
}
function subNotFound() {
    return new Response("Not Found", { status: 404, headers: TEXT_HEADERS });
}

function rawBase(env) {
    const v = env && typeof env.ADMIN_RAW_BASE === "string" ? env.ADMIN_RAW_BASE.trim() : "";
    return (v || DEFAULT_RAW_BASE).replace(/\/+$/, "");
}

function safeEqual(a, b) {
    const x = String(a === null || a === undefined ? "" : a);
    const y = String(b === null || b === undefined ? "" : b);
    const n = Math.max(x.length, y.length);
    let diff = x.length ^ y.length;
    for (let i = 0; i < n; i++) {
        diff |= (x.charCodeAt(i) || 0) ^ (y.charCodeAt(i) || 0);
    }
    return diff === 0;
}

/* ------------------------- 3.1 KV 內存緩存層 ------------------------- */

const KV_CACHE_KEYS = new Set([KV_WG, KV_MASQUE]);
const KV_CACHE_TTL_MS = 300000;
const KV_CACHE_TTL_MAX_MS = 300000;

const KV_CACHE_STORE = new WeakMap();
const KV_CACHE_INFLIGHT = new WeakMap();

function isKvCacheHost(v) {
    return !!v && (typeof v === "object" || typeof v === "function");
}

function kvCacheTtlMs(env) {
    const raw = env ? env.KV_CACHE_TTL : undefined;
    if (typeof raw === "number") {
        if (!Number.isFinite(raw)) return KV_CACHE_TTL_MS;
        return raw > 0 ? Math.min(raw * 1000, KV_CACHE_TTL_MAX_MS) : 0;
    }
    if (typeof raw === "string") {
        const s = raw.trim();
        if (!s) return KV_CACHE_TTL_MS;
        const n = Number(s);
        if (!Number.isFinite(n)) return KV_CACHE_TTL_MS;
        return n > 0 ? Math.min(n * 1000, KV_CACHE_TTL_MAX_MS) : 0;
    }
    return KV_CACHE_TTL_MS;
}

function isKvCacheKey(key) {
    return KV_CACHE_KEYS.has(String(key));
}

function kvCacheHolder(kv) {
    let holder = KV_CACHE_STORE.get(kv);
    if (!holder) {
        holder = { map: new Map(), version: 0 };
        KV_CACHE_STORE.set(kv, holder);
    }
    return holder;
}

function kvInflightOf(kv) {
    let table = KV_CACHE_INFLIGHT.get(kv);
    if (!table) {
        table = new Map();
        KV_CACHE_INFLIGHT.set(kv, table);
    }
    return table;
}

function cloneKvCachedValue(value) {
    if (!value || typeof value !== "object") return value;
    if (Array.isArray(value)) return value.slice();
    const copy = { ...value };
    if (Array.isArray(copy.nodes)) copy.nodes = copy.nodes.slice();
    return copy;
}

async function kvReadJsonDirect(env, key) {
    const raw = await env.KV.get(key);
    if (!raw) return null;
    try {
        const obj = JSON.parse(raw);
        return obj && typeof obj === "object" ? obj : null;
    } catch {
        return null;
    }
}

async function kvGetJsonCached(env, key) {
    const kv = env && env.KV;
    const ttlMs = kvCacheTtlMs(env);
    if (ttlMs <= 0 || !isKvCacheKey(key) || !isKvCacheHost(kv)) {
        return cloneKvCachedValue(await kvReadJsonDirect(env, key));
    }
    const holder = kvCacheHolder(kv);
    const hit = holder.map.get(key);
    if (hit && hit.expireAt > Date.now()) return cloneKvCachedValue(hit.value);

    const inflight = kvInflightOf(kv);
    const pending = inflight.get(key);
    if (pending) return cloneKvCachedValue(await pending);

    const versionAtStart = holder.version;
    const task = (async () => {
        const value = await kvReadJsonDirect(env, key);
        if (value !== null && holder.version === versionAtStart) {
            const ttl = kvCacheTtlMs(env);
            if (ttl > 0) holder.map.set(key, { value, expireAt: Date.now() + ttl });
        }
        return value;
    })();
    inflight.set(key, task);
    try {
        return cloneKvCachedValue(await task);
    } finally {
        if (inflight.get(key) === task) inflight.delete(key);
    }
}

function kvCacheWriteThrough(env, key, value) {
    const kv = env && env.KV;
    const ttlMs = kvCacheTtlMs(env);
    if (ttlMs <= 0 || !isKvCacheKey(key) || !isKvCacheHost(kv)) return;
    if (!value || typeof value !== "object") return;
    const holder = kvCacheHolder(kv);
    holder.map.set(key, { value: cloneKvCachedValue(value), expireAt: Date.now() + ttlMs });
    holder.version += 1;
}

function clearKvCache(kv, key) {
    if (!isKvCacheHost(kv)) return;
    const holder = KV_CACHE_STORE.get(kv);
    const inflight = KV_CACHE_INFLIGHT.get(kv);
    const all = key === undefined || key === null || key === "";
    if (holder) {
        if (all) holder.map.clear();
        else holder.map.delete(String(key));
        holder.version += 1;
    }
    if (inflight) {
        if (all) inflight.clear();
        else inflight.delete(String(key));
    }
}

async function kvJson(env, key) {
    if (!env || !env.KV) return null;
    try {
        return await kvGetJsonCached(env, key);
    } catch {
        return null;
    }
}

async function kvPutJson(env, key, value, options) {
    if (!env || !env.KV) return false;
    try {
        await env.KV.put(key, JSON.stringify(value), options);
    } catch {
        return false;
    }
    kvCacheWriteThrough(env, key, value);
    return true;
}

function errText(e) {
    if (!e) return "未知錯誤";
    const msg = e && e.message ? e.message : String(e);
    return msg.length > 200 ? msg.slice(0, 200) + "..." : msg;
}

/* ------------------------------ 4. 鑑權 ------------------------------ */

function requestHost(request) {
    try {
        return new URL(request.url).hostname;
    } catch {
        return "";
    }
}
function requestUa(request) {
    return request.headers.get("user-agent") || "";
}

function authKey(env, host, ua) {
    return md5(String(env.ADMIN) + host + ua);
}

function readCookie(request, name) {
    const raw = request.headers.get("cookie") || "";
    if (!raw) return "";
    const parts = raw.split(";");
    for (const part of parts) {
        const item = part.trim();
        if (!item) continue;
        const eq = item.indexOf("=");
        if (eq < 0) continue;
        if (item.slice(0, eq).trim() === name) return item.slice(eq + 1).trim();
    }
    return "";
}

function requireAuth(request, env, host, ua) {
    if (!env || !env.ADMIN) return false;
    const expect = authKey(env, host === undefined ? requestHost(request) : host,
        ua === undefined ? requestUa(request) : ua);
    const candidates = [];
    const cookie = readCookie(request, COOKIE_NAME);
    if (cookie) candidates.push(cookie);
    const header = request.headers.get("x-auth-key");
    if (header) candidates.push(header.trim());
    const authz = request.headers.get("authorization") || "";
    const m = authz.match(/^Bearer\s+(.+)$/i);
    if (m) candidates.push(m[1].trim());
    for (const c of candidates) {
        if (safeEqual(c, expect)) return true;
    }
    return false;
}

function sessionCookie(value, maxAge) {
    return `${COOKIE_NAME}=${value}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${maxAge}`;
}

/* ------------------------------ 5. 訂閱 token ------------------------------ */

function deriveSubToken(env, host, ua, ts) {
    return md5(md5(String(env.ADMIN) + host + ua) + String(ts));
}

function uniqueSubToken(env, host, ua, previous) {
    const prevTs = previous && Number.isFinite(previous.ts) && previous.ts > 0 ? previous.ts : 0;
    const prevToken = previous && typeof previous.token === "string" ? previous.token : "";
    let ts = Math.max(Date.now(), prevTs + 1);
    let token = deriveSubToken(env, host, ua, ts);
    for (let i = 0; i < 5 && prevToken && token === prevToken; i++) {
        ts += 1;
        token = deriveSubToken(env, host, ua, ts);
    }
    return { token, ts };
}

async function readSubTokenRecord(env) {
    if (!env || !env.KV) return { token: "", ts: 0 };
    const obj = await kvReadJsonDirect(env, KV_SUB_TOKEN);
    if (!obj) return { token: "", ts: 0 };
    const token = typeof obj.token === "string" ? obj.token : "";
    const ts = Number.isFinite(obj.ts) ? obj.ts : 0;
    return { token, ts };
}

async function ensureSubToken(env, host, ua) {
    const previous = await readSubTokenRecord(env);
    if (previous.token) return previous.token;
    const next = uniqueSubToken(env, host, ua, previous);
    const saved = await kvPutJson(env, KV_SUB_TOKEN, next);
    if (!saved) return "";
    return next.token;
}

async function readSubToken(env) {
    if (!env || !env.KV) return "";
    const obj = await kvReadJsonDirect(env, KV_SUB_TOKEN);
    if (!obj) return "";
    return typeof obj.token === "string" ? obj.token : "";
}

function maskToken(token) {
    const t = String(token || "");
    if (t.length <= 12) return t;
    return `${t.slice(0, 8)}...${t.slice(-4)}`;
}
function maskId(id) {
    const t = String(id || "");
    if (!t) return "";
    return t.length <= 8 ? t : `${t.slice(0, 8)}...`;
}

/* ============================================================================
 * 6. X25519 / P-256 金鑰對
 * ========================================================================== */

const P25519 = (2n ** 255n) - 19n;
const A24 = 121665n;
const md = (a, m = P25519) => { const r = a % m; return r < 0n ? r + m : r; };
const pw = (b, e, m = P25519) => {
    let r = 1n;
    let base = md(b, m);
    let exp = e;
    while (exp > 0n) {
        if (exp & 1n) r = md(r * base, m);
        base = md(base * base, m);
        exp >>= 1n;
    }
    return r;
};
const b2n = (b) => {
    let r = 0n;
    for (let i = b.length - 1; i >= 0; i--) r = (r << 8n) | BigInt(b[i]);
    return r;
};
const n2b = (n, len) => {
    const o = new Uint8Array(len);
    let v = n;
    for (let i = 0; i < len; i++) { o[i] = Number(v & 0xffn); v >>= 8n; }
    return o;
};

function x25519(scalar, base = 9n) {
    const k = Uint8Array.from(scalar);
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;
    const K = b2n(k);
    let x2 = 1n, z2 = 0n, x3 = base, z3 = 1n, swap = 0n;
    for (let t = 254; t >= 0; t--) {
        const kt = (K >> BigInt(t)) & 1n;
        swap ^= kt;
        if (swap) {
            const tx = x2; x2 = x3; x3 = tx;
            const tz = z2; z2 = z3; z3 = tz;
        }
        swap = kt;
        const A = md(x2 + z2);
        const AA = md(A * A);
        const Bv = md(x2 - z2);
        const BB = md(Bv * Bv);
        const E = md(AA - BB);
        const Cv = md(x3 + z3);
        const D = md(x3 - z3);
        const DA = md(D * A);
        const CB = md(Cv * Bv);
        x3 = md((DA + CB) * (DA + CB));
        z3 = md(base * md((DA - CB) * (DA - CB)));
        x2 = md(AA * BB);
        z2 = md(E * md(AA + A24 * E));
    }
    if (swap) {
        const tx = x2; x2 = x3; x3 = tx;
        const tz = z2; z2 = z3; z3 = tz;
    }
    return n2b(md(x2 * pw(z2, P25519 - 2n)), 32);
}

function newWgKeyPair() {
    const seed = new Uint8Array(32);
    crypto.getRandomValues(seed);
    return { privateKey: b64(seed), publicKey: b64(x25519(seed)) };
}

function buildSec1(seed32, point65) {
    return new Uint8Array([
        0x30, 0x77, 0x02, 0x01, 0x01, 0x04, 0x20, ...seed32,
        0xa0, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
        0xa1, 0x44, 0x03, 0x42, 0x00, ...point65,
    ]);
}

async function newMasqueKeyPair() {
    const kp = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
    const spki = new Uint8Array(await crypto.subtle.exportKey("spki", kp.publicKey));
    const jwk = await crypto.subtle.exportKey("jwk", kp.privateKey);
    const seed = b64url(jwk.d);
    const point65 = spki.slice(spki.length - 65);
    return { sec1B64: b64(buildSec1(seed, point65)), spkiB64: b64(spki) };
}

function assertWgPrivateKey(k) {
    let n = -1;
    try { n = ub64(k).length; } catch { /* 非法 base64 */ }
    if (n !== 32) {
        throw new Error(`WG private-key 必須是 32 位元組 base64，目前 ${n < 0 ? "不是合法 base64" : n + " 位元組"}`
            + (n === 121 ? "（這是 MASQUE 的 P-256 SEC1 私鑰，兩者不通用）" : ""));
    }
}

function pemToB64Der(pem) {
    if (!pem) return "";
    if (!pem.includes("-----")) return pem.replace(/\s+/g, "");
    return pem.replace(/-----[^-]+-----/g, "").replace(/\s+/g, "");
}

/* ============================================================================
 * 7. 註冊 WARP 憑證
 * ========================================================================== */

class RegError extends Error {
    constructor(code, message) {
        super(message);
        this.name = "RegError";
        this.code = code;
    }
}

const buildRegBody = (wgPub) => ({
    key: wgPub,
    install_id: "",
    fcm_token: "",
    tos: new Date().toISOString(),
    model: "PC",
    serial_number: [...crypto.getRandomValues(new Uint8Array(8))]
        .map((b) => b.toString(16).padStart(2, "0")).join(""),
    key_type: "curve25519",
    tunnel_type: "wireguard",
    locale: "en_US",
    warp_enabled: true,
});

function isRateLimited(status, bodyText) {
    return status === 429 || /error code:\s*1015/i.test(bodyText || "");
}

function regProxyOrder() {
    const out = REG_PROXIES.slice();
    const rand = crypto.getRandomValues(new Uint32Array(out.length));
    for (let i = out.length - 1; i > 0; i--) {
        const j = rand[i] % (i + 1);
        const t = out[i];
        out[i] = out[j];
        out[j] = t;
    }
    return out;
}

async function regCall(path, method, body, token, stats) {
    const entries = regProxyOrder();
    let attempts = 0;
    let rateLimited = false;

    for (const base of entries) {
        for (const ep of REG_ENDPOINTS) {
            const headers = {
                "Content-Type": "application/json",
                "User-Agent": ep.ua,
                "CF-Client-Version": ep.ver,
            };
            if (token) headers.Authorization = `Bearer ${token}`;
            if (stats) stats.tries += 1;
            attempts += 1;

            let res = null;
            let bodyText = "";
            try {
                res = await fetch(base + ep.path + path, {
                    method,
                    headers,
                    body: body ? JSON.stringify(body) : undefined,
                });
                bodyText = await res.text();
            } catch {
                break;
            }

            if (isRateLimited(res.status, bodyText)) {
                rateLimited = true;
                continue;
            }
            if (!res.ok) {
                continue;
            }
            try {
                const parsed = JSON.parse(bodyText);
                const data = parsed && typeof parsed === "object"
                    && parsed.result && typeof parsed.result === "object"
                    ? parsed.result
                    : parsed;
                if (!data || typeof data !== "object" || !data.id) continue;
                if (!token && !data.token) continue;
                return data;
            } catch {
                // 非 JSON 回應繼續降級
            }
        }
    }

    throw new RegError(rateLimited ? "RATE_LIMITED" : "FAILED",
        rateLimited
            ? `註冊服務忙碌，請稍後重試（已嘗試 ${attempts} 次）`
            : `註冊服務暫時無法使用，請稍後重試（已嘗試 ${attempts} 次）`);
}

/* ---- reserved 鏈路 ---- */

const WG_RESERVED_FALLBACK = [0, 0, 0];

function parseWgReserved(clientId) {
    if (typeof clientId !== "string") return null;
    const raw = clientId.trim();
    if (!raw) return null;
    try {
        const bytes = ub64(raw);
        if (bytes.length !== 3) return null;
        return [bytes[0], bytes[1], bytes[2]];
    } catch {
        return null;
    }
}

function normalizeWgReserved(value) {
    if (!Array.isArray(value) || value.length !== 3) return null;
    const out = [];
    for (const item of value) {
        const n = typeof item === "number" ? item : Number(item);
        if (!Number.isInteger(n) || n < 0 || n > 255) return null;
        out.push(n);
    }
    return out;
}

function wgReserved(dev) {
    if (!dev || typeof dev !== "object") return [...WG_RESERVED_FALLBACK];
    return normalizeWgReserved(dev.reserved)
        || parseWgReserved(dev.clientId)
        || [...WG_RESERVED_FALLBACK];
}

function extractEndpointHost(raw, fallback = MASQUE_DEFAULT_IP) {
    const s = String(raw || "").trim();
    if (!s) return fallback;
    const bracketed = /^\[([^\]]+)\](?::\d+)?$/.exec(s);
    if (bracketed) return normalizeEndpointHost(bracketed[1]);
    if (isIpv6Address(s)) return normalizeEndpointHost(s);
    const first = s.indexOf(":");
    const last = s.lastIndexOf(":");
    if (first > 0 && first === last) return s.slice(0, first).trim() || fallback;
    return s;
}

async function registerWireguard(stats) {
    const kp = newWgKeyPair();
    const j = await regCall("/reg", "POST", buildRegBody(kp.publicKey), null, stats);
    const clientId = (j.config && typeof j.config.client_id === "string") ? j.config.client_id : "";
    const dev = {
        privateKey: kp.privateKey,
        publicKey: kp.publicKey,
        serverPublicKey: (j.config && j.config.peers && j.config.peers[0] && j.config.peers[0].public_key)
            || WG_SERVER_PUBLIC_KEY,
        addressV4: (j.config && j.config.interface && j.config.interface.addresses
            && j.config.interface.addresses.v4) || "172.16.0.2",
        addressV6: (j.config && j.config.interface && j.config.interface.addresses
            && j.config.interface.addresses.v6) || "",
        reserved: parseWgReserved(clientId) || [...WG_RESERVED_FALLBACK],
        clientId,
        deviceId: j.id,
        token: j.token,
        warpEnabled: !!j.warp_enabled,
        source: "registered",
        ts: Date.now(),
    };
    if (!dev.warpEnabled && dev.deviceId) {
        try {
            await regCall(`/reg/${dev.deviceId}`, "PATCH", { warp_enabled: true }, dev.token, stats);
            dev.warpEnabled = true;
        } catch { /* 保持 false */ }
    }
    return dev;
}

async function registerMasque(stats) {
    const throwaway = newWgKeyPair();
    const j1 = await regCall("/reg", "POST", buildRegBody(throwaway.publicKey), null, stats);

    const kp = await newMasqueKeyPair();
    const j2 = await regCall(`/reg/${j1.id}`, "PATCH", {
        key: kp.spkiB64,
        key_type: "secp256r1",
        tunnel_type: "masque",
    }, j1.token, stats);

    const peer = (j2.config && j2.config.peers && j2.config.peers[0]) || {};
    const ep = peer.endpoint || {};
    const host = extractEndpointHost(ep.v4 || ep.v6, MASQUE_DEFAULT_IP);

    return {
        privateKey: kp.sec1B64,
        publicKey: pemToB64Der(peer.public_key) || EDGE_PUBLIC_KEY_FALLBACK,
        serverV4: host,
        ports: ep.ports || [443],
        addressV4: (j2.config && j2.config.interface && j2.config.interface.addresses
            && j2.config.interface.addresses.v4) || "172.16.0.2",
        addressV6: (j2.config && j2.config.interface && j2.config.interface.addresses
            && j2.config.interface.addresses.v6) || "",
        deviceId: j2.id,
        token: j1.token,
        keyType: j2.key_type,
        tunnelType: j2.tunnel_type,
        source: "registered",
        ts: Date.now(),
    };
}

const PENDING = Object.create(null);

async function dedupe(key, fn) {
    if (PENDING[key]) return PENDING[key];
    const p = (async () => fn())();
    PENDING[key] = p;
    try {
        return await p;
    } finally {
        if (PENDING[key] === p) PENDING[key] = null;
    }
}

function wgSummary(dev) {
    if (!dev) return null;
    return {
        deviceId: maskId(dev.deviceId),
        addressV4: dev.addressV4 || "",
        source: dev.source || "",
        ts: Number(dev.ts) || 0,
    };
}
function masqueSummary(dev) {
    if (!dev) return null;
    return {
        deviceId: maskId(dev.deviceId),
        serverV4: dev.serverV4 || "",
        addressV4: dev.addressV4 || "",
        ts: Number(dev.ts) || 0,
    };
}

async function handleReg(env, request) {
    let payload = {};
    try { payload = await request.json(); } catch { payload = {}; }
    if (!payload || typeof payload !== "object") payload = {};

    const stage = payload.stage === "wg" || payload.stage === "masque" ? payload.stage : "all";
    const started = Date.now();
    const stats = { tries: 0 };
    const errors = [];

    let wgDev = null;
    let masqueDev = null;

    const runWg = async () => {
        try {
            const dev = await dedupe("wg", async () => {
                const d = await registerWireguard(stats);
                const saved = await kvPutJson(env, KV_WG, d);
                if (!saved) errors.push({ stage: "wg", code: "KV_WRITE_FAILED", message: "憑證寫入 KV 失敗" });
                return d;
            });
            wgDev = dev;
        } catch (e) {
            errors.push({ stage: "wg", code: (e && e.code) || "ERROR", message: errText(e) });
        }
    };

    const runMasque = async () => {
        try {
            const dev = await dedupe("masque", async () => {
                const d = await registerMasque(stats);
                const saved = await kvPutJson(env, KV_MASQUE, d);
                if (!saved) errors.push({ stage: "masque", code: "KV_WRITE_FAILED", message: "憑證寫入 KV 失敗" });
                return d;
            });
            masqueDev = dev;
        } catch (e) {
            errors.push({ stage: "masque", code: (e && e.code) || "ERROR", message: errText(e) });
        }
    };

    if (stage === "wg") await runWg();
    else if (stage === "masque") await runMasque();
    else {
        await Promise.all([runWg(), runMasque()]);
    }

    const elapsed = Date.now() - started;
    const wantWg = stage === "wg" || stage === "all";
    const wantMasque = stage === "masque" || stage === "all";
    const gotWg = !!(wgDev || (await kvJson(env, KV_WG)));
    const gotMasque = !!(masqueDev || (await kvJson(env, KV_MASQUE)));

    const anySucceeded = (wantWg && wgDev) || (wantMasque && masqueDev);
    if (!anySucceeded) {
        const rateLimited = errors.some((e) => e.code === "RATE_LIMITED");
        return json({
            ok: false,
            stage,
            error: errors.length ? errors.map((e) => `${e.stage}: ${e.message}`).join(" / ") : "註冊失敗",
            tried: stats.tries,
            tries: errors.map((e) => `${e.stage}[${e.code}] ${e.message}`),
        }, rateLimited ? 429 : 502);
    }

    const body = {
        ok: true,
        stage,
        wg: wgSummary(wgDev || (wantWg ? await kvJson(env, KV_WG) : null)),
        masque: masqueSummary(masqueDev || (wantMasque ? await kvJson(env, KV_MASQUE) : null)),
        tried: stats.tries,
        elapsed,
    };
    if (errors.length) {
        body.partial = true;
        body.errors = errors;
        body.initialized = gotWg && gotMasque;
    }
    return json(body);
}

/* ---- SNI 穩定化 ---- */

const SNI_DOMAINS = [
    "www.temu.com", "m.temu.com", "app.temu.com", "share.temu.com",
    "us.temu.com", "us-ds.temu.com", "uk.temu.com", "eu.temu.com",
    "de.temu.com", "fr.temu.com", "it.temu.com", "es.temu.com",
    "nl.temu.com", "pl.temu.com", "pt.temu.com", "se.temu.com",
    "at.temu.com", "ch.temu.com", "be.temu.com",
    "ca.temu.com", "mx.temu.com", "br.temu.com",
    "au.temu.com", "nz.temu.com", "jp.temu.com", "kr.temu.com",
    "sg.temu.com", "za.temu.com", "qa.temu.com",
    "global.temu.com", "locale.temu.com",
    "gslb.temu.com", "gw-gslb-us.temu.com",
    "gw-us.temu.com", "gw-eu.temu.com", "gw-euo.temu.com", "gw-usg.temu.com",
    "gw-default-us.temu.com", "gw-b-us.temu.com", "us-gw-b.temu.com",
    "gw-c-us.temu.com", "gw-c-us-ds.temu.com", "gw-c-us-isp.temu.com",
    "gw-c-eu.temu.com", "gw-c-eu-ds.temu.com", "gw-c-eu-isp.temu.com", "gw-c-euo.temu.com",
    "gw-c-jp.temu.com", "gw-c-sg.temu.com", "gw-c-br.temu.com", "gw-c-qa.temu.com",
    "gw-cp-us-isp.temu.com",
    "gw-cfile-us.temu.com", "gw-cfile-eu.temu.com",
    "api.temu.com", "api-us.temu.com", "api-usg.temu.com",
    "api-eu.temu.com", "api-euo.temu.com", "openapi.temu.com",
    "seller.temu.com", "seller-eu.temu.com",
    "agentseller.temu.com", "agentseller-us.temu.com", "agentseller-eu.temu.com",
    "agentpartner.temu.com", "supplier.temu.com",
    "partner.temu.com", "influencer-program.temu.com",
    "ads.temu.com", "us.ads.temu.com",
    "adtk-us.temu.com", "adtk-eu.temu.com",
    "matk-us-ds.temu.com", "matk-br-ds.temu.com", "us.matk.temu.com", "ca.matk.temu.com", "br.matk.temu.com",
    "pftk-us.temu.com", "pftk-eu.temu.com", "us.pftk.temu.com", "eu.pftk.temu.com",
    "thtk-us.temu.com", "thtk-eu.temu.com", "thtk-br.temu.com", "us.thtk.temu.com", "eu.thtk.temu.com", "br.thtk.temu.com",
    "gtm.temu.com", "gtm-us.temu.com", "dbm.temu.com",
    "mxmail.temu.com", "mxmail-us.temu.com", "mxmail-usg.temu.com",
    "mxmail-eu.temu.com", "mxmail-in.temu.com",
    "mxmail-market.temu.com", "mxmail-market-us.temu.com", "mxmail-market-or.temu.com",
    "mail-252-217.temu.com", "mail-78-163.temu.com",
    "o1.ptr1163.order.temu.com", "o1.ptr4103.order.temu.com",
    "o2.ptr1101.order.temu.com", "o5.ptr9479.order.temu.com",
    "logistics.temu.com",
    "pos-u.file.temu.com", "pos-eu.file.temu.com",
    "doh.temu.com", "docs.temu.com", "careers.temu.com",
    "jobs.temu.com", "research.temu.com", "tax-da.temu.com",
    "www-cf.temu.com",
];

function stableSni(dev, endpoint) {
    const seed = md5(`${dev.privateKey}|${endpoint.ip}|${endpoint.port}|sni`);
    const idx = parseInt(seed.slice(0, 4), 16) % SNI_DOMAINS.length;
    return SNI_DOMAINS[idx];
}

/* ============================================================================
 * 8. mihomo 訂閱設定
 * ========================================================================== */

const CFG = {
    mtu: 1280,
    dns: ["1.1.1.1", "8.8.8.8"],
    masquePort: 443,
    masqueIpStack: "auto",
    enableIpv6: false,
    endpoints: {
        AmneziaWG: {
            ips: [
                "8.6.112.0/24", "8.34.70.0/24", "8.34.146.0/24", "8.35.211.0/24",
                "8.39.125.0/24", "8.39.204.0/24", "8.39.214.0/24", "8.47.69.0/24",
                "162.159.192.0/24", "162.159.193.0/24", "162.159.195.0/24",
                "188.114.96.0/24", "188.114.97.0/24", "188.114.98.0/24", "188.114.99.0/24",
            ],
            ipv6s: ["2606:4700:d0::/48", "2606:4700:d1::/48"],
            ports: [2408, 500, 1701, 4500],
        },
        MASQUE: {
            ips: ["162.159.198.1", "162.159.198.2", "162.159.199.1", "162.159.199.2"],
            ipv6s: ["2606:4700:103::1", "2606:4700:103::2", "2606:4700:104::1", "2606:4700:104::2"],
            ports: [443, 500, 1701, 4500, 4443, 8443, 8095],
        },
        MASQUE_H2: {
            ips: ["162.159.198.0/24", "162.159.199.0/24"],
            ipv6s: ["2606:4700:103::/48", "2606:4700:104::/48"],
            ports: [443, 500, 1701, 4500, 4443, 8443, 8095],
        },
    },
};

const PROTOCOL_AWG = "AmneziaWG";
const PROTOCOL_H2 = "MASQUE_H2";
const PROTOCOL_H3 = "MASQUE_H3";
const PROTOCOL_ORDER = [PROTOCOL_AWG, PROTOCOL_H2, PROTOCOL_H3];
const PORT_MIN = 1;
const PORT_MAX = 65535;
const AWG_DEFAULT_PORT = 2408;
const MASQUE_DEFAULT_PORT = 443;
const AWG_DEFAULT_IP = "162.159.192.1";
const MASQUE_DEFAULT_IP = "162.159.198.2";
const MASQUE_ENDPOINT_KEY = "MASQUE";
const IPV4_OCTET_COUNT = 4;
const IPV4_OCTET_MAX = 255;
const IPV4_PREFIX_MAX = 32;
const UINT32_SPACE = 4294967296;

const MIHOMO_SELECT_GROUP = "🌐节点选择";
const MIHOMO_AUTO_GROUP = "♻️延迟选优";
const MIHOMO_LANDING_GROUP = "🏠 落地选择";

const IPS_JSON_FILE = "ips.json";
const IPS_JSON_TIMEOUT_MS = 3000;
const IPS_JSON_KEY_RE = /^[A-Za-z0-9][A-Za-z0-9_-]*$/;

const MIHOMO_TEMPLATE = `
mixed-port: 7890
allow-lan: false
mode: rule
log-level: info
ipv6: false
unified-delay: true
tcp-concurrent: true
find-process-mode: strict
external-controller: 127.0.0.1:9090

profile:
  store-selected: true
  store-fake-ip: true

geox-url:
  geoip: "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/geoip.dat"
  geosite: "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/geosite.dat"
  mmdb: "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/country.mmdb"
geo-auto-update: true
geo-update-interval: 24

dns:
  enable: true
  ipv6: false
  listen: 127.0.0.1:1053
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  fake-ip-filter:
    - "+.lan"
    - "+.local"
    - "+.localhost"
    - "localhost.ptlogin2.qq.com"
    - "+.ntp.org"
    - "time.*.com"
    - "+.stun.*"
  default-nameserver:
    - 223.5.5.5
    - 119.29.29.29
  nameserver:
    - https://dns.alidns.com/dns-query
    - https://doh.pub/dns-query
  proxy-server-nameserver:
    - 223.5.5.5
    - 119.29.29.29
  nameserver-policy:
    "geosite:cn":
      - https://dns.alidns.com/dns-query
      - https://doh.pub/dns-query
    "geosite:geolocation-!cn":
      - https://cloudflare-dns.com/dns-query
      - https://dns.google/dns-query

tun:
  enable: false
  stack: mixed
  auto-route: true
  auto-detect-interface: true
  dns-hijack:
    - "any:53"
    - "tcp://any:53"

sniffer:
  enable: true
  force-dns-mapping: true
  parse-pure-ip: true
  override-destination: false
  sniff:
    HTTP:
      ports: [80, 8080-8880]
    TLS:
      ports: [443, 8443]
    QUIC:
      ports: [443, 8443]
  skip-domain:
    - "Mijia Cloud"
    - "+.push.apple.com"

proxies:
  __PROXIES__
  __VPNGATE_PROXIES__

proxy-groups:
  - name: "${MIHOMO_SELECT_GROUP}"
    type: select
    proxies: ["${MIHOMO_AUTO_GROUP}", __NODE_NAMES__, DIRECT]
  - name: "${MIHOMO_AUTO_GROUP}"
    type: url-test
    url: "https://www.gstatic.com/generate_204"
    interval: 150
    tolerance: 50
    proxies: [__NODE_NAMES__]
  - name: "${MIHOMO_LANDING_GROUP}"
    type: select
    proxies: __LANDING_PROXIES__

rule-providers:
  lan-ip:
    type: http
    behavior: ipcidr
    format: yaml
    interval: 86400
    proxy: DIRECT
    path: ./ruleset/lan-ip.yaml
    url: "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geoip/private.yaml"
  private:
    type: http
    behavior: domain
    format: yaml
    interval: 86400
    proxy: DIRECT
    path: ./ruleset/private.yaml
    url: "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/private.yaml"
  ads:
    type: http
    behavior: domain
    format: yaml
    interval: 86400
    proxy: DIRECT
    path: ./ruleset/ads.yaml
    url: "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/category-ads-all.yaml"
  cn-domain:
    type: http
    behavior: domain
    format: yaml
    interval: 86400
    proxy: DIRECT
    path: ./ruleset/cn-domain.yaml
    url: "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/cn.yaml"
  cn-ip:
    type: http
    behavior: ipcidr
    format: yaml
    interval: 86400
    proxy: DIRECT
    path: ./ruleset/cn-ip.yaml
    url: "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geoip/cn.yaml"
  proxy-domain:
    type: http
    behavior: domain
    format: yaml
    interval: 86400
    proxy: DIRECT
    path: ./ruleset/proxy-domain.yaml
    url: "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/geolocation-!cn.yaml"

rules:
  - RULE-SET,lan-ip,DIRECT,no-resolve
  - RULE-SET,private,DIRECT
  - RULE-SET,ads,REJECT
  - RULE-SET,cn-domain,DIRECT
  - RULE-SET,cn-ip,DIRECT,no-resolve
  - RULE-SET,proxy-domain,${MIHOMO_LANDING_GROUP}
  - GEOIP,CN,DIRECT
  - MATCH,${MIHOMO_LANDING_GROUP}
`;

const withMask = (addr, mask) => (!addr ? "" : addr.includes("/") ? addr : addr + mask);

function appendDialerProxy(dialerProxy) {
    const value = typeof dialerProxy === "string" ? dialerProxy.trim() : "";
    return value ? `\n    dialer-proxy: ${JSON.stringify(value)}` : "";
}

function yamlEndpointHost(ip) {
    const host = normalizeEndpointHost(ip);
    if (!host.includes(":")) return host;
    if (host.startsWith(":") || host.endsWith(":") || /^\d+(?::\d+)+$/.test(host)) {
        return JSON.stringify(host);
    }
    return host;
}

function normalizePort(value) {
    if (typeof value !== "number" && typeof value !== "string") return 0;
    const text = String(value).trim();
    if (!/^\d{1,5}$/.test(text)) return 0;
    const port = Number(text);
    if (port < PORT_MIN || port > PORT_MAX) return 0;
    return port;
}

function parseEndpoint(endpoint, defaultPort, fallback) {
    let ip = "";
    let portRaw;

    if (typeof endpoint === "string") {
        const text = endpoint.trim();
        if (text) {
            const bracketed = /^\[([^\]]+)\](?::([^:]*))?$/.exec(text);
            if (bracketed) {
                ip = bracketed[1].trim();
                portRaw = bracketed[2];
            } else {
                const first = text.indexOf(":");
                const last = text.lastIndexOf(":");
                if (first === -1) ip = text;
                else if (first === last) {
                    ip = text.slice(0, first).trim();
                    portRaw = text.slice(first + 1).trim();
                } else ip = text;
            }
        }
    } else if (endpoint && typeof endpoint === "object") {
        ip = typeof endpoint.ip === "string" ? endpoint.ip.trim() : "";
        portRaw = endpoint.port;
    }

    const port = normalizePort(portRaw) || normalizePort(defaultPort) || fallback.port;
    if (!ip || /\s/.test(ip)) return { ip: fallback.ip, port };
    return { ip, port };
}

function explicitPortOf(entry) {
    if (typeof entry === "string") {
        const text = entry.trim();
        if (!text) return 0;
        const bracketed = /^\[([^\]]+)\](?::([^:]*))?$/.exec(text);
        if (bracketed) return normalizePort(bracketed[2]);
        const first = text.indexOf(":");
        const last = text.lastIndexOf(":");
        if (first === -1 || first !== last || first <= 0) return 0;
        return normalizePort(text.slice(first + 1));
    }
    if (entry && typeof entry === "object") return normalizePort(entry.port);
    return 0;
}

function defaultEndpoint(protocol, masque) {
    if (protocol === PROTOCOL_AWG) return { ip: AWG_DEFAULT_IP, port: AWG_DEFAULT_PORT };
    return {
        ip: (masque && masque.serverV4) || MASQUE_DEFAULT_IP,
        port: normalizePort(CFG.masquePort) || MASQUE_DEFAULT_PORT,
    };
}

function isPlainObject(value) {
    return !!value && typeof value === "object" && !Array.isArray(value);
}

function normalizeIpv6s(value) {
    return Array.isArray(value) && value.length > 0 ? value.slice() : null;
}

function pickRemoteEndpoints(data) {
    if (!isPlainObject(data)) return null;
    const picked = {};
    let count = 0;
    for (const key of Object.keys(data)) {
        if (!IPS_JSON_KEY_RE.test(key)) continue;
        const block = data[key];
        if (!isPlainObject(block)) continue;
        if (!Array.isArray(block.ips) || block.ips.length === 0) continue;
        if (!Array.isArray(block.ports) || block.ports.length === 0) continue;
        const item = { ips: block.ips.slice() };
        const ipv6s = normalizeIpv6s(block.ipv6s);
        if (ipv6s) item.ipv6s = ipv6s;
        item.ports = block.ports.slice();
        picked[key] = item;
        count += 1;
    }
    return count ? picked : null;
}

async function fetchRemoteEndpoints(env, ua = "") {
    const headers = {};
    if (typeof ua === "string" && ua) headers["User-Agent"] = ua;
    const controller = new AbortController();
    const timer = setTimeout(() => {
        try { controller.abort(); } catch { /* 忽略 */ }
    }, IPS_JSON_TIMEOUT_MS);
    try {
        const res = await fetch(`${rawBase(env)}/${IPS_JSON_FILE}`, {
            method: "GET",
            headers,
            signal: controller.signal,
        });
        if (!res || !res.ok) return null;
        const data = await res.json();
        return pickRemoteEndpoints(data);
    } catch {
        return null;
    } finally {
        clearTimeout(timer);
    }
}

async function resolveEndpoints(env, ua = "") {
    const base = isPlainObject(CFG.endpoints) ? CFG.endpoints : {};
    const remote = await fetchRemoteEndpoints(env, ua);
    const merged = { ...base, ...(remote || {}) };
    const hasOwn = (obj, key) => Object.prototype.hasOwnProperty.call(obj, key);
    if (remote && hasOwn(remote, MASQUE_ENDPOINT_KEY)) {
        for (const protocol of [PROTOCOL_H2, PROTOCOL_H3]) {
            if (!hasOwn(remote, protocol)) delete merged[protocol];
        }
    }
    return merged;
}

function endpointConfig(protocol, endpoints = CFG.endpoints) {
    const all = isPlainObject(endpoints) ? endpoints : {};
    const own = all[protocol];
    if (isPlainObject(own)) return own;
    if (protocol === PROTOCOL_AWG) return null;
    const shared = all[MASQUE_ENDPOINT_KEY];
    return isPlainObject(shared) ? shared : null;
}

function parseIpv4(text) {
    if (typeof text !== "string") return null;
    const parts = text.split(".");
    if (parts.length !== IPV4_OCTET_COUNT) return null;
    let value = 0;
    for (const part of parts) {
        if (!/^\d{1,3}$/.test(part)) return null;
        const octet = Number(part);
        if (octet > IPV4_OCTET_MAX) return null;
        value = value * 256 + octet;
    }
    return value >>> 0;
}

function formatIpv4(value) {
    const n = value >>> 0;
    return [n >>> 24, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff].join(".");
}

function randomUint32Below(size) {
    const span = Math.floor(Number(size));
    if (!(span > 1)) return 0;
    const limit = Math.floor(UINT32_SPACE / span) * span;
    const buf = new Uint32Array(1);
    for (;;) {
        crypto.getRandomValues(buf);
        const r = buf[0];
        if (r < limit) return r % span;
    }
}

function randomIpFromCidr(text) {
    if (typeof text !== "string") return null;
    const match = /^([^/\s]+)\/(\d{1,2})$/.exec(text.trim());
    if (!match) return null;
    const base = parseIpv4(match[1]);
    if (base === null) return null;
    const prefix = Number(match[2]);
    if (!Number.isInteger(prefix) || prefix < 0 || prefix > IPV4_PREFIX_MAX) return null;
    const hostBits = IPV4_PREFIX_MAX - prefix;
    const size = Math.pow(2, hostBits);
    const hostMask = size - 1;
    const network = ((base & ~hostMask) >>> 0);
    const usableStart = prefix <= 30 ? 1 : 0;
    const usableCount = prefix <= 30 ? size - 2 : size;
    if (usableCount <= 0) return null;
    const offset = usableStart + randomUint32Below(usableCount);
    return formatIpv4((network + offset) >>> 0);
}

function parseIpv6BigInt(text) {
    if (typeof text !== "string") return null;
    let s = text.trim().toLowerCase();
    if (s.startsWith("[") && s.endsWith("]")) s = s.slice(1, -1);
    if (!s || /\s/.test(s) || s.includes("%")) return null;
    if (s.includes(".")) {
        const lastColon = s.lastIndexOf(":");
        if (lastColon < 0) return null;
        if (s.slice(0, lastColon).includes(".")) return null;
        if (!s.slice(lastColon + 1).includes(".")) return null;
    }
    const parsePart = (part) => {
        if (part === "") return [];
        const segs = part.split(":");
        const out = [];
        for (let i = 0; i < segs.length; i += 1) {
            const seg = segs[i];
            if (!seg) return null;
            if (seg.includes(".")) {
                if (i !== segs.length - 1) return null;
                const v4 = parseIpv4(seg);
                if (v4 === null) return null;
                if (seg.split(".").some((p) => p.length > 1 && p.startsWith("0"))) return null;
                out.push((v4 >>> 16) & 0xffff, v4 & 0xffff);
            } else {
                if (!/^[0-9a-f]{1,4}$/.test(seg)) return null;
                out.push(parseInt(seg, 16));
            }
        }
        return out;
    };
    const halves = s.split("::");
    let groups;
    if (halves.length > 2) return null;
    if (halves.length === 2) {
        const left = parsePart(halves[0]);
        const right = parsePart(halves[1]);
        if (!left || !right) return null;
        const missing = 8 - (left.length + right.length);
        if (missing < 1) return null;
        groups = [...left, ...new Array(missing).fill(0), ...right];
    } else {
        const all = parsePart(s);
        if (!all || all.length !== 8) return null;
        groups = all;
    }
    let value = 0n;
    for (const g of groups) value = (value << 16n) | BigInt(g);
    return value;
}

function formatIpv6(value) {
    let n = BigInt(value) & ((1n << 128n) - 1n);
    const groups = new Array(8);
    for (let i = 7; i >= 0; i -= 1) {
        groups[i] = Number(n & 0xffffn);
        n >>= 16n;
    }
    let bestStart = -1;
    let bestLen = 0;
    for (let i = 0; i < 8;) {
        if (groups[i] !== 0) { i += 1; continue; }
        let j = i;
        while (j < 8 && groups[j] === 0) j += 1;
        if (j - i > bestLen) { bestStart = i; bestLen = j - i; }
        i = j;
    }
    if (bestLen < 2) return groups.map((g) => g.toString(16)).join(":");
    const left = groups.slice(0, bestStart).map((g) => g.toString(16)).join(":");
    const right = groups.slice(bestStart + bestLen).map((g) => g.toString(16)).join(":");
    return `${left}::${right}`;
}

function isIpv6Address(text) {
    if (typeof text !== "string") return false;
    const s = text.trim();
    if (!s || !s.includes(":")) return false;
    return parseIpv6BigInt(s) !== null;
}

function normalizeEndpointHost(ip) {
    const value = isIpv6Address(ip) ? parseIpv6BigInt(ip) : null;
    return value === null ? String(ip) : formatIpv6(value);
}

function randomIpv6FromCidr(text) {
    if (typeof text !== "string") return null;
    const match = /^([^/\s]+)\/(\d{1,3})$/.exec(text.trim());
    if (!match) return null;
    const base = parseIpv6BigInt(match[1]);
    if (base === null) return null;
    const prefix = Number(match[2]);
    if (!Number.isInteger(prefix) || prefix < 0 || prefix > 128) return null;
    const hostBits = 128 - prefix;
    if (hostBits === 0) return formatIpv6(base);
    const allOnes = (1n << 128n) - 1n;
    const hostMask = (1n << BigInt(hostBits)) - 1n;
    const network = base & (allOnes ^ hostMask);
    const byteLen = Math.ceil(hostBits / 8);
    const bytes = new Uint8Array(byteLen);
    crypto.getRandomValues(bytes);
    let rand = 0n;
    for (const b of bytes) rand = (rand << 8n) | BigInt(b);
    rand &= hostMask;
    if (rand === 0n) rand = 1n;
    return formatIpv6(network | rand);
}

function expandEndpoints(protocol, masque, endpoints = CFG.endpoints, includeIpv6 = false) {
    const fallback = defaultEndpoint(protocol, masque);
    const config = endpointConfig(protocol, endpoints);
    const rawIps = config && Array.isArray(config.ips) ? config.ips : [];
    const rawPorts = config && Array.isArray(config.ports) ? config.ports : [];
    const list = expandEndpointEntries(rawIps, rawPorts, fallback);
    if (!includeIpv6) return list;
    const ipv6s = config ? normalizeIpv6s(config.ipv6s) : null;
    if (!ipv6s) return list;
    return list.concat(expandEndpointEntries(ipv6s, rawPorts, fallback, { ipv6: true }));
}

function expandEndpointEntries(rawIps, rawPorts, fallback, { ipv6 = false } = {}) {
    const ips = rawIps.length ? rawIps : [fallback.ip];
    const ports = rawPorts.length ? rawPorts : [fallback.port];
    const list = [];
    for (const ip of ips) {
        const presetPort = explicitPortOf(ip);
        const ipOnly = parseEndpoint(ip, fallback.port, fallback).ip;
        let resolvedIp;
        if (ipOnly.includes("/")) {
            resolvedIp = ipv6 ? randomIpv6FromCidr(ipOnly) : randomIpFromCidr(ipOnly);
            if (!resolvedIp) {
                if (ipv6) continue;
                resolvedIp = fallback.ip;
            }
        } else {
            resolvedIp = ipOnly;
            if (ipv6 && !isIpv6Address(resolvedIp)) continue;
        }
        resolvedIp = normalizeEndpointHost(resolvedIp);
        if (presetPort > 0) {
            list.push(parseEndpoint({ ip: resolvedIp, port: presetPort }, fallback.port, fallback));
            continue;
        }
        for (const port of ports) {
            list.push(parseEndpoint({ ip: resolvedIp, port }, fallback.port, fallback));
        }
    }
    return list;
}

function endpointNodeCount(entry, portCount) {
    return explicitPortOf(entry) > 0 ? 1 : portCount;
}

function 統計節點數(endpoints = CFG.endpoints) {
    const counts = {};
    let total = 0;
    for (const protocol of PROTOCOL_ORDER) {
        const config = endpointConfig(protocol, endpoints);
        const rawIps = config && Array.isArray(config.ips) ? config.ips : [];
        const rawPorts = config && Array.isArray(config.ports) ? config.ports : [];
        const entries = rawIps.length ? rawIps : [null];
        const portCount = rawPorts.length ? rawPorts.length : 1;
        let count = 0;
        for (const entry of entries) count += endpointNodeCount(entry, portCount);
        counts[protocol] = count;
        total += count;
    }
    return { ok: true, ...counts, total };
}

function uniqueNodeName(used, base) {
    if (!used.has(base)) { used.add(base); return base; }
    for (let i = 2; i <= 99; i += 1) {
        const candidate = `${base}-${i}`;
        if (!used.has(candidate)) { used.add(candidate); return candidate; }
    }
    throw new Error(`節點名稱衝突過多，無法為 ${base} 分配唯一名稱`);
}

const AWG_I1_PROFILES = [
    { host: "www.cloudflare.com", ips: ["104.16.123.96", "104.16.124.96"] },
    { host: "www.ifanr.com", ips: ["172.66.132.166", "172.66.140.72"] },
    { host: "www.made-in-china.com", ips: ["104.18.15.186", "104.18.14.186"] },
    { host: "www.shopify.com", ips: ["104.18.42.163", "172.64.145.93"] },
    { host: "www.canva.com", ips: ["104.16.102.112", "104.16.103.112"] },
    { host: "www.udemy.com", ips: ["104.16.142.237", "104.16.143.237"] },
    { host: "www.paypal.com", ips: ["104.18.6.168", "104.18.7.168"] },
    { host: "www.digitalocean.com", ips: ["104.19.174.68", "104.19.173.68"] },
    { host: "www.namecheap.com", ips: ["104.19.251.10", "104.19.250.10"] },
    { host: "www.gitlab.com", ips: ["172.65.251.78"] },
    { host: "www.shein.com", ips: ["104.18.0.237", "104.18.1.237"] },
];
const AWG_I1_TTL = [60, 120, 300, 600, 900, 1800, 3600];

function awgObfsFields(dev, endpoint) {
    const seed = md5(`${dev.privateKey}|${endpoint.ip}|${endpoint.port}|awg-obfs`);
    const pick = (start, span) => parseInt(seed.slice(start, start + 4), 16) % span;
    const jc = 4 + pick(0, 3);
    const jmin = 10 + pick(4, 41);
    const jmax = jmin + 20 + pick(8, 81 - jmin);
    const profile = AWG_I1_PROFILES[pick(12, AWG_I1_PROFILES.length)];
    const ip = profile.ips[pick(16, profile.ips.length)].split(".").map(Number);
    const ttl = AWG_I1_TTL[pick(20, AWG_I1_TTL.length)];
    const pkt = [0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00];
    for (const label of profile.host.split(".")) {
        pkt.push(label.length);
        for (let i = 0; i < label.length; i++) pkt.push(label.charCodeAt(i));
    }
    pkt.push(0x00, 0x00, 0x01, 0x00, 0x01);
    pkt.push(0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01);
    pkt.push((ttl >>> 24) & 255, (ttl >>> 16) & 255, (ttl >>> 8) & 255, ttl & 255, 0x00, 0x04);
    pkt.push(ip[0], ip[1], ip[2], ip[3]);
    const hex = pkt.map((b) => (b & 255).toString(16).padStart(2, "0")).join("");
    return { jc, jmin, jmax, s1: 0, s2: 0, h1: 1, h2: 2, h3: 3, h4: 4, i1: `<r 2><b 0x${hex}>` };
}

function awgObfsOption(dev, endpoint) {
    const f = awgObfsFields(dev, endpoint);
    return `{jc: ${f.jc}, jmin: ${f.jmin}, jmax: ${f.jmax}, s1: ${f.s1}, s2: ${f.s2}, `
        + `h1: ${f.h1}, h2: ${f.h2}, h3: ${f.h3}, h4: ${f.h4}, i1: "${f.i1}"}`;
}

function GetAmneziaWG(dev, endpoint, name = PROTOCOL_AWG, dialerProxy = "") {
    assertWgPrivateKey(dev.privateKey);
    const fallback = defaultEndpoint(PROTOCOL_AWG, undefined);
    const target = parseEndpoint(endpoint, fallback.port, fallback);
    const v6 = CFG.enableIpv6 && dev.addressV6 ? `\n    ipv6: ${withMask(dev.addressV6, "/128")}` : "";
    const allowed = v6 ? "['0.0.0.0/0', '::/0']" : "['0.0.0.0/0']";
    const reserved = wgReserved(dev).join(", ");
    return `
  - name: ${JSON.stringify(String(name))}
    type: wireguard
    private-key: "${dev.privateKey}"${v6}
    ip: 172.16.0.2
    peers:
      - server: ${yamlEndpointHost(target.ip)}
        port: ${target.port}
        public-key: "${dev.serverPublicKey || WG_SERVER_PUBLIC_KEY}"
        reserved: [${reserved}]
        allowed-ips: ${allowed}
        persistent-keepalive: 25
    amnezia-wg-option: ${awgObfsOption(dev, target)}
    mtu: ${CFG.mtu}
    udp: true
    remote-dns-resolve: true
    dns: [ ${CFG.dns.join(", ")} ]${appendDialerProxy(dialerProxy)}
`;
}

function masqueNode(dev, endpoint, name, network, dialerProxy = "") {
    if (!dev || !dev.publicKey) throw new Error("MASQUE 裝置缺少邊緣公鑰，無法 pinning");
    const protocol = network === "h2" ? PROTOCOL_H2 : PROTOCOL_H3;
    const fallback = defaultEndpoint(protocol, dev);
    const target = parseEndpoint(endpoint, fallback.port, fallback);
    const v6 = CFG.enableIpv6 && dev.addressV6 ? `\n    ipv6: ${withMask(dev.addressV6, "/128")}` : "";
    const ipStackMode = /^(auto|mips|system|mixed|gvisor)$/i.test(String(CFG.masqueIpStack || ""))
        ? String(CFG.masqueIpStack).toLowerCase()
        : "auto";
    return `
  - name: ${JSON.stringify(String(name))}
    type: masque
    server: ${yamlEndpointHost(target.ip)}
    port: ${target.port}${network === "h2" ? "\n    network: h2" : ""}
    uri: ${EDGE_URI}
    sni: ${stableSni(dev, target)}
    private-key: "${dev.privateKey}"
    public-key: "${dev.publicKey}"${v6}
    ip: ${withMask(dev.addressV4, "/32")}
    congestion-controller: bbr
    ip-stack:
      mode: ${ipStackMode}
    handshake-timeout: 5
    mtu: ${CFG.mtu}
    udp: true
    remote-dns-resolve: true
    dns: [ ${CFG.dns.join(", ")} ]${appendDialerProxy(dialerProxy)}
`;
}

function GetMASQUEH3(dev, endpoint, name = PROTOCOL_H3, dialerProxy = "") { return masqueNode(dev, endpoint, name, "quic", dialerProxy); }
function GetMASQUEH2(dev, endpoint, name = PROTOCOL_H2, dialerProxy = "") { return masqueNode(dev, endpoint, name, "h2", dialerProxy); }

function renderProxy(protocol, wg, masque, endpoint, name) {
    if (protocol === PROTOCOL_AWG) return GetAmneziaWG(wg, endpoint, name);
    if (protocol === PROTOCOL_H2) return GetMASQUEH2(masque, endpoint, name);
    return GetMASQUEH3(masque, endpoint, name);
}

function 生成proxies(wg, masque, endpoints = CFG.endpoints, includeIpv6 = false) {
    const used = new Set();
    const nodeNames = [];
    const blocks = [];
    for (const protocol of PROTOCOL_ORDER) {
        if (protocol === PROTOCOL_AWG && !wg) continue;
        if (protocol !== PROTOCOL_AWG && !masque) continue;
        expandEndpoints(protocol, masque, endpoints, includeIpv6).forEach((endpoint, index) => {
            const baseName = `${protocol}-${index + 1}`;
            const name = uniqueNodeName(used, baseName);
            nodeNames.push(name);
            blocks.push(renderProxy(protocol, wg, masque, endpoint, name));
        });
    }
    return { proxies: blocks.join(""), nodeNames };
}

function renderNodeNames(nodeNames) {
    const names = Array.isArray(nodeNames) ? nodeNames : [];
    return names.map((n) => JSON.stringify(String(n))).join(", ");
}

function renderLandingProxies(vpnGateNames) {
    const names = Array.isArray(vpnGateNames) ? vpnGateNames : [];
    const items = [JSON.stringify(MIHOMO_SELECT_GROUP)];
    for (const name of names) {
        const text = name === null || name === undefined ? "" : String(name);
        if (!text) continue;
        items.push(JSON.stringify(text));
    }
    return `[${items.join(", ")}]`;
}

function unquoteYamlScalar(raw) {
    const s = String(raw || "").trim();
    if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
        try {
            if (s.startsWith('"')) return JSON.parse(s);
            return s.slice(1, -1).replace(/''/g, "'");
        } catch {
            return s.slice(1, -1);
        }
    }
    return s;
}

function sanitizeYamlDialerProxy(yamlText) {
    const lines = String(yamlText || "").split("\n");
    const validTargets = new Set(["DIRECT", "REJECT"]);
    const groupNames = [];
    let section = "";

    for (const line of lines) {
        const topKey = /^([A-Za-z0-9_-]+)\s*:/.exec(line);
        if (topKey && !/^\s/.test(line)) {
            section = topKey[1];
            continue;
        }
        const nameMatch = /^\s*-\s*name:\s*(.+?)\s*$/.exec(line);
        if (nameMatch) {
            const targetName = unquoteYamlScalar(nameMatch[1]);
            if (targetName) {
                validTargets.add(targetName);
                if (section === "proxy-groups") groupNames.push(targetName);
            }
        }
    }

    const fallbackGroup =
        (groupNames.includes(MIHOMO_SELECT_GROUP) && MIHOMO_SELECT_GROUP) ||
        (groupNames.includes(MIHOMO_AUTO_GROUP) && MIHOMO_AUTO_GROUP) ||
        groupNames[0] ||
        null;

    const out = [];
    section = "";
    let currentProxyName = "";
    for (const line of lines) {
        const topKey = /^([A-Za-z0-9_-]+)\s*:/.exec(line);
        if (topKey && !/^\s/.test(line)) {
            section = topKey[1];
            currentProxyName = "";
            out.push(line);
            continue;
        }
        const nameMatch = /^\s*-\s*name:\s*(.+?)\s*$/.exec(line);
        if (nameMatch && section === "proxies") {
            currentProxyName = unquoteYamlScalar(nameMatch[1]);
            out.push(line);
            continue;
        }
        const dialerMatch = /^(\s*dialer-proxy:\s*)(.+?)\s*$/.exec(line);
        if (dialerMatch && section === "proxies") {
            const prefix = dialerMatch[1];
            const dialerTarget = unquoteYamlScalar(dialerMatch[2]);
            const ok = dialerTarget && dialerTarget !== currentProxyName && validTargets.has(dialerTarget);
            if (ok) {
                out.push(line);
            } else if (fallbackGroup && fallbackGroup !== currentProxyName) {
                out.push(`${prefix}${JSON.stringify(fallbackGroup)}`);
            }
            continue;
        }
        out.push(line);
    }
    return out.join("\n");
}

function sanitizeYamlIpStack(yamlText) {
    const mode = /^(auto|mips|system|mixed|gvisor)$/i.test(String(CFG.masqueIpStack || ""))
        ? String(CFG.masqueIpStack).toLowerCase()
        : "auto";
    if (mode === "gvisor") return String(yamlText || "");
    return String(yamlText || "").replace(
        /^(\s*mode:\s*)["']?gvisor["']?\s*$/gim,
        `$1${mode}`
    );
}

function renderMihomoConfig(template, { proxies, nodeNames, vpnGateProxies = "", vpnGateNames = [] }) {
    if (!proxies || !proxies.trim()) throw new Error("proxies block is empty");
    const names = renderNodeNames(nodeNames);
    const landing = renderLandingProxies(vpnGateNames);
    const gateBlock = (vpnGateProxies === null || vpnGateProxies === undefined ? "" : String(vpnGateProxies))
        .trimEnd()
        .replace(/^\n/, "");
    const lines = [];
    for (const line of String(template).split("\n")) {
        if (/^\s*#/.test(line)) { lines.push(line); continue; }
        if (line.trim() === "__PROXIES__") { lines.push(proxies.trimEnd().replace(/^\n/, "")); continue; }
        if (line.trim() === "__VPNGATE_PROXIES__") {
            if (gateBlock) { lines.push(""); lines.push(gateBlock); }
            continue;
        }
        lines.push(line.split("__NODE_NAMES__").join(names).split("__LANDING_PROXIES__").join(landing));
    }
    const out = sanitizeYamlIpStack(sanitizeYamlDialerProxy(lines.join("\n")));
    const dataLines = out.split("\n").filter((l) => !/^\s*#/.test(l)).join("\n");
    if (/__[A-Z0-9_]+__/.test(dataLines)) throw new Error("subscription template not fully rendered");
    return out;
}

function 生成完整設定(wg, masque, vpnGateNodes = [], endpoints = CFG.endpoints, includeIpv6 = false) {
    const { proxies, nodeNames } = 生成proxies(wg, masque, endpoints, includeIpv6);
    const gate = Array.isArray(vpnGateNodes) ? vpnGateNodes : [];
    const vpnGateProxies = gate.map(renderVpnGateProxy).join("\n");
    const vpnGateNames = gate.map((node) => String(node.name));
    return renderMihomoConfig(MIHOMO_TEMPLATE, { proxies, nodeNames, vpnGateProxies, vpnGateNames });
}

/* 8.1 Shadowrocket */
const SR_TUNNEL_IP = "172.16.0.2";
const SR_KEEPALIVE = 25;
const SR_CONGESTION = "bbr";
const SR_FLAG = "CDN";
const SR_AWG_RANDOM_TRAILERS = "false";
const SR_AWG_DISABLE_COOKIES = "false";

function encodeSrValue(value) {
    return encodeURIComponent(String(value === null || value === undefined ? "" : value))
        .replace(/%2F/g, "/")
        .replace(/%2C/g, ",")
        .replace(/%3A/g, ":");
}

function srHostPort(endpoint) {
    const host = normalizeEndpointHost(endpoint.ip);
    return `${host.includes(":") ? `[${host}]` : host}:${endpoint.port}`;
}

function shadowrocketWgLink(dev, endpoint, name) {
    assertWgPrivateKey(dev.privateKey);
    const fallback = defaultEndpoint(PROTOCOL_AWG, undefined);
    const target = parseEndpoint(endpoint, fallback.port, fallback);
    const fields = awgObfsFields(dev, target);
    const obfsParam = encodeSrValue(JSON.stringify({
        jc: String(fields.jc), jmin: String(fields.jmin), jmax: String(fields.jmax),
        s1: String(fields.s1), s2: String(fields.s2),
        h1: String(fields.h1), h2: String(fields.h2), h3: String(fields.h3), h4: String(fields.h4),
        i1: String(fields.i1),
        random_trailers: SR_AWG_RANDOM_TRAILERS,
        disable_cookies: SR_AWG_DISABLE_COOKIES,
    }));
    const reserved = wgReserved(dev).join(",");
    const query = [
        `publicKey=${encodeSrValue(dev.serverPublicKey || WG_SERVER_PUBLIC_KEY)}`,
        `privateKey=${encodeSrValue(dev.privateKey)}`,
        `ip=${SR_TUNNEL_IP}`,
        `mtu=${CFG.mtu}`,
        `dns=${encodeSrValue(CFG.dns.join(","))}`,
        `keepalive=${SR_KEEPALIVE}`,
        "udp=1",
        `reserved=${encodeSrValue(reserved)}`,
        "obfs=amneziawg",
        `obfsParam=${obfsParam}`,
        `flag=${SR_FLAG}`,
    ];
    return `wg://${srHostPort(target)}?${query.join("&")}#${encodeURIComponent(String(name))}`;
}

function shadowrocketMasqueLink(dev, endpoint, name, network) {
    if (!dev || !dev.publicKey) throw new Error("MASQUE 裝置缺少邊緣公鑰，無法 pinning");
    const protocol = network === "h2" ? PROTOCOL_H2 : PROTOCOL_H3;
    const fallback = defaultEndpoint(protocol, dev);
    const target = parseEndpoint(endpoint, fallback.port, fallback);
    const ipText = String(dev.addressV4 || "").split("/")[0].trim();
    const ip = ipText || SR_TUNNEL_IP;
    const query = [
        `publicKey=${encodeSrValue(pemToB64Der(dev.publicKey))}`,
        `privateKey=${encodeSrValue(pemToB64Der(dev.privateKey))}`,
        `ip=${ip}`,
        `mtu=${CFG.mtu}`,
        `dns=${encodeSrValue(CFG.dns.join(","))}`,
        "udp=1",
        `cc=${SR_CONGESTION}`,
        `sni=${encodeSrValue(stableSni(dev, target))}`,
        `uri=${encodeSrValue(EDGE_URI)}`,
    ];
    if (network === "h2") query.push("h2=1");
    query.push(`flag=${SR_FLAG}`);
    return `masque://${srHostPort(target)}?${query.join("&")}#${encodeURIComponent(String(name))}`;
}

function 生成Shadowrocket連結(wg, masque, endpoints = CFG.endpoints, includeIpv6 = false) {
    const used = new Set();
    const links = [];
    for (const protocol of PROTOCOL_ORDER) {
        if (protocol === PROTOCOL_AWG && !wg) continue;
        if (protocol !== PROTOCOL_AWG && !masque) continue;
        expandEndpoints(protocol, masque, endpoints, includeIpv6).forEach((endpoint, index) => {
            const name = uniqueNodeName(used, `${protocol}-${index + 1}`);
            if (protocol === PROTOCOL_AWG) links.push(shadowrocketWgLink(wg, endpoint, name));
            else links.push(shadowrocketMasqueLink(masque, endpoint, name, protocol === PROTOCOL_H2 ? "h2" : "quic"));
        });
    }
    return links;
}

function 生成Shadowrocket訂閱(wg, masque, endpoints = CFG.endpoints, includeIpv6 = false) {
    const links = 生成Shadowrocket連結(wg, masque, endpoints, includeIpv6);
    if (!links.length) throw new Error("shadowrocket subscription is empty");
    return b64(te.encode(links.join("\n")));
}

/* 8.2 VPN Gate */
const VPNGATE_API_URL = "https://www.vpngate.net/api/iphone/";
const VPNGATE_MAX_NODES = 24;
const VPNGATE_TIMEOUT_MS = 6000;
const VPNGATE_CACHE_TTL = 10800;
const VPNGATE_FAIL_TTL = 300;
const VPNGATE_DIALER_PROXY = MIHOMO_SELECT_GROUP;
const VPNGATE_LABEL_HOME = "住宅";
const VPNGATE_LABEL_IDC = "機房";
const VPNGATE_NAME_RE = /^[A-Z0-9]+(?:住宅|機房)-[1-9]\d*$/;
const VPNGATE_PARSE_CAP = 600;
const VPNGATE_USER_AGENT = "Warp.yaml";
const VPNGATE_DEFAULT_PORT = 1194;
const VPNGATE_DEFAULT_DEV = "tun";
const VPNGATE_DEFAULT_PING = 10;
const VPNGATE_PING_RESTART_FACTOR = 6;
const VPNGATE_HANDSHAKE_TIMEOUT = 30;
const VPNGATE_TLS_KIND_ORDER = ["tls-crypt-v2", "tls-crypt", "tls-auth"];
const VPNGATE_INLINE_TAGS = ["ca", "cert", "key", "tls-auth", "tls-crypt", "tls-crypt-v2"];

function splitVpnGateCsvLine(line) {
    const fields = [];
    let cur = "";
    let quoted = false;
    for (let i = 0; i < line.length; i += 1) {
        const ch = line[i];
        if (quoted) {
            if (ch === '"') {
                if (line[i + 1] === '"') { cur += '"'; i += 1; }
                else quoted = false;
            } else cur += ch;
            continue;
        }
        if (ch === '"' && cur === "") { quoted = true; continue; }
        if (ch === ",") { fields.push(cur); cur = ""; continue; }
        cur += ch;
    }
    fields.push(cur);
    return fields;
}

function decodeVpnGateProfile(field) {
    const raw = String(field === null || field === undefined ? "" : field).replace(/\s+/g, "");
    if (!raw) return "";
    try {
        const bytes = Uint8Array.from(atob(raw), (c) => c.charCodeAt(0));
        return new TextDecoder("utf-8").decode(bytes);
    } catch { return ""; }
}

function parseVpnGateCsv(text) {
    const rows = [];
    const lines = String(text === null || text === undefined ? "" : text).replace(/\r/g, "").split("\n");
    for (const line of lines) {
        if (rows.length >= VPNGATE_PARSE_CAP) break;
        const trimmed = line.trim();
        if (!trimmed || trimmed.startsWith("*") || trimmed.startsWith("#")) continue;
        const fields = splitVpnGateCsvLine(line);
        if (fields.length < 15) continue;
        const second = fields[1] === null || fields[1] === undefined ? "" : String(fields[1]).trim();
        if (second === "IP") continue;
        rows.push(fields);
    }
    return rows;
}

function normalizeOpenVpnProto(raw) {
    const v = String(raw === null || raw === undefined ? "" : raw).trim().toLowerCase();
    if (v === "udp" || v === "udp4" || v === "udp6") return "udp";
    return "tcp";
}

function normalizeCompLzo(value) {
    const v = String(value === null || value === undefined ? "" : value).trim().toLowerCase();
    if (!v) return "yes";
    if (v === "no") return "";
    return v;
}

function parsePositiveInt(value) {
    const text = String(value === null || value === undefined ? "" : value).trim();
    if (!/^\d{1,6}$/.test(text)) return 0;
    const n = Number(text);
    return n > 0 ? n : 0;
}

function pickVpnGateTlsBlock(blocks) {
    for (const kind of VPNGATE_TLS_KIND_ORDER) {
        const value = (blocks[kind] || []).join("\n").trim();
        if (value) return { kind, value };
    }
    return { kind: "", value: "" };
}

function parseOpenVpnProfile(text) {
    const lines = String(text === null || text === undefined ? "" : text).replace(/\r/g, "").split("\n");
    const blocks = {};
    for (const tag of VPNGATE_INLINE_TAGS) blocks[tag] = [];
    let openTag = "", seenRemote = false, remoteHost = "", remotePort = VPNGATE_DEFAULT_PORT;
    let portBad = false, remoteProto = "", protoDirective = "", dev = "", cipher = "";
    let dataCiphers = [], auth = "", compLzo = "", keyDirection = "", ping = 0, pingRestart = 0;

    for (const rawLine of lines) {
        const line = rawLine.trim();
        if (openTag) {
            if (line.toLowerCase() === `</${openTag}>`) openTag = "";
            else blocks[openTag].push(rawLine);
            continue;
        }
        if (!line || line.startsWith("#") || line.startsWith(";")) continue;
        const tagMatch = /^<([A-Za-z0-9-]+)>$/.exec(line);
        if (tagMatch) {
            const tag = tagMatch[1].toLowerCase();
            if (VPNGATE_INLINE_TAGS.includes(tag)) { openTag = tag; blocks[tag] = []; }
            continue;
        }
        const parts = line.split(/\s+/);
        const directive = parts[0].toLowerCase();
        if (directive === "remote") {
            if (!seenRemote) {
                seenRemote = true;
                remoteHost = (parts[1] || "").trim();
                if (parts.length > 2) {
                    const port = normalizePort(parts[2]);
                    if (port) remotePort = port;
                    else portBad = true;
                }
                if (parts.length > 3) remoteProto = parts[3];
            }
            continue;
        }
        if (directive === "proto") { protoDirective = parts[1] || ""; continue; }
        if (directive === "dev") { dev = (parts[1] || "").trim(); continue; }
        if (directive === "cipher") { cipher = (parts[1] || "").trim(); continue; }
        if (directive === "data-ciphers") {
            dataCiphers = line.slice(directive.length).split(/[\s:]+/).map((s) => s.trim()).filter(Boolean);
            continue;
        }
        if (directive === "auth") { auth = (parts[1] || "").trim(); continue; }
        if (directive === "comp-lzo") { compLzo = normalizeCompLzo(parts.slice(1).join(" ")); continue; }
        if (directive === "key-direction") { keyDirection = (parts[1] || "").trim(); continue; }
        if (directive === "ping") { const n = parsePositiveInt(parts[1]); if (n) ping = n; continue; }
        if (directive === "ping-restart") { const n = parsePositiveInt(parts[1]); if (n) pingRestart = n; continue; }
    }

    if (!seenRemote || !remoteHost || portBad) return null;
    if (normalizeOpenVpnProto(remoteProto || protoDirective) !== "tcp") return null;
    const ca = blocks.ca.join("\n").trim();
    const cert = blocks.cert.join("\n").trim();
    const key = blocks.key.join("\n").trim();
    if (!ca || !cert || !key) return null;
    const tls = pickVpnGateTlsBlock(blocks);
    const pingSec = ping > 0 ? ping : VPNGATE_DEFAULT_PING;
    let restartSec = pingRestart > 0 ? pingRestart : pingSec * VPNGATE_PING_RESTART_FACTOR;
    if (restartSec <= pingSec) restartSec = pingSec * VPNGATE_PING_RESTART_FACTOR;
    return {
        host: remoteHost, port: remotePort, proto: "tcp", dev: dev || VPNGATE_DEFAULT_DEV,
        cipher, dataCiphers, auth, ca, cert, key,
        tlsKind: tls.kind, tlsValue: tls.value, keyDirection, compLzo,
        ping: pingSec, pingRestart: restartSec,
    };
}

function toFiniteNumber(value) {
    const n = Number(String(value === null || value === undefined ? "" : value).trim());
    return Number.isFinite(n) ? n : 0;
}

function sanitizeCountryCode(raw) {
    const cleaned = String(raw === null || raw === undefined ? "" : raw)
        .trim().toUpperCase().replace(/[^A-Z0-9]/g, "");
    return cleaned || "XX";
}

function compareVpnGateNodes(a, b) {
    if (a.classRank !== b.classRank) return a.classRank - b.classRank;
    if (a.score !== b.score) return b.score - a.score;
    if (a.speed !== b.speed) return b.speed - a.speed;
    const pa = a.pingMs > 0 ? a.pingMs : Infinity;
    const pb = b.pingMs > 0 ? b.pingMs : Infinity;
    if (pa < pb) return -1;
    if (pa > pb) return 1;
    if (a.host !== b.host) return a.host < b.host ? -1 : 1;
    return a.port - b.port;
}

function selectVpnGateNodes(nodes, max) {
    const limit = max > 0 ? max : 0;
    if (!limit) return [];
    const picked = [], pickedNodes = new Set(), covered = new Set();
    for (const node of nodes) {
        if (picked.length >= limit) break;
        const cc = sanitizeCountryCode(node.countryShort);
        if (covered.has(cc)) continue;
        covered.add(cc); picked.push(node); pickedNodes.add(node);
    }
    for (const node of nodes) {
        if (picked.length >= limit) break;
        if (pickedNodes.has(node)) continue;
        picked.push(node); pickedNodes.add(node);
    }
    return picked;
}

function nameVpnGateNodes(nodes) {
    const counters = new Map();
    return nodes.map((node) => {
        const cc = sanitizeCountryCode(node && node.countryShort);
        const label = node && node.classRank === 1 ? VPNGATE_LABEL_IDC : VPNGATE_LABEL_HOME;
        const key = `${cc}|${label}`;
        const index = (counters.get(key) || 0) + 1;
        counters.set(key, index);
        return { ...node, name: `${cc}${label}-${index}` };
    });
}

function buildVpnGatePool(csvText) {
    const rows = parseVpnGateCsv(csvText);
    const seen = new Set(), nodes = [];
    for (const fields of rows) {
        const profileText = decodeVpnGateProfile(fields[14]);
        if (!profileText) continue;
        const parsed = parseOpenVpnProfile(profileText);
        if (!parsed) continue;
        const key = `${parsed.host}|${parsed.port}`;
        if (seen.has(key)) continue;
        seen.add(key);
        const hostName = String(fields[0] === null || fields[0] === undefined ? "" : fields[0]).trim();
        nodes.push({
            ...parsed, hostName,
            countryShort: String(fields[6] === null || fields[6] === undefined ? "" : fields[6]).trim(),
            classRank: /^public-vpn/i.test(hostName) ? 1 : 0,
            score: toFiniteNumber(fields[2]), speed: toFiniteNumber(fields[4]), pingMs: toFiniteNumber(fields[3]),
        });
    }
    nodes.sort(compareVpnGateNodes);
    return nameVpnGateNodes(selectVpnGateNodes(nodes, VPNGATE_MAX_NODES));
}

function isValidVpnGateNode(node) {
    if (!node || typeof node !== "object") return false;
    if (typeof node.name !== "string" || !VPNGATE_NAME_RE.test(node.name)) return false;
    if (typeof node.host !== "string" || !node.host) return false;
    if (!Number.isInteger(node.port) || node.port < PORT_MIN || node.port > PORT_MAX) return false;
    for (const field of ["ca", "cert", "key"]) {
        if (typeof node[field] !== "string" || !node[field]) return false;
    }
    return true;
}

function renderVpnGateProxy(node) {
    const data = node && typeof node === "object" ? node : {};
    const asText = (v) => (typeof v === "string" ? v : "");
    const name = asText(data.name), host = asText(data.host);
    const port = Number.isInteger(data.port) && data.port > 0 ? data.port : VPNGATE_DEFAULT_PORT;
    const dev = asText(data.dev) || VPNGATE_DEFAULT_DEV;
    const ping = Number.isInteger(data.ping) && data.ping > 0 ? data.ping : VPNGATE_DEFAULT_PING;
    const pingRestart = Number.isInteger(data.pingRestart) && data.pingRestart > ping
        ? data.pingRestart : ping * VPNGATE_PING_RESTART_FACTOR;
    const ciphers = Array.isArray(data.dataCiphers) ? data.dataCiphers.filter((c) => typeof c === "string" && c) : [];
    const devLine = /^[A-Za-z0-9_-]+$/.test(dev) ? dev : JSON.stringify(dev);
    const lines = [
        `  - name: ${JSON.stringify(name)}`, "    type: openvpn",
        `    server: ${JSON.stringify(host)}`, `    port: ${port}`, "    proto: tcp", `    dev: ${devLine}`,
    ];
    if (asText(data.cipher)) lines.push(`    cipher: ${JSON.stringify(asText(data.cipher))}`);
    if (ciphers.length) lines.push(`    data-ciphers: [${ciphers.map((c) => JSON.stringify(c)).join(", ")}]`);
    if (asText(data.auth)) lines.push(`    auth: ${JSON.stringify(asText(data.auth))}`);
    lines.push(`    ca: ${JSON.stringify(asText(data.ca))}`);
    lines.push(`    cert: ${JSON.stringify(asText(data.cert))}`);
    lines.push(`    key: ${JSON.stringify(asText(data.key))}`);
    const tlsKind = asText(data.tlsKind), tlsValue = asText(data.tlsValue);
    if (VPNGATE_TLS_KIND_ORDER.includes(tlsKind) && tlsValue) lines.push(`    ${tlsKind}: ${JSON.stringify(tlsValue)}`);
    if (asText(data.keyDirection)) lines.push(`    key-direction: ${JSON.stringify(asText(data.keyDirection))}`);
    if (asText(data.compLzo)) lines.push(`    comp-lzo: ${JSON.stringify(asText(data.compLzo))}`);
    lines.push(`    ping: ${ping}`, `    ping-restart: ${pingRestart}`, `    handshake-timeout: ${VPNGATE_HANDSHAKE_TIMEOUT}`);
    lines.push("    udp: true");
    if (VPNGATE_DIALER_PROXY) lines.push(`    dialer-proxy: ${JSON.stringify(VPNGATE_DIALER_PROXY)}`);
    return `\n${lines.join("\n")}`;
}

async function fetchVpnGateCsv() {
    const controller = new AbortController();
    const timer = setTimeout(() => { try { controller.abort(); } catch { /* 忽略 */ } }, VPNGATE_TIMEOUT_MS);
    try {
        const res = await fetch(VPNGATE_API_URL, {
            method: "GET", headers: { "User-Agent": VPNGATE_USER_AGENT }, signal: controller.signal,
        });
        if (!res || !res.ok) return "";
        return await res.text();
    } catch { return ""; }
    finally { clearTimeout(timer); }
}

async function loadVPNGatePool(env) {
    try {
        const cached = await kvJson(env, KV_VPNGATE);
        const now = Date.now();
        if (cached && Array.isArray(cached.nodes)) {
            const at = Number(cached.at) || 0;
            const ttlMs = (cached.nodes.length ? VPNGATE_CACHE_TTL : VPNGATE_FAIL_TTL) * 1000;
            if (at > 0 && now - at < ttlMs) {
                if (cached.nodes.length === 0) return [];
                if (cached.nodes.every(isValidVpnGateNode)) return cached.nodes;
            }
        }
        const csv = await fetchVpnGateCsv();
        const nodes = csv ? buildVpnGatePool(csv) : [];
        const savedAt = Date.now();
        if (nodes.length) {
            await kvPutJson(env, KV_VPNGATE, { at: savedAt, nodes }, { expirationTtl: VPNGATE_CACHE_TTL });
            return nodes;
        }
        await kvPutJson(env, KV_VPNGATE, { at: savedAt, nodes: [] }, { expirationTtl: VPNGATE_FAIL_TTL });
        return [];
    } catch { return []; }
}

/* ============================================================================
 * 9. 管理頁靜態反代
 * ========================================================================== */

const MIME = {
    html: "text/html; charset=utf-8", css: "text/css; charset=utf-8",
    js: "application/javascript; charset=utf-8", mjs: "application/javascript; charset=utf-8",
    json: "application/json; charset=utf-8", svg: "image/svg+xml", png: "image/png",
    jpg: "image/jpeg", jpeg: "image/jpeg", gif: "image/gif", webp: "image/webp",
    ico: "image/x-icon", woff: "font/woff", woff2: "font/woff2", txt: "text/plain; charset=utf-8",
    map: "application/json; charset=utf-8",
};

async function serveAdminAsset(env, url) {
    const base = rawBase(env);
    let file = url.pathname.slice("/admin/".length);
    if (file === "" || file.endsWith("/")) file += "index.html";
    if (file.includes("..")) return text("路徑非法", 403);
    let upstream;
    try {
        upstream = await fetch(`${base}/${file}`, { cf: { cacheEverything: true, cacheTtl: 300 } });
    } catch (e) { return text(`上游請求失敗：${errText(e)}`, 502); }
    if (!upstream.ok) return text(`上游回傳 ${upstream.status}`, upstream.status);
    const ext = file.split(".").pop().toLowerCase();
    const headers = new Headers();
    headers.set("content-type", MIME[ext] || "application/octet-stream");
    headers.set("cache-control", "public, max-age=300, must-revalidate");
    return new Response(upstream.body, { status: 200, headers });
}

/* ============================================================================
 * 10. 登入頁回退
 * ========================================================================== */

function fallbackLoginHtml() {
    return `<!doctype html><html lang="zh-TW"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>管理員登入 · WARP.yaml</title></head><body><form id="f"><input id="p" type="password" placeholder="管理員密碼" required><button type="submit">登入</button><div id="e"></div></form><script>document.getElementById("f").addEventListener("submit",async e=>{e.preventDefault();const r=await fetch("/api/login",{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify({password:document.getElementById("p").value})});const j=await r.json().catch(()=>({}));if(r.ok&&j.ok)location.replace("/admin/");else document.getElementById("e").textContent=j.error||("HTTP "+r.status);});</script></body></html>`;
}

/* ============================================================================
 * 11. 介面實作
 * ========================================================================== */

/* ------------------------- 11.1 登錄失敗計數（isolate 級內存） ------------------------- */

const LOGIN_FAIL_STORE = new Map();   // ip -> { count, expireAt }

function loginFailGet(ip, now) {
    const entry = LOGIN_FAIL_STORE.get(ip);
    if (!entry) return 0;
    if (entry.expireAt <= now) {
        LOGIN_FAIL_STORE.delete(ip);
        return 0;
    }
    return entry.count;
}

function loginFailBump(ip, now) {
    const entry = LOGIN_FAIL_STORE.get(ip);
    if (entry && entry.expireAt > now) {
        entry.count += 1;
        entry.expireAt = now + LOGIN_FAIL_TTL * 1000;
    } else {
        if (LOGIN_FAIL_STORE.size >= LOGIN_FAIL_STORE_MAX) {
            const oldest = LOGIN_FAIL_STORE.keys().next().value;
            if (oldest !== undefined) LOGIN_FAIL_STORE.delete(oldest);
        }
        LOGIN_FAIL_STORE.set(ip, { count: 1, expireAt: now + LOGIN_FAIL_TTL * 1000 });
    }
}

function loginFailClear(ip) {
    LOGIN_FAIL_STORE.delete(ip);
}

async function handleLogin(request, env, host, ua) {
    if (request.method !== "POST") return json({ ok: false, error: "請用 POST" }, 405);
    const ip = request.headers.get("cf-connecting-ip") || "unknown";
    const now = Date.now();
    const fails = loginFailGet(ip, now);
    if (fails >= LOGIN_FAIL_LIMIT) return json({ ok: false, error: "嘗試次數過多，請 10 分鐘後再試" }, 429);
    let payload = {};
    try { payload = await request.json(); } catch { payload = {}; }
    const password = payload && typeof payload.password === "string" ? payload.password : "";
    const expect = authKey(env, host, ua);
    const candidate = md5(password + host + ua);
    if (!password || !safeEqual(candidate, expect)) {
        loginFailBump(ip, now);
        return json({ ok: false, error: "密碼錯誤" }, 401);
    }
    loginFailClear(ip);
    const headers = new Headers(JSON_HEADERS);
    headers.set("set-cookie", sessionCookie(expect, COOKIE_MAX_AGE));
    return new Response(JSON.stringify({ ok: true, key: expect }), { status: 200, headers });
}

function handleLogout() {
    const headers = new Headers(JSON_HEADERS);
    headers.set("set-cookie", sessionCookie("", 0));
    return new Response(JSON.stringify({ ok: true }), { status: 200, headers });
}

async function handleStatus(env, url, host, ua) {
    const token = await ensureSubToken(env, host, ua);
    const wg = await kvJson(env, KV_WG);
    const masque = await kvJson(env, KV_MASQUE);
    const masked = maskToken(token);
    return json({
        ok: true, initialized: !!(wg && masque), kv: !!(env && env.KV), admin: !!(env && env.ADMIN),
        rawBase: rawBase(env), subTokenMasked: masked, subUrlMasked: token ? `${url.origin}/sub?token=${masked}` : "",
        wg: wgSummary(wg), masque: masqueSummary(masque),
    });
}

async function handleSubToken(env, url, host, ua) {
    const token = await ensureSubToken(env, host, ua);
    if (!token) return json({ ok: false, error: "無法產生訂閱 token" }, 500);
    return json({ ok: true, token, subUrl: `${url.origin}/sub?token=${token}` });
}

async function handleSubTokenReset(env, url, host, ua) {
    const previous = await readSubTokenRecord(env);
    const next = uniqueSubToken(env, host, ua, previous);
    const saved = await kvPutJson(env, KV_SUB_TOKEN, next);
    if (!saved) return json({ ok: false, error: "寫入 KV 失敗" }, 500);
    return json({ ok: true, token: next.token, subUrl: `${url.origin}/sub?token=${next.token}` });
}

async function handleKeys(env) {
    const wg = await kvJson(env, KV_WG);
    const masque = await kvJson(env, KV_MASQUE);
    return json({ ok: true, wg: wg || null, masque: masque || null });
}

function isShadowrocketUa(ua) {
    return String(ua === null || ua === undefined ? "" : ua).toLowerCase().includes("shadowrocket");
}

function requestClientIp(request) {
    const headers = request && request.headers;
    if (!headers) return "";
    const cf = headers.get("CF-Connecting-IP");
    if (cf && cf.trim()) return cf.trim();
    const xff = headers.get("X-Forwarded-For");
    if (xff && xff.trim()) return xff.split(",")[0].trim();
    const real = headers.get("X-Real-IP");
    return real && real.trim() ? real.trim() : "";
}

function isIpv6Request(request) {
    return isIpv6Address(requestClientIp(request));
}

async function handleSub(env, url, ua, includeIpv6 = false, method = "GET") {
    if (!env || !env.KV) return subNotFound();
    if (!url.searchParams.has("token")) return subNotFound();
    const token = url.searchParams.get("token") || "";
    if (!token) return subNotFound();
    const stored = await readSubToken(env);
    if (!stored || !safeEqual(token, stored)) return subNotFound();
    const wg = await kvJson(env, KV_WG);
    const masque = await kvJson(env, KV_MASQUE);
    if (!wg && !masque) return subNotFound();
    const shadowrocket = isShadowrocketUa(ua);
    let body = "";
    try {
        if (shadowrocket) {
            const endpoints = await resolveEndpoints(env, ua);
            body = 生成Shadowrocket訂閱(wg, masque, endpoints, includeIpv6);
        } else {
            const [vpnGateNodes, endpoints] = await Promise.all([
                loadVPNGatePool(env),
                resolveEndpoints(env, ua),
            ]);
            body = 生成完整設定(wg, masque, vpnGateNodes, endpoints, includeIpv6);
        }
    } catch { return subNotFound(); }
    if (shadowrocket) {
        return new Response(method === "HEAD" ? null : body, { status: 200, headers: TEXT_HEADERS });
    }
    return new Response(method === "HEAD" ? null : body, {
        status: 200,
        headers: {
            "content-type": "application/x-yaml; charset=utf-8",
            "content-disposition": 'attachment; filename="Warp.yaml"',
            "Profile-web-page-url": url.protocol + "//" + url.host,
            "Cache-Control": "no-store",
            "profile-update-interval": "24",
        },
    });
}

async function handleStats(env, method = "GET", ua = "") {
    const endpoints = await resolveEndpoints(env, ua);
    const stats = 統計節點數(endpoints);
    if (method === "HEAD") return new Response(null, { status: 200, headers: JSON_HEADERS });
    return json(stats);
}

/* ============================================================================
 * 12. 路由總入口
 * ========================================================================== */

export default {
    async fetch(request, env) {
        const url = new URL(request.url);
        const pathname = url.pathname;
        const host = url.hostname;
        const ua = requestUa(request);
        const method = request.method.toUpperCase();

        try {
            if (pathname === "/sub") {
                if (method !== "GET" && method !== "HEAD") return subNotFound();
                return await handleSub(env, url, ua, isIpv6Request(request), method);
            }
            if (pathname === "/stats" || pathname === "/api/stats") {
                if (method !== "GET" && method !== "HEAD") return text("請用 GET", 405);
                return await handleStats(env, method, ua);
            }
            if (pathname === "/" || pathname === "/index.html") {
                if (method !== "GET" && method !== "HEAD") return text("請用 GET", 405);
                if (env && env.ADMIN && requireAuth(request, env, host, ua)) {
                    return new Response(null, { status: 302, headers: LOGIN_REDIRECT_HEADERS });
                }
                const base = rawBase(env);
                try {
                    const r = await fetch(`${base}/login.html`, { cf: { cacheEverything: true, cacheTtl: 300 } });
                    if (r.ok) {
                        const body = await r.text();
                        return new Response(method === "HEAD" ? null : body, { status: 200, headers: HTML_HEADERS });
                    }
                } catch { /* 回退內建頁 */ }
                return new Response(method === "HEAD" ? null : fallbackLoginHtml(), { status: 200, headers: HTML_HEADERS });
            }
            if (pathname === "/admin" || pathname.startsWith("/admin/")) {
                if (!env || !env.ADMIN) return text("未設定 ADMIN", 503);
                if (!requireAuth(request, env, host, ua)) {
                    const accept = request.headers.get("accept") || "";
                    if (accept.includes("text/html")) return new Response(null, { status: 302, headers: { location: "/" } });
                    return text("未授權", 401);
                }
                if (pathname === "/admin") return new Response(null, { status: 301, headers: { location: "/admin/" } });
                return await serveAdminAsset(env, url);
            }
            if (pathname === "/api" || pathname.startsWith("/api/")) {
                if (!env || !env.ADMIN) return json({ ok: false, error: "未設定 ADMIN" }, 503);
                if (!env.KV) return json({ ok: false, error: "未繫結 KV 命名空間" }, 500);
                if (pathname === "/api/login") return await handleLogin(request, env, host, ua);
                if (!requireAuth(request, env, host, ua)) return json({ ok: false, error: "未授權" }, 401);
                if (pathname === "/api/logout") {
                    if (method !== "POST") return json({ ok: false, error: "請用 POST" }, 405);
                    return handleLogout();
                }
                if (pathname === "/api/status") {
                    if (method !== "GET") return json({ ok: false, error: "請用 GET" }, 405);
                    return await handleStatus(env, url, host, ua);
                }
                if (pathname === "/api/subtoken") {
                    if (method !== "GET") return json({ ok: false, error: "請用 GET" }, 405);
                    return await handleSubToken(env, url, host, ua);
                }
                if (pathname === "/api/subtoken/reset") {
                    if (method !== "POST") return json({ ok: false, error: "請用 POST" }, 405);
                    return await handleSubTokenReset(env, url, host, ua);
                }
                if (pathname === "/api/reg") {
                    if (method !== "POST") return json({ ok: false, error: "請用 POST" }, 405);
                    return await handleReg(env, request);
                }
                if (pathname === "/api/keys") {
                    if (method !== "GET") return json({ ok: false, error: "請用 GET" }, 405);
                    return await handleKeys(env);
                }
                return json({ ok: false, error: "未知介面" }, 404);
            }
            return text("Not Found", 404);
        } catch (e) {
            if (e && e.code === "RATE_LIMITED") return json({ ok: false, error: errText(e) }, 429);
            return json({ ok: false, error: `內部錯誤：${errText(e)}` }, 500);
        }
    },
};

export {
    md5,
    生成完整設定,
    renderMihomoConfig,
    sanitizeYamlDialerProxy,
    sanitizeYamlIpStack,
    appendDialerProxy,
    safeEqual,
    生成Shadowrocket訂閱,
    生成Shadowrocket連結,
    GetAmneziaWG,
    GetMASQUEH3,
    GetMASQUEH2,
    parseEndpoint,
};
