import { createCipheriv, createDecipheriv, hkdfSync, randomBytes, scryptSync, timingSafeEqual } from 'node:crypto';

export const SESSION_COOKIE_NAME = 'qrsa_sess';
export const OAUTH_STATE_COOKIE_NAME = 'qrsa_oauth';
export const SESSION_TTL_SEC = 365 * 24 * 60 * 60; // 365 days sliding persistent session (WhatsApp-like)

const ALLOWED_ORIGINS = new Set([
  'https://quantro-messenger.vercel.app',
  'http://localhost:3000',
  'http://127.0.0.1:3000',
]);

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const FORBIDDEN_EMOJI_CHARS_RE = /[a-zA-Z<>"'`;\\\s\x00-\x1f\x7f]/;
const VALID_EMOJI_PART_RE = /^(?:\p{Extended_Pictographic}|\p{Regional_Indicator}|\p{Emoji_Modifier}|[#*0-9]\uFE0F?\u20E3|[\u200D\uFE0E\uFE0F\u20E3\u{E0020}-\u{E007F}])+$/u;
const HAS_EMOJI_CORE_RE = /(?:\p{Extended_Pictographic}|\p{Regional_Indicator}{2}|[#*0-9]\uFE0F?\u20E3)/u;
const GRAPHEME_SEG = typeof Intl !== 'undefined' && Intl.Segmenter ? new Intl.Segmenter('en', { granularity: 'grapheme' }) : null;

// Bounded sliding-window IP rate limiter (evicts oldest entries to prevent memory leaks)
const rateBuckets = new Map();
const MAX_RATE_BUCKETS = 4000;

// Per-account brute-force lockout (blocks distributed IP password guessing against a single phone)
const accountFailures = new Map();
const MAX_ACCOUNT_LOCKOUTS = 4000;

export function checkAccountLockout(identifier) {
  const key = String(identifier || '').trim();
  if (!key) return { locked: false, retryAfterSec: 0 };
  const rec = accountFailures.get(key);
  if (!rec) return { locked: false, retryAfterSec: 0 };
  const now = Date.now();
  if (rec.lockedUntil && now < rec.lockedUntil) {
    return { locked: true, retryAfterSec: Math.max(1, Math.ceil((rec.lockedUntil - now) / 1000)) };
  }
  return { locked: false, retryAfterSec: 0 };
}

export function recordAccountFailure(identifier) {
  const key = String(identifier || '').trim();
  if (!key) return;
  const now = Date.now();
  const prev = accountFailures.get(key) || { count: 0, lockedUntil: 0 };
  const count = prev.count + 1;
  let lockedUntil = 0;
  // Lockout thresholds: 5 fails -> 30s, 8 fails -> 120s, 11+ fails -> 600s
  if (count >= 11) lockedUntil = now + 600_000;
  else if (count >= 8) lockedUntil = now + 120_000;
  else if (count >= 5) lockedUntil = now + 30_000;
  if (accountFailures.size >= MAX_ACCOUNT_LOCKOUTS && !accountFailures.has(key)) {
    const oldest = accountFailures.keys().next().value;
    if (oldest !== undefined) accountFailures.delete(oldest);
  }
  accountFailures.set(key, { count, lockedUntil });
}

export function clearAccountFailures(identifier) {
  const key = String(identifier || '').trim();
  if (key) accountFailures.delete(key);
}

// Distributed Upstash Redis lockout (survives cold starts & multi-instance bursts)
async function redisPipeline(commands) {
  const redisUrl = (process.env.UPSTASH_REDIS_REST_URL || '').trim();
  const redisToken = (process.env.UPSTASH_REDIS_REST_TOKEN || '').trim();
  if (!redisUrl || !redisToken) return null;
  try {
    const resp = await fetch(`${redisUrl.replace(/\/+$/, '')}/pipeline`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${redisToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify(commands),
    });
    if (!resp.ok) return null;
    return await resp.json();
  } catch {
    return null;
  }
}

export async function checkAccountLockoutDistributed(identifier) {
  const key = String(identifier || '').trim();
  if (!key) return { locked: false, retryAfterSec: 0 };
  const data = await redisPipeline([['TTL', `lockout:${key}`]]);
  if (data) {
    const ttl = Number(data?.[0]?.result ?? -2);
    if (ttl > 0) return { locked: true, retryAfterSec: ttl };
    return { locked: false, retryAfterSec: 0 };
  }
  return checkAccountLockout(key);
}

export async function recordAccountFailureDistributed(identifier) {
  const key = String(identifier || '').trim();
  if (!key) return;
  const inc = await redisPipeline([['INCR', `failcnt:${key}`], ['EXPIRE', `failcnt:${key}`, 900, 'NX']]);
  if (inc) {
    const count = Number(inc?.[0]?.result || 1);
    const lockSec = count >= 11 ? 600 : count >= 8 ? 120 : count >= 5 ? 30 : 0;
    if (lockSec > 0) {
      await redisPipeline([['SET', `lockout:${key}`, '1', 'EX', lockSec]]);
    }
    return;
  }
  recordAccountFailure(key);
}

export async function clearAccountFailuresDistributed(identifier) {
  const key = String(identifier || '').trim();
  if (!key) return;
  await redisPipeline([['DEL', `failcnt:${key}`], ['DEL', `lockout:${key}`]]);
  clearAccountFailures(key);
}

// Short-TTL (5s) bounded L1 cache for session_version (cuts DB PK lookups by ~95% under burst load)
const svCache = new Map();
const SV_CACHE_TTL_MS = 5000;
const MAX_SV_CACHE = 4000;

export function getCachedSessionVersion(uid) {
  if (!uid) return null;
  const rec = svCache.get(String(uid));
  if (!rec) return null;
  if (Date.now() > rec.exp) {
    svCache.delete(String(uid));
    return null;
  }
  return rec.sv;
}

export function setCachedSessionVersion(uid, sv) {
  if (!uid || typeof sv !== 'number') return;
  const key = String(uid);
  if (svCache.size >= MAX_SV_CACHE && !svCache.has(key)) {
    const oldest = svCache.keys().next().value;
    if (oldest !== undefined) svCache.delete(oldest);
  }
  svCache.set(key, { sv, exp: Date.now() + SV_CACHE_TTL_MS });
}

export function invalidateCachedSessionVersion(uid) {
  if (uid) svCache.delete(String(uid));
}

export async function getCachedSessionVersionDistributed(uid) {
  if (!uid) return null;
  const data = await redisPipeline([['GET', `sv:${uid}`]]);
  if (data) {
    const raw = data?.[0]?.result;
    if (raw !== null && raw !== undefined) return Number(raw);
    return null;
  }
  return getCachedSessionVersion(uid);
}

export async function setCachedSessionVersionDistributed(uid, sv) {
  if (!uid || typeof sv !== 'number') return;
  setCachedSessionVersion(uid, sv);
  await redisPipeline([['SET', `sv:${uid}`, String(sv), 'EX', 60]]);
}

export async function invalidateCachedSessionVersionDistributed(uid) {
  if (!uid) return;
  invalidateCachedSessionVersion(uid);
  await redisPipeline([['DEL', `sv:${uid}`]]);
}

export function hashAccountPassword(password) {
  const pw = String(password ?? '');
  if (pw.length < 6 || pw.length > 128) {
    throw new Error('Şifre en az 6, en fazla 128 karakter olmalıdır.');
  }
  const salt = randomBytes(16).toString('hex');
  const derived = scryptSync(pw, salt, 32, { N: 16384, r: 8, p: 1 }).toString('hex');
  return `scrypt_v1:${salt}:${derived}`;
}

export function verifyAccountPassword(password, storedHash) {
  if (!password || !storedHash || typeof storedHash !== 'string') return false;
  const parts = storedHash.split(':');
  if (parts.length !== 3 || parts[0] !== 'scrypt_v1') return false;
  const [, salt, expectedHex] = parts;
  if (!salt || !expectedHex || expectedHex.length !== 64) return false;
  try {
    const actual = scryptSync(String(password), salt, 32, { N: 16384, r: 8, p: 1 });
    const expected = Buffer.from(expectedHex, 'hex');
    if (actual.length !== expected.length) return false;
    return timingSafeEqual(actual, expected);
  } catch {
    return false;
  }
}

function deriveCookieKey() {
  const master =
    process.env.QUANTRO_SESSION_SECRET ||
    process.env.QUANTRO_OTP_SECRET ||
    process.env.SUPABASE_SECRET_KEY ||
    process.env.SUPABASE_SERVICE_ROLE_KEY ||
    process.env.SUPABASE_ANON_KEY ||
    process.env.SUPABASE_PUBLISHABLE_KEY ||
    process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY ||
    process.env.NEXT_PUBLIC_SUPABASE_PUBLISHABLE_DEFAULT_KEY ||
    process.env.SUPABASE_KEY;
  if (!master && process.env.VERCEL === '1') {
    throw new Error('Server encryption secret is not configured in Vercel Environment Variables');
  }
  const secret = master || 'quantro-v6-local-test-only-secret-do-not-use-in-prod';
  return Buffer.from(hkdfSync('sha256', Buffer.from(secret, 'utf8'), Buffer.from('qrsa-v6-cookie-salt'), Buffer.from('aes-256-gcm-session'), 32));
}

export function getClientIp(req) {
  const xff = req.headers?.['x-forwarded-for'];
  if (typeof xff === 'string' && xff.length) return xff.split(',')[0].trim();
  return req.socket?.remoteAddress || 'unknown';
}

export function checkRateLimit(req, bucket = 'default', maxRequests = 60, windowMs = 60_000) {
  const key = `${bucket}:${getClientIp(req)}`;
  const now = Date.now();
  const list = (rateBuckets.get(key) || []).filter((ts) => now - ts < windowMs);
  if (list.length >= maxRequests) {
    rateBuckets.set(key, list);
    return { allowed: false, remaining: 0, retryAfterSec: Math.ceil((windowMs - (now - list[0])) / 1000) };
  }
  list.push(now);
  if (rateBuckets.size >= MAX_RATE_BUCKETS && !rateBuckets.has(key)) {
    const firstKey = rateBuckets.keys().next().value;
    if (firstKey !== undefined) rateBuckets.delete(firstKey);
  }
  rateBuckets.set(key, list);
  return { allowed: true, remaining: maxRequests - list.length, retryAfterSec: 0 };
}

export async function checkRateLimitDistributed(req, bucket = 'default', maxRequests = 60, windowMs = 60_000) {
  const redisUrl = (process.env.UPSTASH_REDIS_REST_URL || '').trim();
  const redisToken = (process.env.UPSTASH_REDIS_REST_TOKEN || '').trim();
  if (redisUrl && redisToken) {
    try {
      const key = `rl:${bucket}:${getClientIp(req)}`;
      const ttlSec = Math.max(1, Math.ceil(windowMs / 1000));
      const resp = await fetch(`${redisUrl.replace(/\/+$/, '')}/pipeline`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${redisToken}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify([['INCR', key], ['EXPIRE', key, ttlSec, 'NX']]),
      });
      if (resp.ok) {
        const data = await resp.json();
        const count = Number(data?.[0]?.result || 0);
        if (count > maxRequests) {
          return { allowed: false, remaining: 0, retryAfterSec: ttlSec };
        }
        return { allowed: true, remaining: Math.max(0, maxRequests - count), retryAfterSec: 0 };
      }
    } catch { /* fall back to bounded in-memory limiter */ }
  }
  return checkRateLimit(req, bucket, maxRequests, windowMs);
}

export function applySecurityHeaders(req, res) {
  const reqId = String(req.headers?.['x-request-id'] || randomBytes(8).toString('hex')).slice(0, 64);
  res.setHeader('X-Request-Id', reqId);
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  const origin = req.headers?.origin;
  if (origin && ALLOWED_ORIGINS.has(origin)) {
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Access-Control-Allow-Credentials', 'true');
    res.setHeader('Vary', 'Origin');
  }
}

export function isTrustedOrigin(req) {
  const secFetchSite = String(req.headers?.['sec-fetch-site'] || '').toLowerCase();
  if (secFetchSite === 'cross-site') return false;

  const origin = req.headers?.origin;
  if (origin === undefined || origin === null) {
    // Reject explicit string 'null' (sandboxed iframe CSRF)
    return origin !== 'null';
  }
  if (origin === 'null' || origin === '') return false;
  if (ALLOWED_ORIGINS.has(origin)) return true;
  if (origin.endsWith('.vercel.app') && origin.startsWith('https://quantro-messenger')) return true;
  return false;
}

export function logSecurityEvent(event, meta = {}) {
  if (process.env.NODE_ENV === 'test') return;
  const safeMeta = {};
  for (const [k, v] of Object.entries(meta || {})) {
    if (/pass|secret|token|hash|cookie/i.test(k)) continue;
    if (k === 'phone' && typeof v === 'string' && v.length >= 6) {
      safeMeta.phone = `${v.slice(0, 4)}***${v.slice(-4)}`;
    } else {
      safeMeta[k] = v;
    }
  }
  try {
    console.warn(JSON.stringify({ ts: new Date().toISOString(), type: 'security_audit', event, ...safeMeta }));
  } catch { /* ignore */ }
}

// ---------------- Strict Parameter Validators (Zero-Trust) ----------------

export function validatePhone(raw) {
  const clean = String(raw || '').trim();
  if (!/^\+905\d{9}$/.test(clean)) return null;
  return clean;
}

export function validateUniversalTarget(raw) {
  if (typeof raw !== 'string') return null;
  const s = raw.trim();
  if (!s || s.length < 3 || s.length > 128) return null;
  if (/[<>`"'\\;\x00-\x1f]/.test(s)) return null;
  if (/^google:[a-zA-Z0-9._-]{8,64}$/.test(s)) return s;
  if (s.includes('@') && !s.startsWith('@')) {
    return validateEmail(s);
  }
  if (s.startsWith('@')) {
    const handle = s.slice(1).toLowerCase();
    return /^[a-z0-9_]{3,24}$/.test(handle) ? `@${handle}` : null;
  }
  const digits = s.replace(/\D/g, '');
  if (/^905\d{9}$/.test(digits)) return `+${digits}`;
  if (/^05\d{9}$/.test(digits)) return `+90${digits.slice(1)}`;
  if (/^5\d{9}$/.test(digits)) return `+90${digits}`;
  const plainHandle = s.toLowerCase();
  if (/^[a-z0-9_]{3,24}$/.test(plainHandle)) return `@${plainHandle}`;
  return null;
}

export function validateSessionIdentifier(raw) {
  const clean = String(raw || '').trim();
  if (/^\+905\d{9}$/.test(clean)) return clean;
  if (/^google:[a-zA-Z0-9._-]{8,64}$/.test(clean)) return clean;
  return null;
}

export function validateDisplayName(raw) {
  const clean = String(raw || '').trim();
  if (clean.length < 2 || clean.length > 32) return null;
  if (/[<>`\\\x00-\x1f\x7f]/.test(clean)) return null;
  return clean;
}

export function validateUuid(raw) {
  const clean = String(raw || '').trim();
  return UUID_RE.test(clean) ? clean : null;
}

export function validateEmoji(raw) {
  const clean = String(raw || '').trim();
  if (!clean || clean.length > 32) return null;
  if (FORBIDDEN_EMOJI_CHARS_RE.test(clean)) return null;
  if (!HAS_EMOJI_CORE_RE.test(clean) || !VALID_EMOJI_PART_RE.test(clean)) return null;
  if (GRAPHEME_SEG) {
    let count = 0;
    for (const _ of GRAPHEME_SEG.segment(clean)) {
      count++;
      if (count > 1) return null;
    }
    if (count !== 1) return null;
  }
  return clean;
}

export function validateSafeText(raw, maxLen = 65536) {
  if (typeof raw !== 'string') return null;
  if (raw.length === 0 || raw.length > maxLen) return null;
  if (/\x00/.test(raw)) return null;
  return raw;
}

export function validateHexColor(raw) {
  const clean = String(raw || '').trim();
  return /^#[0-9a-fA-F]{6}$/.test(clean) ? clean : null;
}

export function validateUsername(raw) {
  if (raw === null || raw === undefined || String(raw).trim() === '') return '';
  const clean = String(raw).trim().replace(/^@+/, '').toLowerCase();
  return /^[a-z0-9_]{3,24}$/.test(clean) ? clean : null;
}

export function validateEmail(raw) {
  if (raw === null || raw === undefined || String(raw).trim() === '') return '';
  const clean = String(raw).trim().toLowerCase();
  if (clean.length > 120) return null;
  return /^[^@\s<>`]+@[^@\s<>`]+\.[^@\s<>`]+$/.test(clean) ? clean : null;
}

export function validatePinHash(raw) {
  if (raw === null || raw === '') return null;
  const clean = String(raw).trim();
  return /^[a-zA-Z0-9:._-]{32,256}$/.test(clean) ? clean : false;
}

const DANGEROUS_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

export function stripDangerousKeys(value, depth = 0) {
  if (depth > 12 || value === null || typeof value !== 'object') return value;
  if (Array.isArray(value)) return value.map((v) => stripDangerousKeys(v, depth + 1));
  const out = {};
  for (const [k, v] of Object.entries(value)) {
    if (DANGEROUS_KEYS.has(k)) continue;
    out[k] = stripDangerousKeys(v, depth + 1);
  }
  return out;
}

export function parseJsonBody(req, maxBytes = 65536) {
  if (req.body && typeof req.body === 'object') return stripDangerousKeys(req.body);
  if (typeof req.body === 'string') {
    if (Buffer.byteLength(req.body, 'utf8') > maxBytes) {
      throw new Error('Payload too large');
    }
    return stripDangerousKeys(JSON.parse(req.body || '{}'));
  }
  return {};
}

// ---------------- AES-256-GCM Authenticated Encrypted Session Cookie ----------------
// Both CONFIDENTIAL (opaque to client/attacker) and AUTHENTICATED (GCM tag).

export function signSessionToken(payload, nowSec = Math.floor(Date.now() / 1000)) {
  const key = deriveCookieKey();
  const iv = randomBytes(12);
  const body = {
    v: 2,
    uid: String(payload.uid || ''),
    phone: String(payload.phone),
    name: String(payload.name),
    otp: Boolean(payload.otp),
    sv: Math.max(1, Number(payload.sv || 1)),
    sbAccess: payload.sbAccess ? String(payload.sbAccess) : null,
    sbRefresh: payload.sbRefresh ? String(payload.sbRefresh) : null,
    iat: nowSec,
    exp: nowSec + SESSION_TTL_SEC,
  };
  const aad = Buffer.from('QRSA-V6-HTTPONLY-SESSION', 'utf8');
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(aad);
  const ct = Buffer.concat([cipher.update(JSON.stringify(body), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${iv.toString('base64url')}.${tag.toString('base64url')}.${ct.toString('base64url')}`;
}

export function verifySessionToken(token, nowSec = Math.floor(Date.now() / 1000)) {
  if (typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  try {
    const key = deriveCookieKey();
    const iv = Buffer.from(parts[0], 'base64url');
    const tag = Buffer.from(parts[1], 'base64url');
    const ct = Buffer.from(parts[2], 'base64url');
    if (iv.length !== 12 || tag.length !== 16) return null;

    const decipher = createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAAD(Buffer.from('QRSA-V6-HTTPONLY-SESSION', 'utf8'));
    decipher.setAuthTag(tag);
    const plain = Buffer.concat([decipher.update(ct), decipher.final()]).toString('utf8');
    const parsed = JSON.parse(plain);
    if (!parsed || parsed.v !== 2 || !parsed.phone || !parsed.exp || nowSec > parsed.exp) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

export function parseCookies(cookieHeader) {
  const out = {};
  if (typeof cookieHeader !== 'string') return out;
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    out[k] = decodeURIComponent(v);
  }
  return out;
}

export function getSessionFromRequest(req) {
  const cookies = parseCookies(req.headers?.cookie || '');
  return verifySessionToken(cookies[SESSION_COOKIE_NAME]);
}

export function buildSetCookieHeader(token, isSecure = true) {
  const attrs = [
    `${SESSION_COOKIE_NAME}=${encodeURIComponent(token)}`,
    'Path=/',
    `Max-Age=${SESSION_TTL_SEC}`,
    'HttpOnly',
    'SameSite=Strict',
  ];
  if (isSecure) attrs.push('Secure');
  return attrs.join('; ');
}

export function buildClearCookieHeader(isSecure = true) {
  const attrs = [
    `${SESSION_COOKIE_NAME}=`,
    'Path=/',
    'Max-Age=0',
    'HttpOnly',
    'SameSite=Strict',
  ];
  if (isSecure) attrs.push('Secure');
  return attrs.join('; ');
}

// ---------------- AES-256-GCM Encrypted OAuth 2.0 State + PKCE Cookie (v26) ----------------
const OAUTH_STATE_AAD = Buffer.from('QRSA-V26-OAUTH-STATE', 'utf8');
const OAUTH_STATE_TTL_SEC = 600; // 10 minutes

export function signOAuthStateToken(payload, nowSec = Math.floor(Date.now() / 1000)) {
  const key = deriveCookieKey();
  const iv = randomBytes(12);
  const body = {
    v: 1,
    state: String(payload.state || ''),
    nonce: String(payload.nonce || ''),
    verifier: String(payload.verifier || ''),
    client: (payload.client === 'android_native' || payload.client === 'android_tab' || payload.client === 'android') ? payload.client : 'web',
    mode: (payload.mode === 'reset_password' || payload.mode === 'link_google' || payload.mode === 'change_google') ? payload.mode : 'login',
    changeGrant: payload.changeGrant ? String(payload.changeGrant) : null,
    returnTo: String(payload.returnTo || '/'),
    iat: nowSec,
    exp: nowSec + OAUTH_STATE_TTL_SEC,
  };
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(OAUTH_STATE_AAD);
  const ct = Buffer.concat([cipher.update(JSON.stringify(body), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${iv.toString('base64url')}.${tag.toString('base64url')}.${ct.toString('base64url')}`;
}

export function verifyOAuthStateToken(token, nowSec = Math.floor(Date.now() / 1000)) {
  if (typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  try {
    const key = deriveCookieKey();
    const iv = Buffer.from(parts[0], 'base64url');
    const tag = Buffer.from(parts[1], 'base64url');
    const ct = Buffer.from(parts[2], 'base64url');
    if (iv.length !== 12 || tag.length !== 16) return null;
    const decipher = createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAAD(OAUTH_STATE_AAD);
    decipher.setAuthTag(tag);
    const plain = Buffer.concat([decipher.update(ct), decipher.final()]).toString('utf8');
    const parsed = JSON.parse(plain);
    if (!parsed || parsed.v !== 1 || !parsed.state || !parsed.verifier || !parsed.exp || nowSec > parsed.exp) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

export function buildOAuthStateCookieHeader(token, isSecure = true) {
  const attrs = [
    `${OAUTH_STATE_COOKIE_NAME}=${encodeURIComponent(token)}`,
    'Path=/api/auth',
    `Max-Age=${OAUTH_STATE_TTL_SEC}`,
    'HttpOnly',
    'SameSite=Lax',
  ];
  if (isSecure) attrs.push('Secure');
  return attrs.join('; ');
}

export function buildClearOAuthStateCookieHeader(isSecure = true) {
  const attrs = [
    `${OAUTH_STATE_COOKIE_NAME}=`,
    'Path=/api/auth',
    'Max-Age=0',
    'HttpOnly',
    'SameSite=Lax',
  ];
  if (isSecure) attrs.push('Secure');
  return attrs.join('; ');
}

const OAUTH_HANDOFF_AAD = Buffer.from('QRSA-V26-OAUTH-HANDOFF', 'utf8');

export function signOAuthHandoffToken(payload, nowSec = Math.floor(Date.now() / 1000)) {
  const key = deriveCookieKey();
  const iv = randomBytes(12);
  const jti = randomBytes(12).toString('base64url');
  const body = {
    v: 1,
    jti,
    uid: String(payload.uid || ''),
    phone: String(payload.phone || ''),
    name: String(payload.name || ''),
    email: payload.email ? String(payload.email) : null,
    sv: Math.max(1, Number(payload.sv || 1)),
    sbAccess: payload.sbAccess ? String(payload.sbAccess) : null,
    sbRefresh: payload.sbRefresh ? String(payload.sbRefresh) : null,
    iat: nowSec,
    exp: nowSec + 90,
  };
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(OAUTH_HANDOFF_AAD);
  const ct = Buffer.concat([cipher.update(JSON.stringify(body), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${iv.toString('base64url')}.${tag.toString('base64url')}.${ct.toString('base64url')}`;
}

export function verifyOAuthHandoffToken(token, nowSec = Math.floor(Date.now() / 1000)) {
  if (typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  try {
    const key = deriveCookieKey();
    const iv = Buffer.from(parts[0], 'base64url');
    const tag = Buffer.from(parts[1], 'base64url');
    const ct = Buffer.from(parts[2], 'base64url');
    if (iv.length !== 12 || tag.length !== 16) return null;
    const decipher = createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAAD(OAUTH_HANDOFF_AAD);
    decipher.setAuthTag(tag);
    const plain = Buffer.concat([decipher.update(ct), decipher.final()]).toString('utf8');
    const parsed = JSON.parse(plain);
    if (!parsed || parsed.v !== 1 || !parsed.jti || !parsed.phone || !parsed.exp || nowSec > parsed.exp) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

const PWD_RESET_GRANT_AAD = Buffer.from('QRSA-V26-PWD-RESET-GRANT', 'utf8');
const PWD_RESET_GRANT_TTL_SEC = 300; // 5 minutes single-use

export function signPasswordResetGrantToken(payload, nowSec = Math.floor(Date.now() / 1000)) {
  const key = deriveCookieKey();
  const iv = randomBytes(12);
  const jti = randomBytes(12).toString('base64url');
  const body = {
    v: 1,
    purpose: 'google_password_reset',
    jti,
    email: String(payload.email || '').trim().toLowerCase(),
    sub: String(payload.sub || '').trim(),
    iat: nowSec,
    exp: nowSec + PWD_RESET_GRANT_TTL_SEC,
  };
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(PWD_RESET_GRANT_AAD);
  const ct = Buffer.concat([cipher.update(JSON.stringify(body), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${iv.toString('base64url')}.${tag.toString('base64url')}.${ct.toString('base64url')}`;
}

export function verifyPasswordResetGrantToken(token, nowSec = Math.floor(Date.now() / 1000)) {
  if (typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  try {
    const key = deriveCookieKey();
    const iv = Buffer.from(parts[0], 'base64url');
    const tag = Buffer.from(parts[1], 'base64url');
    const ct = Buffer.from(parts[2], 'base64url');
    if (iv.length !== 12 || tag.length !== 16) return null;
    const decipher = createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAAD(PWD_RESET_GRANT_AAD);
    decipher.setAuthTag(tag);
    const plain = Buffer.concat([decipher.update(ct), decipher.final()]).toString('utf8');
    const parsed = JSON.parse(plain);
    if (!parsed || parsed.v !== 1 || parsed.purpose !== 'google_password_reset' || !parsed.jti || !parsed.email || !parsed.exp || nowSec > parsed.exp) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

const GOOGLE_ONBOARDING_AAD = Buffer.from('QRSA-V27-GOOGLE-ONBOARDING', 'utf8');
const GOOGLE_ONBOARDING_TTL_SEC = 600; // 10 minutes single-use

export function signGoogleOnboardingToken(payload, nowSec = Math.floor(Date.now() / 1000)) {
  const key = deriveCookieKey();
  const iv = randomBytes(12);
  const jti = randomBytes(12).toString('base64url');
  const body = {
    v: 1,
    purpose: 'google_phone_onboarding',
    jti,
    sub: String(payload.sub || '').trim(),
    email: String(payload.email || '').trim().toLowerCase(),
    name: String(payload.name || '').trim().slice(0, 32),
    iat: nowSec,
    exp: nowSec + GOOGLE_ONBOARDING_TTL_SEC,
  };
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(GOOGLE_ONBOARDING_AAD);
  const ct = Buffer.concat([cipher.update(JSON.stringify(body), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${iv.toString('base64url')}.${tag.toString('base64url')}.${ct.toString('base64url')}`;
}

export function verifyGoogleOnboardingToken(token, nowSec = Math.floor(Date.now() / 1000)) {
  if (typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  try {
    const key = deriveCookieKey();
    const iv = Buffer.from(parts[0], 'base64url');
    const tag = Buffer.from(parts[1], 'base64url');
    const ct = Buffer.from(parts[2], 'base64url');
    if (iv.length !== 12 || tag.length !== 16) return null;
    const decipher = createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAAD(GOOGLE_ONBOARDING_AAD);
    decipher.setAuthTag(tag);
    const plain = Buffer.concat([decipher.update(ct), decipher.final()]).toString('utf8');
    const parsed = JSON.parse(plain);
    if (!parsed || parsed.v !== 1 || parsed.purpose !== 'google_phone_onboarding' || !parsed.jti || !parsed.sub || !parsed.email || !parsed.exp || nowSec > parsed.exp) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

export const GOOGLE_CHANGE_GRANT_COOKIE_NAME = 'qrsa_gchg';
const GOOGLE_CHANGE_GRANT_AAD = Buffer.from('QRSA-V27-GOOGLE-CHANGE-GRANT', 'utf8');
const GOOGLE_CHANGE_GRANT_TTL_SEC = 300; // 5 minutes single-use

export function signGoogleChangeGrantToken(payload, nowSec = Math.floor(Date.now() / 1000)) {
  const key = deriveCookieKey();
  const iv = randomBytes(12);
  const jti = randomBytes(12).toString('base64url');
  const body = {
    v: 1,
    purpose: 'google_account_change',
    jti,
    uid: String(payload.uid || ''),
    phone: String(payload.phone || ''),
    name: String(payload.name || ''),
    sv: Math.max(1, Number(payload.sv || 1)),
    sbAccess: payload.sbAccess ? String(payload.sbAccess) : null,
    sbRefresh: payload.sbRefresh ? String(payload.sbRefresh) : null,
    iat: nowSec,
    exp: nowSec + GOOGLE_CHANGE_GRANT_TTL_SEC,
  };
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(GOOGLE_CHANGE_GRANT_AAD);
  const ct = Buffer.concat([cipher.update(JSON.stringify(body), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${iv.toString('base64url')}.${tag.toString('base64url')}.${ct.toString('base64url')}`;
}

export function verifyGoogleChangeGrantToken(token, nowSec = Math.floor(Date.now() / 1000)) {
  if (typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  try {
    const key = deriveCookieKey();
    const iv = Buffer.from(parts[0], 'base64url');
    const tag = Buffer.from(parts[1], 'base64url');
    const ct = Buffer.from(parts[2], 'base64url');
    if (iv.length !== 12 || tag.length !== 16) return null;
    const decipher = createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAAD(GOOGLE_CHANGE_GRANT_AAD);
    decipher.setAuthTag(tag);
    const plain = Buffer.concat([decipher.update(ct), decipher.final()]).toString('utf8');
    const parsed = JSON.parse(plain);
    if (!parsed || parsed.v !== 1 || parsed.purpose !== 'google_account_change' || !parsed.jti || !parsed.phone || !parsed.exp || nowSec > parsed.exp) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

export function buildGoogleChangeCookieHeader(token, isSecure = true) {
  const attrs = [
    `${GOOGLE_CHANGE_GRANT_COOKIE_NAME}=${encodeURIComponent(token)}`,
    'Path=/api/auth',
    `Max-Age=${GOOGLE_CHANGE_GRANT_TTL_SEC}`,
    'HttpOnly',
    'SameSite=Lax',
  ];
  if (isSecure) attrs.push('Secure');
  return attrs.join('; ');
}

export function buildClearGoogleChangeCookieHeader(isSecure = true) {
  const attrs = [
    `${GOOGLE_CHANGE_GRANT_COOKIE_NAME}=`,
    'Path=/api/auth',
    'Max-Age=0',
    'HttpOnly',
    'SameSite=Lax',
  ];
  if (isSecure) attrs.push('Secure');
  return attrs.join('; ');
}

// ---------------- Single-Use OTP Consumption & Per-Phone SMS Cooldown (v26) ----------------
const consumedOtpJtis = new Map();
const smsCooldowns = new Map();
const MAX_OTP_TRACKED = 6000;

export async function consumeOtpJtiDistributed(jti, ttlSec = 600) {
  const key = String(jti || '').trim();
  if (!key) return false;
  const safeTtl = Math.max(60, Math.min(3600, Number(ttlSec) || 600));
  const redisRes = await redisPipeline([['SET', `otpused:${key}`, '1', 'EX', safeTtl, 'NX']]);
  if (redisRes) {
    return redisRes?.[0]?.result === 'OK';
  }
  const now = Date.now();
  for (const [k, expMs] of consumedOtpJtis.entries()) {
    if (expMs <= now) consumedOtpJtis.delete(k);
  }
  if (consumedOtpJtis.has(key)) return false;
  if (consumedOtpJtis.size >= MAX_OTP_TRACKED) {
    const oldest = consumedOtpJtis.keys().next().value;
    if (oldest !== undefined) consumedOtpJtis.delete(oldest);
  }
  consumedOtpJtis.set(key, now + safeTtl * 1000);
  return true;
}

export async function checkSmsCooldownDistributed(phone, cooldownSec = 60) {
  const key = String(phone || '').trim();
  if (!key) return { allowed: true, retryAfterSec: 0 };
  const safeCd = Math.max(15, Math.min(300, Number(cooldownSec) || 60));
  const redisRes = await redisPipeline([['TTL', `smscd:${key}`]]);
  if (redisRes) {
    const ttl = Number(redisRes?.[0]?.result ?? -2);
    if (ttl > 0) return { allowed: false, retryAfterSec: ttl };
    await redisPipeline([['SET', `smscd:${key}`, '1', 'EX', safeCd]]);
    return { allowed: true, retryAfterSec: 0 };
  }
  const now = Date.now();
  const until = smsCooldowns.get(key) || 0;
  if (until > now) {
    return { allowed: false, retryAfterSec: Math.max(1, Math.ceil((until - now) / 1000)) };
  }
  if (smsCooldowns.size >= MAX_OTP_TRACKED) {
    const oldest = smsCooldowns.keys().next().value;
    if (oldest !== undefined) smsCooldowns.delete(oldest);
  }
  smsCooldowns.set(key, now + safeCd * 1000);
  return { allowed: true, retryAfterSec: 0 };
}

// ---------------- AES-256-GCM Encrypted Ephemeral Anonymous Invite Tokens (v23) ----------------
// Phone number & internal UID stay 100% encrypted inside the invite URL — never readable by clients.

const redeemedInviteJtis = new Map();
const MAX_REDEEMED_JTIS = 5000;
const INVITE_AAD = Buffer.from('QRSA-V23-EPHEMERAL-INVITE', 'utf8');

export function createSignedInviteToken(
  { uid, phone, alias, ttlSec = 3600, oneTime = true },
  nowSec = Math.floor(Date.now() / 1000),
) {
  const cleanPhone = validateSessionIdentifier(phone);
  const cleanAlias = validateDisplayName(alias) || 'Quantro Kullanıcısı';
  if (!cleanPhone) throw new Error('Geçersiz davet oluşturucu kimliği');
  const safeTtl = Math.max(300, Math.min(7 * 86400, Number(ttlSec) || 3600));
  const jti = randomBytes(12).toString('base64url');
  const key = deriveCookieKey();
  const iv = randomBytes(12);
  const body = {
    v: 1,
    jti,
    uid: String(uid || ''),
    phone: cleanPhone,
    alias: cleanAlias,
    oneTime: Boolean(oneTime),
    iat: nowSec,
    exp: nowSec + safeTtl,
  };
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(INVITE_AAD);
  const ct = Buffer.concat([cipher.update(JSON.stringify(body), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    token: `QINV1.${iv.toString('base64url')}.${tag.toString('base64url')}.${ct.toString('base64url')}`,
    jti,
    alias: cleanAlias,
    oneTime: Boolean(oneTime),
    expiresAt: new Date((nowSec + safeTtl) * 1000).toISOString(),
  };
}

export function verifySignedInviteToken(rawToken, nowSec = Math.floor(Date.now() / 1000)) {
  if (typeof rawToken !== 'string') return null;
  const trimmed = rawToken.trim();
  if (!trimmed.startsWith('QINV1.') || trimmed.length > 1024) return null;
  const parts = trimmed.split('.');
  if (parts.length !== 4) return null;
  try {
    const key = deriveCookieKey();
    const iv = Buffer.from(parts[1], 'base64url');
    const tag = Buffer.from(parts[2], 'base64url');
    const ct = Buffer.from(parts[3], 'base64url');
    if (iv.length !== 12 || tag.length !== 16) return null;
    const decipher = createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAAD(INVITE_AAD);
    decipher.setAuthTag(tag);
    const plain = Buffer.concat([decipher.update(ct), decipher.final()]).toString('utf8');
    const parsed = JSON.parse(plain);
    if (!parsed || parsed.v !== 1 || !parsed.jti || !parsed.phone || !parsed.exp || nowSec > parsed.exp) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

export async function consumeInviteJtiDistributed(jti, ttlSec = 86400) {
  const key = String(jti || '').trim();
  if (!key) return false;
  const safeTtl = Math.max(60, Math.min(7 * 86400, Number(ttlSec) || 86400));
  const redisRes = await redisPipeline([['SET', `invused:${key}`, '1', 'EX', safeTtl, 'NX']]);
  if (redisRes) {
    return redisRes?.[0]?.result === 'OK';
  }
  const now = Date.now();
  for (const [k, expMs] of redeemedInviteJtis.entries()) {
    if (expMs <= now) redeemedInviteJtis.delete(k);
  }
  if (redeemedInviteJtis.has(key)) return false;
  if (redeemedInviteJtis.size >= MAX_REDEEMED_JTIS) {
    const oldest = redeemedInviteJtis.keys().next().value;
    if (oldest !== undefined) redeemedInviteJtis.delete(oldest);
  }
  redeemedInviteJtis.set(key, now + safeTtl * 1000);
  return true;
}
