import { createHmac, timingSafeEqual } from 'node:crypto';

export const SESSION_COOKIE_NAME = 'qrsa_sess';
export const SESSION_TTL_SEC = 30 * 24 * 60 * 60; // 30 days

const ALLOWED_ORIGINS = new Set([
  'https://quantro-messenger.vercel.app',
  'http://localhost:3000',
  'http://127.0.0.1:3000',
]);

// Sliding-window in-memory IP rate limiter
const rateBuckets = new Map();

export function getSessionSecret() {
  return process.env.QUANTRO_SESSION_SECRET || process.env.QUANTRO_OTP_SECRET || 'quantro-v5-dev-hmac-secret-change-in-vercel-env';
}

export function getClientIp(req) {
  const xff = req.headers?.['x-forwarded-for'];
  if (typeof xff === 'string' && xff.length) return xff.split(',')[0].trim();
  return req.socket?.remoteAddress || 'unknown';
}

export function checkRateLimit(req, bucket = 'default', maxRequests = 30, windowMs = 60_000) {
  const key = `${bucket}:${getClientIp(req)}`;
  const now = Date.now();
  const list = (rateBuckets.get(key) || []).filter((ts) => now - ts < windowMs);
  if (list.length >= maxRequests) {
    rateBuckets.set(key, list);
    return { allowed: false, remaining: 0, retryAfterSec: Math.ceil((windowMs - (now - list[0])) / 1000) };
  }
  list.push(now);
  rateBuckets.set(key, list);
  return { allowed: true, remaining: maxRequests - list.length, retryAfterSec: 0 };
}

export function applySecurityHeaders(req, res) {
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
  const origin = req.headers?.origin;
  if (!origin) return true; // Same-origin or direct server/curl call without Origin header
  if (ALLOWED_ORIGINS.has(origin)) return true;
  if (origin.endsWith('.vercel.app') && origin.startsWith('https://quantro-messenger')) return true;
  return false;
}

// ---------------- Strict Parameter Validation ----------------

export function validatePhone(raw) {
  const clean = String(raw || '').trim();
  if (!/^\+905\d{9}$/.test(clean)) return null;
  return clean;
}

export function validateDisplayName(raw) {
  const clean = String(raw || '').trim();
  if (clean.length < 2 || clean.length > 32) return null;
  // Block control chars & HTML tag injection characters
  if (/[<>`\\\x00-\x1f\x7f]/.test(clean)) return null;
  return clean;
}

export function parseJsonBody(req, maxBytes = 16384) {
  if (req.body && typeof req.body === 'object') return req.body;
  if (typeof req.body === 'string') {
    if (Buffer.byteLength(req.body, 'utf8') > maxBytes) {
      throw new Error('Payload too large');
    }
    return JSON.parse(req.body || '{}');
  }
  return {};
}

// ---------------- HttpOnly Signed Session Cookie ----------------

export function signSessionToken(payload, nowSec = Math.floor(Date.now() / 1000)) {
  const body = {
    v: 1,
    uid: String(payload.uid || ''),
    phone: String(payload.phone),
    name: String(payload.name),
    otp: Boolean(payload.otp),
    iat: nowSec,
    exp: nowSec + SESSION_TTL_SEC,
  };
  const encoded = Buffer.from(JSON.stringify(body), 'utf8').toString('base64url');
  const sig = createHmac('sha256', getSessionSecret())
    .update(`QRSA-SESS-V1.${encoded}`)
    .digest('base64url');
  return `${encoded}.${sig}`;
}

export function verifySessionToken(token, nowSec = Math.floor(Date.now() / 1000)) {
  if (typeof token !== 'string' || !token.includes('.')) return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [encoded, providedSig] = parts;
  const expectedSig = createHmac('sha256', getSessionSecret())
    .update(`QRSA-SESS-V1.${encoded}`)
    .digest('base64url');

  const a = Buffer.from(providedSig, 'utf8');
  const b = Buffer.from(expectedSig, 'utf8');
  if (a.length !== b.length || !timingSafeEqual(a, b)) return null;

  try {
    const parsed = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8'));
    if (!parsed || parsed.v !== 1 || !parsed.phone || !parsed.exp || nowSec > parsed.exp) {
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
