import {
  SESSION_COOKIE_NAME,
  applySecurityHeaders,
  buildClearCookieHeader,
  buildSetCookieHeader,
  checkRateLimit,
  isTrustedOrigin,
  parseCookies,
  parseJsonBody,
  signSessionToken,
  validateDisplayName,
  validatePhone,
  verifySessionToken,
} from './_security.js';
import { verifyOtpChallenge } from './otp.js';

export default async function handler(req, res) {
  applySecurityHeaders(req, res);
  res.setHeader('Content-Type', 'application/json; charset=utf-8');

  if (!isTrustedOrigin(req)) {
    return res.status(403).json({ ok: false, error: 'Untrusted origin' });
  }

  const rl = checkRateLimit(req, 'auth', 30, 60_000);
  if (!rl.allowed) {
    res.setHeader('Retry-After', String(rl.retryAfterSec));
    return res.status(429).json({ ok: false, error: 'Too many requests' });
  }

  const isHttps = req.headers?.['x-forwarded-proto'] === 'https' || process.env.VERCEL === '1';

  // GET /api/auth -> Server-side verification of HttpOnly HMAC session cookie
  if (req.method === 'GET') {
    const cookies = parseCookies(req.headers?.cookie || '');
    const token = cookies[SESSION_COOKIE_NAME];
    const session = verifySessionToken(token);
    if (!session) {
      return res.status(200).json({ ok: true, authenticated: false, user: null });
    }
    return res.status(200).json({
      ok: true,
      authenticated: true,
      user: {
        id: session.uid || null,
        display_name: session.name,
        identifier: session.phone,
        otp_verified: session.otp,
      },
    });
  }

  if (req.method !== 'POST') {
    res.setHeader('Allow', 'GET, POST');
    return res.status(405).json({ ok: false, error: 'Method Not Allowed' });
  }

  let body;
  try {
    body = parseJsonBody(req, 8192);
  } catch (err) {
    return res.status(400).json({ ok: false, error: err.message });
  }

  const { action } = body;

  if (action === 'logout') {
    res.setHeader('Set-Cookie', buildClearCookieHeader(isHttps));
    return res.status(200).json({ ok: true, authenticated: false });
  }

  if (action === 'login' || action === 'refresh-profile') {
    const phone = validatePhone(body.phone);
    const name = validateDisplayName(body.display_name);
    if (!phone) return res.status(400).json({ ok: false, error: 'Geçersiz telefon numarası formatı (+905xxxxxxxxx)' });
    if (!name) return res.status(400).json({ ok: false, error: 'Görünen ad 2-32 karakter olmalı ve zararlı karakter içermemelidir' });

    // For profile refresh, caller MUST already hold a valid HttpOnly cookie matching the same phone
    if (action === 'refresh-profile') {
      const cookies = parseCookies(req.headers?.cookie || '');
      const current = verifySessionToken(cookies[SESSION_COOKIE_NAME]);
      if (!current || current.phone !== phone) {
        return res.status(401).json({ ok: false, error: 'Yetkisiz profil güncelleme denemesi' });
      }
      const nextToken = signSessionToken({ uid: current.uid, phone: current.phone, name, otp: current.otp });
      res.setHeader('Set-Cookie', buildSetCookieHeader(nextToken, isHttps));
      return res.status(200).json({ ok: true, authenticated: true, user: { id: current.uid, display_name: name, identifier: current.phone } });
    }

    // Verify 2FA OTP if supplied (or enforce when REQUIRE_OTP=1 env is set)
    let otpVerified = false;
    if (body.otpToken || process.env.REQUIRE_OTP === '1') {
      const check = verifyOtpChallenge({ phone, code: body.otpCode, token: body.otpToken });
      if (!check.valid) {
        return res.status(401).json({ ok: false, error: 'OTP doğrulaması başarısız', reason: check.reason });
      }
      otpVerified = true;
    }

    const uid = typeof body.uid === 'string' && /^[a-zA-Z0-9_-]{1,64}$/.test(body.uid) ? body.uid : '';
    const token = signSessionToken({ uid, phone, name, otp: otpVerified });
    res.setHeader('Set-Cookie', buildSetCookieHeader(token, isHttps));
    return res.status(200).json({
      ok: true,
      authenticated: true,
      user: { id: uid || null, display_name: name, identifier: phone, otp_verified: otpVerified },
    });
  }

  return res.status(400).json({ ok: false, error: 'Geçersiz action parametresi' });
}
