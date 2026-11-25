import {
  applySecurityHeaders,
  buildClearCookieHeader,
  buildSetCookieHeader,
  checkRateLimit,
  getSessionFromRequest,
  isTrustedOrigin,
  parseJsonBody,
  signSessionToken,
  validateDisplayName,
  validatePhone,
} from './_security.js';
import {
  callSupabaseRpc,
  createAnonymousSupabaseSession,
  getSupabaseConfig,
  refreshSupabaseSession,
  signOutSupabaseSession,
} from './_supabase.js';
import { verifyOtpChallenge } from './otp.js';

function isHttpsRequest(req) {
  return req.headers?.['x-forwarded-proto'] === 'https' || process.env.VERCEL === '1';
}

export async function ensureFreshDbSession(req, res) {
  const session = getSessionFromRequest(req);
  if (!session) return null;
  if (!getSupabaseConfig().configured) return session;

  // Test or refresh Supabase JWT transparently on the server if needed
  if (!session.sbAccess && session.sbRefresh) {
    const refreshed = await refreshSupabaseSession(session.sbRefresh);
    if (refreshed) {
      session.sbAccess = refreshed.accessToken;
      session.sbRefresh = refreshed.refreshToken;
      const newToken = signSessionToken({
        uid: session.uid,
        phone: session.phone,
        name: session.name,
        otp: session.otp,
        sbAccess: session.sbAccess,
        sbRefresh: session.sbRefresh,
      });
      res.setHeader('Set-Cookie', buildSetCookieHeader(newToken, isHttpsRequest(req)));
    }
  }
  return session;
}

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

  const isHttps = isHttpsRequest(req);
  const dbCfg = getSupabaseConfig();

  // GET /api/auth -> Decrypt & verify HttpOnly AES-256-GCM session cookie server-side
  if (req.method === 'GET') {
    const session = await ensureFreshDbSession(req, res);
    if (!session) {
      return res.status(200).json({ ok: true, authenticated: false, dbConfigured: dbCfg.configured, user: null });
    }

    if (dbCfg.configured && session.sbAccess) {
      try {
        const userRow = await callSupabaseRpc('chat_login', {
          p_display_name: session.name,
          p_identifier: session.phone,
          p_identifier_type: 'phone',
        }, session.sbAccess);
        return res.status(200).json({
          ok: true,
          authenticated: true,
          dbConfigured: true,
          user: userRow,
        });
      } catch (err) {
        // Attempt token refresh once if JWT expired
        if (session.sbRefresh) {
          const refreshed = await refreshSupabaseSession(session.sbRefresh);
          if (refreshed) {
            try {
              const userRow = await callSupabaseRpc('chat_login', {
                p_display_name: session.name,
                p_identifier: session.phone,
                p_identifier_type: 'phone',
              }, refreshed.accessToken);
              const rotated = signSessionToken({
                uid: userRow.id || session.uid,
                phone: session.phone,
                name: userRow.display_name || session.name,
                otp: session.otp,
                sbAccess: refreshed.accessToken,
                sbRefresh: refreshed.refreshToken,
              });
              res.setHeader('Set-Cookie', buildSetCookieHeader(rotated, isHttps));
              return res.status(200).json({ ok: true, authenticated: true, dbConfigured: true, user: userRow });
            } catch { /* fall through */ }
          }
        }
        return res.status(401).json({ ok: false, authenticated: false, error: err.message });
      }
    }

    return res.status(200).json({
      ok: true,
      authenticated: true,
      dbConfigured: dbCfg.configured,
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
    const session = getSessionFromRequest(req);
    if (session?.sbAccess && dbCfg.configured) {
      await signOutSupabaseSession(session.sbAccess);
    }
    res.setHeader('Set-Cookie', buildClearCookieHeader(isHttps));
    return res.status(200).json({ ok: true, authenticated: false });
  }

  if (action === 'delete_account') {
    const session = await ensureFreshDbSession(req, res);
    if (!session) return res.status(401).json({ ok: false, error: 'Oturum gerekli' });
    if (dbCfg.configured && session.sbAccess) {
      await callSupabaseRpc('delete_my_account', {}, session.sbAccess);
      await signOutSupabaseSession(session.sbAccess);
    }
    res.setHeader('Set-Cookie', buildClearCookieHeader(isHttps));
    return res.status(200).json({ ok: true, deleted: true });
  }

  if (action === 'login') {
    const phone = validatePhone(body.phone);
    const name = validateDisplayName(body.display_name);
    if (!phone) return res.status(400).json({ ok: false, error: 'Geçersiz telefon numarası formatı (+905xxxxxxxxx)' });
    if (!name) return res.status(400).json({ ok: false, error: 'Görünen ad 2-32 karakter olmalı ve zararlı karakter içermemelidir' });

    let otpVerified = false;
    if (body.otpToken || process.env.REQUIRE_OTP === '1') {
      const check = verifyOtpChallenge({ phone, code: body.otpCode, token: body.otpToken });
      if (!check.valid) {
        return res.status(401).json({ ok: false, error: 'OTP doğrulaması başarısız', reason: check.reason });
      }
      otpVerified = true;
    }

    if (!dbCfg.configured) {
      // Fail-closed in production if DB env vars are missing (except local unit tests without VERCEL=1)
      if (process.env.VERCEL === '1') {
        const reason = dbCfg.urlIsPlaceholder
          ? 'SUPABASE_URL hâlâ örnek (placeholder) adres içeriyor. Vercel Environment Variables bölümüne gerçek https://<project-ref>.supabase.co adresini girip Redeploy yapın.'
          : dbCfg.urlIsPostgresUri
            ? 'SUPABASE_URL postgresql:// bağlantı dizesi olamaz; https://<project-ref>.supabase.co HTTPS API adresini girin.'
            : 'Sunucu veritabanı ayarları (SUPABASE_URL, SUPABASE_ANON_KEY) Vercel Environment Variables bölümünde tanımlı değil.';
        return res.status(503).json({ ok: false, error: reason });
      }
      const token = signSessionToken({ uid: 'local-test-uid', phone, name, otp: otpVerified });
      res.setHeader('Set-Cookie', buildSetCookieHeader(token, isHttps));
      return res.status(200).json({
        ok: true,
        authenticated: true,
        user: { id: 'local-test-uid', display_name: name, identifier: phone, otp_verified: otpVerified },
      });
    }

    try {
      const sbAuth = await createAnonymousSupabaseSession();
      const userRow = await callSupabaseRpc('chat_login', {
        p_display_name: name,
        p_identifier: phone,
        p_identifier_type: 'phone',
      }, sbAuth.accessToken);

      const cookieToken = signSessionToken({
        uid: userRow.id,
        phone: userRow.identifier || phone,
        name: userRow.display_name || name,
        otp: otpVerified,
        sbAccess: sbAuth.accessToken,
        sbRefresh: sbAuth.refreshToken,
      });
      res.setHeader('Set-Cookie', buildSetCookieHeader(cookieToken, isHttps));
      return res.status(200).json({
        ok: true,
        authenticated: true,
        user: { ...userRow, otp_verified: otpVerified },
      });
    } catch (err) {
      const causeDetail = err.cause?.code || err.cause?.message || '';
      return res.status(502).json({
        ok: false,
        error: `Veritabanı doğrulama hatası: ${err.message}${causeDetail ? ` (${causeDetail})` : ''}`,
      });
    }
  }

  return res.status(400).json({ ok: false, error: 'Geçersiz action parametresi' });
}
