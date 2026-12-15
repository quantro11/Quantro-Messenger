import {
  applySecurityHeaders,
  buildClearCookieHeader,
  buildSetCookieHeader,
  checkAccountLockoutDistributed,
  checkRateLimitDistributed,
  clearAccountFailuresDistributed,
  getCachedSessionVersionDistributed,
  getClientIp,
  getSessionFromRequest,
  hashAccountPassword,
  invalidateCachedSessionVersionDistributed,
  isTrustedOrigin,
  logSecurityEvent,
  parseJsonBody,
  recordAccountFailureDistributed,
  setCachedSessionVersionDistributed,
  signSessionToken,
  validateDisplayName,
  validatePhone,
  validateSafeText,
  validateUsername,
  verifyAccountPassword,
} from './_security.js';
import {
  callSupabaseRpc,
  createAnonymousSupabaseSession,
  getSupabaseConfig,
  refreshSupabaseSession,
  signOutSupabaseSession,
} from './_supabase.js';
import { verifyOtpChallenge } from './otp.js';

// In-memory store for non-DB test environments to verify password, revocation & duplicate-register enforcement
const localPasswordHashes = new Map();
const localRegisteredPhones = new Set();
const localSessionVersions = new Map();

function getLocalSessionVersion(phone) {
  return localSessionVersions.get(phone) || 1;
}

function bumpLocalSessionVersion(phone) {
  const next = getLocalSessionVersion(phone) + 1;
  localSessionVersions.set(phone, next);
  return next;
}

function sanitizeUserRow(row) {
  if (!row || typeof row !== 'object') return row;
  const { password_hash: _drop, ...safe } = row;
  return safe;
}

function isHttpsRequest(req) {
  return req.headers?.['x-forwarded-proto'] === 'https' || process.env.VERCEL === '1';
}

function validateAvatarData(raw) {
  if (raw === undefined || raw === null || raw === '') return null;
  const s = String(raw);
  if (/^data:image\/(png|jpeg|webp|svg\+xml);base64,/i.test(s) && s.length <= 120_000) return s;
  return false;
}

/**
 * Restores a verified user row from Supabase using the cryptographically authenticated
 * HttpOnly AES-256-GCM cookie. Transparently refreshes or re-mints expired Supabase JWTs
 * so the user stays logged in seamlessly across browser restarts & multi-tab sessions.
 */
async function restoreVerifiedDbUser(session, req, res) {
  const isHttps = isHttpsRequest(req);
  const tryLoad = async (accessToken) => {
    try {
      return await callSupabaseRpc('chat_login_existing', { p_identifier: session.phone }, accessToken);
    } catch (err) {
      const msg = String(err?.message || '').toLowerCase();
      if (msg.includes('could not find the function') || msg.includes('pgrst202')) {
        return callSupabaseRpc('chat_login', {
          p_display_name: session.name || 'Kullanıcı',
          p_identifier: session.phone,
          p_identifier_type: 'phone',
        }, accessToken);
      }
      throw err;
    }
  };

  // 1. Try existing Supabase JWT
  if (session.sbAccess) {
    try {
      const userRow = await tryLoad(session.sbAccess);
      const dbSv = Number(userRow?.session_version || 1);
      if (Number(session.sv || 1) < dbSv) throw new Error('session_revoked');
      // Sliding 365-day renewal if cookie is older than 24h
      const nowSec = Math.floor(Date.now() / 1000);
      if (!session.iat || nowSec - session.iat > 86400) {
        const renewed = signSessionToken({
          uid: userRow.id || session.uid,
          phone: userRow.identifier || session.phone,
          name: userRow.display_name || session.name,
          otp: session.otp,
          sv: dbSv,
          sbAccess: session.sbAccess,
          sbRefresh: session.sbRefresh,
        });
        res.setHeader('Set-Cookie', buildSetCookieHeader(renewed, isHttps));
      }
      return { userRow, accessToken: session.sbAccess, refreshToken: session.sbRefresh };
    } catch (err) {
      const em = String(err?.message || '');
      if (em.includes('account_not_found') || em.includes('session_revoked')) throw err;
    }
  }

  // 2. Try Supabase refresh token
  if (session.sbRefresh) {
    const refreshed = await refreshSupabaseSession(session.sbRefresh).catch(() => null);
    if (refreshed?.accessToken) {
      try {
        const userRow = await tryLoad(refreshed.accessToken);
        const dbSv = Number(userRow?.session_version || 1);
        if (Number(session.sv || 1) < dbSv) throw new Error('session_revoked');
        const rotated = signSessionToken({
          uid: userRow.id || session.uid,
          phone: userRow.identifier || session.phone,
          name: userRow.display_name || session.name,
          otp: session.otp,
          sv: dbSv,
          sbAccess: refreshed.accessToken,
          sbRefresh: refreshed.refreshToken,
        });
        res.setHeader('Set-Cookie', buildSetCookieHeader(rotated, isHttps));
        return { userRow, accessToken: refreshed.accessToken, refreshToken: refreshed.refreshToken };
      } catch (err) {
        const em = String(err?.message || '');
        if (em.includes('account_not_found') || em.includes('session_revoked')) throw err;
      }
    }
  }

  // 3. Cookie was already AES-256-GCM authenticated by OUR server — mint fresh Supabase JWT
  const freshAuth = await createAnonymousSupabaseSession();
  const userRow = await tryLoad(freshAuth.accessToken);
  const dbSv = Number(userRow?.session_version || 1);
  if (Number(session.sv || 1) < dbSv) throw new Error('session_revoked');
  const rotated = signSessionToken({
    uid: userRow.id || session.uid,
    phone: userRow.identifier || session.phone,
    name: userRow.display_name || session.name,
    otp: session.otp,
    sv: dbSv,
    sbAccess: freshAuth.accessToken,
    sbRefresh: freshAuth.refreshToken,
  });
  res.setHeader('Set-Cookie', buildSetCookieHeader(rotated, isHttps));
  return { userRow, accessToken: freshAuth.accessToken, refreshToken: freshAuth.refreshToken };
}

export async function ensureFreshDbSession(req, res) {
  const session = getSessionFromRequest(req);
  if (!session) return null;
  if (!getSupabaseConfig().configured) {
    if (Number(session.sv || 1) < getLocalSessionVersion(session.phone)) {
      res.setHeader('Set-Cookie', buildClearCookieHeader(isHttpsRequest(req)));
      logSecurityEvent('session_revoked_rejected', { phone: session.phone, ip: getClientIp(req) });
      return null;
    }
    return session;
  }

  if (session.sbAccess) {
    // Enforce server-side session_version revocation using Redis/L1 cache + indexed DB PK lookup
    const cachedSv = await getCachedSessionVersionDistributed(session.uid);
    if (cachedSv !== null) {
      if (Number(session.sv || 1) < cachedSv) {
        res.setHeader('Set-Cookie', buildClearCookieHeader(isHttpsRequest(req)));
        logSecurityEvent('session_revoked_rejected', { phone: session.phone, ip: getClientIp(req) });
        return null;
      }
      return session;
    }
    try {
      const dbSv = await callSupabaseRpc('get_my_session_version', {}, session.sbAccess);
      if (typeof dbSv === 'number') {
        await setCachedSessionVersionDistributed(session.uid, dbSv);
        if (Number(session.sv || 1) < dbSv) {
          res.setHeader('Set-Cookie', buildClearCookieHeader(isHttpsRequest(req)));
          logSecurityEvent('session_revoked_rejected', { phone: session.phone, ip: getClientIp(req) });
          return null;
        }
      }
      return session;
    } catch (err) {
      const em = String(err?.message || '').toLowerCase();
      if (em.includes('could not find the function') || em.includes('pgrst202')) {
        return session; // graceful fallback only if migration not yet applied
      }
      if (em.includes('account_not_found')) {
        res.setHeader('Set-Cookie', buildClearCookieHeader(isHttpsRequest(req)));
        return null;
      }
      // Expired JWT -> fall through to restoreVerifiedDbUser below
    }
  }

  try {
    const restored = await restoreVerifiedDbUser(session, req, res);
    session.sbAccess = restored.accessToken;
    session.sbRefresh = restored.refreshToken;
    session.uid = restored.userRow?.id || session.uid;
    return session;
  } catch (err) {
    if (String(err?.message || '').includes('session_revoked') || String(err?.message || '').includes('account_not_found')) {
      res.setHeader('Set-Cookie', buildClearCookieHeader(isHttpsRequest(req)));
      logSecurityEvent('session_revoked_rejected', { phone: session.phone, ip: getClientIp(req) });
      return null;
    }
    return session;
  }
}

export default async function handler(req, res) {
  applySecurityHeaders(req, res);
  res.setHeader('Content-Type', 'application/json; charset=utf-8');

  if (!isTrustedOrigin(req)) {
    return res.status(403).json({ ok: false, error: 'Untrusted origin' });
  }

  const rl = await checkRateLimitDistributed(req, 'auth', 40, 60_000);
  if (!rl.allowed) {
    res.setHeader('Retry-After', String(rl.retryAfterSec));
    return res.status(429).json({ ok: false, error: 'Too many requests' });
  }

  const isHttps = isHttpsRequest(req);
  const dbCfg = getSupabaseConfig();

  // GET /api/auth -> Decrypt & verify 365-day HttpOnly AES-256-GCM cookie & silently auto-login
  if (req.method === 'GET') {
    const session = getSessionFromRequest(req);
    if (!session) {
      return res.status(200).json({ ok: true, authenticated: false, dbConfigured: dbCfg.configured, user: null });
    }

    if (dbCfg.configured) {
      try {
        const { userRow } = await restoreVerifiedDbUser(session, req, res);
        return res.status(200).json({
          ok: true,
          authenticated: true,
          dbConfigured: true,
          user: sanitizeUserRow(userRow),
        });
      } catch (err) {
        const em = String(err?.message || '');
        if (em.includes('session_revoked')) {
          res.setHeader('Set-Cookie', buildClearCookieHeader(isHttps));
          logSecurityEvent('session_revoked_rejected', { phone: session.phone, ip: getClientIp(req) });
          return res.status(401).json({ ok: false, authenticated: false, code: 'SESSION_REVOKED', error: 'Oturumunuz sonlandırıldı. Lütfen yeniden giriş yapın.' });
        }
        if (em.includes('account_not_found')) {
          res.setHeader('Set-Cookie', buildClearCookieHeader(isHttps));
          return res.status(200).json({ ok: true, authenticated: false, dbConfigured: true, user: null });
        }
        return res.status(503).json({ ok: false, authenticated: false, transient: true, error: err.message });
      }
    }

    if (Number(session.sv || 1) < getLocalSessionVersion(session.phone)) {
      res.setHeader('Set-Cookie', buildClearCookieHeader(isHttps));
      logSecurityEvent('session_revoked_rejected', { phone: session.phone, ip: getClientIp(req) });
      return res.status(401).json({ ok: false, authenticated: false, code: 'SESSION_REVOKED', error: 'Oturumunuz sonlandırıldı. Lütfen yeniden giriş yapın.' });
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
    body = parseJsonBody(req, 160_000);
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

  // Authenticated session revocation (invalidates all other devices immediately)
  if (action === 'revoke_all_sessions') {
    const session = await ensureFreshDbSession(req, res);
    if (!session) return res.status(401).json({ ok: false, error: 'Oturum gerekli' });
    let nextSv;
    if (!dbCfg.configured) {
      nextSv = bumpLocalSessionVersion(session.phone);
    } else {
      try {
        nextSv = Number(await callSupabaseRpc('revoke_my_sessions', {}, session.sbAccess)) || (Number(session.sv || 1) + 1);
      } catch (err) {
        return res.status(502).json({ ok: false, error: err.message || 'Oturumlar sonlandırılamadı.' });
      }
    }
    await invalidateCachedSessionVersionDistributed(session.uid);
    const freshToken = signSessionToken({
      uid: session.uid,
      phone: session.phone,
      name: session.name,
      otp: session.otp,
      sv: nextSv,
      sbAccess: session.sbAccess,
      sbRefresh: session.sbRefresh,
    });
    res.setHeader('Set-Cookie', buildSetCookieHeader(freshToken, isHttps));
    logSecurityEvent('sessions_revoked_all', { phone: session.phone, sv: nextSv, ip: getClientIp(req) });
    return res.status(200).json({ ok: true, revoked: true, session_version: nextSv });
  }

  // Authenticated password change/set (requires active HttpOnly session + current password if already set + bumps session_version)
  if (action === 'change_password') {
    const session = await ensureFreshDbSession(req, res);
    if (!session) return res.status(401).json({ ok: false, error: 'Oturum gerekli' });
    const newPassword = typeof body.new_password === 'string' ? body.new_password : '';
    const currentPassword = typeof body.current_password === 'string' ? body.current_password : '';
    let newHash;
    try {
      newHash = hashAccountPassword(newPassword);
    } catch (pwErr) {
      return res.status(400).json({ ok: false, error: pwErr.message });
    }
    if (!dbCfg.configured) {
      const existing = localPasswordHashes.get(session.phone);
      if (existing && !verifyAccountPassword(currentPassword, existing)) {
        return res.status(401).json({ ok: false, error: 'Mevcut şifre hatalı.' });
      }
      localPasswordHashes.set(session.phone, newHash);
      const nextSv = bumpLocalSessionVersion(session.phone);
      const freshToken = signSessionToken({
        uid: session.uid, phone: session.phone, name: session.name, otp: session.otp, sv: nextSv,
      });
      res.setHeader('Set-Cookie', buildSetCookieHeader(freshToken, isHttps));
      logSecurityEvent('password_changed', { phone: session.phone, sv: nextSv, ip: getClientIp(req) });
      return res.status(200).json({ ok: true, updated: true, session_version: nextSv });
    }
    try {
      const challenge = await callSupabaseRpc('get_account_auth_challenge', { p_identifier: session.phone }, session.sbAccess).catch(() => null);
      if (challenge?.has_password && !verifyAccountPassword(currentPassword, challenge.password_hash)) {
        return res.status(401).json({ ok: false, error: 'Mevcut şifre hatalı.' });
      }
      const nextSv = Number(await callSupabaseRpc('set_my_account_password', { p_password_hash: newHash }, session.sbAccess)) || (Number(session.sv || 1) + 1);
      await invalidateCachedSessionVersionDistributed(session.uid);
      const freshToken = signSessionToken({
        uid: session.uid, phone: session.phone, name: session.name, otp: session.otp, sv: nextSv,
        sbAccess: session.sbAccess, sbRefresh: session.sbRefresh,
      });
      res.setHeader('Set-Cookie', buildSetCookieHeader(freshToken, isHttps));
      logSecurityEvent('password_changed', { phone: session.phone, sv: nextSv, ip: getClientIp(req) });
      return res.status(200).json({ ok: true, updated: true, session_version: nextSv });
    } catch (err) {
      return res.status(502).json({ ok: false, error: err.message || 'Şifre güncellenemedi.' });
    }
  }

  // OTP-verified Password Reset ("Şifremi Unuttum") — strictly requires valid HMAC-signed 6-digit OTP!
  if (action === 'reset_password') {
    const phone = validatePhone(body.phone);
    if (!phone) return res.status(400).json({ ok: false, error: 'Geçersiz telefon numarası formatı (+905xxxxxxxxx)' });

    const lock = await checkAccountLockoutDistributed(phone);
    if (lock.locked) {
      res.setHeader('Retry-After', String(lock.retryAfterSec));
      return res.status(429).json({ ok: false, code: 'ACCOUNT_LOCKED', error: `Çok fazla deneme. ${lock.retryAfterSec} saniye sonra tekrar deneyin.` });
    }

    const check = verifyOtpChallenge({ phone, code: body.otpCode, token: body.otpToken });
    if (!check.valid) {
      await recordAccountFailureDistributed(phone);
      logSecurityEvent('password_reset_otp_failed', { phone, reason: check.reason, ip: getClientIp(req) });
      return res.status(401).json({ ok: false, code: 'OTP_REQUIRED', error: 'Şifre sıfırlamak için geçerli 6 haneli OTP doğrulaması gereklidir.' });
    }

    let newHash;
    try {
      newHash = hashAccountPassword(typeof body.new_password === 'string' ? body.new_password : '');
    } catch (pwErr) {
      return res.status(400).json({ ok: false, error: pwErr.message });
    }

    if (!dbCfg.configured) {
      if (!localRegisteredPhones.has(phone) && !localPasswordHashes.has(phone)) {
        return res.status(404).json({ ok: false, code: 'ACCOUNT_NOT_FOUND', error: 'Bu numara ile kayıtlı hesap bulunamadı.' });
      }
      localPasswordHashes.set(phone, newHash);
      const nextSv = bumpLocalSessionVersion(phone);
      await clearAccountFailuresDistributed(phone);
      logSecurityEvent('password_reset_verified', { phone, sv: nextSv, ip: getClientIp(req) });
      return res.status(200).json({ ok: true, reset: true, session_version: nextSv });
    }

    try {
      const sbAuth = await createAnonymousSupabaseSession();
      const rpcParams = { p_identifier: phone, p_new_password_hash: newHash };
      let nextSvRaw;
      try {
        nextSvRaw = await callSupabaseRpc('reset_account_password_by_identifier', rpcParams, sbAuth.accessToken);
      } catch (firstErr) {
        if (String(firstErr?.message || '').toLowerCase().includes('schema cache')) {
          await new Promise((r) => setTimeout(r, 450));
          nextSvRaw = await callSupabaseRpc('reset_account_password_by_identifier', rpcParams, sbAuth.accessToken);
        } else {
          throw firstErr;
        }
      }
      const nextSv = Number(nextSvRaw) || 2;
      await clearAccountFailuresDistributed(phone);
      logSecurityEvent('password_reset_verified', { phone, sv: nextSv, ip: getClientIp(req) });
      return res.status(200).json({ ok: true, reset: true, session_version: nextSv });
    } catch (err) {
      if (String(err?.message || '').includes('account_not_found')) {
        return res.status(404).json({ ok: false, code: 'ACCOUNT_NOT_FOUND', error: 'Bu numara ile kayıtlı hesap bulunamadı.' });
      }
      return res.status(502).json({ ok: false, error: err.message || 'Şifre sıfırlanamadı.' });
    }
  }

  // Authenticated sign-in for existing registered users (enforces scrypt password or verified OTP + per-account lockout)
  if (action === 'login_phone') {
    const phone = validatePhone(body.phone);
    if (!phone) return res.status(400).json({ ok: false, error: 'Geçersiz telefon numarası formatı (+905xxxxxxxxx)' });

    const lock = await checkAccountLockoutDistributed(phone);
    if (lock.locked) {
      res.setHeader('Retry-After', String(lock.retryAfterSec));
      return res.status(429).json({
        ok: false,
        code: 'ACCOUNT_LOCKED',
        error: `Çok fazla hatalı deneme. Lütfen ${lock.retryAfterSec} saniye sonra tekrar deneyin.`,
      });
    }

    const suppliedPassword = typeof body.password === 'string' ? body.password : '';
    let otpVerified = false;
    if (body.otpToken || process.env.REQUIRE_OTP === '1') {
      const check = verifyOtpChallenge({ phone, code: body.otpCode, token: body.otpToken });
      if (!check.valid) {
        await recordAccountFailureDistributed(phone);
        return res.status(401).json({ ok: false, error: 'OTP doğrulaması başarısız', reason: check.reason });
      }
      otpVerified = true;
    }

    if (!dbCfg.configured) {
      if (process.env.VERCEL === '1') {
        return res.status(503).json({ ok: false, error: 'Sunucu veritabanı yapılandırılmadı.' });
      }
      const storedLocalHash = localPasswordHashes.get(phone);
      if (storedLocalHash && !otpVerified) {
        if (!suppliedPassword) {
          return res.status(401).json({ ok: false, code: 'PASSWORD_REQUIRED', error: 'Bu hesap şifre korumalıdır. Lütfen hesap şifrenizi girin.' });
        }
        if (!verifyAccountPassword(suppliedPassword, storedLocalHash)) {
          await recordAccountFailureDistributed(phone);
          return res.status(401).json({ ok: false, code: 'INVALID_PASSWORD', error: 'Telefon numarası veya şifre hatalı.' });
        }
      }
      await clearAccountFailuresDistributed(phone);
      const token = signSessionToken({ uid: 'local-test-uid', phone, name: 'Kayıtlı Kullanıcı', otp: otpVerified, sv: getLocalSessionVersion(phone) });
      res.setHeader('Set-Cookie', buildSetCookieHeader(token, isHttps));
      return res.status(200).json({
        ok: true,
        authenticated: true,
        user: { id: 'local-test-uid', display_name: 'Kayıtlı Kullanıcı', identifier: phone, otp_verified: otpVerified },
      });
    }

    try {
      const sbAuth = await createAnonymousSupabaseSession();

      // Verify account password hash (prevents phone-only Account Takeover)
      let challenge = null;
      try {
        challenge = await callSupabaseRpc('get_account_auth_challenge', { p_identifier: phone }, sbAuth.accessToken);
      } catch { /* older schema fallback */ }

      if (challenge?.has_password && !otpVerified) {
        if (!suppliedPassword) {
          return res.status(401).json({
            ok: false,
            code: 'PASSWORD_REQUIRED',
            error: 'Bu hesap şifre korumalıdır. Lütfen hesap şifrenizi girin.',
          });
        }
        if (!verifyAccountPassword(suppliedPassword, challenge.password_hash)) {
          await recordAccountFailureDistributed(phone);
          return res.status(401).json({
            ok: false,
            code: 'INVALID_PASSWORD',
            error: 'Telefon numarası veya şifre hatalı.',
          });
        }
      }
      await clearAccountFailuresDistributed(phone);

      const userRow = await callSupabaseRpc('chat_login_existing', { p_identifier: phone }, sbAuth.accessToken);

      // If legacy account had no password yet and user supplied a valid password now, upgrade account security
      if (challenge?.exists && !challenge?.has_password && suppliedPassword.length >= 6) {
        try {
          const newHash = hashAccountPassword(suppliedPassword);
          await callSupabaseRpc('set_my_account_password', { p_password_hash: newHash }, sbAuth.accessToken);
        } catch { /* non-fatal */ }
      }

      const cookieToken = signSessionToken({
        uid: userRow.id,
        phone: userRow.identifier || phone,
        name: userRow.display_name,
        otp: otpVerified,
        sv: Number(userRow.session_version || 1),
        sbAccess: sbAuth.accessToken,
        sbRefresh: sbAuth.refreshToken,
      });
      res.setHeader('Set-Cookie', buildSetCookieHeader(cookieToken, isHttps));
      return res.status(200).json({
        ok: true,
        authenticated: true,
        user: { ...sanitizeUserRow(userRow), otp_verified: otpVerified },
      });
    } catch (err) {
      if (String(err?.message || '').includes('account_not_found')) {
        return res.status(404).json({
          ok: false,
          code: 'ACCOUNT_NOT_FOUND',
          error: 'Bu numara henüz kayıtlı değil. Lütfen "İlk Kez Kayıt Ol" sekmesinden tek seferlik kaydınızı oluşturun.',
        });
      }
      const causeDetail = err.cause?.code || err.cause?.message || '';
      return res.status(502).json({
        ok: false,
        error: `Veritabanı doğrulama hatası: ${err.message}${causeDetail ? ` (${causeDetail})` : ''}`,
      });
    }
  }

  // First-time WhatsApp-style registration OR legacy login
  if (action === 'register' || action === 'login') {
    const phone = validatePhone(body.phone);
    const name = validateDisplayName(body.display_name);
    if (!phone) return res.status(400).json({ ok: false, error: 'Geçersiz telefon numarası formatı (+905xxxxxxxxx)' });
    if (!name) return res.status(400).json({ ok: false, error: 'İsim soyisim 2-32 karakter olmalı ve zararlı karakter içermemelidir' });

    const username = body.username !== undefined ? validateUsername(body.username) : null;
    if (action === 'register' && (!username || username === '')) {
      return res.status(400).json({ ok: false, error: 'Kullanıcı adı 3-24 karakter (sadece küçük harf, rakam ve _) olmalıdır' });
    }
    if (body.username !== undefined && username === null) {
      return res.status(400).json({ ok: false, error: 'Geçersiz kullanıcı adı formatı (a-z, 0-9, _)' });
    }

    const avatarData = validateAvatarData(body.avatar_data);
    if (avatarData === false) {
      return res.status(400).json({ ok: false, error: 'Geçersiz profil fotoğrafı (maks. 90KB PNG/JPEG/WebP)' });
    }

    const about = body.about !== undefined ? (validateSafeText(String(body.about).trim() || ' ', 140) || null) : null;

    let passwordHash = null;
    if (body.password !== undefined && body.password !== null && String(body.password) !== '') {
      try {
        passwordHash = hashAccountPassword(String(body.password));
      } catch (pwErr) {
        return res.status(400).json({ ok: false, error: pwErr.message });
      }
    }

    let otpVerified = false;
    if (body.otpToken || process.env.REQUIRE_OTP === '1') {
      const check = verifyOtpChallenge({ phone, code: body.otpCode, token: body.otpToken });
      if (!check.valid) {
        return res.status(401).json({ ok: false, error: 'OTP doğrulaması başarısız', reason: check.reason });
      }
      otpVerified = true;
    }

    if (!dbCfg.configured) {
      if (process.env.VERCEL === '1') {
        const reason = dbCfg.urlIsPlaceholder
          ? 'SUPABASE_URL hâlâ örnek (placeholder) adres içeriyor. Vercel Environment Variables bölümüne gerçek https://<project-ref>.supabase.co adresini girip Redeploy yapın.'
          : dbCfg.urlIsPostgresUri
            ? 'SUPABASE_URL postgresql:// bağlantı dizesi olamaz; https://<project-ref>.supabase.co HTTPS API adresini girin.'
            : 'Sunucu veritabanı ayarları (SUPABASE_URL, SUPABASE_ANON_KEY) Vercel Environment Variables bölümünde tanımlı değil.';
        return res.status(503).json({ ok: false, error: reason });
      }
      if (action === 'register' && (localRegisteredPhones.has(phone) || localPasswordHashes.has(phone))) {
        logSecurityEvent('register_takeover_blocked', { phone, ip: getClientIp(req) });
        return res.status(409).json({
          ok: false,
          code: 'ACCOUNT_EXISTS',
          error: 'Bu telefon numarası zaten kayıtlı. Lütfen "Hesabım Var" sekmesinden şifrenizle giriş yapın.',
        });
      }
      // P0 SECURITY: Close legacy action:'login' bypass on password-protected accounts!
      if (action === 'login' && localPasswordHashes.has(phone) && !otpVerified) {
        const suppliedPw = typeof body.password === 'string' ? body.password : '';
        if (!suppliedPw || !verifyAccountPassword(suppliedPw, localPasswordHashes.get(phone))) {
          logSecurityEvent('login_backdoor_blocked', { phone, ip: getClientIp(req) });
          return res.status(401).json({
            ok: false,
            code: suppliedPw ? 'INVALID_PASSWORD' : 'PASSWORD_REQUIRED',
            error: 'Bu hesap şifre korumalıdır. Lütfen şifrenizle giriş yapın.',
          });
        }
      }
      if (action === 'register') localRegisteredPhones.add(phone);
      if (passwordHash && !localPasswordHashes.has(phone)) localPasswordHashes.set(phone, passwordHash);
      const token = signSessionToken({ uid: 'local-test-uid', phone, name, otp: otpVerified, sv: getLocalSessionVersion(phone) });
      res.setHeader('Set-Cookie', buildSetCookieHeader(token, isHttps));
      return res.status(200).json({
        ok: true,
        authenticated: true,
        user: {
          id: 'local-test-uid',
          display_name: name,
          username: username || null,
          about: about || 'Müsait',
          avatar_data: avatarData || null,
          identifier: phone,
          otp_verified: otpVerified,
        },
      });
    }

    try {
      const sbAuth = await createAnonymousSupabaseSession();

      // P0 SECURITY: Block BOTH register AND legacy login from bypassing password auth on existing accounts!
      let existingChallenge = null;
      try {
        existingChallenge = await callSupabaseRpc('get_account_auth_challenge', { p_identifier: phone }, sbAuth.accessToken);
      } catch { /* older schema */ }

      if (existingChallenge?.exists) {
        if (action === 'register') {
          logSecurityEvent('register_takeover_blocked', { phone, ip: getClientIp(req) });
          return res.status(409).json({
            ok: false,
            code: 'ACCOUNT_EXISTS',
            error: 'Bu telefon numarası zaten kayıtlı. Lütfen "Hesabım Var" sekmesinden şifrenizle giriş yapın.',
          });
        }
        if (existingChallenge.has_password && !otpVerified) {
          const suppliedPw = typeof body.password === 'string' ? body.password : '';
          if (!suppliedPw || !verifyAccountPassword(suppliedPw, existingChallenge.password_hash)) {
            logSecurityEvent('login_backdoor_blocked', { phone, ip: getClientIp(req) });
            return res.status(401).json({
              ok: false,
              code: suppliedPw ? 'INVALID_PASSWORD' : 'PASSWORD_REQUIRED',
              error: 'Bu hesap şifre korumalıdır. Lütfen şifrenizle giriş yapın.',
            });
          }
        }
      }

      let userRow = await callSupabaseRpc('chat_login', {
        p_display_name: name,
        p_identifier: phone,
        p_identifier_type: 'phone',
      }, sbAuth.accessToken);

      let effectiveSv = Number(userRow.session_version || 1);
      if (passwordHash && !existingChallenge?.has_password) {
        try {
          const bumped = await callSupabaseRpc('set_my_account_password', { p_password_hash: passwordHash }, sbAuth.accessToken);
          if (typeof bumped === 'number' && bumped >= 1) effectiveSv = bumped;
        } catch { /* non-fatal if schema migrating */ }
      }

      // Save first-time profile details (@username, avatar, about) atomically
      if (username || avatarData || about) {
        try {
          userRow = await callSupabaseRpc('update_my_profile_ext', {
            p_display_name: name,
            p_username: username || null,
            p_about: about || null,
            p_avatar_data: avatarData || null,
            p_recovery_email: null,
          }, sbAuth.accessToken);
        } catch (profErr) {
          if (String(profErr?.message || '').toLowerCase().includes('duplicate') || String(profErr?.message || '').toLowerCase().includes('unique')) {
            return res.status(409).json({ ok: false, error: 'Bu @kullanıcı_adı zaten alınmış. Başka bir kullanıcı adı seçin.' });
          }
          // Non-fatal if older schema
        }
      }

      const cookieToken = signSessionToken({
        uid: userRow.id,
        phone: userRow.identifier || phone,
        name: userRow.display_name || name,
        otp: otpVerified,
        sv: Number(userRow.session_version || effectiveSv),
        sbAccess: sbAuth.accessToken,
        sbRefresh: sbAuth.refreshToken,
      });
      res.setHeader('Set-Cookie', buildSetCookieHeader(cookieToken, isHttps));
      return res.status(200).json({
        ok: true,
        authenticated: true,
        user: { ...sanitizeUserRow(userRow), otp_verified: otpVerified },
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
