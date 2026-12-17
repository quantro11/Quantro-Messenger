import { createHash, createPublicKey, randomBytes, timingSafeEqual, verify as verifyCryptoSignature } from 'node:crypto';
import {
  GOOGLE_CHANGE_GRANT_COOKIE_NAME,
  OAUTH_STATE_COOKIE_NAME,
  applySecurityHeaders,
  buildClearCookieHeader,
  buildClearGoogleChangeCookieHeader,
  buildClearOAuthStateCookieHeader,
  buildGoogleChangeCookieHeader,
  buildOAuthStateCookieHeader,
  buildSetCookieHeader,
  checkAccountLockoutDistributed,
  checkRateLimitDistributed,
  clearAccountFailuresDistributed,
  consumeOtpJtiDistributed,
  getCachedSessionVersionDistributed,
  getClientIp,
  getSessionFromRequest,
  hashAccountPassword,
  invalidateCachedSessionVersionDistributed,
  isTrustedOrigin,
  logSecurityEvent,
  parseCookies,
  parseJsonBody,
  recordAccountFailureDistributed,
  setCachedSessionVersionDistributed,
  signGoogleChangeGrantToken,
  signGoogleOnboardingToken,
  signOAuthHandoffToken,
  signOAuthStateToken,
  signPasswordResetGrantToken,
  signSessionToken,
  validateDisplayName,
  validateEmail,
  validatePhone,
  validateSafeText,
  validateUsername,
  verifyAccountPassword,
  verifyGoogleChangeGrantToken,
  verifyGoogleOnboardingToken,
  verifyOAuthHandoffToken,
  verifyOAuthStateToken,
  verifyPasswordResetGrantToken,
} from './_security.js';
import {
  callSupabaseRpc,
  createAnonymousSupabaseSession,
  getSupabaseConfig,
  refreshSupabaseSession,
  signOutSupabaseSession,
} from './_supabase.js';
import { getEmailProviderStatus, getSmsProviderStatus, verifyOtpChallenge } from './otp.js';

// ---------------- Server-Side Google OAuth 2.0 + PKCE (S256) + Nonce (v26) ----------------

export function getGoogleOAuthConfig(req = null) {
  const clientId = String(process.env.GOOGLE_CLIENT_ID || '').trim();
  const clientSecret = String(process.env.GOOGLE_CLIENT_SECRET || '').trim();
  const explicitRedirect = String(process.env.GOOGLE_REDIRECT_URI || '').trim();
  let origin = 'https://quantro-messenger.vercel.app';
  const rawHost = String(req?.headers?.['x-forwarded-host'] || req?.headers?.host || '').split(',')[0].trim().toLowerCase();
  if (rawHost) {
    if (rawHost === 'localhost:3000' || rawHost === '127.0.0.1:3000') {
      origin = `http://${rawHost}`;
    } else if (rawHost === 'quantro-messenger.vercel.app' || (rawHost.startsWith('quantro-messenger') && rawHost.endsWith('.vercel.app'))) {
      origin = `https://${rawHost}`;
    }
  }
  const redirectUri = explicitRedirect || `${origin}/api/auth?action=google_callback`;
  return {
    configured: Boolean(clientId && clientSecret),
    clientId,
    clientSecret,
    redirectUri,
  };
}

export function buildGoogleAuthorizationUrl({ clientId, redirectUri, state, nonce, codeChallenge, loginHint = '' }) {
  const u = new URL('https://accounts.google.com/o/oauth2/v2/auth');
  u.searchParams.set('client_id', clientId);
  u.searchParams.set('redirect_uri', redirectUri);
  u.searchParams.set('response_type', 'code');
  u.searchParams.set('scope', 'openid email profile');
  u.searchParams.set('state', state);
  u.searchParams.set('nonce', nonce);
  u.searchParams.set('code_challenge', codeChallenge);
  u.searchParams.set('code_challenge_method', 'S256');
  const cleanHint = String(loginHint || '').trim().toLowerCase();
  if (cleanHint && /^[^@\s<>`]{1,64}@[^@\s<>`]{1,120}\.[^@\s<>`]{2,24}$/.test(cleanHint)) {
    u.searchParams.set('login_hint', cleanHint);
  } else {
    u.searchParams.set('prompt', 'select_account');
  }
  u.searchParams.set('access_type', 'online');
  return u.toString();
}

export function decodeAndVerifyGoogleIdTokenClaims(idToken, { expectedAud, expectedNonce, nowSec = Math.floor(Date.now() / 1000) } = {}) {
  if (typeof idToken !== 'string') return { valid: false, reason: 'missing_id_token' };
  const parts = idToken.split('.');
  if (parts.length !== 3) return { valid: false, reason: 'malformed_jwt' };
  try {
    const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
    const validIss = payload.iss === 'https://accounts.google.com' || payload.iss === 'accounts.google.com';
    if (!validIss) return { valid: false, reason: 'invalid_issuer' };
    if (expectedAud && payload.aud !== expectedAud) return { valid: false, reason: 'invalid_audience' };
    if (!payload.exp || nowSec >= Number(payload.exp)) return { valid: false, reason: 'token_expired' };
    if (expectedNonce && payload.nonce !== expectedNonce) return { valid: false, reason: 'nonce_mismatch' };
    if (payload.email_verified !== true) return { valid: false, reason: 'email_not_verified' };
    const sub = String(payload.sub || '').trim();
    const email = String(payload.email || '').trim().toLowerCase();
    if (!/^[a-zA-Z0-9._-]{8,64}$/.test(sub)) return { valid: false, reason: 'invalid_sub' };
    if (!/^[^@\s<>`]+@[^@\s<>`]+\.[^@\s<>`]+$/.test(email)) return { valid: false, reason: 'invalid_email' };
    return {
      valid: true,
      sub,
      email,
      name: String(payload.name || email.split('@')[0] || 'Quantro Kullanıcısı').trim().slice(0, 32),
      picture: typeof payload.picture === 'string' && payload.picture.startsWith('https://') ? payload.picture : null,
    };
  } catch {
    return { valid: false, reason: 'invalid_payload' };
  }
}

// Cached Google OIDC JWKS public keys for RS256 native Android Credential Manager ID token verification
let cachedGoogleJwks = { keys: [], expiresAt: 0 };

async function fetchGoogleJwksKeys(forceRefresh = false, fetchImpl = globalThis.fetch) {
  const now = Date.now();
  if (!forceRefresh && cachedGoogleJwks.keys.length > 0 && now < cachedGoogleJwks.expiresAt) {
    return cachedGoogleJwks.keys;
  }
  const resp = await fetchImpl('https://www.googleapis.com/oauth2/v3/certs', {
    method: 'GET',
    headers: { Accept: 'application/json' },
  });
  if (!resp.ok) throw new Error(`Google JWKS fetch failed (${resp.status})`);
  const data = await resp.json();
  const keys = Array.isArray(data?.keys) ? data.keys : [];
  if (!keys.length) throw new Error('Google JWKS returned empty key set');
  let maxAgeSec = 3600;
  const cc = String(resp.headers?.get?.('cache-control') || '');
  const m = cc.match(/max-age=(\d+)/i);
  if (m) maxAgeSec = Math.max(300, Math.min(21600, Number(m[1]) || 3600));
  cachedGoogleJwks = { keys, expiresAt: now + maxAgeSec * 1000 };
  return keys;
}

export async function verifyGoogleIdTokenCryptographically(
  idToken,
  { expectedAud, expectedNonce, nowSec = Math.floor(Date.now() / 1000), fetchImpl = globalThis.fetch } = {},
) {
  if (typeof idToken !== 'string') return { valid: false, reason: 'missing_id_token' };
  const parts = idToken.split('.');
  if (parts.length !== 3) return { valid: false, reason: 'malformed_jwt' };
  let header;
  try {
    header = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8'));
  } catch {
    return { valid: false, reason: 'invalid_header' };
  }
  if (!header || header.alg !== 'RS256' || typeof header.kid !== 'string' || !header.kid.trim()) {
    return { valid: false, reason: 'unsupported_alg_or_kid' };
  }
  const claims = decodeAndVerifyGoogleIdTokenClaims(idToken, { expectedAud, expectedNonce, nowSec });
  if (!claims.valid) return claims;

  try {
    let keys = await fetchGoogleJwksKeys(false, fetchImpl);
    let jwk = keys.find((k) => k && k.kid === header.kid && k.kty === 'RSA');
    if (!jwk) {
      keys = await fetchGoogleJwksKeys(true, fetchImpl);
      jwk = keys.find((k) => k && k.kid === header.kid && k.kty === 'RSA');
    }
    if (!jwk) return { valid: false, reason: 'unknown_kid' };
    const pubKey = createPublicKey({ key: jwk, format: 'jwk' });
    const signingInput = Buffer.from(`${parts[0]}.${parts[1]}`, 'ascii');
    const sigBuf = Buffer.from(parts[2], 'base64url');
    const sigOk = verifyCryptoSignature('RSA-SHA256', signingInput, pubKey, sigBuf);
    if (!sigOk) return { valid: false, reason: 'invalid_signature' };
    return claims;
  } catch {
    return { valid: false, reason: 'jwks_verification_failed' };
  }
}

function redirectTo(res, location) {
  res.statusCode = 302;
  res.setHeader('Location', location);
  res.end();
}

async function handleGoogleOAuthStart(req, res, isHttps) {
  const cfg = getGoogleOAuthConfig(req);
  if (!cfg.configured) {
    const wantsJson = String(req.headers?.accept || '').includes('application/json');
    if (wantsJson) {
      return res.status(503).json({
        ok: false,
        code: 'GOOGLE_OAUTH_NOT_CONFIGURED',
        error: 'Google ile giriş için GOOGLE_CLIENT_ID ve GOOGLE_CLIENT_SECRET sunucu ortam değişkenleri tanımlanmalıdır.',
      });
    }
    return redirectTo(res, '/?auth_error=google_not_configured');
  }

  const rawClient = String(req.query?.client || '').trim().toLowerCase();
  const clientKind = rawClient === 'android_tab' ? 'android_tab' : (rawClient === 'android' ? 'android' : 'web');
  const rawMode = String(req.query?.mode || '').trim().toLowerCase();
  const oauthMode = (rawMode === 'reset_password' || rawMode === 'link_google' || rawMode === 'change_google') ? rawMode : 'login';
  let verifiedChangeGrantRaw = null;
  if (oauthMode === 'change_google') {
    const cookies = parseCookies(req.headers?.cookie || '');
    const rawGrant = String(req.query?.grant || cookies[GOOGLE_CHANGE_GRANT_COOKIE_NAME] || '').trim();
    const parsedGrant = verifyGoogleChangeGrantToken(rawGrant);
    if (!parsedGrant) {
      if (clientKind === 'android_tab') return redirectTo(res, 'quantro://oauth?error=google_change_auth_required');
      return redirectTo(res, '/?auth_error=google_change_auth_required');
    }
    verifiedChangeGrantRaw = rawGrant;
  }
  const statePrefix = clientKind === 'android_tab' ? 'at.' : (clientKind === 'android' ? 'an.' : 'wb.');
  const state = statePrefix + randomBytes(22).toString('base64url');
  const nonce = randomBytes(20).toString('base64url');
  const verifier = randomBytes(32).toString('base64url');
  const codeChallenge = createHash('sha256').update(verifier).digest('base64url');
  const loginHint = String(req.query?.login_hint || '').trim().toLowerCase();
  const stateCookie = signOAuthStateToken({
    state,
    nonce,
    verifier,
    client: clientKind,
    mode: oauthMode,
    changeGrant: verifiedChangeGrantRaw,
    returnTo: '/',
  });
  res.setHeader('Set-Cookie', buildOAuthStateCookieHeader(stateCookie, isHttps));
  const authUrl = buildGoogleAuthorizationUrl({
    clientId: cfg.clientId,
    redirectUri: cfg.redirectUri,
    state,
    nonce,
    codeChallenge,
    loginHint,
  });
  return redirectTo(res, authUrl);
}

async function handleGoogleOAuthCallback(req, res, isHttps, dbCfg, fetchImpl = globalThis.fetch) {
  const clearOAuth = buildClearOAuthStateCookieHeader(isHttps);
  const cookies = parseCookies(req.headers?.cookie || '');
  const saved = verifyOAuthStateToken(cookies[OAUTH_STATE_COOKIE_NAME]);
  const incomingStateRaw = String(req.query?.state || '');
  const isAndroidTab = saved?.client === 'android_tab' || incomingStateRaw.startsWith('at.');
  const failRedirect = (code) => {
    res.setHeader('Set-Cookie', clearOAuth);
    if (isAndroidTab) return redirectTo(res, `quantro://oauth?error=${encodeURIComponent(code)}`);
    return redirectTo(res, `/?auth_error=${encodeURIComponent(code)}`);
  };

  if (req.query?.error) {
    logSecurityEvent('google_oauth_denied', { reason: String(req.query.error).slice(0, 40), ip: getClientIp(req) });
    return failRedirect('google_cancelled');
  }

  const cfg = getGoogleOAuthConfig(req);
  if (!cfg.configured) return failRedirect('google_not_configured');

  const incomingState = String(req.query?.state || '');
  const authCode = String(req.query?.code || '');
  if (!saved || !incomingState || !authCode) {
    logSecurityEvent('google_oauth_invalid_state', { ip: getClientIp(req) });
    return failRedirect('google_invalid_state');
  }

  const a = Buffer.from(saved.state, 'utf8');
  const b = Buffer.from(incomingState, 'utf8');
  if (a.length !== b.length || !timingSafeEqual(a, b)) {
    logSecurityEvent('google_oauth_csrf_blocked', { ip: getClientIp(req) });
    return failRedirect('google_csrf_blocked');
  }

  try {
    const tokenResp = await fetchImpl('https://oauth2.googleapis.com/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        code: authCode,
        client_id: cfg.clientId,
        client_secret: cfg.clientSecret,
        redirect_uri: cfg.redirectUri,
        grant_type: 'authorization_code',
        code_verifier: saved.verifier,
      }).toString(),
    });
    if (!tokenResp.ok) {
      logSecurityEvent('google_oauth_token_exchange_failed', { status: tokenResp.status, ip: getClientIp(req) });
      return failRedirect('google_token_failed');
    }
    const tokenJson = await tokenResp.json();
    const verified = decodeAndVerifyGoogleIdTokenClaims(tokenJson.id_token, {
      expectedAud: cfg.clientId,
      expectedNonce: saved.nonce,
    });
    if (!verified.valid) {
      logSecurityEvent('google_oauth_claims_rejected', { reason: verified.reason, ip: getClientIp(req) });
      return failRedirect('google_unverified');
    }

    // Google-verified password reset grant flow (no login session minted — only a 5-min single-use reset grant)
    if (saved.mode === 'reset_password') {
      const resetGrant = signPasswordResetGrantToken({ email: verified.email, sub: verified.sub });
      res.setHeader('Set-Cookie', clearOAuth);
      logSecurityEvent('google_password_reset_verified', { client: saved.client || 'web', ip: getClientIp(req) });
      if (saved.client === 'android_tab') {
        return redirectTo(res, `quantro://oauth?reset_grant=${encodeURIComponent(resetGrant)}&reset_email=${encodeURIComponent(verified.email)}`);
      }
      if (saved.client === 'android') {
        return redirectTo(res, `/?reset_grant=${encodeURIComponent(resetGrant)}&reset_email=${encodeURIComponent(verified.email)}&client=android`);
      }
      return redirectTo(res, `/?reset_grant=${encodeURIComponent(resetGrant)}&reset_email=${encodeURIComponent(verified.email)}`);
    }

    // Password-verified Settings "Gmail Değiştir": replace bound 1:1 Google identity with a new Gmail
    if (saved.mode === 'change_google') {
      const clearChange = buildClearGoogleChangeCookieHeader(isHttps);
      const rawGrant = saved.changeGrant || cookies[GOOGLE_CHANGE_GRANT_COOKIE_NAME] || '';
      const grant = verifyGoogleChangeGrantToken(rawGrant);
      if (!grant) {
        res.setHeader('Set-Cookie', [clearOAuth, clearChange]);
        if (isAndroidTab) return redirectTo(res, 'quantro://oauth?error=google_change_auth_required');
        return redirectTo(res, '/?auth_error=google_change_auth_required');
      }
      const activeSession = await ensureFreshDbSession(req, res).catch(() => null);
      if (activeSession && activeSession.phone !== grant.phone) {
        res.setHeader('Set-Cookie', [clearOAuth, clearChange]);
        if (isAndroidTab) return redirectTo(res, 'quantro://oauth?error=google_change_auth_required');
        return redirectTo(res, '/?auth_error=google_change_auth_required');
      }
      let updatedRow = null;
      let nextSbAccess = activeSession?.sbAccess || grant.sbAccess || null;
      let nextSbRefresh = activeSession?.sbRefresh || grant.sbRefresh || null;
      if (dbCfg.configured) {
        try {
          if (!nextSbAccess) {
            const restored = await restoreVerifiedDbUser(grant, req, res);
            nextSbAccess = restored.accessToken;
            nextSbRefresh = restored.refreshToken;
          }
          updatedRow = await callSupabaseRpc('replace_my_google_account', {
            p_google_sub: verified.sub,
            p_email: verified.email,
          }, nextSbAccess);
        } catch (chgErr) {
          const em = String(chgErr?.message || '');
          if (em.includes('same_google_account')) {
            res.setHeader('Set-Cookie', clearOAuth);
            return failRedirect('google_same_account');
          }
          if (em.includes('google_already_in_use')) {
            res.setHeader('Set-Cookie', clearOAuth);
            return failRedirect('google_already_bound_other');
          }
          logSecurityEvent('google_change_failed', { reason: em.slice(0, 80), ip: getClientIp(req) });
          res.setHeader('Set-Cookie', [clearOAuth, clearChange]);
          return failRedirect('google_db_error');
        }
        const freshGrant = await consumeVerifiedOtpSingleUse({ valid: true, jti: `gchg_${grant.jti}`, exp: grant.exp * 1000 }, nextSbAccess);
        if (!freshGrant) {
          res.setHeader('Set-Cookie', [clearOAuth, clearChange]);
          return failRedirect('google_change_auth_required');
        }
        if (updatedRow?.id) await invalidateCachedSessionVersionDistributed(updatedRow.id);
      } else {
        const curSub = localPhoneToGoogleSub.get(grant.phone) || null;
        const curEmail = localPhoneToGoogleEmail.get(grant.phone) || null;
        if (curSub === verified.sub || (curEmail && curEmail === verified.email)) {
          res.setHeader('Set-Cookie', clearOAuth);
          return failRedirect('google_same_account');
        }
        const ownerBySub = localGoogleSubToPhone.get(verified.sub);
        const ownerByEmail = localEmailToPhone.get(verified.email);
        if ((ownerBySub && ownerBySub !== grant.phone) || (ownerByEmail && ownerByEmail !== grant.phone)) {
          res.setHeader('Set-Cookie', clearOAuth);
          return failRedirect('google_already_bound_other');
        }
        const freshGrant = await consumeOtpJtiDistributed(`gchg_${grant.jti}`, 360);
        if (!freshGrant) {
          res.setHeader('Set-Cookie', [clearOAuth, clearChange]);
          return failRedirect('google_change_auth_required');
        }
        if (curSub) localGoogleSubToPhone.delete(curSub);
        if (curEmail) localEmailToPhone.delete(curEmail);
        localGoogleSubToPhone.set(verified.sub, grant.phone);
        localEmailToPhone.set(verified.email, grant.phone);
        localPhoneToGoogleSub.set(grant.phone, verified.sub);
        localPhoneToGoogleEmail.set(grant.phone, verified.email);
        const nextSv = bumpLocalSessionVersion(grant.phone);
        updatedRow = {
          id: grant.uid || 'local-test-uid',
          identifier: grant.phone,
          phone_number: grant.phone,
          display_name: grant.name || verified.name,
          google_email: verified.email,
          session_version: nextSv,
        };
      }
      const nextPayload = {
        uid: updatedRow?.id || grant.uid,
        phone: updatedRow?.identifier || grant.phone,
        name: updatedRow?.display_name || grant.name || verified.name,
        email: verified.email,
        otp: true,
        sv: Number(updatedRow?.session_version || grant.sv || 1),
        sbAccess: nextSbAccess,
        sbRefresh: nextSbRefresh,
      };
      const rotatedToken = signSessionToken(nextPayload);
      res.setHeader('Set-Cookie', [buildSetCookieHeader(rotatedToken, isHttps), clearOAuth, clearChange]);
      logSecurityEvent('google_account_changed', { client: saved.client || 'web', ip: getClientIp(req) });
      if (saved.client === 'android_tab') {
        const handoff = signOAuthHandoffToken(nextPayload);
        return redirectTo(res, `quantro://oauth?handoff=${encodeURIComponent(handoff)}&linked=google_changed&email=${encodeURIComponent(verified.email)}`);
      }
      if (saved.client === 'android') {
        const handoff = signOAuthHandoffToken(nextPayload);
        return redirectTo(res, `/?oauth_handoff=${encodeURIComponent(handoff)}&linked=google_changed&email=${encodeURIComponent(verified.email)}&client=android`);
      }
      return redirectTo(res, `/?linked=google_changed&email=${encodeURIComponent(verified.email)}`);
    }

    // Link verified Google account to currently logged-in user (strict 1:1 — blocks silent overwrite or hijacking another phone's Gmail)
    if (saved.mode === 'link_google') {
      const activeSession = await ensureFreshDbSession(req, res);
      if (!activeSession) {
        return failRedirect('link_session_required');
      }
      if (dbCfg.configured && activeSession.sbAccess) {
        try {
          await callSupabaseRpc('link_google_to_my_account', {
            p_google_sub: verified.sub,
            p_email: verified.email,
          }, activeSession.sbAccess);
        } catch (linkErr) {
          const em = String(linkErr?.message || '');
          if (em.includes('google_change_requires_password')) return failRedirect('google_change_requires_password');
          if (em.includes('google_already_in_use')) return failRedirect('google_already_bound_other');
          logSecurityEvent('google_link_failed', { reason: em.slice(0, 80), ip: getClientIp(req) });
          return failRedirect('google_db_error');
        }
      }
      res.setHeader('Set-Cookie', clearOAuth);
      logSecurityEvent('google_account_linked', { client: saved.client || 'web', ip: getClientIp(req) });
      if (saved.client === 'android_tab') {
        return redirectTo(res, `quantro://oauth?linked=google_ok&email=${encodeURIComponent(verified.email)}`);
      }
      return redirectTo(res, `/?linked=google_ok&email=${encodeURIComponent(verified.email)}`);
    }

    let userRow = null;
    let sbAccess = null;
    let sbRefresh = null;

    if (dbCfg.configured) {
      const sbAuth = await createAnonymousSupabaseSession();
      sbAccess = sbAuth.accessToken;
      sbRefresh = sbAuth.refreshToken;
      try {
        userRow = await callSupabaseRpc('find_google_linked_account', {
          p_google_sub: verified.sub,
          p_email: verified.email,
        }, sbAccess);
      } catch (firstErr) {
        if (String(firstErr?.message || '').toLowerCase().includes('schema cache')) {
          await new Promise((r) => setTimeout(r, 450));
          userRow = await callSupabaseRpc('find_google_linked_account', {
            p_google_sub: verified.sub,
            p_email: verified.email,
          }, sbAccess);
        } else {
          logSecurityEvent('google_oauth_db_error', { reason: String(firstErr?.message || '').slice(0, 80), ip: getClientIp(req) });
          return failRedirect('google_db_error');
        }
      }
      if (userRow && typeof userRow === 'object' && !userRow.id) userRow = null;
    } else {
      if (process.env.VERCEL === '1') return failRedirect('db_unconfigured');
      const localPhone = findLocalGooglePhone(verified.sub, verified.email);
      if (localPhone) {
        userRow = {
          id: `google-local-${verified.sub.slice(0, 12)}`,
          identifier: localPhone,
          phone_number: localPhone,
          display_name: verified.name,
          google_email: verified.email,
          session_version: getLocalSessionVersion(localPhone),
        };
      }
    }

    const hasVerifiedPhone = Boolean(
      userRow && (validatePhone(userRow.phone_number) || validatePhone(userRow.identifier)),
    );

    // ZERO PHONELESS ACCOUNTS: If this Google identity isn't linked to a real phone number yet,
    // route to the 1-step Phone Binding / Account Linking onboarding screen!
    if (!hasVerifiedPhone) {
      const onboardingToken = signGoogleOnboardingToken({
        sub: verified.sub,
        email: verified.email,
        name: verified.name,
      });
      res.setHeader('Set-Cookie', clearOAuth);
      logSecurityEvent('google_onboarding_phone_required', { client: saved.client || 'web', ip: getClientIp(req) });
      const qs = `google_onboarding=${encodeURIComponent(onboardingToken)}&email=${encodeURIComponent(verified.email)}&name=${encodeURIComponent(verified.name)}`;
      if (saved.client === 'android_tab') {
        return redirectTo(res, `quantro://oauth?${qs}`);
      }
      if (saved.client === 'android') {
        return redirectTo(res, `/?${qs}&client=android`);
      }
      return redirectTo(res, `/?${qs}`);
    }

    const canonicalPhone = validatePhone(userRow.phone_number) || validatePhone(userRow.identifier);
    const sessionPayload = {
      uid: userRow.id,
      phone: userRow.identifier || canonicalPhone,
      name: userRow.display_name || verified.name,
      email: userRow.google_email || verified.email,
      otp: true,
      sv: Number(userRow.session_version || 1),
      sbAccess,
      sbRefresh,
    };
    const sessionToken = signSessionToken(sessionPayload);
    res.setHeader('Set-Cookie', [buildSetCookieHeader(sessionToken, isHttps), clearOAuth]);
    logSecurityEvent('google_oauth_login_ok', { client: saved.client || 'web', ip: getClientIp(req) });
    if (saved.client === 'android_tab') {
      const handoff = signOAuthHandoffToken(sessionPayload);
      return redirectTo(res, `quantro://oauth?handoff=${encodeURIComponent(handoff)}`);
    }
    if (saved.client === 'android') {
      const handoff = signOAuthHandoffToken(sessionPayload);
      return redirectTo(res, `/?oauth_handoff=${encodeURIComponent(handoff)}&client=android`);
    }
    return redirectTo(res, '/?auth=google_ok');
  } catch (err) {
    logSecurityEvent('google_oauth_callback_error', { reason: String(err?.message || '').slice(0, 80), ip: getClientIp(req) });
    return failRedirect('google_callback_error');
  }
}

async function consumeVerifiedOtpSingleUse(check, sbAccess = null) {
  if (!check?.valid || !check.jti) return false;
  const ttlSec = Math.max(60, Math.ceil(((check.exp || Date.now() + 300_000) - Date.now()) / 1000) + 60);
  const localOk = await consumeOtpJtiDistributed(check.jti, ttlSec);
  if (!localOk) return false;
  if (sbAccess && getSupabaseConfig().configured) {
    try {
      const dbOk = await callSupabaseRpc('consume_otp_jti', {
        p_jti: check.jti,
        p_exp_ms: Number(check.exp || Date.now() + 300_000),
      }, sbAccess);
      if (dbOk === false) return false;
    } catch { /* non-fatal if migration not yet applied */ }
  }
  return true;
}

// In-memory store for non-DB test environments to verify password, revocation & duplicate-register enforcement
const localPasswordHashes = new Map();
const localRegisteredPhones = new Set();
const localEmailToPhone = new Map();
const localGoogleSubToPhone = new Map();
const localPhoneToGoogleSub = new Map();
const localPhoneToGoogleEmail = new Map();
const localSessionVersions = new Map();

function findLocalGooglePhone(sub, email) {
  const bySub = localGoogleSubToPhone.get(sub);
  if (bySub) return bySub;
  const byEmail = localEmailToPhone.get(email);
  if (byEmail) {
    const boundSub = localPhoneToGoogleSub.get(byEmail);
    if (!boundSub || boundSub === sub) return byEmail;
  }
  return null;
}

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

  const isHttps = isHttpsRequest(req);
  const dbCfg = getSupabaseConfig();

  // Top-level OAuth 2.0 GET redirect endpoints (CSRF protected via AES-256-GCM HttpOnly state cookie + PKCE)
  const queryAction = String(req.query?.action || '').trim();
  if (req.method === 'GET' && (queryAction === 'google_start' || queryAction === 'google_callback')) {
    const rlOauth = await checkRateLimitDistributed(req, 'oauth', 25, 60_000);
    if (!rlOauth.allowed) {
      res.setHeader('Retry-After', String(rlOauth.retryAfterSec));
      return res.status(429).json({ ok: false, error: 'Too many OAuth requests' });
    }
    if (queryAction === 'google_start') {
      return handleGoogleOAuthStart(req, res, isHttps);
    }
    return handleGoogleOAuthCallback(req, res, isHttps, dbCfg);
  }

  res.setHeader('Content-Type', 'application/json; charset=utf-8');

  if (!isTrustedOrigin(req)) {
    return res.status(403).json({ ok: false, error: 'Untrusted origin' });
  }

  const rl = await checkRateLimitDistributed(req, 'auth', 40, 60_000);
  if (!rl.allowed) {
    res.setHeader('Retry-After', String(rl.retryAfterSec));
    return res.status(429).json({ ok: false, error: 'Too many requests' });
  }

  const smsStatus = getSmsProviderStatus();
  const emailStatus = getEmailProviderStatus();
  const googleCfg = getGoogleOAuthConfig(req);
  const authCapabilities = {
    googleOAuthConfigured: googleCfg.configured,
    emailOtpConfigured: emailStatus.configured,
    emailProvider: emailStatus.provider,
    smsProviderConfigured: smsStatus.configured,
    smsProvider: smsStatus.provider,
  };

  // GET /api/auth -> Decrypt & verify 365-day HttpOnly AES-256-GCM cookie & silently auto-login
  if (req.method === 'GET') {
    const session = getSessionFromRequest(req);
    if (!session) {
      return res.status(200).json({ ok: true, authenticated: false, dbConfigured: dbCfg.configured, authCapabilities, user: null });
    }

    if (dbCfg.configured) {
      try {
        const { userRow } = await restoreVerifiedDbUser(session, req, res);
        const hasVerifiedPhone = Boolean(
          userRow && (validatePhone(userRow.phone_number) || validatePhone(userRow.identifier)),
        );
        if (!hasVerifiedPhone && (userRow?.google_sub || String(userRow?.identifier || '').startsWith('google:'))) {
          const gSub = userRow.google_sub || String(userRow.identifier || '').slice(7);
          const gEmail = userRow.google_email || userRow.recovery_email || '';
          const gName = userRow.display_name || session.name || 'Kullanıcı';
          res.setHeader('Set-Cookie', buildClearCookieHeader(isHttps));
          const onboardingToken = gSub && gEmail
            ? signGoogleOnboardingToken({ sub: gSub, email: gEmail, name: gName })
            : null;
          return res.status(200).json({
            ok: true,
            authenticated: false,
            needs_phone: Boolean(onboardingToken),
            onboardingToken,
            googleProfile: onboardingToken ? { email: gEmail, name: gName } : null,
            dbConfigured: true,
            authCapabilities,
            user: null,
          });
        }
        return res.status(200).json({
          ok: true,
          authenticated: true,
          dbConfigured: true,
          authCapabilities,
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
          return res.status(200).json({ ok: true, authenticated: false, dbConfigured: true, authCapabilities, user: null });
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
      authCapabilities,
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

  // Native Android Credential Manager (Zero-Chrome In-App Google Sign-In) Step 1: Issue server-bound nonce cookie
  if (action === 'google_native_nonce') {
    const cfg = getGoogleOAuthConfig(req);
    if (!cfg.configured) {
      return res.status(503).json({
        ok: false,
        code: 'GOOGLE_OAUTH_NOT_CONFIGURED',
        error: 'Google ile giriş sunucuda yapılandırılmamış.',
      });
    }
    const rawNonce = randomBytes(24).toString('base64url');
    const nonceHash = createHash('sha256').update(rawNonce).digest('hex');
    const stateCookie = signOAuthStateToken({
      state: 'native_id_token',
      nonce: nonceHash,
      verifier: rawNonce,
      client: 'android_native',
      returnTo: '/',
    });
    res.setHeader('Set-Cookie', buildOAuthStateCookieHeader(stateCookie, isHttps));
    return res.status(200).json({
      ok: true,
      clientId: cfg.clientId,
      nonceHash,
    });
  }

  // Native Android Credential Manager Step 2: Cryptographically verify RS256 Google ID Token against Google JWKS
  if (action === 'google_native_login') {
    const clearOAuth = buildClearOAuthStateCookieHeader(isHttps);
    const cfg = getGoogleOAuthConfig(req);
    if (!cfg.configured) {
      res.setHeader('Set-Cookie', clearOAuth);
      return res.status(503).json({ ok: false, code: 'GOOGLE_OAUTH_NOT_CONFIGURED', error: 'Google ile giriş sunucuda yapılandırılmamış.' });
    }
    const idToken = typeof body.id_token === 'string' ? body.id_token.trim() : '';
    if (!idToken || idToken.length > 8192) {
      res.setHeader('Set-Cookie', clearOAuth);
      return res.status(400).json({ ok: false, error: 'Geçersiz Google kimlik jetonu.' });
    }
    const cookies = parseCookies(req.headers?.cookie || '');
    const saved = verifyOAuthStateToken(cookies[OAUTH_STATE_COOKIE_NAME]);
    if (!saved || saved.state !== 'native_id_token' || !saved.nonce) {
      res.setHeader('Set-Cookie', clearOAuth);
      logSecurityEvent('google_native_invalid_nonce', { ip: getClientIp(req) });
      return res.status(401).json({ ok: false, code: 'GOOGLE_NONCE_EXPIRED', error: 'Google doğrulama oturumu zaman aşımına uğradı. Tekrar deneyin.' });
    }
    const verified = await verifyGoogleIdTokenCryptographically(idToken, {
      expectedAud: cfg.clientId,
      expectedNonce: saved.nonce,
    });
    if (!verified.valid) {
      res.setHeader('Set-Cookie', clearOAuth);
      logSecurityEvent('google_native_token_rejected', { reason: verified.reason, ip: getClientIp(req) });
      return res.status(401).json({ ok: false, code: 'GOOGLE_TOKEN_INVALID', error: 'Google kimlik doğrulaması başarısız oldu.' });
    }
    const tokenDigest = createHash('sha256').update(idToken).digest('hex').slice(0, 32);
    const freshUse = await consumeOtpJtiDistributed(`gid_${tokenDigest}`, 3600);
    if (!freshUse) {
      res.setHeader('Set-Cookie', clearOAuth);
      return res.status(401).json({ ok: false, code: 'GOOGLE_TOKEN_REPLAYED', error: 'Bu Google giriş jetonu daha önce kullanıldı.' });
    }

    let userRow = null;
    let sbAccess = null;
    let sbRefresh = null;

    if (dbCfg.configured) {
      try {
        const sbAuth = await createAnonymousSupabaseSession();
        sbAccess = sbAuth.accessToken;
        sbRefresh = sbAuth.refreshToken;
        try {
          userRow = await callSupabaseRpc('find_google_linked_account', {
            p_google_sub: verified.sub,
            p_email: verified.email,
          }, sbAccess);
        } catch (firstErr) {
          if (String(firstErr?.message || '').toLowerCase().includes('schema cache')) {
            await new Promise((r) => setTimeout(r, 450));
            userRow = await callSupabaseRpc('find_google_linked_account', {
              p_google_sub: verified.sub,
              p_email: verified.email,
            }, sbAccess);
          } else {
            throw firstErr;
          }
        }
        if (userRow && typeof userRow === 'object' && !userRow.id) userRow = null;
      } catch (dbErr) {
        res.setHeader('Set-Cookie', clearOAuth);
        logSecurityEvent('google_native_db_error', { reason: String(dbErr?.message || '').slice(0, 80), ip: getClientIp(req) });
        return res.status(502).json({ ok: false, code: 'GOOGLE_DB_ERROR', error: 'Google hesabınız sorgulanırken geçici bir veritabanı hatası oluştu.' });
      }
    } else {
      if (process.env.VERCEL === '1') {
        res.setHeader('Set-Cookie', clearOAuth);
        return res.status(503).json({ ok: false, error: 'Veritabanı yapılandırılmamış.' });
      }
      const localPhone = findLocalGooglePhone(verified.sub, verified.email);
      if (localPhone) {
        userRow = {
          id: `google-local-${verified.sub.slice(0, 12)}`,
          identifier: localPhone,
          phone_number: localPhone,
          display_name: verified.name,
          google_email: verified.email,
          auth_provider: 'google',
          session_version: getLocalSessionVersion(localPhone),
        };
      }
    }

    const hasVerifiedPhone = Boolean(
      userRow && (validatePhone(userRow.phone_number) || validatePhone(userRow.identifier)),
    );
    if (!hasVerifiedPhone) {
      const onboardingToken = signGoogleOnboardingToken({
        sub: verified.sub,
        email: verified.email,
        name: verified.name,
      });
      res.setHeader('Set-Cookie', clearOAuth);
      logSecurityEvent('google_onboarding_phone_required', { client: 'android_native', ip: getClientIp(req) });
      return res.status(200).json({
        ok: true,
        authenticated: false,
        needs_phone: true,
        onboardingToken,
        googleProfile: { email: verified.email, name: verified.name },
      });
    }

    const sessionToken = signSessionToken({
      uid: userRow.id,
      phone: userRow.identifier || userRow.phone_number,
      name: userRow.display_name || verified.name,
      otp: true,
      sv: Number(userRow.session_version || 1),
      sbAccess,
      sbRefresh,
    });
    res.setHeader('Set-Cookie', [buildSetCookieHeader(sessionToken, isHttps), clearOAuth]);
    logSecurityEvent('google_oauth_login_ok', { client: 'android_native', ip: getClientIp(req) });
    return res.status(200).json({
      ok: true,
      authenticated: true,
      user: sanitizeUserRow(userRow),
    });
  }

  // Complete 1-step Google Onboarding with MANDATORY Phone Number (creates ONE unified account OR links to existing phone account after scrypt password proof!)
  if (action === 'complete_google_onboarding') {
    const ob = verifyGoogleOnboardingToken(body.onboardingToken);
    if (!ob) {
      return res.status(401).json({
        ok: false,
        code: 'ONBOARDING_EXPIRED',
        error: 'Google doğrulama oturumunun süresi doldu. Lütfen Google ile tekrar devam et.',
      });
    }
    const phone = validatePhone(body.phone);
    if (!phone) {
      return res.status(400).json({ ok: false, error: 'Geçerli bir telefon numarası gir (+905xxxxxxxxx).' });
    }
    const mergePassword = typeof body.merge_password === 'string' ? body.merge_password : '';

    if (!dbCfg.configured) {
      if (process.env.VERCEL === '1') return res.status(503).json({ ok: false, error: 'Veritabanı yapılandırılmamış.' });
      if (localGoogleSubToPhone.has(ob.sub)) {
        return res.status(401).json({ ok: false, code: 'ONBOARDING_REPLAYED', error: 'Bu doğrulama zaten kullanıldı.' });
      }
      const existingEmailOwner = localEmailToPhone.get(ob.email);
      if (existingEmailOwner && existingEmailOwner !== phone) {
        return res.status(409).json({
          ok: false,
          code: 'GOOGLE_ALREADY_BOUND_OTHER_ACCOUNT',
          error: 'Bu Gmail adresi başka bir telefon numarasına bağlı. Her Gmail yalnızca tek bir telefon numarasına bağlanabilir.',
        });
      }
      const existsLocally = localRegisteredPhones.has(phone) || localPasswordHashes.has(phone);
      if (existsLocally) {
        // Strict 1:1 rule: a phone that ALREADY has a bound Google account CANNOT be bound to a second Gmail here!
        const boundSub = localPhoneToGoogleSub.get(phone);
        const boundEmail = localPhoneToGoogleEmail.get(phone);
        if ((boundSub && boundSub !== ob.sub) || (boundEmail && boundEmail !== ob.email)) {
          return res.status(409).json({
            ok: false,
            code: 'PHONE_ALREADY_HAS_GOOGLE',
            error: 'Bu telefon numarası zaten başka bir Google hesabına bağlı. Bir numara yalnızca tek bir Gmail ile kullanılabilir. Bağlı Gmail\'i değiştirmek için mevcut hesabına girip Ayarlar → Hesap → Gmail Değiştir bölümünü kullan.',
          });
        }
        const storedHash = localPasswordHashes.get(phone);
        if (!mergePassword) {
          return res.status(409).json({
            ok: false,
            code: 'PHONE_EXISTS_VERIFY_PASSWORD',
            error: 'Bu telefon numarası zaten kayıtlı. Google hesabını bu hesaba bağlamak için mevcut hesap şifreni gir.',
          });
        }
        if (storedHash && !verifyAccountPassword(mergePassword, storedHash)) {
          return res.status(401).json({ ok: false, error: 'Mevcut hesap şifresi hatalı.' });
        }
        const freshOb = await consumeOtpJtiDistributed(`gob_${ob.jti}`, 660);
        if (!freshOb) return res.status(401).json({ ok: false, code: 'ONBOARDING_REPLAYED', error: 'Bu doğrulama zaten kullanıldı.' });
        localGoogleSubToPhone.set(ob.sub, phone);
        localEmailToPhone.set(ob.email, phone);
        localPhoneToGoogleSub.set(phone, ob.sub);
        localPhoneToGoogleEmail.set(phone, ob.email);
        const token = signSessionToken({ uid: 'local-test-uid', phone, name: ob.name, otp: true, sv: getLocalSessionVersion(phone) });
        res.setHeader('Set-Cookie', buildSetCookieHeader(token, isHttps));
        return res.status(200).json({
          ok: true,
          authenticated: true,
          merged: true,
          user: { id: 'local-test-uid', identifier: phone, phone_number: phone, display_name: ob.name, google_email: ob.email, otp_verified: true },
        });
      }
      const displayName = validateDisplayName(body.display_name || ob.name);
      const username = validateUsername(body.username);
      if (!displayName) return res.status(400).json({ ok: false, error: 'İsim soyisim 2-32 karakter olmalıdır.' });
      if (!username) return res.status(400).json({ ok: false, error: 'Kullanıcı adı 3-24 karakter (a-z, 0-9, _) olmalıdır.' });
      const rawPw = typeof body.password === 'string' ? body.password : '';
      let pwHash = null;
      if (rawPw) {
        try { pwHash = hashAccountPassword(rawPw); } catch (e) { return res.status(400).json({ ok: false, error: e.message }); }
      }
      const freshOb = await consumeOtpJtiDistributed(`gob_${ob.jti}`, 660);
      if (!freshOb) return res.status(401).json({ ok: false, code: 'ONBOARDING_REPLAYED', error: 'Bu doğrulama zaten kullanıldı.' });
      localRegisteredPhones.add(phone);
      if (pwHash) localPasswordHashes.set(phone, pwHash);
      localGoogleSubToPhone.set(ob.sub, phone);
      localEmailToPhone.set(ob.email, phone);
      localPhoneToGoogleSub.set(phone, ob.sub);
      localPhoneToGoogleEmail.set(phone, ob.email);
      const token = signSessionToken({ uid: 'local-test-uid', phone, name: displayName, otp: true, sv: getLocalSessionVersion(phone) });
      res.setHeader('Set-Cookie', buildSetCookieHeader(token, isHttps));
      return res.status(200).json({
        ok: true,
        authenticated: true,
        merged: false,
        user: { id: 'local-test-uid', identifier: phone, phone_number: phone, display_name: displayName, username, google_email: ob.email, otp_verified: true },
      });
    }

    try {
      const sbAuth = await createAnonymousSupabaseSession();
      const challenge = await callSupabaseRpc('get_account_auth_challenge', { p_identifier: phone }, sbAuth.accessToken);
      if (challenge?.exists) {
        // Strict 1:1 rule: refuse attaching a second/different Gmail to a phone that ALREADY has a linked Google account!
        if (challenge.has_google && challenge.google_sub !== ob.sub) {
          return res.status(409).json({
            ok: false,
            code: 'PHONE_ALREADY_HAS_GOOGLE',
            error: 'Bu telefon numarası zaten başka bir Google hesabına bağlı. Bir numara yalnızca tek bir Gmail ile kullanılabilir. Bağlı Gmail\'i değiştirmek için mevcut hesabına girip Ayarlar → Hesap → Gmail Değiştir bölümünü kullan.',
          });
        }
        if (!mergePassword) {
          return res.status(409).json({
            ok: false,
            code: 'PHONE_EXISTS_VERIFY_PASSWORD',
            error: 'Bu telefon numarası zaten kayıtlı. Yeni çift hesap açmak yerine Google hesabını bu hesaba bağlamak için mevcut şifreni gir.',
          });
        }
        if (!challenge.has_password || !verifyAccountPassword(mergePassword, challenge.password_hash)) {
          return res.status(401).json({ ok: false, error: 'Mevcut hesap şifresi hatalı. Bağlama iptal edildi.' });
        }
        const linkedRow = await callSupabaseRpc('link_google_to_verified_phone_account', {
          p_phone: phone,
          p_google_sub: ob.sub,
          p_email: ob.email,
        }, sbAuth.accessToken);
        await consumeVerifiedOtpSingleUse({ valid: true, jti: `gob_${ob.jti}`, exp: ob.exp * 1000 }, sbAuth.accessToken);
        const sessionToken = signSessionToken({
          uid: linkedRow.id,
          phone: linkedRow.identifier || phone,
          name: linkedRow.display_name || ob.name,
          otp: true,
          sv: Number(linkedRow.session_version || 1),
          sbAccess: sbAuth.accessToken,
          sbRefresh: sbAuth.refreshToken,
        });
        res.setHeader('Set-Cookie', buildSetCookieHeader(sessionToken, isHttps));
        logSecurityEvent('google_onboarding_linked_existing', { ip: getClientIp(req) });
        return res.status(200).json({ ok: true, authenticated: true, merged: true, user: sanitizeUserRow(linkedRow) });
      }

      // Brand-new unified phone + Google account
      const displayName = validateDisplayName(body.display_name || ob.name);
      const username = validateUsername(body.username);
      if (!displayName) return res.status(400).json({ ok: false, error: 'İsim soyisim 2-32 karakter olmalıdır.' });
      if (!username) return res.status(400).json({ ok: false, error: 'Kullanıcı adı 3-24 karakter (küçük harf, rakam ve _) olmalıdır.' });
      const rawPw = typeof body.password === 'string' ? body.password : '';
      if (rawPw.length < 8) {
        return res.status(400).json({ ok: false, error: 'Hesabın için en az 8 karakterlik (harf ve rakam içeren) bir şifre belirle.' });
      }
      let pwHash;
      try { pwHash = hashAccountPassword(rawPw); } catch (e) { return res.status(400).json({ ok: false, error: e.message }); }

      const userRow = await callSupabaseRpc('complete_google_registration_with_phone', {
        p_google_sub: ob.sub,
        p_email: ob.email,
        p_phone: phone,
        p_display_name: displayName,
        p_username: username,
        p_password_hash: pwHash,
      }, sbAuth.accessToken);
      await consumeVerifiedOtpSingleUse({ valid: true, jti: `gob_${ob.jti}`, exp: ob.exp * 1000 }, sbAuth.accessToken);
      const sessionToken = signSessionToken({
        uid: userRow.id,
        phone: userRow.identifier || phone,
        name: userRow.display_name || displayName,
        otp: true,
        sv: Number(userRow.session_version || 1),
        sbAccess: sbAuth.accessToken,
        sbRefresh: sbAuth.refreshToken,
      });
      res.setHeader('Set-Cookie', buildSetCookieHeader(sessionToken, isHttps));
      logSecurityEvent('google_onboarding_created', { ip: getClientIp(req) });
      return res.status(200).json({ ok: true, authenticated: true, merged: false, user: sanitizeUserRow(userRow) });
    } catch (err) {
      const msg = String(err?.message || '');
      if (msg.includes('phone_already_has_google')) {
        return res.status(409).json({
          ok: false,
          code: 'PHONE_ALREADY_HAS_GOOGLE',
          error: 'Bu telefon numarası zaten başka bir Google hesabına bağlı. Bir numara yalnızca tek bir Gmail ile kullanılabilir. Gmail değiştirmek için Ayarlar → Hesap → Gmail Değiştir bölümünü kullan.',
        });
      }
      if (msg.includes('google_already_in_use')) {
        return res.status(409).json({
          ok: false,
          code: 'GOOGLE_ALREADY_BOUND_OTHER_ACCOUNT',
          error: 'Bu Gmail adresi başka bir telefon numarasına bağlı. Her Gmail yalnızca tek bir telefon numarasına bağlanabilir.',
        });
      }
      if (msg.includes('google_already_linked')) {
        return res.status(401).json({ ok: false, code: 'ONBOARDING_REPLAYED', error: 'Bu Google doğrulaması zaten tamamlandı. Google ile doğrudan giriş yapabilirsin.' });
      }
      if (msg.includes('username_taken')) {
        return res.status(409).json({ ok: false, error: 'Bu kullanıcı adı (@) zaten alınmış. Farklı bir kullanıcı adı dene.' });
      }
      if (msg.includes('phone_already_in_use')) {
        return res.status(409).json({
          ok: false,
          code: 'PHONE_EXISTS_VERIFY_PASSWORD',
          error: 'Bu telefon numarası zaten kayıtlı. Google hesabını bu hesaba bağlamak için mevcut şifreni gir.',
        });
      }
      return res.status(502).json({ ok: false, error: msg || 'Google kayıt adımı tamamlanamadı.' });
    }
  }

  // Native Android Credential Manager Password Reset Verification: verifies RS256 Google ID Token & mints single-use 5-min resetGrant
  if (action === 'google_native_reset_verify') {
    const clearOAuth = buildClearOAuthStateCookieHeader(isHttps);
    const cfg = getGoogleOAuthConfig(req);
    if (!cfg.configured) {
      res.setHeader('Set-Cookie', clearOAuth);
      return res.status(503).json({ ok: false, code: 'GOOGLE_OAUTH_NOT_CONFIGURED', error: 'Google doğrulama sunucuda yapılandırılmamış.' });
    }
    const idToken = typeof body.id_token === 'string' ? body.id_token.trim() : '';
    if (!idToken || idToken.length > 8192) {
      res.setHeader('Set-Cookie', clearOAuth);
      return res.status(400).json({ ok: false, error: 'Geçersiz Google kimlik jetonu.' });
    }
    const cookies = parseCookies(req.headers?.cookie || '');
    const saved = verifyOAuthStateToken(cookies[OAUTH_STATE_COOKIE_NAME]);
    if (!saved || saved.state !== 'native_id_token' || !saved.nonce) {
      res.setHeader('Set-Cookie', clearOAuth);
      return res.status(401).json({ ok: false, code: 'GOOGLE_NONCE_EXPIRED', error: 'Doğrulama süresi doldu. Tekrar deneyin.' });
    }
    const verified = await verifyGoogleIdTokenCryptographically(idToken, {
      expectedAud: cfg.clientId,
      expectedNonce: saved.nonce,
    });
    if (!verified.valid) {
      res.setHeader('Set-Cookie', clearOAuth);
      logSecurityEvent('google_native_reset_rejected', { reason: verified.reason, ip: getClientIp(req) });
      return res.status(401).json({ ok: false, code: 'GOOGLE_TOKEN_INVALID', error: 'Google kimlik doğrulaması başarısız oldu.' });
    }
    const resetGrant = signPasswordResetGrantToken({ email: verified.email, sub: verified.sub });
    res.setHeader('Set-Cookie', clearOAuth);
    logSecurityEvent('google_password_reset_verified', { client: 'android_native', ip: getClientIp(req) });
    return res.status(200).json({
      ok: true,
      email: verified.email,
      resetGrant,
    });
  }

  // Native Android Credential Manager: Link verified Google identity to currently authenticated account
  if (action === 'google_native_link') {
    const clearOAuth = buildClearOAuthStateCookieHeader(isHttps);
    const session = await ensureFreshDbSession(req, res);
    if (!session) {
      res.setHeader('Set-Cookie', clearOAuth);
      return res.status(401).json({ ok: false, error: 'Hesap bağlamak için oturum açık olmalıdır.' });
    }
    const cfg = getGoogleOAuthConfig(req);
    if (!cfg.configured) {
      res.setHeader('Set-Cookie', clearOAuth);
      return res.status(503).json({ ok: false, error: 'Google doğrulama sunucuda yapılandırılmamış.' });
    }
    const idToken = typeof body.id_token === 'string' ? body.id_token.trim() : '';
    const cookies = parseCookies(req.headers?.cookie || '');
    const saved = verifyOAuthStateToken(cookies[OAUTH_STATE_COOKIE_NAME]);
    if (!idToken || !saved || saved.state !== 'native_id_token' || !saved.nonce) {
      res.setHeader('Set-Cookie', clearOAuth);
      return res.status(401).json({ ok: false, error: 'Google doğrulama oturumu zaman aşımına uğradı. Tekrar deneyin.' });
    }
    const verified = await verifyGoogleIdTokenCryptographically(idToken, {
      expectedAud: cfg.clientId,
      expectedNonce: saved.nonce,
    });
    if (!verified.valid) {
      res.setHeader('Set-Cookie', clearOAuth);
      return res.status(401).json({ ok: false, error: 'Google kimlik doğrulaması başarısız oldu.' });
    }
    let updatedUser = { id: session.uid, identifier: session.phone, display_name: session.name, google_email: verified.email };
    if (dbCfg.configured && session.sbAccess) {
      try {
        updatedUser = await callSupabaseRpc('link_google_to_my_account', {
          p_google_sub: verified.sub,
          p_email: verified.email,
        }, session.sbAccess);
      } catch (err) {
        const em = String(err?.message || '');
        res.setHeader('Set-Cookie', clearOAuth);
        if (em.includes('google_change_requires_password')) {
          return res.status(409).json({
            ok: false,
            code: 'GOOGLE_CHANGE_REQUIRES_PASSWORD',
            error: 'Bu hesaba zaten bir Gmail bağlı. Değiştirmek için Ayarlar → Hesap → Gmail Değiştir bölümünden şifreni doğrula.',
          });
        }
        if (em.includes('google_already_in_use')) {
          return res.status(409).json({
            ok: false,
            code: 'GOOGLE_ALREADY_BOUND_OTHER_ACCOUNT',
            error: 'Bu Gmail adresi başka bir telefon numarasına bağlı. Her Gmail yalnızca tek bir telefon numarasına bağlanabilir.',
          });
        }
        return res.status(502).json({ ok: false, error: em || 'Google hesabı bağlanamadı.' });
      }
    } else {
      const existingBoundSub = localPhoneToGoogleSub.get(session.phone);
      if (existingBoundSub && existingBoundSub !== verified.sub) {
        res.setHeader('Set-Cookie', clearOAuth);
        return res.status(409).json({
          ok: false,
          code: 'GOOGLE_CHANGE_REQUIRES_PASSWORD',
          error: 'Bu hesaba zaten bir Gmail bağlı. Değiştirmek için Ayarlar → Hesap → Gmail Değiştir bölümünü kullan.',
        });
      }
      const ownerBySub = localGoogleSubToPhone.get(verified.sub);
      if (ownerBySub && ownerBySub !== session.phone) {
        res.setHeader('Set-Cookie', clearOAuth);
        return res.status(409).json({
          ok: false,
          code: 'GOOGLE_ALREADY_BOUND_OTHER_ACCOUNT',
          error: 'Bu Gmail adresi başka bir telefon numarasına bağlı.',
        });
      }
      localGoogleSubToPhone.set(verified.sub, session.phone);
      localEmailToPhone.set(verified.email, session.phone);
      localPhoneToGoogleSub.set(session.phone, verified.sub);
      localPhoneToGoogleEmail.set(session.phone, verified.email);
    }
    res.setHeader('Set-Cookie', clearOAuth);
    logSecurityEvent('google_account_linked', { client: 'android_native', ip: getClientIp(req) });
    return res.status(200).json({ ok: true, linked: true, email: verified.email, user: sanitizeUserRow(updatedUser) });
  }

  // Settings "Gmail Değiştir" Step 1: Verify current password (scrypt) and mint 5-min single-use encrypted changeGrant
  if (action === 'authorize_google_change') {
    const session = await ensureFreshDbSession(req, res);
    if (!session) {
      return res.status(401).json({ ok: false, error: 'Gmail değiştirmek için oturum açık olmalıdır.' });
    }
    const currentPassword = typeof body.current_password === 'string' ? body.current_password : '';
    if (dbCfg.configured && session.sbAccess) {
      const challenge = await callSupabaseRpc('get_account_auth_challenge', { p_identifier: session.phone }, session.sbAccess).catch(() => null);
      if (challenge?.has_password) {
        if (!currentPassword || !verifyAccountPassword(currentPassword, challenge.password_hash)) {
          return res.status(401).json({ ok: false, error: 'Mevcut hesap şifresi hatalı. Gmail değiştirme yetkisi verilmedi.' });
        }
      }
    } else {
      const storedHash = localPasswordHashes.get(session.phone);
      if (storedHash && (!currentPassword || !verifyAccountPassword(currentPassword, storedHash))) {
        return res.status(401).json({ ok: false, error: 'Mevcut hesap şifresi hatalı. Gmail değiştirme yetkisi verilmedi.' });
      }
    }
    const changeGrant = signGoogleChangeGrantToken({
      uid: session.uid,
      phone: session.phone,
      name: session.name,
      sv: Number(session.sv || 1),
      sbAccess: session.sbAccess || null,
      sbRefresh: session.sbRefresh || null,
    });
    res.setHeader('Set-Cookie', buildGoogleChangeCookieHeader(changeGrant, isHttps));
    logSecurityEvent('google_change_authorized', { ip: getClientIp(req) });
    return res.status(200).json({ ok: true, changeGrant });
  }

  // Settings "Gmail Değiştir" Step 2 (Android Native Credential Manager): Verify RS256 ID Token + changeGrant -> atomic 1:1 Gmail swap
  if (action === 'google_native_change') {
    const clearOAuth = buildClearOAuthStateCookieHeader(isHttps);
    const clearChange = buildClearGoogleChangeCookieHeader(isHttps);
    const session = await ensureFreshDbSession(req, res);
    if (!session) {
      res.setHeader('Set-Cookie', [clearOAuth, clearChange]);
      return res.status(401).json({ ok: false, error: 'Gmail değiştirmek için oturum açık olmalıdır.' });
    }
    const cfg = getGoogleOAuthConfig(req);
    if (!cfg.configured) {
      res.setHeader('Set-Cookie', [clearOAuth, clearChange]);
      return res.status(503).json({ ok: false, error: 'Google doğrulama sunucuda yapılandırılmamış.' });
    }
    const cookies = parseCookies(req.headers?.cookie || '');
    const rawGrant = String(body.changeGrant || cookies[GOOGLE_CHANGE_GRANT_COOKIE_NAME] || '').trim();
    const grant = verifyGoogleChangeGrantToken(rawGrant);
    if (!grant || grant.phone !== session.phone) {
      res.setHeader('Set-Cookie', [clearOAuth, clearChange]);
      return res.status(401).json({ ok: false, code: 'GOOGLE_CHANGE_AUTH_REQUIRED', error: 'Gmail değiştirme doğrulamasının süresi doldu. Şifreni tekrar doğrulayıp dene.' });
    }
    const idToken = typeof body.id_token === 'string' ? body.id_token.trim() : '';
    const saved = verifyOAuthStateToken(cookies[OAUTH_STATE_COOKIE_NAME]);
    if (!idToken || !saved || saved.state !== 'native_id_token' || !saved.nonce) {
      res.setHeader('Set-Cookie', clearOAuth);
      return res.status(401).json({ ok: false, error: 'Google doğrulama oturumu zaman aşımına uğradı. Tekrar deneyin.' });
    }
    const verified = await verifyGoogleIdTokenCryptographically(idToken, {
      expectedAud: cfg.clientId,
      expectedNonce: saved.nonce,
    });
    if (!verified.valid) {
      res.setHeader('Set-Cookie', clearOAuth);
      return res.status(401).json({ ok: false, error: 'Google kimlik doğrulaması başarısız oldu.' });
    }
    const tokenDigest = createHash('sha256').update(idToken).digest('hex').slice(0, 32);
    const freshToken = await consumeOtpJtiDistributed(`gid_${tokenDigest}`, 3600);
    if (!freshToken) {
      res.setHeader('Set-Cookie', clearOAuth);
      return res.status(401).json({ ok: false, code: 'GOOGLE_TOKEN_REPLAYED', error: 'Bu Google kimlik jetonu daha önce kullanıldı.' });
    }

    let updatedUser = null;
    if (dbCfg.configured && session.sbAccess) {
      try {
        updatedUser = await callSupabaseRpc('replace_my_google_account', {
          p_google_sub: verified.sub,
          p_email: verified.email,
        }, session.sbAccess);
      } catch (err) {
        const em = String(err?.message || '');
        res.setHeader('Set-Cookie', clearOAuth);
        if (em.includes('same_google_account')) {
          return res.status(400).json({ ok: false, code: 'SAME_GOOGLE_ACCOUNT', error: 'Seçtiğin Gmail zaten bu hesaba bağlı. Lütfen farklı bir Gmail seç.' });
        }
        if (em.includes('google_already_in_use')) {
          return res.status(409).json({ ok: false, code: 'GOOGLE_ALREADY_BOUND_OTHER_ACCOUNT', error: 'Bu Gmail adresi başka bir telefon numarasına bağlı. Her Gmail yalnızca tek bir telefon numarasına bağlanabilir.' });
        }
        return res.status(502).json({ ok: false, error: em || 'Gmail değiştirilemedi.' });
      }
      const freshGrant = await consumeVerifiedOtpSingleUse({ valid: true, jti: `gchg_${grant.jti}`, exp: grant.exp * 1000 }, session.sbAccess);
      if (!freshGrant) {
        res.setHeader('Set-Cookie', [clearOAuth, clearChange]);
        return res.status(401).json({ ok: false, code: 'GOOGLE_CHANGE_REPLAYED', error: 'Bu Gmail değiştirme onayı zaten kullanıldı.' });
      }
      if (updatedUser?.id) await invalidateCachedSessionVersionDistributed(updatedUser.id);
    } else {
      const curSub = localPhoneToGoogleSub.get(session.phone) || null;
      const curEmail = localPhoneToGoogleEmail.get(session.phone) || null;
      if (curSub === verified.sub || (curEmail && curEmail === verified.email)) {
        res.setHeader('Set-Cookie', clearOAuth);
        return res.status(400).json({ ok: false, code: 'SAME_GOOGLE_ACCOUNT', error: 'Seçtiğin Gmail zaten bu hesaba bağlı. Lütfen farklı bir Gmail seç.' });
      }
      const ownerBySub = localGoogleSubToPhone.get(verified.sub);
      const ownerByEmail = localEmailToPhone.get(verified.email);
      if ((ownerBySub && ownerBySub !== session.phone) || (ownerByEmail && ownerByEmail !== session.phone)) {
        res.setHeader('Set-Cookie', clearOAuth);
        return res.status(409).json({ ok: false, code: 'GOOGLE_ALREADY_BOUND_OTHER_ACCOUNT', error: 'Bu Gmail adresi başka bir telefon numarasına bağlı. Her Gmail yalnızca tek bir telefon numarasına bağlanabilir.' });
      }
      const freshGrant = await consumeOtpJtiDistributed(`gchg_${grant.jti}`, 360);
      if (!freshGrant) {
        res.setHeader('Set-Cookie', [clearOAuth, clearChange]);
        return res.status(401).json({ ok: false, code: 'GOOGLE_CHANGE_REPLAYED', error: 'Bu Gmail değiştirme onayı zaten kullanıldı.' });
      }
      if (curSub) localGoogleSubToPhone.delete(curSub);
      if (curEmail) localEmailToPhone.delete(curEmail);
      localGoogleSubToPhone.set(verified.sub, session.phone);
      localEmailToPhone.set(verified.email, session.phone);
      localPhoneToGoogleSub.set(session.phone, verified.sub);
      localPhoneToGoogleEmail.set(session.phone, verified.email);
      const nextSv = bumpLocalSessionVersion(session.phone);
      updatedUser = {
        id: session.uid,
        identifier: session.phone,
        phone_number: session.phone,
        display_name: session.name,
        google_email: verified.email,
        session_version: nextSv,
      };
    }

    const rotatedToken = signSessionToken({
      uid: updatedUser?.id || session.uid,
      phone: updatedUser?.identifier || session.phone,
      name: updatedUser?.display_name || session.name,
      email: verified.email,
      otp: true,
      sv: Number(updatedUser?.session_version || session.sv || 1),
      sbAccess: session.sbAccess || null,
      sbRefresh: session.sbRefresh || null,
    });
    res.setHeader('Set-Cookie', [buildSetCookieHeader(rotatedToken, isHttps), clearOAuth, clearChange]);
    logSecurityEvent('google_account_changed', { client: 'android_native', ip: getClientIp(req) });
    return res.status(200).json({ ok: true, changed: true, email: verified.email, user: sanitizeUserRow(updatedUser) });
  }

  // Link Phone Number to currently authenticated account (with scrypt-verified safe merge if duplicate phone account exists)
  if (action === 'link_phone') {
    const session = await ensureFreshDbSession(req, res);
    if (!session) return res.status(401).json({ ok: false, error: 'Telefon bağlamak için oturum açık olmalıdır.' });
    const phone = validatePhone(body.phone);
    if (!phone) return res.status(400).json({ ok: false, error: 'Geçersiz telefon numarası formatı (+905xxxxxxxxx).' });

    const mergePassword = typeof body.merge_password === 'string' ? body.merge_password : '';
    if (!dbCfg.configured) {
      const existingDup = localRegisteredPhones.has(phone) && session.phone !== phone;
      if (existingDup) {
        const storedHash = localPasswordHashes.get(phone);
        if (!mergePassword) {
          return res.status(409).json({
            ok: false,
            code: 'PHONE_MERGE_PASSWORD_REQUIRED',
            error: 'Bu numara başka bir Quantro hesabında kayıtlı. İki hesabını tek hesapta birleştirmek için o telefon hesabının şifresini gir.',
          });
        }
        if (storedHash && !verifyAccountPassword(mergePassword, storedHash)) {
          return res.status(401).json({ ok: false, error: 'Birleştirilecek telefon hesabının şifresi hatalı.' });
        }
      }
      localRegisteredPhones.add(phone);
      return res.status(200).json({
        ok: true,
        linked: true,
        merged: existingDup,
        phone_number: phone,
        user: { id: session.uid, identifier: session.phone, phone_number: phone, display_name: session.name },
      });
    }

    try {
      const updated = await callSupabaseRpc('link_phone_to_my_account', { p_phone: phone }, session.sbAccess);
      logSecurityEvent('phone_account_linked', { merged: false, ip: getClientIp(req) });
      return res.status(200).json({ ok: true, linked: true, merged: false, phone_number: phone, user: sanitizeUserRow(updated) });
    } catch (err) {
      if (!String(err?.message || '').includes('phone_already_in_use')) {
        return res.status(502).json({ ok: false, error: err.message || 'Telefon numarası bağlanamadı.' });
      }
      if (!mergePassword) {
        return res.status(409).json({
          ok: false,
          code: 'PHONE_MERGE_PASSWORD_REQUIRED',
          error: 'Bu numara başka bir Quantro hesabında kayıtlı. İki hesabını tek hesapta birleştirmek için o telefon hesabının şifresini gir.',
        });
      }
      // Verify ownership of the duplicate phone account via scrypt password BEFORE merging!
      const challenge = await callSupabaseRpc('get_account_auth_challenge', { p_identifier: phone }, session.sbAccess);
      if (!challenge?.exists || !challenge?.has_password || !verifyAccountPassword(mergePassword, challenge.password_hash)) {
        return res.status(401).json({ ok: false, error: 'Diğer telefon hesabının şifresi hatalı. Hesap birleştirme iptal edildi.' });
      }
      const mergedUser = await callSupabaseRpc('merge_phone_account_into_me', { p_phone: phone }, session.sbAccess);
      const nextSv = Number(mergedUser?.session_version || (Number(session.sv || 1) + 1));
      const freshToken = signSessionToken({
        uid: mergedUser?.id || session.uid,
        phone: mergedUser?.identifier || session.phone,
        name: mergedUser?.display_name || session.name,
        otp: true,
        sv: nextSv,
        sbAccess: session.sbAccess,
        sbRefresh: session.sbRefresh,
      });
      res.setHeader('Set-Cookie', buildSetCookieHeader(freshToken, isHttps));
      logSecurityEvent('phone_account_linked', { merged: true, ip: getClientIp(req) });
      return res.status(200).json({ ok: true, linked: true, merged: true, phone_number: phone, user: sanitizeUserRow(mergedUser) });
    }
  }

  // Single-use 90s AES-256-GCM handoff redemption for Android APK Chrome -> WebView Google OAuth return
  if (action === 'redeem_oauth_handoff') {
    const parsed = verifyOAuthHandoffToken(body.token);
    if (!parsed) {
      return res.status(401).json({ ok: false, error: 'Google oturum aktarım jetonunun süresi doldu. Lütfen tekrar giriş yapın.' });
    }
    const freshUse = await consumeOtpJtiDistributed(`ho_${parsed.jti}`, 120);
    if (!freshUse) {
      return res.status(401).json({ ok: false, error: 'Bu oturum jetonu daha önce kullanıldı.' });
    }
    const cookieToken = signSessionToken({
      uid: parsed.uid,
      phone: parsed.phone,
      name: parsed.name,
      otp: true,
      sv: parsed.sv,
      sbAccess: parsed.sbAccess,
      sbRefresh: parsed.sbRefresh,
    });
    res.setHeader('Set-Cookie', buildSetCookieHeader(cookieToken, isHttps));
    return res.status(200).json({
      ok: true,
      authenticated: true,
      user: {
        id: parsed.uid,
        identifier: parsed.phone,
        display_name: parsed.name,
        google_email: parsed.email || null,
        auth_provider: 'google',
        otp_verified: true,
      },
    });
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

  // OTP-verified OR Google-verified Password Reset ("Şifremi Unuttum") — supports Google OAuth grant, Email OTP & SMS OTP (single-use verified!)
  if (action === 'reset_password') {
    const isGoogleReset = body.channel === 'google' || Boolean(body.resetGrant);
    if (isGoogleReset) {
      const grant = verifyPasswordResetGrantToken(body.resetGrant);
      if (!grant || !grant.email) {
        return res.status(401).json({
          ok: false,
          code: 'RESET_GRANT_INVALID',
          error: 'Google şifre sıfırlama doğrulamasının süresi doldu. Lütfen Google hesabını tekrar doğrula.',
        });
      }
      const lockKey = `email:${grant.email}`;
      const lock = await checkAccountLockoutDistributed(lockKey);
      if (lock.locked) {
        res.setHeader('Retry-After', String(lock.retryAfterSec));
        return res.status(429).json({ ok: false, code: 'ACCOUNT_LOCKED', error: `Çok fazla deneme. ${lock.retryAfterSec} saniye sonra tekrar deneyin.` });
      }
      let newHash;
      try {
        newHash = hashAccountPassword(typeof body.new_password === 'string' ? body.new_password : '');
      } catch (pwErr) {
        return res.status(400).json({ ok: false, error: pwErr.message });
      }
      if (!dbCfg.configured) {
        const freshGrant = await consumeOtpJtiDistributed(`rg_${grant.jti}`, 360);
        if (!freshGrant) {
          return res.status(401).json({ ok: false, code: 'RESET_GRANT_REPLAYED', error: 'Bu doğrulama daha önce kullanıldı. Lütfen tekrar Google ile doğrula.' });
        }
        const targetPhone = localEmailToPhone.get(grant.email);
        if (!targetPhone || (!localRegisteredPhones.has(targetPhone) && !localPasswordHashes.has(targetPhone))) {
          return res.status(404).json({ ok: false, code: 'ACCOUNT_NOT_FOUND', error: 'Bu Gmail adresine bağlı hesap bulunamadı.' });
        }
        localPasswordHashes.set(targetPhone, newHash);
        const nextSv = bumpLocalSessionVersion(targetPhone);
        await clearAccountFailuresDistributed(lockKey);
        logSecurityEvent('password_reset_verified', { channel: 'google', sv: nextSv, ip: getClientIp(req) });
        return res.status(200).json({ ok: true, reset: true, channel: 'google', session_version: nextSv });
      }
      try {
        const sbAuth = await createAnonymousSupabaseSession();
        const freshGrant = await consumeVerifiedOtpSingleUse({ valid: true, jti: `rg_${grant.jti}`, exp: grant.exp * 1000 }, sbAuth.accessToken);
        if (!freshGrant) {
          return res.status(401).json({ ok: false, code: 'RESET_GRANT_REPLAYED', error: 'Bu doğrulama daha önce kullanıldı. Lütfen tekrar Google ile doğrula.' });
        }
        let nextSvRaw;
        try {
          nextSvRaw = await callSupabaseRpc('reset_account_password_by_email', {
            p_email: grant.email,
            p_new_password_hash: newHash,
          }, sbAuth.accessToken);
        } catch (firstErr) {
          if (String(firstErr?.message || '').toLowerCase().includes('schema cache')) {
            await new Promise((r) => setTimeout(r, 450));
            nextSvRaw = await callSupabaseRpc('reset_account_password_by_email', {
              p_email: grant.email,
              p_new_password_hash: newHash,
            }, sbAuth.accessToken);
          } else {
            throw firstErr;
          }
        }
        const nextSv = Number(nextSvRaw) || 2;
        await clearAccountFailuresDistributed(lockKey);
        logSecurityEvent('password_reset_verified', { channel: 'google', sv: nextSv, ip: getClientIp(req) });
        return res.status(200).json({ ok: true, reset: true, channel: 'google', session_version: nextSv });
      } catch (err) {
        if (String(err?.message || '').includes('account_not_found')) {
          return res.status(404).json({
            ok: false,
            code: 'ACCOUNT_NOT_FOUND',
            error: 'Bu Gmail adresine bağlı hesap bulunamadı. Doğrudan Google ile giriş yapabilir veya kayıtlı e-posta/telefonunu kullanabilirsin.',
          });
        }
        return res.status(502).json({ ok: false, error: err.message || 'Şifre sıfırlanamadı.' });
      }
    }

    const isEmailReset = body.channel === 'email' || (Boolean(body.email) && !body.phone);
    const email = isEmailReset ? validateEmail(body.email) : null;
    const phone = !isEmailReset ? validatePhone(body.phone) : null;
    if (isEmailReset && !email) {
      return res.status(400).json({ ok: false, error: 'Geçersiz e-posta adresi formatı (ör. ad@gmail.com)' });
    }
    if (!isEmailReset && !phone) {
      return res.status(400).json({ ok: false, error: 'Geçersiz telefon numarası formatı (+905xxxxxxxxx)' });
    }
    const lockKey = isEmailReset ? `email:${email}` : phone;

    const lock = await checkAccountLockoutDistributed(lockKey);
    if (lock.locked) {
      res.setHeader('Retry-After', String(lock.retryAfterSec));
      return res.status(429).json({ ok: false, code: 'ACCOUNT_LOCKED', error: `Çok fazla deneme. ${lock.retryAfterSec} saniye sonra tekrar deneyin.` });
    }

    const check = verifyOtpChallenge({
      phone: isEmailReset ? null : phone,
      email: isEmailReset ? email : null,
      code: body.otpCode,
      token: body.otpToken,
      expectedPurpose: 'reset_password',
      requireRealDeliveryInProd: true,
    });
    if (!check.valid) {
      await recordAccountFailureDistributed(lockKey);
      logSecurityEvent('password_reset_otp_failed', { channel: isEmailReset ? 'email' : 'sms', reason: check.reason, ip: getClientIp(req) });
      return res.status(401).json({
        ok: false,
        code: 'OTP_REQUIRED',
        error: isEmailReset
          ? 'Şifre sıfırlamak için geçerli 6 haneli e-posta doğrulama kodu gereklidir.'
          : 'Şifre sıfırlamak için geçerli 6 haneli SMS doğrulama kodu gereklidir.',
      });
    }

    let newHash;
    try {
      newHash = hashAccountPassword(typeof body.new_password === 'string' ? body.new_password : '');
    } catch (pwErr) {
      return res.status(400).json({ ok: false, error: pwErr.message });
    }

    if (!dbCfg.configured) {
      if (!(await consumeVerifiedOtpSingleUse(check, null))) {
        return res.status(401).json({ ok: false, code: 'OTP_REPLAYED', error: 'Bu doğrulama kodu daha önce kullanıldı. Yeni bir kod isteyin.' });
      }
      const targetPhone = isEmailReset ? localEmailToPhone.get(email) : phone;
      if (!targetPhone || (!localRegisteredPhones.has(targetPhone) && !localPasswordHashes.has(targetPhone))) {
        return res.status(404).json({
          ok: false,
          code: 'ACCOUNT_NOT_FOUND',
          error: isEmailReset ? 'Bu e-posta adresi ile kayıtlı hesap bulunamadı.' : 'Bu numara ile kayıtlı hesap bulunamadı.',
        });
      }
      localPasswordHashes.set(targetPhone, newHash);
      const nextSv = bumpLocalSessionVersion(targetPhone);
      await clearAccountFailuresDistributed(lockKey);
      logSecurityEvent('password_reset_verified', { channel: isEmailReset ? 'email' : 'sms', sv: nextSv, ip: getClientIp(req) });
      return res.status(200).json({ ok: true, reset: true, channel: isEmailReset ? 'email' : 'sms', session_version: nextSv });
    }

    try {
      const sbAuth = await createAnonymousSupabaseSession();
      if (!(await consumeVerifiedOtpSingleUse(check, sbAuth.accessToken))) {
        return res.status(401).json({ ok: false, code: 'OTP_REPLAYED', error: 'Bu doğrulama kodu daha önce kullanıldı. Yeni bir kod isteyin.' });
      }
      const rpcName = isEmailReset ? 'reset_account_password_by_email' : 'reset_account_password_by_identifier';
      const rpcParams = isEmailReset
        ? { p_email: email, p_new_password_hash: newHash }
        : { p_identifier: phone, p_new_password_hash: newHash };
      let nextSvRaw;
      try {
        nextSvRaw = await callSupabaseRpc(rpcName, rpcParams, sbAuth.accessToken);
      } catch (firstErr) {
        if (String(firstErr?.message || '').toLowerCase().includes('schema cache')) {
          await new Promise((r) => setTimeout(r, 450));
          nextSvRaw = await callSupabaseRpc(rpcName, rpcParams, sbAuth.accessToken);
        } else {
          throw firstErr;
        }
      }
      const nextSv = Number(nextSvRaw) || 2;
      await clearAccountFailuresDistributed(lockKey);
      logSecurityEvent('password_reset_verified', { channel: isEmailReset ? 'email' : 'sms', sv: nextSv, ip: getClientIp(req) });
      return res.status(200).json({ ok: true, reset: true, channel: isEmailReset ? 'email' : 'sms', session_version: nextSv });
    } catch (err) {
      if (String(err?.message || '').includes('account_not_found')) {
        return res.status(404).json({
          ok: false,
          code: 'ACCOUNT_NOT_FOUND',
          error: isEmailReset
            ? 'Bu e-posta adresine bağlı kayıtlı hesap bulunamadı. Hesabınızda kurtarma e-postası tanımlı olduğundan emin olun.'
            : 'Bu numara ile kayıtlı hesap bulunamadı.',
        });
      }
      return res.status(502).json({ ok: false, error: err.message || 'Şifre sıfırlanamadı.' });
    }
  }

  // Authenticated sign-in for existing registered users (enforces scrypt password or single-use SMS OTP + fail-closed challenge)
  if (action === 'login_phone') {
    const rawLoginId = String(body.identifier || body.phone || body.email || '').trim();
    const phone = validatePhone(rawLoginId);
    const emailLogin = !phone ? validateEmail(rawLoginId) : null;
    const loginKey = phone || emailLogin;
    if (!loginKey) return res.status(400).json({ ok: false, error: 'Geçerli telefon numarası (+905xxxxxxxxx) veya e-posta adresi girin.' });

    const lock = await checkAccountLockoutDistributed(loginKey);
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
    let verifiedOtpCheck = null;
    if (body.otpToken || process.env.REQUIRE_OTP === '1') {
      const check = verifyOtpChallenge({
        phone,
        code: body.otpCode,
        token: body.otpToken,
        expectedPurpose: 'login',
        requireSmsInProd: true,
      });
      if (!check.valid) {
        await recordAccountFailureDistributed(phone);
        return res.status(401).json({ ok: false, error: 'OTP doğrulaması başarısız', reason: check.reason });
      }
      otpVerified = true;
      verifiedOtpCheck = check;
    }

    if (!dbCfg.configured) {
      if (process.env.VERCEL === '1') {
        return res.status(503).json({ ok: false, error: 'Sunucu veritabanı yapılandırılmadı.' });
      }
      if (verifiedOtpCheck && !(await consumeVerifiedOtpSingleUse(verifiedOtpCheck, null))) {
        return res.status(401).json({ ok: false, code: 'OTP_REPLAYED', error: 'Bu doğrulama kodu daha önce kullanıldı.' });
      }
      const resolvedLocalPhone = phone || (emailLogin ? localEmailToPhone.get(emailLogin) : null) || loginKey;
      const storedLocalHash = localPasswordHashes.get(resolvedLocalPhone);
      if (storedLocalHash && !otpVerified) {
        if (!suppliedPassword) {
          return res.status(401).json({ ok: false, code: 'PASSWORD_REQUIRED', error: 'Bu hesap şifre korumalıdır. Lütfen hesap şifrenizi girin.' });
        }
        if (!verifyAccountPassword(suppliedPassword, storedLocalHash)) {
          await recordAccountFailureDistributed(loginKey);
          return res.status(401).json({ ok: false, code: 'INVALID_PASSWORD', error: 'Telefon/e-posta veya şifre hatalı.' });
        }
      }
      await clearAccountFailuresDistributed(loginKey);
      const token = signSessionToken({ uid: 'local-test-uid', phone: resolvedLocalPhone, name: 'Kayıtlı Kullanıcı', otp: otpVerified, sv: getLocalSessionVersion(resolvedLocalPhone) });
      res.setHeader('Set-Cookie', buildSetCookieHeader(token, isHttps));
      return res.status(200).json({
        ok: true,
        authenticated: true,
        user: { id: 'local-test-uid', display_name: 'Kayıtlı Kullanıcı', identifier: resolvedLocalPhone, otp_verified: otpVerified },
      });
    }

    try {
      const sbAuth = await createAnonymousSupabaseSession();
      if (verifiedOtpCheck && !(await consumeVerifiedOtpSingleUse(verifiedOtpCheck, sbAuth.accessToken))) {
        return res.status(401).json({ ok: false, code: 'OTP_REPLAYED', error: 'Bu doğrulama kodu daha önce kullanıldı.' });
      }

      // P0 SECURITY: Fail-CLOSED on auth challenge lookup — NEVER skip password verification on DB error!
      let challenge = null;
      try {
        challenge = await callSupabaseRpc('get_account_auth_challenge', { p_identifier: loginKey }, sbAuth.accessToken);
      } catch (chalErr) {
        logSecurityEvent('auth_challenge_failed_closed', { phone: loginKey, ip: getClientIp(req) });
        return res.status(503).json({ ok: false, error: 'Kimlik doğrulama servisi geçici olarak yanıt vermedi. Lütfen tekrar deneyin.' });
      }

      if (!challenge?.exists) {
        await recordAccountFailureDistributed(loginKey);
        return res.status(401).json({
          ok: false,
          code: 'INVALID_CREDENTIALS',
          error: 'Telefon/e-posta veya şifre hatalı.',
        });
      }

      // P0 SECURITY: Block passwordless legacy takeover — accounts without a password require email/Google recovery!
      if (!challenge.has_password && !otpVerified) {
        return res.status(401).json({
          ok: false,
          code: 'PASSWORD_REQUIRED',
          error: 'Bu hesapta şifre tanımlı değil. "Şifremi unuttum" bölümünden e-posta veya Google ile şifre belirleyin ya da doğrudan Google ile giriş yapın.',
        });
      }

      if (challenge.has_password && !otpVerified) {
        if (!suppliedPassword) {
          return res.status(401).json({
            ok: false,
            code: 'PASSWORD_REQUIRED',
            error: 'Bu hesap şifre korumalıdır. Lütfen hesap şifrenizi girin.',
          });
        }
        if (!verifyAccountPassword(suppliedPassword, challenge.password_hash)) {
          await recordAccountFailureDistributed(loginKey);
          return res.status(401).json({
            ok: false,
            code: 'INVALID_PASSWORD',
            error: 'Telefon/e-posta veya şifre hatalı.',
          });
        }
      }
      await clearAccountFailuresDistributed(loginKey);

      const userRow = await callSupabaseRpc('chat_login_existing', { p_identifier: loginKey }, sbAuth.accessToken);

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
    const rawRecEmail = body.recovery_email !== undefined ? body.recovery_email : body.email;
    const recoveryEmail = rawRecEmail !== undefined && rawRecEmail !== null && String(rawRecEmail).trim() !== ''
      ? validateEmail(rawRecEmail)
      : null;
    if (rawRecEmail !== undefined && rawRecEmail !== null && String(rawRecEmail).trim() !== '' && !recoveryEmail) {
      return res.status(400).json({ ok: false, error: 'Geçersiz kurtarma e-posta adresi formatı (ör. ad@gmail.com)' });
    }

    let passwordHash = null;
    const rawPw = body.password !== undefined && body.password !== null ? String(body.password) : '';
    if (action === 'register' && (dbCfg.configured || process.env.VERCEL === '1')) {
      if (rawPw.length < 8) {
        return res.status(400).json({ ok: false, code: 'STRONG_PASSWORD_REQUIRED', error: 'Güvenlik gereği hesap şifresi en az 8 karakter olmalıdır.' });
      }
    }
    if (rawPw !== '') {
      try {
        passwordHash = hashAccountPassword(rawPw);
      } catch (pwErr) {
        return res.status(400).json({ ok: false, error: pwErr.message });
      }
    }

    let otpVerified = false;
    let verifiedRegOtp = null;
    if (body.otpToken || process.env.REQUIRE_OTP === '1') {
      const check = verifyOtpChallenge({
        phone,
        code: body.otpCode,
        token: body.otpToken,
        expectedPurpose: 'register',
        requireSmsInProd: true,
      });
      if (!check.valid) {
        return res.status(401).json({ ok: false, error: 'OTP doğrulaması başarısız', reason: check.reason });
      }
      otpVerified = true;
      verifiedRegOtp = check;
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
      if (action === 'register') {
        localRegisteredPhones.add(phone);
        if (recoveryEmail) localEmailToPhone.set(recoveryEmail, phone);
      }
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
          recovery_email: recoveryEmail || null,
          identifier: phone,
          otp_verified: otpVerified,
        },
      });
    }

    try {
      const sbAuth = await createAnonymousSupabaseSession();

      // P0 SECURITY: Fail-CLOSED on existing account check — NEVER bypass password auth on DB error!
      let existingChallenge = null;
      try {
        existingChallenge = await callSupabaseRpc('get_account_auth_challenge', { p_identifier: phone }, sbAuth.accessToken);
      } catch {
        return res.status(503).json({ ok: false, error: 'Hesap kontrolü geçici olarak yapılamadı. Lütfen tekrar deneyin.' });
      }
      if (verifiedRegOtp && !(await consumeVerifiedOtpSingleUse(verifiedRegOtp, sbAuth.accessToken))) {
        return res.status(401).json({ ok: false, code: 'OTP_REPLAYED', error: 'Bu doğrulama kodu daha önce kullanıldı.' });
      }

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

      // Save first-time profile details (@username, avatar, about, recovery_email) atomically
      if (username || avatarData || about || recoveryEmail) {
        try {
          userRow = await callSupabaseRpc('update_my_profile_ext', {
            p_display_name: name,
            p_username: username || null,
            p_about: about || null,
            p_avatar_data: avatarData || null,
            p_recovery_email: recoveryEmail || null,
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
