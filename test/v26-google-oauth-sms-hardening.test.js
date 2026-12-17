import assert from 'node:assert/strict';
import { generateKeyPairSync, sign as signCrypto } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';

import authHandler, {
  buildGoogleAuthorizationUrl,
  decodeAndVerifyGoogleIdTokenClaims,
  verifyGoogleIdTokenCryptographically,
} from '../api/auth.js';
import otpHandler, {
  createEmailOtpChallenge,
  createOtpChallenge,
  getEmailProviderStatus,
  getSmsProviderStatus,
  verifyOtpChallenge,
} from '../api/otp.js';
import {
  OAUTH_STATE_COOKIE_NAME,
  signOAuthStateToken,
  validateUniversalTarget,
  verifyOAuthStateToken,
} from '../api/_security.js';

const ROOT = path.resolve(import.meta.dirname, '..');

function mockRes() {
  const r = { statusCode: 200, headers: {}, body: null, ended: false };
  r.setHeader = (k, v) => { r.headers[k.toLowerCase()] = v; };
  r.status = (c) => { r.statusCode = c; return r; };
  r.json = (obj) => { r.body = obj; r.ended = true; return r; };
  r.end = () => { r.ended = true; return r; };
  return r;
}

describe('Quantro v26.0 — Google OAuth 2.0 (PKCE+State+Nonce), Login Hardening & Real SMS OTP', () => {
  it('1. Production OTP fails closed (503) without SMS provider — ZERO previewCode account-takeover leak', async () => {
    const prevVercel = process.env.VERCEL;
    const prevSecret = process.env.QUANTRO_SESSION_SECRET;
    const smsKeys = [
      'NETGSM_USERCODE', 'NETGSM_PASSWORD', 'NETGSM_MSGHEADER',
      'ILETIMERKEZI_API_KEY', 'ILETIMERKEZI_API_HASH', 'ILETIMERKEZI_SENDER',
      'TWILIO_ACCOUNT_SID', 'TWILIO_AUTH_TOKEN', 'TWILIO_FROM_NUMBER',
      'VONAGE_API_KEY', 'VONAGE_API_SECRET', 'SMS_WEBHOOK_URL',
    ];
    const saved = Object.fromEntries(smsKeys.map((k) => [k, process.env[k]]));
    try {
      for (const k of smsKeys) delete process.env[k];
      process.env.VERCEL = '1';
      process.env.QUANTRO_SESSION_SECRET = 'test-prod-secret-v26-32bytes-minimum!!';

      const res = mockRes();
      await otpHandler({
        method: 'POST',
        headers: { origin: 'https://quantro-messenger.vercel.app' },
        socket: { remoteAddress: '10.26.0.1' },
        body: { action: 'request', phone: '+905331234567', purpose: 'reset_password' },
      }, res);
      assert.equal(res.statusCode, 503);
      assert.equal(res.body.code, 'SMS_NOT_CONFIGURED');
      assert.equal(res.body.previewCode, undefined, 'Production must NEVER leak previewCode');

      // Detect İleti Merkezi & Vonage alongside Netgsm & Twilio
      process.env.ILETIMERKEZI_API_KEY = 'ik_key';
      process.env.ILETIMERKEZI_API_HASH = 'ik_hash';
      process.env.ILETIMERKEZI_SENDER = 'QUANTRO';
      assert.deepEqual(getSmsProviderStatus(), { configured: true, provider: 'iletimerkezi' });
      delete process.env.ILETIMERKEZI_API_KEY;
      process.env.VONAGE_API_KEY = 'vk';
      process.env.VONAGE_API_SECRET = 'vs';
      assert.deepEqual(getSmsProviderStatus(), { configured: true, provider: 'vonage' });
    } finally {
      if (prevVercel === undefined) delete process.env.VERCEL; else process.env.VERCEL = prevVercel;
      if (prevSecret === undefined) delete process.env.QUANTRO_SESSION_SECRET; else process.env.QUANTRO_SESSION_SECRET = prevSecret;
      for (const [k, v] of Object.entries(saved)) {
        if (v === undefined) delete process.env[k]; else process.env[k] = v;
      }
    }
  });

  it('2. OTP purpose binding, delivery check & single-use anti-replay block token reuse on password reset', async () => {
    const phone = '+905349998877';

    // Register local test account
    const reg = mockRes();
    await authHandler({
      method: 'POST',
      headers: { origin: 'https://quantro-messenger.vercel.app', 'x-forwarded-proto': 'https' },
      socket: { remoteAddress: '10.26.0.2' },
      body: { action: 'register', display_name: 'Deniz Kaya', username: 'deniz_v26', phone, password: 'StrongPassword26!' },
    }, reg);
    assert.equal(reg.statusCode, 200);

    // OTP issued for 'register' MUST fail purpose check for 'reset_password'
    const regOtp = createOtpChallenge(phone, Date.now(), { purpose: 'register', delivery: 'sms' });
    const badPurpose = verifyOtpChallenge({ phone, code: regOtp.code, token: regOtp.token, expectedPurpose: 'reset_password' });
    assert.equal(badPurpose.valid, false);
    assert.equal(badPurpose.reason, 'purpose_mismatch');

    // Valid reset_password OTP succeeds ONCE
    const resetOtp = createOtpChallenge(phone, Date.now(), { purpose: 'reset_password', delivery: 'sms' });
    const reset1 = mockRes();
    await authHandler({
      method: 'POST',
      headers: { origin: 'https://quantro-messenger.vercel.app', 'x-forwarded-proto': 'https' },
      socket: { remoteAddress: '10.26.0.2' },
      body: { action: 'reset_password', phone, otpCode: resetOtp.code, otpToken: resetOtp.token, new_password: 'NewPassword26!' },
    }, reset1);
    assert.equal(reset1.statusCode, 200);
    assert.equal(reset1.body.reset, true);

    // Replaying the EXACT same OTP token a second time MUST fail with 401 OTP_REPLAYED
    const reset2 = mockRes();
    await authHandler({
      method: 'POST',
      headers: { origin: 'https://quantro-messenger.vercel.app', 'x-forwarded-proto': 'https' },
      socket: { remoteAddress: '10.26.0.2' },
      body: { action: 'reset_password', phone, otpCode: resetOtp.code, otpToken: resetOtp.token, new_password: 'AttackerPassword99!' },
    }, reset2);
    assert.equal(reset2.statusCode, 401);
    assert.equal(reset2.body.code, 'OTP_REPLAYED');
  });

  it('3. Google OAuth 2.0 (PKCE S256 + Nonce + Encrypted HttpOnly State Cookie) blocks CSRF & verifies ID token claims', async () => {
    const prevCid = process.env.GOOGLE_CLIENT_ID;
    const prevCsec = process.env.GOOGLE_CLIENT_SECRET;
    const origFetch = globalThis.fetch;
    try {
      // Unconfigured fails closed with clean redirect
      delete process.env.GOOGLE_CLIENT_ID;
      delete process.env.GOOGLE_CLIENT_SECRET;
      const uncfg = mockRes();
      await authHandler({
        method: 'GET',
        query: { action: 'google_start' },
        headers: { host: 'quantro-messenger.vercel.app' },
        socket: { remoteAddress: '10.26.0.3' },
      }, uncfg);
      assert.equal(uncfg.statusCode, 302);
      assert.equal(uncfg.headers.location, '/?auth_error=google_not_configured');

      // Configured start sets AES-256-GCM HttpOnly SameSite=Lax cookie & redirects to Google with PKCE S256
      process.env.GOOGLE_CLIENT_ID = '1234567890-test.apps.googleusercontent.com';
      process.env.GOOGLE_CLIENT_SECRET = 'GOCSPX-test-secret-value';

      const startRes = mockRes();
      await authHandler({
        method: 'GET',
        query: { action: 'google_start' },
        headers: { host: 'quantro-messenger.vercel.app', 'x-forwarded-proto': 'https' },
        socket: { remoteAddress: '10.26.0.4' },
      }, startRes);
      assert.equal(startRes.statusCode, 302);
      assert.ok(startRes.headers.location.startsWith('https://accounts.google.com/o/oauth2/v2/auth?'));
      const locUrl = new URL(startRes.headers.location);
      assert.equal(locUrl.searchParams.get('code_challenge_method'), 'S256');
      assert.ok(locUrl.searchParams.get('code_challenge').length > 20);
      assert.ok(locUrl.searchParams.get('nonce').length > 10);
      const setCookie = String(startRes.headers['set-cookie'] || '');
      assert.ok(setCookie.includes(`${OAUTH_STATE_COOKIE_NAME}=`));
      assert.ok(setCookie.includes('HttpOnly'));
      assert.ok(setCookie.includes('SameSite=Lax'));

      // Extract encrypted state cookie for callback test
      const rawCookiePair = setCookie.split(';')[0];
      const encToken = decodeURIComponent(rawCookiePair.split('=')[1]);
      const parsedState = verifyOAuthStateToken(encToken);
      assert.ok(parsedState);
      assert.equal(parsedState.state, locUrl.searchParams.get('state'));

      // Tampered state MUST be blocked (OAuth CSRF protection)
      const csrfRes = mockRes();
      await authHandler({
        method: 'GET',
        query: { action: 'google_callback', code: 'fake_code', state: 'evil-forged-state' },
        headers: { host: 'quantro-messenger.vercel.app', cookie: rawCookiePair, 'sec-fetch-site': 'cross-site' },
        socket: { remoteAddress: '10.26.0.4' },
      }, csrfRes);
      assert.equal(csrfRes.statusCode, 302);
      assert.equal(csrfRes.headers.location, '/?auth_error=google_csrf_blocked');

      // ID token claim validation rejects unverified email, wrong audience, wrong nonce, expired
      const makeJwt = (payload) => `eyJhbGciOiJSUzI1NiJ9.${Buffer.from(JSON.stringify(payload)).toString('base64url')}.sig`;
      const nowSec = Math.floor(Date.now() / 1000);
      const validIdToken = makeJwt({
        iss: 'https://accounts.google.com',
        aud: process.env.GOOGLE_CLIENT_ID,
        sub: '109876543210987654321',
        email: 'faruk@example.com',
        email_verified: true,
        name: 'Faruk Yılmaz',
        nonce: parsedState.nonce,
        exp: nowSec + 3600,
      });
      assert.equal(decodeAndVerifyGoogleIdTokenClaims(validIdToken, { expectedAud: process.env.GOOGLE_CLIENT_ID, expectedNonce: parsedState.nonce, nowSec }).valid, true);
      assert.equal(decodeAndVerifyGoogleIdTokenClaims(makeJwt({ iss: 'https://evil.test', aud: process.env.GOOGLE_CLIENT_ID, sub: '109876543210', email: 'a@b.c', email_verified: true, nonce: parsedState.nonce, exp: nowSec + 60 }), { expectedAud: process.env.GOOGLE_CLIENT_ID, expectedNonce: parsedState.nonce, nowSec }).valid, false);
      assert.equal(decodeAndVerifyGoogleIdTokenClaims(makeJwt({ iss: 'https://accounts.google.com', aud: process.env.GOOGLE_CLIENT_ID, sub: '109876543210', email: 'a@b.c', email_verified: false, nonce: parsedState.nonce, exp: nowSec + 60 }), { expectedAud: process.env.GOOGLE_CLIENT_ID, expectedNonce: parsedState.nonce, nowSec }).valid, false);

      // Full callback roundtrip: pre-linked phone account with verified recovery_email logs straight in and issues 365-day HttpOnly session cookie
      const linkedReg3 = mockRes();
      await authHandler({
        method: 'POST',
        headers: { origin: 'https://quantro-messenger.vercel.app', 'x-forwarded-proto': 'https' },
        socket: { remoteAddress: '10.26.0.4' },
        body: { action: 'register', display_name: 'Faruk Yılmaz', username: 'faruk_t3', phone: '+905310000003', recovery_email: 'faruk@example.com', password: 'StrongPassword3!' },
      }, linkedReg3);
      assert.equal(linkedReg3.statusCode, 200);

      globalThis.fetch = async (url) => {
        if (String(url) === 'https://oauth2.googleapis.com/token') {
          return { ok: true, status: 200, async json() { return { id_token: validIdToken, access_token: 'mock-at' }; } };
        }
        return origFetch(url);
      };
      const cbRes = mockRes();
      await authHandler({
        method: 'GET',
        query: { action: 'google_callback', code: 'valid_auth_code', state: parsedState.state },
        headers: { host: 'quantro-messenger.vercel.app', 'x-forwarded-proto': 'https', cookie: rawCookiePair, 'sec-fetch-site': 'cross-site' },
        socket: { remoteAddress: '10.26.0.4' },
      }, cbRes);
      assert.equal(cbRes.statusCode, 302);
      assert.equal(cbRes.headers.location, '/?auth=google_ok');
      const cookiesOut = Array.isArray(cbRes.headers['set-cookie']) ? cbRes.headers['set-cookie'].join('\n') : String(cbRes.headers['set-cookie'] || '');
      assert.ok(cookiesOut.includes('qrsa_sess='));
      assert.ok(cookiesOut.includes('SameSite=Strict'));
      assert.ok(cookiesOut.includes(`${OAUTH_STATE_COOKIE_NAME}=; Path=/api/auth; Max-Age=0`));

      // Direct helper sanity
      const authUrl = buildGoogleAuthorizationUrl({ clientId: 'cid', redirectUri: 'https://quantro-messenger.vercel.app/api/auth?action=google_callback', state: 'st', nonce: 'nc', codeChallenge: 'cc' });
      assert.ok(authUrl.includes('code_challenge=cc'));
      assert.ok(signOAuthStateToken({ state: 's', nonce: 'n', verifier: 'v' }).split('.').length === 3);
    } finally {
      globalThis.fetch = origFetch;
      if (prevCid === undefined) delete process.env.GOOGLE_CLIENT_ID; else process.env.GOOGLE_CLIENT_ID = prevCid;
      if (prevCsec === undefined) delete process.env.GOOGLE_CLIENT_SECRET; else process.env.GOOGLE_CLIENT_SECRET = prevCsec;
    }
  });

  it('4. SQL v26 enforces FORCE RLS + Google OAuth RPC + Single-Use OTP table & UI includes Google OAuth + Reset Phone SMS flow', () => {
    const sql = fs.readFileSync(path.join(ROOT, 'sql', 'v26_google_oauth_auth_hardening.sql'), 'utf8');
    assert.ok(sql.includes('FORCE ROW LEVEL SECURITY'));
    assert.ok(sql.includes('FUNCTION public.chat_login_google'));
    assert.ok(sql.includes('FUNCTION public.consume_otp_jti'));
    assert.equal(/USING\s*\(\s*true\s*\)/i.test(sql), false);
    assert.equal(/\bEXECUTE\s+['(]/i.test(sql), false);

    const html = fs.readFileSync(path.join(ROOT, 'index.html'), 'utf8');
    assert.ok(html.includes('id="google-oauth-btn"'));
    assert.ok(html.includes('data-action="google-oauth"'));
    assert.ok(html.includes('id="auth-email"'));
    assert.ok(html.includes('id="reset-email"'));
    assert.equal(html.includes('id="reset-phone"'), false, 'SMS reset phone input retired from UI');
    assert.equal(html.includes('id="otp-req-btn"'), false, 'SMS OTP button retired from registration UI');
    assert.ok(html.includes('id="reset-otp-btn"'));
    assert.ok(html.includes('id="reset-confirm-password"'));
    assert.ok(html.includes('autocomplete="one-time-code"'));
    assert.ok(sql.includes('FUNCTION public.reset_account_password_by_email'));
  });

  it('5. Free Email OTP (Brevo / Resend / Webhook): fails closed in prod, resets password once, and blocks replay', async () => {
    const prevVercel = process.env.VERCEL;
    const prevSecret = process.env.QUANTRO_SESSION_SECRET;
    const keys = ['RESEND_API_KEY', 'BREVO_API_KEY', 'BREVO_FROM_EMAIL', 'EMAIL_WEBHOOK_URL'];
    const saved = Object.fromEntries(keys.map((k) => [k, process.env[k]]));
    try {
      for (const k of keys) delete process.env[k];
      assert.deepEqual(getEmailProviderStatus(), { configured: false, provider: 'preview' });
      process.env.BREVO_API_KEY = 'xkeysib-test';
      process.env.BREVO_FROM_EMAIL = 'noreply@example.com';
      assert.deepEqual(getEmailProviderStatus(), { configured: true, provider: 'brevo' });
      process.env.RESEND_API_KEY = 're_test_123';
      assert.deepEqual(getEmailProviderStatus(), { configured: true, provider: 'resend' });

      // Production without email provider fails closed (503 EMAIL_NOT_CONFIGURED, zero previewCode)
      for (const k of keys) delete process.env[k];
      process.env.VERCEL = '1';
      process.env.QUANTRO_SESSION_SECRET = 'test-prod-secret-v26-email-32bytes!!';
      const uncfg = mockRes();
      await otpHandler({
        method: 'POST',
        headers: { origin: 'https://quantro-messenger.vercel.app' },
        socket: { remoteAddress: '10.26.0.9' },
        body: { action: 'request', channel: 'email', email: 'faruk@gmail.com', purpose: 'reset_password' },
      }, uncfg);
      assert.equal(uncfg.statusCode, 503);
      assert.equal(uncfg.body.code, 'EMAIL_NOT_CONFIGURED');
      assert.equal(uncfg.body.previewCode, undefined);

      // Local test: register with recovery_email -> reset password via single-use Email OTP -> replay blocked
      delete process.env.VERCEL;
      const phone = '+905351112244';
      const email = 'faruk.reset@gmail.com';
      const reg = mockRes();
      await authHandler({
        method: 'POST',
        headers: { origin: 'https://quantro-messenger.vercel.app', 'x-forwarded-proto': 'https' },
        socket: { remoteAddress: '10.26.0.10' },
        body: { action: 'register', display_name: 'Faruk Test', username: 'faruk_em26', phone, recovery_email: email, password: 'OldEmailPass26!' },
      }, reg);
      assert.equal(reg.statusCode, 200);
      assert.equal(reg.body.user.recovery_email, email);

      const emailCh = createEmailOtpChallenge(email, Date.now(), { purpose: 'reset_password', delivery: 'email' });
      const okCheck = verifyOtpChallenge({ email, code: emailCh.code, token: emailCh.token, expectedPurpose: 'reset_password' });
      assert.equal(okCheck.valid, true);
      assert.equal(okCheck.channel, 'email');

      const resetOk = mockRes();
      await authHandler({
        method: 'POST',
        headers: { origin: 'https://quantro-messenger.vercel.app', 'x-forwarded-proto': 'https' },
        socket: { remoteAddress: '10.26.0.10' },
        body: { action: 'reset_password', channel: 'email', email, otpCode: emailCh.code, otpToken: emailCh.token, new_password: 'NewEmailPass26!' },
      }, resetOk);
      assert.equal(resetOk.statusCode, 200);
      assert.equal(resetOk.body.reset, true);
      assert.equal(resetOk.body.channel, 'email');

      // Replay MUST fail
      const replay = mockRes();
      await authHandler({
        method: 'POST',
        headers: { origin: 'https://quantro-messenger.vercel.app', 'x-forwarded-proto': 'https' },
        socket: { remoteAddress: '10.26.0.10' },
        body: { action: 'reset_password', channel: 'email', email, otpCode: emailCh.code, otpToken: emailCh.token, new_password: 'HackPass99!' },
      }, replay);
      assert.equal(replay.statusCode, 401);
      assert.equal(replay.body.code, 'OTP_REPLAYED');
    } finally {
      if (prevVercel === undefined) delete process.env.VERCEL; else process.env.VERCEL = prevVercel;
      if (prevSecret === undefined) delete process.env.QUANTRO_SESSION_SECRET; else process.env.QUANTRO_SESSION_SECRET = prevSecret;
      for (const [k, v] of Object.entries(saved)) {
        if (v === undefined) delete process.env[k]; else process.env[k] = v;
      }
    }
  });

  it('6. Android In-App Partial Custom Tab (client=android_tab): redirects to quantro://oauth?handoff=..., redeems once, blocks replay', async () => {
    const prevCid = process.env.GOOGLE_CLIENT_ID;
    const prevCsec = process.env.GOOGLE_CLIENT_SECRET;
    const origFetch = globalThis.fetch;
    try {
      process.env.GOOGLE_CLIENT_ID = '1234567890-tab.apps.googleusercontent.com';
      process.env.GOOGLE_CLIENT_SECRET = 'GOCSPX-tab-secret-value';

      // Start OAuth with client=android_tab + login_hint from Android native Google Account Picker
      const startRes = mockRes();
      await authHandler({
        method: 'GET',
        query: { action: 'google_start', client: 'android_tab', login_hint: 'android.sheet@gmail.com' },
        headers: { host: 'quantro-messenger.vercel.app', 'x-forwarded-proto': 'https' },
        socket: { remoteAddress: '10.26.0.12' },
      }, startRes);
      assert.equal(startRes.statusCode, 302);
      const startLoc = new URL(startRes.headers.location);
      assert.equal(startLoc.searchParams.get('login_hint'), 'android.sheet@gmail.com');
      assert.equal(startLoc.searchParams.get('prompt'), null, 'login_hint skips redundant Google account chooser');
      assert.ok(startLoc.searchParams.get('state').startsWith('at.'), 'android_tab state carries at. prefix');
      const rawCookiePair = String(startRes.headers['set-cookie'] || '').split(';')[0];
      const encToken = decodeURIComponent(rawCookiePair.split('=')[1]);
      const parsedState = verifyOAuthStateToken(encToken);
      assert.equal(parsedState.client, 'android_tab');

      // Missing state cookie STILL routes back to quantro://oauth?error=... thanks to at. prefix
      const missingCookieRes = mockRes();
      await authHandler({
        method: 'GET',
        query: { action: 'google_callback', code: 'any_code', state: parsedState.state },
        headers: { host: 'quantro-messenger.vercel.app', 'x-forwarded-proto': 'https', 'sec-fetch-site': 'cross-site' },
        socket: { remoteAddress: '10.26.0.12' },
      }, missingCookieRes);
      assert.equal(missingCookieRes.statusCode, 302);
      assert.equal(missingCookieRes.headers.location, 'quantro://oauth?error=google_invalid_state');

      // Cancelled OAuth from in-app tab redirects back to quantro://oauth?error=google_cancelled
      const cancelRes = mockRes();
      await authHandler({
        method: 'GET',
        query: { action: 'google_callback', error: 'access_denied' },
        headers: { host: 'quantro-messenger.vercel.app', 'x-forwarded-proto': 'https', cookie: rawCookiePair, 'sec-fetch-site': 'cross-site' },
        socket: { remoteAddress: '10.26.0.12' },
      }, cancelRes);
      assert.equal(cancelRes.statusCode, 302);
      assert.equal(cancelRes.headers.location, 'quantro://oauth?error=google_cancelled');

      // Successful callback for a phone-linked Google account redirects straight to quantro://oauth?handoff=<encrypted-token>
      const linkedReg6 = mockRes();
      await authHandler({
        method: 'POST',
        headers: { origin: 'https://quantro-messenger.vercel.app', 'x-forwarded-proto': 'https' },
        socket: { remoteAddress: '10.26.0.12' },
        body: { action: 'register', display_name: 'Android Sheet User', username: 'android_tab6', phone: '+905310000006', recovery_email: 'android.sheet@gmail.com', password: 'StrongPassword6!' },
      }, linkedReg6);
      assert.equal(linkedReg6.statusCode, 200);

      const makeJwt = (payload) => `eyJhbGciOiJSUzI1NiJ9.${Buffer.from(JSON.stringify(payload)).toString('base64url')}.sig`;
      const nowSec = Math.floor(Date.now() / 1000);
      const validIdToken = makeJwt({
        iss: 'https://accounts.google.com',
        aud: process.env.GOOGLE_CLIENT_ID,
        sub: '99887766554433221100',
        email: 'android.sheet@gmail.com',
        email_verified: true,
        name: 'Android Sheet User',
        nonce: parsedState.nonce,
        exp: nowSec + 3600,
      });
      globalThis.fetch = async (url) => {
        if (String(url) === 'https://oauth2.googleapis.com/token') {
          return { ok: true, status: 200, async json() { return { id_token: validIdToken, access_token: 'mock-at' }; } };
        }
        return origFetch(url);
      };

      const cbRes = mockRes();
      await authHandler({
        method: 'GET',
        query: { action: 'google_callback', code: 'tab_auth_code', state: parsedState.state },
        headers: { host: 'quantro-messenger.vercel.app', 'x-forwarded-proto': 'https', cookie: rawCookiePair, 'sec-fetch-site': 'cross-site' },
        socket: { remoteAddress: '10.26.0.12' },
      }, cbRes);
      assert.equal(cbRes.statusCode, 302);
      assert.ok(String(cbRes.headers.location).startsWith('quantro://oauth?handoff='), 'android_tab must redirect to quantro://oauth?handoff=');

      const handoffToken = decodeURIComponent(String(cbRes.headers.location).split('handoff=')[1]);
      assert.ok(handoffToken.length > 30);

      // First redemption succeeds and issues 365-day HttpOnly session cookie with google_email
      const redeem1 = mockRes();
      await authHandler({
        method: 'POST',
        headers: { origin: 'https://quantro-messenger.vercel.app', 'x-forwarded-proto': 'https' },
        socket: { remoteAddress: '10.26.0.12' },
        body: { action: 'redeem_oauth_handoff', token: handoffToken },
      }, redeem1);
      assert.equal(redeem1.statusCode, 200);
      assert.equal(redeem1.body.authenticated, true);
      assert.equal(redeem1.body.user.google_email, 'android.sheet@gmail.com');
      assert.ok(String(redeem1.headers['set-cookie'] || '').includes('qrsa_sess='));

      // Replay of the exact same handoff token MUST be rejected (401)
      const redeem2 = mockRes();
      await authHandler({
        method: 'POST',
        headers: { origin: 'https://quantro-messenger.vercel.app', 'x-forwarded-proto': 'https' },
        socket: { remoteAddress: '10.26.0.12' },
        body: { action: 'redeem_oauth_handoff', token: handoffToken },
      }, redeem2);
      assert.equal(redeem2.statusCode, 401);

      // Regression guard: SQL v26 must NEVER call gen_random_bytes (breaks Supabase SET search_path = public)
      const sqlV26 = fs.readFileSync(path.join(ROOT, 'sql', 'v26_google_oauth_auth_hardening.sql'), 'utf8');
      assert.equal(sqlV26.includes('gen_random_bytes('), false, 'chat_login_google must use pg_catalog md5, not extensions.gen_random_bytes');

      // Quantro-branded in-app Google modal + Android Native AccountManager picker + Custom Tab contract
      const html = fs.readFileSync(path.join(ROOT, 'index.html'), 'utf8');
      assert.ok(html.includes('id="google-signin-sheet"'));
      assert.ok(html.includes('id="gs-accounts-list"'));

      const manifest = fs.readFileSync(path.join(ROOT, 'android', 'AndroidManifest.xml'), 'utf8');
      assert.ok(manifest.includes('android:scheme="quantro"'));
      assert.ok(manifest.includes('android:host="oauth"'));
      assert.ok(manifest.includes('android.support.customtabs.action.CustomTabsService'));
      assert.ok(manifest.includes('android:launchMode="singleTask"'));

      const mainAct = fs.readFileSync(path.join(ROOT, 'android', 'src', 'com', 'quantro', 'messenger', 'MainActivity.java'), 'utf8');
      assert.ok(mainAct.includes('public String getVisibleGoogleAccounts('));
      assert.ok(mainAct.includes('public void signInWithGoogleHint('));
      assert.ok(mainAct.includes('public void openNativeGooglePicker('));
      assert.ok(mainAct.includes('AccountManager.newChooseAccountIntent'));
      assert.ok(mainAct.includes('public void flushCookies('));
      assert.ok(mainAct.includes('public void openGoogleOAuthSheet('));
      assert.ok(mainAct.includes('INITIAL_ACTIVITY_HEIGHT_PX'));
      assert.ok(mainAct.includes('startActivityForResult(customTab, REQ_GOOGLE_OAUTH)'));
      assert.ok(mainAct.includes('public void startNativeGoogleSignIn('));
      assert.ok(mainAct.includes('TYPE_GOOGLE_ID_TOKEN_SIWG_CREDENTIAL'));
      assert.ok(mainAct.includes('BUNDLE_KEY_ID_TOKEN'));
    } finally {
      globalThis.fetch = origFetch;
      if (prevCid === undefined) delete process.env.GOOGLE_CLIENT_ID; else process.env.GOOGLE_CLIENT_ID = prevCid;
      if (prevCsec === undefined) delete process.env.GOOGLE_CLIENT_SECRET; else process.env.GOOGLE_CLIENT_SECRET = prevCsec;
    }
  });

  it('7. Zero-Chrome Native Android Credential Manager (RS256 JWKS): verifies genuine Google JWT, blocks forged/wrong-nonce/replayed tokens', async () => {
    const prevCid = process.env.GOOGLE_CLIENT_ID;
    const prevCsec = process.env.GOOGLE_CLIENT_SECRET;
    const origFetch = globalThis.fetch;
    try {
      process.env.GOOGLE_CLIENT_ID = '1234567890-native.apps.googleusercontent.com';
      process.env.GOOGLE_CLIENT_SECRET = 'GOCSPX-native-secret-value';

      const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
      const pubJwk = { ...publicKey.export({ format: 'jwk' }), kid: 'quantro-test-kid-1', alg: 'RS256', use: 'sig' };
      const signJwt = (payload, kid = 'quantro-test-kid-1') => {
        const hdr = Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'JWT', kid })).toString('base64url');
        const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
        const sig = signCrypto('RSA-SHA256', Buffer.from(`${hdr}.${body}`, 'ascii'), privateKey).toString('base64url');
        return `${hdr}.${body}.${sig}`;
      };

      globalThis.fetch = async (url) => {
        if (String(url) === 'https://www.googleapis.com/oauth2/v3/certs') {
          return {
            ok: true,
            status: 200,
            headers: { get: () => 'public, max-age=3600' },
            async json() { return { keys: [pubJwk] }; },
          };
        }
        return origFetch(url);
      };

      // Step 1: Request server-bound nonce + encrypted HttpOnly qrsa_oauth cookie
      const nonceRes = mockRes();
      await authHandler({
        method: 'POST',
        headers: { origin: 'https://quantro-messenger.vercel.app', 'x-forwarded-proto': 'https' },
        socket: { remoteAddress: '10.26.0.15' },
        body: { action: 'google_native_nonce' },
      }, nonceRes);
      assert.equal(nonceRes.statusCode, 200);
      assert.equal(nonceRes.body.clientId, process.env.GOOGLE_CLIENT_ID);
      assert.equal(nonceRes.body.nonceHash.length, 64);
      const rawCookiePair = String(nonceRes.headers['set-cookie'] || '').split(';')[0];

      const nowSec = Math.floor(Date.now() / 1000);
      const validJwt = signJwt({
        iss: 'https://accounts.google.com',
        aud: process.env.GOOGLE_CLIENT_ID,
        sub: '11223344556677889900',
        email: 'zerochrome@gmail.com',
        email_verified: true,
        name: 'Zero Chrome User',
        nonce: nonceRes.body.nonceHash,
        exp: nowSec + 3600,
      });

      // Tampered payload MUST fail RS256 verification
      const tamperedParts = validJwt.split('.');
      const forgedPayload = Buffer.from(JSON.stringify({
        iss: 'https://accounts.google.com',
        aud: process.env.GOOGLE_CLIENT_ID,
        sub: '99999999999999999999',
        email: 'attacker@gmail.com',
        email_verified: true,
        nonce: nonceRes.body.nonceHash,
        exp: nowSec + 3600,
      })).toString('base64url');
      const forgedJwt = `${tamperedParts[0]}.${forgedPayload}.${tamperedParts[2]}`;
      const forgedCheck = await verifyGoogleIdTokenCryptographically(forgedJwt, {
        expectedAud: process.env.GOOGLE_CLIENT_ID,
        expectedNonce: nonceRes.body.nonceHash,
      });
      assert.equal(forgedCheck.valid, false);
      assert.equal(forgedCheck.reason, 'invalid_signature');

      // Wrong nonce MUST be rejected (401)
      const wrongNonceJwt = signJwt({
        iss: 'https://accounts.google.com',
        aud: process.env.GOOGLE_CLIENT_ID,
        sub: '11223344556677889900',
        email: 'zerochrome@gmail.com',
        email_verified: true,
        nonce: 'wrong_nonce_value',
        exp: nowSec + 3600,
      });
      const wrongNonceRes = mockRes();
      await authHandler({
        method: 'POST',
        headers: { origin: 'https://quantro-messenger.vercel.app', 'x-forwarded-proto': 'https', cookie: rawCookiePair },
        socket: { remoteAddress: '10.26.0.15' },
        body: { action: 'google_native_login', id_token: wrongNonceJwt },
      }, wrongNonceRes);
      assert.equal(wrongNonceRes.statusCode, 401);

      // Genuine RS256 Google ID Token for a phone-linked account succeeds ONCE and issues 365-day HttpOnly session cookie
      const linkedReg7 = mockRes();
      await authHandler({
        method: 'POST',
        headers: { origin: 'https://quantro-messenger.vercel.app', 'x-forwarded-proto': 'https' },
        socket: { remoteAddress: '10.26.0.15' },
        body: { action: 'register', display_name: 'Zero Chrome User', username: 'zero_chrome7', phone: '+905310000007', recovery_email: 'zerochrome@gmail.com', password: 'StrongPassword7!' },
      }, linkedReg7);
      assert.equal(linkedReg7.statusCode, 200);

      const okRes = mockRes();
      await authHandler({
        method: 'POST',
        headers: { origin: 'https://quantro-messenger.vercel.app', 'x-forwarded-proto': 'https', cookie: rawCookiePair },
        socket: { remoteAddress: '10.26.0.15' },
        body: { action: 'google_native_login', id_token: validJwt },
      }, okRes);
      assert.equal(okRes.statusCode, 200);
      assert.equal(okRes.body.authenticated, true);
      assert.equal(okRes.body.user.google_email, 'zerochrome@gmail.com');
      const outCookies = Array.isArray(okRes.headers['set-cookie']) ? okRes.headers['set-cookie'].join('\n') : String(okRes.headers['set-cookie'] || '');
      assert.ok(outCookies.includes('qrsa_sess='));
      assert.ok(outCookies.includes('SameSite=Strict'));

      // Replaying the exact same signed Google ID Token MUST fail (401 GOOGLE_TOKEN_REPLAYED)
      const replayRes = mockRes();
      await authHandler({
        method: 'POST',
        headers: { origin: 'https://quantro-messenger.vercel.app', 'x-forwarded-proto': 'https', cookie: rawCookiePair },
        socket: { remoteAddress: '10.26.0.15' },
        body: { action: 'google_native_login', id_token: validJwt },
      }, replayRes);
      assert.equal(replayRes.statusCode, 401);
      assert.equal(replayRes.body.code, 'GOOGLE_TOKEN_REPLAYED');
    } finally {
      globalThis.fetch = origFetch;
      if (prevCid === undefined) delete process.env.GOOGLE_CLIENT_ID; else process.env.GOOGLE_CLIENT_ID = prevCid;
      if (prevCsec === undefined) delete process.env.GOOGLE_CLIENT_SECRET; else process.env.GOOGLE_CLIENT_SECRET = prevCsec;
    }
  });

  it('8. Google-verified Password Reset Grant ("Şifremi Unuttum") + Monochrome De-Slop Sheet Contract', async () => {
    const prevCid = process.env.GOOGLE_CLIENT_ID;
    const prevCsec = process.env.GOOGLE_CLIENT_SECRET;
    const origFetch = globalThis.fetch;
    try {
      process.env.GOOGLE_CLIENT_ID = '1234567890-reset.apps.googleusercontent.com';
      process.env.GOOGLE_CLIENT_SECRET = 'GOCSPX-reset-secret-value';

      // Register local account with recovery_email
      const phone = '+905368887766';
      const email = 'reset.google@gmail.com';
      const reg = mockRes();
      await authHandler({
        method: 'POST',
        headers: { origin: 'https://quantro-messenger.vercel.app', 'x-forwarded-proto': 'https' },
        socket: { remoteAddress: '10.26.0.18' },
        body: { action: 'register', display_name: 'Reset Test', username: 'reset_g26', phone, recovery_email: email, password: 'InitialPassword26!' },
      }, reg);
      assert.equal(reg.statusCode, 200);

      // Start Google OAuth in reset_password mode for android_tab
      const startRes = mockRes();
      await authHandler({
        method: 'GET',
        query: { action: 'google_start', client: 'android_tab', mode: 'reset_password' },
        headers: { host: 'quantro-messenger.vercel.app', 'x-forwarded-proto': 'https' },
        socket: { remoteAddress: '10.26.0.18' },
      }, startRes);
      assert.equal(startRes.statusCode, 302);
      const rawCookiePair = String(startRes.headers['set-cookie'] || '').split(';')[0];
      const parsedState = verifyOAuthStateToken(decodeURIComponent(rawCookiePair.split('=')[1]));
      assert.equal(parsedState.mode, 'reset_password');

      // Callback returns quantro://oauth?reset_grant=...&reset_email=... (NO login session cookie minted!)
      const makeJwt = (payload) => `eyJhbGciOiJSUzI1NiJ9.${Buffer.from(JSON.stringify(payload)).toString('base64url')}.sig`;
      const idToken = makeJwt({
        iss: 'https://accounts.google.com',
        aud: process.env.GOOGLE_CLIENT_ID,
        sub: '77665544332211009988',
        email,
        email_verified: true,
        name: 'Reset Test',
        nonce: parsedState.nonce,
        exp: Math.floor(Date.now() / 1000) + 3600,
      });
      globalThis.fetch = async (url) => {
        if (String(url) === 'https://oauth2.googleapis.com/token') {
          return { ok: true, status: 200, async json() { return { id_token: idToken }; } };
        }
        return origFetch(url);
      };
      const cbRes = mockRes();
      await authHandler({
        method: 'GET',
        query: { action: 'google_callback', code: 'reset_code', state: parsedState.state },
        headers: { host: 'quantro-messenger.vercel.app', 'x-forwarded-proto': 'https', cookie: rawCookiePair, 'sec-fetch-site': 'cross-site' },
        socket: { remoteAddress: '10.26.0.18' },
      }, cbRes);
      assert.equal(cbRes.statusCode, 302);
      assert.ok(String(cbRes.headers.location).startsWith('quantro://oauth?reset_grant='));
      const locUrl = new URL(String(cbRes.headers.location));
      const resetGrant = locUrl.searchParams.get('reset_grant');
      assert.ok(resetGrant && resetGrant.length > 30);

      // Reset password succeeds ONCE with Google resetGrant
      const r1 = mockRes();
      await authHandler({
        method: 'POST',
        headers: { origin: 'https://quantro-messenger.vercel.app', 'x-forwarded-proto': 'https' },
        socket: { remoteAddress: '10.26.0.18' },
        body: { action: 'reset_password', channel: 'google', resetGrant, new_password: 'UpdatedGooglePass26!' },
      }, r1);
      assert.equal(r1.statusCode, 200);
      assert.equal(r1.body.reset, true);
      assert.equal(r1.body.channel, 'google');

      // Replaying the same resetGrant MUST fail (401 RESET_GRANT_REPLAYED)
      const r2 = mockRes();
      await authHandler({
        method: 'POST',
        headers: { origin: 'https://quantro-messenger.vercel.app', 'x-forwarded-proto': 'https' },
        socket: { remoteAddress: '10.26.0.18' },
        body: { action: 'reset_password', channel: 'google', resetGrant, new_password: 'HijackPassword99!' },
      }, r2);
      assert.equal(r2.statusCode, 401);
      assert.equal(r2.body.code, 'RESET_GRANT_REPLAYED');

      // De-slop monochrome UI contract: zero rainbow avatars or radial glow on Google sheet
      const css = fs.readFileSync(path.join(ROOT, 'css', 'styles.css'), 'utf8');
      assert.equal(css.includes('.gs-av-0'), false, 'Rainbow avatar gradients removed');
      const html = fs.readFileSync(path.join(ROOT, 'index.html'), 'utf8');
      assert.ok(html.includes('id="reset-ch-google"'));
      assert.ok(html.includes('id="reset-google-verify-btn"'));
    } finally {
      globalThis.fetch = origFetch;
      if (prevCid === undefined) delete process.env.GOOGLE_CLIENT_ID; else process.env.GOOGLE_CLIENT_ID = prevCid;
      if (prevCsec === undefined) delete process.env.GOOGLE_CLIENT_SECRET; else process.env.GOOGLE_CLIENT_SECRET = prevCsec;
    }
  });

  it('9. v27 Unified Identity: Universal Target Resolver (@user / phone / email), Safe Phone<->Google Linking & Merge, Zero SMS UI', async () => {
    // Universal target validator accepts @username, plain username, TR phones, and emails; blocks XSS/SQLi
    assert.equal(validateUniversalTarget('@Faruk_38'), '@faruk_38');
    assert.equal(validateUniversalTarget('faruk_38'), '@faruk_38');
    assert.equal(validateUniversalTarget('0533 123 45 67'), '+905331234567');
    assert.equal(validateUniversalTarget('+905331234567'), '+905331234567');
    assert.equal(validateUniversalTarget('Faruk@Gmail.com'), 'faruk@gmail.com');
    assert.equal(validateUniversalTarget('<script>alert(1)</script>'), null);
    assert.equal(validateUniversalTarget("' OR 1=1 --"), null);

    // SQL v27 enforces parameterized PL/pgSQL, zero EXECUTE, zero USING(true), zero gen_random_bytes
    const sql27 = fs.readFileSync(path.join(ROOT, 'sql', 'v27_unified_identity_and_email_only.sql'), 'utf8');
    assert.ok(sql27.includes('FUNCTION public.resolve_chat_user_by_target'));
    assert.ok(sql27.includes('FUNCTION public.link_google_to_my_account'));
    assert.ok(sql27.includes('FUNCTION public.link_phone_to_my_account'));
    assert.ok(sql27.includes('FUNCTION public.merge_phone_account_into_me'));
    assert.equal(sql27.includes('gen_random_bytes('), false);
    assert.equal(/USING\s*\(\s*true\s*\)/i.test(sql27), false);
    assert.equal(/\bEXECUTE\s+['(]/i.test(sql27), false);

    // Local link_phone flow: requires password to merge duplicate phone account, merges cleanly when password matches
    const dupPhone = '+905371112233';
    const regDup = mockRes();
    await authHandler({
      method: 'POST',
      headers: { origin: 'https://quantro-messenger.vercel.app', 'x-forwarded-proto': 'https' },
      socket: { remoteAddress: '10.26.0.21' },
      body: { action: 'register', display_name: 'Old Phone', username: 'old_ph27', phone: dupPhone, password: 'MergeSecret27!' },
    }, regDup);
    assert.equal(regDup.statusCode, 200);

    // Login as a different account (Google-style) and attempt link_phone for dupPhone
    const otherReg = mockRes();
    await authHandler({
      method: 'POST',
      headers: { origin: 'https://quantro-messenger.vercel.app', 'x-forwarded-proto': 'https' },
      socket: { remoteAddress: '10.26.0.22' },
      body: { action: 'register', display_name: 'Main Acc', username: 'main_acc27', phone: '+905389998877', password: 'MainSecret27!' },
    }, otherReg);
    assert.equal(otherReg.statusCode, 200);
    const sessCookie = String(otherReg.headers['set-cookie'] || '').split(';')[0];

    // Without merge_password -> 409 PHONE_MERGE_PASSWORD_REQUIRED (prevents silent phone hijack)
    const needPw = mockRes();
    await authHandler({
      method: 'POST',
      headers: { origin: 'https://quantro-messenger.vercel.app', 'x-forwarded-proto': 'https', cookie: sessCookie },
      socket: { remoteAddress: '10.26.0.22' },
      body: { action: 'link_phone', phone: dupPhone },
    }, needPw);
    assert.equal(needPw.statusCode, 409);
    assert.equal(needPw.body.code, 'PHONE_MERGE_PASSWORD_REQUIRED');

    // Wrong merge_password -> 401
    const badPw = mockRes();
    await authHandler({
      method: 'POST',
      headers: { origin: 'https://quantro-messenger.vercel.app', 'x-forwarded-proto': 'https', cookie: sessCookie },
      socket: { remoteAddress: '10.26.0.22' },
      body: { action: 'link_phone', phone: dupPhone, merge_password: 'WrongPassword!' },
    }, badPw);
    assert.equal(badPw.statusCode, 401);

    // Correct merge_password -> 200 merged: true
    const okMerge = mockRes();
    await authHandler({
      method: 'POST',
      headers: { origin: 'https://quantro-messenger.vercel.app', 'x-forwarded-proto': 'https', cookie: sessCookie },
      socket: { remoteAddress: '10.26.0.22' },
      body: { action: 'link_phone', phone: dupPhone, merge_password: 'MergeSecret27!' },
    }, okMerge);
    assert.equal(okMerge.statusCode, 200);
    assert.equal(okMerge.body.linked, true);
    assert.equal(okMerge.body.merged, true);

    // Settings UI contains Linked Identities screen
    const wpJs = fs.readFileSync(path.join(ROOT, 'js', 'wp-settings.js'), 'utf8');
    assert.ok(wpJs.includes("route === 'account:linked_identities'"));
    assert.ok(wpJs.includes('data-wp-action="link-google-account"'));
    assert.ok(wpJs.includes('data-wp-action="link-phone-account"'));
  });

  it('10. Native Device Contacts Access & Save-to-PhoneBook (READ/WRITE_CONTACTS + ContactsContract + match_registered_phones + vCard)', () => {
    const manifest = fs.readFileSync(path.join(ROOT, 'android', 'AndroidManifest.xml'), 'utf8');
    assert.ok(manifest.includes('android.permission.READ_CONTACTS'));
    assert.ok(manifest.includes('android.permission.WRITE_CONTACTS'));

    const mainAct = fs.readFileSync(path.join(ROOT, 'android', 'src', 'com', 'quantro', 'messenger', 'MainActivity.java'), 'utf8');
    assert.ok(mainAct.includes('public void requestDeviceContacts('));
    assert.ok(mainAct.includes('public void saveContactToDevice('));
    assert.ok(mainAct.includes('ContactsContract.CommonDataKinds.Phone.CONTENT_URI'));
    assert.ok(mainAct.includes('ContentProviderOperation.newInsert'));

    const sql27 = fs.readFileSync(path.join(ROOT, 'sql', 'v27_unified_identity_and_email_only.sql'), 'utf8');
    assert.ok(sql27.includes('FUNCTION public.match_registered_phones'));

    const roomsApi = fs.readFileSync(path.join(ROOT, 'api', 'rooms.js'), 'utf8');
    assert.ok(roomsApi.includes("action === 'match_device_contacts'"));

    const html = fs.readFileSync(path.join(ROOT, 'index.html'), 'utf8');
    assert.ok(html.includes('id="nc-device-contacts-btn"'));
    assert.ok(html.includes('id="nc-device-search"'));

    const wpJs = fs.readFileSync(path.join(ROOT, 'js', 'wp-settings.js'), 'utf8');
    assert.ok(wpJs.includes('sync-device-contacts-wp'));
    assert.ok(wpJs.includes('id="contact-save-device"'));
    assert.ok(wpJs.includes('save-existing-to-device-wp'));
  });

  it('11. Strict Zero-Phoneless Google OAuth: new Google user NEVER gets a phoneless session — must bind phone or merge via password', async () => {
    const prevCid = process.env.GOOGLE_CLIENT_ID;
    const prevCsec = process.env.GOOGLE_CLIENT_SECRET;
    const origFetch = globalThis.fetch;
    try {
      process.env.GOOGLE_CLIENT_ID = '1234567890-zpl.apps.googleusercontent.com';
      process.env.GOOGLE_CLIENT_SECRET = 'GOCSPX-zpl-secret-value';

      const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
      const pubJwk = { ...publicKey.export({ format: 'jwk' }), kid: 'quantro-zpl-kid', alg: 'RS256', use: 'sig' };
      const signJwt = (payload) => {
        const hdr = Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'JWT', kid: 'quantro-zpl-kid' })).toString('base64url');
        const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
        const sig = signCrypto('RSA-SHA256', Buffer.from(`${hdr}.${body}`, 'ascii'), privateKey).toString('base64url');
        return `${hdr}.${body}.${sig}`;
      };

      const nowSec = Math.floor(Date.now() / 1000);
      let nextOAuthIdToken = '';
      globalThis.fetch = async (url) => {
        if (String(url) === 'https://www.googleapis.com/oauth2/v3/certs') {
          return { ok: true, status: 200, headers: { get: () => 'public, max-age=3600' }, async json() { return { keys: [pubJwk] }; } };
        }
        if (String(url) === 'https://oauth2.googleapis.com/token') {
          return { ok: true, status: 200, async json() { return { id_token: nextOAuthIdToken, access_token: 'mock-at' }; } };
        }
        return origFetch(url);
      };

      // A. Brand-new Google user on android_tab -> redirects to quantro://oauth?google_onboarding=... with ZERO qrsa_sess cookie!
      const startTab = mockRes();
      await authHandler({
        method: 'GET',
        query: { action: 'google_start', client: 'android_tab' },
        headers: { host: 'quantro-messenger.vercel.app', 'x-forwarded-proto': 'https' },
        socket: { remoteAddress: '10.26.0.31' },
      }, startTab);
      const tabCookie = String(startTab.headers['set-cookie'] || '').split(';')[0];
      const tabState = verifyOAuthStateToken(decodeURIComponent(tabCookie.split('=')[1]));
      nextOAuthIdToken = signJwt({
        iss: 'https://accounts.google.com',
        aud: process.env.GOOGLE_CLIENT_ID,
        sub: '44556677889900112233',
        email: 'brandnew.zpl@gmail.com',
        email_verified: true,
        name: 'Yeni Kullanıcı',
        nonce: tabState.nonce,
        exp: nowSec + 3600,
      });
      const cbTab = mockRes();
      await authHandler({
        method: 'GET',
        query: { action: 'google_callback', code: 'new_tab_code', state: tabState.state },
        headers: { host: 'quantro-messenger.vercel.app', 'x-forwarded-proto': 'https', cookie: tabCookie, 'sec-fetch-site': 'cross-site' },
        socket: { remoteAddress: '10.26.0.31' },
      }, cbTab);
      assert.equal(cbTab.statusCode, 302);
      assert.ok(String(cbTab.headers.location).startsWith('quantro://oauth?google_onboarding='), 'Unlinked android_tab user must route to google_onboarding');
      assert.equal(String(cbTab.headers['set-cookie'] || '').includes('qrsa_sess='), false, 'Must NEVER issue session cookie for phoneless Google user');

      // B. Native Android Credential Manager for unlinked Google user -> returns needs_phone: true + onboardingToken (NO session cookie!)
      const n1 = mockRes();
      await authHandler({
        method: 'POST',
        headers: { origin: 'https://quantro-messenger.vercel.app', 'x-forwarded-proto': 'https' },
        socket: { remoteAddress: '10.26.0.31' },
        body: { action: 'google_native_nonce' },
      }, n1);
      const n1Cookie = String(n1.headers['set-cookie'] || '').split(';')[0];
      const nativeJwtNew = signJwt({
        iss: 'https://accounts.google.com',
        aud: process.env.GOOGLE_CLIENT_ID,
        sub: '44556677889900112233',
        email: 'brandnew.zpl@gmail.com',
        email_verified: true,
        name: 'Yeni Kullanıcı',
        nonce: n1.body.nonceHash,
        exp: nowSec + 3600,
      });
      const loginNeedPhone = mockRes();
      await authHandler({
        method: 'POST',
        headers: { origin: 'https://quantro-messenger.vercel.app', 'x-forwarded-proto': 'https', cookie: n1Cookie },
        socket: { remoteAddress: '10.26.0.31' },
        body: { action: 'google_native_login', id_token: nativeJwtNew },
      }, loginNeedPhone);
      assert.equal(loginNeedPhone.statusCode, 200);
      assert.equal(loginNeedPhone.body.authenticated, false);
      assert.equal(loginNeedPhone.body.needs_phone, true);
      assert.ok(loginNeedPhone.body.onboardingToken);
      assert.equal(String(loginNeedPhone.headers['set-cookie'] || '').includes('qrsa_sess='), false);

      // C. Complete 1-step onboarding with a brand-new phone -> creates ONE unified phone+Google account & blocks replay
      const obDone = mockRes();
      await authHandler({
        method: 'POST',
        headers: { origin: 'https://quantro-messenger.vercel.app', 'x-forwarded-proto': 'https' },
        socket: { remoteAddress: '10.26.0.31' },
        body: {
          action: 'complete_google_onboarding',
          onboardingToken: loginNeedPhone.body.onboardingToken,
          phone: '+905391112233',
          display_name: 'Yeni Kullanıcı',
          username: 'yeni_zpl_user',
          password: 'UnifiedPass2026!',
        },
      }, obDone);
      assert.equal(obDone.statusCode, 200);
      assert.equal(obDone.body.authenticated, true);
      assert.equal(obDone.body.merged, false);
      assert.equal(obDone.body.user.identifier, '+905391112233');
      assert.equal(obDone.body.user.phone_number, '+905391112233');
      assert.equal(obDone.body.user.google_email, 'brandnew.zpl@gmail.com');
      assert.ok(String(obDone.headers['set-cookie'] || '').includes('qrsa_sess='));

      // Replay of the exact same onboardingToken MUST be rejected (401 ONBOARDING_REPLAYED)
      const obReplay = mockRes();
      await authHandler({
        method: 'POST',
        headers: { origin: 'https://quantro-messenger.vercel.app', 'x-forwarded-proto': 'https' },
        socket: { remoteAddress: '10.26.0.31' },
        body: {
          action: 'complete_google_onboarding',
          onboardingToken: loginNeedPhone.body.onboardingToken,
          phone: '+905399998877',
          display_name: 'Dup Try',
          username: 'dup_try_zpl',
          password: 'UnifiedPass2026!',
        },
      }, obReplay);
      assert.equal(obReplay.statusCode, 401);
      assert.equal(obReplay.body.code, 'ONBOARDING_REPLAYED');

      // D. Subsequent Google sign-in with the NOW-LINKED account logs straight in (zero onboarding prompt!)
      const n2 = mockRes();
      await authHandler({
        method: 'POST',
        headers: { origin: 'https://quantro-messenger.vercel.app', 'x-forwarded-proto': 'https' },
        socket: { remoteAddress: '10.26.0.31' },
        body: { action: 'google_native_nonce' },
      }, n2);
      const n2Cookie = String(n2.headers['set-cookie'] || '').split(';')[0];
      const nativeJwtReturning = signJwt({
        iss: 'https://accounts.google.com',
        aud: process.env.GOOGLE_CLIENT_ID,
        sub: '44556677889900112233',
        email: 'brandnew.zpl@gmail.com',
        email_verified: true,
        name: 'Yeni Kullanıcı',
        nonce: n2.body.nonceHash,
        exp: nowSec + 3600,
      });
      const returningRes = mockRes();
      await authHandler({
        method: 'POST',
        headers: { origin: 'https://quantro-messenger.vercel.app', 'x-forwarded-proto': 'https', cookie: n2Cookie },
        socket: { remoteAddress: '10.26.0.31' },
        body: { action: 'google_native_login', id_token: nativeJwtReturning },
      }, returningRes);
      assert.equal(returningRes.statusCode, 200);
      assert.equal(returningRes.body.authenticated, true);
      assert.equal(returningRes.body.user.identifier, '+905391112233');

      // E. Strict 1:1 rule: another Google account trying to bind to +905391112233 (which ALREADY has a Google account) MUST be BLOCKED with 409 PHONE_ALREADY_HAS_GOOGLE!
      const n3 = mockRes();
      await authHandler({
        method: 'POST',
        headers: { origin: 'https://quantro-messenger.vercel.app', 'x-forwarded-proto': 'https' },
        socket: { remoteAddress: '10.26.0.32' },
        body: { action: 'google_native_nonce' },
      }, n3);
      const n3Cookie = String(n3.headers['set-cookie'] || '').split(';')[0];
      const nativeJwtSecond = signJwt({
        iss: 'https://accounts.google.com',
        aud: process.env.GOOGLE_CLIENT_ID,
        sub: '55667788990011223344',
        email: 'second.gmail@gmail.com',
        email_verified: true,
        name: 'İkinci Gmail',
        nonce: n3.body.nonceHash,
        exp: nowSec + 3600,
      });
      const needPhone2 = mockRes();
      await authHandler({
        method: 'POST',
        headers: { origin: 'https://quantro-messenger.vercel.app', 'x-forwarded-proto': 'https', cookie: n3Cookie },
        socket: { remoteAddress: '10.26.0.32' },
        body: { action: 'google_native_login', id_token: nativeJwtSecond },
      }, needPhone2);
      assert.equal(needPhone2.body.needs_phone, true);

      const blockedSecondGmail = mockRes();
      await authHandler({
        method: 'POST',
        headers: { origin: 'https://quantro-messenger.vercel.app', 'x-forwarded-proto': 'https' },
        socket: { remoteAddress: '10.26.0.32' },
        body: {
          action: 'complete_google_onboarding',
          onboardingToken: needPhone2.body.onboardingToken,
          phone: '+905391112233',
          merge_password: 'UnifiedPass2026!',
        },
      }, blockedSecondGmail);
      assert.equal(blockedSecondGmail.statusCode, 409);
      assert.equal(blockedSecondGmail.body.code, 'PHONE_ALREADY_HAS_GOOGLE');

      // F. An existing PHONE-ONLY account (no Google bound yet) CAN link ONE Gmail after proving its scrypt password!
      const phoneOnly = '+905392223344';
      const regPhoneOnly = mockRes();
      await authHandler({
        method: 'POST',
        headers: { origin: 'https://quantro-messenger.vercel.app', 'x-forwarded-proto': 'https' },
        socket: { remoteAddress: '10.26.0.33' },
        body: { action: 'register', display_name: 'Sadece Telefon', username: 'phone_only_33', phone: phoneOnly, password: 'PhoneOnlyPass26!' },
      }, regPhoneOnly);
      assert.equal(regPhoneOnly.statusCode, 200);

      // Without merge_password -> 409 PHONE_EXISTS_VERIFY_PASSWORD (token NOT burned)
      const askMergePw = mockRes();
      await authHandler({
        method: 'POST',
        headers: { origin: 'https://quantro-messenger.vercel.app', 'x-forwarded-proto': 'https' },
        socket: { remoteAddress: '10.26.0.32' },
        body: {
          action: 'complete_google_onboarding',
          onboardingToken: needPhone2.body.onboardingToken,
          phone: phoneOnly,
        },
      }, askMergePw);
      assert.equal(askMergePw.statusCode, 409);
      assert.equal(askMergePw.body.code, 'PHONE_EXISTS_VERIFY_PASSWORD');

      // Wrong merge_password -> 401
      const wrongMergePw = mockRes();
      await authHandler({
        method: 'POST',
        headers: { origin: 'https://quantro-messenger.vercel.app', 'x-forwarded-proto': 'https' },
        socket: { remoteAddress: '10.26.0.32' },
        body: {
          action: 'complete_google_onboarding',
          onboardingToken: needPhone2.body.onboardingToken,
          phone: phoneOnly,
          merge_password: 'WrongPassword!',
        },
      }, wrongMergePw);
      assert.equal(wrongMergePw.statusCode, 401);

      // Correct merge_password -> 200 merged: true (binds second.gmail@gmail.com <-> +905392223344 1:1)
      const okMerge2 = mockRes();
      await authHandler({
        method: 'POST',
        headers: { origin: 'https://quantro-messenger.vercel.app', 'x-forwarded-proto': 'https' },
        socket: { remoteAddress: '10.26.0.32' },
        body: {
          action: 'complete_google_onboarding',
          onboardingToken: needPhone2.body.onboardingToken,
          phone: phoneOnly,
          merge_password: 'PhoneOnlyPass26!',
        },
      }, okMerge2);
      assert.equal(okMerge2.statusCode, 200);
      assert.equal(okMerge2.body.authenticated, true);
      assert.equal(okMerge2.body.merged, true);
      assert.equal(okMerge2.body.user.identifier, phoneOnly);

      // Static contract checks across SQL, HTML, and Android
      const sql27 = fs.readFileSync(path.join(ROOT, 'sql', 'v27_unified_identity_and_email_only.sql'), 'utf8');
      assert.ok(sql27.includes('FUNCTION public.find_google_linked_account'));
      assert.ok(sql27.includes('FUNCTION public.complete_google_registration_with_phone'));
      assert.ok(sql27.includes('FUNCTION public.link_google_to_verified_phone_account'));

      const html = fs.readFileSync(path.join(ROOT, 'index.html'), 'utf8');
      assert.ok(html.includes('id="google-onboarding-pane"'));
      assert.ok(html.includes('id="gob-phone"'));
      assert.ok(html.includes('id="gob-merge-password"'));

      const mainAct = fs.readFileSync(path.join(ROOT, 'android', 'src', 'com', 'quantro', 'messenger', 'MainActivity.java'), 'utf8');
      assert.ok(mainAct.includes('getQueryParameter("google_onboarding")'));
    } finally {
      globalThis.fetch = origFetch;
      if (prevCid === undefined) delete process.env.GOOGLE_CLIENT_ID; else process.env.GOOGLE_CLIENT_ID = prevCid;
      if (prevCsec === undefined) delete process.env.GOOGLE_CLIENT_SECRET; else process.env.GOOGLE_CLIENT_SECRET = prevCsec;
    }
  });

  it('12. Strict 1:1 Phone<->Gmail Bijection & Settings "Gmail Değiştir" (Password Proof + Old Gmail Detached + Hijack Blocked)', async () => {
    const prevCid = process.env.GOOGLE_CLIENT_ID;
    const prevCsec = process.env.GOOGLE_CLIENT_SECRET;
    const origFetch = globalThis.fetch;
    try {
      process.env.GOOGLE_CLIENT_ID = '1234567890-chg.apps.googleusercontent.com';
      process.env.GOOGLE_CLIENT_SECRET = 'GOCSPX-chg-secret-value';

      const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
      const pubJwk = { ...publicKey.export({ format: 'jwk' }), kid: 'quantro-chg-kid', alg: 'RS256', use: 'sig' };
      const signJwt = (payload) => {
        const hdr = Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'JWT', kid: 'quantro-chg-kid' })).toString('base64url');
        const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
        const sig = signCrypto('RSA-SHA256', Buffer.from(`${hdr}.${body}`, 'ascii'), privateKey).toString('base64url');
        return `${hdr}.${body}.${sig}`;
      };

      const nowSec = Math.floor(Date.now() / 1000);
      let nextOAuthIdToken = '';
      globalThis.fetch = async (url) => {
        if (String(url) === 'https://www.googleapis.com/oauth2/v3/certs') {
          return { ok: true, status: 200, headers: { get: () => 'public, max-age=3600' }, async json() { return { keys: [pubJwk] }; } };
        }
        if (String(url) === 'https://oauth2.googleapis.com/token') {
          return { ok: true, status: 200, async json() { return { id_token: nextOAuthIdToken, access_token: 'mock-at' }; } };
        }
        return origFetch(url);
      };

      // Log into Phone A (+905391112233, currently bound to brandnew.zpl@gmail.com, password: UnifiedPass2026!)
      const loginA = mockRes();
      await authHandler({
        method: 'POST',
        headers: { origin: 'https://quantro-messenger.vercel.app', 'x-forwarded-proto': 'https' },
        socket: { remoteAddress: '10.26.0.41' },
        body: { action: 'login_phone', identifier: '+905391112233', password: 'UnifiedPass2026!' },
      }, loginA);
      assert.equal(loginA.statusCode, 200);
      const sessCookieA = String(loginA.headers['set-cookie'] || '').split(';')[0];

      // 1. authorize_google_change with WRONG password MUST fail (401)
      const badAuth = mockRes();
      await authHandler({
        method: 'POST',
        headers: { origin: 'https://quantro-messenger.vercel.app', 'x-forwarded-proto': 'https', cookie: sessCookieA },
        socket: { remoteAddress: '10.26.0.41' },
        body: { action: 'authorize_google_change', current_password: 'WrongPassword!' },
      }, badAuth);
      assert.equal(badAuth.statusCode, 401);

      // 2. authorize_google_change with RIGHT password mints encrypted changeGrant + qrsa_gchg cookie
      const okAuth = mockRes();
      await authHandler({
        method: 'POST',
        headers: { origin: 'https://quantro-messenger.vercel.app', 'x-forwarded-proto': 'https', cookie: sessCookieA },
        socket: { remoteAddress: '10.26.0.41' },
        body: { action: 'authorize_google_change', current_password: 'UnifiedPass2026!' },
      }, okAuth);
      assert.equal(okAuth.statusCode, 200);
      assert.ok(okAuth.body.changeGrant);
      const gchgCookie = String(okAuth.headers['set-cookie'] || '').split(';')[0];
      assert.ok(gchgCookie.startsWith('qrsa_gchg='));

      // Helper to issue native nonce cookie
      const getNonce = async (ip = '10.26.0.41') => {
        const nr = mockRes();
        await authHandler({
          method: 'POST',
          headers: { origin: 'https://quantro-messenger.vercel.app', 'x-forwarded-proto': 'https' },
          socket: { remoteAddress: ip },
          body: { action: 'google_native_nonce' },
        }, nr);
        return { hash: nr.body.nonceHash, cookie: String(nr.headers['set-cookie'] || '').split(';')[0] };
      };

      // 3. Picking the EXACT SAME Gmail already bound to Phone A -> 400 SAME_GOOGLE_ACCOUNT
      const ncSame = await getNonce();
      const sameJwt = signJwt({
        iss: 'https://accounts.google.com', aud: process.env.GOOGLE_CLIENT_ID,
        sub: '44556677889900112233', email: 'brandnew.zpl@gmail.com', email_verified: true,
        name: 'Yeni Kullanıcı', nonce: ncSame.hash, exp: nowSec + 3600,
      });
      const sameRes = mockRes();
      await authHandler({
        method: 'POST',
        headers: { origin: 'https://quantro-messenger.vercel.app', 'x-forwarded-proto': 'https', cookie: `${sessCookieA}; ${ncSame.cookie}` },
        socket: { remoteAddress: '10.26.0.41' },
        body: { action: 'google_native_change', id_token: sameJwt, changeGrant: okAuth.body.changeGrant },
      }, sameRes);
      assert.equal(sameRes.statusCode, 400);
      assert.equal(sameRes.body.code, 'SAME_GOOGLE_ACCOUNT');

      // 4. Picking a Gmail ALREADY bound to Phone B (+905392223344 -> second.gmail@gmail.com) -> 409 GOOGLE_ALREADY_BOUND_OTHER_ACCOUNT
      const ncOther = await getNonce();
      const otherBoundJwt = signJwt({
        iss: 'https://accounts.google.com', aud: process.env.GOOGLE_CLIENT_ID,
        sub: '55667788990011223344', email: 'second.gmail@gmail.com', email_verified: true,
        name: 'İkinci Gmail', nonce: ncOther.hash, exp: nowSec + 3600,
      });
      const otherBoundRes = mockRes();
      await authHandler({
        method: 'POST',
        headers: { origin: 'https://quantro-messenger.vercel.app', 'x-forwarded-proto': 'https', cookie: `${sessCookieA}; ${ncOther.cookie}` },
        socket: { remoteAddress: '10.26.0.41' },
        body: { action: 'google_native_change', id_token: otherBoundJwt, changeGrant: okAuth.body.changeGrant },
      }, otherBoundRes);
      assert.equal(otherBoundRes.statusCode, 409);
      assert.equal(otherBoundRes.body.code, 'GOOGLE_ALREADY_BOUND_OTHER_ACCOUNT');

      // 5. Picking a brand-new unused Gmail (switched.new@gmail.com) -> 200 changed: true + rotated session cookie!
      const ncNew = await getNonce();
      const newGmailJwt = signJwt({
        iss: 'https://accounts.google.com', aud: process.env.GOOGLE_CLIENT_ID,
        sub: '66778899001122334455', email: 'switched.new@gmail.com', email_verified: true,
        name: 'Yeni Gmail', nonce: ncNew.hash, exp: nowSec + 3600,
      });
      const swapRes = mockRes();
      await authHandler({
        method: 'POST',
        headers: { origin: 'https://quantro-messenger.vercel.app', 'x-forwarded-proto': 'https', cookie: `${sessCookieA}; ${ncNew.cookie}` },
        socket: { remoteAddress: '10.26.0.41' },
        body: { action: 'google_native_change', id_token: newGmailJwt, changeGrant: okAuth.body.changeGrant },
      }, swapRes);
      assert.equal(swapRes.statusCode, 200);
      assert.equal(swapRes.body.changed, true);
      assert.equal(swapRes.body.email, 'switched.new@gmail.com');
      const rotatedSessCookie = (Array.isArray(swapRes.headers['set-cookie']) ? swapRes.headers['set-cookie'][0] : String(swapRes.headers['set-cookie'] || '')).split(';')[0];
      assert.ok(rotatedSessCookie.startsWith('qrsa_sess='));

      // 6. Replaying the exact same changeGrant MUST fail (401 GOOGLE_CHANGE_REPLAYED)
      const ncRep = await getNonce();
      const thirdJwt = signJwt({
        iss: 'https://accounts.google.com', aud: process.env.GOOGLE_CLIENT_ID,
        sub: '77889900112233445566', email: 'third.unused@gmail.com', email_verified: true,
        name: 'Üçüncü', nonce: ncRep.hash, exp: nowSec + 3600,
      });
      const repRes = mockRes();
      await authHandler({
        method: 'POST',
        headers: { origin: 'https://quantro-messenger.vercel.app', 'x-forwarded-proto': 'https', cookie: `${rotatedSessCookie}; ${ncRep.cookie}` },
        socket: { remoteAddress: '10.26.0.41' },
        body: { action: 'google_native_change', id_token: thirdJwt, changeGrant: okAuth.body.changeGrant },
      }, repRes);
      assert.equal(repRes.statusCode, 401);
      assert.equal(repRes.body.code, 'GOOGLE_CHANGE_REPLAYED');

      // 7. OLD detached Gmail (brandnew.zpl@gmail.com) can NO LONGER log into Phone A!
      const ncOld = await getNonce();
      const oldJwtLogin = signJwt({
        iss: 'https://accounts.google.com', aud: process.env.GOOGLE_CLIENT_ID,
        sub: '44556677889900112233', email: 'brandnew.zpl@gmail.com', email_verified: true,
        name: 'Eski Gmail', nonce: ncOld.hash, exp: nowSec + 3600,
      });
      const oldLoginRes = mockRes();
      await authHandler({
        method: 'POST',
        headers: { origin: 'https://quantro-messenger.vercel.app', 'x-forwarded-proto': 'https', cookie: ncOld.cookie },
        socket: { remoteAddress: '10.26.0.41' },
        body: { action: 'google_native_login', id_token: oldJwtLogin },
      }, oldLoginRes);
      assert.equal(oldLoginRes.statusCode, 200);
      assert.equal(oldLoginRes.body.authenticated, false, 'Old detached Gmail must NOT authenticate into Phone A');
      assert.equal(oldLoginRes.body.needs_phone, true);

      // 8. NEW bound Gmail (switched.new@gmail.com) logs straight into Phone A in 1 tap!
      const ncGood = await getNonce();
      const newLoginJwt = signJwt({
        iss: 'https://accounts.google.com', aud: process.env.GOOGLE_CLIENT_ID,
        sub: '66778899001122334455', email: 'switched.new@gmail.com', email_verified: true,
        name: 'Yeni Gmail', nonce: ncGood.hash, exp: nowSec + 3600,
      });
      const newLoginRes = mockRes();
      await authHandler({
        method: 'POST',
        headers: { origin: 'https://quantro-messenger.vercel.app', 'x-forwarded-proto': 'https', cookie: ncGood.cookie },
        socket: { remoteAddress: '10.26.0.41' },
        body: { action: 'google_native_login', id_token: newLoginJwt },
      }, newLoginRes);
      assert.equal(newLoginRes.statusCode, 200);
      assert.equal(newLoginRes.body.authenticated, true);
      assert.equal(newLoginRes.body.user.identifier, '+905391112233');

      // 9. OAuth mode=change_google without grant fails closed; WITH valid grant works cleanly over android_tab
      const noGrantStart = mockRes();
      await authHandler({
        method: 'GET',
        query: { action: 'google_start', client: 'android_tab', mode: 'change_google' },
        headers: { host: 'quantro-messenger.vercel.app', 'x-forwarded-proto': 'https' },
        socket: { remoteAddress: '10.26.0.42' },
      }, noGrantStart);
      assert.equal(noGrantStart.statusCode, 302);
      assert.equal(noGrantStart.headers.location, 'quantro://oauth?error=google_change_auth_required');

      const authAgain = mockRes();
      await authHandler({
        method: 'POST',
        headers: { origin: 'https://quantro-messenger.vercel.app', 'x-forwarded-proto': 'https', cookie: rotatedSessCookie },
        socket: { remoteAddress: '10.26.0.42' },
        body: { action: 'authorize_google_change', current_password: 'UnifiedPass2026!' },
      }, authAgain);
      assert.equal(authAgain.statusCode, 200);

      const tabStart = mockRes();
      await authHandler({
        method: 'GET',
        query: { action: 'google_start', client: 'android_tab', mode: 'change_google', grant: authAgain.body.changeGrant },
        headers: { host: 'quantro-messenger.vercel.app', 'x-forwarded-proto': 'https' },
        socket: { remoteAddress: '10.26.0.42' },
      }, tabStart);
      assert.equal(tabStart.statusCode, 302);
      const tabCookie = String(tabStart.headers['set-cookie'] || '').split(';')[0];
      const tabState = verifyOAuthStateToken(decodeURIComponent(tabCookie.split('=')[1]));
      assert.equal(tabState.mode, 'change_google');

      nextOAuthIdToken = signJwt({
        iss: 'https://accounts.google.com', aud: process.env.GOOGLE_CLIENT_ID,
        sub: '88990011223344556677', email: 'final.tab.gmail@gmail.com', email_verified: true,
        name: 'Final Tab Gmail', nonce: tabState.nonce, exp: nowSec + 3600,
      });
      const tabCb = mockRes();
      await authHandler({
        method: 'GET',
        query: { action: 'google_callback', code: 'chg_tab_code', state: tabState.state },
        headers: { host: 'quantro-messenger.vercel.app', 'x-forwarded-proto': 'https', cookie: tabCookie, 'sec-fetch-site': 'cross-site' },
        socket: { remoteAddress: '10.26.0.42' },
      }, tabCb);
      assert.equal(tabCb.statusCode, 302);
      assert.ok(String(tabCb.headers.location).includes('quantro://oauth?handoff='));
      assert.ok(String(tabCb.headers.location).includes('linked=google_changed'));

      // 10. Static SQL, Settings UI & Android bridge contract checks
      const sql27 = fs.readFileSync(path.join(ROOT, 'sql', 'v27_unified_identity_and_email_only.sql'), 'utf8');
      assert.ok(sql27.includes('FUNCTION public.replace_my_google_account'));
      assert.ok(sql27.includes('phone_already_has_google'));
      assert.ok(sql27.includes('google_already_in_use'));
      assert.ok(sql27.includes('same_google_account'));

      const wpJs = fs.readFileSync(path.join(ROOT, 'js', 'wp-settings.js'), 'utf8');
      assert.ok(wpJs.includes("route === 'account:change_gmail'"));
      assert.ok(wpJs.includes('data-wp-action="start-change-google-email"'));
      assert.ok(wpJs.includes('id="wp-change-gmail-pw"'));

      const mainAct = fs.readFileSync(path.join(ROOT, 'android', 'src', 'com', 'quantro', 'messenger', 'MainActivity.java'), 'utf8');
      assert.ok(mainAct.includes('public void startNativeGoogleChange('));
    } finally {
      globalThis.fetch = origFetch;
      if (prevCid === undefined) delete process.env.GOOGLE_CLIENT_ID; else process.env.GOOGLE_CLIENT_ID = prevCid;
      if (prevCsec === undefined) delete process.env.GOOGLE_CLIENT_SECRET; else process.env.GOOGLE_CLIENT_SECRET = prevCsec;
    }
  });
});
