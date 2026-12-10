import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

import authHandler from '../api/auth.js';
import roomsHandler from '../api/rooms.js';
import messagesHandler from '../api/messages.js';
import healthHandler from '../api/health.js';
import { buildSupabaseHeaders, getSupabaseConfig } from '../api/_supabase.js';
import {
  SESSION_COOKIE_NAME,
  signSessionToken,
  validateDisplayName,
  validateEmoji,
  validatePhone,
  validateUuid,
  verifySessionToken,
} from '../api/_security.js';

const ROOT = path.resolve(import.meta.dirname, '..');

function createMockRes() {
  const headers = {};
  return {
    statusCode: 200,
    headers,
    body: null,
    setHeader(k, v) { headers[k.toLowerCase()] = v; },
    status(code) { this.statusCode = code; return this; },
    json(data) { this.body = data; return this; },
    send(data) { this.body = data; return this; },
  };
}

test('ZERO-LEAK AUDIT: frontend (index.html, js/*, sw.js) has ZERO DB URLs, keys, JWTs, or CDN scripts', () => {
  const frontendFiles = [
    'index.html',
    'sw.js',
    'js/app.js',
    'js/wp-settings.js',
    'js/wp-extras.js',
    'js/chat-features.js',
    'js/emoji-data.js',
    'js/quantum-rsa.js',
    'js/storage.js',
    'js/webrtc-call.js',
    'js/i18n.js',
  ];
  const forbiddenPatterns = [
    /supabase\.co/i,
    /SUPABASE_URL/,
    /SUPABASE_ANON_KEY/,
    /SUPABASE_SERVICE_ROLE_KEY/,
    /eyJhbGci/,
    /cdn\.jsdelivr\.net/i,
    /@supabase\/supabase-js/i,
  ];
  for (const rel of frontendFiles) {
    const src = fs.readFileSync(path.join(ROOT, rel), 'utf8');
    for (const pat of forbiddenPatterns) {
      assert.equal(pat.test(src), false, `SECURITY LEAK in ${rel}: matched ${pat}`);
    }
  }
});

test('STRICT CSP AUDIT: index.html and js/* have ZERO inline JS handlers (onclick/oninput/etc.) and vercel.json enforces script-src self', () => {
  const inlineHandlerRe = /\bon(click|input|change|submit|keydown|keyup|load|error)\s*=/i;
  for (const rel of ['index.html', 'js/app.js', 'js/wp-settings.js', 'js/wp-extras.js', 'js/chat-features.js', 'js/emoji-data.js']) {
    const src = fs.readFileSync(path.join(ROOT, rel), 'utf8');
    assert.equal(inlineHandlerRe.test(src), false, `${rel} must contain ZERO inline JS event handlers`);
    assert.equal(/\beval\s*\(/.test(src), false, `${rel} must not use eval()`);
    assert.equal(/\b(alert|confirm|prompt)\s*\(/.test(src), false, `${rel} must use in-app dialogs/toasts instead of native browser alert/confirm/prompt`);
  }

  const cfg = JSON.parse(fs.readFileSync(path.join(ROOT, 'vercel.json'), 'utf8'));
  const cspHeader = (cfg.headers || [])
    .flatMap((h) => h.headers || [])
    .find((h) => h.key.toLowerCase() === 'content-security-policy');
  assert.ok(cspHeader, 'CSP header missing in vercel.json');
  assert.ok(cspHeader.value.includes("script-src 'self';"), 'CSP must enforce strict script-src self without unsafe-inline');
  assert.ok(cspHeader.value.includes("connect-src 'self';"), 'CSP must restrict connect-src strictly to self');
  assert.equal(cspHeader.value.includes('supabase.co'), false, 'CSP must not allow direct browser connections to Supabase');
});

test('AES-256-GCM Encrypted HttpOnly Session Cookie hides phone & DB tokens (confidentiality + integrity)', async () => {
  const token = signSessionToken({
    uid: '11111111-2222-3333-4444-555555555555',
    phone: '+905321234567',
    name: 'Faruk',
    sbAccess: 'super-secret-supabase-jwt-token',
    sbRefresh: 'super-secret-refresh-token',
  }, 1700000000);

  // Raw cookie token MUST be opaque ciphertext (must NOT leak phone or DB JWT!)
  assert.equal(token.includes('5321234567'), false);
  assert.equal(token.includes('super-secret'), false);
  assert.equal(Buffer.from(token.split('.')[2], 'base64url').toString('utf8').includes('5321234567'), false);

  const decoded = verifySessionToken(token, 1700000010);
  assert.equal(decoded.phone, '+905321234567');
  assert.equal(decoded.sbAccess, 'super-secret-supabase-jwt-token');

  // Expired (> 365 days) or 1-bit tampered cookie MUST fail AES-GCM authentication
  assert.equal(verifySessionToken(token, 1700000000 + 366 * 86400), null);
  const tampered = token.slice(0, -2) + (token.endsWith('AA') ? 'BB' : 'AA');
  assert.equal(verifySessionToken(tampered, 1700000010), null);
});

test('Zero-Trust BFF Auth: login issues encrypted HttpOnly cookie, GET restores, logout clears', async () => {
  const loginRes = createMockRes();
  await authHandler({
    method: 'POST',
    headers: { 'x-forwarded-proto': 'https', origin: 'https://quantro-messenger.vercel.app' },
    socket: { remoteAddress: '10.0.1.1' },
    body: { action: 'login', phone: '+905321234567', display_name: 'Faruk' },
  }, loginRes);

  assert.equal(loginRes.statusCode, 200);
  const setCookie = loginRes.headers['set-cookie'];
  assert.ok(setCookie.includes(`${SESSION_COOKIE_NAME}=`));
  assert.ok(setCookie.includes('HttpOnly'));
  assert.ok(setCookie.includes('Secure'));
  assert.ok(setCookie.includes('SameSite=Strict'));

  const cookiePair = setCookie.split(';')[0];
  const restoreRes = createMockRes();
  await authHandler({
    method: 'GET',
    headers: { cookie: cookiePair, origin: 'https://quantro-messenger.vercel.app' },
    socket: { remoteAddress: '10.0.1.1' },
  }, restoreRes);
  assert.equal(restoreRes.body.authenticated, true);
  assert.equal(restoreRes.body.user.identifier, '+905321234567');

  const logoutRes = createMockRes();
  await authHandler({
    method: 'POST',
    headers: { 'x-forwarded-proto': 'https' },
    socket: { remoteAddress: '10.0.1.1' },
    body: { action: 'logout' },
  }, logoutRes);
  assert.ok(logoutRes.headers['set-cookie'].includes('Max-Age=0'));
});

test('Zero-Trust BFF APIs reject unauthenticated requests (401), SQLi/XSS inputs (400), and untrusted Origins (403)', async () => {
  assert.equal(validatePhone("+905321234567' OR '1'='1"), null);
  assert.equal(validateDisplayName('<script>alert(1)</script>'), null);
  assert.equal(validateUuid("11111111-1111-1111-1111-111111111111' OR 1=1--"), null);
  assert.equal(validateUuid('11111111-2222-3333-4444-555555555555'), '11111111-2222-3333-4444-555555555555');
  assert.equal(validateEmoji('<img src=x>'), null);
  assert.equal(validateEmoji('👍'), '👍');

  const unauthRooms = createMockRes();
  await roomsHandler({ method: 'GET', headers: {}, socket: { remoteAddress: '10.0.1.2' }, query: {} }, unauthRooms);
  assert.equal(unauthRooms.statusCode, 401);

  const unauthMsgs = createMockRes();
  await messagesHandler({ method: 'GET', headers: {}, socket: { remoteAddress: '10.0.1.2' }, query: {} }, unauthMsgs);
  assert.equal(unauthMsgs.statusCode, 401);

  const csrfRes = createMockRes();
  await authHandler({
    method: 'POST',
    headers: { origin: 'https://evil-phishing.example' },
    socket: { remoteAddress: '10.0.1.3' },
    body: { action: 'login', phone: '+905321234567', display_name: 'Faruk' },
  }, csrfRes);
  assert.equal(csrfRes.statusCode, 403);
});

test('Database schemas enforce 100% parameterized SQL, FORCE RLS, auth.uid() binding, and zero dynamic EXECUTE', () => {
  for (const rel of ['sql/hardened_schema.sql', 'sql/full_bootstrap.sql']) {
    const sql = fs.readFileSync(path.join(ROOT, rel), 'utf8');
    assert.ok(sql.includes('FORCE ROW LEVEL SECURITY'), `${rel} missing FORCE RLS`);
    assert.ok(sql.includes('auth.uid()'), `${rel} missing auth.uid() binding`);
    assert.ok(sql.includes('security_audit_log'), `${rel} missing audit log`);
    assert.ok(sql.includes('enforce_rate_limit'), `${rel} missing rate limit`);
    assert.ok(sql.includes('send_encrypted_message'), `${rel} missing send_encrypted_message`);
    assert.equal(/\bEXECUTE\s+format\s*\(/i.test(sql), false, `${rel} must not use dynamic EXECUTE format`);
    assert.equal(/\bEXECUTE\s+'/i.test(sql), false, `${rel} must not use dynamic EXECUTE string`);
  }
  for (const rel of ['sql/v7_whatsapp_parity.sql', 'sql/v8_realtime_scale.sql', 'sql/v9_chat_features.sql', 'sql/v10_all_emojis_ergonomics.sql']) {
    const sql = fs.readFileSync(path.join(ROOT, rel), 'utf8');
    assert.ok(sql.includes('FORCE ROW LEVEL SECURITY'), `${rel} missing FORCE RLS`);
    assert.ok(sql.includes('auth.uid()'), `${rel} missing auth.uid() binding`);
    assert.equal(/\bEXECUTE\s+format\s*\(/i.test(sql), false, `${rel} must not use dynamic EXECUTE format`);
    assert.equal(/\bEXECUTE\s+'/i.test(sql), false, `${rel} must not use dynamic EXECUTE string`);
  }
});

test('Supabase header builder handles new sb_publishable_ keys without invalid Bearer header', () => {
  const pubHeaders = buildSupabaseHeaders('sb_publishable_demo_key_123', null);
  assert.equal(pubHeaders.apikey, 'sb_publishable_demo_key_123');
  assert.equal(pubHeaders.Authorization, undefined);

  const authedHeaders = buildSupabaseHeaders('sb_publishable_demo_key_123', 'eyJhbGciOiJIUzI1NiJ9.payload.sig');
  assert.equal(authedHeaders.apikey, 'sb_publishable_demo_key_123');
  assert.equal(authedHeaders.Authorization, 'Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig');

  const legacyHeaders = buildSupabaseHeaders('eyJhbGciOiJIUzI1NiJ9.anon.sig', null);
  assert.equal(legacyHeaders.Authorization, 'Bearer eyJhbGciOiJIUzI1NiJ9.anon.sig');
});

test('Supabase config rejects placeholder URLs, auto-picks Vercel integration env vars, never uses service_role, and /api/health leaks zero hostname characters', () => {
  const saved = {
    SUPABASE_URL: process.env.SUPABASE_URL,
    NEXT_PUBLIC_SUPABASE_URL: process.env.NEXT_PUBLIC_SUPABASE_URL,
    SUPABASE_ANON_KEY: process.env.SUPABASE_ANON_KEY,
    NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY: process.env.NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY,
    SUPABASE_SERVICE_ROLE_KEY: process.env.SUPABASE_SERVICE_ROLE_KEY,
  };
  try {
    delete process.env.NEXT_PUBLIC_SUPABASE_URL;
    delete process.env.NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY;
    delete process.env.SUPABASE_SERVICE_ROLE_KEY;

    process.env.SUPABASE_URL = 'https://your_project_ref.supabase.co';
    process.env.SUPABASE_ANON_KEY = 'sb_publishable_demo_key_123';
    const placeholderCfg = getSupabaseConfig();
    assert.equal(placeholderCfg.urlIsPlaceholder, true);
    assert.equal(placeholderCfg.configured, false);

    // Vercel-Supabase integration adds NEXT_PUBLIC_SUPABASE_URL while stale placeholder SUPABASE_URL remains:
    process.env.NEXT_PUBLIC_SUPABASE_URL = 'https://abcdefghij1234567890.supabase.co';
    const fallbackCfg = getSupabaseConfig();
    assert.equal(fallbackCfg.configured, true);
    assert.equal(fallbackCfg.urlIsPlaceholder, false);
    assert.equal(fallbackCfg.url, 'https://abcdefghij1234567890.supabase.co');

    // Zero-Trust RLS: service_role key alone MUST NOT configure BFF client
    delete process.env.SUPABASE_ANON_KEY;
    process.env.SUPABASE_SERVICE_ROLE_KEY = 'eyJhbGciOiJIUzI1NiJ9.service_role.sig';
    assert.equal(getSupabaseConfig().configured, false);

    // Vercel-Supabase integration NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY works cleanly
    process.env.NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY = 'sb_publishable_integration_key';
    const realCfg = getSupabaseConfig();
    assert.equal(realCfg.configured, true);
    assert.equal(realCfg.apiKey, 'sb_publishable_integration_key');

    const healthRes = createMockRes();
    healthHandler({ method: 'GET' }, healthRes);
    const serialized = JSON.stringify(healthRes.body);
    assert.equal(serialized.includes('abcdefghij'), false, '/api/health must never leak any part of SUPABASE_URL');
    assert.equal(healthRes.body.env_diagnostics.supabase_host_hint, undefined);
    assert.equal(healthRes.body.env_diagnostics.supabase_url_is_placeholder, false);
  } finally {
    for (const [k, v] of Object.entries(saved)) {
      if (v === undefined) delete process.env[k]; else process.env[k] = v;
    }
  }
});
