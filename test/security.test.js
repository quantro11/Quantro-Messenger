import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

import authHandler from '../api/auth.js';
import {
  SESSION_COOKIE_NAME,
  signSessionToken,
  validateDisplayName,
  validatePhone,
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
  };
}

test('Zero-Trust Auth: login issues HttpOnly+Secure+SameSite=Strict cookie and GET restores session without phone re-entry', async () => {
  const loginRes = createMockRes();
  await authHandler({
    method: 'POST',
    headers: { 'x-forwarded-proto': 'https', origin: 'https://quantro-messenger.vercel.app' },
    socket: { remoteAddress: '10.0.0.1' },
    body: { action: 'login', uid: 'uid-123', phone: '+905321234567', display_name: 'Faruk' },
  }, loginRes);

  assert.equal(loginRes.statusCode, 200);
  assert.equal(loginRes.body.authenticated, true);
  const setCookie = loginRes.headers['set-cookie'];
  assert.ok(setCookie.includes(`${SESSION_COOKIE_NAME}=`));
  assert.ok(setCookie.includes('HttpOnly'));
  assert.ok(setCookie.includes('Secure'));
  assert.ok(setCookie.includes('SameSite=Strict'));

  // Extract cookie pair and verify GET /api/auth restores user server-side
  const cookiePair = setCookie.split(';')[0];
  const restoreRes = createMockRes();
  await authHandler({
    method: 'GET',
    headers: { cookie: cookiePair, origin: 'https://quantro-messenger.vercel.app' },
    socket: { remoteAddress: '10.0.0.1' },
  }, restoreRes);

  assert.equal(restoreRes.statusCode, 200);
  assert.equal(restoreRes.body.authenticated, true);
  assert.equal(restoreRes.body.user.identifier, '+905321234567');
  assert.equal(restoreRes.body.user.display_name, 'Faruk');

  // Logout clears HttpOnly cookie
  const logoutRes = createMockRes();
  await authHandler({
    method: 'POST',
    headers: { 'x-forwarded-proto': 'https' },
    socket: { remoteAddress: '10.0.0.1' },
    body: { action: 'logout' },
  }, logoutRes);
  assert.equal(logoutRes.statusCode, 200);
  assert.ok(logoutRes.headers['set-cookie'].includes('Max-Age=0'));
});

test('Anti-Tampering: forged or expired HMAC session cookies are rejected', async () => {
  const valid = signSessionToken({ uid: 'u1', phone: '+905321234567', name: 'Faruk' }, 1700000000);
  assert.ok(verifySessionToken(valid, 1700000010));
  assert.equal(verifySessionToken(valid, 1700000000 + 31 * 86400), null); // expired

  const forged = valid.slice(0, -3) + 'XXX';
  assert.equal(verifySessionToken(forged, 1700000010), null);

  const res = createMockRes();
  await authHandler({
    method: 'GET',
    headers: { cookie: `${SESSION_COOKIE_NAME}=${forged}` },
    socket: { remoteAddress: '10.0.0.2' },
  }, res);
  assert.equal(res.body.authenticated, false);
});

test('Anti-IDOR: refresh-profile cannot overwrite another phone number', async () => {
  const token = signSessionToken({ uid: 'u1', phone: '+905321234567', name: 'Faruk' });
  const hijackRes = createMockRes();
  await authHandler({
    method: 'POST',
    headers: { cookie: `${SESSION_COOKIE_NAME}=${token}` },
    socket: { remoteAddress: '10.0.0.3' },
    body: { action: 'refresh-profile', phone: '+905559998877', display_name: 'Hacker' },
  }, hijackRes);
  assert.equal(hijackRes.statusCode, 401);
});

test('Anti-SQLi & Anti-XSS: malicious phone, display_name, and untrusted Origin are blocked', async () => {
  assert.equal(validatePhone("+905321234567' OR '1'='1"), null);
  assert.equal(validatePhone('+905321234567; DROP TABLE chat_messages;--'), null);
  assert.equal(validateDisplayName('<script>alert(1)</script>'), null);
  assert.equal(validateDisplayName('A'), null);
  assert.equal(validateDisplayName('Faruk Akpınar'), 'Faruk Akpınar');

  const sqliRes = createMockRes();
  await authHandler({
    method: 'POST',
    headers: {},
    socket: { remoteAddress: '10.0.0.4' },
    body: { action: 'login', phone: "+90532' OR 1=1--", display_name: 'Test' },
  }, sqliRes);
  assert.equal(sqliRes.statusCode, 400);

  const csrfRes = createMockRes();
  await authHandler({
    method: 'POST',
    headers: { origin: 'https://evil-phishing.example' },
    socket: { remoteAddress: '10.0.0.5' },
    body: { action: 'login', phone: '+905321234567', display_name: 'Faruk' },
  }, csrfRes);
  assert.equal(csrfRes.statusCode, 403);
});

test('Database schema enforces parameterized SQL, FORCE RLS, auth.uid() binding, and zero dynamic EXECUTE', () => {
  const sql = fs.readFileSync(path.join(ROOT, 'sql/hardened_schema.sql'), 'utf8');
  assert.ok(sql.includes('FORCE ROW LEVEL SECURITY'));
  assert.ok(sql.includes('auth.uid()'));
  assert.ok(sql.includes('security_audit_log'));
  assert.ok(sql.includes('enforce_rate_limit'));
  assert.ok(sql.includes('send_encrypted_message'));
  // Ensure zero dynamic SQL string execution (SQLi surface = 0)
  assert.equal(/\bEXECUTE\s+format\s*\(/i.test(sql), false);
  assert.equal(/\bEXECUTE\s+'/i.test(sql), false);
});
