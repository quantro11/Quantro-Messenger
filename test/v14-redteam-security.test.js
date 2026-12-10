import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

import authHandler from '../api/auth.js';
import roomsHandler from '../api/rooms.js';
import messagesHandler from '../api/messages.js';
import settingsHandler from '../api/settings.js';
import {
  isTrustedOrigin,
  parseJsonBody,
  validateDisplayName,
  validateEmail,
  validateEmoji,
  validateSafeText,
  validateUsername,
} from '../api/_security.js';
import { decryptMessage, generateIdentityKeyPair } from '../js/quantum-rsa.js';
import { formatMessageMarkdown } from '../js/chat-features.js';

const ROOT = path.resolve(import.meta.dirname, '..');

function createMockRes() {
  return {
    statusCode: 200,
    headers: {},
    body: null,
    setHeader(k, v) { this.headers[k.toLowerCase()] = v; },
    status(code) { this.statusCode = code; return this; },
    json(obj) { this.body = obj; return this; },
    end() { return this; },
  };
}

test('v14 Red-Team: legacy action:"login" backdoor is CLOSED on password-protected accounts', async () => {
  const phone = '+905387776655';
  const reg = createMockRes();
  await authHandler({
    method: 'POST',
    headers: { 'x-forwarded-proto': 'https', origin: 'https://quantro-messenger.vercel.app' },
    socket: { remoteAddress: '10.14.0.1' },
    body: { action: 'register', display_name: 'Kurban', username: 'kurban_v14', phone, password: 'RealPassword#14' },
  }, reg);
  assert.equal(reg.statusCode, 200);

  // Attacker attempts legacy action:'login' without password -> MUST get 401!
  const bypassNoPw = createMockRes();
  await authHandler({
    method: 'POST',
    headers: { 'x-forwarded-proto': 'https', origin: 'https://quantro-messenger.vercel.app' },
    socket: { remoteAddress: '10.14.0.2' },
    body: { action: 'login', display_name: 'Attacker', phone },
  }, bypassNoPw);
  assert.equal(bypassNoPw.statusCode, 401);
  assert.equal(bypassNoPw.body.code, 'PASSWORD_REQUIRED');

  // Attacker attempts legacy action:'login' with wrong password -> MUST get 401!
  const bypassWrongPw = createMockRes();
  await authHandler({
    method: 'POST',
    headers: { 'x-forwarded-proto': 'https', origin: 'https://quantro-messenger.vercel.app' },
    socket: { remoteAddress: '10.14.0.3' },
    body: { action: 'login', display_name: 'Attacker', phone, password: 'NotThePassword' },
  }, bypassWrongPw);
  assert.equal(bypassWrongPw.statusCode, 401);
  assert.equal(bypassWrongPw.body.code, 'INVALID_PASSWORD');
});

test('v14 Red-Team: Server-Side Session Revocation invalidates stolen cookies across ALL endpoints after password change or revoke_all_sessions', async () => {
  const phone = '+905384443322';
  // Device A registers
  const devA = createMockRes();
  await authHandler({
    method: 'POST',
    headers: { 'x-forwarded-proto': 'https', origin: 'https://quantro-messenger.vercel.app' },
    socket: { remoteAddress: '10.14.1.1' },
    body: { action: 'register', display_name: 'Aylin', username: 'aylin_v14', phone, password: 'InitialPass#14' },
  }, devA);
  assert.equal(devA.statusCode, 200);
  const stolenCookieA = devA.headers['set-cookie'].split(';')[0];

  // Device B logs in
  const devB = createMockRes();
  await authHandler({
    method: 'POST',
    headers: { 'x-forwarded-proto': 'https', origin: 'https://quantro-messenger.vercel.app' },
    socket: { remoteAddress: '10.14.1.2' },
    body: { action: 'login_phone', phone, password: 'InitialPass#14' },
  }, devB);
  assert.equal(devB.statusCode, 200);
  const cookieB = devB.headers['set-cookie'].split(';')[0];

  // Device B changes password -> bumps session_version & rotates Device B cookie
  const pwChg = createMockRes();
  await authHandler({
    method: 'POST',
    headers: { 'x-forwarded-proto': 'https', origin: 'https://quantro-messenger.vercel.app', cookie: cookieB },
    socket: { remoteAddress: '10.14.1.2' },
    body: { action: 'change_password', current_password: 'InitialPass#14', new_password: 'RotatedPass#14' },
  }, pwChg);
  assert.equal(pwChg.statusCode, 200);
  assert.equal(pwChg.body.session_version, 2);
  const freshCookieB = pwChg.headers['set-cookie'].split(';')[0];

  // Stolen Cookie A MUST be rejected on GET /api/auth (401 SESSION_REVOKED) AND cleared!
  const stolenAuthCheck = createMockRes();
  await authHandler({
    method: 'GET',
    headers: { origin: 'https://quantro-messenger.vercel.app', cookie: stolenCookieA },
    socket: { remoteAddress: '10.14.1.9' },
  }, stolenAuthCheck);
  assert.equal(stolenAuthCheck.statusCode, 401);
  assert.equal(stolenAuthCheck.body.code, 'SESSION_REVOKED');
  assert.ok(stolenAuthCheck.headers['set-cookie'].includes('Max-Age=0'));

  // Stolen Cookie A MUST also be rejected on protected BFF endpoints (/api/rooms -> 401)
  const stolenRooms = createMockRes();
  await roomsHandler({
    method: 'GET',
    headers: { origin: 'https://quantro-messenger.vercel.app', cookie: stolenCookieA },
    socket: { remoteAddress: '10.14.1.9' },
    query: {},
  }, stolenRooms);
  assert.equal(stolenRooms.statusCode, 401);

  // Fresh Cookie B MUST still work (200)
  const validCheck = createMockRes();
  await authHandler({
    method: 'GET',
    headers: { origin: 'https://quantro-messenger.vercel.app', cookie: freshCookieB },
    socket: { remoteAddress: '10.14.1.2' },
  }, validCheck);
  assert.equal(validCheck.statusCode, 200);
  assert.equal(validCheck.body.authenticated, true);

  // Explicit revoke_all_sessions bumps version again (sv -> 3) and invalidates freshCookieB too!
  const revokeRes = createMockRes();
  await authHandler({
    method: 'POST',
    headers: { 'x-forwarded-proto': 'https', origin: 'https://quantro-messenger.vercel.app', cookie: freshCookieB },
    socket: { remoteAddress: '10.14.1.2' },
    body: { action: 'revoke_all_sessions' },
  }, revokeRes);
  assert.equal(revokeRes.statusCode, 200);
  assert.equal(revokeRes.body.session_version, 3);

  const oldBCheck = createMockRes();
  await authHandler({
    method: 'GET',
    headers: { origin: 'https://quantro-messenger.vercel.app', cookie: freshCookieB },
    socket: { remoteAddress: '10.14.1.2' },
  }, oldBCheck);
  assert.equal(oldBCheck.statusCode, 401);
});

test('v14 Red-Team: CSRF hardening blocks Origin:null, evil origins, and Sec-Fetch-Site:cross-site across all APIs', async () => {
  assert.equal(isTrustedOrigin({ headers: { origin: 'null' } }), false);
  assert.equal(isTrustedOrigin({ headers: { origin: 'https://evil.attacker.tld' } }), false);
  assert.equal(isTrustedOrigin({ headers: { 'sec-fetch-site': 'cross-site' } }), false);
  assert.equal(isTrustedOrigin({ headers: { origin: 'https://quantro-messenger.vercel.app', 'sec-fetch-site': 'same-origin' } }), true);

  for (const handler of [authHandler, roomsHandler, messagesHandler, settingsHandler]) {
    const rNull = createMockRes();
    await handler({ method: 'POST', headers: { origin: 'null' }, socket: { remoteAddress: '10.14.2.1' }, body: {} }, rNull);
    assert.equal(rNull.statusCode, 403);

    const rCross = createMockRes();
    await handler({ method: 'POST', headers: { 'sec-fetch-site': 'cross-site' }, socket: { remoteAddress: '10.14.2.2' }, body: {} }, rCross);
    assert.equal(rCross.statusCode, 403);
  }
});

test('v14 Red-Team: Prototype pollution sanitizer & QRSA1 malformed wire fuzzing', async () => {
  const polluted = parseJsonBody({
    body: '{"action":"send","__proto__":{"isAdmin":true},"constructor":{"prototype":{"pwned":1}},"nested":{"__proto__":{"x":1},"ok":"yes"}}',
  });
  assert.equal(({}).isAdmin, undefined);
  assert.equal(({}).pwned, undefined);
  assert.equal(Object.prototype.hasOwnProperty.call(polluted, '__proto__'), false);
  assert.equal(Object.prototype.hasOwnProperty.call(polluted, 'constructor'), false);
  assert.equal(polluted.nested.ok, 'yes');

  // Fuzz malformed QRSA1 wire payloads — must reject cleanly without crashing
  const id = await generateIdentityKeyPair({ modulusLength: 2048, extractable: false });
  const badWires = [
    'QRSA1:not-valid-base64!!!',
    'QRSA1:' + Buffer.from('{"v":999,"iv":"aa","ct":"bb"}').toString('base64url'),
    'QRSA1:' + Buffer.from('{"v":1}').toString('base64url'),
    'QRSA1:' + Buffer.from('A'.repeat(20000)).toString('base64url'),
  ];
  for (const wire of badWires) {
    await assert.rejects(() => decryptMessage({
      wire,
      roomId: 'room-fuzz',
      senderId: 'attacker',
      myUserId: 'victim',
      myIdentity: id,
    }));
  }
});

test('v14 Red-Team: XSS payload escaping across Markdown, DisplayName, Username, Emoji, Email & SafeText', () => {
  const xssPayloads = [
    '<script>alert(1)</script>',
    '<img src=x onerror=alert(1)>',
    '<svg/onload=alert(1)>',
    'javascript:alert(document.cookie)',
    'vbscript:msgbox(1)',
    'data:text/html,<script>alert(1)</script>',
    '" onmouseover="alert(1)',
  ];
  for (const p of xssPayloads) {
    const rendered = formatMessageMarkdown(p);
    assert.equal(rendered.includes('<script'), false, `Markdown failed to escape: ${p}`);
    assert.equal(rendered.includes('<img'), false, `Markdown failed to escape: ${p}`);
    assert.equal(rendered.includes('<svg'), false, `Markdown failed to escape: ${p}`);
    assert.equal(/href\s*=\s*["']\s*(javascript|vbscript|data):/i.test(rendered), false, `Dangerous href in: ${rendered}`);
    assert.equal(validateEmoji(p), null);
  }
  assert.equal(validateDisplayName('<img src=x onerror=1>'), null);
  assert.equal(validateUsername('admin;DROP TABLE'), null);
  assert.equal(validateEmail('a@b.com<script>'), null);
  assert.equal(validateSafeText('hello\x00world'), null);
});

test('v14 Red-Team: SQL RLS Policy Audit — zero permissive USING(true) / WITH CHECK(true) on sensitive tables + v14 migration check', () => {
  const v14Sql = fs.readFileSync(path.join(ROOT, 'sql/v14_session_revocation.sql'), 'utf8');
  assert.ok(v14Sql.includes('FORCE ROW LEVEL SECURITY'));
  assert.ok(v14Sql.includes('session_version'));
  assert.ok(v14Sql.includes('revoke_my_sessions'));
  assert.ok(v14Sql.includes('auth.uid()'));
  assert.equal(/\bEXECUTE\s+format\s*\(/i.test(v14Sql), false);
  assert.equal(/\bEXECUTE\s+'/i.test(v14Sql), false);

  // Audit ALL SQL migration files for dangerously permissive policies (USING (true) / WITH CHECK (true))
  const sqlDir = path.join(ROOT, 'sql');
  const sqlFiles = fs.readdirSync(sqlDir).filter((f) => f.endsWith('.sql'));
  for (const f of sqlFiles) {
    const content = fs.readFileSync(path.join(sqlDir, f), 'utf8');
    const policies = content.match(/CREATE\s+POLICY[\s\S]*?;/gi) || [];
    for (const pol of policies) {
      assert.equal(/USING\s*\(\s*true\s*\)/i.test(pol), false, `Permissive USING(true) policy in ${f}: ${pol.slice(0, 80)}`);
      assert.equal(/WITH\s+CHECK\s*\(\s*true\s*\)/i.test(pol), false, `Permissive WITH CHECK(true) policy in ${f}: ${pol.slice(0, 80)}`);
    }
  }
});

test('v14.1 Red-Team: Live-DB session_version revocation enforced in ensureFreshDbSession & ALL 8 BFF APIs use distributed rate limiting', () => {
  const authSrc = fs.readFileSync(path.join(ROOT, 'api/auth.js'), 'utf8');
  assert.ok(authSrc.includes('get_my_session_version'), 'ensureFreshDbSession must verify get_my_session_version even when sbAccess is present');

  const v14Sql = fs.readFileSync(path.join(ROOT, 'sql/v14_session_revocation.sql'), 'utf8');
  assert.ok(v14Sql.includes('get_my_session_version'), 'v14 SQL must define get_my_session_version RPC');

  const apis = ['auth.js', 'messages.js', 'rooms.js', 'realtime.js', 'settings.js', 'attachments.js', 'otp.js', 'push.js'];
  for (const apiFile of apis) {
    const src = fs.readFileSync(path.join(ROOT, 'api', apiFile), 'utf8');
    assert.ok(src.includes('checkRateLimitDistributed'), `api/${apiFile} must use checkRateLimitDistributed`);
    assert.equal(/\bcheckRateLimit\s*\(/.test(src), false, `api/${apiFile} must not call legacy in-memory checkRateLimit()`);
  }
});
