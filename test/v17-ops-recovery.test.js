import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

import authHandler from '../api/auth.js';
import healthHandler from '../api/health.js';
import { createOtpChallenge } from '../api/otp.js';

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

test('v17 OTP-Verified Password Reset: rejects unverified OTP (401), resets password with valid OTP (200) & revokes old sessions', async () => {
  const phone = '+905378889900';

  const reg = createMockRes();
  await authHandler({
    method: 'POST',
    headers: { 'x-forwarded-proto': 'https', origin: 'https://quantro-messenger.vercel.app' },
    socket: { remoteAddress: '10.17.0.1' },
    body: { action: 'register', display_name: 'Kerem', username: 'kerem_v17', phone, password: 'OldPassword#17' },
  }, reg);
  assert.equal(reg.statusCode, 200);
  assert.ok(reg.headers['x-request-id'], 'Every API response must emit X-Request-Id header');
  const oldCookie = reg.headers['set-cookie'].split(';')[0];

  // Attempt reset without valid OTP -> MUST fail 401 OTP_REQUIRED
  const badReset = createMockRes();
  await authHandler({
    method: 'POST',
    headers: { 'x-forwarded-proto': 'https', origin: 'https://quantro-messenger.vercel.app' },
    socket: { remoteAddress: '10.17.0.2' },
    body: { action: 'reset_password', phone, otpCode: '000000', otpToken: 'bad', new_password: 'NewPassword#17' },
  }, badReset);
  assert.equal(badReset.statusCode, 401);
  assert.equal(badReset.body.code, 'OTP_REQUIRED');

  // Issue valid HMAC-signed 6-digit OTP and reset password -> 200
  const challenge = createOtpChallenge(phone);
  const goodReset = createMockRes();
  await authHandler({
    method: 'POST',
    headers: { 'x-forwarded-proto': 'https', origin: 'https://quantro-messenger.vercel.app' },
    socket: { remoteAddress: '10.17.0.2' },
    body: { action: 'reset_password', phone, otpCode: challenge.code, otpToken: challenge.token, new_password: 'NewPassword#17' },
  }, goodReset);
  assert.equal(goodReset.statusCode, 200);
  assert.equal(goodReset.body.reset, true);
  assert.equal(goodReset.body.session_version, 2);

  // Old cookie MUST be revoked (401 SESSION_REVOKED)
  const oldSess = createMockRes();
  await authHandler({
    method: 'GET',
    headers: { origin: 'https://quantro-messenger.vercel.app', cookie: oldCookie },
    socket: { remoteAddress: '10.17.0.1' },
  }, oldSess);
  assert.equal(oldSess.statusCode, 401);
  assert.equal(oldSess.body.code, 'SESSION_REVOKED');

  // Old password MUST fail (401), new password MUST succeed (200)
  const oldPwLogin = createMockRes();
  await authHandler({
    method: 'POST',
    headers: { 'x-forwarded-proto': 'https', origin: 'https://quantro-messenger.vercel.app' },
    socket: { remoteAddress: '10.17.0.3' },
    body: { action: 'login_phone', phone, password: 'OldPassword#17' },
  }, oldPwLogin);
  assert.equal(oldPwLogin.statusCode, 401);

  const newPwLogin = createMockRes();
  await authHandler({
    method: 'POST',
    headers: { 'x-forwarded-proto': 'https', origin: 'https://quantro-messenger.vercel.app' },
    socket: { remoteAddress: '10.17.0.4' },
    body: { action: 'login_phone', phone, password: 'NewPassword#17' },
  }, newPwLogin);
  assert.equal(newPwLogin.statusCode, 200);
  assert.equal(newPwLogin.body.authenticated, true);
});

test('v17 Operational Maturity: CI gate, jsconfig, load benchmark, runbook, health flags & SQL retention audit', () => {
  const healthRes = createMockRes();
  healthHandler({ method: 'GET', headers: {} }, healthRes);
  assert.equal(healthRes.statusCode, 200);
  assert.equal(healthRes.body.capabilities.otp_password_reset, true);
  assert.equal(healthRes.body.capabilities.session_revocation, true);
  assert.equal(healthRes.body.capabilities.single_query_realtime_delta, true);
  assert.equal(typeof healthRes.body.capabilities.upstash_redis_configured, 'boolean');

  const ci = fs.readFileSync(path.join(ROOT, 'scripts/ci-workflow.yml'), 'utf8');
  assert.ok(ci.includes('node --test test/*.test.js') && ci.includes('node scripts/migrate.mjs'));

  const jsconfig = JSON.parse(fs.readFileSync(path.join(ROOT, 'jsconfig.json'), 'utf8'));
  assert.equal(jsconfig.compilerOptions.target, 'ES2022');

  const ops = fs.readFileSync(path.join(ROOT, 'OPERATIONS.md'), 'utf8');
  assert.ok(ops.includes('Incident Response Playbook') && ops.includes('cleanup_expired_ephemeral_data'));

  const loadScript = fs.readFileSync(path.join(ROOT, 'scripts/load-test.mjs'), 'utf8');
  assert.ok(loadScript.includes('percentile') && loadScript.includes('/api/health'));

  const sql = fs.readFileSync(path.join(ROOT, 'sql/v17_ops_recovery_retention.sql'), 'utf8');
  assert.ok(sql.includes('FORCE ROW LEVEL SECURITY'));
  assert.ok(sql.includes('reset_account_password_by_identifier'));
  assert.ok(sql.includes('cleanup_expired_ephemeral_data'));
  assert.equal(/\bEXECUTE\s+format\s*\(/i.test(sql), false);
  assert.equal(/\bEXECUTE\s+'/i.test(sql), false);

  const vercelCfg = JSON.parse(fs.readFileSync(path.join(ROOT, 'vercel.json'), 'utf8'));
  assert.ok(Array.isArray(vercelCfg.crons) && vercelCfg.crons.some((c) => c.path === '/api/health?cron=retention'), 'vercel.json must schedule daily KVKK retention cron');
});

test('v18 Daily KVKK Retention Cron enforces CRON_SECRET (401 without token, 200 with valid Bearer token)', async () => {
  const prevSecret = process.env.CRON_SECRET;
  process.env.CRON_SECRET = 'test-cron-secret-v18-xyz';
  try {
    const unauth = createMockRes();
    await healthHandler({ method: 'GET', query: { cron: 'retention' }, headers: {} }, unauth);
    assert.equal(unauth.statusCode, 401);

    const wrong = createMockRes();
    await healthHandler({ method: 'GET', query: { cron: 'retention' }, headers: { authorization: 'Bearer wrong-secret' } }, wrong);
    assert.equal(wrong.statusCode, 401);

    const ok = createMockRes();
    await healthHandler({ method: 'GET', query: { cron: 'retention' }, headers: { authorization: 'Bearer test-cron-secret-v18-xyz' } }, ok);
    assert.equal(ok.statusCode, 200);
    assert.equal(ok.body.ok, true);
  } finally {
    if (prevSecret === undefined) delete process.env.CRON_SECRET;
    else process.env.CRON_SECRET = prevSecret;
  }
});
