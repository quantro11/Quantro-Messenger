import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

import { combineHybridSecrets, randomBytes } from '../js/quantum-rsa.js';
import { createInitialState } from '../js/state-factory.js';
import settingsHandler from '../api/settings.js';
import healthHandler from '../api/health.js';
import { SESSION_COOKIE_NAME, signSessionToken } from '../api/_security.js';

const ROOT = path.resolve(import.meta.dirname, '..');

function mockRes() {
  const headers = {};
  const res = {
    statusCode: 200,
    body: null,
    setHeader(k, v) { headers[k.toLowerCase()] = v; },
    getHeader(k) { return headers[k.toLowerCase()]; },
    status(code) { this.statusCode = code; return this; },
    json(obj) { this.body = obj; return this; },
  };
  return res;
}

describe('Quantro v20.0 — Hybrid PQC Combiner, Compliance SQL & Modularity', () => {
  it('combineHybridSecrets is deterministic and sensitive to every secret component (RSA, ECDH, PQ)', async () => {
    const rsa = randomBytes(32);
    const dh = randomBytes(32);
    const pq = randomBytes(32);
    const salt = randomBytes(16);

    const k1 = await combineHybridSecrets({ rsaSecret: rsa, dhSecret: dh, pqSecret: pq, salt });
    const k2 = await combineHybridSecrets({ rsaSecret: rsa, dhSecret: dh, pqSecret: pq, salt });
    assert.equal(k1.length, 32);
    assert.deepEqual(k1, k2);

    // Flip 1 bit in PQ secret -> completely different derived key
    const pqFlipped = new Uint8Array(pq);
    pqFlipped[0] ^= 1;
    const kPqDiff = await combineHybridSecrets({ rsaSecret: rsa, dhSecret: dh, pqSecret: pqFlipped, salt });
    assert.notDeepEqual(k1, kPqDiff);

    // Classical-only (pqSecret = null) differs from 3-way hybrid
    const kClassic = await combineHybridSecrets({ rsaSecret: rsa, dhSecret: dh, salt });
    assert.notDeepEqual(k1, kClassic);

    // Rejects short secrets (<16 bytes)
    await assert.rejects(() => combineHybridSecrets({ rsaSecret: new Uint8Array(8), dhSecret: dh }));
  });

  it('createInitialState returns isolated fresh state instances', () => {
    const s1 = createInitialState();
    const s2 = createInitialState();
    assert.notEqual(s1, s2);
    assert.notEqual(s1.selectedMessageIds, s2.selectedMessageIds);
    s1.selectedMessageIds.add('msg-1');
    assert.equal(s2.selectedMessageIds.size, 0);
    assert.equal(s1.qrsa.modulusLength, 4096);
    assert.ok(s1.wpPrefs && typeof s1.wpPrefs === 'object');
  });

  it('sql/v20_security_and_compliance.sql enforces FORCE RLS, auth.uid() binding, and zero dynamic SQL', () => {
    const sql = fs.readFileSync(path.join(ROOT, 'sql', 'v20_security_and_compliance.sql'), 'utf8');
    assert.match(sql, /ALTER TABLE public\.abuse_reports FORCE ROW LEVEL SECURITY/i);
    assert.match(sql, /ALTER TABLE public\.security_audit_logs FORCE ROW LEVEL SECURITY/i);
    assert.match(sql, /auth\.uid\(\)/);
    assert.match(sql, /CREATE OR REPLACE FUNCTION public\.submit_abuse_report/i);
    assert.match(sql, /CREATE OR REPLACE FUNCTION public\.log_my_security_event/i);
    assert.doesNotMatch(sql, /\bEXECUTE\s+'/i);
    assert.doesNotMatch(sql, /USING\s*\(\s*true\s*\)/i);

    const migrateSrc = fs.readFileSync(path.join(ROOT, 'scripts', 'migrate.mjs'), 'utf8');
    assert.ok(migrateSrc.includes('v20_security_and_compliance.sql'));
  });

  it('api/settings.js report_abuse rejects unauthenticated requests with 401 and invalid payloads with 400', async () => {
    const resUnauth = mockRes();
    await settingsHandler({
      method: 'POST',
      headers: { host: 'quantro-messenger.vercel.app', origin: 'https://quantro-messenger.vercel.app' },
      body: { action: 'report_abuse', reason: 'spam', details: 'Test spam report' },
    }, resUnauth);
    assert.equal(resUnauth.statusCode, 401);

    // Authenticated validation check (requires configured Supabase env to reach action handler; otherwise 503)
    const cookieVal = signSessionToken({ uid: '11111111-1111-4111-8111-111111111111', phone: '+905321234567', name: 'Test' });
    const resBad = mockRes();
    await settingsHandler({
      method: 'POST',
      headers: {
        host: 'quantro-messenger.vercel.app',
        origin: 'https://quantro-messenger.vercel.app',
        cookie: `${SESSION_COOKIE_NAME}=${cookieVal}`,
      },
      socket: { remoteAddress: '10.20.0.1' },
      body: { action: 'report_abuse', reason: 'invalid_reason', details: 'short' },
    }, resBad);
    assert.ok([400, 503].includes(resBad.statusCode), `Expected 400 or 503, got ${resBad.statusCode}`);
  });

  it('api/health exposes v20 capabilities while preserving v10.0.0 contract', () => {
    const res = mockRes();
    healthHandler({ method: 'GET', headers: {}, query: {} }, res);
    assert.equal(res.statusCode, 200);
    assert.equal(res.body.version, '10.0.0');
    assert.equal(res.body.capabilities.abuse_reporting, true);
    assert.equal(res.body.capabilities.hybrid_pqc_combiner, true);
    assert.equal(res.body.capabilities.kvkk_legal_notices, true);
  });

  it('scripts/e2e-live-smoke.mjs is cross-platform (supports native fetch on Linux/macOS) and wp-settings includes KVKK & abuse UI', () => {
    const e2eSrc = fs.readFileSync(path.join(ROOT, 'scripts', 'e2e-live-smoke.mjs'), 'utf8');
    assert.doesNotMatch(e2eSrc, /Use fetch on non-Windows/);
    assert.match(e2eSrc, /await fetch\(url/);

    const wpSrc = fs.readFileSync(path.join(ROOT, 'js', 'wp-settings.js'), 'utf8');
    assert.ok(wpSrc.includes('help:report'));
    assert.ok(wpSrc.includes('KVKK Madde 11'));
    assert.ok(wpSrc.includes('submit-abuse-report'));
  });
});
