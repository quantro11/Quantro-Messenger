#!/usr/bin/env node
/**
 * Quantro Messenger v19.0 — Live Production E2E Security & Availability Smoke Suite
 * Usage: node scripts/e2e-live-smoke.mjs https://quantro-messenger.vercel.app
 * Uses curl.exe on Windows (for OS TLS compatibility) or native fetch on Linux/macOS.
 */

import { execFileSync } from 'node:child_process';
import assert from 'node:assert/strict';

const BASE = (process.argv[2] || 'https://quantro-messenger.vercel.app').replace(/\/+$/, '');
const isWin = process.platform === 'win32';

function probe(urlPath, { method = 'GET', headers = {} } = {}) {
  const url = `${BASE}${urlPath}`;
  if (isWin) {
    const args = ['--ssl-no-revoke', '-sS', '-i', '-X', method];
    for (const [k, v] of Object.entries(headers)) args.push('-H', `${k}: ${v}`);
    args.push(url);
    const raw = execFileSync('curl.exe', args, { encoding: 'utf8', maxBuffer: 5 * 1024 * 1024 });
    const sep = raw.indexOf('\r\n\r\n') >= 0 ? '\r\n\r\n' : '\n\n';
    const [headBlock, ...rest] = raw.split(sep);
    const lines = headBlock.split(/\r?\n/);
    const status = Number((lines[0] || '').split(' ')[1] || 0);
    const hdrs = {};
    for (const ln of lines.slice(1)) {
      const idx = ln.indexOf(':');
      if (idx > 0) hdrs[ln.slice(0, idx).trim().toLowerCase()] = ln.slice(idx + 1).trim();
    }
    return { status, headers: hdrs, body: rest.join(sep) };
  }
  throw new Error('Use fetch on non-Windows');
}

const checks = [
  ['GET / returns 200 + strict CSP + X-Frame-Options: DENY', () => {
    const r = probe('/');
    assert.equal(r.status, 200);
    assert.ok(r.headers['content-security-policy']?.includes("script-src 'self'"));
    assert.equal(r.headers['x-frame-options'], 'DENY');
    assert.equal(r.headers['x-content-type-options'], 'nosniff');
    assert.ok(r.body.includes('confirm-dialog-overlay') && r.body.includes('chat-empty-wordmark'));
  }],
  ['All modular JS bundles return 200', () => {
    for (const p of ['/js/app.js', '/js/api-client.js', '/js/chat-render.js', '/js/format-utils.js', '/js/realtime-client.js', '/js/ui-a11y.js', '/js/quantum-rsa.js']) {
      const r = probe(p);
      assert.equal(r.status, 200, `${p} returned ${r.status}`);
    }
  }],
  ['GET /api/health reports database_configured + v17/v18 capabilities', () => {
    const r = probe('/api/health');
    assert.equal(r.status, 200);
    const json = JSON.parse(r.body);
    assert.equal(json.ok, true);
    assert.equal(json.database_configured, true);
    assert.equal(json.capabilities.otp_password_reset, true);
    assert.equal(json.capabilities.session_revocation, true);
    assert.equal(json.capabilities.single_query_realtime_delta, true);
  }],
  ['Live CSRF boundary: Origin:null & Sec-Fetch-Site:cross-site return 403', () => {
    assert.equal(probe('/api/auth', { method: 'POST', headers: { Origin: 'null' } }).status, 403);
    assert.equal(probe('/api/auth', { method: 'POST', headers: { 'Sec-Fetch-Site': 'cross-site' } }).status, 403);
  }],
  ['Live Auth & Cron boundaries: unauthenticated /api/rooms, /api/messages & /api/health?cron=retention return 401', () => {
    assert.equal(probe('/api/rooms').status, 401);
    assert.equal(probe('/api/messages').status, 401);
    assert.equal(probe('/api/health?cron=retention').status, 401);
  }],
];

let passed = 0;
for (const [name, fn] of checks) {
  fn();
  passed++;
  console.log(`✔ [LIVE E2E] ${name}`);
}
console.log(`\n[LIVE E2E] ${passed}/${checks.length} production checks PASSED against ${BASE}`);
