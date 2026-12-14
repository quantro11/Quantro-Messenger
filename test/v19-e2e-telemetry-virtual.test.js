import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

import settingsHandler from '../api/settings.js';
import { signSessionToken, SESSION_COOKIE_NAME } from '../api/_security.js';
import { avatarToneIndex, escapeHtml, initialOf, isLightHex, normalizeTrPhone } from '../js/format-utils.js';
import { pruneOffscreenMessages } from '../js/chat-render.js';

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

test('v19 Pure Modular format-utils: phone, XSS-safe escapeHtml, avatarToneIndex, isLightHex', () => {
  assert.equal(normalizeTrPhone('0532 123 45 67'), '+905321234567');
  assert.equal(normalizeTrPhone('invalid'), null);
  assert.equal(initialOf('faruk'), 'F');
  assert.equal(escapeHtml('<script>"\'&</script>'), '&lt;script&gt;&quot;&#39;&amp;&lt;/script&gt;');
  assert.ok(avatarToneIndex('Quantro') >= 0 && avatarToneIndex('Quantro') < 6);
  assert.equal(isLightHex('#ffffff'), true);
  assert.equal(isLightHex('#0a0b0e'), false);
});

test('v19 Windowed DOM Pruning: caps large chat DOM cleanly to preserve 60fps', () => {
  const removed = [];
  const fakeRows = Array.from({ length: 300 }, (_, i) => ({ id: i, remove() { removed.push(i); } }));
  const fakeBox = { querySelectorAll: () => fakeRows };
  const count = pruneOffscreenMessages(fakeBox, 250);
  assert.equal(count, 50);
  assert.equal(removed.length, 50);
  assert.equal(removed[0], 0);
  assert.equal(removed[49], 49);
});

test('v19 Server-Side Client Telemetry Sink: requires auth (401) and accepts sanitized error beacons (200)', async () => {
  const unauth = createMockRes();
  await settingsHandler({
    method: 'POST',
    headers: { origin: 'https://quantro-messenger.vercel.app' },
    socket: { remoteAddress: '10.19.0.1' },
    body: { action: 'client_telemetry', kind: 'client_error', message: 'Test error' },
  }, unauth);
  assert.equal(unauth.statusCode, 401);

  const token = signSessionToken({ uid: '11111111-2222-3333-4444-555555555555', phone: '+905321234567', name: 'Test' });
  const ok = createMockRes();
  await settingsHandler({
    method: 'POST',
    headers: {
      origin: 'https://quantro-messenger.vercel.app',
      cookie: `${SESSION_COOKIE_NAME}=${token}`,
    },
    socket: { remoteAddress: '10.19.0.2' },
    body: { action: 'client_telemetry', kind: 'client_error', message: 'TypeError: x is undefined', route: '/chat' },
  }, ok);
  assert.equal(ok.statusCode, 200);
  assert.equal(ok.body.recorded, true);
});

test('v19 Unified CI Gate & Live E2E Smoke Script exist and enforce static lint', () => {
  const ciCheck = fs.readFileSync(path.join(ROOT, 'scripts/ci-check.mjs'), 'utf8');
  assert.ok(ciCheck.includes('debugger') && ciCheck.includes('alert|confirm|prompt'));
  const e2e = fs.readFileSync(path.join(ROOT, 'scripts/e2e-live-smoke.mjs'), 'utf8');
  assert.ok(e2e.includes('Sec-Fetch-Site') && e2e.includes('/api/health?cron=retention'));
});
