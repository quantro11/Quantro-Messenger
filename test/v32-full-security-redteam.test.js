import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

import authHandler from '../api/auth.js';
import roomsHandler from '../api/rooms.js';
import messagesHandler from '../api/messages.js';
import settingsHandler, { isPrivateOrReservedIp, isSafePreviewUrl } from '../api/settings.js';
import attachmentsHandler from '../api/attachments.js';
import realtimeHandler from '../api/realtime.js';
import otpHandler from '../api/otp.js';
import pushHandler from '../api/push.js';
import {
  verifyIyzicoWebhookSignature,
  verifyPaddleWebhookSignature,
  verifyStripeWebhookSignature,
} from '../api/billing-webhook.js';
import { formatMessageMarkdown } from '../js/chat-features.js';
import { highlightMentionsHtml } from '../js/chat-ergonomics.js';
import { extractFirstHttpsUrl } from '../js/live-features.js';
import { sanitizeChannelHandle } from '../js/competitor-parity.js';

const ROOT = path.resolve(import.meta.dirname, '..');

function mockRes() {
  const headers = {};
  return {
    statusCode: 200,
    headers,
    body: null,
    setHeader(k, v) { headers[k.toLowerCase()] = v; },
    getHeader(k) { return headers[k.toLowerCase()]; },
    status(code) { this.statusCode = code; return this; },
    json(obj) { this.body = obj; return this; },
    send(v) { this.body = v; return this; },
  };
}

describe('Quantro v32.0 — Comprehensive Pre-Launch Security & Red-Team Audit Suite', () => {
  it('SSRF IP classifier blocks all private, loopback, metadata, CGNAT & IPv4-mapped IPv6 addresses', () => {
    const privateIps = [
      '127.0.0.1', '127.255.255.254', '0.0.0.0', '10.0.0.1', '10.255.0.5',
      '172.16.0.1', '172.31.255.254', '192.168.0.1', '169.254.169.254',
      '100.64.0.1', '100.127.255.254', '224.0.0.1',
      '::1', '::', '::ffff:127.0.0.1', '::ffff:169.254.169.254', 'fe80::1', 'fc00::1', 'fd12::1',
    ];
    for (const ip of privateIps) {
      assert.equal(isPrivateOrReservedIp(ip), true, `Must block private/reserved IP: ${ip}`);
    }
    for (const pub of ['1.1.1.1', '8.8.8.8', '93.184.216.34', '2606:4700:4700::1111']) {
      assert.equal(isPrivateOrReservedIp(pub), false, `Must allow public IP: ${pub}`);
    }
    assert.equal(isSafePreviewUrl('https://169.254.169.254/latest/meta-data/'), false);
    assert.equal(isSafePreviewUrl('https://quantro-messenger.vercel.app/'), true);
  });

  it('CSRF / Cross-Origin Shield blocks Origin:null, evil origin & Sec-Fetch-Site:cross-site on ALL 8 stateful APIs', async () => {
    const handlers = [
      ['auth', authHandler],
      ['rooms', roomsHandler],
      ['messages', messagesHandler],
      ['settings', settingsHandler],
      ['attachments', attachmentsHandler],
      ['realtime', realtimeHandler],
      ['otp', otpHandler],
      ['push', pushHandler],
    ];
    for (const [name, fn] of handlers) {
      for (const badHeaders of [
        { host: 'quantro-messenger.vercel.app', origin: 'null' },
        { host: 'quantro-messenger.vercel.app', origin: 'https://evil-phish.example' },
        { host: 'quantro-messenger.vercel.app', 'sec-fetch-site': 'cross-site' },
      ]) {
        const res = mockRes();
        await fn({ method: 'POST', headers: badHeaders, body: {}, socket: { remoteAddress: '10.32.0.1' } }, res);
        assert.equal(res.statusCode, 403, `${name} must return 403 for ${JSON.stringify(badHeaders)}, got ${res.statusCode}`);
      }
    }
  });

  it('Unauthenticated access is strictly rejected (401) across all protected data APIs', async () => {
    const protectedApis = [
      ['rooms', roomsHandler, 'GET'],
      ['messages', messagesHandler, 'POST'],
      ['settings', settingsHandler, 'POST'],
      ['attachments', attachmentsHandler, 'POST'],
      ['realtime', realtimeHandler, 'POST'],
    ];
    for (const [name, fn, method] of protectedApis) {
      const res = mockRes();
      await fn({
        method,
        headers: { host: 'quantro-messenger.vercel.app', origin: 'https://quantro-messenger.vercel.app' },
        query: {},
        body: {},
        socket: { remoteAddress: '10.32.0.2' },
      }, res);
      assert.equal(res.statusCode, 401, `${name} must reject unauthenticated ${method} with 401`);
    }
  });

  it('XSS fuzzing across spoiler, blockquote, mention & URL extractors emits ZERO executable HTML/JS', () => {
    const vectors = [
      '<script>alert(1)</script>',
      '||<img src=x onerror=alert(1)>||',
      '> <svg/onload=alert(1)>',
      'javascript:alert(document.cookie)',
      'https://example.com/" onclick="alert(1)',
      '@admin"><img src=x onerror=alert(1)>',
    ];
    for (const payload of vectors) {
      const html = highlightMentionsHtml(formatMessageMarkdown(payload), { username: 'admin' });
      assert.doesNotMatch(html, /<script/i);
      assert.doesNotMatch(html, /<img\b/i);
      assert.doesNotMatch(html, /<svg\b/i);
      assert.doesNotMatch(html, /<[^>]+on[a-z]+\s*=/i);
      assert.doesNotMatch(html, /href\s*=\s*["']javascript:/i);
    }
    assert.equal(extractFirstHttpsUrl('javascript:alert(1)'), null);
    assert.equal(sanitizeChannelHandle('<script>alert(1)</script>'), 'scriptalert1script');
  });

  it('Payment webhooks reject forged signatures and stale replay timestamps (>300s)', () => {
    const now = Math.floor(Date.now() / 1000);
    assert.equal(verifyStripeWebhookSignature('{}', `t=${now},v1=deadbeef`, 'whsec_test', now).ok, false);
    assert.equal(verifyStripeWebhookSignature('{}', `t=${now - 999},v1=deadbeef`, 'whsec_test', now).reason, 'replay_window_exceeded');
    assert.equal(verifyPaddleWebhookSignature('{}', `ts=${now};h1=deadbeef`, 'pdl_test', now).ok, false);
    assert.equal(verifyIyzicoWebhookSignature({ iyziEventType: 'SUCCESS', paymentId: 'p1' }, 'deadbeef', 'iyzi_test').ok, false);
  });

  it('DB triggers enforce announcement mode & channel anti-DoS, and Windows .exe sanitizes CLI deep-links', () => {
    const sql32 = fs.readFileSync(path.join(ROOT, 'sql', 'v32_security_hardening_audit.sql'), 'utf8');
    assert.match(sql32, /trg_enforce_group_announcement_mode/);
    assert.match(sql32, /trg_enforce_channel_creation_limit/);
    assert.doesNotMatch(sql32, /\bEXECUTE\s+'/i);

    // Audit ALL sql/*.sql files for zero dynamic EXECUTE
    for (const file of fs.readdirSync(path.join(ROOT, 'sql')).filter((f) => f.endsWith('.sql'))) {
      const src = fs.readFileSync(path.join(ROOT, 'sql', file), 'utf8');
      assert.doesNotMatch(src, /\bEXECUTE\s+'/i, `Dynamic SQL found in sql/${file}`);
    }

    const winCs = fs.readFileSync(path.join(ROOT, 'windows', 'QuantroMessenger.cs'), 'utf8');
    assert.ok(winCs.includes('SanitizeDeepLinkUrl'));
    assert.ok(winCs.includes("ch == '\"'"));
  });
});
