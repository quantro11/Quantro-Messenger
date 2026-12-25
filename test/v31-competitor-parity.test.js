import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

import {
  buildMessageInfoSummary,
  buildSilentMessagePayload,
  detectSimpleLanguage,
  findFirstUnreadMessageId,
  sanitizeChannelHandle,
} from '../js/competitor-parity.js';
import { formatMessageMarkdown } from '../js/chat-features.js';
import roomsHandler from '../api/rooms.js';
import settingsHandler from '../api/settings.js';

const ROOT = path.resolve(import.meta.dirname, '..');

function mockRes() {
  const headers = {};
  return {
    statusCode: 200,
    body: null,
    setHeader(k, v) { headers[k.toLowerCase()] = v; },
    getHeader(k) { return headers[k.toLowerCase()]; },
    status(code) { this.statusCode = code; return this; },
    json(obj) { this.body = obj; return this; },
  };
}

describe('Quantro v27.0 — Broadcast Channels, Spoiler/Quote Markdown, Translation, Silent Send & Video Note', () => {
  it('formatMessageMarkdown renders ||spoiler|| and > quote safely without XSS', () => {
    const html = formatMessageMarkdown('Dikkat ||gizli <script>x</script>|| ve\n> alıntı satırı');
    assert.ok(html.includes('class="msg-spoiler"'));
    assert.ok(html.includes('data-action="reveal-spoiler"'));
    assert.ok(html.includes('<blockquote class="msg-quote">alıntı satırı</blockquote>'));
    assert.ok(!html.includes('<script>'));
  });

  it('sanitizeChannelHandle, buildSilentMessagePayload, buildMessageInfoSummary, detectSimpleLanguage & unread finder work accurately', () => {
    assert.equal(sanitizeChannelHandle('@Quantro_News!'), 'quantro_news');
    assert.equal(sanitizeChannelHandle('ab'), null);

    const silent = JSON.parse(buildSilentMessagePayload('Gece rahatsız etmeden not'));
    assert.equal(silent.__qrsa_type, 'silent');
    assert.equal(silent.silent, true);

    const info = buildMessageInfoSummary({ id: 'm1', sender: 'Onur', created_at: '2026-12-25T10:00:00Z' }, { tickState: 'read' });
    assert.match(info.status, /Okundu/);
    assert.match(info.encryption, /ML-KEM-768/);

    assert.equal(detectSimpleLanguage('Merhaba nasılsın? Güzel!'), 'tr');
    assert.equal(detectSimpleLanguage('Hello world'), 'en');

    const firstUnread = findFirstUnreadMessageId([
      { id: 'm1', sender_id: 'other', created_at: '2026-12-25T10:00:00Z' },
      { id: 'm2', sender_id: 'me', created_at: '2026-12-25T10:05:00Z' },
      { id: 'm3', sender_id: 'other', created_at: '2026-12-25T10:06:00Z' },
    ], '2026-12-25T10:01:00Z', 'me');
    assert.equal(firstUnread, 'm3');
  });

  it('sql/v31_channels_and_rich_features.sql enforces FORCE RLS, auth.uid(), zero dynamic SQL, and migrate registration', () => {
    const sql = fs.readFileSync(path.join(ROOT, 'sql', 'v31_channels_and_rich_features.sql'), 'utf8');
    assert.match(sql, /ALTER TABLE public\.broadcast_channels FORCE ROW LEVEL SECURITY/i);
    assert.match(sql, /ALTER TABLE public\.channel_subscribers FORCE ROW LEVEL SECURITY/i);
    assert.match(sql, /ALTER TABLE public\.channel_posts FORCE ROW LEVEL SECURITY/i);
    assert.match(sql, /auth\.uid\(\)/);
    assert.doesNotMatch(sql, /\bEXECUTE\s+'/i);
    assert.doesNotMatch(sql, /USING\s*\(\s*true\s*\)/i);

    const mig = fs.readFileSync(path.join(ROOT, 'scripts', 'migrate.mjs'), 'utf8');
    assert.ok(mig.includes('v31_channels_and_rich_features.sql'));
  });

  it('api/rooms.js channels & api/settings.js translate_text enforce 401 authentication', async () => {
    for (const req of [
      { method: 'GET', query: { resource: 'channels' } },
      { method: 'POST', body: { action: 'channel_create', handle: 'quantro', title: 'Quantro' } },
      { method: 'POST', body: { action: 'channel_post', channel_id: '11111111-1111-4111-8111-111111111111', content: 'Hi' } },
    ]) {
      const res = mockRes();
      await roomsHandler({ ...req, headers: { host: 'quantro-messenger.vercel.app', origin: 'https://quantro-messenger.vercel.app' } }, res);
      assert.equal(res.statusCode, 401);
    }

    const resTr = mockRes();
    await settingsHandler({
      method: 'POST',
      headers: { host: 'quantro-messenger.vercel.app', origin: 'https://quantro-messenger.vercel.app' },
      body: { action: 'translate_text', text: 'Hello', from: 'en', to: 'tr' },
    }, resTr);
    assert.equal(resTr.statusCode, 401);
  });
});
