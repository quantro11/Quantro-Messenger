import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

import {
  buildGroupInviteUrl,
  compressImageFile,
  extractRoomSharedItems,
  formatPlaybackRate,
  highlightMentionsHtml,
  insertMentionAtCursor,
  matchMentionQuery,
  nextPlaybackRate,
} from '../js/chat-ergonomics.js';
import roomsHandler from '../api/rooms.js';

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

describe('Quantro v26.3 — Shared Gallery, @Mentions, Voice Controls, Image Compression & Group Admin', () => {
  it('extractRoomSharedItems categorizes media, docs, and deduplicated links while skipping deleted messages', () => {
    const msgs = [
      { id: 'm1', attachment_url: 'r/a.qenc', attachment_type: 'image', attachment_name: 'tatil.jpg', attachment_size: 40000, sender: 'Ada' },
      { id: 'm2', attachment_url: 'r/b.qenc', attachment_type: 'file', attachment_name: 'sozlesme.pdf', attachment_size: 120000, sender: 'Can' },
      { id: 'm3', plaintext: 'Şuraya bak: https://quantro-messenger.vercel.app/tanitim ve https://quantro-messenger.vercel.app/tanitim.', sender: 'Ada' },
      { id: 'm4', deleted: true, attachment_url: 'r/del.qenc', attachment_type: 'image', plaintext: 'https://evil.example.com' },
    ];
    const res = extractRoomSharedItems(msgs, { 'r/a.qenc': 'blob:img1' });
    assert.equal(res.media.length, 1);
    assert.equal(res.media[0].blobUrl, 'blob:img1');
    assert.equal(res.docs.length, 1);
    assert.equal(res.docs[0].name, 'sozlesme.pdf');
    assert.equal(res.links.length, 1);
    assert.equal(res.links[0].host, 'quantro-messenger.vercel.app');
  });

  it('matchMentionQuery, insertMentionAtCursor, and highlightMentionsHtml handle @mentions safely', () => {
    const members = [
      { user_id: 'u1', username: 'faruk_38', display_name: 'Faruk' },
      { user_id: 'u2', username: 'onur', display_name: 'Onur Kaya' },
    ];
    const hit = matchMentionQuery('Selam @on', 9, members);
    assert.ok(hit);
    assert.equal(hit.items.length, 1);
    assert.equal(hit.items[0].username, 'onur');

    const inserted = insertMentionAtCursor('Selam @on', 9, hit.items[0]);
    assert.equal(inserted.value, 'Selam @onur ');

    const html = highlightMentionsHtml('Selam @onur ve <a href="mailto:a@b.com">mail</a> @faruk_38', { username: 'onur' });
    assert.ok(html.includes('<span class="msg-mention msg-mention-me">@onur</span>'));
    assert.ok(html.includes('<span class="msg-mention">@faruk_38</span>'));
    assert.ok(html.includes('<a href="mailto:a@b.com">mail</a>'));
  });

  it('nextPlaybackRate cycles 1x -> 1.5x -> 2x -> 1x and buildGroupInviteUrl formats clean join URL', () => {
    assert.equal(nextPlaybackRate(1), 1.5);
    assert.equal(nextPlaybackRate(1.5), 2);
    assert.equal(nextPlaybackRate(2), 1);
    assert.equal(formatPlaybackRate(1.5), '1.5x');
    assert.equal(formatPlaybackRate(2), '2x');
    assert.equal(buildGroupInviteUrl('https://quantro-messenger.vercel.app/', 'abcdef1234567890'), 'https://quantro-messenger.vercel.app/?join=abcdef1234567890');
  });

  it('compressImageFile falls back safely when canvas is unavailable in Node', async () => {
    const dummy = { name: 'a.png', type: 'image/png', size: 12345 };
    const out = await compressImageFile(dummy, { rotateDeg: 90, hd: false });
    assert.equal(out.file, dummy);
    assert.equal(out.originalBytes, 12345);
  });

  it('sql/v28_group_admin_controls.sql enforces auth.uid(), parameterized RPCs, zero dynamic SQL, and migrate registration', () => {
    const sql = fs.readFileSync(path.join(ROOT, 'sql', 'v28_group_admin_controls.sql'), 'utf8');
    assert.match(sql, /auth\.uid\(\)/);
    assert.match(sql, /CREATE OR REPLACE FUNCTION public\.get_group_admin_info/i);
    assert.match(sql, /CREATE OR REPLACE FUNCTION public\.set_group_member_role/i);
    assert.match(sql, /CREATE OR REPLACE FUNCTION public\.set_group_announcement_mode/i);
    assert.match(sql, /CREATE OR REPLACE FUNCTION public\.rotate_group_invite_code/i);
    assert.match(sql, /CREATE OR REPLACE FUNCTION public\.join_group_by_invite_code/i);
    assert.doesNotMatch(sql, /\bEXECUTE\s+'/i);
    assert.doesNotMatch(sql, /USING\s*\(\s*true\s*\)/i);

    const mig = fs.readFileSync(path.join(ROOT, 'scripts', 'migrate.mjs'), 'utf8');
    assert.ok(mig.includes('v28_group_admin_controls.sql'));
  });

  it('api/rooms.js protects all v28 group admin endpoints with 401 when unauthenticated', async () => {
    const reqs = [
      { method: 'GET', query: { resource: 'group_admin', room_id: '11111111-1111-4111-8111-111111111111' } },
      { method: 'POST', body: { action: 'set_member_role', room_id: '11111111-1111-4111-8111-111111111111', user_id: '22222222-2222-4222-8222-222222222222', role: 'admin' } },
      { method: 'POST', body: { action: 'set_announcement_mode', room_id: '11111111-1111-4111-8111-111111111111', only_admins: true } },
      { method: 'POST', body: { action: 'rotate_invite_code', room_id: '11111111-1111-4111-8111-111111111111' } },
      { method: 'POST', body: { action: 'join_by_invite', code: 'abcdef1234567890' } },
    ];
    for (const r of reqs) {
      const res = mockRes();
      await roomsHandler({
        ...r,
        headers: { host: 'quantro-messenger.vercel.app', origin: 'https://quantro-messenger.vercel.app' },
      }, res);
      assert.equal(res.statusCode, 401);
    }
  });
});
