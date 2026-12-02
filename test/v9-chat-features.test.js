import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

import roomsHandler, { resolveMuteDuration } from '../api/rooms.js';
import messagesHandler from '../api/messages.js';
import healthHandler from '../api/health.js';
import {
  EMOJI_CATEGORIES,
  buildContactCardPayload,
  buildLocationCardPayload,
  buildSingleRoomExportText,
  filterRoomsForSidebar,
  formatDateDividerLabel,
  formatMessageMarkdown,
  formatMuteUntilLabel,
  isRoomLocked,
  isRoomMuted,
} from '../js/chat-features.js';
import { hashSecretCodePBKDF2, verifySecretCodePBKDF2 } from '../js/wp-extras.js';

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

test('v9 Markdown formatter safely renders *bold*, _italic_, ~strike~, `code`, https links and blocks XSS / javascript: URLs', () => {
  const safe = formatMessageMarkdown('Merhaba *dünya* _italik_ ~eski~ `const x = <1>` https://quantro.app/test');
  assert.ok(safe.includes('<strong>dünya</strong>'));
  assert.ok(safe.includes('<em>italik</em>'));
  assert.ok(safe.includes('<del>eski</del>'));
  assert.ok(safe.includes('<code>const x = &lt;1&gt;</code>'));
  assert.ok(safe.includes('href="https://quantro.app/test"'));
  assert.ok(safe.includes('rel="noopener noreferrer"'));

  const xss = formatMessageMarkdown('<img src=x onerror=alert(1)> javascript:alert(2) *<script>evil()</script>*');
  assert.equal(xss.includes('<img'), false);
  assert.equal(xss.includes('<script>'), false);
  assert.equal(xss.includes('href="javascript:'), false);
  assert.ok(xss.includes('&lt;script&gt;'));
});

test('v9 Date dividers, Mute Duration resolver, and Mute status expiry work accurately', () => {
  const now = new Date('2026-12-02T15:00:00Z');
  assert.equal(formatDateDividerLabel(new Date('2026-12-02T09:00:00Z'), now), 'Bugün');
  assert.equal(formatDateDividerLabel(new Date('2026-12-01T18:00:00Z'), now), 'Dün');
  assert.match(formatDateDividerLabel(new Date('2026-11-10T10:00:00Z'), now), /2026/);

  const m8 = resolveMuteDuration('8h', 1_700_000_000_000);
  assert.equal(m8.muted, true);
  assert.equal(new Date(m8.mutedUntil).getTime(), 1_700_000_000_000 + 8 * 3600 * 1000);

  const m1w = resolveMuteDuration('1w', 1_700_000_000_000);
  assert.equal(new Date(m1w.mutedUntil).getTime(), 1_700_000_000_000 + 7 * 86400 * 1000);

  assert.deepEqual(resolveMuteDuration('always'), { muted: true, mutedUntil: null, clearUntil: true });
  assert.deepEqual(resolveMuteDuration('off'), { muted: false, mutedUntil: null, clearUntil: true });

  // Expired muted_until automatically reports unmuted
  const expiredRoom = { muted: true, muted_until: '2020-01-01T00:00:00Z' };
  assert.equal(isRoomMuted(expiredRoom, Date.now()), false);
  assert.equal(formatMuteUntilLabel(expiredRoom, Date.now()), 'Bildirimler açık');

  const activeMuted = { muted: true, muted_until: null };
  assert.equal(isRoomMuted(activeMuted, Date.now()), true);
  assert.equal(formatMuteUntilLabel(activeMuted, Date.now()), 'Her zaman sessiz');
});

test('v9 Sidebar room filters cleanly isolate Locked, Archived, Unread (including marked_unread), Favorites, Groups, Pinned, and Custom Lists', () => {
  const rooms = [
    { room_id: 'r1', room_name: 'Ada', is_direct: true, pinned: true, favorite: true, archived: false, locked: false, marked_unread: false, unread_count: 0 },
    { room_id: 'r2', room_name: 'Kaan', is_direct: true, pinned: false, favorite: false, archived: false, locked: false, marked_unread: true, unread_count: 0 },
    { room_id: 'r3', room_name: 'Ekip', is_direct: false, pinned: false, favorite: false, archived: false, locked: false, marked_unread: false, unread_count: 3 },
    { room_id: 'r4', room_name: 'Arşiv', is_direct: true, pinned: false, favorite: false, archived: true, locked: false, marked_unread: false, unread_count: 0 },
    { room_id: 'r5', room_name: 'Gizli', is_direct: true, pinned: false, favorite: false, archived: false, locked: true, marked_unread: false, unread_count: 1 },
  ];
  const getUnread = (r) => r.unread_count;

  assert.deepEqual(filterRoomsForSidebar({ rooms, getUnread }).map((r) => r.room_id), ['r1', 'r2', 'r3']);
  assert.deepEqual(filterRoomsForSidebar({ rooms, activeFilter: '__unread__', getUnread }).map((r) => r.room_id), ['r2', 'r3']);
  assert.deepEqual(filterRoomsForSidebar({ rooms, activeFilter: '__favorites__', getUnread }).map((r) => r.room_id), ['r1']);
  assert.deepEqual(filterRoomsForSidebar({ rooms, activeFilter: '__groups__', getUnread }).map((r) => r.room_id), ['r3']);
  assert.deepEqual(filterRoomsForSidebar({ rooms, activeFilter: '__pinned__', getUnread }).map((r) => r.room_id), ['r1']);
  assert.deepEqual(filterRoomsForSidebar({ rooms, showArchived: true, getUnread }).map((r) => r.room_id), ['r4']);
  assert.deepEqual(filterRoomsForSidebar({ rooms, showLocked: true, getUnread }).map((r) => r.room_id), ['r5']);

  assert.equal(isRoomLocked(rooms[4], {}), true);
  assert.equal(isRoomLocked(rooms[0], { locked_room_ids: ['r1'] }), true);
});

test('v9 Chat Lock PBKDF2-SHA256 secret code hashing & verification supports both numeric PINs and alphanumeric secret codes', async () => {
  const hash = await hashSecretCodePBKDF2('quantro2026');
  assert.ok(hash.startsWith('pbkdf2_sc_v1:'));
  assert.equal(hash.includes('quantro2026'), false);
  assert.equal(await verifySecretCodePBKDF2('quantro2026', hash), true);
  assert.equal(await verifySecretCodePBKDF2('wrongcode', hash), false);
  await assert.rejects(() => hashSecretCodePBKDF2('123'), /4-24/);
});

test('v9 Contact card, Location card, Single-Room Export, and Offline Emoji Picker work cleanly', () => {
  const contact = JSON.parse(buildContactCardPayload('Ahmet Yılmaz', '+905321234567'));
  assert.equal(contact.__qrsa_type, 'contact');
  assert.equal(contact.phone, '+905321234567');
  assert.throws(() => buildContactCardPayload('A', 'bad-phone'));

  const loc = JSON.parse(buildLocationCardPayload('Kadıköy', '41.0082', '28.9784'));
  assert.equal(loc.__qrsa_type, 'location');
  assert.equal(loc.lat, 41.0082);
  assert.throws(() => buildLocationCardPayload('Bad', '999', '0'));

  const txt = buildSingleRoomExportText({
    room: { is_direct: true, other_name: 'Ada' },
    myName: 'Faruk',
    messages: [
      { created_at: '2026-12-02T12:00:00Z', mine: true, plaintext: 'Selam' },
      { created_at: '2026-12-02T12:01:00Z', mine: false, sender: 'Ada', deleted: true },
    ],
  });
  assert.ok(txt.includes('Faruk: Selam'));
  assert.ok(txt.includes('[Bu mesaj silindi]'));
  assert.ok(EMOJI_CATEGORIES.length >= 4);
});

test('v9 BFF APIs enforce auth on delete_room / clear_room / delete_for_me / star / bulk_delete, and health reports v9.0.0', async () => {
  const hRes = createMockRes();
  healthHandler({ method: 'GET' }, hRes);
  assert.equal(hRes.statusCode, 200);
  assert.match(hRes.body.version, /^(9|10)\.\d+\.\d+$/);
  assert.equal(hRes.body.capabilities.full_chat_controls, true);

  for (const act of ['clear_room', 'delete_room', 'pin_message', 'unpin_message']) {
    const res = createMockRes();
    await roomsHandler({ method: 'POST', headers: {}, socket: { remoteAddress: '10.9.0.1' }, body: { action: act } }, res);
    assert.equal(res.statusCode, 401, `rooms action ${act} must require auth`);
  }
  for (const act of ['delete_for_me', 'star', 'bulk_delete']) {
    const res = createMockRes();
    await messagesHandler({ method: 'POST', headers: {}, socket: { remoteAddress: '10.9.0.2' }, body: { action: act } }, res);
    assert.equal(res.statusCode, 401, `messages action ${act} must require auth`);
  }
});

test('v9 SQL migration (v9_chat_features.sql & full_bootstrap.sql) enforces FORCE RLS, auth.uid(), and all v9 RPCs', () => {
  const v9Sql = fs.readFileSync(path.join(ROOT, 'sql/v9_chat_features.sql'), 'utf8');
  const fullSql = fs.readFileSync(path.join(ROOT, 'sql/full_bootstrap.sql'), 'utf8');
  const required = [
    'FORCE ROW LEVEL SECURITY',
    'auth.uid()',
    'public.hidden_messages',
    'public.starred_messages',
    'public.pinned_room_messages',
    'set_room_state_v9',
    'clear_my_room',
    'delete_my_room',
    'hide_message_for_me',
    'toggle_star_message',
    'list_starred_messages',
    'pin_room_message',
    'unpin_room_message',
    'get_room_pin',
    'get_room_messages_for_me',
  ];
  for (const tok of required) {
    assert.ok(v9Sql.includes(tok), `sql/v9_chat_features.sql missing ${tok}`);
    assert.ok(fullSql.includes(tok), `sql/full_bootstrap.sql missing ${tok}`);
  }
  assert.equal(/\bEXECUTE\s+format\s*\(/i.test(v9Sql), false);
  assert.equal(/\bEXECUTE\s+'/i.test(v9Sql), false);
});
