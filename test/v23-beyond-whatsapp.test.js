import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

import {
  consumeInviteJtiDistributed,
  createSignedInviteToken,
  verifySignedInviteToken,
} from '../api/_security.js';
import {
  WORKSPACE_PROFILES,
  buildTaskCardPayload,
  buildTaskTogglePayload,
  computeTaskProgress,
  extractInviteTokenFromInput,
  filterRoomsByWorkspace,
  formatShieldWatermark,
  getRoomWorkspace,
  isRoomMutedByWorkspace,
  isRoomShielded,
  isScreenshotShortcut,
  parseTaskCardPayload,
  parseTaskTogglePayload,
  searchLocalIndex,
  summarizeVoiceTranscript,
  upsertLocalSearchEntry,
} from '../js/pro-features.js';

const ROOT = path.resolve(import.meta.dirname, '..');

describe('Quantro v23.0 — Beyond-WhatsApp Value Suite (Workspaces, E2EE Tasks, Global Search, Ephemeral Invites & Shielded Rooms)', () => {
  it('1. Multi-Workspace Profiles filter rooms cleanly and enforce per-workspace mute rules', () => {
    assert.equal(WORKSPACE_PROFILES.length, 4);
    const prefs = {
      room_workspaces: { 'r-work': 'work', 'r-fam': 'family' },
      muted_workspaces: { work: true, family: false, personal: false },
    };
    const rooms = [
      { room_id: 'r-work', room_name: 'Proje Ekibi' },
      { room_id: 'r-fam', room_name: 'Aile' },
      { room_id: 'r-def', room_name: 'Kişisel' },
    ];
    assert.equal(getRoomWorkspace('r-work', prefs), 'work');
    assert.equal(getRoomWorkspace('r-def', prefs), 'personal');
    assert.equal(filterRoomsByWorkspace(rooms, 'all', prefs).length, 3);
    assert.deepEqual(filterRoomsByWorkspace(rooms, 'work', prefs).map((r) => r.room_id), ['r-work']);
    assert.deepEqual(filterRoomsByWorkspace(rooms, 'family', prefs).map((r) => r.room_id), ['r-fam']);
    assert.equal(isRoomMutedByWorkspace('r-work', prefs), true);
    assert.equal(isRoomMutedByWorkspace('r-fam', prefs), false);
  });

  it('2. Encrypted In-Chat Mini Task / Decision Cards build, parse, toggle and compute live progress', () => {
    const raw = buildTaskCardPayload({
      id: 'task-1',
      title: 'v23 Yayın Kontrolü',
      assignee: '@elif',
      dueDate: '2026-12-20',
      items: ['Testleri geçir', 'APK imzala', 'Canlıya al'],
    });
    const card = parseTaskCardPayload(JSON.parse(raw));
    assert.equal(card?.title, 'v23 Yayın Kontrolü');
    assert.equal(card?.assignee, '@elif');
    assert.equal(card?.items.length, 3);

    const toggleRaw = buildTaskTogglePayload({ taskId: 'task-1', itemId: 'i1', done: true, by: 'Elif' });
    const toggle = parseTaskTogglePayload(JSON.parse(toggleRaw));
    assert.equal(toggle?.taskId, 'task-1');
    assert.equal(toggle?.done, true);

    const prog = computeTaskProgress(card.items, { i1: true, i3: true });
    assert.equal(prog.doneCount, 2);
    assert.equal(prog.total, 3);
    assert.equal(prog.percent, 67);
    assert.equal(prog.items[0].done, true);
    assert.equal(prog.items[1].done, false);
    assert.equal(prog.items[2].done, true);
  });

  it('3. On-Device Global E2EE & Voice Transcript Search indexes Turkish text & summarizes voice transcripts', () => {
    let idx = [];
    idx = upsertLocalSearchEntry(idx, {
      msgId: 'm1',
      roomId: 'r1',
      roomName: 'Proje Ekibi',
      senderName: 'Ada',
      kind: 'voice',
      text: 'Yarın sabah İstanbul toplantısında kuantum şifreleme raporunu sunacağız. Lütfen slaytları akşam kontrol et.',
      ts: 1000,
    });
    idx = upsertLocalSearchEntry(idx, {
      msgId: 'm2',
      roomId: 'r2',
      roomName: 'Aile',
      senderName: 'Can',
      kind: 'text',
      text: 'Akşam yemeğinde buluşalım mı?',
      ts: 2000,
    });
    idx = upsertLocalSearchEntry(idx, {
      msgId: 'm3',
      roomId: 'r1',
      roomName: 'Proje Ekibi',
      senderName: 'Ada',
      kind: 'task',
      text: 'Kuantum güvenlik testleri tamamlandı',
      ts: 3000,
    });

    const voiceHits = searchLocalIndex(idx, 'istanbul kuantum', 'voice');
    assert.equal(voiceHits.length, 1);
    assert.equal(voiceHits[0].msgId, 'm1');

    const allQuant = searchLocalIndex(idx, 'kuantum', 'all');
    assert.equal(allQuant.length, 2);
    assert.equal(allQuant[0].msgId, 'm3'); // newest first

    const summary = summarizeVoiceTranscript('Yarın sabah İstanbul toplantısında kuantum şifreleme raporunu sunacağız. Lütfen slaytları akşam kontrol et.');
    assert.ok(summary.includes('2 cümle'));
  });

  it('4. Ephemeral Phone-Free Invite Tokens encrypt phone/UID under AES-256-GCM, enforce expiry & single-use', async () => {
    const nowSec = Math.floor(Date.now() / 1000);
    const created = createSignedInviteToken(
      { uid: 'u-123', phone: '+905551112233', alias: 'Quantro Kurucu', ttlSec: 900, oneTime: true },
      nowSec,
    );
    assert.ok(created.token.startsWith('QINV1.'));
    // Zero phone leakage in token string
    assert.equal(created.token.includes('5551112233'), false);
    assert.equal(created.token.includes('u-123'), false);

    // URL extraction
    const extracted = extractInviteTokenFromInput(`https://quantro-messenger.vercel.app/?invite=${created.token}`);
    assert.equal(extracted, created.token);

    // Valid verification & tamper rejection
    const decoded = verifySignedInviteToken(created.token, nowSec + 10);
    assert.equal(decoded?.phone, '+905551112233');
    assert.equal(decoded?.alias, 'Quantro Kurucu');
    assert.equal(decoded?.oneTime, true);

    assert.equal(verifySignedInviteToken(created.token, nowSec + 901), null, 'Expired invite must be rejected');
    assert.equal(verifySignedInviteToken(created.token.slice(0, -3) + 'AAA', nowSec + 10), null, 'Tampered invite must fail GCM auth');

    // Single-use consumption prevents replay
    assert.equal(await consumeInviteJtiDistributed(decoded.jti, 600), true);
    assert.equal(await consumeInviteJtiDistributed(decoded.jti, 600), false, 'One-time invite replay must be rejected');
  });

  it('5. Shielded Secret Room Guard, Android FLAG_SECURE bridge & Strict CSP/Zero-Leak compliance', () => {
    assert.equal(isRoomShielded('r1', { shielded_rooms: { r1: true } }), true);
    assert.equal(isRoomShielded('r2', { shielded_rooms: { r1: true } }), false);
    assert.equal(isRoomShielded('r2', { global_screen_shield: true }), true);
    assert.equal(isScreenshotShortcut({ key: 'PrintScreen' }), true);
    assert.equal(isScreenshotShortcut({ metaKey: true, shiftKey: true, key: '4' }), true);
    assert.equal(isScreenshotShortcut({ key: 'a' }), false);

    const wm = formatShieldWatermark({ username: 'ada' }, new Date(2026, 11, 16, 10, 30));
    assert.ok(wm.includes('@ada') && wm.includes('GİZLİ ODA'));

    const javaSrc = fs.readFileSync(
      path.join(ROOT, 'android', 'src', 'com', 'quantro', 'messenger', 'MainActivity.java'),
      'utf8',
    );
    assert.ok(javaSrc.includes('WindowManager.LayoutParams.FLAG_SECURE'));
    assert.ok(javaSrc.includes('public boolean setScreenShield('));

    const html = fs.readFileSync(path.join(ROOT, 'index.html'), 'utf8');
    assert.ok(html.includes('id="workspace-switcher-bar"'));
    assert.ok(html.includes('id="task-card-overlay"'));
    assert.ok(html.includes('id="global-search-overlay"'));
    assert.ok(html.includes('id="nc-pane-invite"'));
    assert.ok(html.includes('id="shield-privacy-curtain"'));

    const proSrc = fs.readFileSync(path.join(ROOT, 'js', 'pro-features.js'), 'utf8');
    assert.equal(/\bon(click|input|change|submit)\s*=/i.test(proSrc), false);
    assert.equal(/\b(eval|Function|alert|confirm|prompt)\s*\(/.test(proSrc), false);
    assert.equal(/supabase\.co/i.test(proSrc), false);
  });

  it('6. View-Once messages have ZERO countdown / time limit (stay open until explicitly closed)', () => {
    const appSrc = fs.readFileSync(path.join(ROOT, 'js', 'app.js'), 'utf8');
    assert.equal(appSrc.includes('startViewOnceCountdown'), false, 'View-once messages must not enforce a countdown timer');
    const html = fs.readFileSync(path.join(ROOT, 'index.html'), 'utf8');
    assert.ok(html.includes('vo-progress-track hidden'), 'Countdown progress bar should be hidden');
  });
});
