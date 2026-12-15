import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';

import updatesHandler from '../api/updates.js';
import {
  BUILTIN_STICKER_PACKS,
  buildStickerPayload,
  extractWastickersZip,
  isValidStickerDataUrl,
  parseStickerPayload,
} from '../js/sticker-engine.js';
import {
  DEFAULT_QUICK_TEMPLATES,
  createScheduledMessageItem,
  getDueScheduledMessages,
  isWithinQuietHours,
  matchQuickTemplates,
  mergeQuickTemplates,
  normalizeTemplateCommand,
} from '../js/pro-features.js';

const ROOT = path.resolve(import.meta.dirname, '..');

function mockRes() {
  const headers = {};
  return {
    statusCode: 200,
    headers,
    body: null,
    ended: false,
    setHeader(k, v) { headers[k.toLowerCase()] = v; },
    getHeader(k) { return headers[k.toLowerCase()]; },
    status(code) { this.statusCode = code; return this; },
    json(obj) { this.body = obj; return this; },
    end() { this.ended = true; return this; },
  };
}

function buildMinimalZip(entries) {
  const localParts = [];
  const centralParts = [];
  let offset = 0;

  for (const { name, data, deflate = false } of entries) {
    const nameBytes = Buffer.from(name, 'utf8');
    const raw = Buffer.isBuffer(data) ? data : Buffer.from(data);
    const compressed = deflate ? zlib.deflateRawSync(raw) : raw;
    const method = deflate ? 8 : 0;

    const local = Buffer.alloc(30 + nameBytes.length);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(0, 6);
    local.writeUInt16LE(method, 8);
    local.writeUInt32LE(0, 14);
    local.writeUInt32LE(compressed.length, 18);
    local.writeUInt32LE(raw.length, 22);
    local.writeUInt16LE(nameBytes.length, 26);
    local.writeUInt16LE(0, 28);
    nameBytes.copy(local, 30);

    localParts.push(local, compressed);

    const central = Buffer.alloc(46 + nameBytes.length);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(20, 4);
    central.writeUInt16LE(20, 6);
    central.writeUInt16LE(0, 8);
    central.writeUInt16LE(method, 10);
    central.writeUInt32LE(0, 16);
    central.writeUInt32LE(compressed.length, 20);
    central.writeUInt32LE(raw.length, 24);
    central.writeUInt16LE(nameBytes.length, 28);
    central.writeUInt16LE(0, 30);
    central.writeUInt16LE(0, 32);
    central.writeUInt32LE(offset, 42);
    nameBytes.copy(central, 46);
    centralParts.push(central);

    offset += local.length + compressed.length;
  }

  const centralBuf = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(centralBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...localParts, centralBuf, eocd]);
}

describe('Quantro v22.0 — Password Reset DB Chain, Mirror-Free Calls, Stickers, OTA & Pro Features', () => {
  it('SQL migration chain fixes 42P13 function return change, table names, and per-file resilience', () => {
    const v13 = fs.readFileSync(path.join(ROOT, 'sql', 'v13_production_hardening.sql'), 'utf8');
    const v14 = fs.readFileSync(path.join(ROOT, 'sql', 'v14_session_revocation.sql'), 'utf8');
    const v15 = fs.readFileSync(path.join(ROOT, 'sql', 'v15_high_scale_architecture.sql'), 'utf8');
    const v17 = fs.readFileSync(path.join(ROOT, 'sql', 'v17_ops_recovery_retention.sql'), 'utf8');
    const v20 = fs.readFileSync(path.join(ROOT, 'sql', 'v20_security_and_compliance.sql'), 'utf8');
    const migrate = fs.readFileSync(path.join(ROOT, 'scripts', 'migrate.mjs'), 'utf8');
    const authApi = fs.readFileSync(path.join(ROOT, 'api', 'auth.js'), 'utf8');

    assert.ok(v13.includes('DROP FUNCTION IF EXISTS public.set_my_account_password(TEXT)'));
    assert.ok(v14.includes('DROP FUNCTION IF EXISTS public.set_my_account_password(TEXT)'));
    assert.ok(v15.includes('ON public.hidden_messages'));
    assert.ok(v15.includes('ON public.room_typing'));
    assert.ok(v17.includes('DROP FUNCTION IF EXISTS public.reset_account_password_by_identifier(TEXT, TEXT)'));
    assert.ok(v17.includes('CREATE OR REPLACE FUNCTION public.reset_account_password_by_identifier'));
    assert.ok(v17.includes('DELETE FROM public.room_typing'));
    assert.ok(!v17.includes('DELETE FROM public.typing_indicators'));
    assert.ok(v20.includes('REFERENCES public.chat_users(id)'));
    assert.ok(v20.includes('REFERENCES public.chat_rooms(id)'));
    assert.ok(migrate.includes("NOTIFY pgrst, 'reload schema';"));
    assert.ok(migrate.includes('continuing remaining migrations'));
    assert.ok(authApi.includes('schema cache'));
  });

  it('Video calls disable mirroring completely and expose live front/back camera switching', () => {
    const css = fs.readFileSync(path.join(ROOT, 'css', 'styles.css'), 'utf8');
    const webrtc = fs.readFileSync(path.join(ROOT, 'js', 'webrtc-call.js'), 'utf8');
    const html = fs.readFileSync(path.join(ROOT, 'index.html'), 'utf8');

    assert.ok(/\.call-local-video[\s\S]*?transform:\s*none\s*!important/.test(css));
    assert.ok(!/\.call-local-video[\s\S]*?scaleX\s*\(\s*-1\s*\)/.test(css));
    assert.ok(webrtc.includes('mirrorLocalVideo = false'));
    assert.ok(webrtc.includes('async switchCamera('));
    assert.ok(html.includes('data-action="call-switch-cam"'));
  });

  it('api/updates exposes public CORS, OPTIONS preflight, live OTA build_id and absolute APK URLs', async () => {
    const resOpt = mockRes();
    await updatesHandler({ method: 'OPTIONS', headers: {}, socket: { remoteAddress: '10.22.0.1' } }, resOpt);
    assert.equal(resOpt.statusCode, 204);
    assert.equal(resOpt.headers['access-control-allow-origin'], '*');

    const resGet = mockRes();
    await updatesHandler({
      method: 'GET',
      headers: {},
      socket: { remoteAddress: '10.22.0.2' },
      query: { current: '22.0.0', ota: 'v22.0.0-oldbuild' },
    }, resGet);
    assert.equal(resGet.statusCode, 200);
    assert.equal(resGet.headers['access-control-allow-origin'], '*');
    assert.equal(resGet.body.ota_update_available, true);
    assert.equal(resGet.body.ota.requires_apk_update, false);
    assert.ok(Array.isArray(resGet.body.ota.assets) && resGet.body.ota.assets.includes('/js/sticker-engine.js'));
    assert.ok(resGet.body.apk.absolute_latest_url.startsWith('https://quantro-messenger.vercel.app/downloads/'));
  });

  it('Sticker Engine: built-in packs, XSS-safe data URL validator, payload codec & .wastickers ZIP extraction', async () => {
    assert.ok(BUILTIN_STICKER_PACKS.length >= 4);
    const totalBuiltins = BUILTIN_STICKER_PACKS.reduce((sum, p) => sum + p.stickers.length, 0);
    assert.ok(totalBuiltins >= 24);
    const firstSticker = BUILTIN_STICKER_PACKS[0].stickers[0];
    assert.ok(firstSticker?.dataUrl);

    // XSS & protocol blocking
    assert.equal(isValidStickerDataUrl('data:image/webp;base64,UklGRh4AAABXRUJQ'), true);
    assert.equal(isValidStickerDataUrl('javascript:alert(1)'), false);
    assert.equal(
      isValidStickerDataUrl(`data:image/svg+xml;base64,${Buffer.from('<svg><script>alert(1)</script></svg>').toString('base64')}`),
      false,
    );
    assert.equal(
      isValidStickerDataUrl(`data:image/svg+xml;base64,${Buffer.from('<svg onload="alert(1)"></svg>').toString('base64')}`),
      false,
    );

    // Payload codec round-trip
    const encoded = buildStickerPayload({
      id: firstSticker.id,
      name: firstSticker.name,
      pack: BUILTIN_STICKER_PACKS[0].name,
      dataUrl: firstSticker.dataUrl,
    });
    const decoded = parseStickerPayload(JSON.parse(encoded));
    assert.equal(decoded?.name, firstSticker.name);
    assert.equal(decoded?.pack, BUILTIN_STICKER_PACKS[0].name);
    assert.equal(parseStickerPayload({ __qrsa_type: 'other' }), null);

    // .wastickers ZIP parser (both STORE and DEFLATE entries + metadata)
    const fakeWebp = Buffer.from('RIFF\x18\x00\x00\x00WEBPVP8 \x0c\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00');
    const zipBuf = buildMinimalZip([
      { name: 'title.txt', data: 'WP Favori Paket', deflate: false },
      { name: 'author.txt', data: 'Quantro Kullanıcısı', deflate: true },
      { name: '01_selam.webp', data: fakeWebp, deflate: false },
      { name: '02_alkis.webp', data: fakeWebp, deflate: true },
      { name: 'tray_icon.png', data: Buffer.from([1, 2, 3]), deflate: false },
    ]);
    const entries = await extractWastickersZip(zipBuf.buffer.slice(zipBuf.byteOffset, zipBuf.byteOffset + zipBuf.byteLength));
    const titleEntry = entries.find((e) => e.filename === 'title.txt');
    const authorEntry = entries.find((e) => e.filename === 'author.txt');
    const webpEntries = entries.filter((e) => e.filename.endsWith('.webp'));
    assert.equal(new TextDecoder().decode(titleEntry.bytes), 'WP Favori Paket');
    assert.equal(new TextDecoder().decode(authorEntry.bytes), 'Quantro Kullanıcısı');
    assert.equal(webpEntries.length, 2);
    assert.equal(webpEntries[0].filename, '01_selam.webp');
    assert.equal(webpEntries[1].filename, '02_alkis.webp');
  });

  it('Pro features: scheduled messages, /command templates & overnight quiet hours', () => {
    const baseNow = Date.now();
    const soon = createScheduledMessageItem({
      roomId: 'room-1',
      roomName: 'Test',
      text: 'Zamanlı merhaba',
      sendAtMs: baseNow + 60_000,
    });
    const later = createScheduledMessageItem({
      roomId: 'room-1',
      roomName: 'Test',
      text: 'Gelecek mesaj',
      sendAtMs: baseNow + 600_000,
    });
    assert.throws(() => createScheduledMessageItem({
      roomId: 'room-1',
      roomName: 'Test',
      text: 'Geçmiş',
      sendAtMs: baseNow - 10_000,
    }));
    const { due, pending } = getDueScheduledMessages([soon, later], baseNow + 120_000);
    assert.equal(due.length, 1);
    assert.equal(due[0].id, soon.id);
    assert.equal(pending.length, 1);
    assert.equal(pending[0].id, later.id);

    assert.equal(normalizeTemplateCommand('Merhaba'), '/merhaba');
    assert.equal(normalizeTemplateCommand('bad!cmd<script>'), null);
    const merged = mergeQuickTemplates([{ cmd: '/iban', title: 'IBAN', text: 'TR00 0000' }]);
    assert.ok(merged.length >= DEFAULT_QUICK_TEMPLATES.length + 1);
    const matched = matchQuickTemplates('/to', merged);
    assert.ok(matched?.hits?.some((t) => t.cmd === '/toplanti'));

    // Overnight quiet hours 23:00 -> 08:00
    assert.equal(
      isWithinQuietHours(
        { quiet_hours_enabled: true, quiet_hours_start: '23:00', quiet_hours_end: '08:00' },
        new Date(2026, 11, 15, 23, 30),
      ),
      true,
    );
    assert.equal(
      isWithinQuietHours(
        { quiet_hours_enabled: true, quiet_hours_start: '23:00', quiet_hours_end: '08:00' },
        new Date(2026, 11, 15, 14, 0),
      ),
      false,
    );
  });

  it('Strict CSP, Zero-Leak, Full-Screen Avatar Viewer & WhatsApp Notification/Call UI hooks', () => {
    const html = fs.readFileSync(path.join(ROOT, 'index.html'), 'utf8');
    assert.ok(html.includes('id="avatar-viewer-overlay"'));
    assert.ok(html.includes('id="incoming-call-banner"'));
    assert.ok(html.includes('id="incoming-quick-reply-input"'));
    assert.ok(html.includes('id="schedule-msg-overlay"'));
    assert.ok(html.includes('id="sticker-import-input"'));
    assert.ok(html.includes('data-action="view-room-avatar"'));

    const inlineHandlerRe = /\bon(click|input|change|submit|keydown|keyup|load|error)\s*=/i;
    for (const rel of ['js/sticker-engine.js', 'js/pro-features.js', 'js/app-updater.js']) {
      const src = fs.readFileSync(path.join(ROOT, rel), 'utf8');
      assert.equal(inlineHandlerRe.test(src), false, `Inline handler found in ${rel}`);
      assert.equal(/\b(eval|Function|alert|confirm|prompt)\s*\(/.test(src), false, `Forbidden API in ${rel}`);
      assert.equal(/supabase\.co/i.test(src), false, `Supabase leak in ${rel}`);
    }

    const vercelCfg = JSON.parse(fs.readFileSync(path.join(ROOT, 'vercel.json'), 'utf8'));
    const dlRule = vercelCfg.headers.find((h) => h.source === '/downloads/(.*).apk');
    assert.ok(dlRule?.headers?.some((x) => x.key === 'Access-Control-Allow-Origin' && x.value === '*'));
  });
});
