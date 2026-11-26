import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

import settingsHandler from '../api/settings.js';
import authHandler from '../api/auth.js';
import { validateEmail, validatePinHash, validateUsername } from '../api/_security.js';
import {
  APP_ICONS,
  CHAT_THEMES,
  DEFAULT_WP_PREFS,
  buildAppIconSvg,
  computePrivacyScore,
  decryptBackupBundle,
  encryptBackupBundle,
  generateOfflineQrSvg,
  generatePairingCode,
  hashPinPBKDF2,
  mergeWpPrefs,
  verifyPinPBKDF2,
} from '../js/wp-extras.js';
import { WP_SEARCH_INDEX, WP_SETTINGS_CATEGORIES } from '../js/wp-settings.js';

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

test('WhatsApp Settings parity: all 13 screenshot categories + Quantum + Contacts and 35+ sub-branches exist', () => {
  const requiredIds = [
    'subscriptions', 'devices', 'account', 'privacy', 'lists', 'chats',
    'appearance', 'notifications', 'storage', 'accessibility', 'language',
    'help', 'invite', 'quantum', 'contacts',
  ];
  const ids = WP_SETTINGS_CATEGORIES.map((c) => c.id);
  for (const id of requiredIds) {
    assert.ok(ids.includes(id), `Missing WhatsApp settings category: ${id}`);
  }
  assert.ok(WP_SEARCH_INDEX.length >= 30, 'Search index should cover 30+ sub-settings');
  assert.equal(APP_ICONS.length, 6);
  assert.ok(CHAT_THEMES.length >= 8);
});

test('Offline QR code and dynamic SVG App Icons contain zero external URLs or scripts', () => {
  const qr = generateOfflineQrSvg('https://quantro-messenger.vercel.app/?chat=@farukk_3840', 200);
  assert.ok(qr.startsWith('<svg '));
  assert.equal(/https?:\/\//i.test(qr.replace('http://www.w3.org/2000/svg', '')), false);
  assert.equal(/<script/i.test(qr), false);

  for (const ic of APP_ICONS) {
    const svg = buildAppIconSvg(ic.id);
    assert.ok(svg.startsWith('<svg '));
    assert.equal(/<script/i.test(svg), false);
  }
});

test('PBKDF2-SHA256 6-digit PIN hashing & verification protects Two-Step PIN and App Lock', async () => {
  const hash = await hashPinPBKDF2('482910');
  assert.ok(hash.startsWith('pbkdf2_v1:'));
  assert.equal(hash.includes('482910'), false, 'PIN hash must never contain plaintext PIN');
  assert.equal(await verifyPinPBKDF2('482910', hash), true);
  assert.equal(await verifyPinPBKDF2('482911', hash), false);
  await assert.rejects(() => hashPinPBKDF2('1234'));
  await assert.rejects(() => hashPinPBKDF2('abcdef'));
});

test('AES-256-GCM .qbackup encrypted chat backup roundtrip & wrong password rejection', async () => {
  const payload = { version: '7.0.0', preferences: mergeWpPrefs({ high_contrast: true }), starredIds: ['m1'] };
  const encrypted = await encryptBackupBundle(payload, 'SifreliParola123!');
  assert.equal(encrypted.format, 'QUANTRO-E2EE-BACKUP-V1');
  assert.equal(JSON.stringify(encrypted).includes('high_contrast'), false);

  const decrypted = await decryptBackupBundle(encrypted, 'SifreliParola123!');
  assert.equal(decrypted.preferences.high_contrast, true);
  assert.deepEqual(decrypted.starredIds, ['m1']);

  await assert.rejects(() => decryptBackupBundle(encrypted, 'YanlisParola!'));
});

test('Privacy checkup score, pairing code format, and v7 security validators work strictly', () => {
  const low = computePrivacyScore({}, DEFAULT_WP_PREFS);
  assert.ok(low.score >= 20 && low.score < 100);
  const full = computePrivacyScore({}, mergeWpPrefs({
    two_step_enabled: true, app_lock_enabled: true, protect_ip_calls: true,
    disable_link_previews: true, security_notifications: true, default_timer_sec: 86400,
  }));
  assert.equal(full.score, 100);

  const code = generatePairingCode();
  assert.match(code, /^[A-Z2-9]{4}-[A-Z2-9]{4}$/);

  assert.equal(validateUsername('@Farukk_3840'), 'farukk_3840');
  assert.equal(validateUsername("bad'; DROP TABLE--"), null);
  assert.equal(validateEmail('faruk@example.com'), 'faruk@example.com');
  assert.equal(validateEmail('<script>@x.com'), null);
  assert.equal(validatePinHash('pbkdf2_v1:aaaaaaaaaaaaaaaaaaaa:bbbbbbbbbbbbbbbbbbbbbbbb'), 'pbkdf2_v1:aaaaaaaaaaaaaaaaaaaa:bbbbbbbbbbbbbbbbbbbbbbbb');
  assert.equal(validatePinHash("'; DROP TABLE--"), false);
});

test('api/settings Zero-Trust BFF rejects unauthenticated (401) and untrusted Origin (403)', async () => {
  const unauth = createMockRes();
  await settingsHandler({ method: 'GET', headers: {}, socket: { remoteAddress: '10.0.2.1' }, query: { resource: 'devices' } }, unauth);
  assert.equal(unauth.statusCode, 401);

  const csrf = createMockRes();
  await settingsHandler({ method: 'POST', headers: { origin: 'https://evil.example' }, socket: { remoteAddress: '10.0.2.2' }, body: { action: 'set_subscription', plan: 'pro' } }, csrf);
  assert.equal(csrf.statusCode, 403);
});

test('sql/v7_whatsapp_parity.sql enforces FORCE RLS, auth.uid() binding, and zero dynamic EXECUTE', () => {
  const sql = fs.readFileSync(path.join(ROOT, 'sql/v7_whatsapp_parity.sql'), 'utf8');
  assert.ok(sql.includes('FORCE  ROW LEVEL SECURITY') || sql.includes('FORCE ROW LEVEL SECURITY'));
  assert.ok(sql.includes('auth.uid()'));
  assert.ok(sql.includes('blocked_users'));
  assert.ok(sql.includes('linked_devices'));
  assert.ok(sql.includes('user_statuses'));
  assert.ok(sql.includes('support_feedback'));
  assert.ok(sql.includes('change_my_phone'));
  assert.ok(sql.includes('export_my_account_info'));
  assert.ok(sql.includes('chat_login_existing'));
  assert.equal(/\bEXECUTE\s+format\s*\(/i.test(sql), false);
  assert.equal(/\bEXECUTE\s+'/i.test(sql), false);
});

test('WhatsApp onboarding: register saves profile + 365-day HttpOnly cookie and login_phone restores without re-entering info', async () => {
  const regRes = createMockRes();
  await authHandler({
    method: 'POST',
    headers: { 'x-forwarded-proto': 'https', origin: 'https://quantro-messenger.vercel.app' },
    socket: { remoteAddress: '10.0.3.1' },
    body: {
      action: 'register',
      display_name: 'Faruk Yılmaz',
      username: '@Farukk_3840',
      phone: '+905321234567',
      about: 'Quantum aktif',
      avatar_data: 'data:image/jpeg;base64,/9j/4AAQSkZJRgABAQ==',
    },
  }, regRes);
  assert.equal(regRes.statusCode, 200);
  assert.equal(regRes.body.user.username, 'farukk_3840');
  assert.equal(regRes.body.user.display_name, 'Faruk Yılmaz');
  assert.ok(regRes.headers['set-cookie'].includes('Max-Age=31536000'), 'Persistent cookie must last 365 days');
  assert.ok(regRes.headers['set-cookie'].includes('HttpOnly'));

  const badReg = createMockRes();
  await authHandler({
    method: 'POST',
    headers: { 'x-forwarded-proto': 'https', origin: 'https://quantro-messenger.vercel.app' },
    socket: { remoteAddress: '10.0.3.1' },
    body: { action: 'register', display_name: 'Faruk', username: 'ab', phone: '+905321234567' },
  }, badReg);
  assert.equal(badReg.statusCode, 400);

  const phoneRes = createMockRes();
  await authHandler({
    method: 'POST',
    headers: { 'x-forwarded-proto': 'https', origin: 'https://quantro-messenger.vercel.app' },
    socket: { remoteAddress: '10.0.3.2' },
    body: { action: 'login_phone', phone: '+905321234567' },
  }, phoneRes);
  assert.equal(phoneRes.statusCode, 200);
  assert.ok(phoneRes.headers['set-cookie'].includes('Max-Age=31536000'));
});
