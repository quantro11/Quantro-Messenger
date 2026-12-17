import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { WebSocket } from 'ws';

import {
  PQ_KEM_ALGORITHM,
  decryptMessage,
  encryptMessage,
  exportIdentityBackup,
  generateIdentityKeyPair,
  importIdentityBackup,
  importPeerPublicBundle,
} from '../js/quantum-rsa.js';
import {
  QUANTRO_PLANS,
  buildKvkkComplianceReportJson,
  canUploadFileSize,
  getPlanEntitlements,
} from '../js/billing-admin.js';
import {
  getSlaSnapshot,
  percentile,
  recordCryptoTiming,
  recordObservabilityError,
  recordTransportState,
  resetSlaMetricsForTest,
} from '../js/observability.js';
import { SESSION_COOKIE_NAME, signSessionToken } from '../api/_security.js';
import updatesHandler from '../api/updates.js';
import { WORKSPACE_PROFILES } from '../js/pro-features.js';
import { createQuantroWsGateway } from '../server/ws-gateway.mjs';

const ROOT = path.resolve(import.meta.dirname, '..');

describe('Quantro v24.0 — Real NIST FIPS 203 ML-KEM-768, PreKeys, Push Dispatch, Persistent WS Gateway, Docker Sovereign & Enterprise Billing', () => {
  it('1. Real NIST FIPS 203 ML-KEM-768 Hybrid E2EE encrypts/decrypts and resists PQ ciphertext tampering', async () => {
    const alice = await generateIdentityKeyPair({ modulusLength: 2048, extractable: true });
    const bob = await generateIdentityKeyPair({ modulusLength: 2048, extractable: true });

    assert.equal(alice.pqKeyPair.publicKey.length, 1184, 'ML-KEM-768 public key must be 1184 bytes');
    assert.equal(alice.pqKeyPair.secretKey.length, 2400, 'ML-KEM-768 secret key must be 2400 bytes');
    assert.equal(alice.publicBundle.pqAlg, PQ_KEM_ALGORITHM);

    // Backup roundtrip preserves ML-KEM-768 keypair
    const backup = await exportIdentityBackup(bob);
    const restoredBob = await importIdentityBackup(backup);
    assert.equal(restoredBob.pqKeyPair.publicKey.length, 1184);
    assert.equal(restoredBob.pqKeyPair.secretKey.length, 2400);

    const bobPub = await importPeerPublicBundle(bob.publicBundle);
    const alicePub = await importPeerPublicBundle(alice.publicBundle);
    assert.equal(bobPub.pqPublicKey.length, 1184);

    const { wire, envelope } = await encryptMessage({
      plaintext: 'Gerçek NIST FIPS 203 ML-KEM-768 Post-Kuantum Mesajı 🔒',
      roomId: 'room-pq-1',
      senderId: 'alice',
      senderIdentity: alice,
      recipientBundles: { bob: bobPub },
    });

    assert.equal(envelope.pqc, 'ML-KEM-768');
    assert.ok(envelope.pqk?.bob?.pqc, 'Bob slot must hold real ML-KEM-768 ciphertext');
    assert.equal(envelope.keys?.bob, undefined, 'PQ-capable peer must NOT receive an RSA-only downgrade slot!');

    const dec = await decryptMessage({
      wire,
      roomId: 'room-pq-1',
      senderId: 'alice',
      myUserId: 'bob',
      myIdentity: restoredBob,
      peerBundles: { alice: alicePub },
    });
    assert.equal(dec.plaintext, 'Gerçek NIST FIPS 203 ML-KEM-768 Post-Kuantum Mesajı 🔒');
    assert.equal(dec.verified, true);
    assert.equal(dec.postQuantum, true);
    assert.equal(dec.pqAlg, 'ML-KEM-768');

    // Tampering ML-KEM-768 ciphertext MUST fail decryption even though RSA key is untouched
    const tamperedEnv = JSON.parse(Buffer.from(wire.slice('QRSA1:'.length), 'base64url').toString('utf8'));
    tamperedEnv.pqk.bob.pqc = 'AAAA' + tamperedEnv.pqk.bob.pqc.slice(4);
    const tamperedWire = 'QRSA1:' + Buffer.from(JSON.stringify(tamperedEnv), 'utf8').toString('base64url');
    await assert.rejects(() => decryptMessage({
      wire: tamperedWire,
      roomId: 'room-pq-1',
      senderId: 'alice',
      myUserId: 'bob',
      myIdentity: restoredBob,
      peerBundles: { alice: alicePub },
    }));
  });

  it('2. Persistent WebSocket Gateway authenticates AES-256-GCM HttpOnly cookie, relays typing/call events, and serves /healthz', async () => {
    const gw = createQuantroWsGateway({ port: 0, host: '127.0.0.1' });
    const addr = await gw.start();
    const port = addr.port;
    const roomId = '11111111-1111-4111-8111-111111111111';

    try {
      // Unauthenticated WS must close with 4401
      const closeCode = await new Promise((resolve) => {
        const wsBad = new WebSocket(`ws://127.0.0.1:${port}`);
        wsBad.on('close', (code) => resolve(code));
      });
      assert.equal(closeCode, 4401);

      const tokA = signSessionToken({ uid: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', phone: '+905551000001', name: 'Alice', otp: true });
      const tokB = signSessionToken({ uid: 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb', phone: '+905551000002', name: 'Bob', otp: true });

      const wsA = new WebSocket(`ws://127.0.0.1:${port}`, { headers: { Cookie: `${SESSION_COOKIE_NAME}=${encodeURIComponent(tokA)}` } });
      const wsB = new WebSocket(`ws://127.0.0.1:${port}`, { headers: { Cookie: `${SESSION_COOKIE_NAME}=${encodeURIComponent(tokB)}` } });

      await Promise.all([
        new Promise((res) => wsA.once('message', () => res())),
        new Promise((res) => wsB.once('message', () => res())),
      ]);

      wsA.send(JSON.stringify({ type: 'join', room_ids: [roomId] }));
      wsB.send(JSON.stringify({ type: 'join', room_ids: [roomId] }));
      await new Promise((r) => setTimeout(r, 40));

      const receivedByB = new Promise((resolve) => {
        wsB.once('message', (buf) => resolve(JSON.parse(buf.toString('utf8'))));
      });
      wsA.send(JSON.stringify({ type: 'typing', room_id: roomId, is_typing: true }));
      const evt = await receivedByB;
      assert.equal(evt.type, 'typing');
      assert.equal(evt.room_id, roomId);
      assert.equal(evt.payload[0].display_name, 'Alice');

      const healthResp = await fetch(`http://127.0.0.1:${port}/healthz`);
      const health = await healthResp.json();
      assert.equal(health.ok, true);
      assert.equal(health.active_connections, 2);
      assert.ok(health.messages_relayed >= 1);

      wsA.close();
      wsB.close();
    } finally {
      await gw.stop();
    }
  });

  it('3. SQL v24 migration (PreKeys, Push Subscriptions & Enterprise Organizations) enforces FORCE RLS and zero dynamic SQL', () => {
    const sql = fs.readFileSync(path.join(ROOT, 'sql', 'v24_sovereign_pqc_enterprise.sql'), 'utf8');
    for (const tbl of ['user_prekey_bundles', 'organizations', 'organization_members', 'organization_audit_logs']) {
      assert.ok(sql.includes(`ALTER TABLE public.${tbl}`), `Missing RLS on ${tbl}`);
      assert.ok(sql.includes('FORCE  ROW LEVEL SECURITY') || sql.includes('FORCE ROW LEVEL SECURITY'));
    }
    assert.equal(/USING\s*\(\s*true\s*\)/i.test(sql), false, 'Forbidden permissive USING(true) in v24 SQL');
    assert.equal(/WITH CHECK\s*\(\s*true\s*\)/i.test(sql), false, 'Forbidden permissive WITH CHECK(true) in v24 SQL');
    assert.equal(/\bEXECUTE\s+['(]/i.test(sql), false, 'Forbidden dynamic EXECUTE in v24 SQL');
    assert.ok(sql.includes('publish_my_prekey_bundle'));
    assert.ok(sql.includes('get_room_prekey_bundles'));
    assert.ok(sql.includes('list_room_push_subscriptions'));
    assert.ok(sql.includes('org_manage_member_by_phone'));
    assert.ok(sql.includes('session_version = coalesce(session_version, 1) + 1'));

    const migrateSrc = fs.readFileSync(path.join(ROOT, 'scripts', 'migrate.mjs'), 'utf8');
    assert.ok(migrateSrc.includes('v24_sovereign_pqc_enterprise.sql'));
  });

  it('4. Background Web Push dispatcher, Docker Sovereign On-Premise stack, Billing Entitlements & SLA Observability', () => {
    assert.equal(QUANTRO_PLANS.length, 4);
    assert.equal(getPlanEntitlements('teams').maxSeats, 25);
    assert.equal(canUploadFileSize('free', 60 * 1024 * 1024).allowed, false);
    assert.equal(canUploadFileSize('pro', 500 * 1024 * 1024).allowed, true);

    const report = JSON.parse(buildKvkkComplianceReportJson({
      organization: { id: 'o1', name: 'Test Hukuk', plan_tier: 'teams', seat_limit: 25, enforce_shield_mode: true, watermark_prefix: 'TEST', kvkk_retention_days: 365 },
      members: [{ status: 'active' }, { status: 'revoked' }],
      audits: [{ event_type: 'member_revoked_and_sessions_wiped', target_label: 'Eski Çalışan', created_at: '2026-12-16T00:00:00Z' }],
    }));
    assert.equal(report.zero_plaintext_guarantee, true);
    assert.equal(report.active_seats, 1);
    assert.equal(report.revoked_seats, 1);

    resetSlaMetricsForTest();
    recordCryptoTiming('encrypt', 4.2, { postQuantum: true });
    recordCryptoTiming('encrypt', 12.8, { postQuantum: true });
    recordTransportState('websocket', { isReconnect: true });
    recordObservabilityError('network_flap');
    const snap = getSlaSnapshot();
    assert.equal(snap.pqMessagesCount, 2);
    assert.equal(snap.transport, 'websocket');
    assert.equal(snap.reconnects, 1);
    assert.equal(snap.errors, 1);
    assert.equal(percentile([10, 20, 30, 40, 50], 50), 30);

    // Sovereign On-Premise stack files & Android Share Target
    assert.ok(fs.existsSync(path.join(ROOT, 'Dockerfile')));
    assert.ok(fs.existsSync(path.join(ROOT, 'docker-compose.sovereign.yml')));
    assert.ok(fs.existsSync(path.join(ROOT, 'deploy', 'coturn', 'turnserver.conf')));
    assert.ok(fs.readFileSync(path.join(ROOT, 'api', 'messages.js'), 'utf8').includes('notifyRoomMembersPush'));
    assert.ok(fs.readFileSync(path.join(ROOT, 'api', 'realtime.js'), 'utf8').includes('notifyRoomMembersPush'));
    assert.ok(fs.readFileSync(path.join(ROOT, 'android', 'AndroidManifest.xml'), 'utf8').includes('android.intent.action.SEND'));

    // Strict CSP & Zero-Leak audit on all new v24 frontend modules
    const inlineRe = /\bon(click|input|change|submit|keydown|keyup|load|error)\s*=/i;
    for (const rel of ['js/ml-kem-768.js', 'js/billing-admin.js', 'js/observability.js']) {
      const src = fs.readFileSync(path.join(ROOT, rel), 'utf8');
      assert.equal(inlineRe.test(src), false, `Inline handler in ${rel}`);
      assert.equal(/\b(eval|Function|alert|confirm|prompt)\s*\(/.test(src), false, `Forbidden API in ${rel}`);
      assert.equal(/supabase\.co/i.test(src), false, `Supabase leak in ${rel}`);
    }
  });

  it('5. Zero AI-slop workspace emojis & non-looping real-time OTA update badge on Settings', async () => {
    for (const ws of WORKSPACE_PROFILES) {
      assert.equal(ws.icon, '', `Workspace "${ws.label}" must not have decorative emoji icon`);
    }
    const html = fs.readFileSync(path.join(ROOT, 'index.html'), 'utf8');
    assert.ok(html.includes('id="settings-update-dot"'));
    assert.ok(html.includes('id="bn-settings-update-dot"'));
    assert.ok(html.includes('id="auth-update-btn"'));
    assert.ok(html.includes('id="auth-update-dot"'));
    assert.ok(html.includes('id="auth-update-sheet"'));
    assert.ok(html.includes('data-action="open-auth-updater"'));
    assert.ok(html.includes('data-action="auth-apply-ota"'));
    assert.ok(html.includes('data-action="auth-install-apk"'));

    // Older Android APK shell (apkCode=22000) already running current OTA must NOT loop update_available=true
    const mockRes = () => {
      const r = { statusCode: 200, headers: {}, body: null };
      r.setHeader = (k, v) => { r.headers[k.toLowerCase()] = v; };
      r.status = (c) => { r.statusCode = c; return r; };
      r.json = (obj) => { r.body = obj; return r; };
      r.end = () => r;
      return r;
    };
    const res = mockRes();
    await updatesHandler({
      method: 'GET',
      headers: {},
      socket: { remoteAddress: '10.24.0.99' },
      query: { current: '26.1.0', apkCode: '22000' },
    }, res);
    assert.equal(res.statusCode, 200);
    assert.equal(res.body.update_available, false, 'OTA-updated older APK shell must not loop update_available=true');
    assert.equal(res.body.apk_shell_newer, true);
  });
});
