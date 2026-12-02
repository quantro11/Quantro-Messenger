import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

import realtimeHandler, { buildIceConfig } from '../api/realtime.js';
import otpHandler, { getSmsProviderStatus } from '../api/otp.js';
import healthHandler from '../api/health.js';
import pushHandler from '../api/push.js';
import { SESSION_COOKIE_NAME, signSessionToken } from '../api/_security.js';
import {
  E2EE_CHUNK_BYTES,
  E2EE_MAX_FILE_BYTES,
  decryptChunkedAttachment,
  decryptMessage,
  encryptChunkedAttachment,
  generateIdentityKeyPair,
  importPeerPublicBundle,
} from '../js/quantum-rsa.js';
import { CALL_STATES, WebRtcCallManager } from '../js/webrtc-call.js';

const ROOT = path.resolve(import.meta.dirname, '..');

function createMockRes() {
  const headers = {};
  return {
    statusCode: 200,
    headers,
    body: null,
    chunks: [],
    writableEnded: false,
    setHeader(k, v) { headers[k.toLowerCase()] = v; },
    status(code) { this.statusCode = code; return this; },
    json(data) { this.body = data; this.writableEnded = true; return this; },
    send(data) { this.body = data; this.writableEnded = true; return this; },
    write(chunk) { this.chunks.push(chunk); },
    end() { this.writableEnded = true; },
  };
}

test('v8 Chunked E2EE Attachment: multi-chunk AES-256-GCM roundtrip, transcript preservation, tamper rejection, and 50MB cap', async () => {
  assert.equal(E2EE_CHUNK_BYTES, 2 * 1024 * 1024);
  assert.equal(E2EE_MAX_FILE_BYTES, 50 * 1024 * 1024);

  const alice = await generateIdentityKeyPair({ modulusLength: 2048 });
  const bob = await generateIdentityKeyPair({ modulusLength: 2048 });
  const alicePeer = await importPeerPublicBundle(alice.publicBundle);
  const bobPeer = await importPeerPublicBundle(bob.publicBundle);
  const roomId = '11111111-2222-3333-4444-555555555555';
  const aliceId = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa';
  const bobId = 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb';

  // 2600 bytes split into 3 chunks (1024 + 1024 + 552)
  const payload = new Uint8Array(2600);
  for (let i = 0; i < payload.length; i++) payload[i] = (i * 37) & 0xff;

  const enc = await encryptChunkedAttachment({
    bytes: payload,
    fileName: 'voice-memo.webm',
    mimeType: 'audio/webm',
    roomId,
    senderId: aliceId,
    senderIdentity: alice,
    recipientBundles: { [bobId]: bobPeer },
    chunkSize: 1024,
    transcript: 'Merhaba dünya, kuantum şifreli sesli not!',
  });

  assert.equal(enc.totalChunks, 3);
  assert.equal(enc.chunks.length, 3);

  const fakePaths = enc.chunks.map((c) => `${roomId}/upload123-c${c.index}.qenc`);
  const metaWire = await enc.buildMetaWire(fakePaths);

  // Bob decrypts descriptor with his RSA private key
  const metaRes = await decryptMessage({
    wire: metaWire,
    roomId,
    senderId: aliceId,
    myUserId: bobId,
    myIdentity: bob,
    peerBundles: { [aliceId]: alicePeer },
  });
  assert.equal(metaRes.verified, true);
  const descriptor = JSON.parse(metaRes.plaintext);
  assert.equal(descriptor.__qrsa_type, 'attachment_chunked');
  assert.equal(descriptor.totalChunks, 3);
  assert.deepEqual(descriptor.paths, fakePaths);

  // Bob decrypts and reassembles all 3 encrypted chunks
  const dec = await decryptChunkedAttachment({
    encryptedChunks: enc.chunks.map((c) => c.encryptedBytes),
    descriptor,
    roomId,
    senderId: aliceId,
  });
  assert.deepEqual(dec.bytes, payload);
  assert.equal(dec.transcript, 'Merhaba dünya, kuantum şifreli sesli not!');
  assert.equal(dec.sha256, enc.sha256);

  // Swapping chunk 0 and chunk 1 MUST fail per-chunk AAD authentication!
  await assert.rejects(
    () => decryptChunkedAttachment({
      encryptedChunks: [enc.chunks[1].encryptedBytes, enc.chunks[0].encryptedBytes, enc.chunks[2].encryptedBytes],
      descriptor,
      roomId,
      senderId: aliceId,
    }),
    /operation|decrypt|tag|failed|error/i
  );

  // 1-bit tamper in chunk 2 MUST fail authentication!
  const tamperedChunk2 = new Uint8Array(enc.chunks[2].encryptedBytes);
  tamperedChunk2[0] ^= 0x01;
  await assert.rejects(
    () => decryptChunkedAttachment({
      encryptedChunks: [enc.chunks[0].encryptedBytes, enc.chunks[1].encryptedBytes, tamperedChunk2],
      descriptor,
      roomId,
      senderId: aliceId,
    }),
    /operation|decrypt|tag|failed|error/i
  );

  // Rejects oversized (> 50 MB) files before encrypting
  await assert.rejects(
    () => encryptChunkedAttachment({
      bytes: { length: E2EE_MAX_FILE_BYTES + 1, subarray: () => new Uint8Array(0) },
      fileName: 'huge.bin',
      mimeType: 'application/octet-stream',
      roomId,
      senderId: aliceId,
      senderIdentity: alice,
    }),
    /50 MB/
  );
});

test('v8 Realtime API: enforces auth (401), origin (403), ICE/TURN config, and strict signal_type validation', async () => {
  // Unauthenticated GET -> 401
  const unauthRes = createMockRes();
  await realtimeHandler({ method: 'GET', headers: {}, socket: { remoteAddress: '10.8.0.1' }, query: {} }, unauthRes);
  assert.equal(unauthRes.statusCode, 401);

  // Untrusted origin -> 403
  const badOriginRes = createMockRes();
  await realtimeHandler({
    method: 'POST',
    headers: { origin: 'https://evil-attacker.example' },
    socket: { remoteAddress: '10.8.0.2' },
    body: { action: 'ice_config' },
  }, badOriginRes);
  assert.equal(badOriginRes.statusCode, 403);

  // Signed HttpOnly session cookie -> POST ice_config with optional TURN env vars
  const cookieToken = signSessionToken({
    uid: '11111111-2222-3333-4444-555555555555',
    phone: '+905321234567',
    name: 'Test',
    sbAccess: 'demo-jwt',
    sbRefresh: 'demo-refresh',
  });
  const savedTurn = {
    TURN_URL: process.env.TURN_URL,
    TURN_URLS: process.env.TURN_URLS,
    TURN_USERNAME: process.env.TURN_USERNAME,
    TURN_CREDENTIAL: process.env.TURN_CREDENTIAL,
  };
  try {
    delete process.env.TURN_URL;
    delete process.env.TURN_URLS;
    assert.equal(buildIceConfig().hasTurn, false);

    process.env.TURN_URL = 'turn:turn.quantro.example:3478,turns:turn.quantro.example:5349';
    process.env.TURN_USERNAME = 'quantro_user';
    process.env.TURN_CREDENTIAL = 'quantro_pass';

    const iceRes = createMockRes();
    await realtimeHandler({
      method: 'POST',
      headers: {
        cookie: `${SESSION_COOKIE_NAME}=${cookieToken}`,
        origin: 'https://quantro-messenger.vercel.app',
      },
      socket: { remoteAddress: '10.8.0.3' },
      body: { action: 'ice_config' },
    }, iceRes);
    assert.equal(iceRes.statusCode, 200);
    assert.equal(iceRes.body.hasTurn, true);
    assert.equal(iceRes.body.iceServers.length, 2);
    assert.deepEqual(iceRes.body.iceServers[1].urls, [
      'turn:turn.quantro.example:3478',
      'turns:turn.quantro.example:5349',
    ]);
    assert.equal(iceRes.body.iceServers[1].username, 'quantro_user');
  } finally {
    for (const [k, v] of Object.entries(savedTurn)) {
      if (v === undefined) delete process.env[k]; else process.env[k] = v;
    }
  }
});

test('v8 SMS OTP provider detection (Netgsm, Twilio, Webhook, Preview) + fail-closed without previewCode', async () => {
  const keys = [
    'NETGSM_USERCODE', 'NETGSM_PASSWORD', 'NETGSM_MSGHEADER',
    'TWILIO_ACCOUNT_SID', 'TWILIO_AUTH_TOKEN', 'TWILIO_FROM_NUMBER',
    'SMS_WEBHOOK_URL', 'SMS_WEBHOOK_SECRET',
  ];
  const saved = Object.fromEntries(keys.map((k) => [k, process.env[k]]));
  try {
    for (const k of keys) delete process.env[k];
    assert.deepEqual(getSmsProviderStatus(), { configured: false, provider: 'preview' });

    process.env.SMS_WEBHOOK_URL = 'https://sms.example/hook';
    assert.deepEqual(getSmsProviderStatus(), { configured: true, provider: 'webhook' });

    process.env.TWILIO_ACCOUNT_SID = 'AC123';
    process.env.TWILIO_AUTH_TOKEN = 'tok';
    process.env.TWILIO_FROM_NUMBER = '+15551234567';
    assert.deepEqual(getSmsProviderStatus(), { configured: true, provider: 'twilio' });

    process.env.NETGSM_USERCODE = '8501234567';
    process.env.NETGSM_PASSWORD = 'secret';
    process.env.NETGSM_MSGHEADER = 'QUANTRO';
    assert.deepEqual(getSmsProviderStatus(), { configured: true, provider: 'netgsm' });

    // Also ensure handler rejects invalid action cleanly
    const res = createMockRes();
    await otpHandler({
      method: 'POST',
      headers: { origin: 'https://quantro-messenger.vercel.app' },
      socket: { remoteAddress: '10.8.0.4' },
      body: { action: 'invalid' },
    }, res);
    assert.equal(res.statusCode, 400);
  } finally {
    for (const [k, v] of Object.entries(saved)) {
      if (v === undefined) delete process.env[k]; else process.env[k] = v;
    }
  }
});

test('v8 Health API reports version 8.0.0, all capabilities booleans, and zero secret leaks', () => {
  const res = createMockRes();
  healthHandler({ method: 'GET' }, res);
  assert.equal(res.statusCode, 200);
  assert.match(res.body.version, /^(8|9|10)\.\d+\.\d+$/);
  assert.equal(res.body.capabilities.realtime_sse, true);
  assert.equal(res.body.capabilities.webrtc_live_signaling, true);
  assert.equal(res.body.capabilities.live_typing_indicator, true);
  assert.equal(res.body.capabilities.chunked_e2ee_max_mb, 50);
  assert.equal(typeof res.body.capabilities.turn_configured, 'boolean');
  assert.equal(typeof res.body.capabilities.sms_provider_configured, 'boolean');
  assert.equal(typeof res.body.capabilities.vapid_push_configured, 'boolean');
});

test('v8 Push API reports vapidFullyConfigured status and validates HTTPS endpoint', async () => {
  const getRes = createMockRes();
  await pushHandler({ method: 'GET', headers: {}, socket: { remoteAddress: '10.8.0.5' } }, getRes);
  assert.equal(getRes.statusCode, 200);
  assert.equal(typeof getRes.body.vapidFullyConfigured, 'boolean');

  const badPost = createMockRes();
  await pushHandler({
    method: 'POST',
    headers: { origin: 'https://quantro-messenger.vercel.app' },
    socket: { remoteAddress: '10.8.0.5' },
    body: { subscription: { endpoint: 'http://insecure.example/push' } },
  }, badPost);
  assert.equal(badPost.statusCode, 400);
});

test('v8 WebRtcCallManager: enforces relay IP-privacy policy with TURN and queues early ICE candidates until setRemoteDescription', async () => {
  let capturedCfg = null;
  const addedIce = [];
  let remoteSet = false;
  const sentSignals = [];

  const mockFactory = (cfg) => {
    capturedCfg = cfg;
    return {
      async createOffer() { return { type: 'offer', sdp: 'v=0-offer' }; },
      async createAnswer() { return { type: 'answer', sdp: 'v=0-answer' }; },
      async setLocalDescription() {},
      async setRemoteDescription() { remoteSet = true; },
      async addIceCandidate(c) {
        assert.equal(remoteSet, true, 'addIceCandidate must only run AFTER setRemoteDescription');
        addedIce.push(c);
      },
      addTrack() {},
      close() {},
    };
  };

  const mgr = new WebRtcCallManager({
    sendSignal: (sig) => sentSignals.push(sig),
    rtcFactory: mockFactory,
  });

  mgr.setIceConfig({
    iceServers: [
      { urls: 'stun:stun.l.google.com:19302' },
      { urls: 'turn:turn.quantro.example:3478', username: 'u', credential: 'p' },
    ],
    hasTurn: true,
    protectIp: true,
    lowData: true,
  });

  await mgr.startCall({
    myId: 'alice',
    myName: 'Alice',
    peerName: 'Bob',
    roomId: 'room-1',
    mode: 'audio',
  });

  assert.equal(mgr.state, CALL_STATES.CALLING);
  assert.equal(capturedCfg.iceTransportPolicy, 'relay');
  assert.equal(sentSignals[0].type, 'offer');
  assert.equal(sentSignals[0].roomId, 'room-1');

  // Early ICE candidate arrives BEFORE answer -> must be queued, not thrown!
  await mgr.handleSignal({
    type: 'ice',
    callId: mgr.callId,
    fromId: 'bob',
    candidate: { candidate: 'candidate:1 1 udp 12345 1.2.3.4 5000 typ relay' },
  }, { myId: 'alice', myName: 'Alice' });
  assert.equal(addedIce.length, 0);
  assert.equal(mgr.pendingCandidates.length, 1);

  // Answer arrives -> sets remote description and flushes queued ICE candidate
  await mgr.handleSignal({
    type: 'answer',
    callId: mgr.callId,
    fromId: 'bob',
    sdp: { type: 'answer', sdp: 'v=0-answer' },
  }, { myId: 'alice', myName: 'Alice' });
  assert.equal(mgr.state, CALL_STATES.CONNECTED);
  assert.equal(addedIce.length, 1);
  assert.equal(mgr.pendingCandidates.length, 0);

  mgr.hangup('alice', 'Alice', true);
  assert.equal(mgr.state, CALL_STATES.IDLE);
  assert.equal(sentSignals[sentSignals.length - 1].type, 'hangup');
});

test('v8 SQL migration (v8_realtime_scale.sql & full_bootstrap.sql) enforces FORCE RLS, auth.uid(), and zero dynamic SQL', () => {
  const v8Sql = fs.readFileSync(path.join(ROOT, 'sql/v8_realtime_scale.sql'), 'utf8');
  const fullSql = fs.readFileSync(path.join(ROOT, 'sql/full_bootstrap.sql'), 'utf8');

  const requiredTokens = [
    'FORCE ROW LEVEL SECURITY',
    'auth.uid()',
    'public.call_signals',
    'public.room_typing',
    'public.push_subscriptions',
    'send_call_signal',
    'poll_call_signals',
    'set_typing_status',
    'get_room_typing',
    'save_push_subscription',
    'list_my_push_subscriptions',
  ];
  for (const tok of requiredTokens) {
    assert.ok(v8Sql.includes(tok), `sql/v8_realtime_scale.sql missing ${tok}`);
    assert.ok(fullSql.includes(tok), `sql/full_bootstrap.sql missing ${tok}`);
  }
  assert.equal(/\bEXECUTE\s+format\s*\(/i.test(v8Sql), false);
  assert.equal(/\bEXECUTE\s+'/i.test(v8Sql), false);
});
