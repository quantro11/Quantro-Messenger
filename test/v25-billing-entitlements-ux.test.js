import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

import settingsHandler from '../api/settings.js';
import webhookHandler, {
  normalizeWebhookEntitlement,
  verifyIyzicoWebhookSignature,
  verifyPaddleWebhookSignature,
  verifyStripeWebhookSignature,
} from '../api/billing-webhook.js';
import { createSigV4PresignedPutUrl, getUploadLimitsForPlan } from '../api/attachments.js';
import { SESSION_COOKIE_NAME, signSessionToken } from '../api/_security.js';
import { CALL_QUALITY_PROFILES, WebRtcCallManager, boostVideoSdpQuality } from '../js/webrtc-call.js';
import { ensureIdentityHasPqKeyPair } from '../js/quantum-rsa.js';
import { VIDEO_EFFECTS, VideoEffectsPipeline, normalizeVideoEffectId } from '../js/video-effects.js';

const ROOT = path.resolve(import.meta.dirname, '..');

function mockRes() {
  const r = { statusCode: 200, headers: {}, body: null };
  r.setHeader = (k, v) => { r.headers[k.toLowerCase()] = v; };
  r.status = (c) => { r.statusCode = c; return r; };
  r.json = (obj) => { r.body = obj; return r; };
  r.end = () => r;
  return r;
}

describe('Quantro v25.0 — Billing Anti-Fraud Webhook, Server Entitlements & Anti-Bloat UX', () => {
  it('1. api/settings blocks client self-upgrade to paid plans (402 Payment Required) and fails closed on unconfigured checkout (503)', async () => {
    const uid = '11111111-2222-4333-8444-555555555555';
    const prevSbUrl = process.env.SUPABASE_URL;
    const prevSbKey = process.env.SUPABASE_ANON_KEY;
    const prevStripe = process.env.STRIPE_SECRET_KEY;
    const prevPaddle = process.env.PADDLE_API_KEY;
    const prevIyz = process.env.IYZICO_API_KEY;
    process.env.SUPABASE_URL = 'https://qtrmock12345.supabase.co';
    process.env.SUPABASE_ANON_KEY = 'sb_publishable_qtr_test_key_1234567890';
    delete process.env.STRIPE_SECRET_KEY;
    delete process.env.PADDLE_API_KEY;
    delete process.env.IYZICO_API_KEY;

    const fakeJwt = [
      Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url'),
      Buffer.from(JSON.stringify({ sub: uid, exp: Math.floor(Date.now() / 1000) + 3600 })).toString('base64url'),
      'mock_sig',
    ].join('.');
    const token = signSessionToken({
      uid,
      phone: '+905321234567',
      name: 'AuditUser',
      sv: 1,
      sbAccess: fakeJwt,
      sbRefresh: 'mock-refresh',
    });

    // Mock global fetch so ensureFreshDbSession passes cleanly without network
    const origFetch = globalThis.fetch;
    globalThis.fetch = async (url) => {
      if (String(url).includes('get_my_session_version')) {
        return { ok: true, status: 200, text: async () => '1', json: async () => 1 };
      }
      return { ok: true, status: 200, text: async () => '{}', json: async () => ({}) };
    };

    try {
      // Self-upgrade to pro MUST be rejected with 402
      const resPro = mockRes();
      await settingsHandler({
        method: 'POST',
        headers: { cookie: `${SESSION_COOKIE_NAME}=${token}`, origin: 'https://quantro-messenger.vercel.app' },
        socket: { remoteAddress: '10.25.0.1' },
        body: { action: 'set_subscription', plan: 'pro' },
      }, resPro);
      assert.equal(resPro.statusCode, 402);
      assert.equal(resPro.body.ok, false);
      assert.equal(resPro.body.code, 'payment_required');

      // Self-upgrade to teams MUST also be rejected with 402
      const resTeams = mockRes();
      await settingsHandler({
        method: 'POST',
        headers: { cookie: `${SESSION_COOKIE_NAME}=${token}`, origin: 'https://quantro-messenger.vercel.app' },
        socket: { remoteAddress: '10.25.0.2' },
        body: { action: 'set_subscription', plan: 'teams' },
      }, resTeams);
      assert.equal(resTeams.statusCode, 402);

      // create_checkout without live provider keys MUST fail closed with 503 (never free-upgrade!)
      const resCheckout = mockRes();
      await settingsHandler({
        method: 'POST',
        headers: { cookie: `${SESSION_COOKIE_NAME}=${token}`, origin: 'https://quantro-messenger.vercel.app' },
        socket: { remoteAddress: '10.25.0.3' },
        body: { action: 'create_checkout', plan_tier: 'pro' },
      }, resCheckout);
      assert.equal(resCheckout.statusCode, 503);
      assert.equal(resCheckout.body.ok, false);
      assert.equal(resCheckout.body.mode, 'unconfigured');
    } finally {
      globalThis.fetch = origFetch;
      if (prevSbUrl === undefined) delete process.env.SUPABASE_URL; else process.env.SUPABASE_URL = prevSbUrl;
      if (prevSbKey === undefined) delete process.env.SUPABASE_ANON_KEY; else process.env.SUPABASE_ANON_KEY = prevSbKey;
      if (prevStripe !== undefined) process.env.STRIPE_SECRET_KEY = prevStripe;
      if (prevPaddle !== undefined) process.env.PADDLE_API_KEY = prevPaddle;
      if (prevIyz !== undefined) process.env.IYZICO_API_KEY = prevIyz;
    }
  });

  it('2. api/billing-webhook verifies Stripe, Paddle & iyzico HMAC-SHA256 signatures and blocks forgery/replay', async () => {
    const nowSec = Math.floor(Date.now() / 1000);
    const uid = '22222222-3333-4444-8555-666666666666';

    // Stripe valid + tampered + replay
    const stripeSecret = 'whsec_test_stripe_secret';
    const stripePayload = JSON.stringify({
      id: 'evt_stripe_001',
      type: 'checkout.session.completed',
      data: { object: { client_reference_id: uid, amount_total: 14900, currency: 'try', metadata: { plan_tier: 'pro', seats: '1' } } },
    });
    const stripeSig = crypto.createHmac('sha256', stripeSecret).update(`${nowSec}.${stripePayload}`).digest('hex');
    assert.equal(verifyStripeWebhookSignature(stripePayload, `t=${nowSec},v1=${stripeSig}`, stripeSecret, nowSec).ok, true);
    assert.equal(verifyStripeWebhookSignature(stripePayload, `t=${nowSec},v1=${'0'.repeat(64)}`, stripeSecret, nowSec).ok, false);
    assert.equal(verifyStripeWebhookSignature(stripePayload, `t=${nowSec - 600},v1=${stripeSig}`, stripeSecret, nowSec).ok, false);

    // Paddle valid + tampered
    const paddleSecret = 'pdl_ntfset_test_secret';
    const paddlePayload = JSON.stringify({
      event_id: 'evt_paddle_001',
      event_type: 'subscription.activated',
      data: { currency_code: 'USD', custom_data: { user_id: uid, plan_tier: 'teams', seats: 5 }, details: { totals: { total: '4950' } } },
    });
    const paddleSig = crypto.createHmac('sha256', paddleSecret).update(`${nowSec}:${paddlePayload}`).digest('hex');
    assert.equal(verifyPaddleWebhookSignature(paddlePayload, `ts=${nowSec};h1=${paddleSig}`, paddleSecret, nowSec).ok, true);
    assert.equal(verifyPaddleWebhookSignature(paddlePayload, `ts=${nowSec};h1=${'f'.repeat(64)}`, paddleSecret, nowSec).ok, false);

    // iyzico valid + tampered
    const iyzSecret = 'sandbox_iyz_secret_key';
    const iyzObj = {
      iyziEventType: 'CHECKOUT_FORM_AUTH',
      paymentId: 'iyz_pay_991',
      paymentConversationId: uid,
      status: 'SUCCESS',
      plan_tier: 'pro',
      paidPrice: '149.00',
      currency: 'TRY',
    };
    const iyzSig = crypto.createHmac('sha256', iyzSecret)
      .update(`${iyzSecret}${iyzObj.iyziEventType}${iyzObj.paymentId}${iyzObj.paymentConversationId}${iyzObj.status}`)
      .digest('hex');
    assert.equal(verifyIyzicoWebhookSignature(iyzObj, iyzSig, iyzSecret).ok, true);
    assert.equal(verifyIyzicoWebhookSignature(iyzObj, 'a'.repeat(64), iyzSecret).ok, false);

    // Normalized entitlements
    const entStripe = normalizeWebhookEntitlement('stripe', JSON.parse(stripePayload));
    assert.equal(entStripe.planTier, 'pro');
    assert.equal(entStripe.userId, uid);
    const entPaddle = normalizeWebhookEntitlement('paddle', JSON.parse(paddlePayload));
    assert.equal(entPaddle.planTier, 'teams');
    assert.equal(entPaddle.seats, 5);
    const entIyz = normalizeWebhookEntitlement('iyzico', iyzObj);
    assert.equal(entIyz.provider, 'iyzico');
    assert.equal(entIyz.amountMinor, 14900);

    // HTTP handler rejects unsigned POST with 401
    const resNoSig = mockRes();
    await webhookHandler({ method: 'POST', headers: {}, body: stripePayload }, resNoSig);
    assert.equal(resNoSig.statusCode, 401);
  });

  it('3. Server-side attachment limits enforce Free (50MB) vs Pro (250MB BFF / 2GB SigV4 R2) & SQL v25 enforces FORCE RLS', () => {
    assert.equal(getUploadLimitsForPlan('free').maxBffBytes, 50 * 1024 * 1024);
    assert.equal(getUploadLimitsForPlan('free').maxBffChunks, 26);
    assert.equal(getUploadLimitsForPlan('pro').maxPresignBytes, 2 * 1024 * 1024 * 1024);
    assert.equal(getUploadLimitsForPlan('teams').maxBffChunks, 130);

    const signed = createSigV4PresignedPutUrl({
      endpoint: 'https://account123.r2.cloudflarestorage.com',
      bucket: 'quantro-e2ee',
      objectKey: '11111111-2222-4333-8444-555555555555/up_01.qenc',
      accessKeyId: 'AKIAEXAMPLE',
      secretAccessKey: 'SECRETEXAMPLE',
    });
    assert.ok(signed.startsWith('https://account123.r2.cloudflarestorage.com/quantro-e2ee/'));
    assert.ok(signed.includes('X-Amz-Algorithm=AWS4-HMAC-SHA256'));
    assert.ok(signed.includes('X-Amz-Signature='));

    const sql = fs.readFileSync(path.join(ROOT, 'sql', 'v25_billing_security_and_entitlements.sql'), 'utf8');
    assert.ok(sql.includes('FORCE ROW LEVEL SECURITY'));
    assert.ok(sql.includes('ON CONFLICT (event_id) DO NOTHING'));
    assert.ok(sql.includes('REVOKE ALL ON FUNCTION public.apply_verified_billing_event'));
    assert.equal(/USING\s*\(\s*true\s*\)/i.test(sql), false);
    assert.equal(/\bEXECUTE\s+['(]/i.test(sql), false);

    // Anti-bloat UI verification
    const html = fs.readFileSync(path.join(ROOT, 'index.html'), 'utf8');
    const appJs = fs.readFileSync(path.join(ROOT, 'js', 'app.js'), 'utf8');
    assert.ok(html.includes('id="inv-shielded-check"'));
    assert.ok(appJs.includes('pro_workspace_mode'));
  });

  it('4. HD 1080p Video Call, 5.5 Mbps Screen Share, Hardware H.264 SDP Boost, Background Effects, Unmirrored Self-View Swap, Voice Fix & Viewport Lock', async () => {
    assert.ok(CALL_QUALITY_PROFILES.camera_hd.maxBitrate >= 3_500_000);
    assert.ok(CALL_QUALITY_PROFILES.screen_hd.maxBitrate >= 5_500_000);
    assert.equal(CALL_QUALITY_PROFILES.screen_hd.contentHint, 'detail');
    assert.equal(CALL_QUALITY_PROFILES.screen_hd.degradationPreference, 'maintain-resolution');

    const sampleSdp = [
      'v=0',
      'm=video 9 UDP/TLS/RTP/SAVPF 96',
      'c=IN IP4 0.0.0.0',
      'a=rtpmap:96 H264/90000',
      'a=fmtp:96 level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42e01f',
    ].join('\r\n');
    const boosted = boostVideoSdpQuality(sampleSdp, 'camera_hd');
    assert.ok(boosted.includes('b=AS:4500'));
    assert.ok(boosted.includes('x-google-start-bitrate=2400'));
    assert.ok(boosted.includes('x-google-min-bitrate=1200'));

    const repaired = ensureIdentityHasPqKeyPair({ publicBundle: { alg: 'RSA-OAEP-4096' }, pqKeyPair: null });
    assert.equal(repaired.repaired, true);
    assert.equal(repaired.identity.pqKeyPair.secretKey.length, 2400);
    assert.ok(repaired.identity.publicBundle.pqPubB64.length > 100);

    assert.equal(VIDEO_EFFECTS.length, 6);
    assert.equal(normalizeVideoEffectId('blur_strong'), 'blur_strong');
    assert.equal(normalizeVideoEffectId('invalid_fx'), 'none');

    const pipe = new VideoEffectsPipeline();
    assert.equal(pipe.isActive(), false);
    pipe.setEffect('studio_dark');
    assert.equal(pipe.isActive(), true);
    pipe.setEffect('none');
    pipe.setHorizontalFlip(true);
    assert.equal(pipe.isActive(), true);

    const mgr = new WebRtcCallManager();
    assert.equal(mgr.mirrorLocalVideo, false);
    assert.equal(await mgr.setVideoEffect('blur_soft'), 'blur_soft');
    assert.equal(await mgr.toggleHardwareUnflip(), true);

    const html = fs.readFileSync(path.join(ROOT, 'index.html'), 'utf8');
    const css = fs.readFileSync(path.join(ROOT, 'css', 'styles.css'), 'utf8');
    assert.ok(html.includes('interactive-widget=resizes-content'));
    assert.ok(html.includes('class="composer-pill"'));
    assert.ok(html.includes('id="call-local-pip"'));
    assert.ok(html.includes('id="call-effects-tray"'));
    assert.ok(html.includes('data-action="call-screen-share"'));
    assert.ok(html.includes('data-action="call-swap-view"'));
    assert.ok(html.includes('data-action="call-toggle-unflip"'));
    assert.ok(css.includes('overscroll-behavior: none'));
    assert.ok(css.includes('var(--app-height, 100dvh)'));
    assert.ok(css.includes('.call-overlay.local-primary'));
  });

  it('5. Call stability (grace window + ICE restart, never instant-drop on disconnected) & WhatsApp OS/Lock-Screen Notifications (PWA + Android)', async () => {
    const signals = [];
    const states = [];
    let mockPc = null;
    const mgr = new WebRtcCallManager({
      sendSignal: (s) => signals.push(s),
      onStateChange: (st, meta) => states.push({ st, reconnecting: Boolean(meta.reconnecting), reason: meta.reason }),
      rtcFactory: () => {
        mockPc = {
          connectionState: 'connecting',
          iceConnectionState: 'checking',
          addTrack() {},
          getSenders: () => [],
          getTransceivers: () => [],
          async createOffer() { return { type: 'offer', sdp: 'v=0' }; },
          async createAnswer() { return { type: 'answer', sdp: 'v=0' }; },
          async setLocalDescription() {},
          async setRemoteDescription() {},
          async addIceCandidate() {},
          restartIce() { this._restarted = true; },
          close() { this.connectionState = 'closed'; },
        };
        return mockPc;
      },
    });

    await mgr.startCall({ myId: 'u1', myName: 'Ali', peerName: 'Veli', roomId: 'r1', mode: 'video' });
    await mgr.handleSignal({ type: 'answer', callId: mgr.callId, fromId: 'u2', sdp: { type: 'answer', sdp: 'v=0' } }, { myId: 'u1', myName: 'Ali' });
    assert.equal(mgr.state, 'connected');

    // Simulate transient mobile Wi-Fi/4G 'disconnected' — MUST NOT hang up immediately!
    mockPc.connectionState = 'disconnected';
    mockPc.onconnectionstatechange();
    assert.equal(mgr.state, 'connected', 'Transient disconnected must NOT drop an active call');
    assert.equal(mgr.reconnecting, true);

    // Recover cleanly when transport returns
    mockPc.connectionState = 'connected';
    mockPc.onconnectionstatechange();
    assert.equal(mgr.state, 'connected');
    assert.equal(mgr.reconnecting, false);

    // Simulate incoming ICE-restart renegotiation offer -> must answer without dropping call
    const beforeCount = signals.length;
    await mgr.handleSignal({ type: 'offer', renegotiate: true, callId: mgr.callId, fromId: 'u2', sdp: { type: 'offer', sdp: 'v=0' } }, { myId: 'u1', myName: 'Ali' });
    assert.equal(mgr.state, 'connected');
    assert.ok(signals.slice(beforeCount).some((s) => s.type === 'answer' && s.renegotiate === true));

    mgr.hangup('u1', 'Ali', false);

    // Verify SW on-device E2EE decryption, peek=1, attachment push, Web Push subscribe & Android native notifications
    const swSrc = fs.readFileSync(path.join(ROOT, 'sw.js'), 'utf8');
    const attSrc = fs.readFileSync(path.join(ROOT, 'api', 'attachments.js'), 'utf8');
    const appSrc = fs.readFileSync(path.join(ROOT, 'js', 'app.js'), 'utf8');
    const notifHelper = fs.readFileSync(path.join(ROOT, 'android', 'src', 'com', 'quantro', 'messenger', 'QuantroNotificationHelper.java'), 'utf8');
    const bgSvc = fs.readFileSync(path.join(ROOT, 'android', 'src', 'com', 'quantro', 'messenger', 'QuantroBackgroundService.java'), 'utf8');
    const manifest = fs.readFileSync(path.join(ROOT, 'android', 'AndroidManifest.xml'), 'utf8');

    assert.ok(swSrc.includes('decryptMessage'));
    assert.ok(swSrc.includes('peek=1'));
    assert.ok(swSrc.includes("action: 'reply'"));
    assert.ok(swSrc.includes("action: 'mark-read'"));
    assert.ok(swSrc.includes("payload.type === 'call_ended'"));
    assert.ok(attSrc.includes('notifyRoomMembersPush'));
    assert.ok(appSrc.includes('ensureWebPushSubscription'));
    assert.ok(appSrc.includes('pushManager.subscribe'));
    assert.ok(appSrc.includes('shouldKeepAlive'));
    assert.ok(appSrc.includes('acquireCallWakeLock'));
    assert.ok(appSrc.includes('showNativeNotification'));
    assert.ok(notifHelper.includes('MessagingStyle'));
    assert.ok(notifHelper.includes('RemoteInput'));
    assert.ok(notifHelper.includes('setFullScreenIntent'));
    assert.ok(notifHelper.includes('PRIORITY_HIGH'));
    assert.ok(bgSvc.includes('FOREGROUND_SERVICE_TYPE_DATA_SYNC'));
    assert.ok(bgSvc.includes('decryptAndNotifyViaWebView'));
    assert.ok(appSrc.includes('__quantroDecryptForNativePush'));
    assert.ok(manifest.includes('FOREGROUND_SERVICE_DATA_SYNC'));
    assert.ok(manifest.includes('USE_FULL_SCREEN_INTENT'));
  });
});
