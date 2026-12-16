import { applySecurityHeaders, checkRateLimitDistributed, isTrustedOrigin, parseJsonBody } from './_security.js';
import { callSupabaseRpc, getSupabaseConfig } from './_supabase.js';
import { dispatchPushToSubscription, isWebPushDispatcherReady } from './_push-sender.js';
import { ensureFreshDbSession } from './auth.js';

export default async function handler(req, res) {
  applySecurityHeaders(req, res);
  res.setHeader('Content-Type', 'application/json; charset=utf-8');

  if (!isTrustedOrigin(req)) {
    return res.status(403).json({ ok: false, error: 'Untrusted origin' });
  }
  const rl = await checkRateLimitDistributed(req, 'push', 30, 60_000);
  if (!rl.allowed) {
    res.setHeader('Retry-After', String(rl.retryAfterSec));
    return res.status(429).json({ ok: false, error: 'Too many requests' });
  }

  if (req.method === 'GET') {
    const vapidPublicKey = process.env.VAPID_PUBLIC_KEY || null;
    const vapidReady = Boolean(vapidPublicKey && process.env.VAPID_PRIVATE_KEY);
    return res.status(200).json({
      ok: true,
      webPushConfigured: Boolean(vapidPublicKey),
      vapidFullyConfigured: vapidReady,
      backgroundDispatcherActive: isWebPushDispatcherReady(),
      vapidPublicKey,
      supportedEvents: ['message', 'call', 'key_exchange'],
    });
  }

  if (req.method === 'POST') {
    let body;
    try {
      body = parseJsonBody(req, 8192);
    } catch (err) {
      return res.status(400).json({ ok: false, error: err.message });
    }
    if (body.action === 'test_push' && body.subscription?.endpoint) {
      const result = await dispatchPushToSubscription(
        {
          endpoint: body.subscription.endpoint,
          p256dh: body.subscription.keys?.p256dh,
          auth_key: body.subscription.keys?.auth,
        },
        {
          title: 'Quantro Messenger · Arka Plan Push Aktif',
          body: 'Kilitli ekran bildirim ve gelen arama uyandırma hattınız doğrulandı ✓',
          tag: 'quantro-push-test',
          url: '/',
        },
        { urgency: 'high', ttl: 60 },
      );
      return res.status(200).json({ ok: true, dispatched: Boolean(result.ok), detail: result });
    }

    const sub = body.subscription;
    if (!sub || typeof sub.endpoint !== 'string' || !sub.endpoint.startsWith('https://')) {
      return res.status(400).json({ ok: false, error: 'Valid HTTPS PushSubscription endpoint required' });
    }

    let persisted = false;
    const session = await ensureFreshDbSession(req, res);
    if (session && getSupabaseConfig().configured && sub.keys?.p256dh && sub.keys?.auth) {
      try {
        await callSupabaseRpc('save_push_subscription', {
          p_endpoint: sub.endpoint,
          p_p256dh: String(sub.keys.p256dh),
          p_auth_key: String(sub.keys.auth),
        }, session.sbAccess);
        persisted = true;
      } catch { /* non-fatal if older schema */ }
    }

    return res.status(200).json({
      ok: true,
      registered: true,
      persisted,
      endpointHost: new URL(sub.endpoint).hostname,
      timestamp: new Date().toISOString(),
    });
  }

  res.setHeader('Allow', 'GET, POST');
  return res.status(405).json({ error: 'Method Not Allowed' });
}
