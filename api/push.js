export default function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Content-Type', 'application/json; charset=utf-8');

  if (req.method === 'GET') {
    const vapidPublicKey = process.env.VAPID_PUBLIC_KEY || null;
    return res.status(200).json({
      ok: true,
      webPushConfigured: Boolean(vapidPublicKey),
      vapidPublicKey,
      supportedEvents: ['message', 'call', 'key_exchange'],
    });
  }

  if (req.method === 'POST') {
    const body = typeof req.body === 'string' ? JSON.parse(req.body || '{}') : (req.body || {});
    const sub = body.subscription;
    if (!sub || typeof sub.endpoint !== 'string' || !sub.endpoint.startsWith('https://')) {
      return res.status(400).json({ ok: false, error: 'Valid HTTPS PushSubscription endpoint required' });
    }
    return res.status(200).json({
      ok: true,
      registered: true,
      endpointHost: new URL(sub.endpoint).hostname,
      timestamp: new Date().toISOString(),
    });
  }

  res.setHeader('Allow', 'GET, POST');
  return res.status(405).json({ error: 'Method Not Allowed' });
}
