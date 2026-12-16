const CACHE_NAME = 'quantro-messenger-v24.0.0';
const SHELL_ASSETS = [
  '/',
  '/index.html',
  '/css/styles.css',
  '/js/quantum-rsa.js',
  '/js/ml-kem-768.js',
  '/js/billing-admin.js',
  '/js/observability.js',
  '/js/storage.js',
  '/js/video-effects.js',
  '/js/webrtc-call.js',
  '/js/api-client.js',
  '/js/chat-render.js',
  '/js/format-utils.js',
  '/js/state-factory.js',
  '/js/realtime-client.js',
  '/js/ui-a11y.js',
  '/js/i18n.js',
  '/js/wp-extras.js',
  '/js/wp-settings.js',
  '/js/app-updater.js',
  '/js/sticker-engine.js',
  '/js/pro-features.js',
  '/js/chat-features.js',
  '/js/emoji-data.js',
  '/js/app.js',
  '/assets/icon.svg',
  '/manifest.webmanifest',
];

self.addEventListener('message', (event) => {
  if (event.data && event.data.type === 'SKIP_WAITING') {
    self.skipWaiting();
  }
});

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) => cache.addAll(SHELL_ASSETS)).then(() => self.skipWaiting())
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== CACHE_NAME).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', (event) => {
  const { request } = event;
  if (request.method !== 'GET') return;
  const url = new URL(request.url);
  if (url.pathname.startsWith('/api/') || url.pathname.startsWith('/downloads/') || url.pathname.endsWith('.apk')) return;
  event.respondWith(
    fetch(request)
      .then((res) => {
        if (res && res.status === 200 && url.origin === self.location.origin) {
          const clone = res.clone();
          caches.open(CACHE_NAME).then((cache) => cache.put(request, clone));
        }
        return res;
      })
      .catch(() => caches.match(request).then((cached) => cached || caches.match('/index.html')))
  );
});

self.addEventListener('push', (event) => {
  let payload = { title: 'Quantro Messenger', body: 'Yeni Kuantum RSA şifreli mesajınız var.' };
  try {
    if (event.data) payload = { ...payload, ...event.data.json() };
  } catch {
    if (event.data) payload.body = event.data.text();
  }
  event.waitUntil(
    self.registration.showNotification(payload.title, {
      body: payload.body,
      icon: '/assets/icon.svg',
      badge: '/assets/icon.svg',
      tag: payload.tag || 'quantro-msg',
      data: { url: payload.url || '/' },
    })
  );
});

self.addEventListener('notificationclick', (event) => {
  event.notification.close();
  const action = event.action || '';
  const data = event.notification.data || {};
  const targetUrl = data.url || '/';
  event.waitUntil(
    self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then((clients) => {
      const sameOrigin = clients.filter((c) => c.url.includes(self.location.origin));
      if (action === 'mark-read' || action === 'reject-call') {
        sameOrigin.forEach((c) => c.postMessage({ type: 'NOTIFICATION_ACTION', action, data }));
        return;
      }
      for (const c of sameOrigin) {
        if ('focus' in c) {
          c.postMessage({ type: 'NOTIFICATION_ACTION', action, data });
          return c.focus();
        }
      }
      return self.clients.openWindow(targetUrl);
    })
  );
});
