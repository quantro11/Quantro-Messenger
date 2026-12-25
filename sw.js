import { decryptMessage, importIdentityBackup, isEncryptedWire } from './js/quantum-rsa.js';
import { vaultGet, vaultLoadCryptoIdentity } from './js/storage.js';

const CACHE_NAME = 'quantro-messenger-v27.6.0-r3';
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
  '/js/chat-ergonomics.js',
  '/js/cloud-key-vault.js',
  '/js/live-features.js',
  '/js/group-call.js',
  '/js/competitor-parity.js',
  '/js/story-studio.js',
  '/js/contacts-sync.js',
  '/js/emoji-data.js',
  '/js/app.js',
  '/assets/icon.svg',
  '/manifest.webmanifest',
];

const ATT_LABELS = {
  image: 'Fotoğraf',
  video: 'Video',
  audio: 'Sesli mesaj',
  file: 'Belge',
};

function summarizePlaintextForNotification(rawText, attachmentType = null, attachmentName = null) {
  if (rawText && typeof rawText === 'string' && rawText.startsWith('{"__qrsa_type"')) {
    try {
      const obj = JSON.parse(rawText);
      if (obj.__qrsa_type === 'voice_inline') {
        const dur = Number(obj.duration || 0);
        return dur > 0 ? `Sesli mesaj (${Math.floor(dur / 60)}:${String(dur % 60).padStart(2, '0')})` : 'Sesli mesaj';
      }
      if (obj.__qrsa_type === 'sticker') return obj.name ? `Çıkartma · ${obj.name}` : 'Çıkartma';
      if (obj.__qrsa_type === 'view_once') return 'Tek seferlik mesaj';
      if (obj.__qrsa_type === 'poll') return obj.question ? `Anket: ${obj.question}` : 'Anket';
      if (obj.__qrsa_type === 'task_card') return obj.title ? `Görev: ${obj.title}` : 'Görev';
      if (obj.__qrsa_type === 'contact') return obj.name ? `Kişi: ${obj.name}` : 'Kişi kartı';
      if (obj.__qrsa_type === 'location') return obj.label ? `Konum: ${obj.label}` : 'Konum paylaşıldı';
      if (obj.__qrsa_type === 'attachment' || obj.__qrsa_type === 'attachment_chunked') {
        const kind = ATT_LABELS[attachmentType] || (obj.mimeType?.startsWith('image/') ? 'Fotoğraf' : obj.mimeType?.startsWith('audio/') ? 'Sesli mesaj' : obj.mimeType?.startsWith('video/') ? 'Video' : 'Belge');
        if (obj.caption) return `${kind}: ${obj.caption}`;
        if (kind === 'Belge' && (obj.fileName || attachmentName)) return `Belge · ${obj.fileName || attachmentName}`;
        return kind;
      }
      if (obj.__qrsa_type === 'timed' || obj.__qrsa_type === 'reply') {
        return String(obj.text || '').trim() || 'Yeni mesaj';
      }
    } catch { /* fallback below */ }
  }
  const clean = String(rawText || '').trim();
  if (clean) return clean.length > 160 ? `${clean.slice(0, 157)}...` : clean;
  if (attachmentType) {
    const label = ATT_LABELS[attachmentType] || 'Belge';
    if (attachmentType === 'file' && attachmentName) return `Belge · ${attachmentName}`;
    return label;
  }
  return 'Yeni mesaj';
}

async function resolveOnDevicePushPreview(payload) {
  if (!payload?.roomId || payload.isCall) return null;
  try {
    const [prefs, meta, nativeId] = await Promise.all([
      vaultGet('wp_prefs_v7').catch(() => null),
      vaultGet('sw_user_meta').catch(() => null),
      vaultLoadCryptoIdentity().catch(() => null),
    ]);
    if (prefs && prefs.notification_show_preview === false) {
      return { body: 'Yeni şifreli mesaj', hidePreview: true };
    }
    const resp = await fetch(`/api/messages?room_id=${encodeURIComponent(payload.roomId)}&limit=1&peek=1`, {
      method: 'GET',
      credentials: 'include',
      cache: 'no-store',
    });
    if (!resp.ok) return null;
    const data = await resp.json();
    const msgs = Array.isArray(data?.messages) ? data.messages : [];
    const latest = msgs[msgs.length - 1];
    if (!latest) return null;

    const myUserId = meta?.userId || '';
    if (myUserId && String(latest.sender_id || '') === String(myUserId)) {
      return { skipSelf: true };
    }
    const senderTitle = latest.sender || payload.title || 'Quantro Messenger';
    const attType = latest.attachment_type || payload.attachmentType || null;
    const attName = latest.attachment_name || null;

    let plaintext = '';
    if (latest.content && isEncryptedWire(latest.content)) {
      try {
        let myIdentity = nativeId?.encKeyPair?.privateKey
          ? {
              encKeyPair: nativeId.encKeyPair,
              signKeyPair: nativeId.signKeyPair,
              pqKeyPair: nativeId.pqKeyPair || null,
              publicBundle: nativeId.publicBundle,
            }
          : null;
        if (!myIdentity) {
          const legacyBackup = await vaultGet('rsa_identity_v6').catch(() => null);
          if (legacyBackup) {
            myIdentity = await importIdentityBackup(legacyBackup).catch(() => null);
          }
        }
        const dec = await decryptMessage({
          wire: latest.content,
          roomId: payload.roomId,
          senderId: latest.sender_id || '',
          myUserId,
          myIdentity,
          peerBundles: {},
        });
        plaintext = dec?.plaintext || '';
      } catch {
        plaintext = '';
      }
    } else if (latest.content) {
      plaintext = String(latest.content);
    }

    const body = summarizePlaintextForNotification(plaintext, attType, attName);
    return { title: senderTitle, body };
  } catch {
    return null;
  }
}

async function showWhatsAppStyleNotification(title, opts) {
  try {
    await self.registration.showNotification(title, opts);
  } catch {
    // Fallback if browser rejects inline `type: 'text'` reply action
    const fallbackActions = Array.isArray(opts.actions)
      ? opts.actions.map((a) => ({ action: a.action, title: a.title }))
      : undefined;
    await self.registration.showNotification(title, { ...opts, actions: fallbackActions });
  }
}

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
      .then((keys) => Promise.all(keys.filter((k) => k.startsWith('quantro-messenger-v') && k !== CACHE_NAME).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', (event) => {
  const { request } = event;
  if (request.method !== 'GET') return;
  const url = new URL(request.url);
  if (url.origin !== self.location.origin || url.searchParams.has('ota')) return;
  if (
    url.pathname.startsWith('/api/')
    || url.pathname.startsWith('/downloads/')
    || url.pathname.startsWith('/tanitim')
    || url.pathname.endsWith('.apk')
    || url.pathname.endsWith('.exe')
  ) return;
  event.respondWith(
    fetch(request)
      .then((res) => {
        if (res && res.status === 200 && url.origin === self.location.origin) {
          const clone = res.clone();
          caches.open(CACHE_NAME).then((cache) => cache.put(request, clone));
        }
        return res;
      })
      .catch(async () => {
        const cache = await caches.open(CACHE_NAME);
        const cached = await cache.match(request);
        if (cached) return cached;
        if (request.mode === 'navigate') return (await cache.match('/index.html')) || Response.error();
        return Response.error();
      })
  );
});

self.addEventListener('push', (event) => {
  let payload = {
    type: 'message',
    title: 'Quantro Messenger',
    body: 'Yeni mesaj',
    tag: 'quantro-msg',
    url: '/',
    isCall: false,
  };
  try {
    if (event.data) payload = { ...payload, ...event.data.json() };
  } catch {
    if (event.data) payload.body = event.data.text();
  }

  event.waitUntil((async () => {
    // 1. Caller cancelled or rejected call -> immediately dismiss lock-screen ringing notification
    if (payload.type === 'call_ended') {
      const existing = await self.registration.getNotifications({ tag: payload.tag || `quantro-call-${payload.roomId || ''}` });
      existing.forEach((n) => n.close());
      return;
    }

    // 2. Skip OS banner only if user is actively looking at that exact chat room right now
    const openClients = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
    const focusedOnRoom = !payload.isCall && openClients.some(
      (c) => c.visibilityState === 'visible' && c.focused && payload.roomId && c.url.includes(payload.roomId),
    );
    if (focusedOnRoom) return;

    // 3. On-device E2EE decryption (100% Zero-Trust: plaintext never touches server or push relay)
    let title = payload.title || 'Quantro Messenger';
    let body = payload.body || (payload.isCall ? 'Gelen arama' : 'Yeni mesaj');
    if (!payload.isCall && payload.roomId) {
      const decrypted = await resolveOnDevicePushPreview(payload);
      if (decrypted?.skipSelf) return;
      if (decrypted?.title) title = decrypted.title;
      if (decrypted?.body) body = decrypted.body;
    }

    const isCall = Boolean(payload.isCall);
    const notifOpts = {
      body,
      icon: '/assets/icon.svg',
      badge: '/assets/icon.svg',
      tag: payload.tag || (isCall ? `quantro-call-${payload.roomId || 'ring'}` : `quantro-msg-${payload.roomId || 'gen'}`),
      renotify: true,
      requireInteraction: isCall,
      silent: false,
      timestamp: Number(payload.ts) || Date.now(),
      vibrate: isCall ? [500, 250, 500, 250, 500, 250] : [140, 60, 140],
      actions: isCall
        ? [
            { action: 'answer-call', title: 'Cevapla' },
            { action: 'reject-call', title: 'Reddet' },
          ]
        : [
            { action: 'reply', type: 'text', title: 'Yanıtla', placeholder: 'Hızlı yanıt yaz...' },
            { action: 'mark-read', title: 'Okundu' },
          ],
      data: {
        url: payload.url || (payload.roomId ? `/?room=${encodeURIComponent(payload.roomId)}` : '/'),
        roomId: payload.roomId || null,
        callId: payload.callId || null,
        callMode: payload.callMode || null,
        isCall,
      },
    };

    await showWhatsAppStyleNotification(title, notifOpts);

    if (typeof self.navigator !== 'undefined' && typeof self.navigator.setAppBadge === 'function') {
      try {
        const active = await self.registration.getNotifications();
        await self.navigator.setAppBadge(Math.max(1, active.length));
      } catch { /* ignore unsupported badge */ }
    }
  })());
});

self.addEventListener('notificationclick', (event) => {
  event.notification.close();
  const action = event.action || '';
  const data = event.notification.data || {};
  const replyText = typeof event.reply === 'string' ? event.reply.trim() : '';
  const roomId = data.roomId || '';
  const baseUrl = roomId ? `/?room=${encodeURIComponent(roomId)}` : (data.url || '/');

  event.waitUntil((async () => {
    const clients = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
    const sameOrigin = clients.filter((c) => c.url.includes(self.location.origin));

    // Action: Mark Read directly from lock screen / notification shade without opening app
    if (action === 'mark-read') {
      if (roomId) {
        await fetch(`/api/messages?room_id=${encodeURIComponent(roomId)}&limit=1`, {
          method: 'GET',
          credentials: 'include',
          cache: 'no-store',
        }).catch(() => {});
      }
      sameOrigin.forEach((c) => c.postMessage({ type: 'NOTIFICATION_ACTION', action: 'mark-read', data }));
      if (typeof self.navigator !== 'undefined' && typeof self.navigator.clearAppBadge === 'function') {
        const remaining = await self.registration.getNotifications().catch(() => []);
        if (!remaining.length) self.navigator.clearAppBadge().catch(() => {});
      }
      return;
    }

    // Action: Reject incoming call directly from lock screen even when app is closed
    if (action === 'reject-call') {
      if (roomId && data.callId) {
        await fetch('/api/realtime', {
          method: 'POST',
          credentials: 'include',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            action: 'call_signal',
            room_id: roomId,
            signal_type: 'reject',
            payload: { type: 'reject', callId: data.callId, roomId, mode: data.callMode || 'audio' },
          }),
        }).catch(() => {});
      }
      sameOrigin.forEach((c) => c.postMessage({ type: 'NOTIFICATION_ACTION', action: 'reject-call', data }));
      return;
    }

    // Action: Direct Inline Reply from lock screen / shade (encrypted by live app client)
    if (action === 'reply' && replyText) {
      if (sameOrigin.length > 0) {
        sameOrigin[0].postMessage({ type: 'NOTIFICATION_ACTION', action: 'quick-reply', data: { ...data, text: replyText } });
        return;
      }
      const draftUrl = `${baseUrl}${baseUrl.includes('?') ? '&' : '?'}draft=${encodeURIComponent(replyText)}`;
      return self.clients.openWindow(draftUrl);
    }

    // Action: Answer call or tap notification -> focus existing window or open straight to chat/call
    const targetUrl = action === 'answer-call' && data.callId
      ? `${baseUrl}${baseUrl.includes('?') ? '&' : '?'}accept_call=${encodeURIComponent(data.callId)}`
      : baseUrl;

    for (const c of sameOrigin) {
      if ('focus' in c) {
        c.postMessage({ type: 'NOTIFICATION_ACTION', action: action || 'open-chat', data });
        return c.focus();
      }
    }
    return self.clients.openWindow(targetUrl);
  })());
});
