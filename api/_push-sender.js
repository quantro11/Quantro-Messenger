/**
 * Quantro Messenger v24.0 — Real Background Web Push Dispatcher (RFC 8291 / VAPID)
 * - Dispatches zero-plaintext encrypted-safe wake notifications to offline room members.
 * - Never sends message ciphertext or plaintext over third-party push relays (FCM/Mozilla/Apple).
 * - Non-blocking fail-safe: gracefully skips if VAPID keys are not configured in env.
 */

import * as webpushMod from 'web-push';
import { callSupabaseRpc } from './_supabase.js';

const webpush = webpushMod.default || webpushMod;

let vapidConfiguredFor = '';

function ensureVapidConfigured() {
  const pub = (process.env.VAPID_PUBLIC_KEY || '').trim();
  const priv = (process.env.VAPID_PRIVATE_KEY || '').trim();
  const subject = (process.env.VAPID_SUBJECT || 'mailto:security@quantro-messenger.app').trim();
  if (!pub || !priv) return false;
  const sig = `${pub}:${priv.slice(0, 8)}:${subject}`;
  if (vapidConfiguredFor !== sig) {
    webpush.setVapidDetails(subject, pub, priv);
    vapidConfiguredFor = sig;
  }
  return true;
}

export function isWebPushDispatcherReady() {
  return Boolean((process.env.VAPID_PUBLIC_KEY || '').trim() && (process.env.VAPID_PRIVATE_KEY || '').trim());
}

export async function dispatchPushToSubscription(sub, payloadObj, { urgency = 'normal', ttl = 300 } = {}) {
  if (!ensureVapidConfigured()) return { ok: false, skipped: true, reason: 'vapid_unconfigured' };
  if (!sub?.endpoint || !sub?.p256dh || !sub?.auth_key) {
    return { ok: false, skipped: true, reason: 'invalid_subscription' };
  }
  const pushSub = {
    endpoint: sub.endpoint,
    keys: {
      p256dh: sub.p256dh,
      auth: sub.auth_key,
    },
  };
  try {
    await webpush.sendNotification(pushSub, JSON.stringify(payloadObj), {
      TTL: ttl,
      urgency,
    });
    return { ok: true };
  } catch (err) {
    return { ok: false, statusCode: err?.statusCode || 500, error: err?.message || 'push_failed' };
  }
}

const ATTACHMENT_LABELS = Object.freeze({
  image: 'Fotoğraf',
  video: 'Video',
  audio: 'Sesli mesaj',
  file: 'Belge',
});

export async function notifyRoomMembersPush({
  roomId,
  token,
  eventType = 'message',
  senderName = 'Quantro',
  callMode = null,
  callId = null,
  messageId = null,
  attachmentType = null,
  attachmentName = null,
}) {
  if (!isWebPushDispatcherReady() || !roomId || !token) {
    return { dispatched: 0, skipped: true };
  }
  let subs = [];
  try {
    subs = await callSupabaseRpc('list_room_push_subscriptions', { p_room_id: roomId }, token);
  } catch {
    return { dispatched: 0, skipped: true };
  }
  if (!Array.isArray(subs) || !subs.length) return { dispatched: 0, skipped: false };

  const isCall = eventType === 'call';
  const isCallEnded = eventType === 'call_ended';
  const isAttachment = eventType === 'attachment' || Boolean(attachmentType);

  let payload;
  if (isCallEnded) {
    payload = {
      type: 'call_ended',
      tag: `quantro-call-${roomId}`,
      roomId,
      callId,
      isCall: false,
    };
  } else if (isCall) {
    const modeLabel = callMode === 'video' ? 'Gelen görüntülü arama' : 'Gelen sesli arama';
    payload = {
      type: 'call',
      title: senderName,
      body: modeLabel,
      tag: `quantro-call-${roomId}`,
      url: `/?room=${encodeURIComponent(roomId)}&incoming_call=${encodeURIComponent(callId || '')}`,
      roomId,
      callId,
      callMode: callMode === 'video' ? 'video' : 'audio',
      isCall: true,
      ts: Date.now(),
    };
  } else {
    let fallbackBody = 'Yeni mesaj';
    if (isAttachment && attachmentType) {
      const baseLabel = ATTACHMENT_LABELS[attachmentType] || 'Belge';
      const safeName = attachmentType === 'file' && attachmentName
        ? String(attachmentName).replace(/[^\p{L}\p{N}._ -]/gu, '').slice(0, 48)
        : '';
      fallbackBody = safeName ? `${baseLabel} · ${safeName}` : baseLabel;
    }
    payload = {
      type: isAttachment ? 'attachment' : 'message',
      title: senderName,
      body: fallbackBody,
      tag: `quantro-msg-${roomId}`,
      url: `/?room=${encodeURIComponent(roomId)}`,
      roomId,
      messageId,
      attachmentType: attachmentType || null,
      isCall: false,
      ts: Date.now(),
    };
  }

  const results = await Promise.allSettled(
    subs.slice(0, 30).map((s) =>
      dispatchPushToSubscription(s, payload, {
        urgency: 'high',
        ttl: isCall || isCallEnded ? 45 : 3600,
      }),
    ),
  );
  const dispatched = results.filter((r) => r.status === 'fulfilled' && r.value?.ok).length;
  return { dispatched, total: subs.length };
}
