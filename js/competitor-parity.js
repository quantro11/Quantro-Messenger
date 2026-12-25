/**
 * Quantro Messenger v27.0 — Competitor Parity Module
 * 1. Broadcast Channels (Telegram/WhatsApp Channels) Helpers
 * 2. Silent Message Payload & Detection (Telegram Silent Send)
 * 3. Message Info / Delivery Receipt Summary Builder (WhatsApp Message Info)
 * 4. Video Note (Round Video Message) Metadata & Constraints
 * 5. Unread Messages Divider Helper & Language Detection for Translation
 */

export const VIDEO_NOTE_MAX_SEC = 30;
export const TRANSLATE_TARGET_LANGS = Object.freeze([
  { code: 'tr', label: 'Türkçe' },
  { code: 'en', label: 'English' },
  { code: 'de', label: 'Deutsch' },
  { code: 'fr', label: 'Français' },
  { code: 'es', label: 'Español' },
  { code: 'ar', label: 'العربية' },
]);

export function sanitizeChannelHandle(raw) {
  const clean = String(raw || '')
    .trim()
    .toLowerCase()
    .replace(/^@+/, '')
    .replace(/[^a-z0-9_]/g, '')
    .slice(0, 32);
  return clean.length >= 3 ? clean : null;
}

export function buildSilentMessagePayload(text) {
  const clean = String(text || '').trim();
  if (!clean) throw new Error('Mesaj boş olamaz.');
  return JSON.stringify({
    __qrsa_type: 'silent',
    text: clean.slice(0, 2000),
    silent: true,
  });
}

export function buildMessageInfoSummary(msg, { tickState = 'sent', cryptoMeta = null } = {}) {
  const created = msg?.created_at ? new Date(msg.created_at).toLocaleString('tr-TR') : 'Şimdi';
  const edited = msg?.edited_at ? new Date(msg.edited_at).toLocaleString('tr-TR') : null;
  const statusLabel = tickState === 'read'
    ? 'Okundu (Mavi Çift Tik)'
    : (tickState === 'delivered' ? 'Teslim Edildi (Çift Tik)' : 'Gönderildi (Tek Tik)');
  return {
    id: msg?.id || '',
    sender: msg?.sender || 'Siz',
    sentAt: created,
    editedAt: edited,
    status: statusLabel,
    encryption: cryptoMeta?.alg || 'NIST ML-KEM-768 + RSA-OAEP-4096 + AES-256-GCM',
    pfs: 'ECDH P-256 + HMAC-SHA-512 Double Ratchet',
  };
}

export function findFirstUnreadMessageId(messages = [], lastReadAtIso = null, myUserId = null) {
  if (!Array.isArray(messages) || !messages.length || !lastReadAtIso) return null;
  const cutoff = Date.parse(String(lastReadAtIso));
  if (!Number.isFinite(cutoff)) return null;
  for (const m of messages) {
    if (!m || m.deleted || m.sender_id === myUserId) continue;
    const ts = Date.parse(String(m.created_at || ''));
    if (Number.isFinite(ts) && ts > cutoff) return m.id;
  }
  return null;
}

export function detectSimpleLanguage(text) {
  const s = String(text || '');
  if (/[çğıöşüÇĞİÖŞÜ]/.test(s)) return 'tr';
  if (/[\u0600-\u06FF]/.test(s)) return 'ar';
  if (/[äöüßÄÖÜ]/.test(s)) return 'de';
  return 'en';
}
