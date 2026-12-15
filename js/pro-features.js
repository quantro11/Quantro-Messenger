/**
 * Quantro Messenger v22.0 — Beyond-WhatsApp Value-Added Productivity & Focus Utilities
 * 1. Scheduled E2EE Messages (Zamanlanmış Mesajlar — IndexedDB persistent queue)
 * 2. Quick Slash-Command Templates (/selam, /toplanti, /mesgul, /iban...)
 * 3. Focus Mode / Quiet Hours (Sessiz Saatler — ergonomic notification suppression)
 */

export const DEFAULT_QUICK_TEMPLATES = [
  { cmd: '/selam', title: 'Selamlaşma', text: 'Merhaba! Müsait olduğunda haberleşelim.' },
  { cmd: '/mesgul', title: 'Şu an meşgulüm', text: 'Şu an meşgulüm, birazdan dönüş yapacağım.' },
  { cmd: '/toplanti', title: 'Toplantıdayım', text: 'Şu an toplantıdayım, biter bitmez ararım.' },
  { cmd: '/yolda', title: 'Yoldayım', text: 'Yoldayım, yaklaşık 15 dakika içinde oradayım.' },
  { cmd: '/tesekkur', title: 'Teşekkürler', text: 'Çok teşekkür ederim, harika oldu!' },
];

export const QUICK_CALL_DECLINE_REPLIES = [
  'Şu an açamıyorum, birazdan ararım.',
  'Toplantıdayım, mesaj yazabilir misin?',
  '5 dakika içinde dönüş yapacağım.',
];

export function normalizeTemplateCommand(raw) {
  const clean = String(raw || '').trim().toLowerCase().replace(/\s+/g, '');
  if (!clean) return null;
  const withSlash = clean.startsWith('/') ? clean : `/${clean}`;
  if (!/^\/[a-z0-9çğıöşü_-]{2,20}$/i.test(withSlash)) return null;
  return withSlash;
}

export function matchQuickTemplates(inputText, userTemplates = []) {
  const txt = String(inputText || '');
  const m = txt.match(/(?:^|\s)(\/[a-z0-9çğıöşü_-]{0,20})$/i);
  if (!m) return null;
  const query = m[1].toLowerCase();
  const merged = mergeQuickTemplates(userTemplates);
  const hits = merged.filter((t) =>
    t.cmd.toLowerCase().startsWith(query) || t.title.toLowerCase().includes(query.slice(1)),
  );
  if (!hits.length) return null;
  return { query, matchStart: txt.length - m[1].length, hits: hits.slice(0, 6) };
}

export function mergeQuickTemplates(userTemplates = []) {
  const map = new Map();
  for (const t of DEFAULT_QUICK_TEMPLATES) map.set(t.cmd, t);
  if (Array.isArray(userTemplates)) {
    for (const t of userTemplates) {
      const cmd = normalizeTemplateCommand(t?.cmd);
      const text = String(t?.text || '').trim().slice(0, 500);
      if (cmd && text) {
        map.set(cmd, { cmd, title: String(t.title || cmd.slice(1)).slice(0, 32), text, custom: true });
      }
    }
  }
  return Array.from(map.values());
}

/**
 * Evaluates whether the current local clock falls inside user's Focus Mode Quiet Hours.
 * Handles overnight spans like 23:00 -> 08:00 cleanly.
 */
export function isWithinQuietHours(prefs = {}, nowDate = new Date()) {
  if (!prefs || !prefs.quiet_hours_enabled) return false;
  const parseMin = (hhmm, fallback) => {
    const m = String(hhmm || '').match(/^(\d{1,2}):(\d{2})$/);
    if (!m) return fallback;
    const h = Number(m[1]);
    const min = Number(m[2]);
    if (h < 0 || h > 23 || min < 0 || min > 59) return fallback;
    return h * 60 + min;
  };
  const start = parseMin(prefs.quiet_hours_start, 23 * 60);
  const end = parseMin(prefs.quiet_hours_end, 8 * 60);
  const cur = nowDate.getHours() * 60 + nowDate.getMinutes();
  if (start === end) return false;
  if (start < end) return cur >= start && cur < end;
  return cur >= start || cur < end;
}

export function createScheduledMessageItem({ roomId, roomName, text, sendAtMs }) {
  const cleanText = String(text || '').trim().slice(0, 2000);
  const ts = Number(sendAtMs);
  if (!roomId || !cleanText || !Number.isFinite(ts) || ts < Date.now() + 5_000) {
    throw new Error('Geçerli mesaj ve ileri bir gönderim zamanı seçin.');
  }
  return {
    id: `sched-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
    roomId: String(roomId),
    roomName: String(roomName || 'Sohbet').slice(0, 60),
    text: cleanText,
    sendAt: ts,
    createdAt: Date.now(),
  };
}

export function getDueScheduledMessages(list = [], nowMs = Date.now()) {
  const due = [];
  const pending = [];
  for (const item of (Array.isArray(list) ? list : [])) {
    if (item && Number(item.sendAt) <= nowMs) due.push(item);
    else if (item) pending.push(item);
  }
  return { due, pending };
}
