/**
 * Quantro Messenger v9.0 — Pure Chat Features Helpers
 * - Zero external dependencies, zero DB URLs, strict escape-first XSS safety.
 */

export const EMOJI_CATEGORIES = [
  {
    id: 'faces',
    label: 'İfade',
    items: ['😀', '😃', '😄', '😁', '😂', '🤣', '😊', '😇', '🙂', '😉', '😍', '🥰', '😘', '😋', '😎', '🤩', '🥳', '🤔', '🤨', '😐', '😑', '🙄', '😏', '😮', '😢', '😭', '😤', '😡', '🤯', '😴', '🤮', '🤧'],
  },
  {
    id: 'gestures',
    label: 'Jest',
    items: ['👍', '👎', '👏', '🙌', '🤝', '🙏', '✌️', '🤞', '🤟', '👌', '🤌', '💪', '🫶', '👋', '🫡', '✍️', '👀', '🧠', '🎉', '🔥', '💯', '⚡', '✨', '🚀'],
  },
  {
    id: 'hearts',
    label: 'Kalp',
    items: ['❤️', '🧡', '💛', '💚', '💙', '💜', '🖤', '🤍', '🤎', '💔', '❤️‍🔥', '💕', '💞', '💓', '💗', '💖', '💘', '💝', '🌟', '⭐', '🌈', '☀️', '🌙', '☕'],
  },
  {
    id: 'objects',
    label: 'Simge',
    items: ['📌', '📍', '📎', '📁', '📄', '📷', '🎥', '🎙️', '📞', '🔒', '🔑', '🛡️', '✅', '❌', '⚠️', '❓', '💡', '🔔', '🔕', '⏰', '📅', '💬', '📊', '🏆'],
  },
];

export function escapeHtmlStrict(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/**
 * Formats WhatsApp-style inline markdown (*bold*, _italic_, ~strike~, `code`)
 * and auto-linkifies strictly https?:// URLs AFTER full HTML escaping (100% XSS-safe).
 */
export function formatMessageMarkdown(rawText) {
  const escaped = escapeHtmlStrict(rawText);
  // Protect inline code spans first so markdown inside `code` isn't touched
  const codeSpans = [];
  let work = escaped.replace(/`([^`\n]+)`/g, (_, inner) => {
    const idx = codeSpans.length;
    codeSpans.push(`<code>${inner}</code>`);
    return `\u0000CODE${idx}\u0000`;
  });

  // Safe https?:// auto-linking (only http/https, never javascript: or data:)
  work = work.replace(/\b(https?:\/\/[^\s<>"'()]+[^\s<>"'().,!?;:])/gi, (url) => {
    return `<a class="msg-link" href="${url}" target="_blank" rel="noopener noreferrer">${url}</a>`;
  });

  // WhatsApp & Telegram markdown formatting (*bold*, _italic_, ~strike~, ||spoiler||, > quote)
  work = work
    .replace(/\|\|([^|\n]{1,300})\|\|/g, '<span class="msg-spoiler" role="button" tabindex="0" data-action="reveal-spoiler" title="Görmek için dokun">$1</span>')
    .replace(/(^|\n)&gt;\s?([^\n]+)/g, '$1<blockquote class="msg-quote">$2</blockquote>')
    .replace(/(^|[\s(>])\*([^*\n]+)\*(?=$|[\s.,!?;:)<])/g, '$1<strong>$2</strong>')
    .replace(/(^|[\s(>])_([^_\n]+)_(?=$|[\s.,!?;:)<])/g, '$1<em>$2</em>')
    .replace(/(^|[\s(>])~([^~\n]+)~(?=$|[\s.,!?;:)<])/g, '$1<del>$2</del>');

  // Restore inline code spans
  work = work.replace(/\u0000CODE(\d+)\u0000/g, (_, idx) => codeSpans[Number(idx)] || '');
  return work;
}

export function formatDateDividerLabel(isoOrDate, nowDate = new Date()) {
  const d = isoOrDate instanceof Date ? isoOrDate : new Date(isoOrDate);
  if (Number.isNaN(d.getTime())) return '';
  const startOfDay = (dt) => new Date(dt.getFullYear(), dt.getMonth(), dt.getDate()).getTime();
  const diffDays = Math.round((startOfDay(nowDate) - startOfDay(d)) / 86400000);
  if (diffDays === 0) return 'Bugün';
  if (diffDays === 1) return 'Dün';
  return d.toLocaleDateString('tr-TR', { day: 'numeric', month: 'long', year: 'numeric' });
}

export function isRoomLocked(room, wpPrefs = {}) {
  if (!room) return false;
  if (room.locked === true) return true;
  const arr = Array.isArray(wpPrefs?.locked_room_ids) ? wpPrefs.locked_room_ids : [];
  return arr.includes(room.room_id);
}

export function isRoomMuted(room, nowMs = Date.now()) {
  if (!room || !room.muted) return false;
  if (!room.muted_until) return true;
  const untilMs = new Date(room.muted_until).getTime();
  if (Number.isNaN(untilMs)) return true;
  return untilMs > nowMs;
}

export function formatMuteUntilLabel(room, nowMs = Date.now()) {
  if (!isRoomMuted(room, nowMs)) return 'Bildirimler açık';
  if (!room.muted_until) return 'Her zaman sessiz';
  const dt = new Date(room.muted_until);
  return `${dt.toLocaleDateString('tr-TR', { day: 'numeric', month: 'short' })} ${dt.toLocaleTimeString('tr-TR', { hour: '2-digit', minute: '2-digit' })} tarihine kadar sessiz`;
}

export function buildContactCardPayload(name, phone) {
  const cleanName = String(name || '').trim().slice(0, 40);
  const cleanPhone = String(phone || '').trim();
  if (cleanName.length < 2 || !/^\+905\d{9}$/.test(cleanPhone)) {
    throw new Error('Geçerli kişi adı ve +905xxxxxxxxx telefon numarası gerekli');
  }
  return JSON.stringify({
    __qrsa_type: 'contact',
    name: cleanName,
    phone: cleanPhone,
  });
}

export function buildLocationCardPayload(label, lat, lng) {
  const cleanLabel = String(label || '').trim().slice(0, 100);
  const latNum = Number(lat);
  const lngNum = Number(lng);
  if (!Number.isFinite(latNum) || latNum < -90 || latNum > 90 || !Number.isFinite(lngNum) || lngNum < -180 || lngNum > 180) {
    throw new Error('Geçerli enlem (-90..90) ve boylam (-180..180) gerekli');
  }
  return JSON.stringify({
    __qrsa_type: 'location',
    label: cleanLabel || `${latNum.toFixed(5)}, ${lngNum.toFixed(5)}`,
    lat: Number(latNum.toFixed(6)),
    lng: Number(lngNum.toFixed(6)),
  });
}

export function buildSingleRoomExportText({ room, messages = [], myName = 'Ben' }) {
  const title = room ? (room.is_direct ? (room.other_name || room.room_name) : room.room_name) : 'Sohbet';
  const lines = [
    `Quantro Messenger — Sohbet Dışa Aktarımı`,
    `Sohbet: ${title}`,
    `Tarih: ${new Date().toLocaleString('tr-TR')}`,
    '==================================================',
    '',
  ];
  for (const m of messages) {
    const ts = m.created_at ? new Date(m.created_at).toLocaleString('tr-TR') : '';
    const who = m.mine ? myName : (m.sender || title);
    const body = m.deleted ? '[Bu mesaj silindi]' : (m.plaintext || '[Medya / Kart]');
    lines.push(`[${ts}] ${who}: ${body}`);
  }
  return lines.join('\n');
}

export function filterRoomsForSidebar({
  rooms = [],
  wpPrefs = {},
  activeFilter = null,
  showArchived = false,
  showLocked = false,
  searchQuery = '',
  contactLists = [],
  getUnread = () => 0,
}) {
  const isLocked = (r) => isRoomLocked(r, wpPrefs);
  const q = String(searchQuery || '').trim().toLowerCase();

  let list = rooms.slice();
  if (showLocked || activeFilter === '__locked__') {
    list = list.filter((r) => isLocked(r));
  } else {
    list = list.filter((r) => !isLocked(r));
    if (showArchived) {
      list = list.filter((r) => r.archived);
    } else {
      list = list.filter((r) => !r.archived);
      if (activeFilter === '__unread__') {
        list = list.filter((r) => getUnread(r) > 0 || Boolean(r.marked_unread));
      } else if (activeFilter === '__favorites__') {
        list = list.filter((r) => Boolean(r.favorite));
      } else if (activeFilter === '__groups__') {
        list = list.filter((r) => !r.is_direct);
      } else if (activeFilter === '__pinned__') {
        list = list.filter((r) => Boolean(r.pinned));
      } else if (activeFilter) {
        const cl = (contactLists || []).find((l) => l.id === activeFilter);
        const allowed = new Set(cl ? cl.room_ids : []);
        list = list.filter((r) => allowed.has(r.room_id));
      }
    }
  }

  if (q) {
    list = list.filter((r) => {
      const label = (r.is_direct ? (r.other_name || r.room_name) : r.room_name) || '';
      return label.toLowerCase().includes(q);
    });
  }
  return list;
}
