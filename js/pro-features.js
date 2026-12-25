/**
 * Quantro Messenger v23.0 — Beyond-WhatsApp Value-Added Productivity, Privacy & Shield Suite
 * 1. Scheduled E2EE Messages (Zamanlanmış Mesajlar — IndexedDB persistent queue)
 * 2. Quick Slash-Command Templates (/selam, /toplanti, /mesgul, /iban...)
 * 3. Focus Mode / Quiet Hours (Sessiz Saatler — ergonomic notification suppression)
 * 4. Multi-Workspace Profiles (Tümü · İş · Aile · Kişisel — independent room filters & mute profiles)
 * 5. Encrypted Mini Task / Decision Cards (__qrsa_type: 'task_card' & 'task_toggle')
 * 6. On-Device Global E2EE Message & Voice Transcript Search + Extractive Voice Summary
 * 7. Ephemeral Phone-Free Invite Link helpers (QINV1)
 * 8. Shielded Secret Room (Screenshot/Clipboard Guard + Forensic Watermark + Android FLAG_SECURE)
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

// ---- 1. Slash Templates ----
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
    for (const item of userTemplates) {
      const cmd = normalizeTemplateCommand(item?.cmd);
      const text = String(item?.text || '').trim().slice(0, 500);
      if (cmd && text) {
        map.set(cmd, { cmd, title: String(item.title || cmd.slice(1)).slice(0, 40), text, custom: true });
      }
    }
  }
  return Array.from(map.values());
}

// ---- 2. Focus Mode / Quiet Hours ----
function parseHmToMinutes(hm) {
  const m = /^(\d{2}):(\d{2})$/.exec(String(hm || '').trim());
  if (!m) return null;
  const h = Number(m[1]);
  const min = Number(m[2]);
  if (h < 0 || h > 23 || min < 0 || min > 59) return null;
  return h * 60 + min;
}

export function isWithinQuietHours(prefs = {}, nowDate = new Date()) {
  if (!prefs?.quiet_hours_enabled) return false;
  const start = parseHmToMinutes(prefs.quiet_hours_start || '23:00');
  const end = parseHmToMinutes(prefs.quiet_hours_end || '08:00');
  if (start === null || end === null) return false;
  const cur = nowDate.getHours() * 60 + nowDate.getMinutes();
  if (start === end) return false;
  if (start < end) return cur >= start && cur < end;
  return cur >= start || cur < end;
}

// ---- 3. Scheduled E2EE Messages ----
export function createScheduledMessageItem({ roomId, roomName, text, sendAtMs }) {
  const cleanText = String(text || '').trim().slice(0, 2000);
  const ts = Number(sendAtMs);
  if (!roomId || !cleanText || !Number.isFinite(ts) || ts < Date.now() + 5_000) {
    throw new Error('Geçerli mesaj ve ileri bir gönderim zamanı seçin.');
  }
  return {
    clientId: crypto.randomUUID(),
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

// ---- 4. Multi-Workspace Profiles (Tümü / İş / Aile / Kişisel) ----
export const WORKSPACE_PROFILES = Object.freeze([
  { id: 'all', label: 'Tümü', icon: '', accent: '#5b8cff' },
  { id: 'work', label: 'İş', icon: '', accent: '#38bdf8' },
  { id: 'family', label: 'Aile', icon: '', accent: '#34d399' },
  { id: 'personal', label: 'Kişisel', icon: '', accent: '#a78bfa' },
]);

const VALID_WORKSPACE_IDS = new Set(['work', 'family', 'personal']);

export function normalizeWorkspaceId(raw) {
  const id = String(raw || '').trim().toLowerCase();
  return VALID_WORKSPACE_IDS.has(id) ? id : 'personal';
}

export function getRoomWorkspace(roomId, prefs = {}) {
  const map = prefs?.room_workspaces;
  if (!roomId || !map || typeof map !== 'object') return 'personal';
  return normalizeWorkspaceId(map[roomId]);
}

export function isRoomMutedByWorkspace(roomId, prefs = {}) {
  const ws = getRoomWorkspace(roomId, prefs);
  const mutedMap = prefs?.muted_workspaces;
  if (!mutedMap || typeof mutedMap !== 'object') return false;
  return Boolean(mutedMap[ws]);
}

export function filterRoomsByWorkspace(rooms = [], activeWorkspace = 'all', prefs = {}) {
  if (!activeWorkspace || activeWorkspace === 'all') return rooms;
  const target = normalizeWorkspaceId(activeWorkspace);
  return (Array.isArray(rooms) ? rooms : []).filter((r) => getRoomWorkspace(r.room_id, prefs) === target);
}

// ---- 5. Encrypted In-Chat Mini Task / Decision Cards ----
export function buildTaskCardPayload({ id, title, assignee = '', dueDate = '', items = [] }) {
  const cleanTitle = String(title || '').trim().slice(0, 120);
  const cleanItems = (Array.isArray(items) ? items : [])
    .map((it, idx) => {
      if (typeof it === 'string') {
        const text = it.trim().slice(0, 140);
        return text ? { id: `i${idx + 1}`, text, done: false } : null;
      }
      const text = String(it?.text || '').trim().slice(0, 140);
      if (!text) return null;
      return { id: String(it.id || `i${idx + 1}`).slice(0, 24), text, done: Boolean(it.done) };
    })
    .filter(Boolean)
    .slice(0, 10);

  if (!cleanTitle || !cleanItems.length) {
    throw new Error('Görev başlığı ve en az 1 madde gerekli.');
  }
  return JSON.stringify({
    __qrsa_type: 'task_card',
    id: String(id || `task-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`).slice(0, 64),
    title: cleanTitle,
    assignee: String(assignee || '').trim().slice(0, 48),
    dueDate: String(dueDate || '').trim().slice(0, 24),
    items: cleanItems,
  });
}

export function parseTaskCardPayload(obj) {
  if (!obj || obj.__qrsa_type !== 'task_card') return null;
  const title = String(obj.title || '').trim().slice(0, 120);
  if (!title || !Array.isArray(obj.items) || !obj.items.length) return null;
  const items = obj.items
    .map((it, idx) => {
      const text = String(it?.text || '').trim().slice(0, 140);
      if (!text) return null;
      return { id: String(it.id || `i${idx + 1}`).slice(0, 24), text, done: Boolean(it.done) };
    })
    .filter(Boolean)
    .slice(0, 10);
  if (!items.length) return null;
  return {
    id: String(obj.id || 'task').slice(0, 64),
    title,
    assignee: String(obj.assignee || '').trim().slice(0, 48),
    dueDate: String(obj.dueDate || '').trim().slice(0, 24),
    items,
  };
}

export function buildTaskTogglePayload({ taskId, itemId, done, by = '' }) {
  if (!taskId || !itemId) throw new Error('Geçersiz görev işaretleme verisi.');
  return JSON.stringify({
    __qrsa_type: 'task_toggle',
    taskId: String(taskId).slice(0, 64),
    itemId: String(itemId).slice(0, 24),
    done: Boolean(done),
    by: String(by || '').trim().slice(0, 48),
  });
}

export function parseTaskTogglePayload(obj) {
  if (!obj || obj.__qrsa_type !== 'task_toggle' || !obj.taskId || !obj.itemId) return null;
  return {
    taskId: String(obj.taskId).slice(0, 64),
    itemId: String(obj.itemId).slice(0, 24),
    done: Boolean(obj.done),
    by: String(obj.by || '').trim().slice(0, 48),
  };
}

export function computeTaskProgress(items = [], overridesMap = null) {
  const list = Array.isArray(items) ? items : [];
  let doneCount = 0;
  const resolved = list.map((it) => {
    const done = overridesMap && Object.prototype.hasOwnProperty.call(overridesMap, it.id)
      ? Boolean(overridesMap[it.id])
      : Boolean(it.done);
    if (done) doneCount++;
    return { ...it, done };
  });
  const total = resolved.length;
  const percent = total ? Math.round((doneCount / total) * 100) : 0;
  return { items: resolved, doneCount, total, percent };
}

// ---- 6. On-Device Global E2EE Search & Extractive Voice Transcript Summary ----
const MAX_LOCAL_SEARCH_ENTRIES = 1200;

export function normalizeTurkishSearchText(str) {
  return String(str || '')
    .toLocaleLowerCase('tr')
    .replace(/\s+/g, ' ')
    .trim();
}

export function upsertLocalSearchEntry(indexArr, entry) {
  const text = String(entry?.text || '').trim();
  if (!entry?.msgId || !entry?.roomId || text.length < 2) return Array.isArray(indexArr) ? indexArr : [];
  const next = Array.isArray(indexArr) ? indexArr.slice() : [];
  const clean = {
    msgId: String(entry.msgId),
    roomId: String(entry.roomId),
    roomName: String(entry.roomName || 'Sohbet').slice(0, 60),
    senderName: String(entry.senderName || '').slice(0, 50),
    kind: ['voice', 'task', 'text'].includes(entry.kind) ? entry.kind : 'text',
    text: text.slice(0, 600),
    ts: Number(entry.ts) || Date.now(),
  };
  const existingIdx = next.findIndex((x) => x.msgId === clean.msgId);
  if (existingIdx >= 0) next[existingIdx] = clean;
  else next.unshift(clean);
  if (next.length > MAX_LOCAL_SEARCH_ENTRIES) next.length = MAX_LOCAL_SEARCH_ENTRIES;
  return next;
}

export function searchLocalIndex(indexArr = [], query = '', kindFilter = 'all') {
  const q = normalizeTurkishSearchText(query);
  if (!q) return [];
  const tokens = q.split(' ').filter(Boolean);
  const hits = [];
  for (const item of (Array.isArray(indexArr) ? indexArr : [])) {
    if (!item) continue;
    if (kindFilter && kindFilter !== 'all' && item.kind !== kindFilter) continue;
    const hay = normalizeTurkishSearchText(`${item.text} ${item.roomName} ${item.senderName}`);
    if (tokens.every((t) => hay.includes(t))) {
      hits.push(item);
      if (hits.length >= 60) break;
    }
  }
  return hits.sort((a, b) => (b.ts || 0) - (a.ts || 0));
}

export function summarizeVoiceTranscript(transcript = '') {
  const clean = String(transcript || '').replace(/\s+/g, ' ').trim();
  if (!clean) return '';
  if (clean.length <= 92) return clean;
  // Pick first high-signal sentence or clean word-bounded summary
  const sentences = clean.split(/(?<=[.!?])\s+/).filter(Boolean);
  if (sentences.length >= 2 && sentences[0].length <= 105) {
    return `${sentences[0]} (${sentences.length} cümle)`;
  }
  const cut = clean.slice(0, 88);
  const lastSpace = cut.lastIndexOf(' ');
  return `${(lastSpace > 40 ? cut.slice(0, lastSpace) : cut)}…`;
}

// ---- 7. Ephemeral Phone-Free Invite Helpers ----
export const INVITE_TTL_OPTIONS = Object.freeze([
  { sec: 900, label: '15 Dakika' },
  { sec: 3600, label: '1 Saat' },
  { sec: 86400, label: '24 Saat' },
  { sec: 604800, label: '7 Gün' },
]);

export function extractInviteTokenFromInput(raw) {
  const s = String(raw || '').trim();
  if (!s) return null;
  if (s.startsWith('QINV1.')) return s.split(/\s+/)[0];
  try {
    const u = new URL(s);
    const param = u.searchParams.get('invite');
    if (param && param.startsWith('QINV1.')) return param.trim();
  } catch { /* not a URL */ }
  const match = s.match(/QINV1\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/);
  return match ? match[0] : null;
}

// ---- 8. Shielded Secret Room (Screenshot / Clipboard Guard + Forensic Watermark) ----
export function isRoomShielded(roomId, prefs = {}) {
  if (prefs?.global_screen_shield) return true;
  if (!roomId || !prefs?.shielded_rooms || typeof prefs.shielded_rooms !== 'object') return false;
  return Boolean(prefs.shielded_rooms[roomId]);
}

export function isScreenshotShortcut(ev) {
  if (!ev) return false;
  const key = String(ev.key || '').toLowerCase();
  if (key === 'printscreen' || ev.code === 'PrintScreen') return true;
  if ((ev.metaKey || ev.ctrlKey) && ev.shiftKey && ['3', '4', '5', 's'].includes(key)) return true;
  return false;
}

export function formatShieldWatermark(user = {}, nowDate = new Date()) {
  const handle = user?.username ? `@${user.username}` : (user?.display_name || 'Quantro');
  const pad = (n) => String(n).padStart(2, '0');
  const stamp = `${nowDate.getFullYear()}-${pad(nowDate.getMonth() + 1)}-${pad(nowDate.getDate())} ${pad(nowDate.getHours())}:${pad(nowDate.getMinutes())}`;
  return `${handle} · ${stamp} · GİZLİ ODA`;
}

// Keep the original schedule and delivery ID until the server confirms persistence.
export function scheduleAfterAttempt(items, item, delivered, now = Date.now()) {
  if (delivered) return items.filter(row => row.id !== item.id);
  const attempts = (item.attempts || 0) + 1;
  const delay = Math.min(300000, 5000 * 2 ** Math.min(attempts, 6));
  return items.map(row => row.id === item.id ? { ...row, attempts, retryAt: now + delay } : row);
}
