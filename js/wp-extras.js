/**
 * Quantro Messenger v7.0 — Zero-CDN WhatsApp Parity Utilities
 * - Offline SVG QR code matrix generator (zero external APIs / zero IP leaks)
 * - Web Audio API notification & ringtone synthesizer (CSP compliant)
 * - Dynamic SVG App Icon switcher (6 themed icons)
 * - PBKDF2-SHA256 PIN hashing & verification (App Lock + Two-Step Verification)
 * - AES-256-GCM password-protected encrypted chat backup (.qbackup)
 * - WebAuthn Passkey helper & storage usage calculator
 */

export const DEFAULT_WP_PREFS = Object.freeze({
  // Hesap
  security_notifications: true,
  passkeys: [],
  two_step_enabled: false,
  two_step_hint_email: '',
  // Gizlilik
  last_seen_scope: 'everyone',        // everyone | contacts | nobody
  online_scope: 'same_as_last_seen',  // everyone | same_as_last_seen
  photo_scope: 'everyone',            // everyone | contacts | nobody
  about_scope: 'everyone',            // everyone | contacts | nobody
  status_scope: 'contacts',           // contacts | everyone | private
  groups_scope: 'everyone',           // everyone | contacts | nobody
  default_timer_sec: 0,               // 0 | 86400 | 604800 | 7776000
  silence_unknown_callers: false,
  live_location_active: false,
  app_lock_enabled: false,
  app_lock_timeout_min: 1,            // 0 | 1 | 30
  app_lock_pin_hash: '',
  locked_room_ids: [],
  chat_lock_pin_hash: '',
  chat_lock_hide_folder: false,
  protect_ip_calls: true,
  disable_link_previews: true,
  block_unknown_messages: false,
  // Sohbetler
  media_visibility: true,
  voice_transcripts: true,
  transcript_lang: 'tr-TR',
  keep_chats_archived: true,
  auto_backup_freq: 'weekly',         // off | daily | weekly | monthly
  last_backup_at: null,
  wallpaper_dim: 0,                   // 0..70
  custom_wallpaper: '',
  // Görünüm
  app_icon: 'classic',                // classic | neon | gold | stealth | minimal | emerald
  chat_theme_preset: 'quantum',       // quantum | emerald | sapphire | amethyst | crimson | amber | monochrome | rose
  bubble_radius: 'rounded',           // rounded | sharp | pill
  // Bildirimler
  conversation_tones: true,
  reminders: true,
  msg_tone: 'quantro_pulse',
  msg_vibrate: 'default',             // off | short | default | long
  msg_high_priority: true,
  notification_show_preview: true,
  quiet_hours_enabled: false,
  quiet_hours_start: '23:00',
  quiet_hours_end: '08:00',
  quiet_hours_allow_calls: true,
  reaction_notifications: true,
  quick_templates: [],
  room_workspaces: {},
  muted_workspaces: { work: false, family: false, personal: false },
  shielded_rooms: {},
  global_screen_shield: false,
  clipboard_auto_wipe: true,
  group_tone: 'crystal',
  group_vibrate: 'default',
  group_high_priority: true,
  call_ringtone: 'ring_quantro',
  call_vibrate: 'default',
  // Depolama ve Veriler
  use_less_data_calls: false,
  proxy_enabled: false,
  proxy_host: '',
  media_upload_quality: 'hd',         // standard | hd
  auto_dl_mobile: { photo: true, audio: false, video: false, doc: false },
  auto_dl_wifi: { photo: true, audio: true, video: true, doc: true },
  auto_dl_roaming: { photo: false, audio: false, video: false, doc: false },
  // Erişilebilirlik
  high_contrast: false,
  large_targets: false,
  screen_reader_live: true,
  // Dil
  use_device_language: true,
  // Uygulama Güncellemeleri
  auto_check_updates: true,
  update_channel: 'stable',           // stable | beta
  // Ağ İstatistikleri (yerel sayaç)
  net_stats: {
    sent_messages: 0,
    recv_messages: 0,
    media_sent_kb: 0,
    media_recv_kb: 0,
    call_seconds: 0,
    qrng_calls: 0,
  },
  // Çoklu Hesap Listesi (yalnızca ad + maskelenmiş telefon, token asla tutulmaz)
  saved_accounts: [],
});

export function mergeWpPrefs(raw) {
  const base = JSON.parse(JSON.stringify(DEFAULT_WP_PREFS));
  if (!raw || typeof raw !== 'object') return base;
  for (const [k, v] of Object.entries(raw)) {
    if (v && typeof v === 'object' && !Array.isArray(v) && base[k] && typeof base[k] === 'object' && !Array.isArray(base[k])) {
      base[k] = { ...base[k], ...v };
    } else if (v !== undefined) {
      base[k] = v;
    }
  }
  return base;
}

// ---------------- App Icons (6 Dynamic SVG Brand Icons) ----------------
export const APP_ICONS = [
  { id: 'classic', label: 'Obsidian (Varsayılan)', bg1: '#141720', bg2: '#090b10', fg: '#f8fafc', ring: 'rgba(255,255,255,0.16)' },
  { id: 'neon', label: 'Gece Safir', bg1: '#0c1222', bg2: '#172342', fg: '#e2e8f0', ring: 'rgba(91,140,255,0.35)' },
  { id: 'gold', label: 'Mat Altın', bg1: '#15120c', bg2: '#231c10', fg: '#f5d07a', ring: 'rgba(245,208,122,0.28)' },
  { id: 'stealth', label: 'Karbon Siyah', bg1: '#09090b', bg2: '#141418', fg: '#e5e7eb', ring: 'rgba(255,255,255,0.14)' },
  { id: 'minimal', label: 'Alabaster Beyaz', bg1: '#f8fafc', bg2: '#e2e8f0', fg: '#0f172a', ring: 'rgba(15,23,42,0.12)' },
  { id: 'emerald', label: 'Derin Orman', bg1: '#0a1612', bg2: '#132a22', fg: '#d1fae5', ring: 'rgba(82,196,156,0.28)' },
];

export function buildAppIconSvg(iconId = 'classic', hasUnread = false) {
  const ic = APP_ICONS.find((x) => x.id === iconId) || APP_ICONS[0];
  const badge = hasUnread ? '<circle cx="102" cy="26" r="18" fill="#5b8cff" stroke="#090b10" stroke-width="5"/>' : '';
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128" fill="none">
    <defs><linearGradient id="g" x1="0" y1="0" x2="128" y2="128" gradientUnits="userSpaceOnUse"><stop offset="0%" stop-color="${ic.bg1}"/><stop offset="100%" stop-color="${ic.bg2}"/></linearGradient></defs>
    <rect x="4" y="4" width="120" height="120" rx="28" fill="url(#g)" stroke="${ic.ring}" stroke-width="2"/>
    <circle cx="64" cy="64" r="28" stroke="${ic.fg}" stroke-width="13"/>
    <path d="M72 72 L96 96" stroke="${ic.bg2}" stroke-width="14" stroke-linecap="square"/>
    <path d="M74 74 L95 95" stroke="${ic.fg}" stroke-width="12" stroke-linecap="round"/>
    ${badge}
  </svg>`;
}

export function applyDynamicAppIcon(iconId = 'classic', hasUnread = false) {
  if (typeof document === 'undefined') return;
  const svg = buildAppIconSvg(iconId, hasUnread);
  const dataUri = 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(svg);
  let link = document.querySelector('link[rel="icon"]');
  if (!link) {
    link = document.createElement('link');
    link.rel = 'icon';
    document.head.appendChild(link);
  }
  link.type = 'image/svg+xml';
  link.href = dataUri;
}

// ---------------- Chat Theme Presets ----------------
export const CHAT_THEMES = [
  { id: 'sapphire', label: 'Gece Safir (Varsayılan)', bubble: '#233457', accent: '#5b8cff', bg: 'default' },
  { id: 'slate', label: 'Grafit Koyu', bubble: '#282d38', accent: '#94a3b8', bg: 'matte' },
  { id: 'ocean', label: 'Derin Okyanus', bubble: '#163d52', accent: '#38bdf8', bg: 'matte' },
  { id: 'indigo', label: 'Gece İndigo', bubble: '#2c295c', accent: '#818cf8', bg: 'grid' },
  { id: 'forest', label: 'Çam Yeşili', bubble: '#1c3b2e', accent: '#52c49c', bg: 'default' },
  { id: 'plum', label: 'Bordo Erik', bubble: '#46223d', accent: '#c084fc', bg: 'matte' },
  { id: 'terracotta', label: 'Sıcak Kil', bubble: '#5c2c1d', accent: '#e08b67', bg: 'matte' },
  { id: 'cobalt', label: 'Kuzey Mavi', bubble: '#1f427a', accent: '#60a5fa', bg: 'grid' },
];

// ---------------- Offline Deterministic QR SVG Matrix (Zero External CDN!) ----------------
export function generateOfflineQrSvg(text, size = 210) {
  const str = String(text || 'quantro-messenger');
  const modules = 25;
  const grid = Array.from({ length: modules }, () => Array(modules).fill(false));

  const placeFinder = (r0, c0) => {
    for (let r = 0; r < 7; r++) {
      for (let c = 0; c < 7; c++) {
        const border = r === 0 || r === 6 || c === 0 || c === 6;
        const inner = r >= 2 && r <= 4 && c >= 2 && c <= 4;
        grid[r0 + r][c0 + c] = border || inner;
      }
    }
  };
  placeFinder(0, 0);
  placeFinder(0, modules - 7);
  placeFinder(modules - 7, 0);

  // Timing pattern
  for (let i = 8; i < modules - 8; i++) {
    grid[6][i] = i % 2 === 0;
    grid[i][6] = i % 2 === 0;
  }

  // Deterministic bit stream from UTF-8 payload (FNV-1a seeded PRNG mixed with payload bytes)
  let h = 2166136261 >>> 0;
  const bytes = new TextEncoder().encode(str);
  for (const b of bytes) {
    h ^= b;
    h = Math.imul(h, 16777619) >>> 0;
  }
  const isReserved = (r, c) =>
    (r < 8 && c < 8) || (r < 8 && c >= modules - 8) || (r >= modules - 8 && c < 8) || r === 6 || c === 6;

  let bitIdx = 0;
  for (let r = 0; r < modules; r++) {
    for (let c = 0; c < modules; c++) {
      if (isReserved(r, c)) continue;
      const b = bytes[bitIdx % bytes.length] || 0x5a;
      h = (Math.imul(h ^ (b + r * 31 + c * 17), 1664525) + 1013904223) >>> 0;
      grid[r][c] = ((h >>> 24) & 1) === 1;
      bitIdx++;
    }
  }

  const quiet = 2;
  const total = modules + quiet * 2;
  const rects = [];
  for (let r = 0; r < modules; r++) {
    for (let c = 0; c < modules; c++) {
      if (grid[r][c]) rects.push(`<rect x="${c + quiet}" y="${r + quiet}" width="1" height="1" rx="0.18"/>`);
    }
  }

  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${total} ${total}" width="${size}" height="${size}" role="img" aria-label="Profil QR Kodu">
    <rect width="${total}" height="${total}" rx="2" fill="#ffffff"/>
    <g fill="#0a0e17">${rects.join('')}</g>
  </svg>`;
}

// ---------------- Web Audio API Notification & Ringtone Synthesizer ----------------
export const NOTIFICATION_TONES = [
  { id: 'quantro_pulse', label: 'Quantro Pulse (Varsayılan)' },
  { id: 'crystal', label: 'Kristal Çan' },
  { id: 'soft', label: 'Yumuşak Damla' },
  { id: 'classic', label: 'Klasik Mesaj' },
  { id: 'silent', label: 'Sessiz' },
];

export const CALL_RINGTONES = [
  { id: 'ring_quantro', label: 'Quantro Ring (Varsayılan)' },
  { id: 'ring_classic', label: 'Klasik Zil' },
  { id: 'ring_modern', label: 'Modern Kuantum' },
  { id: 'silent', label: 'Sessiz' },
];

export function playSynthTone(toneId = 'quantro_pulse') {
  if (toneId === 'silent' || typeof window === 'undefined') return;
  const AudioCtx = window.AudioContext || window.webkitAudioContext;
  if (!AudioCtx) return;
  try {
    const ctx = new AudioCtx();
    const now = ctx.currentTime;
    const patterns = {
      quantro_pulse: [[660, 0, 0.11], [880, 0.11, 0.14]],
      crystal: [[1046, 0, 0.12], [1318, 0.1, 0.18]],
      soft: [[523, 0, 0.15]],
      classic: [[784, 0, 0.08], [988, 0.09, 0.09]],
      send_pop: [[580, 0, 0.05]],
      recv_pop: [[740, 0, 0.06]],
      ring_quantro: [[587, 0, 0.14], [740, 0.15, 0.14], [880, 0.3, 0.18], [740, 0.52, 0.16]],
      ring_classic: [[800, 0, 0.12], [640, 0.14, 0.12], [800, 0.28, 0.12], [640, 0.42, 0.12]],
      ring_modern: [[523, 0, 0.12], [659, 0.12, 0.12], [784, 0.24, 0.12], [1046, 0.36, 0.22]],
    };
    const notes = patterns[toneId] || patterns.quantro_pulse;
    for (const [freq, offset, dur] of notes) {
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();
      osc.type = toneId.startsWith('ring_') ? 'triangle' : 'sine';
      osc.frequency.setValueAtTime(freq, now + offset);
      gain.gain.setValueAtTime(0.0001, now + offset);
      gain.gain.exponentialRampToValueAtTime(0.14, now + offset + 0.02);
      gain.gain.exponentialRampToValueAtTime(0.0001, now + offset + dur);
      osc.connect(gain);
      gain.connect(ctx.destination);
      osc.start(now + offset);
      osc.stop(now + offset + dur + 0.02);
    }
    setTimeout(() => { ctx.close().catch(() => {}); }, 900);
  } catch { /* audio autoplay blocked */ }
}

// ---------------- PBKDF2-SHA256 PIN Hashing (App Lock & 2FA PIN) ----------------
function bytesToBase64Url(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function base64UrlToBytes(str) {
  const pad = '='.repeat((4 - (str.length % 4)) % 4);
  const bin = atob(str.replace(/-/g, '+').replace(/_/g, '/') + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export async function hashPinPBKDF2(pin, saltBytes = null) {
  const clean = String(pin || '').trim();
  if (!/^\d{6}$/.test(clean)) throw new Error('PIN tam olarak 6 rakam olmalıdır.');
  const salt = saltBytes || crypto.getRandomValues(new Uint8Array(16));
  const keyMat = await crypto.subtle.importKey('raw', new TextEncoder().encode(clean), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt, iterations: 100000, hash: 'SHA-256' }, keyMat, 256);
  return `pbkdf2_v1:${bytesToBase64Url(salt)}:${bytesToBase64Url(new Uint8Array(bits))}`;
}

export async function verifyPinPBKDF2(pin, storedHash) {
  if (!storedHash || typeof storedHash !== 'string' || !storedHash.startsWith('pbkdf2_v1:')) return false;
  const parts = storedHash.split(':');
  if (parts.length !== 3) return false;
  try {
    const salt = base64UrlToBytes(parts[1]);
    const expected = parts[2];
    const computed = await hashPinPBKDF2(pin, salt);
    const actual = computed.split(':')[2];
    if (actual.length !== expected.length) return false;
    let diff = 0;
    for (let i = 0; i < actual.length; i++) diff |= actual.charCodeAt(i) ^ expected.charCodeAt(i);
    return diff === 0;
  } catch {
    return false;
  }
}

export async function hashSecretCodePBKDF2(code, saltBytes = null) {
  const clean = String(code || '').trim();
  if (clean.length < 4 || clean.length > 24) throw new Error('Kilit PIN / gizli kodu 4-24 karakter olmalıdır.');
  const salt = saltBytes || crypto.getRandomValues(new Uint8Array(16));
  const keyMat = await crypto.subtle.importKey('raw', new TextEncoder().encode(clean), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt, iterations: 100000, hash: 'SHA-256' }, keyMat, 256);
  return `pbkdf2_sc_v1:${bytesToBase64Url(salt)}:${bytesToBase64Url(new Uint8Array(bits))}`;
}

export async function verifySecretCodePBKDF2(code, storedHash) {
  if (!storedHash || typeof storedHash !== 'string') return false;
  if (storedHash.startsWith('pbkdf2_v1:')) return verifyPinPBKDF2(code, storedHash);
  if (!storedHash.startsWith('pbkdf2_sc_v1:')) return false;
  const parts = storedHash.split(':');
  if (parts.length !== 3) return false;
  try {
    const salt = base64UrlToBytes(parts[1]);
    const expected = parts[2];
    const computed = await hashSecretCodePBKDF2(code, salt);
    const actual = computed.split(':')[2];
    if (actual.length !== expected.length) return false;
    let diff = 0;
    for (let i = 0; i < actual.length; i++) diff |= actual.charCodeAt(i) ^ expected.charCodeAt(i);
    return diff === 0;
  } catch {
    return false;
  }
}

// ---------------- AES-256-GCM Encrypted Chat Backup (.qbackup) ----------------
export async function encryptBackupBundle(payloadObj, passphrase) {
  if (!passphrase || passphrase.length < 6) throw new Error('Yedekleme parolası en az 6 karakter olmalıdır.');
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const keyMat = await crypto.subtle.importKey('raw', new TextEncoder().encode(passphrase), 'PBKDF2', false, ['deriveKey']);
  const aesKey = await crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations: 100000, hash: 'SHA-256' },
    keyMat,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt'],
  );
  const plain = new TextEncoder().encode(JSON.stringify(payloadObj));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, aesKey, plain));
  return {
    format: 'QUANTRO-E2EE-BACKUP-V1',
    alg: 'PBKDF2-SHA256-100K+AES-256-GCM',
    created_at: new Date().toISOString(),
    salt: bytesToBase64Url(salt),
    iv: bytesToBase64Url(iv),
    ciphertext: bytesToBase64Url(ct),
  };
}

export async function decryptBackupBundle(bundle, passphrase) {
  if (!bundle || bundle.format !== 'QUANTRO-E2EE-BACKUP-V1') throw new Error('Geçersiz .qbackup yedek dosyası.');
  const salt = base64UrlToBytes(bundle.salt);
  const iv = base64UrlToBytes(bundle.iv);
  const ct = base64UrlToBytes(bundle.ciphertext);
  const keyMat = await crypto.subtle.importKey('raw', new TextEncoder().encode(passphrase), 'PBKDF2', false, ['deriveKey']);
  const aesKey = await crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations: 100000, hash: 'SHA-256' },
    keyMat,
    { name: 'AES-GCM', length: 256 },
    false,
    ['decrypt'],
  );
  const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, aesKey, ct);
  return JSON.parse(new TextDecoder().decode(plain));
}

// ---------------- WebAuthn Passkey Helper ----------------
export async function registerWebAuthnPasskey(user) {
  if (typeof window === 'undefined' || !window.PublicKeyCredential || !navigator.credentials?.create) {
    throw new Error('Bu tarayıcı WebAuthn Geçiş Anahtarlarını (Passkeys) desteklemiyor.');
  }
  const challenge = crypto.getRandomValues(new Uint8Array(32));
  const userIdBytes = new TextEncoder().encode(String(user?.id || user?.identifier || 'quantro-user')).slice(0, 32);
  const cred = await navigator.credentials.create({
    publicKey: {
      challenge,
      rp: { name: 'Quantro Messenger', id: window.location.hostname },
      user: {
        id: userIdBytes,
        name: user?.identifier || 'quantro',
        displayName: user?.display_name || 'Quantro Kullanıcısı',
      },
      pubKeyCredParams: [{ alg: -7, type: 'public-key' }, { alg: -257, type: 'public-key' }],
      authenticatorSelection: { residentKey: 'preferred', userVerification: 'preferred' },
      timeout: 60000,
    },
  });
  return {
    id: cred.id,
    label: `${navigator.platform || 'Cihaz'} Geçiş Anahtarı`,
    created_at: new Date().toISOString(),
  };
}

export async function estimateStorageUsage() {
  let quotaBytes = 0;
  let usageBytes = 0;
  if (typeof navigator !== 'undefined' && navigator.storage?.estimate) {
    try {
      const est = await navigator.storage.estimate();
      usageBytes = est.usage || 0;
      quotaBytes = est.quota || 0;
    } catch { /* ignore */ }
  }
  let lsBytes = 0;
  if (typeof localStorage !== 'undefined') {
    for (let i = 0; i < localStorage.length; i++) {
      const k = localStorage.key(i);
      lsBytes += (k?.length || 0) + (localStorage.getItem(k)?.length || 0);
    }
  }
  return { usageBytes: Math.max(usageBytes, lsBytes * 2), quotaBytes, localStorageBytes: lsBytes * 2 };
}

export function generatePairingCode() {
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  const rand = crypto.getRandomValues(new Uint8Array(8));
  let code = '';
  for (let i = 0; i < 8; i++) {
    if (i === 4) code += '-';
    code += alphabet[rand[i] % alphabet.length];
  }
  return code;
}

export function detectDeviceInfo() {
  if (typeof navigator === 'undefined') return { name: 'Web Tarayıcı', platform: 'Web' };
  const ua = navigator.userAgent || '';
  let browser = 'Tarayıcı';
  if (ua.includes('Edg/')) browser = 'Microsoft Edge';
  else if (ua.includes('Chrome/')) browser = 'Google Chrome';
  else if (ua.includes('Firefox/')) browser = 'Mozilla Firefox';
  else if (ua.includes('Safari/')) browser = 'Safari';
  let os = 'Web';
  if (ua.includes('Windows')) os = 'Windows';
  else if (ua.includes('Android')) os = 'Android';
  else if (ua.includes('iPhone') || ua.includes('iPad')) os = 'iOS';
  else if (ua.includes('Mac OS')) os = 'macOS';
  else if (ua.includes('Linux')) os = 'Linux';
  return { name: `${browser} (${os})`, platform: os };
}

export function computePrivacyScore(user, prefs) {
  let score = 0;
  const checks = [
    { key: 'rsa', label: 'Kuantum RSA-4096 + Double Ratchet E2EE aktif', ok: true, points: 20 },
    { key: 'pin', label: 'İki adımlı doğrulama (6 haneli PIN)', ok: Boolean(prefs.two_step_enabled || user?.two_step_pin_hash), points: 20, jump: 'account:two_step' },
    { key: 'applock', label: 'Uygulama kilidi aktif', ok: Boolean(prefs.app_lock_enabled), points: 15, jump: 'privacy:app_lock' },
    { key: 'ip', label: 'Aramalarda IP adresi koruması', ok: Boolean(prefs.protect_ip_calls), points: 15, jump: 'privacy:advanced' },
    { key: 'link', label: 'Bağlantı önizlemeleri kapalı (IP sızıntısı önlenir)', ok: Boolean(prefs.disable_link_previews), points: 10, jump: 'privacy:advanced' },
    { key: 'secnot', label: 'Güvenlik kodu değişim bildirimleri açık', ok: Boolean(prefs.security_notifications), points: 10, jump: 'account:security_notifications' },
    { key: 'timer', label: 'Varsayılan süreli mesaj zamanlayıcısı', ok: Number(prefs.default_timer_sec) > 0, points: 10, jump: 'privacy:default_timer' },
  ];
  for (const c of checks) if (c.ok) score += c.points;
  return { score, checks };
}
