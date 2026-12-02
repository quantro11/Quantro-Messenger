import { LANGUAGES, TRANSLATIONS } from './i18n.js';
import {
  E2EE_CHUNK_BYTES,
  E2EE_MAX_FILE_BYTES,
  QuantumRatchetSession,
  calculateShannonEntropy,
  computeSafetyNumber,
  decodeKeyExchangeWire,
  decryptAttachment,
  decryptChunkedAttachment,
  decryptMessage,
  encodeKeyExchangeWire,
  encryptAttachment,
  encryptChunkedAttachment,
  encryptMessage,
  exportIdentityBackup,
  generateIdentityKeyPair,
  hexToBytes,
  importIdentityBackup,
  importPeerPublicBundle,
  isEncryptedWire,
  isKeyExchangeWire,
  randomBytes,
  simulateBB84Session,
} from './quantum-rsa.js';
import {
  enqueueOfflineMessage,
  flushOfflineOutbox,
  listOfflineMessages,
  vaultGet,
  vaultSet,
} from './storage.js';
import { CALL_STATES, WebRtcCallManager } from './webrtc-call.js';
import {
  applyDynamicAppIcon,
  detectDeviceInfo,
  mergeWpPrefs,
  playSynthTone,
  verifyPinPBKDF2,
} from './wp-extras.js';
import { createWhatsAppSettingsController } from './wp-settings.js';

/**
 * Quantro Messenger v6.0 — Zero-Trust BFF Frontend
 * - ZERO database credentials, ZERO Supabase URL/Key/SDK in browser.
 * - ZERO inline JS handlers (strict CSP: script-src 'self', connect-src 'self').
 * - All DB operations go through /api/* authenticated by AES-256-GCM HttpOnly cookies.
 */

const TTL_STEPS = [
  { sec: 0, label: 'Kapalı' },
  { sec: 30, label: '30 sn' },
  { sec: 300, label: '5 dk' },
  { sec: 86400, label: '24 sa' },
];

const TICK_SVG = {
  sent: '<svg class="icon tick" viewBox="0 0 24 24" style="width:14px;height:14px;"><path d="M20 6 9 17l-5-5"/></svg>',
  delivered: '<svg class="icon tick" viewBox="0 0 24 24" style="width:16px;height:14px;"><path d="M18 6 7 17l-5-5M22 6 11 17l-2.5-2.5"/></svg>',
  read: '<svg class="icon tick tick-read" viewBox="0 0 24 24" style="width:16px;height:14px;"><path d="M18 6 7 17l-5-5M22 6 11 17l-2.5-2.5"/></svg>',
};
const REACTION_EMOJIS = ['👍', '❤️', '😂', '😮', '😢', '🙏'];

let state = createInitialState();
let callManager = null;
let callTimerInterval = null;
let ringtoneInterval = null;
let expiryInterval = null;
let pollInterval = null;
let sseSource = null;
let sseCursor = null;
let lastTypingSentAt = 0;
let typingClearTimer = null;
let wpSettings = null;

function createInitialState() {
  return {
    demoMode: false,
    demoPeerIdentity: null,
    demoMessages: {},
    demoStatuses: [],
    user: null,
    wpPrefs: mergeWpPrefs(null),
    rooms: [],
    activeRoom: null,
    contactLists: [],
    activeListFilter: null,
    decryptedBlobUrls: {},
    actionMessageId: null,
    forwardMessageId: null,
    quickActionRoomId: null,
    replyingTo: null,
    editingMessageId: null,
    mediaRecorder: null,
    showArchived: false,
    searchOpen: false,
    otpToken: null,
    otpVerified: false,
    starredIds: new Set(),
    starredFilterOn: false,
    disappearingTtlSec: 0,
    viewOnceNext: false,
    viewedOnceIds: new Set(),
    pinnedByRoom: {},
    statusBgColor: '#134e4a',
    lockedUnlocked: false,
    pendingAvatarData: null,
    prevRoomSnap: {},
    roomsLoadedOnce: false,
    justArrivedRooms: new Set(),
    incomingToastRoomId: null,
    inRoomUnread: 0,
    sidebarSearch: '',
    localReadAt: {},
    wallpaper: 'default',
    pollVotes: {},
    renderedMsgSig: '',
    qrsa: {
      enabled: true,
      modulusLength: 4096,
      identity: null,
      peerBundles: {},
      ratchets: {},
      quantumEntropy: null,
      qrngSource: 'initializing',
      shannonEntropy: 0,
      bb84Session: null,
      lastWireSample: null,
      messageMeta: {},
    },
  };
}

// ---------------- Same-Origin Zero-Trust BFF API Client ----------------
async function apiFetch(path, { method = 'GET', body = null } = {}) {
  const opts = {
    method,
    credentials: 'same-origin',
    cache: 'no-store',
    headers: {},
  };
  if (body !== null) {
    opts.headers['Content-Type'] = 'application/json';
    opts.body = JSON.stringify(body);
  }
  const resp = await fetch(path, opts);
  const json = await resp.json().catch(() => ({ ok: false, error: `HTTP ${resp.status}` }));
  if (!resp.ok || json.ok === false) {
    const err = new Error(json.error || `Sunucu hatası (${resp.status})`);
    err.status = resp.status;
    throw err;
  }
  return json;
}

export async function loadPersistedSession() {
  if (typeof fetch !== 'function') return null;
  try {
    const res = await apiFetch('/api/auth');
    return res.authenticated ? res.user : null;
  } catch {
    return null;
  }
}

export async function clearPersistedSession() {
  if (typeof fetch !== 'function') return;
  try {
    await apiFetch('/api/auth', { method: 'POST', body: { action: 'logout' } });
  } catch { /* ignore */ }
}

// ---------------- i18n & Helpers ----------------
function t(key) {
  const lang = (state && state.user && state.user.app_language) || 'tr';
  return (TRANSLATIONS[lang] && TRANSLATIONS[lang][key]) || TRANSLATIONS.tr[key] || key;
}

function applyLanguage() {
  const lang = (state.user && state.user.app_language) || 'tr';
  document.documentElement.lang = lang;
  document.documentElement.dir = lang === 'ar' ? 'rtl' : 'ltr';
  document.querySelectorAll('[data-i18n]').forEach((el) => { el.textContent = t(el.dataset.i18n); });
  document.querySelectorAll('[data-i18n-placeholder]').forEach((el) => { el.placeholder = t(el.dataset.i18nPlaceholder); });
}

function show(id) {
  ['screen-splash', 'screen-auth', 'screen-main'].forEach((s) => document.getElementById(s)?.classList.toggle('hidden', s !== id));
}
function renderHeaderAvatar() {
  const el = document.getElementById('me-initial');
  if (!el || !state.user) return;
  if (state.user.avatar_data) {
    el.innerHTML = `<img src="${escapeHtml(state.user.avatar_data)}" alt="${escapeHtml(state.user.display_name)}">`;
  } else {
    el.textContent = initialOf(state.user.display_name);
  }
}
function compressAvatarFile(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.addEventListener('load', () => {
      const img = new Image();
      img.addEventListener('load', () => {
        const size = 256;
        const canvas = document.createElement('canvas');
        canvas.width = size;
        canvas.height = size;
        const ctx = canvas.getContext('2d');
        const minSide = Math.min(img.width, img.height);
        const sx = Math.floor((img.width - minSide) / 2);
        const sy = Math.floor((img.height - minSide) / 2);
        ctx.drawImage(img, sx, sy, minSide, minSide, 0, 0, size, size);
        let dataUrl = canvas.toDataURL('image/jpeg', 0.82);
        if (dataUrl.length > 90_000) dataUrl = canvas.toDataURL('image/jpeg', 0.65);
        resolve(dataUrl);
      });
      img.addEventListener('error', () => reject(new Error('Fotoğraf okunamadı.')));
      img.src = String(reader.result || '');
    });
    reader.addEventListener('error', () => reject(new Error('Dosya okunamadı.')));
    reader.readAsDataURL(file);
  });
}
function showError(elId, message) {
  const el = document.getElementById(elId);
  if (!el) return;
  el.textContent = message;
  el.className = 'error-box';
}
function clearError(elId) { document.getElementById(elId)?.classList.add('hidden'); }
function closeOverlay(id) { document.getElementById(id)?.classList.add('hidden'); }

export function normalizeTrPhone(value) {
  let digits = String(value || '').replace(/[^0-9]/g, '');
  if (digits.startsWith('90') && digits.length === 12) digits = digits.slice(2);
  else if (digits.startsWith('0') && digits.length === 11) digits = digits.slice(1);
  if (digits.length !== 10 || !digits.startsWith('5')) return null;
  return '+90' + digits;
}

function initialOf(name) { return (name || '?').trim().charAt(0).toUpperCase(); }
function escapeHtml(str) {
  const d = document.createElement('div');
  d.textContent = str ?? '';
  return d.innerHTML;
}
function timeAgo(iso) {
  if (!iso) return '';
  const mins = Math.floor((Date.now() - new Date(iso).getTime()) / 60000);
  if (mins < 1) return 'az önce';
  if (mins < 60) return mins + ' dk önce';
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return hrs + ' sa önce';
  return Math.floor(hrs / 24) + ' gün önce';
}

// ---------------- Quantum RSA + PFS ----------------
async function refreshQuantumEntropyPool() {
  try {
    const resp = await fetch('/api/qrng?length=64', { cache: 'no-store' });
    if (resp.ok) {
      const json = await resp.json();
      if (json?.hex) {
        const bytes = hexToBytes(json.hex);
        state.qrsa.quantumEntropy = bytes;
        state.qrsa.qrngSource = json.source || 'anu-quantum-mixed';
        state.qrsa.shannonEntropy = json.shannon_entropy_bits_per_byte || calculateShannonEntropy(bytes);
        return;
      }
    }
  } catch { /* local CSPRNG fallback */ }
  const fallback = randomBytes(64);
  state.qrsa.quantumEntropy = fallback;
  state.qrsa.qrngSource = 'webcrypto-csprng';
  state.qrsa.shannonEntropy = calculateShannonEntropy(fallback);
}

async function initQuantumIdentity(modulusLength = state.qrsa.modulusLength, forceRegenerate = false) {
  await refreshQuantumEntropyPool();
  state.qrsa.modulusLength = modulusLength;

  if (!forceRegenerate) {
    try {
      const saved = await vaultGet('rsa_identity_v6');
      if (saved && saved.publicBundle?.modulusLength === modulusLength) {
        state.qrsa.identity = await importIdentityBackup(saved);
      }
    } catch { /* regenerate */ }
  }

  if (!state.qrsa.identity || forceRegenerate) {
    state.qrsa.identity = await generateIdentityKeyPair({ modulusLength });
    try {
      await vaultSet('rsa_identity_v6', await exportIdentityBackup(state.qrsa.identity));
    } catch { /* ignore quota */ }
  }

  state.qrsa.bb84Session = await simulateBB84Session({
    numQubits: 128, evePresent: false, entropyBytes: state.qrsa.quantumEntropy,
  });

  try {
    const stars = await vaultGet('starred_ids');
    if (Array.isArray(stars)) state.starredIds = new Set(stars);
    const wp = await vaultGet('chat_wallpaper');
    if (wp) { state.wallpaper = wp; applyWallpaper(); }
    const savedPrefs = await vaultGet('wp_prefs_v7');
    if (savedPrefs) state.wpPrefs = mergeWpPrefs({ ...savedPrefs, ...(state.user?.preferences || {}) });
    const pins = await vaultGet('pinned_by_room');
    if (pins && typeof pins === 'object') state.pinnedByRoom = pins;
    const vo = await vaultGet('viewed_once_ids');
    if (Array.isArray(vo)) state.viewedOnceIds = new Set(vo);
  } catch { /* noop */ }

  updateQuantumStatusPill();
}

async function getRoomRatchet(roomId) {
  if (!state.qrsa.ratchets[roomId]) {
    state.qrsa.ratchets[roomId] = await QuantumRatchetSession.create({
      roomId, quantumEntropy: state.qrsa.quantumEntropy, bb84Salt: state.qrsa.bb84Session?.sessionSalt || null,
    });
  }
  return state.qrsa.ratchets[roomId];
}

function updateQuantumStatusPill() {
  const pill = document.getElementById('room-quantum-pill');
  if (!pill || !state.qrsa.identity) return;

  const hasPeerRsa = state.activeRoom?.other_id && state.qrsa.peerBundles[state.activeRoom.other_id];
  const bits = state.qrsa.identity.publicBundle.modulusLength;
  const step = state.activeRoom && state.qrsa.ratchets[state.activeRoom.room_id] ? state.qrsa.ratchets[state.activeRoom.room_id].step : 0;
  const ttlInfo = state.disappearingTtlSec ? ` · Süreli (${TTL_STEPS.find((x) => x.sec === state.disappearingTtlSec)?.label || ''})` : '';
  pill.style.color = hasPeerRsa ? 'var(--cyan)' : '';
  pill.title = `Uçtan uca şifreli · RSA-${bits} · PFS #${step}${ttlInfo}`;
}

async function handleIncomingPublicKey(userId, rawBundle) {
  if (!userId || String(userId) === String(state.user?.id) || !rawBundle) return;
  try {
    state.qrsa.peerBundles[userId] = await importPeerPublicBundle(rawBundle);
    updateQuantumStatusPill();
  } catch { /* ignore invalid */ }
}

async function encryptOutgoingText(plaintext, roomId) {
  if (!state.qrsa.enabled || !state.qrsa.identity) return plaintext;
  const recipientBundles = {};
  if (state.activeRoom?.other_id && state.qrsa.peerBundles[state.activeRoom.other_id]) {
    recipientBundles[state.activeRoom.other_id] = state.qrsa.peerBundles[state.activeRoom.other_id];
  } else {
    Object.entries(state.qrsa.peerBundles).forEach(([uid, b]) => { recipientBundles[uid] = b; });
  }

  let bodyToEncrypt = plaintext;
  if (state.viewOnceNext && !plaintext.startsWith('{"__qrsa_type"')) {
    bodyToEncrypt = JSON.stringify({ __qrsa_type: 'view_once', text: plaintext });
    state.viewOnceNext = false;
    document.getElementById('view-once-btn')?.classList.remove('active');
  } else if (state.disappearingTtlSec > 0 && !plaintext.startsWith('{"__qrsa_type"')) {
    bodyToEncrypt = JSON.stringify({
      __qrsa_type: 'timed', text: plaintext, ttlSec: state.disappearingTtlSec, expiresAt: Date.now() + state.disappearingTtlSec * 1000,
    });
  }

  const ratchet = await getRoomRatchet(roomId);
  const { wire } = await encryptMessage({
    plaintext: bodyToEncrypt,
    roomId,
    senderId: state.user.id,
    senderIdentity: state.qrsa.identity,
    recipientBundles,
    quantumEntropy: state.qrsa.quantumEntropy,
    qrngSource: state.qrsa.qrngSource,
    bb84Session: state.qrsa.bb84Session,
    ratchetSession: ratchet,
  });
  state.qrsa.lastWireSample = wire;
  updateQuantumStatusPill();
  return wire;
}

async function decryptIncomingMessage(m) {
  if (!m?.content) return { encrypted: false, plaintext: '', verified: false, mode: 'plaintext' };
  if (isKeyExchangeWire(m.content)) {
    const bundle = decodeKeyExchangeWire(m.content);
    if (bundle) await handleIncomingPublicKey(m.sender_id, bundle);
    return { encrypted: true, plaintext: '🔑 Kuantum RSA açık anahtar değişimi tamamlandı', verified: true, mode: 'key-exchange' };
  }
  if (!isEncryptedWire(m.content)) return { encrypted: false, plaintext: m.content, verified: false, mode: 'plaintext' };
  try {
    const res = await decryptMessage({
      wire: m.content, roomId: m.room_id, senderId: m.sender_id,
      myUserId: state.user.id, myIdentity: state.qrsa.identity, peerBundles: state.qrsa.peerBundles,
    });
    state.qrsa.messageMeta[m.id] = res;
    return res;
  } catch (err) {
    return { encrypted: true, plaintext: '🔒 Şifreli mesaj (bu cihazın RSA anahtarıyla çözülemedi)', verified: false, mode: 'locked', error: err.message };
  }
}

// ---------------- Auth Stepper & Zero-Trust Login ----------------
function setStep(n, mode) {
  const step = document.getElementById('step-' + n);
  if (!step) return;
  step.classList.remove('active', 'done', 'error');
  if (mode !== 'pending') step.classList.add(mode);
}
function setLine(pair, done) { document.getElementById('line-' + pair)?.classList.toggle('done', !!done); }
function setAuthMode(mode) {
  clearError('auth-error');
  const isReg = mode !== 'signin';
  document.getElementById('auth-tab-register')?.classList.toggle('active', isReg);
  document.getElementById('auth-tab-signin')?.classList.toggle('active', !isReg);
  document.getElementById('auth-tab-register')?.setAttribute('aria-selected', String(isReg));
  document.getElementById('auth-tab-signin')?.setAttribute('aria-selected', String(!isReg));
  document.getElementById('auth-pane-register')?.classList.toggle('hidden', !isReg);
  document.getElementById('auth-pane-signin')?.classList.toggle('hidden', isReg);
}

function updateStepper() {
  const nameOk = (document.getElementById('auth-name')?.value.trim().length || 0) >= 2;
  const userRaw = (document.getElementById('auth-username')?.value.trim() || '').replace(/^@+/, '').toLowerCase();
  const userOk = /^[a-z0-9_]{3,24}$/.test(userRaw);
  const phoneOk = !!normalizeTrPhone(document.getElementById('auth-id')?.value.trim());
  if (nameOk && userOk && phoneOk) { setStep(1, 'done'); setLine('1-2', true); setStep(2, 'pending'); }
  else if (nameOk || userOk || phoneOk) { setStep(1, 'active'); setLine('1-2', false); setStep(2, 'pending'); }
  else { setStep(1, 'pending'); setLine('1-2', false); setStep(2, 'pending'); }
}

async function handleRequestOtp() {
  clearError('auth-error');
  const phone = normalizeTrPhone(document.getElementById('auth-id').value.trim());
  if (!phone) { showError('auth-error', 'OTP için geçerli bir telefon numarası gir.'); return; }
  const btn = document.getElementById('otp-req-btn');
  btn.disabled = true; btn.textContent = '...';
  try {
    const json = await apiFetch('/api/otp', { method: 'POST', body: { action: 'request', phone } });
    state.otpToken = json.token;
    document.getElementById('otp-box').classList.remove('hidden');
    const hint = document.getElementById('otp-preview-hint');
    if (json.previewCode) {
      hint.textContent = `(Kod: ${json.previewCode})`;
      document.getElementById('auth-otp').value = json.previewCode;
    } else {
      hint.textContent = '(SMS gönderildi)';
    }
  } catch (err) {
    showError('auth-error', 'OTP hatası: ' + err.message);
  } finally {
    btn.disabled = false; btn.textContent = 'OTP Al';
  }
}

async function handleRegister() {
  clearError('auth-error');
  const name = document.getElementById('auth-name').value.trim();
  const username = (document.getElementById('auth-username')?.value.trim() || '').replace(/^@+/, '').toLowerCase();
  const phone = normalizeTrPhone(document.getElementById('auth-id').value.trim());
  const about = document.getElementById('auth-about')?.value.trim() || 'Müsait — Quantum RSA aktif';
  const btn = document.getElementById('auth-submit');

  if (name.length < 2) { showError('auth-error', 'Lütfen isim soyisim gir (en az 2 karakter).'); setStep(1, 'error'); return; }
  if (!/^[a-z0-9_]{3,24}$/.test(username)) { showError('auth-error', 'Kullanıcı adı 3-24 karakter olmalı ve sadece küçük harf, rakam veya _ içermelidir.'); setStep(1, 'error'); return; }
  if (!phone) { showError('auth-error', 'Geçerli bir telefon numarası gir (5xx xxx xx xx).'); setStep(1, 'error'); return; }

  setStep(1, 'done'); setLine('1-2', true); setStep(2, 'active');
  btn.disabled = true; btn.textContent = 'Kuantum RSA-4096 & kayıt oluşturuluyor...';
  try {
    await initQuantumIdentity(4096);
    const otpCode = state.otpToken ? document.getElementById('auth-otp').value.trim() : null;
    const res = await apiFetch('/api/auth', {
      method: 'POST',
      body: {
        action: 'register',
        phone,
        display_name: name,
        username,
        about,
        avatar_data: state.pendingAvatarData || undefined,
        otpCode,
        otpToken: state.otpToken,
      },
    });
    state.demoMode = false;
    state.user = res.user;
    state.otpVerified = !!res.user?.otp_verified;
    // Register this device in Linked Devices automatically (best-effort)
    const dev = detectDeviceInfo();
    apiFetch('/api/settings', {
      method: 'POST',
      body: { action: 'link_device', device_name: dev.name, platform: dev.platform, fingerprint: state.qrsa.identity?.publicBundle?.fingerprint || '' },
    }).catch(() => {});
    await enterMainScreen();
  } catch (err) {
    setStep(2, 'error');
    showError('auth-error', err.message || 'Kayıt başarısız.');
  } finally {
    btn.disabled = false; btn.textContent = 'Kayıt Ol ve Sohbete Başla';
  }
}

async function handlePhoneSignIn() {
  clearError('auth-error');
  const rawPhone = document.getElementById('signin-phone')?.value.trim() || '';
  const phone = normalizeTrPhone(rawPhone);
  const btn = document.getElementById('signin-submit');
  if (!phone) { showError('auth-error', 'Geçerli bir telefon numarası gir (5xx xxx xx xx).'); setStep(1, 'error'); return; }

  setStep(1, 'done'); setLine('1-2', true); setStep(2, 'active');
  btn.disabled = true; btn.textContent = 'Hesabın doğrulanıyor...';
  try {
    const [, res] = await Promise.all([
      initQuantumIdentity(4096),
      apiFetch('/api/auth', { method: 'POST', body: { action: 'login_phone', phone } }),
    ]);
    state.demoMode = false;
    state.user = res.user;
    state.otpVerified = !!res.user?.otp_verified;
    await enterMainScreen();
  } catch (err) {
    setStep(2, 'error');
    if (err.status === 404) {
      showError('auth-error', err.message);
      const regPhone = document.getElementById('auth-id');
      if (regPhone) regPhone.value = rawPhone;
      setAuthMode('register');
    } else {
      showError('auth-error', err.message || 'Giriş başarısız.');
    }
  } finally {
    btn.disabled = false; btn.textContent = 'Direkt Giriş Yap';
  }
}

async function tryAutoRestoreSession() {
  if (typeof window === 'undefined') return false;
  const splashStatus = document.getElementById('splash-status');
  let user = await loadPersistedSession();
  if (!user) {
    show('screen-auth');
    return false;
  }

  if (splashStatus) splashStatus.textContent = `Hoş geldin, ${user.display_name}! Sohbetler açılıyor...`;
  try {
    await initQuantumIdentity(4096);
    state.demoMode = false;
    state.user = user;
    state.otpVerified = !!user.otp_verified;
    await enterMainScreen();
    return true;
  } catch {
    show('screen-auth');
    return false;
  }
}

async function handleStartDemoMode() {
  clearError('auth-error');
  const btn = document.getElementById('demo-submit');
  const nameInput = document.getElementById('auth-name').value.trim();
  setStep(1, 'done'); setLine('1-2', true); setStep(2, 'active');
  if (btn) { btn.disabled = true; btn.textContent = 'Kuantum RSA-4096 & Double Ratchet hazırlanıyor...'; }

  try {
    await initQuantumIdentity(4096);
    const peerIdentity = await generateIdentityKeyPair({ modulusLength: 2048 });
    state.demoMode = true;
    state.demoPeerIdentity = peerIdentity;

    const myId = 'demo-user-1';
    const peerId = 'demo-peer-ada';
    state.user = {
      id: myId, display_name: nameInput.length >= 2 ? nameInput : 'Quantro Araştırmacı', identifier: '+905550000001',
      theme: 'dark', font_scale: 'normal', reduce_motion: false, enter_to_send: true,
      notifications_enabled: true, last_seen_visible: true, read_receipts_enabled: true, app_language: 'tr', bubble_color: '#3ed6c4',
    };
    state.qrsa.peerBundles[peerId] = await importPeerPublicBundle(peerIdentity.publicBundle);
    const roomId = 'demo-room-qrsa';
    const peerRatchet = await QuantumRatchetSession.create({ roomId, quantumEntropy: state.qrsa.quantumEntropy });

    const welcomeEnc = await encryptMessage({
      plaintext: 'Selam! Uçtan uca şifreli mesajlaşma hazır. Sağ üstteki kilit simgesinden güvenlik detaylarını inceleyebilirsin.',
      roomId, senderId: peerId, senderIdentity: peerIdentity,
      recipientBundles: { [myId]: await importPeerPublicBundle(state.qrsa.identity.publicBundle) },
      quantumEntropy: state.qrsa.quantumEntropy, qrngSource: state.qrsa.qrngSource, bb84Session: state.qrsa.bb84Session, ratchetSession: peerRatchet,
    });
    state.qrsa.lastWireSample = welcomeEnc.wire;
    const room2Id = 'demo-room-kaan';
    state.demoMessages[roomId] = [{ id: 'demo-msg-1', room_id: roomId, sender: 'Ada Yılmaz', sender_id: peerId, content: welcomeEnc.wire, created_at: new Date().toISOString() }];
    state.demoMessages[room2Id] = [{ id: 'demo-msg-k1', room_id: room2Id, sender: 'Kaan Demir', sender_id: 'demo-peer-kaan', content: 'Akşamki toplantı notlarını paylaştım.', created_at: new Date(Date.now() - 120000).toISOString() }];
    state.rooms = [
      { room_id: roomId, room_name: 'Ada Yılmaz', is_direct: true, other_id: peerId, other_name: 'Ada Yılmaz', last_message: welcomeEnc.wire, last_at: new Date().toISOString(), last_sender_id: peerId, unread_count: 0, pinned: true },
      { room_id: room2Id, room_name: 'Kaan Demir', is_direct: true, other_id: 'demo-peer-kaan', other_name: 'Kaan Demir', last_message: 'Akşamki toplantı notlarını paylaştım.', last_at: new Date(Date.now() - 120000).toISOString(), last_sender_id: 'demo-peer-kaan', unread_count: 1 },
    ];

    await enterMainScreen();
    openRoom(state.rooms[0]);
    // Realistic unseen incoming message demo on the background chat after 2.5s
    setTimeout(() => {
      if (!state.demoMode || !state.user) return;
      const r2 = state.rooms.find((x) => x.room_id === room2Id);
      if (!r2 || state.activeRoom?.room_id === room2Id) return;
      const nowIso = new Date().toISOString();
      state.demoMessages[room2Id].push({ id: 'demo-msg-k2', room_id: room2Id, sender: 'Kaan Demir', sender_id: 'demo-peer-kaan', content: 'Müsait olduğunda bir bakabilir misin?', created_at: nowIso });
      r2.last_message = 'Müsait olduğunda bir bakabilir misin?';
      r2.last_at = nowIso;
      r2.unread_count = (Number(r2.unread_count) || 0) + 1;
      triggerIncomingRoomEffect(r2);
      renderListFilterRow();
      renderRoomList();
    }, 2500);
  } catch (err) {
    setStep(2, 'error');
    showError('auth-error', 'Demo başlatılamadı: ' + err.message);
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = t('demoBtn'); }
  }
}

// ---------------- WebRTC Calls & Live Realtime SSE ----------------
function stopRingtone() {
  if (ringtoneInterval) { clearInterval(ringtoneInterval); ringtoneInterval = null; }
}

function initCallManager() {
  callManager = new WebRtcCallManager({
    sendSignal: (signal) => {
      if (state.demoMode || !state.user) return;
      const targetRoomId = signal.roomId || state.activeRoom?.room_id;
      if (!targetRoomId) return;
      apiFetch('/api/realtime', {
        method: 'POST',
        body: {
          action: 'call_signal',
          room_id: targetRoomId,
          signal_type: signal.type,
          payload: signal,
        },
      }).catch(() => {});
    },
    onStateChange: (callState, meta) => {
      const overlay = document.getElementById('call-overlay');
      const statusEl = document.getElementById('call-status-text');
      const peerEl = document.getElementById('call-peer-name');
      const avatarEl = document.getElementById('call-avatar');
      if (callState === CALL_STATES.IDLE) {
        overlay.classList.add('hidden');
        stopRingtone();
        if (callTimerInterval) { clearInterval(callTimerInterval); callTimerInterval = null; }
        return;
      }
      overlay.classList.remove('hidden');
      peerEl.textContent = meta.peerName || 'Quantro Arama';
      avatarEl.textContent = initialOf(meta.peerName);
      document.getElementById('call-accept-btn').classList.toggle('hidden', callState !== CALL_STATES.RINGING);
      document.getElementById('call-mute-btn').classList.toggle('active', !!meta.micMuted);
      document.getElementById('call-cam-btn').classList.toggle('active', !meta.camOff && meta.mode === 'video');

      if (callState === CALL_STATES.RINGING) {
        statusEl.textContent = meta.mode === 'video' ? 'Gelen görüntülü arama...' : 'Gelen sesli arama...';
        stopRingtone();
        const ringId = state.wpPrefs?.call_ringtone || 'ring_quantro';
        playSynthTone(ringId);
        ringtoneInterval = setInterval(() => playSynthTone(ringId), 2400);
      } else {
        stopRingtone();
        if (callState === CALL_STATES.CALLING) statusEl.textContent = 'Aranıyor...';
        else if (callState === CALL_STATES.CONNECTED && !callTimerInterval) {
          callTimerInterval = setInterval(() => {
            const secs = Math.floor((Date.now() - (meta.startedAt || Date.now())) / 1000);
            statusEl.textContent = `${String(Math.floor(secs / 60)).padStart(2, '0')}:${String(secs % 60).padStart(2, '0')} · Şifreli`;
          }, 1000);
        }
      }
    },
    onStreamsChange: ({ localStream, remoteStream }) => {
      const lv = document.getElementById('call-local-video');
      const rv = document.getElementById('call-remote-video');
      const av = document.getElementById('call-avatar');
      lv.srcObject = localStream && localStream.getVideoTracks().length ? localStream : null;
      lv.classList.toggle('hidden', !lv.srcObject);
      rv.srcObject = remoteStream && remoteStream.getVideoTracks().length ? remoteStream : null;
      rv.classList.toggle('hidden', !rv.srcObject);
      av.classList.toggle('hidden', !!rv.srcObject);
    },
  });

  // Load STUN + optional TURN server credentials from Zero-Trust BFF
  if (!state.demoMode && state.user) {
    apiFetch('/api/realtime', { method: 'POST', body: { action: 'ice_config' } })
      .then((cfg) => {
        callManager?.setIceConfig({
          iceServers: cfg.iceServers,
          hasTurn: cfg.hasTurn,
          protectIp: Boolean(state.wpPrefs?.protect_ip_calls),
          lowData: Boolean(state.wpPrefs?.use_less_data_calls),
        });
      })
      .catch(() => {});
  }
}

function stopRealtimeStream() {
  if (sseSource) {
    try { sseSource.close(); } catch { /* noop */ }
    sseSource = null;
  }
}

function renderTypingUsers(users) {
  const el = document.getElementById('typing-indicator');
  if (!el) return;
  if (!Array.isArray(users) || !users.length) {
    el.textContent = '';
    el.classList.add('hidden');
    return;
  }
  const names = users.map((u) => u.display_name).filter(Boolean).slice(0, 2);
  el.textContent = names.length > 1 ? `${names.join(', ')} yazıyor...` : `${names[0]} yazıyor...`;
  el.classList.remove('hidden');
}

function handleIncomingCallSignals(signals) {
  if (!Array.isArray(signals) || !signals.length || !callManager || !state.user) return;
  for (const row of signals) {
    const payload = row.payload && typeof row.payload === 'object' ? { ...row.payload } : {};
    payload.type = payload.type || row.signal_type;
    payload.roomId = payload.roomId || row.room_id;
    payload.fromId = payload.fromId || row.sender_id;
    payload.fromName = payload.fromName || row.sender_name;
    callManager.handleSignal(payload, { myId: state.user.id, myName: state.user.display_name }).catch(() => {});
  }
}

function startRealtimeStream() {
  stopRealtimeStream();
  if (state.demoMode || !state.user || typeof EventSource === 'undefined') return;
  const qs = new URLSearchParams({ mode: 'stream' });
  if (state.activeRoom?.room_id) qs.set('room_id', state.activeRoom.room_id);
  if (sseCursor) qs.set('since', sseCursor);

  try {
    const es = new EventSource(`/api/realtime?${qs.toString()}`);
    sseSource = es;

    es.addEventListener('typing', (ev) => {
      try {
        const d = JSON.parse(ev.data);
        if (!d.room_id || d.room_id === state.activeRoom?.room_id) renderTypingUsers(d.users || []);
      } catch { /* ignore */ }
    });

    es.addEventListener('call', (ev) => {
      try {
        const d = JSON.parse(ev.data);
        if (d.cursor) sseCursor = d.cursor;
        handleIncomingCallSignals(d.signals || []);
      } catch { /* ignore */ }
    });

    es.addEventListener('rooms', (ev) => {
      try {
        const d = JSON.parse(ev.data);
        if (Array.isArray(d.rooms)) {
          const prevActiveAt = state.activeRoom
            ? state.rooms.find((r) => r.room_id === state.activeRoom.room_id)?.last_at
            : null;
          processRoomsSnapshot(d.rooms);
          const nextActiveAt = state.activeRoom
            ? state.rooms.find((r) => r.room_id === state.activeRoom.room_id)?.last_at
            : null;
          if (state.activeRoom && nextActiveAt && nextActiveAt !== prevActiveAt) {
            loadMessages(true).catch(() => {});
          }
        }
      } catch { /* ignore */ }
    });

    es.addEventListener('heartbeat', (ev) => {
      try {
        const d = JSON.parse(ev.data);
        if (d.cursor) sseCursor = d.cursor;
      } catch { /* ignore */ }
    });

    es.addEventListener('error', () => {
      // Browser EventSource reconnects automatically; ensure cursor stays fresh
      if (es.readyState === EventSource.CLOSED && state.user && !state.demoMode) {
        setTimeout(() => { if (sseSource === es) startRealtimeStream(); }, 1500);
      }
    });
  } catch { /* fallback polling still active */ }
}

function sendTypingStatus(isTyping) {
  if (state.demoMode || !state.user || !state.activeRoom) return;
  const now = Date.now();
  if (isTyping && now - lastTypingSentAt < 3000) return;
  lastTypingSentAt = isTyping ? now : 0;
  apiFetch('/api/realtime', {
    method: 'POST',
    body: { action: 'typing', room_id: state.activeRoom.room_id, is_typing: Boolean(isTyping) },
  }).catch(() => {});
}

async function patchWpPrefs(patch) {
  state.wpPrefs = mergeWpPrefs({ ...state.wpPrefs, ...patch });
  if (state.user) state.user.preferences = state.wpPrefs;
  await vaultSet('wp_prefs_v7', state.wpPrefs).catch(() => {});
  applyUserPreferences();
  applyWallpaper();
  if (!state.demoMode && state.user) {
    apiFetch('/api/settings', { method: 'POST', body: { action: 'update_preferences', preferences: patch } }).catch(() => {});
  }
}

async function enterMainScreen() {
  try {
    const localPrefs = await vaultGet('wp_prefs_v7');
    state.wpPrefs = mergeWpPrefs({ ...(localPrefs || {}), ...(state.user?.preferences || {}) });
  } catch {
    state.wpPrefs = mergeWpPrefs(state.user?.preferences || null);
  }
  if (!state.disappearingTtlSec && state.wpPrefs.default_timer_sec) {
    state.disappearingTtlSec = Number(state.wpPrefs.default_timer_sec);
  }

  document.getElementById('home-user-name').textContent = state.user.display_name;
  renderHeaderAvatar();
  initCallManager();
  initWhatsAppSettings();
  setStep(2, 'done'); setLine('2-3', true); setStep(3, 'active');
  if (!state.demoMode) {
    await loadRooms();
    apiFetch('/api/rooms?resource=lists').then((r) => { state.contactLists = r.lists || []; renderListFilterRow(); }).catch(() => {});
    startBffSyncPolling();
  } else {
    renderListFilterRow();
    renderRoomList();
  }
  setStep(3, 'done');
  await new Promise((r) => setTimeout(r, 200));
  show('screen-main');
  applyUserPreferences(); applyWallpaper(); applyLanguage(); updateQuantumStatusPill();
  startDisappearingWatcher();
  if (state.wpPrefs.app_lock_enabled && state.wpPrefs.app_lock_pin_hash && !state.lockedUnlocked) {
    document.getElementById('app-lock-overlay')?.classList.remove('hidden');
  }
}

function startBffSyncPolling() {
  if (pollInterval) clearInterval(pollInterval);
  startRealtimeStream();
  let tick = 0;
  apiFetch('/api/rooms', { method: 'POST', body: { action: 'touch_presence' } }).catch(() => {});
  // Low-overhead fallback heartbeat sync (SSE delivers sub-second events when connected)
  pollInterval = setInterval(async () => {
    if (state.demoMode || !state.user) return;
    tick++;
    const visible = document.visibilityState === 'visible';
    if (!visible && tick % 2 !== 0) return;
    try {
      await loadRooms();
      if (visible && state.activeRoom) await loadMessages(true);
    } catch { /* offline */ }
  }, 6000);
}

function startDisappearingWatcher() {
  if (expiryInterval) clearInterval(expiryInterval);
  expiryInterval = setInterval(() => {
    const now = Date.now();
    document.querySelectorAll('[data-expires-at]').forEach((el) => {
      const exp = Number(el.dataset.expiresAt);
      if (exp && now >= exp) {
        const bubble = el.querySelector('.bubble');
        if (bubble && !bubble.classList.contains('bubble-deleted')) {
          bubble.className = 'bubble bubble-deleted';
          bubble.textContent = '⏱ Süreli mesajın süresi doldu ve silindi';
        }
      }
    });
  }, 2000);
}

async function logout() {
  stopRealtimeStream();
  stopRingtone();
  if (pollInterval) { clearInterval(pollInterval); pollInterval = null; }
  if (expiryInterval) { clearInterval(expiryInterval); expiryInterval = null; }
  await clearPersistedSession();
  state = createInitialState();
  document.body.classList.remove('theme-light', 'theme-amoled', 'high-contrast', 'large-targets', 'font-large', 'font-xlarge', 'force-reduce-motion');
  document.title = 'Quantro Messenger';
  applyDynamicAppIcon('classic', false);
  document.getElementById('incoming-msg-toast')?.classList.add('hidden');
  document.getElementById('auth-name').value = '';
  document.getElementById('auth-id').value = '';
  document.getElementById('otp-box').classList.add('hidden');
  document.getElementById('list-filter-row').innerHTML = '';
  closeSettings();
  [1, 2, 3].forEach((n) => setStep(n, 'pending'));
  setLine('1-2', false); setLine('2-3', false);
  show('screen-auth');
}

// ---------------- Rooms & Live Unread Incoming Effects ----------------
function avatarToneIndex(label) {
  let h = 0;
  const s = String(label || '');
  for (let i = 0; i < s.length; i++) h = (h * 31 + s.charCodeAt(i)) >>> 0;
  return h % 6;
}

function buildAvatarHtml(label, avatarData, small = false) {
  const cls = `room-avatar av-${avatarToneIndex(label)}${small ? ' small' : ''}`;
  if (avatarData) return `<div class="${cls}"><img src="${escapeHtml(avatarData)}" alt="${escapeHtml(label)}"></div>`;
  return `<div class="${cls}">${escapeHtml(initialOf(label))}</div>`;
}

function getRoomPreviewText(r) {
  const ATT_LABEL = { image: 'Fotoğraf', video: 'Video', audio: 'Sesli mesaj', file: 'Dosya' };
  if (r.last_attachment_type) return ATT_LABEL[r.last_attachment_type] || 'Dosya eki';
  if (!r.last_message) return 'Henüz mesaj yok';
  if (isEncryptedWire(r.last_message)) return 'Şifreli mesaj';
  if (isKeyExchangeWire(r.last_message)) return 'Güvenlik anahtarı doğrulandı';
  return r.last_message;
}

function getEffectiveUnread(r) {
  if (!r) return 0;
  if (state.activeRoom?.room_id === r.room_id && document.visibilityState === 'visible') return 0;
  const localRead = state.localReadAt[r.room_id] || 0;
  const lastTs = r.last_at ? new Date(r.last_at).getTime() : 0;
  if (localRead && lastTs <= localRead) return 0;
  return Math.max(0, Number(r.unread_count) || 0);
}

function updateUnreadTabIndicators() {
  if (typeof document === 'undefined') return;
  const totalUnread = (state.rooms || []).reduce((acc, r) => acc + getEffectiveUnread(r), 0);
  document.title = totalUnread > 0 ? `(${totalUnread > 99 ? '99+' : totalUnread}) Quantro Messenger` : 'Quantro Messenger';
  applyDynamicAppIcon(state.wpPrefs?.app_icon || 'classic', totalUnread > 0);
}

function showIncomingBanner(room) {
  const toast = document.getElementById('incoming-msg-toast');
  if (!toast || !room) return;
  const label = room.is_direct ? (room.other_name || room.room_name) : room.room_name;
  const preview = getRoomPreviewText(room);
  state.incomingToastRoomId = room.room_id;

  const av = document.getElementById('incoming-toast-avatar');
  if (av) {
    av.className = `incoming-toast-avatar av-${avatarToneIndex(label)}`;
    av.innerHTML = room.other_avatar ? `<img src="${escapeHtml(room.other_avatar)}" alt="${escapeHtml(label)}">` : escapeHtml(initialOf(label));
  }
  const nameEl = document.getElementById('incoming-toast-name');
  const prevEl = document.getElementById('incoming-toast-preview');
  if (nameEl) nameEl.textContent = label;
  if (prevEl) prevEl.textContent = preview;

  toast.classList.remove('hidden');
  clearTimeout(toast._hideTimer);
  toast._hideTimer = setTimeout(() => { toast.classList.add('hidden'); }, 5200);
}

function triggerIncomingRoomEffect(room) {
  if (!room) return;
  state.justArrivedRooms.add(room.room_id);
  setTimeout(() => {
    state.justArrivedRooms.delete(room.room_id);
    const el = document.querySelector(`.room-item[data-arg="${room.room_id}"]`);
    el?.classList.remove('just-arrived');
  }, 2600);

  if (!room.muted) {
    const tone = room.is_direct ? (state.wpPrefs?.msg_tone || 'quantro_pulse') : (state.wpPrefs?.group_tone || 'crystal');
    playSynthTone(tone);
  }

  const label = room.is_direct ? (room.other_name || room.room_name) : room.room_name;
  const preview = getRoomPreviewText(room);

  if (document.visibilityState === 'visible') {
    if (state.activeRoom?.room_id !== room.room_id) {
      showIncomingBanner(room);
    }
  } else if (typeof Notification !== 'undefined' && Notification.permission === 'granted' && state.user?.notifications_enabled !== false && !room.muted) {
    try {
      const n = new Notification(label, { body: preview, tag: `quantro-${room.room_id}`, icon: '/assets/icon.svg' });
      n.addEventListener('click', () => { window.focus(); openRoom(room); n.close(); });
    } catch { /* ignore */ }
  }
  updateUnreadTabIndicators();
}

function processRoomsSnapshot(incomingRooms) {
  const freshlyArrived = [];
  if (state.roomsLoadedOnce) {
    for (const r of incomingRooms) {
      const prev = state.prevRoomSnap[r.room_id];
      const newUnread = getEffectiveUnread(r);
      const prevUnread = prev ? prev.unread_count : 0;
      const isFromOther = !r.last_sender_id || r.last_sender_id !== state.user?.id;
      const hasNewerTs = prev && r.last_at && prev.last_at && new Date(r.last_at).getTime() > new Date(prev.last_at).getTime();
      const isNotViewing = state.activeRoom?.room_id !== r.room_id || document.visibilityState !== 'visible';
      if (isFromOther && isNotViewing && (newUnread > prevUnread || (hasNewerTs && newUnread > 0))) {
        freshlyArrived.push(r);
      }
    }
  }

  state.rooms = incomingRooms;
  state.roomsLoadedOnce = true;
  state.prevRoomSnap = {};
  for (const r of incomingRooms) {
    state.prevRoomSnap[r.room_id] = { last_at: r.last_at || null, unread_count: getEffectiveUnread(r) };
  }

  for (const r of freshlyArrived) triggerIncomingRoomEffect(r);
  updateUnreadTabIndicators();
  renderListFilterRow();
  renderRoomList();
}

async function loadRooms() {
  if (state.demoMode) {
    updateUnreadTabIndicators();
    renderListFilterRow();
    renderRoomList();
    return;
  }
  try {
    const res = await apiFetch('/api/rooms?resource=rooms');
    processRoomsSnapshot(res.rooms || []);
  } catch { /* ignore transient offline */ }
}

function renderRoomList() {
  const box = document.getElementById('room-list');
  if (!box) return;
  const lockedSet = new Set(state.wpPrefs?.locked_room_ids || []);
  let rooms = state.rooms;

  if (state.activeListFilter === '__unread__') {
    rooms = rooms.filter((r) => getEffectiveUnread(r) > 0 && !lockedSet.has(r.room_id));
  } else if (state.activeListFilter === '__groups__') {
    rooms = rooms.filter((r) => !r.is_direct && !lockedSet.has(r.room_id));
  } else if (state.activeListFilter === '__pinned__') {
    rooms = rooms.filter((r) => r.pinned && !lockedSet.has(r.room_id));
  } else if (state.activeListFilter === '__locked__') {
    rooms = rooms.filter((r) => lockedSet.has(r.room_id));
  } else if (state.activeListFilter) {
    const list = (state.contactLists || []).find((l) => l.id === state.activeListFilter);
    const allowed = new Set(list ? list.room_ids : []);
    rooms = rooms.filter((r) => allowed.has(r.room_id) && !lockedSet.has(r.room_id));
  } else {
    rooms = rooms.filter((r) => !lockedSet.has(r.room_id));
  }

  const archivedCount = state.rooms.filter((r) => r.archived && !lockedSet.has(r.room_id)).length;
  if (state.activeListFilter !== '__locked__') {
    rooms = rooms.filter((r) => (state.showArchived ? r.archived : !r.archived));
  }

  const q = (state.sidebarSearch || '').trim().toLowerCase();
  if (q) {
    rooms = rooms.filter((r) => {
      const label = (r.is_direct ? (r.other_name || r.room_name) : r.room_name) || '';
      return label.toLowerCase().includes(q);
    });
  }

  const archiveSvg = '<svg class="icon" viewBox="0 0 24 24" style="width:19px;height:19px;color:var(--cyan);"><polyline points="21 8 21 21 3 21 3 8"/><rect x="1" y="3" width="22" height="5"/><line x1="10" y1="12" x2="14" y2="12"/></svg>';
  const filterBanner = archivedCount && !q ? `<div class="room-item" tabindex="0" role="button" data-action="toggle-archived">
    <div class="room-avatar">${archiveSvg}</div>
    <div class="room-info"><div class="rname">${state.showArchived ? 'Sohbetlere dön' : 'Arşivlenmiş'}</div>
    ${state.showArchived ? '' : `<div class="rpreview">${archivedCount} sohbet</div>`}</div></div>` : '';

  if (!rooms.length) {
    box.innerHTML = filterBanner + `<div class="empty-sidebar">${q ? 'Eşleşen sohbet bulunamadı.' : escapeHtml(t('emptySidebar'))}</div>`;
    return;
  }

  const moreSvg = '<svg class="icon" viewBox="0 0 24 24" style="width:15px;height:15px;"><circle cx="12" cy="5" r="1.5"/><circle cx="12" cy="12" r="1.5"/><circle cx="12" cy="19" r="1.5"/></svg>';
  box.innerHTML = filterBanner + rooms.map((r) => {
    const label = r.is_direct ? (r.other_name || r.room_name) : r.room_name;
    const previewText = escapeHtml(getRoomPreviewText(r));
    const time = r.last_at ? new Date(r.last_at).toLocaleTimeString('tr-TR', { hour: '2-digit', minute: '2-digit' }) : '';
    const unread = getEffectiveUnread(r);
    const isJustArrived = state.justArrivedRooms.has(r.room_id);
    const active = state.activeRoom?.room_id === r.room_id ? 'active' : '';
    const unreadCls = unread > 0 ? 'has-unread' : '';
    const arrivedCls = isJustArrived ? 'just-arrived' : '';
    return `<div class="room-item ${active} ${unreadCls} ${arrivedCls}" tabindex="0" role="button" data-action="select-room" data-arg="${escapeHtml(r.room_id)}">
      <div class="room-avatar-wrap">
        ${buildAvatarHtml(label, r.other_avatar, false)}
        ${unread > 0 ? '<span class="room-unread-dot" aria-hidden="true"></span>' : ''}
      </div>
      <div class="room-info">
        <div class="rname">${escapeHtml(label)}</div>
        <div class="rpreview">${previewText}</div>
      </div>
      <div class="room-meta-col">
        <div class="room-time">${time}</div>
        <div class="room-meta-bottom">
          ${unread > 0 ? `<span class="unread-badge" aria-label="${unread} okunmamış mesaj">${unread > 99 ? '99+' : unread}</span>` : ''}
          <button type="button" class="icon-btn ghost room-more-btn" aria-label="Sohbet seçenekleri" data-action="room-quick-actions" data-arg="${escapeHtml(r.room_id)}">${moreSvg}</button>
        </div>
      </div></div>`;
  }).join('');
}

function renderListFilterRow() {
  const row = document.getElementById('list-filter-row');
  if (!row) return;
  const lockedSet = new Set(state.wpPrefs?.locked_room_ids || []);
  const lockedCount = lockedSet.size;
  const unreadRooms = (state.rooms || []).filter((r) => !lockedSet.has(r.room_id) && !r.archived && getEffectiveUnread(r) > 0).length;
  const chips = [
    `<div class="filter-chip ${!state.activeListFilter ? 'active' : ''}" data-action="list-filter" data-arg="">Tümü</div>`,
    `<div class="filter-chip ${state.activeListFilter === '__unread__' ? 'active' : ''}" data-action="list-filter" data-arg="__unread__">Okunmamış${unreadRooms ? ` (${unreadRooms})` : ''}</div>`,
    `<div class="filter-chip ${state.activeListFilter === '__groups__' ? 'active' : ''}" data-action="list-filter" data-arg="__groups__">Gruplar</div>`,
    `<div class="filter-chip ${state.activeListFilter === '__pinned__' ? 'active' : ''}" data-action="list-filter" data-arg="__pinned__">Sabitli</div>`,
  ];
  if (lockedCount > 0) {
    chips.push(`<div class="filter-chip ${state.activeListFilter === '__locked__' ? 'active' : ''}" data-action="list-filter" data-arg="__locked__">Kilitli (${lockedCount})</div>`);
  }
  for (const l of (state.contactLists || [])) {
    chips.push(`<div class="filter-chip ${state.activeListFilter === l.id ? 'active' : ''}" data-action="list-filter" data-arg="${escapeHtml(l.id)}">${escapeHtml(l.name)}</div>`);
  }
  row.innerHTML = chips.join('');
}

// ---------------- Active Room & Messages ----------------
function isMobile() { return window.innerWidth < 860; }

async function openRoom(room) {
  state.activeRoom = room;
  state.renderedMsgSig = '';
  state.starredFilterOn = false;
  state.inRoomUnread = 0;
  state.localReadAt[room.room_id] = Date.now() + 2000;
  room.unread_count = 0;
  state.justArrivedRooms.delete(room.room_id);
  document.getElementById('scroll-new-pill')?.classList.add('hidden');
  if (state.incomingToastRoomId === room.room_id) {
    document.getElementById('incoming-msg-toast')?.classList.add('hidden');
  }
  updateUnreadTabIndicators();
  renderListFilterRow();
  renderRoomList();

  const label = room.is_direct ? (room.other_name || room.room_name) : room.room_name;
  document.getElementById('room-name-label').textContent = label;
  const hdrAv = document.getElementById('room-header-avatar');
  if (hdrAv) {
    hdrAv.className = `room-avatar small av-${avatarToneIndex(label)}`;
    hdrAv.innerHTML = room.other_avatar ? `<img src="${escapeHtml(room.other_avatar)}" alt="${escapeHtml(label)}">` : escapeHtml(initialOf(label));
  }
  document.getElementById('room-group-badge').classList.toggle('hidden', room.is_direct);
  document.getElementById('room-sub-label').textContent = state.demoMode ? 'çevrimiçi' : (room.other_last_seen ? 'son görülme: ' + timeAgo(room.other_last_seen) : 'çevrimiçi');
  updateQuantumStatusPill();

  document.getElementById('chat-empty').classList.add('hidden');
  document.getElementById('chat-active').classList.remove('hidden');
  document.getElementById('chat-active').style.display = 'flex';
  if (isMobile()) {
    document.getElementById('sidebar').classList.add('mobile-hidden');
    document.getElementById('chat-pane').classList.remove('mobile-hidden');
  }
  document.getElementById('messages').innerHTML = '';
  renderTypingUsers([]);
  applyWallpaper(); cancelReply(); cancelEdit(); renderPinnedBar();
  if (!state.demoMode) startRealtimeStream();
  await loadMessages(false);
}

function renderPinnedBar() {
  const bar = document.getElementById('pinned-msg-bar');
  const txt = document.getElementById('pinned-msg-text');
  if (!bar || !txt || !state.activeRoom) { bar?.classList.add('hidden'); return; }
  const pin = state.pinnedByRoom[state.activeRoom.room_id];
  if (!pin) { bar.classList.add('hidden'); return; }
  txt.textContent = pin.text || 'Sabitlenen mesaj';
  bar.classList.remove('hidden');
}

function closeActiveRoom() {
  state.activeRoom = null;
  if (isMobile()) {
    document.getElementById('sidebar').classList.remove('mobile-hidden');
    document.getElementById('chat-pane').classList.add('mobile-hidden');
  } else {
    document.getElementById('chat-active').classList.add('hidden');
    document.getElementById('chat-empty').classList.remove('hidden');
  }
  renderRoomList();
}

async function loadMessages(isPoll = false) {
  if (!state.activeRoom) return;
  let data = [];
  let ticks = [];
  let reactions = [];
  if (state.demoMode) {
    data = state.demoMessages[state.activeRoom.room_id] || [];
  } else {
    const res = await apiFetch(`/api/messages?room_id=${encodeURIComponent(state.activeRoom.room_id)}`);
    data = res.messages || [];
    ticks = res.ticks || [];
    reactions = res.reactions || [];
    state.localReadAt[state.activeRoom.room_id] = Date.now() + 2000;
  }

  const sig = `${data.length}:${data[data.length - 1]?.id || ''}:${data[data.length - 1]?.edited_at || ''}:${data[data.length - 1]?.deleted_at || ''}:${reactions.length}`;
  if (isPoll && sig === state.renderedMsgSig) {
    applyTicks(ticks);
    return;
  }

  const box = document.getElementById('messages');
  const existingIds = new Set(Array.from(box.querySelectorAll('[data-message-id]')).map((n) => n.dataset.messageId));
  const wasAtBottom = !isPoll || (box.scrollHeight - box.scrollTop - box.clientHeight < 110);
  state.renderedMsgSig = sig;

  const lockSvg = '<svg class="icon" viewBox="0 0 24 24" style="width:12px;height:12px;"><rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/></svg>';
  const systemPill = `<div class="e2ee-system-pill" role="button" tabindex="0" data-action="open-inspector">${lockSvg}<span>Mesajlar ve aramalar uçtan uca şifrelenir.</span></div>`;

  let newFromOtherCount = 0;
  if (!isPoll) {
    box.innerHTML = systemPill;
  }
  if (!data.length) {
    box.innerHTML = systemPill + '<div style="margin:auto; text-align:center; color:var(--muted); padding:28px; font-size:13.5px;">Henüz mesaj yok. İlk mesajını gönder.</div>';
  } else {
    for (const m of data) {
      const isNewIncoming = isPoll && !existingIds.has(m.id) && m.sender_id !== state.user?.id;
      if (isNewIncoming) newFromOtherCount++;
      await renderMessage(m, { isNewIncoming, autoScroll: false });
    }
    if (wasAtBottom) {
      box.scrollTop = box.scrollHeight;
      if (newFromOtherCount > 0 && state.wpPrefs?.conversation_tones) playSynthTone('recv_pop');
    } else if (newFromOtherCount > 0) {
      state.inRoomUnread += newFromOtherCount;
      const pill = document.getElementById('scroll-new-pill');
      const lbl = document.getElementById('scroll-new-label');
      if (lbl) lbl.textContent = `${state.inRoomUnread} yeni mesaj`;
      pill?.classList.remove('hidden');
      if (state.wpPrefs?.conversation_tones) playSynthTone('recv_pop');
    }
  }
  applyTicks(ticks);
  applyReactions(reactions);
}

function applyTicks(ticks) {
  (ticks || []).forEach((row) => {
    const el = document.querySelector(`[data-tick-for="${row.message_id}"]`);
    if (el) el.innerHTML = TICK_SVG[row.status] || TICK_SVG.sent;
  });
}

function applyReactions(reactions) {
  const byMsg = {};
  (reactions || []).forEach((r) => { (byMsg[r.message_id] = byMsg[r.message_id] || []).push(r); });
  document.querySelectorAll('.reactions-row').forEach((el) => { el.innerHTML = ''; });
  Object.entries(byMsg).forEach(([msgId, list]) => {
    const el = document.getElementById('reactions-' + msgId);
    if (el) el.innerHTML = list.map((r) => `<span class="reaction-pill ${r.reacted_by_me ? 'mine' : ''}" data-action="react" data-arg="${escapeHtml(msgId)}|${escapeHtml(r.emoji)}">${escapeHtml(r.emoji)} ${r.count}</span>`).join('');
  });
}

function attachmentHtml(m, encDescriptor = null) {
  if (!m.attachment_url) return '';
  if (m.attachment_type === 'image') return `<img src="" data-src-path="${escapeHtml(m.attachment_url)}" class="msg-image" alt="Fotoğraf" loading="lazy" data-action="open-lightbox" data-name="${escapeHtml(m.attachment_name || 'photo.png')}">`;
  if (m.attachment_type === 'video') return `<video data-src-path="${escapeHtml(m.attachment_url)}" class="msg-video" controls preload="metadata"></video>`;
  if (m.attachment_type === 'audio') {
    const showTranscript = state.wpPrefs?.voice_transcripts !== false;
    const tx = encDescriptor?.transcript || '';
    return `<audio data-src-path="${escapeHtml(m.attachment_url)}" class="msg-audio" controls></audio>
      <div class="audio-tools">
        <button type="button" class="audio-speed-btn" data-action="audio-speed" data-arg="${escapeHtml(m.id)}">1x</button>
        ${showTranscript ? `<button type="button" class="audio-speed-btn" data-action="audio-transcript" data-arg="${escapeHtml(m.id)}" data-transcript="${escapeHtml(tx)}">Döküm</button>` : ''}
      </div>
      <div class="voice-transcript-box hidden" id="tx-${escapeHtml(m.id)}" style="font-size:12px; margin-top:6px; opacity:.88; line-height:1.4;"></div>`;
  }
  const sizeLabel = m.attachment_size >= 1024 * 1024
    ? `${(m.attachment_size / (1024 * 1024)).toFixed(1)} MB`
    : (m.attachment_size ? `${Math.round(m.attachment_size / 1024)} KB` : '');
  return `<a href="#" class="msg-file" data-src-path="${escapeHtml(m.attachment_url)}" data-action="download-file"><span><b>${escapeHtml(m.attachment_name || 'Dosya')}</b><br>${sizeLabel}</span></a>`;
}

async function hydrateAttachments(scope, m, encDescriptor = null) {
  const els = scope.querySelectorAll('[data-src-path]');
  for (const el of els) {
    const path = el.dataset.srcPath;
    let finalUrl = state.decryptedBlobUrls[path];
    if (!finalUrl) {
      try {
        if (encDescriptor?.__qrsa_type === 'attachment_chunked' && Array.isArray(encDescriptor.paths)) {
          const encryptedChunks = [];
          for (const cp of encDescriptor.paths) {
            const r = await fetch(`/api/attachments?path=${encodeURIComponent(cp)}`, { credentials: 'same-origin' });
            if (!r.ok) throw new Error('Chunk fetch failed');
            encryptedChunks.push(new Uint8Array(await r.arrayBuffer()));
          }
          const dec = await decryptChunkedAttachment({ encryptedChunks, descriptor: encDescriptor, roomId: m.room_id, senderId: m.sender_id });
          finalUrl = URL.createObjectURL(new Blob([dec.bytes], { type: dec.mimeType }));
        } else {
          const resp = await fetch(`/api/attachments?path=${encodeURIComponent(path)}`, { credentials: 'same-origin' });
          if (!resp.ok) continue;
          const cipherBytes = new Uint8Array(await resp.arrayBuffer());
          if (encDescriptor) {
            const dec = await decryptAttachment({ encryptedBytes: cipherBytes, descriptor: encDescriptor, roomId: m.room_id, senderId: m.sender_id });
            finalUrl = URL.createObjectURL(new Blob([dec.bytes], { type: dec.mimeType }));
          } else {
            finalUrl = URL.createObjectURL(new Blob([cipherBytes]));
          }
        }
        state.decryptedBlobUrls[path] = finalUrl;
      } catch { continue; }
    }
    if (el.tagName === 'A') el.dataset.href = finalUrl;
    else el.src = finalUrl;
  }
}

function bindSwipeToReply(row, msgId) {
  let startX = 0;
  row.addEventListener('touchstart', (e) => { startX = e.touches[0].clientX; }, { passive: true });
  row.addEventListener('touchend', (e) => {
    if (e.changedTouches[0].clientX - startX > 60) { state.actionMessageId = msgId; handleReplyAction(); }
  }, { passive: true });
}

async function renderMessage(m, { isNewIncoming = false, autoScroll = true } = {}) {
  const box = document.getElementById('messages');
  if (!box) return;
  const emptyHint = box.querySelector('div:not(.e2ee-system-pill):not([data-message-id])');
  if (emptyHint) emptyHint.remove();

  const mine = m.sender_id === state.user.id;
  let row = box.querySelector(`[data-message-id="${m.id}"]`);
  if (!row) {
    row = document.createElement('div');
    row.dataset.messageId = m.id || '';
    box.appendChild(row);
    bindSwipeToReply(row, m.id);
  }
  row.className = 'msg-row ' + (mine ? 'me' : 'them') + (isNewIncoming ? ' msg-incoming-pop' : '');
  const time = new Date(m.created_at).toLocaleTimeString('tr-TR', { hour: '2-digit', minute: '2-digit' });
  if (m.deleted_at) { row.innerHTML = '<div class="bubble bubble-deleted">Bu mesaj silindi</div>'; return; }

  const dec = await decryptIncomingMessage(m);
  let structured = null;
  if (dec.plaintext?.startsWith('{"__qrsa_type"')) {
    try { structured = JSON.parse(dec.plaintext); } catch { structured = null; }
  }
  if (structured?.__qrsa_type === 'timed') {
    row.dataset.expiresAt = String(structured.expiresAt);
    if (Date.now() >= structured.expiresAt) {
      row.innerHTML = '<div class="bubble bubble-deleted">Süreli mesajın süresi doldu</div>';
      return;
    }
  }

  const encAttachmentDesc = (structured?.__qrsa_type === 'attachment' || structured?.__qrsa_type === 'attachment_chunked') ? structured : null;
  let bodyHtml = '';
  if (structured?.__qrsa_type === 'poll') {
    bodyHtml = `<div class="poll-card" data-poll-id="${escapeHtml(structured.id)}">
      <div class="poll-q">${escapeHtml(structured.question)}</div>
      ${structured.options.map((opt, idx) => `<button type="button" class="poll-opt" data-action="vote-poll" data-arg="${escapeHtml(structured.id)}|${idx}" data-opt-idx="${idx}">
        <div class="poll-opt-bar" style="width:0%"></div><span>${escapeHtml(opt)}</span><span class="poll-opt-pct mono" style="font-size:11px; opacity:.8;">0 (0%)</span>
      </button>`).join('')}</div>`;
  } else if (structured?.__qrsa_type === 'view_once') {
    const opened = state.viewedOnceIds.has(m.id);
    bodyHtml = opened
      ? '<div class="view-once-pill opened">Açıldı · Tek seferlik mesaj</div>'
      : `<button type="button" class="view-once-pill" data-action="reveal-view-once" data-arg="${escapeHtml(m.id)}" data-vo-text="${escapeHtml(structured.text || '')}">Tek seferlik mesaj — Görüntüle</button>`;
  } else if (structured?.__qrsa_type === 'timed') {
    bodyHtml = `<div class="bubble-text">${escapeHtml(structured.text)}</div><div style="margin-top:4px;"><span class="ttl-tag">Süreli (${structured.ttlSec}s)</span></div>`;
  } else if (!encAttachmentDesc && dec.plaintext) {
    bodyHtml = `<div class="bubble-text">${escapeHtml(dec.plaintext)}</div>`;
  }

  const starHtml = state.starredIds.has(m.id) ? '<span class="star-mark">★</span>' : '';
  const pendingHtml = m._pending ? '<span class="ttl-tag">Kuyrukta</span>' : '';
  const replyBlock = m.reply_to_id ? `<div class="reply-quote" data-action="scroll-msg" data-arg="${escapeHtml(m.reply_to_id)}">
      <div class="rq-sender">${escapeHtml(m.reply_to_sender || '')}</div>
      <div class="rq-text">${escapeHtml((m.reply_to_content || '').slice(0, 80))}</div></div>` : '';

  row.innerHTML = `
    ${mine || state.activeRoom.is_direct ? '' : `<div class="msg-sender">${escapeHtml(m.sender)}</div>`}
    <div class="bubble" data-action="open-msg-actions" data-arg="${escapeHtml(m.id)}">
      ${replyBlock}${attachmentHtml(m, encAttachmentDesc)}${bodyHtml}
      <div class="bubble-meta">${starHtml}${pendingHtml}${m.edited_at ? '<span class="edited-tag">düzenlendi</span>' : ''}<span>${time}</span>${mine ? `<span class="msg-tick" data-tick-for="${escapeHtml(m.id || '')}">${state.demoMode ? TICK_SVG.read : TICK_SVG.sent}</span>` : ''}</div>
    </div>
    <div class="reactions-row" id="reactions-${escapeHtml(m.id)}"></div>`;
  hydrateAttachments(row, m, encAttachmentDesc);
  if (autoScroll) box.scrollTop = box.scrollHeight;
}

// ---------------- Send, Edit, Delete, Attachments ----------------
async function sendMessage() {
  const input = document.getElementById('msg-input');
  const rawContent = input.value.trim();
  if (!rawContent || !state.activeRoom || !state.user) return;
  const btn = document.getElementById('send-btn');
  btn.disabled = true; input.value = '';

  try {
    const wireContent = await encryptOutgoingText(rawContent, state.activeRoom.room_id);
    if (state.editingMessageId) {
      const id = state.editingMessageId; cancelEdit();
      if (state.demoMode) {
        const target = (state.demoMessages[state.activeRoom.room_id] || []).find((m) => m.id === id);
        if (target) { target.content = wireContent; target.edited_at = new Date().toISOString(); await renderMessage(target); }
      } else {
        const res = await apiFetch('/api/messages', { method: 'POST', body: { action: 'edit', message_id: id, content: wireContent } });
        if (res.message) await renderMessage(res.message);
      }
      return;
    }

    const body = { action: 'send', room_id: state.activeRoom.room_id, content: wireContent };
    if (state.replyingTo) {
      body.reply_to_id = state.replyingTo.id;
      body.reply_to_sender = state.replyingTo.sender;
      body.reply_to_content = state.replyingTo.content;
      cancelReply();
    }

    if (state.demoMode) {
      const msg = { id: 'demo-msg-' + Date.now(), room_id: state.activeRoom.room_id, sender: state.user.display_name, sender_id: state.user.id, content: wireContent, created_at: new Date().toISOString() };
      (state.demoMessages[state.activeRoom.room_id] = state.demoMessages[state.activeRoom.room_id] || []).push(msg);
      await renderMessage(msg);
      if (state.activeRoom.other_id === 'demo-peer-ada' && state.demoPeerIdentity && !rawContent.startsWith('{"__qrsa_type"')) {
        setTimeout(async () => {
          const peerDec = await decryptMessage({
            wire: wireContent, roomId: state.activeRoom.room_id, senderId: state.user.id,
            myUserId: 'demo-peer-ada', myIdentity: state.demoPeerIdentity,
            peerBundles: { [state.user.id]: await importPeerPublicBundle(state.qrsa.identity.publicBundle) },
          });
          const encReply = await encryptMessage({
            plaintext: `⚛ Zero-Trust PFS #${peerDec.ratchetIndex ?? 0} mesajın çözüldü ve RSA-PSS imzası ${peerDec.verified ? 'doğrulandı ✓' : 'kontrol edildi'}.`,
            roomId: state.activeRoom.room_id, senderId: 'demo-peer-ada', senderIdentity: state.demoPeerIdentity,
            recipientBundles: { [state.user.id]: await importPeerPublicBundle(state.qrsa.identity.publicBundle) },
            quantumEntropy: state.qrsa.quantumEntropy, qrngSource: state.qrsa.qrngSource, bb84Session: state.qrsa.bb84Session,
          });
          const replyMsg = { id: 'demo-reply-' + Date.now(), room_id: state.activeRoom.room_id, sender: 'Dr. Ada (Kuantum Lab)', sender_id: 'demo-peer-ada', content: encReply.wire, created_at: new Date().toISOString() };
          state.demoMessages[state.activeRoom.room_id].push(replyMsg);
          if (state.activeRoom?.room_id === replyMsg.room_id) await renderMessage(replyMsg);
        }, 550);
      }
      return;
    }

    if (typeof navigator !== 'undefined' && !navigator.onLine) {
      const queued = await enqueueOfflineMessage({ room_id: body.room_id, payload: body, plaintextPreview: rawContent });
      await renderMessage({ id: queued.id, room_id: body.room_id, sender: state.user.display_name, sender_id: state.user.id, content: wireContent, created_at: queued.created_at, _pending: true });
      return;
    }

    try {
      const res = await apiFetch('/api/messages', { method: 'POST', body });
      if (res.message) await renderMessage(res.message);
      if (state.wpPrefs?.conversation_tones) playSynthTone('send_pop');
      const ns = state.wpPrefs?.net_stats || {};
      patchWpPrefs({ net_stats: { ...ns, sent_messages: (ns.sent_messages || 0) + 1 } });
    } catch {
      const queued = await enqueueOfflineMessage({ room_id: body.room_id, payload: body, plaintextPreview: rawContent });
      await renderMessage({ id: queued.id, room_id: body.room_id, sender: state.user.display_name, sender_id: state.user.id, content: wireContent, created_at: queued.created_at, _pending: true });
    }
  } finally {
    btn.disabled = false; input.focus();
  }
}

async function flushPendingOutboxNow() {
  if (state.demoMode || !state.user) return;
  const res = await flushOfflineOutbox(async (item) => {
    await apiFetch('/api/messages', { method: 'POST', body: item.payload });
  });
  if (res.sent > 0 && state.activeRoom) await loadMessages(false);
}

function uint8ToBase64(bytes) {
  let bin = '';
  const step = 0x8000;
  for (let i = 0; i < bytes.length; i += step) {
    bin += String.fromCharCode(...bytes.subarray(i, i + step));
  }
  return btoa(bin);
}

async function uploadAndSendAttachment(file, type, transcript = null) {
  if (state.demoMode) { alert('Dosya yükleme canlı oturumda çalışır.'); return; }
  if (file.size > E2EE_MAX_FILE_BYTES) { alert('Maksimum uçtan uca şifreli dosya sınırı 50 MB.'); return; }
  const input = document.getElementById('msg-input');
  const prev = input.placeholder;
  input.placeholder = 'Dosya AES-256-GCM ile şifreleniyor...'; input.disabled = true;
  try {
    const rawBytes = new Uint8Array(await file.arrayBuffer());
    const recipientBundles = {};
    if (state.activeRoom.other_id && state.qrsa.peerBundles[state.activeRoom.other_id]) {
      recipientBundles[state.activeRoom.other_id] = state.qrsa.peerBundles[state.activeRoom.other_id];
    }

    let res;
    if (rawBytes.length <= E2EE_CHUNK_BYTES) {
      const { encryptedBytes, metaWire } = await encryptAttachment({
        bytes: rawBytes, fileName: file.name, mimeType: file.type, roomId: state.activeRoom.room_id,
        senderId: state.user.id, senderIdentity: state.qrsa.identity, recipientBundles,
        quantumEntropy: state.qrsa.quantumEntropy, qrngSource: state.qrsa.qrngSource, transcript,
      });
      res = await apiFetch('/api/attachments', {
        method: 'POST',
        body: {
          room_id: state.activeRoom.room_id, meta_wire: metaWire, attachment_type: type,
          attachment_name: file.name, attachment_size: file.size, cipher_base64: uint8ToBase64(encryptedBytes),
        },
      });
    } else {
      // Chunked 50 MB Zero-Trust E2EE upload (keeps strict connect-src 'self')
      const enc = await encryptChunkedAttachment({
        bytes: rawBytes, fileName: file.name, mimeType: file.type, roomId: state.activeRoom.room_id,
        senderId: state.user.id, senderIdentity: state.qrsa.identity, recipientBundles,
        quantumEntropy: state.qrsa.quantumEntropy, qrngSource: state.qrsa.qrngSource, transcript,
      });
      const uploadId = `u${Date.now()}_${Math.random().toString(36).slice(2, 8)}`;
      const chunkPaths = [];
      for (const ch of enc.chunks) {
        const pct = Math.round(((ch.index + 1) / enc.totalChunks) * 100);
        input.placeholder = `Şifreli yükleniyor... %${pct} (${ch.index + 1}/${enc.totalChunks})`;
        const up = await apiFetch('/api/attachments', {
          method: 'POST',
          body: {
            action: 'upload_chunk',
            room_id: state.activeRoom.room_id,
            upload_id: uploadId,
            chunk_index: ch.index,
            cipher_base64: uint8ToBase64(ch.encryptedBytes),
          },
        });
        chunkPaths.push(up.path);
      }
      const metaWire = await enc.buildMetaWire(chunkPaths);
      res = await apiFetch('/api/attachments', {
        method: 'POST',
        body: {
          action: 'finalize_chunked',
          room_id: state.activeRoom.room_id,
          primary_path: chunkPaths[0],
          meta_wire: metaWire,
          attachment_type: type,
          attachment_name: file.name,
          attachment_size: file.size,
        },
      });
    }

    if (res?.message) await renderMessage(res.message);
    const ns = state.wpPrefs?.net_stats || {};
    patchWpPrefs({ net_stats: { ...ns, media_sent_kb: (ns.media_sent_kb || 0) + Math.max(1, Math.round(file.size / 1024)) } });
  } catch (e) {
    alert('Şifreli dosya gönderilemedi: ' + e.message);
  } finally {
    input.placeholder = prev; input.disabled = false;
  }
}

// ---------------- Quantum Inspector & Settings ----------------
async function openQuantumInspector() {
  const body = document.getElementById('quantum-inspector-body');
  if (!body || !state.qrsa.identity) return;
  const myFp = state.qrsa.identity.publicBundle.fingerprint;
  const peerBundle = state.activeRoom?.other_id ? state.qrsa.peerBundles[state.activeRoom.other_id] : null;
  const safetyNum = await computeSafetyNumber(myFp, peerBundle ? peerBundle.fingerprint : null);
  const bb84 = state.qrsa.bb84Session;
  const ratchet = state.activeRoom ? state.qrsa.ratchets[state.activeRoom.room_id] : null;
  const outboxCount = (await listOfflineMessages()).length;

  body.innerHTML = `
    <div class="q-card">
      <div class="q-card-title"><span>Zero-Trust BFF + QRSA1 v6</span><span class="q-pill">CSP script-src 'self'</span></div>
      <div class="q-stat-grid">
        <div class="q-stat"><div class="q-stat-label">Asimetrik & PFS</div><div class="q-stat-val">RSA-${state.qrsa.identity.publicBundle.modulusLength} · #${ratchet ? ratchet.step : 0}</div></div>
        <div class="q-stat"><div class="q-stat-label">Oturum Çerezi</div><div class="q-stat-val">HttpOnly AES-GCM</div></div>
        <div class="q-stat"><div class="q-stat-label">Kuantum Entropi</div><div class="q-stat-val">${escapeHtml(state.qrsa.qrngSource)}</div></div>
        <div class="q-stat"><div class="q-stat-label">Kuyruk / 2FA OTP</div><div class="q-stat-val">${outboxCount} bekleyen · ${state.otpVerified ? 'OTP ✓' : 'Hızlı'}</div></div>
      </div>
    </div>
    <div class="q-card">
      <div class="q-card-title"><span>BB84 QKD</span><span class="q-pill ${bb84?.eveDetected ? 'warn' : ''}">${bb84?.eveDetected ? '⚠ Dinleyici (Eve) Tespit Edildi!' : '✓ Kanal Güvenli'}</span></div>
      <div class="q-stat-grid">
        <div class="q-stat"><div class="q-stat-label">Kübit / Elek</div><div class="q-stat-val">${bb84?.numQubits || 128} / ${bb84?.siftedLength || 0}</div></div>
        <div class="q-stat"><div class="q-stat-label">QBER</div><div class="q-stat-val">${((bb84?.qber || 0) * 100).toFixed(2)}%</div></div>
      </div>
      <div style="display:flex; gap:8px; margin-top:10px;">
        <button type="button" class="btn btn-primary" style="margin-top:0; padding:10px;" data-action="run-bb84" data-arg="clean">Yeni BB84</button>
        <button type="button" class="btn btn-secondary" style="margin-top:0; padding:10px;" data-action="run-bb84" data-arg="eve">Eve Saldırı Testi</button>
      </div>
    </div>
    <div class="q-card">
      <div class="q-card-title"><span>Güvenlik Numarası</span></div>
      <div class="safety-grid">${safetyNum.split(' ').map((b) => `<span>${b}</span>`).join('')}</div>
    </div>
    <div class="q-card">
      <div class="q-card-title"><span>RSA Açık Anahtar (PEM)</span><button type="button" class="q-pill" data-action="copy-pem">Kopyala</button></div>
      <textarea class="pem-box" readonly>${escapeHtml(state.qrsa.identity.publicBundle.encPem)}</textarea>
      ${!state.demoMode && state.activeRoom ? '<button type="button" class="btn btn-secondary" style="margin-top:8px; padding:10px;" data-action="publish-pubkey">Odaya RSA Anahtarımı Yayınla</button>' : ''}
    </div>`;
  document.getElementById('quantum-inspector-overlay').classList.remove('hidden');
}

function initWhatsAppSettings() {
  if (!wpSettings) {
    wpSettings = createWhatsAppSettingsController({
      getUser: () => state.user,
      getPrefs: () => state.wpPrefs,
      getRooms: () => state.rooms,
      getContactLists: () => state.contactLists,
      setContactLists: (lists) => { state.contactLists = lists; renderListFilterRow(); },
      getWallpaper: () => state.wallpaper,
      setWallpaper: async (wp) => { state.wallpaper = wp; applyWallpaper(); await vaultSet('chat_wallpaper', wp).catch(() => {}); },
      getModulusLength: () => state.qrsa.modulusLength,
      getIdentityFingerprint: () => state.qrsa.identity?.publicBundle?.fingerprint || '',
      isDemoMode: () => state.demoMode,
      apiFetch,
      normalizePhone: normalizeTrPhone,
      patchPrefs: patchWpPrefs,
      saveDbSettings: saveSettings,
      applyPreferences: () => { applyUserPreferences(); applyWallpaper(); applyLanguage(); },
      refreshRoomList: () => { renderListFilterRow(); renderRoomList(); },
      setDefaultTtl: (sec) => { state.disappearingTtlSec = sec; updateQuantumStatusPill(); },
      openInspector: () => openQuantumInspector(),
      logout: () => logout(),
      lockAppNow: () => {
        state.lockedUnlocked = false;
        document.getElementById('app-lock-pin-input').value = '';
        clearError('app-lock-error');
        document.getElementById('app-lock-overlay')?.classList.remove('hidden');
      },
      updateProfileExt: async (patch) => {
        if (state.demoMode) {
          Object.assign(state.user, patch);
        } else {
          try {
            const r = await apiFetch('/api/settings', { method: 'POST', body: { action: 'update_profile_ext', ...patch } });
            if (r.user) Object.assign(state.user, r.user);
          } catch (err) {
            if (patch.display_name) {
              const r2 = await apiFetch('/api/rooms', { method: 'POST', body: { action: 'update_profile', display_name: patch.display_name } });
              if (r2.user) Object.assign(state.user, r2.user);
            }
            Object.assign(state.user, patch);
            if (err.status !== 501) throw err;
          }
        }
        document.getElementById('home-user-name').textContent = state.user.display_name;
        renderHeaderAvatar();
      },
      setSubscriptionPlan: async (plan) => {
        if (state.demoMode) { state.user.subscription_plan = plan; return; }
        try {
          const r = await apiFetch('/api/settings', { method: 'POST', body: { action: 'set_subscription', plan } });
          if (r.user) Object.assign(state.user, r.user);
        } catch (err) {
          state.user.subscription_plan = plan;
          if (err.status !== 501) throw err;
        }
      },
      setTwoStepPin: async (pinHash) => {
        if (state.demoMode) { state.user.two_step_pin_hash = pinHash; return; }
        try {
          await apiFetch('/api/settings', { method: 'POST', body: { action: 'set_two_step_pin', pin_hash: pinHash } });
          state.user.two_step_pin_hash = pinHash;
        } catch (err) {
          state.user.two_step_pin_hash = pinHash;
          if (err.status !== 501) throw err;
        }
      },
      changePhone: async (oldPhone, newPhone) => {
        if (state.demoMode) { state.user.identifier = newPhone; return; }
        const r = await apiFetch('/api/settings', { method: 'POST', body: { action: 'change_phone', old_phone: oldPhone, new_phone: newPhone } });
        if (r.user) Object.assign(state.user, r.user);
      },
      exportAccountInfo: async () => {
        if (!state.demoMode) {
          try {
            const r = await apiFetch('/api/settings?resource=account_export');
            if (r.report) return r.report;
          } catch { /* fallback to local snapshot */ }
        }
        return {
          exported_at: new Date().toISOString(),
          service: 'Quantro Messenger v7.0 Zero-Trust',
          account: { ...state.user, two_step_pin_hash: undefined },
          preferences: state.wpPrefs,
          rooms_count: state.rooms.length,
        };
      },
      deleteAccount: async () => {
        if (!state.demoMode) {
          await apiFetch('/api/auth', { method: 'POST', body: { action: 'delete_account' } });
        }
        await logout();
      },
      blockUser: async (phone) => {
        if (!state.demoMode) {
          await apiFetch('/api/settings', { method: 'POST', body: { action: 'block_user', phone } }).catch((e) => { if (e.status !== 501) throw e; });
        }
      },
      unblockUser: async (phone) => {
        if (!state.demoMode) {
          await apiFetch('/api/settings', { method: 'POST', body: { action: 'unblock_user', phone } }).catch((e) => { if (e.status !== 501) throw e; });
        }
      },
      linkDevice: async (payload) => {
        if (state.demoMode) return { device: { id: 'dev-' + Date.now(), ...payload, last_active: new Date().toISOString() } };
        return apiFetch('/api/settings', { method: 'POST', body: { action: 'link_device', ...payload } });
      },
      revokeDevice: async (id) => {
        if (!state.demoMode) await apiFetch('/api/settings', { method: 'POST', body: { action: 'revoke_device', device_id: id } });
      },
      revokeAllDevices: async () => {
        if (!state.demoMode) await apiFetch('/api/settings', { method: 'POST', body: { action: 'revoke_other_devices' } });
      },
      createList: async (name) => {
        if (state.demoMode) {
          state.contactLists.push({ id: 'list-' + Date.now(), name, room_ids: [] });
          renderListFilterRow();
          return;
        }
        await apiFetch('/api/rooms', { method: 'POST', body: { action: 'list_create', name } });
        const r = await apiFetch('/api/rooms?resource=lists');
        state.contactLists = r.lists || [];
        renderListFilterRow();
      },
      deleteList: async (id) => {
        if (state.demoMode) {
          state.contactLists = state.contactLists.filter((l) => l.id !== id);
          renderListFilterRow();
          return;
        }
        await apiFetch('/api/rooms', { method: 'POST', body: { action: 'list_delete', list_id: id } });
        state.contactLists = state.contactLists.filter((l) => l.id !== id);
        renderListFilterRow();
      },
      assignRoomToList: async (listId, roomId, assign) => {
        const list = state.contactLists.find((l) => l.id === listId);
        if (list) {
          const s = new Set(list.room_ids || []);
          if (assign) s.add(roomId); else s.delete(roomId);
          list.room_ids = Array.from(s);
        }
        if (!state.demoMode) {
          await apiFetch('/api/settings', { method: 'POST', body: { action: 'assign_room_to_list', list_id: listId, room_id: roomId, assign } });
        }
        renderListFilterRow();
      },
      collectBackupData: async () => ({
        version: '7.0.0',
        user: { display_name: state.user?.display_name, username: state.user?.username, about: state.user?.about },
        preferences: state.wpPrefs,
        wallpaper: state.wallpaper,
        starredIds: Array.from(state.starredIds),
        pinnedByRoom: state.pinnedByRoom,
        rsaBackup: state.qrsa.identity ? await exportIdentityBackup(state.qrsa.identity) : null,
      }),
      applyBackupData: async (data) => {
        if (data.preferences) await patchWpPrefs(data.preferences);
        if (data.wallpaper) { state.wallpaper = data.wallpaper; await vaultSet('chat_wallpaper', data.wallpaper).catch(() => {}); }
        if (Array.isArray(data.starredIds)) { state.starredIds = new Set(data.starredIds); await vaultSet('starred_ids', data.starredIds).catch(() => {}); }
        if (data.pinnedByRoom) { state.pinnedByRoom = data.pinnedByRoom; await vaultSet('pinned_by_room', data.pinnedByRoom).catch(() => {}); }
        if (data.rsaBackup) {
          state.qrsa.identity = await importIdentityBackup(data.rsaBackup);
          await vaultSet('rsa_identity_v6', data.rsaBackup).catch(() => {});
        }
        applyUserPreferences(); applyWallpaper(); updateQuantumStatusPill();
      },
      buildChatExportText: () => {
        const lines = [`Quantro Messenger v7.0 Sohbet Dışa Aktarımı (${new Date().toLocaleString('tr-TR')})`, '=================================================='];
        const rows = document.querySelectorAll('#messages .msg-row');
        if (rows.length && state.activeRoom) {
          lines.push(`Sohbet: ${state.activeRoom.other_name || state.activeRoom.room_name}`, '');
          rows.forEach((r) => {
            const who = r.classList.contains('me') ? state.user.display_name : (state.activeRoom.other_name || 'Karşı Taraf');
            const txt = r.querySelector('.bubble-text')?.textContent || '[Şifreli Medya / Anket]';
            lines.push(`[${who}]: ${txt}`);
          });
        } else {
          lines.push(`Toplam Sohbet Odası: ${state.rooms.length}`);
          state.rooms.forEach((rm) => lines.push(`- ${rm.other_name || rm.room_name} (${rm.is_direct ? 'Birebir' : 'Grup'})`));
        }
        return lines.join('\n');
      },
      archiveAllChats: async () => {
        if (state.demoMode) state.rooms.forEach((r) => { r.archived = true; });
        else await apiFetch('/api/settings', { method: 'POST', body: { action: 'archive_all_chats' } });
        await loadRooms();
      },
      clearAllChats: async () => {
        if (state.demoMode) state.demoMessages = {};
        else await apiFetch('/api/settings', { method: 'POST', body: { action: 'clear_all_chats' } });
        if (state.activeRoom) await loadMessages(false);
      },
      deleteAllChats: async () => {
        if (state.demoMode) { state.rooms = []; state.demoMessages = {}; }
        else await apiFetch('/api/settings', { method: 'POST', body: { action: 'delete_all_chats' } });
        closeActiveRoom();
        await loadRooms();
      },
      listOfflineOutbox: () => listOfflineMessages(),
      flushOutbox: () => flushPendingOutboxNow(),
      clearDecryptedMediaCache: () => {
        Object.values(state.decryptedBlobUrls).forEach((u) => { try { URL.revokeObjectURL(u); } catch { /* noop */ } });
        state.decryptedBlobUrls = {};
      },
      submitFeedback: async (payload) => {
        if (state.demoMode) return;
        await apiFetch('/api/settings', { method: 'POST', body: { action: 'submit_feedback', ...payload } });
      },
      saveContact: async (name, phone) => {
        if (!state.demoMode) await apiFetch('/api/rooms', { method: 'POST', body: { action: 'contact_save', name, phone } });
      },
      deleteContact: async (phone) => {
        if (!state.demoMode) await apiFetch('/api/rooms', { method: 'POST', body: { action: 'contact_delete', phone } });
      },
      openDirectByPhone: async (phone) => {
        const r = await apiFetch('/api/rooms', { method: 'POST', body: { action: 'direct', phone } });
        await loadRooms();
        const found = state.rooms.find((x) => x.room_id === r.room?.room_id);
        if (found) openRoom(found);
      },
    });
  }
  wpSettings.bindEvents();
}

function openSettings() {
  initWhatsAppSettings();
  wpSettings.openRoot();
}
function closeSettings() { wpSettings ? wpSettings.closeAll() : document.getElementById('settings-overlay')?.classList.add('hidden'); }
async function openSettingsDetail(id) {
  initWhatsAppSettings();
  await wpSettings.openRoute(id);
}

// ---------------- WhatsApp Status / 24h Stories ----------------
async function openStatusOverlay() {
  document.getElementById('status-overlay')?.classList.remove('hidden');
  const box = document.getElementById('status-list');
  if (!box) return;
  box.innerHTML = '<p class="hint">Durumlar yükleniyor...</p>';
  let list = state.demoStatuses || [];
  if (!state.demoMode) {
    try {
      const r = await apiFetch('/api/settings?resource=statuses');
      list = r.statuses || [];
    } catch { /* fallback to local statuses */ }
  }
  if (!list.length) {
    box.innerHTML = '<p class="hint">Henüz aktif 24 saatlik durum yok. İlk durumu yukarıdan paylaş!</p>';
    return;
  }
  box.innerHTML = list.map((s) => `
    <div class="wp-status-card" style="background:${escapeHtml(s.bg_color || '#134e4a')};">
      <div class="wp-status-head">
        <strong>${escapeHtml(s.owner_name || 'Kullanıcı')} ${s.is_mine ? '(Sen)' : ''}</strong>
        <span>${timeAgo(s.created_at)} ${s.is_mine ? `<button type="button" class="audio-speed-btn" data-action="delete-status" data-arg="${escapeHtml(s.id)}">Sil</button>` : ''}</span>
      </div>
      <div class="wp-status-body">${escapeHtml(s.content)}</div>
    </div>`).join('');
}

async function saveSettings(patch) {
  if (state.demoMode) { Object.assign(state.user, patch); applyUserPreferences(); applyLanguage(); return; }
  const res = await apiFetch('/api/rooms', { method: 'POST', body: { action: 'update_settings', ...patch } });
  if (res.user) Object.assign(state.user, res.user);
  applyUserPreferences(); applyLanguage();
}

function isLightHex(hex) {
  const m = /^#?([0-9a-f]{6})$/i.exec(String(hex || ''));
  if (!m) return false;
  const n = parseInt(m[1], 16);
  const r = (n >> 16) & 255;
  const g = (n >> 8) & 255;
  const b = n & 255;
  return (0.299 * r + 0.587 * g + 0.114 * b) > 155;
}

function applyUserPreferences() {
  if (!state.user) return;
  const theme = state.user.theme || 'dark';
  const prefersLight = typeof window !== 'undefined' && window.matchMedia?.('(prefers-color-scheme: light)')?.matches;
  const isLight = theme === 'light' || (theme === 'system' && prefersLight);
  document.body.classList.toggle('theme-light', isLight);
  document.body.classList.toggle('theme-amoled', theme === 'amoled');
  document.body.classList.remove('font-large', 'font-xlarge');
  if (state.user.font_scale === 'large') document.body.classList.add('font-large');
  if (state.user.font_scale === 'xlarge') document.body.classList.add('font-xlarge');
  document.body.classList.toggle('force-reduce-motion', !!state.user.reduce_motion);
  document.body.classList.toggle('high-contrast', !!state.wpPrefs?.high_contrast);
  document.body.classList.toggle('large-targets', !!state.wpPrefs?.large_targets);

  const rawBubble = state.user.bubble_color;
  const isLegacyNeon = !rawBubble || rawBubble.toLowerCase() === '#3ed6c4';
  const effectiveBubble = isLegacyNeon ? (isLight ? '#d9fdd3' : '#005c4b') : rawBubble;
  document.documentElement.style.setProperty('--my-bubble', effectiveBubble);
  document.documentElement.style.setProperty('--my-bubble-text', isLightHex(effectiveBubble) ? '#111b21' : '#e9edef');

  updateUnreadTabIndicators();
  const msgEl = document.getElementById('messages');
  if (msgEl) msgEl.setAttribute('aria-live', state.wpPrefs?.screen_reader_live === false ? 'off' : 'polite');
}
function applyWallpaper() {
  const box = document.getElementById('messages');
  if (!box) return;
  box.classList.remove('wp-grid', 'wp-nebula', 'wp-matte');
  if (state.wpPrefs?.custom_wallpaper) {
    const dim = Number(state.wpPrefs.wallpaper_dim || 0) / 100;
    box.style.backgroundImage = `linear-gradient(rgba(0,0,0,${dim}), rgba(0,0,0,${dim})), url(${state.wpPrefs.custom_wallpaper})`;
    box.style.backgroundSize = 'cover';
    box.style.backgroundPosition = 'center';
    return;
  }
  box.style.backgroundImage = '';
  box.style.backgroundSize = '';
  box.style.backgroundPosition = '';
  if (state.wallpaper === 'grid') box.classList.add('wp-grid');
  else if (state.wallpaper === 'nebula') box.classList.add('wp-nebula');
  else if (state.wallpaper === 'matte') box.classList.add('wp-matte');
}

function handleReplyAction() {
  const row = document.querySelector(`[data-message-id="${state.actionMessageId}"]`);
  if (!row) return;
  state.replyingTo = {
    id: state.actionMessageId,
    sender: row.classList.contains('me') ? state.user.display_name : (state.activeRoom.other_name || state.activeRoom.room_name),
    content: row.querySelector('.bubble-text')?.textContent || '📎 Ek',
  };
  document.getElementById('reply-sender').textContent = state.replyingTo.sender;
  document.getElementById('reply-text').textContent = state.replyingTo.content.slice(0, 100);
  document.getElementById('reply-preview-bar').classList.remove('hidden');
  closeOverlay('message-action-overlay');
  document.getElementById('msg-input').focus();
}
function cancelReply() { state.replyingTo = null; document.getElementById('reply-preview-bar')?.classList.add('hidden'); }
function cancelEdit() { state.editingMessageId = null; document.getElementById('edit-indicator')?.classList.add('hidden'); const i = document.getElementById('msg-input'); if (i) i.value = ''; }

// ---------------- Single Delegated Event Router (Zero Inline JS!) ----------------
function setupEventDelegation() {
  document.getElementById('auth-name')?.addEventListener('input', updateStepper);
  document.getElementById('auth-username')?.addEventListener('input', updateStepper);
  document.getElementById('auth-id')?.addEventListener('input', updateStepper);
  document.getElementById('signin-phone')?.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') { e.preventDefault(); handlePhoneSignIn(); }
  });
  document.getElementById('auth-avatar-input')?.addEventListener('change', async (ev) => {
    const file = ev.target.files?.[0];
    ev.target.value = '';
    if (!file) return;
    try {
      const dataUrl = await compressAvatarFile(file);
      state.pendingAvatarData = dataUrl;
      const prev = document.getElementById('reg-avatar-preview');
      if (prev) prev.innerHTML = `<img src="${escapeHtml(dataUrl)}" alt="Profil fotoğrafı">`;
      const hint = document.getElementById('reg-avatar-hint');
      if (hint) hint.textContent = 'Profil fotoğrafı hazır ✓ (değiştirmek için dokun)';
    } catch (err) {
      showError('auth-error', err.message || 'Fotoğraf işlenemedi.');
    }
  });
  document.getElementById('composer-form')?.addEventListener('submit', (e) => {
    e.preventDefault();
    sendTypingStatus(false);
    if (!state.user || state.user.enter_to_send !== false) sendMessage();
  });
  document.getElementById('msg-input')?.addEventListener('input', () => {
    if (!state.activeRoom || state.demoMode) return;
    const hasVal = Boolean(document.getElementById('msg-input')?.value.trim());
    if (hasVal) {
      sendTypingStatus(true);
      clearTimeout(typingClearTimer);
      typingClearTimer = setTimeout(() => sendTypingStatus(false), 4500);
    } else {
      sendTypingStatus(false);
    }
  });
  document.getElementById('attachment-input')?.addEventListener('change', async (ev) => {
    const file = ev.target.files[0]; ev.target.value = '';
    if (!file || !state.activeRoom) return;
    let type = 'file';
    if (file.type.startsWith('image/')) type = 'image';
    else if (file.type.startsWith('video/')) type = 'video';
    else if (file.type.startsWith('audio/')) type = 'audio';
    await uploadAndSendAttachment(file, type);
  });
  document.getElementById('sidebar-search-input')?.addEventListener('input', (ev) => {
    state.sidebarSearch = ev.target.value || '';
    renderRoomList();
  });
  document.getElementById('messages')?.addEventListener('scroll', (ev) => {
    const box = ev.target;
    if (box.scrollHeight - box.scrollTop - box.clientHeight < 60 && state.inRoomUnread > 0) {
      state.inRoomUnread = 0;
      document.getElementById('scroll-new-pill')?.classList.add('hidden');
    }
  });
  document.getElementById('msg-search-input')?.addEventListener('input', () => {
    const q = document.getElementById('msg-search-input').value.trim().toLowerCase();
    document.querySelectorAll('.msg-row').forEach((row) => {
      const text = row.querySelector('.bubble-text')?.textContent || '';
      row.style.display = (!q || text.toLowerCase().includes(q)) ? '' : 'none';
    });
  });

  document.addEventListener('click', async (ev) => {
    // Backdrop click to close overlays
    if (ev.target.dataset?.backdrop) { closeOverlay(ev.target.dataset.backdrop); return; }

    const el = ev.target.closest('[data-action]');
    if (!el) return;
    const action = el.dataset.action;
    const arg = el.dataset.arg || '';

    switch (action) {
      case 'open-incoming-toast': {
        document.getElementById('incoming-msg-toast')?.classList.add('hidden');
        const targetRoom = state.rooms.find((r) => r.room_id === state.incomingToastRoomId);
        if (targetRoom) { closeSettings(); openRoom(targetRoom); }
        return;
      }
      case 'dismiss-incoming-toast':
        ev.stopPropagation();
        document.getElementById('incoming-msg-toast')?.classList.add('hidden');
        return;
      case 'scroll-to-bottom': {
        const box = document.getElementById('messages');
        if (box) box.scrollTo({ top: box.scrollHeight, behavior: 'smooth' });
        state.inRoomUnread = 0;
        document.getElementById('scroll-new-pill')?.classList.add('hidden');
        return;
      }
      case 'auth-mode': return setAuthMode(arg);
      case 'request-otp': return handleRequestOtp();
      case 'register': case 'login': return handleRegister();
      case 'login-phone': return handlePhoneSignIn();
      case 'demo-login': return handleStartDemoMode();
      case 'logout': return logout();
      case 'close-overlay': return closeOverlay(arg);
      case 'open-inspector': return openQuantumInspector();
      case 'open-new-chat': clearError('nc-error'); document.getElementById('new-chat-overlay').classList.remove('hidden'); return;
      case 'open-settings': return openSettings();
      case 'close-settings': return closeSettings();
      case 'settings-back': return wpSettings ? wpSettings.goBack() : null;
      case 'settings-detail': return openSettingsDetail(arg);
      case 'open-status': return openStatusOverlay();
      case 'pick-status-bg':
        state.statusBgColor = arg || '#134e4a';
        document.querySelectorAll('.wp-color-dot').forEach((d) => d.classList.toggle('active', d.dataset.arg === state.statusBgColor));
        return;
      case 'post-status': {
        const text = document.getElementById('status-text-input')?.value.trim() || '';
        if (!text) return;
        document.getElementById('status-text-input').value = '';
        if (state.demoMode) {
          state.demoStatuses.unshift({ id: 'st-' + Date.now(), owner_name: state.user.display_name, content: text, bg_color: state.statusBgColor, created_at: new Date().toISOString(), is_mine: true });
        } else {
          try {
            await apiFetch('/api/settings', {
              method: 'POST',
              body: { action: 'post_status', content: text, bg_color: state.statusBgColor, privacy_scope: state.wpPrefs?.status_scope || 'contacts' },
            });
          } catch {
            state.demoStatuses.unshift({ id: 'st-' + Date.now(), owner_name: state.user.display_name, content: text, bg_color: state.statusBgColor, created_at: new Date().toISOString(), is_mine: true });
          }
        }
        return openStatusOverlay();
      }
      case 'delete-status':
        if (state.demoMode) {
          state.demoStatuses = state.demoStatuses.filter((s) => s.id !== arg);
        } else {
          await apiFetch('/api/settings', { method: 'POST', body: { action: 'delete_status', status_id: arg } }).catch(() => {});
          state.demoStatuses = state.demoStatuses.filter((s) => s.id !== arg);
        }
        return openStatusOverlay();
      case 'unlock-app': {
        const pin = document.getElementById('app-lock-pin-input')?.value.trim() || '';
        const ok = await verifyPinPBKDF2(pin, state.wpPrefs?.app_lock_pin_hash);
        if (!ok) { showError('app-lock-error', 'Hatalı PIN kodu.'); return; }
        state.lockedUnlocked = true;
        clearError('app-lock-error');
        document.getElementById('app-lock-overlay')?.classList.add('hidden');
        return;
      }
      case 'bottom-tab':
        ['chats', 'status', 'contacts', 'settings'].forEach((k) => document.getElementById('bn-' + k)?.classList.toggle('active', k === arg));
        if (arg === 'chats') { closeSettings(); closeOverlay('status-overlay'); }
        else if (arg === 'status') { closeSettings(); openStatusOverlay(); }
        else if (arg === 'contacts') openSettingsDetail('contacts');
        else openSettings();
        return;
      case 'open-profile': return openSettingsDetail('profile_edit');
      case 'save-profile': {
        const name = document.getElementById('profile-name').value.trim();
        if (name.length < 2) return;
        if (state.demoMode) state.user.display_name = name;
        else { const r = await apiFetch('/api/rooms', { method: 'POST', body: { action: 'update_profile', display_name: name } }); if (r.user) state.user.display_name = r.user.display_name; }
        document.getElementById('home-user-name').textContent = state.user.display_name;
        document.getElementById('me-initial').textContent = initialOf(state.user.display_name);
        closeOverlay('profile-overlay');
        return;
      }
      case 'select-room': { const r = state.rooms.find((x) => x.room_id === arg); if (r) openRoom(r); return; }
      case 'close-room': return closeActiveRoom();
      case 'toggle-archived': state.showArchived = !state.showArchived; renderRoomList(); return;
      case 'list-filter': state.activeListFilter = arg || null; renderListFilterRow(); renderRoomList(); return;
      case 'room-quick-actions': {
        ev.stopPropagation();
        const r = state.rooms.find((x) => x.room_id === arg); if (!r) return;
        state.quickActionRoomId = arg;
        const lockedSet = new Set(state.wpPrefs?.locked_room_ids || []);
        document.getElementById('qa-pin-label').textContent = r.pinned ? 'Sabitlemeyi kaldır' : 'Sohbeti sabitle';
        document.getElementById('qa-mute-label').textContent = r.muted ? 'Sesi aç' : 'Sessize al';
        document.getElementById('qa-archive-label').textContent = r.archived ? 'Arşivden çıkar' : 'Arşivle';
        const lockLbl = document.getElementById('qa-lock-label');
        if (lockLbl) lockLbl.textContent = lockedSet.has(r.room_id) ? '🔓 Sohbet kilidini kaldır' : '🔒 Sohbeti kilitle';
        document.getElementById('room-quick-actions-overlay').classList.remove('hidden');
        return;
      }
      case 'qa-lock': {
        const set = new Set(state.wpPrefs?.locked_room_ids || []);
        if (set.has(state.quickActionRoomId)) set.delete(state.quickActionRoomId);
        else set.add(state.quickActionRoomId);
        await patchWpPrefs({ locked_room_ids: Array.from(set) });
        closeOverlay('room-quick-actions-overlay');
        renderListFilterRow();
        renderRoomList();
        return;
      }
      case 'qa-pin': case 'qa-mute': case 'qa-archive': {
        const r = state.rooms.find((x) => x.room_id === state.quickActionRoomId); if (!r) return;
        const field = action === 'qa-pin' ? 'pinned' : action === 'qa-mute' ? 'muted' : 'archived';
        if (state.demoMode) r[field] = !r[field];
        else await apiFetch('/api/rooms', { method: 'POST', body: { action: 'set_state', room_id: r.room_id, [field]: !r[field] } });
        closeOverlay('room-quick-actions-overlay'); await loadRooms(); return;
      }
      case 'nc-mode':
        document.getElementById('nc-tab-direct').classList.toggle('active', arg === 'direct');
        document.getElementById('nc-tab-group').classList.toggle('active', arg === 'group');
        document.getElementById('nc-pane-direct').classList.toggle('hidden', arg !== 'direct');
        document.getElementById('nc-pane-group').classList.toggle('hidden', arg !== 'group');
        return;
      case 'start-self-chat': {
        closeOverlay('new-chat-overlay');
        if (state.demoMode) {
          const id = 'demo-self';
          if (!state.rooms.find((r) => r.room_id === id)) {
            state.rooms.push({ room_id: id, room_name: 'Kişisel Şifreli Notlarım', is_direct: true, other_id: state.user.id, other_name: 'Kişisel Şifreli Notlarım', last_at: new Date().toISOString() });
            state.demoMessages[id] = [];
          }
          renderRoomList(); openRoom(state.rooms.find((r) => r.room_id === id)); return;
        }
        const r = await apiFetch('/api/rooms', { method: 'POST', body: { action: 'direct', self: true } });
        await loadRooms(); const found = state.rooms.find((x) => x.room_id === r.room?.room_id); if (found) openRoom(found); return;
      }
      case 'start-direct': {
        if (state.demoMode) { showError('nc-error', 'Demo modunda mevcut sohbeti veya Notlarım\'ı kullan.'); return; }
        const phone = normalizeTrPhone(document.getElementById('nc-phone').value.trim());
        if (!phone) { showError('nc-error', 'Geçerli telefon numarası gir.'); return; }
        try {
          const r = await apiFetch('/api/rooms', { method: 'POST', body: { action: 'direct', phone } });
          closeOverlay('new-chat-overlay'); await loadRooms();
          const found = state.rooms.find((x) => x.room_id === r.room?.room_id); if (found) openRoom(found);
        } catch (err) { showError('nc-error', err.message); }
        return;
      }
      case 'start-group': {
        if (state.demoMode) { showError('nc-error', 'Grup oluşturma canlı oturumda aktiftir.'); return; }
        const name = document.getElementById('nc-group-name').value.trim();
        const phones = document.getElementById('nc-group-phones').value.split(',').map((p) => normalizeTrPhone(p.trim())).filter(Boolean);
        try {
          const r = await apiFetch('/api/rooms', { method: 'POST', body: { action: 'group', name, phones } });
          closeOverlay('new-chat-overlay'); await loadRooms();
          const found = state.rooms.find((x) => x.room_id === r.room?.room_id); if (found) openRoom(found);
        } catch (err) { showError('nc-error', err.message); }
        return;
      }
      case 'call-audio': case 'call-video': {
        if (!state.activeRoom || !callManager) return;
        const label = state.activeRoom.is_direct ? (state.activeRoom.other_name || state.activeRoom.room_name) : state.activeRoom.room_name;
        return callManager.startCall({
          myId: state.user.id,
          myName: state.user.display_name,
          peerName: label,
          roomId: state.activeRoom.room_id,
          mode: action === 'call-video' ? 'video' : 'audio',
          demoMode: state.demoMode,
        });
      }
      case 'call-accept': return callManager?.acceptIncoming({ myId: state.user.id, myName: state.user.display_name });
      case 'call-mute': return callManager?.toggleMute();
      case 'call-cam': return callManager?.toggleCamera();
      case 'call-hangup': return callManager?.hangup(state.user?.id, state.user?.display_name, true);
      case 'cycle-ttl': {
        const idx = TTL_STEPS.findIndex((x) => x.sec === state.disappearingTtlSec);
        state.disappearingTtlSec = TTL_STEPS[(idx + 1) % TTL_STEPS.length].sec;
        document.getElementById('ttl-btn').style.borderColor = state.disappearingTtlSec > 0 ? 'var(--amber)' : '';
        updateQuantumStatusPill(); return;
      }
      case 'toggle-star-filter': {
        state.starredFilterOn = !state.starredFilterOn;
        document.getElementById('star-filter-btn').style.borderColor = state.starredFilterOn ? 'var(--amber)' : '';
        document.querySelectorAll('.msg-row').forEach((r) => { r.style.display = (!state.starredFilterOn || state.starredIds.has(r.dataset.messageId)) ? '' : 'none'; });
        return;
      }
      case 'toggle-search': {
        state.searchOpen = !state.searchOpen;
        document.getElementById('msg-search-bar').classList.toggle('hidden', !state.searchOpen);
        if (state.searchOpen) document.getElementById('msg-search-input').focus();
        else document.querySelectorAll('.msg-row').forEach((r) => { r.style.display = ''; });
        return;
      }
      case 'pick-attachment': document.getElementById('attachment-input').click(); return;
      case 'open-poll': document.getElementById('poll-overlay').classList.remove('hidden'); return;
      case 'create-poll': {
        const q = document.getElementById('poll-question').value.trim();
        const opts = [1, 2, 3].map((i) => document.getElementById('poll-opt-' + i).value.trim()).filter(Boolean);
        if (!q || opts.length < 2) { alert('Soru ve en az 2 seçenek girin.'); return; }
        closeOverlay('poll-overlay');
        document.getElementById('msg-input').value = JSON.stringify({ __qrsa_type: 'poll', id: 'poll-' + Date.now(), question: q, options: opts });
        return sendMessage();
      }
      case 'vote-poll': {
        ev.stopPropagation();
        const [pollId, optIdxStr] = arg.split('|');
        const optIdx = Number(optIdxStr);
        const votes = (state.pollVotes[pollId] = state.pollVotes[pollId] || {});
        const uid = state.user?.id || 'me';
        Object.values(votes).forEach((s) => s.delete(uid));
        (votes[optIdx] = votes[optIdx] || new Set()).add(uid);
        const card = document.querySelector(`[data-poll-id="${pollId}"]`);
        if (!card) return;
        const total = Object.values(votes).reduce((acc, s) => acc + s.size, 0) || 1;
        card.querySelectorAll('.poll-opt').forEach((btn) => {
          const idx = Number(btn.dataset.optIdx);
          const count = votes[idx] ? votes[idx].size : 0;
          const pct = Math.round((count / total) * 100);
          btn.querySelector('.poll-opt-bar').style.width = pct + '%';
          btn.querySelector('.poll-opt-pct').textContent = `${count} (${pct}%)`;
        });
        return;
      }
      case 'open-msg-actions': {
        const row = document.querySelector(`[data-message-id="${arg}"]`);
        if (!row || row.querySelector('.bubble-deleted')) return;
        state.actionMessageId = arg;
        const mine = row.classList.contains('me');
        document.getElementById('ma-reactions').innerHTML = REACTION_EMOJIS.map((e) => `<button type="button" class="ma-emoji" data-action="react" data-arg="${escapeHtml(arg)}|${e}">${e}</button>`).join('');
        document.getElementById('ma-edit-btn').classList.toggle('hidden', !mine);
        document.getElementById('ma-delete-btn').classList.toggle('hidden', !mine);
        document.getElementById('message-action-overlay').classList.remove('hidden');
        return;
      }
      case 'react': {
        const [msgId, emoji] = arg.split('|');
        closeOverlay('message-action-overlay');
        if (!state.demoMode) {
          await apiFetch('/api/messages', { method: 'POST', body: { action: 'react', message_id: msgId, emoji } });
          await loadMessages(false);
        }
        return;
      }
      case 'msg-reply': return handleReplyAction();
      case 'cancel-reply': return cancelReply();
      case 'msg-pin': {
        const row = document.querySelector(`[data-message-id="${state.actionMessageId}"]`);
        if (row && state.activeRoom) {
          state.pinnedByRoom[state.activeRoom.room_id] = {
            id: state.actionMessageId,
            text: (row.querySelector('.bubble-text')?.textContent || '📎 Ek').slice(0, 120),
          };
          await vaultSet('pinned_by_room', state.pinnedByRoom).catch(() => {});
          renderPinnedBar();
        }
        closeOverlay('message-action-overlay');
        return;
      }
      case 'jump-pinned': {
        const pin = state.activeRoom && state.pinnedByRoom[state.activeRoom.room_id];
        if (pin) document.querySelector(`[data-message-id="${pin.id}"]`)?.scrollIntoView({ behavior: 'smooth', block: 'center' });
        return;
      }
      case 'unpin-msg':
        ev.stopPropagation();
        if (state.activeRoom) {
          delete state.pinnedByRoom[state.activeRoom.room_id];
          await vaultSet('pinned_by_room', state.pinnedByRoom).catch(() => {});
          renderPinnedBar();
        }
        return;
      case 'toggle-view-once':
        state.viewOnceNext = !state.viewOnceNext;
        document.getElementById('view-once-btn')?.classList.toggle('active', state.viewOnceNext);
        return;
      case 'reveal-view-once': {
        ev.stopPropagation();
        const txt = el.dataset.voText || '';
        alert(`① Tek Seferlik Şifreli Mesaj:\n\n${txt}\n\n(Bu mesaj kapatıldığında artık tekrar açılamaz.)`);
        state.viewedOnceIds.add(arg);
        await vaultSet('viewed_once_ids', Array.from(state.viewedOnceIds)).catch(() => {});
        el.textContent = '① Açıldı · Tek seferlik mesaj';
        el.classList.add('opened');
        el.disabled = true;
        return;
      }
      case 'audio-speed': {
        ev.stopPropagation();
        const row = document.querySelector(`[data-message-id="${arg}"]`);
        const audio = row?.querySelector('audio');
        if (!audio) return;
        const speeds = [1, 1.5, 2];
        const next = speeds[(speeds.indexOf(audio.playbackRate) + 1) % speeds.length];
        audio.playbackRate = next;
        el.textContent = `${next}x`;
        return;
      }
      case 'audio-transcript': {
        ev.stopPropagation();
        const box = document.getElementById('tx-' + arg);
        const tx = el.dataset.transcript || '';
        if (box) {
          box.textContent = tx ? `"${tx}"` : 'Bu sesli mesaj kaydedilirken metin dökümü yakalanmadı.';
          box.classList.toggle('hidden');
        }
        return;
      }
      case 'msg-star': {
        const id = state.actionMessageId; closeOverlay('message-action-overlay');
        if (state.starredIds.has(id)) state.starredIds.delete(id); else state.starredIds.add(id);
        await vaultSet('starred_ids', Array.from(state.starredIds));
        await loadMessages(false); return;
      }
      case 'msg-edit': {
        const row = document.querySelector(`[data-message-id="${state.actionMessageId}"]`);
        state.editingMessageId = state.actionMessageId;
        document.getElementById('msg-input').value = row?.querySelector('.bubble-text')?.textContent || '';
        document.getElementById('edit-indicator').classList.remove('hidden');
        closeOverlay('message-action-overlay'); return;
      }
      case 'cancel-edit': return cancelEdit();
      case 'msg-delete': {
        const id = state.actionMessageId; closeOverlay('message-action-overlay');
        if (!confirm('Bu mesajı herkes için silmek istediğine emin misin?')) return;
        if (state.demoMode) {
          const target = (state.demoMessages[state.activeRoom.room_id] || []).find((m) => m.id === id);
          if (target) { target.deleted_at = new Date().toISOString(); await renderMessage(target); }
        } else {
          const r = await apiFetch('/api/messages', { method: 'POST', body: { action: 'delete', message_id: id } });
          if (r.message) await renderMessage(r.message);
        }
        return;
      }
      case 'msg-forward': {
        state.forwardMessageId = state.actionMessageId; closeOverlay('message-action-overlay');
        document.getElementById('forward-room-list').innerHTML = state.rooms.map((r) => `<label class="row-toggle"><span class="rt-title">${escapeHtml(r.other_name || r.room_name)}</span><input type="checkbox" class="forward-target" value="${escapeHtml(r.room_id)}"></label>`).join('');
        document.getElementById('forward-overlay').classList.remove('hidden'); return;
      }
      case 'confirm-forward': {
        const row = document.querySelector(`[data-message-id="${state.forwardMessageId}"]`);
        const content = row?.querySelector('.bubble-text')?.textContent || '';
        const targets = Array.from(document.querySelectorAll('.forward-target:checked')).map((i) => i.value);
        for (const roomId of targets) {
          const wire = await encryptOutgoingText(content, roomId);
          if (!state.demoMode) await apiFetch('/api/messages', { method: 'POST', body: { action: 'send', room_id: roomId, content: wire } });
        }
        closeOverlay('forward-overlay'); return;
      }
      case 'open-lightbox': {
        ev.stopPropagation();
        if (!el.src) return;
        document.getElementById('lightbox-img').src = el.src;
        const dl = document.getElementById('lightbox-download'); dl.href = el.src; dl.download = el.dataset.name || 'media';
        document.getElementById('lightbox-overlay').classList.remove('hidden'); return;
      }
      case 'download-file': ev.preventDefault(); if (el.dataset.href) window.open(el.dataset.href, '_blank'); return;
      case 'scroll-msg': {
        const target = document.querySelector(`[data-message-id="${arg}"]`);
        target?.scrollIntoView({ behavior: 'smooth', block: 'center' }); return;
      }
      case 'run-bb84':
        await refreshQuantumEntropyPool();
        state.qrsa.bb84Session = await simulateBB84Session({ numQubits: 128, evePresent: arg === 'eve', entropyBytes: state.qrsa.quantumEntropy });
        return openQuantumInspector();
      case 'copy-pem':
        await navigator.clipboard?.writeText(state.qrsa.identity.publicBundle.encPem); alert('PEM kopyalandı.'); return;
      case 'publish-pubkey':
        if (state.activeRoom && !state.demoMode) {
          await apiFetch('/api/messages', { method: 'POST', body: { action: 'send', room_id: state.activeRoom.room_id, content: encodeKeyExchangeWire(state.qrsa.identity.publicBundle) } });
          alert('Kuantum RSA açık anahtarınız odaya yayınlandı.');
        }
        return;
      case 'switch-rsa': await initQuantumIdentity(Number(arg), true); return openSettingsDetail('quantum');
      case 'export-rsa': {
        const backup = await exportIdentityBackup(state.qrsa.identity);
        const url = URL.createObjectURL(new Blob([JSON.stringify(backup, null, 2)], { type: 'application/json' }));
        const a = document.createElement('a'); a.href = url; a.download = 'quantro-rsa-key.json'; document.body.appendChild(a); a.click(); a.remove(); URL.revokeObjectURL(url);
        return;
      }
      case 'import-rsa': {
        const f = document.getElementById('rsa-import-file')?.files?.[0]; if (!f) return;
        const parsed = JSON.parse(await f.text());
        state.qrsa.identity = await importIdentityBackup(parsed);
        await vaultSet('rsa_identity_v6', parsed);
        document.getElementById('qrsa-settings-status').textContent = 'Anahtar yüklendi ✓';
        return;
      }
      case 'save-acc-name': {
        const name = document.getElementById('acc-name').value.trim(); if (name.length < 2) return;
        if (state.demoMode) state.user.display_name = name;
        else await apiFetch('/api/rooms', { method: 'POST', body: { action: 'update_profile', display_name: name } });
        document.getElementById('home-user-name').textContent = name; return;
      }
      case 'set-theme': await saveSettings({ theme: arg }); return openSettingsDetail('appearance');
      case 'set-wallpaper': state.wallpaper = arg; applyWallpaper(); await vaultSet('chat_wallpaper', arg); return openSettingsDetail('appearance');
      case 'set-font': await saveSettings({ font_scale: arg }); return openSettingsDetail('accessibility');
      case 'set-lang': await saveSettings({ app_language: arg }); return openSettingsDetail('language');
      case 'flush-outbox': await flushPendingOutboxNow(); return openSettingsDetail('storage');
      case 'copy-invite': await navigator.clipboard?.writeText(window.location.href.split('?')[0]); alert('Link kopyalandı ✓'); return;
      case 'save-contact': {
        const name = document.getElementById('contact-name').value.trim();
        const phone = normalizeTrPhone(document.getElementById('contact-phone').value.trim());
        if (name && phone) { await apiFetch('/api/rooms', { method: 'POST', body: { action: 'contact_save', name, phone } }); openSettingsDetail('contacts'); }
        return;
      }
      case 'create-list': {
        const name = document.getElementById('list-new-name').value.trim();
        if (name) { await apiFetch('/api/rooms', { method: 'POST', body: { action: 'list_create', name } }); openSettingsDetail('lists'); }
        return;
      }
      case 'toggle-voice': {
        if (state.demoMode) { alert('Sesli mesaj canlı oturumda aktiftir.'); return; }
        if (state.mediaRecorder?.state === 'recording') { state.mediaRecorder.stop(); return; }
        try {
          const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
          const chunks = [];
          const rec = new MediaRecorder(stream);
          let capturedTranscript = '';
          let speechRec = null;
          const SpeechApi = window.SpeechRecognition || window.webkitSpeechRecognition;
          if (SpeechApi && state.wpPrefs?.voice_transcripts !== false) {
            try {
              speechRec = new SpeechApi();
              speechRec.lang = state.wpPrefs?.transcript_lang || 'tr-TR';
              speechRec.continuous = true;
              speechRec.interimResults = false;
              speechRec.addEventListener('result', (e) => {
                for (let i = e.resultIndex; i < e.results.length; i++) {
                  if (e.results[i].isFinal) capturedTranscript += (capturedTranscript ? ' ' : '') + e.results[i][0].transcript;
                }
              });
              speechRec.start();
            } catch { speechRec = null; }
          }
          rec.addEventListener('dataavailable', (e) => chunks.push(e.data));
          rec.addEventListener('stop', async () => {
            if (speechRec) { try { speechRec.stop(); } catch { /* noop */ } }
            stream.getTracks().forEach((tr) => tr.stop());
            document.getElementById('mic-btn').classList.remove('recording');
            await uploadAndSendAttachment(
              new File([new Blob(chunks, { type: 'audio/webm' })], `ses-${Date.now()}.webm`, { type: 'audio/webm' }),
              'audio',
              capturedTranscript.trim() || null,
            );
          });
          rec.start(); state.mediaRecorder = rec; document.getElementById('mic-btn').classList.add('recording');
        } catch { alert('Mikrofon erişimi alınamadı.'); }
        return;
      }
      default: break;
    }
  });
}

if (typeof window !== 'undefined') {
  const syncOnline = () => {
    document.getElementById('offline-bar')?.classList.toggle('hidden', navigator.onLine);
    if (navigator.onLine) flushPendingOutboxNow();
  };
  window.addEventListener('online', syncOnline);
  window.addEventListener('offline', syncOnline);
  window.addEventListener('resize', () => {
    if (state.activeRoom && !isMobile()) {
      document.getElementById('sidebar')?.classList.remove('mobile-hidden');
      document.getElementById('chat-pane')?.classList.remove('mobile-hidden');
    }
  });
  if ('serviceWorker' in navigator) {
    window.addEventListener('load', () => { navigator.serviceWorker.register('/sw.js').catch(() => {}); });
  }
  const boot = () => { setupEventDelegation(); tryAutoRestoreSession(); };
  if (document.readyState === 'loading') window.addEventListener('DOMContentLoaded', boot);
  else boot();
}
