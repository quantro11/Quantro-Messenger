import { LANGUAGES, TRANSLATIONS } from './i18n.js';
import {
  QuantumRatchetSession,
  calculateShannonEntropy,
  computeSafetyNumber,
  decodeKeyExchangeWire,
  decryptAttachment,
  decryptMessage,
  encodeKeyExchangeWire,
  encryptAttachment,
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
  vaultDelete,
  vaultGet,
  vaultSet,
} from './storage.js';
import { CALL_STATES, WebRtcCallManager } from './webrtc-call.js';

const SUPABASE_URL = 'https://mzlludkzkddxbbcrjmfu.supabase.co';
const SUPABASE_ANON_KEY = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6Im16bGx1ZGt6a2RkeGJiY3JqbWZ1Iiwicm9sZSI6ImFub24iLCJpYXQiOjE3ODI4MTIxOTIsImV4cCI6MjA5ODM4ODE5Mn0.yVTaHxu08RsLAt9cIRIHM9S8nPORr-WVuQhABL00a6s';

const SESSION_VAULT_KEY = 'saved_session_v5';

const persistentAuthStorage = (() => {
  if (typeof window !== 'undefined' && window.localStorage) {
    return window.localStorage;
  }
  const store = {};
  return {
    getItem: (k) => (k in store ? store[k] : null),
    setItem: (k, v) => { store[k] = v; },
    removeItem: (k) => { delete store[k]; },
  };
})();

const sb = (typeof window !== 'undefined' && window.supabase)
  ? window.supabase.createClient(SUPABASE_URL, SUPABASE_ANON_KEY, {
      auth: { storage: persistentAuthStorage, persistSession: true, autoRefreshToken: true, detectSessionInUrl: false },
    })
  : null;

export async function savePersistedSession(user, { otpCode = null, otpToken = null, refreshOnly = false } = {}) {
  if (!user || !user.identifier || typeof fetch !== 'function') return null;
  try {
    const resp = await fetch('/api/auth', {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        action: refreshOnly ? 'refresh-profile' : 'login',
        uid: user.id || '',
        phone: user.identifier,
        display_name: user.display_name,
        otpCode,
        otpToken,
      }),
    });
    if (!resp.ok) return null;
    const json = await resp.json();
    return json.authenticated ? json.user : null;
  } catch {
    return null;
  }
}

export async function loadPersistedSession() {
  if (typeof fetch !== 'function') return null;
  try {
    const resp = await fetch('/api/auth', { method: 'GET', credentials: 'same-origin', cache: 'no-store' });
    if (!resp.ok) return null;
    const json = await resp.json();
    return json.authenticated ? json.user : null;
  } catch {
    return null;
  }
}

export async function clearPersistedSession() {
  await vaultDelete(SESSION_VAULT_KEY);
  if (typeof fetch !== 'function') return;
  try {
    await fetch('/api/auth', {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ action: 'logout' }),
    });
  } catch { /* ignore offline logout network error */ }
}

async function ensureAuthSession() {
  if (!sb) return false;
  const { data: { session } } = await sb.auth.getSession();
  if (session) return true;
  const { error } = await sb.auth.signInAnonymously();
  if (error) { console.error('anon auth error', error); return false; }
  return true;
}

const TTL_STEPS = [
  { sec: 0, label: 'Kapalı' },
  { sec: 30, label: '30 sn' },
  { sec: 300, label: '5 dk' },
  { sec: 86400, label: '24 sa' },
];

// ---------------- Application State ----------------
let state = createInitialState();
let callManager = null;
let callTimerInterval = null;
let expiryInterval = null;

function createInitialState() {
  return {
    demoMode: false,
    demoPeerIdentity: null,
    demoMessages: {},
    user: null,
    rooms: [],
    activeRoom: null,
    channel: null,
    roomsChannel: null,
    presenceChannel: null,
    onlineIds: new Set(),
    typingTimeout: null,
    heartbeatInterval: null,
    contactLists: [],
    activeListFilter: null,
    signedUrls: {},
    decryptedBlobUrls: {},
    actionMessageId: null,
    forwardMessageId: null,
    quickActionRoomId: null,
    replyingTo: null,
    editingMessageId: null,
    mediaRecorder: null,
    showArchived: false,
    searchOpen: false,
    // v5 features
    otpToken: null,
    otpVerified: false,
    starredIds: new Set(),
    starredFilterOn: false,
    disappearingTtlSec: 0,
    wallpaper: 'default',
    pollVotes: {}, // { [pollId]: { [optIdx]: Set<userId> } }
    // Quantum-RSA cryptographic state
    qrsa: {
      enabled: true,
      modulusLength: 4096,
      identity: null,
      peerBundles: {},
      ratchets: {}, // { [roomId]: QuantumRatchetSession }
      quantumEntropy: null,
      qrngSource: 'initializing',
      shannonEntropy: 0,
      bb84Session: null,
      lastWireSample: null,
      messageMeta: {},
    },
  };
}

// ---------------- i18n ----------------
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

// ---------------- Helpers ----------------
function show(id) {
  ['screen-auth', 'screen-main'].forEach((s) => {
    document.getElementById(s).classList.toggle('hidden', s !== id);
  });
}
function showError(elId, message) {
  const el = document.getElementById(elId);
  if (!el) return;
  el.textContent = message;
  el.className = 'error-box';
}
function clearError(elId) {
  const el = document.getElementById(elId);
  if (el) el.classList.add('hidden');
}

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
  const diffMs = Date.now() - new Date(iso).getTime();
  const mins = Math.floor(diffMs / 60000);
  if (mins < 1) return 'az önce';
  if (mins < 60) return mins + ' dk önce';
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return hrs + ' sa önce';
  return Math.floor(hrs / 24) + ' gün önce';
}

// ---------------- Quantum RSA + PFS + IndexedDB Vault ----------------
async function refreshQuantumEntropyPool() {
  try {
    const resp = await fetch('/api/qrng?length=64', { cache: 'no-store' });
    if (resp.ok) {
      const json = await resp.json();
      if (json && json.hex) {
        const bytes = hexToBytes(json.hex);
        state.qrsa.quantumEntropy = bytes;
        state.qrsa.qrngSource = json.source || 'anu-quantum-mixed';
        state.qrsa.shannonEntropy = json.shannon_entropy_bits_per_byte || calculateShannonEntropy(bytes);
        return;
      }
    }
  } catch { /* fallback below */ }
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
      const saved = await vaultGet('rsa_identity_v5');
      if (saved && saved.publicBundle?.modulusLength === modulusLength) {
        state.qrsa.identity = await importIdentityBackup(saved);
      }
    } catch { /* generate fresh */ }
  }

  if (!state.qrsa.identity || forceRegenerate) {
    state.qrsa.identity = await generateIdentityKeyPair({ modulusLength });
    try {
      const backup = await exportIdentityBackup(state.qrsa.identity);
      await vaultSet('rsa_identity_v5', backup);
    } catch { /* ignore storage quota */ }
  }

  state.qrsa.bb84Session = await simulateBB84Session({
    numQubits: 128,
    evePresent: false,
    entropyBytes: state.qrsa.quantumEntropy,
  });

  // Restore starred IDs and wallpaper from IndexedDB
  try {
    const savedStars = await vaultGet('starred_ids');
    if (Array.isArray(savedStars)) state.starredIds = new Set(savedStars);
    const savedWp = await vaultGet('chat_wallpaper');
    if (savedWp) { state.wallpaper = savedWp; applyWallpaper(); }
  } catch { /* noop */ }

  updateQuantumStatusPill();
}

async function getRoomRatchet(roomId) {
  if (!state.qrsa.ratchets[roomId]) {
    state.qrsa.ratchets[roomId] = await QuantumRatchetSession.create({
      roomId,
      quantumEntropy: state.qrsa.quantumEntropy,
      bb84Salt: state.qrsa.bb84Session?.sessionSalt || null,
    });
  }
  return state.qrsa.ratchets[roomId];
}

function updateQuantumStatusPill() {
  const pill = document.getElementById('room-quantum-pill');
  const banner = document.getElementById('room-quantum-banner');
  if (!pill || !state.qrsa.identity) return;

  const hasPeerRsa = state.activeRoom && state.activeRoom.other_id && state.qrsa.peerBundles[state.activeRoom.other_id];
  const bits = state.qrsa.identity.publicBundle.modulusLength;
  const ratchetStep = state.activeRoom && state.qrsa.ratchets[state.activeRoom.room_id]
    ? state.qrsa.ratchets[state.activeRoom.room_id].step
    : 0;
  const ttlInfo = state.disappearingTtlSec ? ` · ⏱ ${TTL_STEPS.find((x) => x.sec === state.disappearingTtlSec)?.label || ''}` : '';

  if (hasPeerRsa) {
    pill.textContent = `⚛ RSA-${bits}·PFS`;
    pill.className = 'q-pill';
    if (banner) {
      banner.innerHTML = `🔒 <strong>Kuantum RSA-${bits} + Double Ratchet PFS (#${ratchetStep})</strong> aktif${ttlInfo} (Detay)`;
    }
  } else {
    pill.textContent = `⚛ Q-RSA·PFS`;
    pill.className = 'q-pill violet';
    if (banner) {
      banner.innerHTML = `⚛ <strong>Kuantum RSA-${bits} + PFS (#${ratchetStep})</strong> aktif${ttlInfo} · Otomatik anahtar değişimi hazır (Detay)`;
    }
  }
}

function broadcastMyPublicKey() {
  if (!state.channel || !state.qrsa.identity || !state.user) return;
  const compact = decodeKeyExchangeWire(encodeKeyExchangeWire(state.qrsa.identity.publicBundle));
  state.channel.send({
    type: 'broadcast',
    event: 'qrsa_pubkey',
    payload: { user_id: state.user.id, bundle: compact },
  });
}

async function handleIncomingPublicKey(userId, rawBundle) {
  if (!userId || String(userId) === String(state.user?.id) || !rawBundle) return;
  try {
    const imported = await importPeerPublicBundle(rawBundle);
    const alreadyHad = !!state.qrsa.peerBundles[userId];
    state.qrsa.peerBundles[userId] = imported;
    updateQuantumStatusPill();
    if (!alreadyHad) broadcastMyPublicKey();
  } catch (err) {
    console.warn('Invalid peer QRSA public key ignored:', err);
  }
}

async function encryptOutgoingText(plaintext, roomId) {
  if (!state.qrsa.enabled || !state.qrsa.identity) return plaintext;
  const recipientBundles = {};
  if (state.activeRoom && state.activeRoom.other_id && state.qrsa.peerBundles[state.activeRoom.other_id]) {
    recipientBundles[state.activeRoom.other_id] = state.qrsa.peerBundles[state.activeRoom.other_id];
  } else {
    Object.entries(state.qrsa.peerBundles).forEach(([uid, b]) => { recipientBundles[uid] = b; });
  }

  let bodyToEncrypt = plaintext;
  if (state.disappearingTtlSec > 0 && !plaintext.startsWith('{"__qrsa_type"')) {
    bodyToEncrypt = JSON.stringify({
      __qrsa_type: 'timed',
      text: plaintext,
      ttlSec: state.disappearingTtlSec,
      expiresAt: Date.now() + state.disappearingTtlSec * 1000,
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
  if (!m || !m.content) return { encrypted: false, plaintext: '', verified: false, mode: 'plaintext' };
  if (isKeyExchangeWire(m.content)) {
    const bundle = decodeKeyExchangeWire(m.content);
    if (bundle) await handleIncomingPublicKey(m.sender_id, bundle);
    return { encrypted: true, plaintext: '🔑 Kuantum RSA açık anahtar değişimi tamamlandı', verified: true, mode: 'key-exchange' };
  }
  if (!isEncryptedWire(m.content)) {
    return { encrypted: false, plaintext: m.content, verified: false, mode: 'plaintext' };
  }
  try {
    const res = await decryptMessage({
      wire: m.content,
      roomId: m.room_id,
      senderId: m.sender_id,
      myUserId: state.user.id,
      myIdentity: state.qrsa.identity,
      peerBundles: state.qrsa.peerBundles,
    });
    state.qrsa.messageMeta[m.id] = res;
    return res;
  } catch (err) {
    return {
      encrypted: true,
      plaintext: '🔒 Şifreli mesaj (bu cihazın RSA anahtarıyla çözülemedi)',
      verified: false,
      mode: 'locked',
      error: err.message,
    };
  }
}

// ---------------- OTP 2FA & AUTH ----------------
function setStep(n, mode) {
  const step = document.getElementById('step-' + n);
  if (!step) return;
  step.classList.remove('active', 'done', 'error');
  if (mode !== 'pending') step.classList.add(mode);
}
function setLine(pair, done) {
  const el = document.getElementById('line-' + pair);
  if (el) el.classList.toggle('done', !!done);
}
function updateStepper() {
  const nameOk = document.getElementById('auth-name').value.trim().length >= 2;
  const phoneOk = !!normalizeTrPhone(document.getElementById('auth-id').value.trim());
  if (nameOk && phoneOk) { setStep(1, 'done'); setLine('1-2', true); setStep(2, 'pending'); }
  else if (nameOk || phoneOk) { setStep(1, 'active'); setLine('1-2', false); setStep(2, 'pending'); }
  else { setStep(1, 'pending'); setLine('1-2', false); setStep(2, 'pending'); }
}

async function handleRequestOtp() {
  clearError('auth-error');
  const phone = normalizeTrPhone(document.getElementById('auth-id').value.trim());
  if (!phone) { showError('auth-error', 'OTP için geçerli bir telefon numarası gir.'); return; }
  const btn = document.getElementById('otp-req-btn');
  btn.disabled = true; btn.textContent = '...';
  try {
    const resp = await fetch('/api/otp', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ action: 'request', phone }),
    });
    const json = await resp.json();
    if (!resp.ok || !json.ok) throw new Error(json.error || 'OTP üretilemedi');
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

async function handleLogin() {
  clearError('auth-error');
  const name = document.getElementById('auth-name').value.trim();
  const idVal = document.getElementById('auth-id').value.trim();
  const btn = document.getElementById('auth-submit');
  const phone = normalizeTrPhone(idVal);

  if (name.length < 2) { showError('auth-error', 'Lütfen bir görünen ad gir.'); setStep(1, 'error'); return; }
  if (!phone) { showError('auth-error', 'Geçerli bir telefon numarası gir (05xx xxx xx xx).'); setStep(1, 'error'); return; }

  // If user requested OTP, verify it against /api/otp
  if (state.otpToken) {
    const code = document.getElementById('auth-otp').value.trim();
    const vResp = await fetch('/api/otp', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ action: 'verify', phone, code, token: state.otpToken }),
    });
    const vJson = await vResp.json();
    if (!vResp.ok || !vJson.ok) {
      showError('auth-error', 'OTP doğrulama kodu geçersiz veya süresi doldu.');
      return;
    }
    state.otpVerified = true;
  }

  setStep(1, 'done'); setLine('1-2', true); setStep(2, 'active');
  btn.disabled = true; btn.textContent = 'Kuantum RSA-4096 + PFS hazırlanıyor...';
  try {
    await initQuantumIdentity(4096);
    btn.textContent = 'Doğrulanıyor...';
    const ok = await ensureAuthSession();
    if (!ok) throw new Error('Supabase oturumu başlatılamadı (çevrimdışıysan Demo Modunu kullanabilirsin)');

    const { data, error } = await sb.rpc('chat_login', {
      p_display_name: name, p_identifier: phone, p_identifier_type: 'phone',
    });
    if (error) throw error;
    state.demoMode = false;
    state.user = data;
    // Issue server-verified HttpOnly, Secure, SameSite=Strict HMAC session cookie
    await savePersistedSession(data, {
      otpCode: state.otpToken ? document.getElementById('auth-otp')?.value?.trim() : null,
      otpToken: state.otpToken || null,
    });
    await enterMainScreen();
  } catch (err) {
    setStep(2, 'error');
    showError('auth-error', 'Bağlanılamadı: ' + (err.message || 'bilinmeyen hata'));
  } finally {
    btn.disabled = false; btn.textContent = t('continueBtn');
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
      id: myId,
      display_name: nameInput.length >= 2 ? nameInput : 'Quantro Araştırmacı',
      identifier: '+905550000001',
      theme: 'dark', font_scale: 'normal', reduce_motion: false,
      enter_to_send: true, notifications_enabled: true,
      last_seen_visible: true, read_receipts_enabled: true,
      app_language: 'tr', bubble_color: '#3ed6c4',
    };

    state.qrsa.peerBundles[peerId] = await importPeerPublicBundle(peerIdentity.publicBundle);
    const roomId = 'demo-room-qrsa';
    const peerRatchet = await QuantumRatchetSession.create({ roomId, quantumEntropy: state.qrsa.quantumEntropy });

    const welcomeEnc = await encryptMessage({
      plaintext: 'Merhaba! v5.0 ile artık Double Ratchet PFS, E2EE medya şifreleme, WebRTC sesli/görüntülü arama, süreli mesajlar, anketler ve yıldızlı mesajlar aktif. Üstteki 📞 / 📹 / ⏱ / 📊 butonlarını hemen deneyebilirsin!',
      roomId,
      senderId: peerId,
      senderIdentity: peerIdentity,
      recipientBundles: { [myId]: await importPeerPublicBundle(state.qrsa.identity.publicBundle) },
      quantumEntropy: state.qrsa.quantumEntropy,
      qrngSource: state.qrsa.qrngSource,
      bb84Session: state.qrsa.bb84Session,
      ratchetSession: peerRatchet,
    });

    state.qrsa.lastWireSample = welcomeEnc.wire;
    state.demoMessages[roomId] = [{
      id: 'demo-msg-1',
      room_id: roomId,
      sender: 'Dr. Ada (Kuantum Lab)',
      sender_id: peerId,
      content: welcomeEnc.wire,
      created_at: new Date().toISOString(),
    }];

    state.rooms = [{
      room_id: roomId, room_name: 'Dr. Ada (Kuantum Lab)', is_direct: true,
      other_id: peerId, other_name: 'Dr. Ada (Kuantum Lab)', other_phone: '+905550000002',
      last_message: '🔒 Kuantum RSA-4096 · PFS Şifreli', last_at: new Date().toISOString(),
      pinned: true, muted: false, archived: false,
    }];
    state.onlineIds = new Set([peerId]);

    await enterMainScreen();
    openRoom(state.rooms[0]);
  } catch (err) {
    setStep(2, 'error');
    showError('auth-error', 'Demo başlatılamadı: ' + (err.message || 'bilinmeyen hata'));
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = t('demoBtn'); }
  }
}

function initCallManager() {
  callManager = new WebRtcCallManager({
    sendSignal: (payload) => {
      if (state.channel && !state.demoMode) {
        state.channel.send({ type: 'broadcast', event: 'qrsa_call_signal', payload });
      }
    },
    onStateChange: (callState, meta) => {
      const overlay = document.getElementById('call-overlay');
      const statusEl = document.getElementById('call-status-text');
      const peerEl = document.getElementById('call-peer-name');
      const avatarEl = document.getElementById('call-avatar');
      const acceptBtn = document.getElementById('call-accept-btn');
      const muteBtn = document.getElementById('call-mute-btn');
      const camBtn = document.getElementById('call-cam-btn');

      if (callState === CALL_STATES.IDLE) {
        overlay.classList.add('hidden');
        if (callTimerInterval) { clearInterval(callTimerInterval); callTimerInterval = null; }
        return;
      }

      overlay.classList.remove('hidden');
      peerEl.textContent = meta.peerName || 'Quantro Arama';
      avatarEl.textContent = initialOf(meta.peerName);
      acceptBtn.classList.toggle('hidden', callState !== CALL_STATES.RINGING);
      muteBtn.classList.toggle('active', !!meta.micMuted);
      camBtn.classList.toggle('active', !meta.camOff && meta.mode === 'video');

      if (callState === CALL_STATES.CALLING) statusEl.textContent = 'Aranıyor (DTLS-SRTP)...';
      else if (callState === CALL_STATES.RINGING) statusEl.textContent = 'Gelen şifreli arama...';
      else if (callState === CALL_STATES.CONNECTED) {
        if (!callTimerInterval) {
          callTimerInterval = setInterval(() => {
            const secs = Math.floor((Date.now() - (meta.startedAt || Date.now())) / 1000);
            const mm = String(Math.floor(secs / 60)).padStart(2, '0');
            const ss = String(secs % 60).padStart(2, '0');
            statusEl.textContent = `Bağlandı · ${mm}:${ss} · Şifreli`;
          }, 1000);
        }
      }
    },
    onStreamsChange: ({ localStream, remoteStream }) => {
      const localVid = document.getElementById('call-local-video');
      const remoteVid = document.getElementById('call-remote-video');
      const avatar = document.getElementById('call-avatar');
      if (localStream && localStream.getVideoTracks().length) {
        localVid.srcObject = localStream;
        localVid.classList.remove('hidden');
      } else {
        localVid.srcObject = null;
        localVid.classList.add('hidden');
      }
      if (remoteStream && remoteStream.getVideoTracks().length) {
        remoteVid.srcObject = remoteStream;
        remoteVid.classList.remove('hidden');
        avatar.classList.add('hidden');
      } else {
        remoteVid.srcObject = null;
        remoteVid.classList.add('hidden');
        avatar.classList.remove('hidden');
      }
    },
  });
}

async function startVoiceCall() {
  if (!state.activeRoom || !callManager) return;
  const label = state.activeRoom.is_direct ? (state.activeRoom.other_name || state.activeRoom.room_name) : state.activeRoom.room_name;
  await callManager.startCall({ myId: state.user.id, myName: state.user.display_name, peerName: label, mode: 'audio', demoMode: state.demoMode });
}
async function startVideoCall() {
  if (!state.activeRoom || !callManager) return;
  const label = state.activeRoom.is_direct ? (state.activeRoom.other_name || state.activeRoom.room_name) : state.activeRoom.room_name;
  await callManager.startCall({ myId: state.user.id, myName: state.user.display_name, peerName: label, mode: 'video', demoMode: state.demoMode });
}
async function acceptIncomingCall() { if (callManager) await callManager.acceptIncoming({ myId: state.user.id, myName: state.user.display_name }); }
function toggleCallMute() { if (callManager) callManager.toggleMute(); }
function toggleCallCamera() { if (callManager) callManager.toggleCamera(); }
function hangupCall() { if (callManager) callManager.hangup(state.user?.id, state.user?.display_name, true); }

async function enterMainScreen() {
  document.getElementById('home-user-name').textContent = state.user.display_name;
  document.getElementById('me-initial').textContent = initialOf(state.user.display_name);
  initCallManager();

  setStep(2, 'done'); setLine('2-3', true); setStep(3, 'active');
  if (!state.demoMode) await loadRooms();
  else renderRoomList();
  setStep(3, 'done');
  await new Promise((res) => setTimeout(res, 250));
  show('screen-main');
  if (!state.demoMode) {
    subscribeToMyRooms();
    subscribeToPresence();
    startHeartbeat();
    sb.rpc('list_my_contact_lists').then(({ data }) => { state.contactLists = data || []; renderListFilterRow(); });
  }
  applyUserPreferences();
  applyWallpaper();
  applyLanguage();
  updateQuantumStatusPill();
  startDisappearingWatcher();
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
  if (!state.demoMode && sb) {
    if (state.channel) sb.removeChannel(state.channel);
    if (state.roomsChannel) sb.removeChannel(state.roomsChannel);
    if (state.presenceChannel) sb.removeChannel(state.presenceChannel);
    sb.auth.signOut();
  }
  await clearPersistedSession();
  if (state.heartbeatInterval) clearInterval(state.heartbeatInterval);
  if (expiryInterval) clearInterval(expiryInterval);
  state = createInitialState();
  document.body.classList.remove('theme-light', 'font-large', 'font-xlarge', 'force-reduce-motion');
  document.getElementById('auth-name').value = '';
  document.getElementById('auth-id').value = '';
  document.getElementById('otp-box').classList.add('hidden');
  document.getElementById('list-filter-row').innerHTML = '';
  closeSettings();
  [1, 2, 3].forEach((n) => setStep(n, 'pending'));
  setLine('1-2', false); setLine('2-3', false);
  show('screen-auth');
}

function startHeartbeat() {
  if (state.demoMode || !sb) return;
  if (state.heartbeatInterval) clearInterval(state.heartbeatInterval);
  sb.rpc('touch_presence');
  state.heartbeatInterval = setInterval(() => sb.rpc('touch_presence'), 20000);
}

// ---------------- ROOM LIST ----------------
async function loadRooms() {
  if (state.demoMode) { renderRoomList(); return; }
  const { data, error } = await sb.rpc('list_my_rooms');
  if (error) { console.error(error); return; }
  state.rooms = data || [];
  renderRoomList();
}

function renderRoomList() {
  const box = document.getElementById('room-list');
  let rooms = state.rooms;
  if (state.activeListFilter) {
    const list = (state.contactLists || []).find((l) => l.id === state.activeListFilter);
    const allowed = new Set(list ? list.room_ids : []);
    rooms = rooms.filter((r) => allowed.has(r.room_id));
  }
  const archivedCount = state.rooms.filter((r) => r.archived).length;
  rooms = rooms.filter((r) => (state.showArchived ? r.archived : !r.archived));

  const filterBanner = archivedCount ? `<div class="room-item" style="color:var(--muted); font-size:12.5px;" tabindex="0" role="button" onclick="toggleShowArchived()">
      <div class="room-avatar" style="background:var(--panel-2);">📦</div>
      <div class="room-info"><div class="rname">${state.showArchived ? 'Sohbetlere dön' : 'Arşivlenmiş sohbetler'}</div>
      ${state.showArchived ? '' : `<div class="rpreview">${archivedCount} sohbet</div>`}</div>
    </div>` : '';

  if (!rooms.length) {
    box.innerHTML = filterBanner + `<div class="empty-sidebar"><p>${t('emptySidebar')}</p></div>`;
    return;
  }

  const ATT_LABEL = { image: '🔒 Şifreli Fotoğraf', video: '🔒 Şifreli Video', audio: '🔒 Sesli mesaj', file: '🔒 Şifreli Dosya' };
  box.innerHTML = filterBanner + rooms.map((r) => {
    const label = r.is_direct ? (r.other_name || r.room_name) : r.room_name;
    let previewText = 'Henüz mesaj yok';
    if (r.last_attachment_type) previewText = ATT_LABEL[r.last_attachment_type] || '🔒 Şifreli Ek';
    else if (r.last_message) {
      previewText = isEncryptedWire(r.last_message)
        ? '🔒 Kuantum RSA · PFS Şifreli'
        : isKeyExchangeWire(r.last_message)
          ? '🔑 Kuantum RSA Anahtar Değişimi'
          : escapeHtml(r.last_message);
    }
    const time = r.last_at ? new Date(r.last_at).toLocaleTimeString('tr-TR', { hour: '2-digit', minute: '2-digit' }) : '';
    const active = state.activeRoom && state.activeRoom.room_id === r.room_id ? 'active' : '';
    const online = r.is_direct && r.other_id && r.other_id !== state.user.id && state.onlineIds.has(r.other_id);
    return `<div class="room-item ${active}" tabindex="0" role="button" aria-label="${escapeHtml(label)} sohbetini aç" onclick="selectRoom('${r.room_id}')">
      <div class="room-avatar" style="position:relative;">${initialOf(label)}${online ? '<span class="online-dot"></span>' : ''}</div>
      <div class="room-info">
        <div class="rname">${escapeHtml(label)}</div>
        <div class="rpreview">${previewText}</div>
      </div>
      <div style="display:flex; flex-direction:column; align-items:flex-end; gap:4px;">
        <div class="room-time">${time}</div>
        <button type="button" class="icon-btn" style="width:24px;height:24px;" onclick="event.stopPropagation(); openRoomQuickActions('${r.room_id}')">⋮</button>
      </div>
    </div>`;
  }).join('');
}

function toggleShowArchived() { state.showArchived = !state.showArchived; renderRoomList(); }
function openRoomQuickActions(roomId) {
  const r = state.rooms.find((x) => x.room_id === roomId);
  if (!r) return;
  state.quickActionRoomId = roomId;
  document.getElementById('qa-pin-label').textContent = r.pinned ? 'Sabitlemeyi kaldır' : 'Sohbeti sabitle';
  document.getElementById('qa-mute-label').textContent = r.muted ? 'Sesi aç' : 'Sessize al';
  document.getElementById('qa-archive-label').textContent = r.archived ? 'Arşivden çıkar' : 'Arşivle';
  document.getElementById('room-quick-actions-overlay').classList.remove('hidden');
}
function closeRoomQuickActions() { document.getElementById('room-quick-actions-overlay').classList.add('hidden'); }
async function handleQuickPin() {
  const r = state.rooms.find((x) => x.room_id === state.quickActionRoomId);
  if (state.demoMode) r.pinned = !r.pinned; else await sb.rpc('set_room_state', { p_room_id: state.quickActionRoomId, p_pinned: !r.pinned });
  closeRoomQuickActions(); await loadRooms();
}
async function handleQuickMute() {
  const r = state.rooms.find((x) => x.room_id === state.quickActionRoomId);
  if (state.demoMode) r.muted = !r.muted; else await sb.rpc('set_room_state', { p_room_id: state.quickActionRoomId, p_muted: !r.muted });
  closeRoomQuickActions(); await loadRooms();
}
async function handleQuickArchive() {
  const r = state.rooms.find((x) => x.room_id === state.quickActionRoomId);
  if (state.demoMode) r.archived = !r.archived; else await sb.rpc('set_room_state', { p_room_id: state.quickActionRoomId, p_archived: !r.archived });
  closeRoomQuickActions(); await loadRooms();
}

function subscribeToMyRooms() {
  if (state.demoMode || !sb) return;
  if (state.roomsChannel) sb.removeChannel(state.roomsChannel);
  state.roomsChannel = sb.channel('my-rooms-' + state.user.id)
    .on('postgres_changes', { event: 'INSERT', schema: 'public', table: 'chat_messages' }, () => loadRooms())
    .on('postgres_changes', { event: 'INSERT', schema: 'public', table: 'room_members', filter: 'user_id=eq.' + state.user.id }, () => loadRooms())
    .subscribe();
}

function subscribeToPresence() {
  if (state.demoMode || !sb) return;
  if (state.presenceChannel) sb.removeChannel(state.presenceChannel);
  state.presenceChannel = sb.channel('presence:online', { config: { presence: { key: state.user.id } } });
  state.presenceChannel
    .on('presence', { event: 'sync' }, () => {
      state.onlineIds = new Set(Object.keys(state.presenceChannel.presenceState()));
      renderRoomList(); updateRoomHeaderPresence();
    })
    .subscribe(async (status) => {
      if (status === 'SUBSCRIBED') await state.presenceChannel.track({ user_id: state.user.id, online_at: new Date().toISOString() });
    });
}

function updateRoomHeaderPresence() {
  if (!state.activeRoom || !state.activeRoom.is_direct) return;
  const sub = document.getElementById('room-sub-label');
  const otherId = state.activeRoom.other_id;
  if (otherId === state.user.id) { sub.textContent = 'kişisel şifreli notların'; return; }
  if (otherId && state.onlineIds.has(otherId)) sub.textContent = state.demoMode ? 'çevrimiçi · Kuantum RSA v5 Demo' : 'çevrimiçi';
  else {
    const r = state.rooms.find((x) => x.room_id === state.activeRoom.room_id);
    sub.textContent = r && r.other_last_seen ? ('son görülme: ' + timeAgo(r.other_last_seen)) : 'çevrimdışı';
  }
}

function selectRoom(roomId) {
  const r = state.rooms.find((x) => x.room_id === roomId);
  if (r) openRoom(r);
}

// ---------------- DISAPPEARING MESSAGES, POLLS, STARRED, LIGHTBOX ----------------
function cycleDisappearingTimer() {
  const idx = TTL_STEPS.findIndex((x) => x.sec === state.disappearingTtlSec);
  const next = TTL_STEPS[(idx + 1) % TTL_STEPS.length];
  state.disappearingTtlSec = next.sec;
  const btn = document.getElementById('ttl-btn');
  if (btn) btn.style.borderColor = next.sec > 0 ? 'var(--amber)' : '';
  updateQuantumStatusPill();
}

function toggleStarredFilter() {
  state.starredFilterOn = !state.starredFilterOn;
  const btn = document.getElementById('star-filter-btn');
  if (btn) btn.style.borderColor = state.starredFilterOn ? 'var(--amber)' : '';
  document.querySelectorAll('.msg-row').forEach((row) => {
    const id = row.dataset.messageId;
    row.style.display = (!state.starredFilterOn || state.starredIds.has(id)) ? '' : 'none';
  });
}

async function handleStarAction() {
  const id = state.actionMessageId;
  closeMessageActions();
  if (!id) return;
  if (state.starredIds.has(id)) state.starredIds.delete(id);
  else state.starredIds.add(id);
  await vaultSet('starred_ids', Array.from(state.starredIds));
  const row = document.querySelector(`[data-message-id="${id}"]`);
  if (row) {
    const timeEl = row.querySelector('.msg-time');
    const existing = timeEl?.querySelector('.star-mark');
    if (state.starredIds.has(id) && !existing && timeEl) {
      timeEl.insertAdjacentHTML('afterbegin', '<span class="star-mark">★</span>');
    } else if (!state.starredIds.has(id) && existing) {
      existing.remove();
    }
  }
}

function openPollSheet() {
  document.getElementById('poll-question').value = '';
  document.getElementById('poll-opt-1').value = '';
  document.getElementById('poll-opt-2').value = '';
  document.getElementById('poll-opt-3').value = '';
  document.getElementById('poll-overlay').classList.remove('hidden');
}
function closePollSheet() { document.getElementById('poll-overlay').classList.add('hidden'); }

async function handleCreatePoll() {
  const q = document.getElementById('poll-question').value.trim();
  const opts = [
    document.getElementById('poll-opt-1').value.trim(),
    document.getElementById('poll-opt-2').value.trim(),
    document.getElementById('poll-opt-3').value.trim(),
  ].filter(Boolean);
  if (!q || opts.length < 2) { alert('Bir soru ve en az 2 seçenek girin.'); return; }
  closePollSheet();
  const pollPayload = JSON.stringify({
    __qrsa_type: 'poll',
    id: `poll-${Date.now()}`,
    question: q,
    options: opts,
  });
  document.getElementById('msg-input').value = pollPayload;
  await sendMessage();
}

function votePoll(pollId, optIdx) {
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
}

function openLightbox(src, name = 'quantro-media') {
  const ov = document.getElementById('lightbox-overlay');
  document.getElementById('lightbox-img').src = src;
  const dl = document.getElementById('lightbox-download');
  dl.href = src; dl.download = name;
  ov.classList.remove('hidden');
}
function closeLightbox() { document.getElementById('lightbox-overlay').classList.add('hidden'); }

function applyWallpaper() {
  const box = document.getElementById('messages');
  if (!box) return;
  box.classList.remove('wp-grid', 'wp-nebula', 'wp-matte');
  if (state.wallpaper === 'grid') box.classList.add('wp-grid');
  else if (state.wallpaper === 'nebula') box.classList.add('wp-nebula');
  else if (state.wallpaper === 'matte') box.classList.add('wp-matte');
}
async function setWallpaper(wp) {
  state.wallpaper = wp;
  applyWallpaper();
  await vaultSet('chat_wallpaper', wp);
  renderAppearanceSettings();
}

// ---------------- QUANTUM SECURITY INSPECTOR ----------------
async function openQuantumInspector() {
  const overlay = document.getElementById('quantum-inspector-overlay');
  const body = document.getElementById('quantum-inspector-body');
  if (!overlay || !body || !state.qrsa.identity) return;

  const myFp = state.qrsa.identity.publicBundle.fingerprint;
  const peerBundle = state.activeRoom?.other_id ? state.qrsa.peerBundles[state.activeRoom.other_id] : null;
  const safetyNum = await computeSafetyNumber(myFp, peerBundle ? peerBundle.fingerprint : null);
  const bb84 = state.qrsa.bb84Session;
  const blocks = safetyNum.split(' ');
  const ratchet = state.activeRoom ? state.qrsa.ratchets[state.activeRoom.room_id] : null;
  const outboxCount = (await listOfflineMessages()).length;

  body.innerHTML = `
    <div class="q-card">
      <div class="q-card-title">
        <span>Şifreleme Mimarisi (QRSA1 v5)</span>
        <span class="q-pill">${peerBundle ? 'RSA-OAEP + PFS' : 'Q-ROOM + PFS'}</span>
      </div>
      <div class="q-stat-grid">
        <div class="q-stat"><div class="q-stat-label">Asimetrik & PFS</div><div class="q-stat-val">RSA-${state.qrsa.identity.publicBundle.modulusLength} · #${ratchet ? ratchet.step : 0}</div></div>
        <div class="q-stat"><div class="q-stat-label">Simetrik & Medya</div><div class="q-stat-val">AES-256-GCM E2EE</div></div>
        <div class="q-stat"><div class="q-stat-label">Kuantum Entropi</div><div class="q-stat-val">${escapeHtml(state.qrsa.qrngSource)}</div></div>
        <div class="q-stat"><div class="q-stat-label">Kuyruk / 2FA OTP</div><div class="q-stat-val">${outboxCount} bekleyen · ${state.otpVerified ? 'OTP ✓' : 'Hızlı'}</div></div>
      </div>
    </div>

    <div class="q-card">
      <div class="q-card-title">
        <span>BB84 Kuantum Anahtar Dağıtımı (QKD)</span>
        <span class="q-pill ${bb84?.eveDetected ? 'warn' : ''}">${bb84?.eveDetected ? '⚠ Dinleyici (Eve) Tespit Edildi!' : '✓ Kanal Güvenli'}</span>
      </div>
      <div class="q-stat-grid">
        <div class="q-stat"><div class="q-stat-label">Kübit / Elek</div><div class="q-stat-val">${bb84?.numQubits || 128} / ${bb84?.siftedLength || 0}</div></div>
        <div class="q-stat"><div class="q-stat-label">QBER (Hata Oranı)</div><div class="q-stat-val">${((bb84?.qber || 0) * 100).toFixed(2)}%</div></div>
      </div>
      <div style="display:flex; gap:8px; margin-top:10px;">
        <button type="button" class="btn btn-primary" style="margin-top:0; padding:10px;" onclick="runFreshBB84(false)">Yeni BB84 Oturumu</button>
        <button type="button" class="btn btn-secondary" style="margin-top:0; padding:10px;" onclick="runFreshBB84(true)">Eve Saldırı Testi</button>
      </div>
    </div>

    <div class="q-card">
      <div class="q-card-title"><span>Güvenlik Numarası (${peerBundle ? 'Eşleşmiş Doğrulama' : 'Kendi Kimliğin'})</span></div>
      <div class="safety-grid">${blocks.map((b) => `<span>${b}</span>`).join('')}</div>
      <p class="hint" style="margin-top:8px;">Parmak izi: <span class="mono">${myFp.slice(0, 32)}...</span></p>
    </div>

    <div class="q-card">
      <div class="q-card-title"><span>RSA Açık Anahtarın (PEM)</span><button type="button" class="q-pill" onclick="copyMyPublicKeyPem()">Kopyala</button></div>
      <textarea class="pem-box" readonly>${escapeHtml(state.qrsa.identity.publicBundle.encPem)}</textarea>
      ${!state.demoMode && state.activeRoom ? `<button type="button" class="btn btn-secondary" style="margin-top:8px; padding:10px;" onclick="publishPublicKeyToRoom()">Odaya RSA Anahtarımı Yayınla</button>` : ''}
    </div>

    ${state.qrsa.lastWireSample ? `<div class="q-card"><div class="q-card-title"><span>Son Şifreli Zarf (QRSA1 Wire)</span></div><textarea class="pem-box" readonly style="min-height:68px;">${escapeHtml(state.qrsa.lastWireSample)}</textarea></div>` : ''}
  `;
  overlay.classList.remove('hidden');
}

function closeQuantumInspector() { document.getElementById('quantum-inspector-overlay').classList.add('hidden'); }
async function runFreshBB84(evePresent) {
  await refreshQuantumEntropyPool();
  state.qrsa.bb84Session = await simulateBB84Session({ numQubits: 128, evePresent: !!evePresent, entropyBytes: state.qrsa.quantumEntropy });
  await openQuantumInspector();
}
async function copyMyPublicKeyPem() {
  if (!state.qrsa.identity) return;
  try { await navigator.clipboard.writeText(state.qrsa.identity.publicBundle.encPem); alert('RSA açık anahtarınız (PEM) kopyalandı.'); } catch { alert('Kopyalanamadı.'); }
}
async function publishPublicKeyToRoom() {
  if (!state.activeRoom || !state.qrsa.identity) return;
  broadcastMyPublicKey();
  if (!state.demoMode && sb) {
    await sb.from('chat_messages').insert({
      room_id: state.activeRoom.room_id, sender: state.user.display_name, sender_id: state.user.id,
      content: encodeKeyExchangeWire(state.qrsa.identity.publicBundle),
    });
  }
  alert('Kuantum RSA açık anahtarınız sohbet odasına yayınlandı.');
}

// ---------------- NEW CHAT / PROFILE / GROUP ----------------
function openNewChatSheet() { clearError('nc-error'); document.getElementById('new-chat-overlay').classList.remove('hidden'); }
function closeNewChatSheet() { document.getElementById('new-chat-overlay').classList.add('hidden'); }
function openProfileSheet() {
  clearError('profile-error');
  document.getElementById('profile-name').value = state.user.display_name;
  document.getElementById('profile-phone').textContent = state.user.identifier;
  document.getElementById('profile-overlay').classList.remove('hidden');
}
function closeProfileSheet() { document.getElementById('profile-overlay').classList.add('hidden'); }
async function handleSaveProfile() {
  clearError('profile-error');
  const name = document.getElementById('profile-name').value.trim();
  if (name.length < 2) { showError('profile-error', 'Ad en az 2 karakter olmalı.'); return; }
  if (state.demoMode) state.user.display_name = name;
  else {
    const { data, error } = await sb.rpc('update_my_profile', { p_display_name: name });
    if (error) { showError('profile-error', error.message); return; }
    state.user.display_name = data.display_name;
  }
  document.getElementById('home-user-name').textContent = state.user.display_name;
  document.getElementById('me-initial').textContent = initialOf(state.user.display_name);
  closeProfileSheet(); await loadRooms();
}

async function openGroupSheet() {
  if (!state.activeRoom || state.activeRoom.is_direct || state.demoMode) return;
  clearError('group-error');
  document.getElementById('group-name-input').value = state.activeRoom.room_name || '';
  document.getElementById('group-overlay').classList.remove('hidden');
  await renderGroupMembers();
}
function closeGroupSheet() { document.getElementById('group-overlay').classList.add('hidden'); }
async function renderGroupMembers() {
  const box = document.getElementById('group-members-list');
  const { data } = await sb.rpc('list_room_members', { p_room_id: state.activeRoom.room_id });
  box.innerHTML = (data || []).map((m) => `
    <div class="plain-list-item">
      <div class="room-avatar" style="width:30px;height:30px;font-size:12px;">${initialOf(m.display_name)}</div>
      <div class="pli-label">${escapeHtml(m.display_name)}${m.is_me ? ' (sen)' : ''}</div>
      ${!m.is_me ? `<button class="icon-btn" style="width:28px;height:28px;" onclick="handleRemoveMember('${m.user_id}')">✕</button>` : ''}
    </div>
  `).join('');
}
async function handleRenameGroup() {
  const name = document.getElementById('group-name-input').value.trim();
  if (name.length < 2) return;
  await sb.rpc('rename_room', { p_room_id: state.activeRoom.room_id, p_name: name });
  document.getElementById('room-name-label').textContent = name; await loadRooms();
}
async function handleAddMember() {
  const phone = normalizeTrPhone(document.getElementById('group-add-phone').value.trim());
  if (!phone) return;
  await sb.rpc('add_room_member', { p_room_id: state.activeRoom.room_id, p_phone: phone });
  document.getElementById('group-add-phone').value = ''; await renderGroupMembers();
}
async function handleRemoveMember(uid) { await sb.rpc('remove_room_member', { p_room_id: state.activeRoom.room_id, p_user_id: uid }); await renderGroupMembers(); }
async function handleLeaveGroup() { await sb.rpc('remove_room_member', { p_room_id: state.activeRoom.room_id, p_user_id: state.user.id }); closeGroupSheet(); closeActiveRoom(); await loadRooms(); }

// ---------------- SETTINGS ----------------
const SETTINGS_MENU = [
  { id: 'quantum', key: 'menuQuantum', icon: '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/>' },
  { id: 'account', key: 'menuAccount', icon: '<circle cx="12" cy="8" r="4"/><path d="M4 21v-1a8 8 0 0 1 16 0v1"/>' },
  { id: 'privacy', key: 'menuPrivacy', icon: '<rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/>' },
  { id: 'contacts', key: 'menuContacts', icon: '<path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/>' },
  { id: 'lists', key: 'menuLists', icon: '<path d="M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01"/>' },
  { id: 'chat', key: 'menuChat', icon: '<path d="M21 11.5a8.38 8.38 0 0 1-8.5 8.5A8.5 8.5 0 1 1 21 11.5z"/>' },
  { id: 'appearance', key: 'menuAppearance', icon: '<circle cx="12" cy="12" r="5"/>' },
  { id: 'bulk', key: 'menuBulk', icon: '<path d="M22 2 11 13M22 2l-7 20-4-9-9-4 20-7z"/>' },
  { id: 'notifications', key: 'menuNotifications', icon: '<path d="M18 8a6 6 0 0 0-12 0c0 7-3 9-3 9h18s-3-2-3-9"/>' },
  { id: 'storage', key: 'menuStorage', icon: '<ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M3 5v14a9 3 0 0 0 18 0V5"/>' },
  { id: 'accessibility', key: 'menuAccessibility', icon: '<circle cx="12" cy="4" r="1.6"/><path d="M5 9h14M12 9v6"/>' },
  { id: 'language', key: 'menuLanguage', icon: '<circle cx="12" cy="12" r="10"/><path d="M2 12h20"/>' },
  { id: 'help', key: 'menuHelp', icon: '<circle cx="12" cy="12" r="10"/><path d="M12 17h.01"/>' },
  { id: 'invite', key: 'menuInvite', icon: '<circle cx="9" cy="7" r="4"/><path d="M19 8v6M22 11h-6"/>' },
];

function openSettings() {
  document.getElementById('settings-menu').innerHTML = SETTINGS_MENU.map((item, i) => `
    <div class="settings-item" tabindex="0" role="button" style="animation-delay:${i * 15}ms;" onclick="openSettingsDetail('${item.id}')">
      <div class="si-icon"><svg class="icon" viewBox="0 0 24 24">${item.icon}</svg></div>
      <div class="si-label">${t(item.key)}</div>
      <svg class="icon si-chev" viewBox="0 0 24 24"><path d="M9 18l6-6-6-6"/></svg>
    </div>
  `).join('');
  document.getElementById('settings-list-view').classList.remove('hidden');
  document.getElementById('settings-detail-view').classList.add('hidden');
  document.getElementById('settings-overlay').classList.remove('hidden');
}
function closeSettings() { document.getElementById('settings-overlay').classList.add('hidden'); setActiveBottomTab('chats'); }
function setActiveBottomTab(tab) { ['chats', 'contacts', 'settings'].forEach((k) => document.getElementById('bn-' + k)?.classList.toggle('active', k === tab)); }
function setBottomTab(tab) {
  setActiveBottomTab(tab);
  if (tab === 'chats') document.getElementById('settings-overlay').classList.add('hidden');
  else if (tab === 'contacts') { openSettings(); openSettingsDetail('contacts'); }
  else openSettings();
}
function backToSettingsList() {
  document.getElementById('settings-list-view').classList.remove('hidden');
  document.getElementById('settings-detail-view').classList.add('hidden');
}
function openSettingsDetail(id) {
  const item = SETTINGS_MENU.find((m) => m.id === id);
  document.getElementById('settings-detail-title').textContent = t(item.key);
  document.getElementById('settings-list-view').classList.add('hidden');
  document.getElementById('settings-detail-view').classList.remove('hidden');
  const map = {
    quantum: renderQuantumSettings, account: renderAccountSettings, privacy: renderPrivacySettings,
    contacts: renderContactsSettings, lists: renderListsSettings, chat: renderChatSettings,
    appearance: renderAppearanceSettings, bulk: renderBulkSettings, notifications: renderNotificationSettings,
    storage: renderStorageSettings, accessibility: renderAccessibilitySettings, language: renderLanguageSettings,
    help: renderHelpSettings, invite: renderInviteSettings,
  };
  map[id]();
}

function renderQuantumSettings() {
  const id = state.qrsa.identity;
  document.getElementById('settings-detail-content').innerHTML = `
    <h3>Kuantum RSA-OAEP + Double Ratchet PFS</h3>
    <div class="row-toggle">
      <div class="rt-text"><div class="rt-title">Kuantum RSA E2EE Aktif</div><div class="rt-sub">Her mesaj + medya eki AES-256-GCM + RSA-OAEP + PFS ile şifrelenir.</div></div>
      <label class="switch"><input type="checkbox" ${state.qrsa.enabled ? 'checked' : ''} onchange="state.qrsa.enabled=this.checked"><span class="slider"></span></label>
    </div>
    <h3>RSA Anahtar Boyutu (IndexedDB Kalıcı Kasa)</h3>
    <div class="choice-row">
      <button class="${state.qrsa.modulusLength === 4096 ? 'active' : ''}" onclick="switchRsaModulus(4096)">4096-bit (Maksimum)</button>
      <button class="${state.qrsa.modulusLength === 2048 ? 'active' : ''}" onclick="switchRsaModulus(2048)">2048-bit (Hızlı)</button>
    </div>
    <p class="hint mono" style="word-break:break-all;">Parmak İzi: ${id ? id.publicBundle.fingerprint : '-'}</p>
    <button class="btn btn-primary" onclick="handleExportRsaBackup()">RSA Anahtar Yedeğini İndir (.json)</button>
    <label class="field-label" for="rsa-import-file">RSA Anahtar Yedeğini Geri Yükle</label>
    <input type="file" id="rsa-import-file" accept="application/json" style="margin-bottom:8px;">
    <button class="btn btn-secondary" onclick="handleImportRsaBackup()">Anahtarı İçe Aktar</button>
    <div id="qrsa-settings-status" class="hint"></div>
  `;
}

async function switchRsaModulus(bits) {
  const status = document.getElementById('qrsa-settings-status');
  if (status) status.textContent = `RSA-${bits} anahtar çifti üretiliyor...`;
  await initQuantumIdentity(bits, true);
  renderQuantumSettings();
}
async function handleExportRsaBackup() {
  if (!state.qrsa.identity) return;
  const backup = await exportIdentityBackup(state.qrsa.identity);
  const blob = new Blob([JSON.stringify(backup, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a'); a.href = url; a.download = `quantro-rsa-key-${new Date().toISOString().slice(0, 10)}.json`;
  document.body.appendChild(a); a.click(); a.remove(); URL.revokeObjectURL(url);
}
async function handleImportRsaBackup() {
  const file = document.getElementById('rsa-import-file')?.files?.[0];
  const status = document.getElementById('qrsa-settings-status');
  if (!file) return;
  try {
    const parsed = JSON.parse(await file.text());
    state.qrsa.identity = await importIdentityBackup(parsed);
    await vaultSet('rsa_identity_v5', parsed);
    updateQuantumStatusPill();
    if (status) status.textContent = 'RSA kimlik anahtarı IndexedDB kasasına kaydedildi ✓';
  } catch (err) {
    if (status) status.textContent = 'Hata: ' + err.message;
  }
}

async function saveSettings(patch) {
  if (state.demoMode) { Object.assign(state.user, patch); applyUserPreferences(); applyLanguage(); return; }
  const params = {
    p_last_seen_visible: patch.last_seen_visible ?? null, p_read_receipts_enabled: patch.read_receipts_enabled ?? null,
    p_theme: patch.theme ?? null, p_font_scale: patch.font_scale ?? null, p_reduce_motion: patch.reduce_motion ?? null,
    p_enter_to_send: patch.enter_to_send ?? null, p_notifications_enabled: patch.notifications_enabled ?? null,
    p_app_language: patch.app_language ?? null, p_bubble_color: patch.bubble_color ?? null,
  };
  const { data } = await sb.rpc('update_my_settings', params);
  if (data) {
    Object.assign(state.user, data);
    await savePersistedSession(state.user);
  }
  applyUserPreferences(); applyLanguage();
}
function applyUserPreferences() {
  if (!state.user) return;
  document.body.classList.toggle('theme-light', state.user.theme === 'light');
  document.body.classList.remove('font-large', 'font-xlarge');
  if (state.user.font_scale === 'large') document.body.classList.add('font-large');
  if (state.user.font_scale === 'xlarge') document.body.classList.add('font-xlarge');
  document.body.classList.toggle('force-reduce-motion', !!state.user.reduce_motion);
  if (state.user.bubble_color) document.documentElement.style.setProperty('--my-bubble', state.user.bubble_color);
}

function renderAccountSettings() {
  document.getElementById('settings-detail-content').innerHTML = `
    <h3>Profil</h3>
    <label class="field-label" for="acc-name">Görünen ad</label>
    <input type="text" id="acc-name" maxlength="32" value="${escapeHtml(state.user.display_name)}">
    <button class="btn btn-primary" onclick="saveAccountName()">Kaydet</button>
    <h3>Oturum</h3>
    <button class="btn btn-secondary" onclick="logout()">Çıkış Yap</button>
  `;
}
async function saveAccountName() {
  const name = document.getElementById('acc-name').value.trim();
  if (name.length < 2) return;
  if (state.demoMode) state.user.display_name = name;
  else {
    const { data } = await sb.rpc('update_my_profile', { p_display_name: name });
    if (data) { state.user.display_name = data.display_name; await savePersistedSession(state.user, { refreshOnly: true }); }
  }
  document.getElementById('home-user-name').textContent = state.user.display_name;
  document.getElementById('me-initial').textContent = initialOf(state.user.display_name);
}
function confirmDeleteAccount() { if (confirm('Hesabını silmek istediğine emin misin?')) sb.rpc('delete_my_account').then(() => logout()); }

function renderPrivacySettings() {
  document.getElementById('settings-detail-content').innerHTML = `
    <h3>Görünürlük</h3>
    <div class="row-toggle"><div class="rt-text"><div class="rt-title">Son görülmemi göster</div></div>
      <label class="switch"><input type="checkbox" ${state.user.last_seen_visible ? 'checked' : ''} onchange="saveSettings({last_seen_visible: this.checked})"><span class="slider"></span></label></div>
    <div class="row-toggle"><div class="rt-text"><div class="rt-title">Okundu bilgisini paylaş</div></div>
      <label class="switch"><input type="checkbox" ${state.user.read_receipts_enabled ? 'checked' : ''} onchange="saveSettings({read_receipts_enabled: this.checked})"><span class="slider"></span></label></div>
  `;
}

async function renderContactsSettings() {
  const box = document.getElementById('settings-detail-content');
  if (state.demoMode) { box.innerHTML = '<p class="hint">Rehber yönetimi canlı oturumda kullanılabilir.</p>'; return; }
  box.innerHTML = `<h3>Yeni kişi kaydet</h3><input type="text" id="contact-name" placeholder="İsim"><input type="tel" id="contact-phone" placeholder="5xx..." style="margin-top:8px;"><button class="btn btn-primary" onclick="handleSaveContact()">Kaydet</button><div id="contacts-list" style="margin-top:12px;"></div>`;
  const { data } = await sb.rpc('list_my_contacts');
  document.getElementById('contacts-list').innerHTML = (data || []).map((c) => `<div class="plain-list-item"><span class="pli-label">${escapeHtml(c.saved_name)} (${escapeHtml(c.phone)})</span></div>`).join('');
}
async function handleSaveContact() {
  const name = document.getElementById('contact-name').value.trim();
  const phone = normalizeTrPhone(document.getElementById('contact-phone').value.trim());
  if (!name || !phone) return;
  await sb.rpc('save_contact', { p_phone: phone, p_name: name });
  renderContactsSettings();
}
async function handleDeleteContact(phone) { await sb.rpc('delete_contact', { p_phone: phone }); renderContactsSettings(); }
async function handleChatFromContact(phone) {
  closeSettings();
  const { data } = await sb.rpc('find_or_create_direct_room', { p_other_phone: phone });
  const row = Array.isArray(data) ? data[0] : data;
  await loadRooms(); const r = state.rooms.find((x) => x.room_id === row.room_id); if (r) openRoom(r);
}

async function renderListsSettings() {
  const box = document.getElementById('settings-detail-content');
  if (state.demoMode) { box.innerHTML = '<p class="hint">Listeler canlı oturumda kullanılabilir.</p>'; return; }
  box.innerHTML = `<h3>Yeni liste</h3><div style="display:flex; gap:8px;"><input type="text" id="list-new-name" placeholder="Aile, İş"><button class="icon-btn" onclick="handleCreateList()">+</button></div><div id="lists-container"></div>`;
  const { data } = await sb.rpc('list_my_contact_lists');
  state.contactLists = data || [];
  document.getElementById('lists-container').innerHTML = state.contactLists.map((l) => `<div class="plain-list-item"><span class="pli-label">${escapeHtml(l.name)}</span></div>`).join('');
  renderListFilterRow();
}
async function handleCreateList() {
  const name = document.getElementById('list-new-name').value.trim();
  if (!name) return;
  await sb.rpc('create_contact_list', { p_name: name });
  renderListsSettings();
}
async function handleDeleteList(id) { await sb.rpc('delete_contact_list', { p_list_id: id }); renderListsSettings(); }
function renderListFilterRow() {
  const row = document.getElementById('list-filter-row');
  if (!state.contactLists?.length) { row.innerHTML = ''; return; }
  row.innerHTML = [`<div class="filter-chip ${!state.activeListFilter ? 'active' : ''}" onclick="setListFilter(null)">Tümü</div>`]
    .concat(state.contactLists.map((l) => `<div class="filter-chip ${state.activeListFilter === l.id ? 'active' : ''}" onclick="setListFilter('${l.id}')">${escapeHtml(l.name)}</div>`)).join('');
}
function setListFilter(id) { state.activeListFilter = id; renderListFilterRow(); renderRoomList(); }

function renderChatSettings() {
  const swatches = ['#3ed6c4', '#8b7ff0', '#f0716b', '#f5b942', '#4f9eff', '#34d399', '#ec4899', '#e7ecf5'];
  document.getElementById('settings-detail-content').innerHTML = `
    <h3>Mesaj gönderme</h3>
    <div class="row-toggle"><div class="rt-text"><div class="rt-title">Enter tuşu ile gönder</div></div>
      <label class="switch"><input type="checkbox" ${state.user.enter_to_send ? 'checked' : ''} onchange="saveSettings({enter_to_send: this.checked})"><span class="slider"></span></label></div>
    <h3>Mesaj balonu rengim</h3>
    <div style="display:flex; gap:10px; flex-wrap:wrap; margin-bottom:12px;">
      ${swatches.map((c) => `<div onclick="saveSettings({bubble_color:'${c}'}); renderChatSettings();" style="width:34px; height:34px; border-radius:50%; background:${c}; cursor:pointer; border:2px solid ${state.user.bubble_color === c ? 'var(--text)' : 'transparent'};"></div>`).join('')}
    </div>
  `;
}

function renderAppearanceSettings() {
  document.getElementById('settings-detail-content').innerHTML = `
    <h3>Tema</h3>
    <div class="choice-row">
      <button class="${state.user.theme !== 'light' ? 'active' : ''}" onclick="saveSettings({theme:'dark'}); renderAppearanceSettings();">Koyu</button>
      <button class="${state.user.theme === 'light' ? 'active' : ''}" onclick="saveSettings({theme:'light'}); renderAppearanceSettings();">Açık</button>
    </div>
    <h3>Sohbet Duvar Kağıdı</h3>
    <div class="choice-row">
      <button class="${state.wallpaper === 'default' ? 'active' : ''}" onclick="setWallpaper('default')">Varsayılan</button>
      <button class="${state.wallpaper === 'grid' ? 'active' : ''}" onclick="setWallpaper('grid')">Kuantum Izgara</button>
      <button class="${state.wallpaper === 'nebula' ? 'active' : ''}" onclick="setWallpaper('nebula')">Nebula</button>
      <button class="${state.wallpaper === 'matte' ? 'active' : ''}" onclick="setWallpaper('matte')">Mat</button>
    </div>
  `;
}

async function renderBulkSettings() {
  document.getElementById('settings-detail-content').innerHTML = '<p class="hint">Toplu Kuantum RSA şifreli mesajlaşma canlı oturumda aktiftir.</p>';
}
async function handleBulkSend() {}

async function renderNotificationSettings() {
  const perm = typeof Notification !== 'undefined' ? Notification.permission : 'unsupported';
  let pushStatus = 'Kontrol ediliyor...';
  try {
    const r = await fetch('/api/push');
    const j = await r.json();
    pushStatus = j.webPushConfigured ? 'VAPID Web Push Aktif ✓' : 'Tarayıcı Bildirimleri Hazır (VAPID env opsiyonel)';
  } catch { pushStatus = 'Çevrimdışı'; }

  document.getElementById('settings-detail-content').innerHTML = `
    <h3>Uygulama içi bildirimler</h3>
    <div class="row-toggle"><div class="rt-text"><div class="rt-title">Yeni mesaj bildirimleri</div></div>
      <label class="switch"><input type="checkbox" ${state.user.notifications_enabled ? 'checked' : ''} onchange="saveSettings({notifications_enabled: this.checked})"><span class="slider"></span></label></div>
    <h3>Web Push & Tarayıcı Bildirimleri</h3>
    <p class="hint">İzin: ${perm} · Sunucu: ${escapeHtml(pushStatus)}</p>
    ${perm !== 'granted' && perm !== 'unsupported' ? '<button class="btn btn-primary" onclick="requestNotifPermission()">Bildirimlere & Web Push\'a İzin Ver</button>' : ''}
  `;
}
function requestNotifPermission() {
  if (typeof Notification !== 'undefined') Notification.requestPermission().then(() => renderNotificationSettings());
}

async function renderStorageSettings() {
  const queued = await listOfflineMessages();
  document.getElementById('settings-detail-content').innerHTML = `
    <h3>Çevrimdışı Mesaj Kuyruğu (IndexedDB)</h3>
    <p class="hint">Bekleyen mesaj sayısı: <b>${queued.length}</b></p>
    <button class="btn btn-secondary" onclick="flushPendingOutboxNow()">Bekleyenleri Şimdi Gönder</button>
    <h3>Yedekleme</h3>
    <button class="btn btn-primary" onclick="handleBackupChats()">Sohbetlerimi Yedekle (.json)</button>
    <div id="backup-status" class="hint"></div>
  `;
}
async function handleBackupChats() {
  const backup = { exported_at: new Date().toISOString(), user: state.user.identifier, protocol: 'QRSA1-v5', rooms: [] };
  for (const r of state.rooms) {
    const msgs = state.demoMode ? (state.demoMessages[r.room_id] || []) : ((await sb.from('chat_messages').select('*').eq('room_id', r.room_id)).data || []);
    backup.rooms.push({ room_id: r.room_id, room_name: r.other_name || r.room_name, messages: msgs });
  }
  const blob = new Blob([JSON.stringify(backup, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a'); a.href = url; a.download = `quantro-yedek-${new Date().toISOString().slice(0, 10)}.json`;
  document.body.appendChild(a); a.click(); a.remove(); URL.revokeObjectURL(url);
}

function renderAccessibilitySettings() {
  document.getElementById('settings-detail-content').innerHTML = `
    <h3>Yazı boyutu</h3>
    <div class="choice-row">
      <button class="${state.user.font_scale === 'normal' ? 'active' : ''}" onclick="saveSettings({font_scale:'normal'}); renderAccessibilitySettings();">Normal</button>
      <button class="${state.user.font_scale === 'large' ? 'active' : ''}" onclick="saveSettings({font_scale:'large'}); renderAccessibilitySettings();">Büyük</button>
      <button class="${state.user.font_scale === 'xlarge' ? 'active' : ''}" onclick="saveSettings({font_scale:'xlarge'}); renderAccessibilitySettings();">Çok Büyük</button>
    </div>
    <div class="row-toggle"><div class="rt-text"><div class="rt-title">Animasyonları azalt</div></div>
      <label class="switch"><input type="checkbox" ${state.user.reduce_motion ? 'checked' : ''} onchange="saveSettings({reduce_motion: this.checked})"><span class="slider"></span></label></div>
  `;
}

function renderLanguageSettings() {
  const current = state.user.app_language || 'tr';
  document.getElementById('settings-detail-content').innerHTML = `<h3>${t('menuLanguage')}</h3>` + LANGUAGES.map((l) => `
    <div class="row-toggle" style="cursor:pointer; ${l.code === current ? 'border-color:var(--cyan);' : ''}" onclick="selectLanguage('${l.code}')">
      <div class="rt-text"><span class="rt-title">${l.flag} ${l.label}</span></div>
    </div>
  `).join('');
}
async function selectLanguage(code) { await saveSettings({ app_language: code }); openSettings(); openSettingsDetail('language'); }
function renderHelpSettings() {
  document.getElementById('settings-detail-content').innerHTML = `
    <h3>Quantro Messenger v5.0</h3>
    <p class="hint">Double Ratchet PFS + RSA-OAEP-4096 + AES-256-GCM E2EE Medya + WebRTC Şifreli Sesli/Görüntülü Arama + IndexedDB Çevrimdışı Kuyruk + OTP 2FA.</p>
  `;
}
function renderInviteSettings() {
  const link = window.location.href.split('?')[0];
  document.getElementById('settings-detail-content').innerHTML = `
    <h3>Davet et</h3>
    <button class="btn btn-primary" onclick="handleInviteShare()">Davet Linkini Paylaş</button>
    <p class="hint mono" style="word-break:break-all;">${escapeHtml(link)}</p>
  `;
}
async function handleInviteShare() {
  const link = window.location.href.split('?')[0];
  if (navigator.clipboard) await navigator.clipboard.writeText(link);
  alert('Davet linki kopyalandı ✓');
}

// ---------------- NEW CHAT ----------------
function setNewChatMode(mode) {
  document.getElementById('nc-tab-direct').classList.toggle('active', mode === 'direct');
  document.getElementById('nc-tab-group').classList.toggle('active', mode === 'group');
  document.getElementById('nc-pane-direct').classList.toggle('hidden', mode !== 'direct');
  document.getElementById('nc-pane-group').classList.toggle('hidden', mode !== 'group');
}
async function handleOpenSelfChat() {
  closeNewChatSheet();
  if (state.demoMode) {
    const id = 'demo-self';
    if (!state.rooms.find((r) => r.room_id === id)) {
      state.rooms.push({ room_id: id, room_name: 'Kişisel Şifreli Notlarım', is_direct: true, other_id: state.user.id, other_name: 'Kişisel Şifreli Notlarım', last_at: new Date().toISOString() });
      state.demoMessages[id] = [];
    }
    renderRoomList(); openRoom(state.rooms.find((r) => r.room_id === id));
    return;
  }
  const { data } = await sb.rpc('find_or_create_direct_room', { p_other_phone: state.user.identifier });
  const row = Array.isArray(data) ? data[0] : data;
  await loadRooms(); const r = state.rooms.find((x) => x.room_id === row.room_id); if (r) openRoom(r);
}
async function handleStartDirect() {
  clearError('nc-error');
  if (state.demoMode) { showError('nc-error', 'Demo modunda mevcut sohbeti veya Notlarım\'ı kullanabilirsin.'); return; }
  const phone = normalizeTrPhone(document.getElementById('nc-phone').value.trim());
  if (!phone) { showError('nc-error', 'Geçerli bir telefon numarası gir.'); return; }
  const { data, error } = await sb.rpc('find_or_create_direct_room', { p_other_phone: phone });
  if (error) { showError('nc-error', error.message); return; }
  const row = Array.isArray(data) ? data[0] : data;
  closeNewChatSheet(); await loadRooms();
  const r = state.rooms.find((x) => x.room_id === row.room_id); if (r) openRoom(r);
}
async function handleStartGroup() {
  clearError('nc-error');
  if (state.demoMode) { showError('nc-error', 'Grup oluşturma canlı oturumda kullanılabilir.'); return; }
  const name = document.getElementById('nc-group-name').value.trim();
  const phones = document.getElementById('nc-group-phones').value.split(',').map((p) => normalizeTrPhone(p.trim())).filter(Boolean);
  if (name.length < 2 || !phones.length) { showError('nc-error', 'Grup adı ve geçerli numaralar girin.'); return; }
  const { data, error } = await sb.rpc('create_group_room', { p_name: name, p_phones: phones });
  if (error) { showError('nc-error', error.message); return; }
  const row = Array.isArray(data) ? data[0] : data;
  closeNewChatSheet(); await loadRooms();
  const r = state.rooms.find((x) => x.room_id === row.room_id); if (r) openRoom(r);
}

// ---------------- ACTIVE ROOM & MESSAGES ----------------
function isMobile() { return window.innerWidth < 860; }

async function openRoom(room) {
  state.activeRoom = room;
  state.starredFilterOn = false;
  renderRoomList();
  const label = room.is_direct ? (room.other_name || room.room_name) : room.room_name;
  document.getElementById('room-name-label').textContent = label;
  document.getElementById('room-group-badge').classList.toggle('hidden', room.is_direct);
  updateRoomHeaderPresence();
  updateQuantumStatusPill();

  document.getElementById('chat-empty').classList.add('hidden');
  document.getElementById('chat-active').classList.remove('hidden');
  document.getElementById('chat-active').style.display = 'flex';
  if (isMobile()) {
    document.getElementById('sidebar').classList.add('mobile-hidden');
    document.getElementById('chat-pane').classList.remove('mobile-hidden');
  }
  document.getElementById('messages').innerHTML = '';
  applyWallpaper();
  cancelReply(); cancelEdit();
  await loadMessages();
  if (!state.demoMode) { subscribeToRoom(); await sb.rpc('mark_read', { p_room_id: room.room_id }); }
}

function closeActiveRoom() {
  if (!state.demoMode && state.channel && sb) { sb.removeChannel(state.channel); state.channel = null; }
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

async function loadMessages() {
  const box = document.getElementById('messages');
  box.innerHTML = '';
  let data = [];
  if (state.demoMode) data = state.demoMessages[state.activeRoom.room_id] || [];
  else {
    const res = await sb.from('chat_messages').select('*').eq('room_id', state.activeRoom.room_id).order('created_at', { ascending: true }).limit(200);
    if (res.error) return;
    data = res.data || [];
  }
  if (!data.length) {
    box.innerHTML = '<div style="margin:auto; text-align:center; color:var(--muted); padding:30px;"><p style="font-size:13.5px;">Henüz mesaj yok. İlk Kuantum RSA · PFS mesajını gönder.</p></div>';
  } else {
    if (!state.demoMode) {
      const paths = data.filter((m) => m.attachment_url).map((m) => m.attachment_url);
      if (paths.length) await preloadSignedUrls(paths);
    }
    for (const m of data) await renderMessage(m);
    box.scrollTop = box.scrollHeight;
  }
  if (!state.demoMode) { await sb.rpc('mark_delivered', { p_room_id: state.activeRoom.room_id }); refreshMessageTicks(); await refreshReactions(); }
}

async function preloadSignedUrls(paths) {
  const unique = [...new Set(paths)];
  const { data } = await sb.storage.from('chat-attachments').createSignedUrls(unique, 3600);
  (data || []).forEach((d) => { if (d.signedUrl) state.signedUrls[d.path] = d.signedUrl; });
}
async function getSignedUrl(path) {
  if (state.signedUrls[path]) return state.signedUrls[path];
  const { data } = await sb.storage.from('chat-attachments').createSignedUrl(path, 3600);
  if (data?.signedUrl) state.signedUrls[path] = data.signedUrl;
  return state.signedUrls[path];
}

const TICK_SVG = {
  sent: '<svg class="icon tick" viewBox="0 0 24 24" style="width:14px;height:14px;"><path d="M20 6 9 17l-5-5"/></svg>',
  delivered: '<svg class="icon tick" viewBox="0 0 24 24" style="width:16px;height:14px;"><path d="M18 6 7 17l-5-5M22 6 11 17l-2.5-2.5"/></svg>',
  read: '<svg class="icon tick tick-read" viewBox="0 0 24 24" style="width:16px;height:14px;"><path d="M18 6 7 17l-5-5M22 6 11 17l-2.5-2.5"/></svg>',
};
const REACTION_EMOJIS = ['👍', '❤️', '😂', '😮', '😢', '🙏'];

function attachmentHtml(m, encDescriptor = null) {
  if (!m.attachment_url) return '';
  const dataAttr = encDescriptor ? `data-e2ee-att="1"` : '';
  if (m.attachment_type === 'image') return `<img src="" data-src-path="${m.attachment_url}" ${dataAttr} class="msg-image" alt="Fotoğraf" loading="lazy" onclick="event.stopPropagation(); if(this.src) openLightbox(this.src, '${escapeHtml(m.attachment_name || 'photo.png')}')">`;
  if (m.attachment_type === 'video') return `<video data-src-path="${m.attachment_url}" ${dataAttr} class="msg-video" controls preload="metadata"></video>`;
  if (m.attachment_type === 'audio') return `<audio data-src-path="${m.attachment_url}" ${dataAttr} class="msg-audio" controls></audio>`;
  const sizeKb = m.attachment_size ? Math.round(m.attachment_size / 1024) + ' KB' : '';
  return `<a href="#" class="msg-file" data-src-path="${m.attachment_url}" ${dataAttr} onclick="return handleFileDownload(event,this)">
    <span><b>${encDescriptor ? '🔒 ' : ''}${escapeHtml(m.attachment_name || 'Dosya')}</b><br>${sizeKb}</span>
  </a>`;
}

async function hydrateAttachments(scope, m, encDescriptor = null) {
  const els = scope.querySelectorAll('[data-src-path]');
  for (const el of els) {
    const path = el.dataset.srcPath;
    let finalUrl = state.decryptedBlobUrls[path];
    if (!finalUrl) {
      const signed = await getSignedUrl(path);
      if (!signed) continue;
      if (encDescriptor) {
        try {
          const resp = await fetch(signed);
          const cipherBytes = new Uint8Array(await resp.arrayBuffer());
          const dec = await decryptAttachment({ encryptedBytes: cipherBytes, descriptor: encDescriptor, roomId: m.room_id, senderId: m.sender_id });
          finalUrl = URL.createObjectURL(new Blob([dec.bytes], { type: dec.mimeType }));
          state.decryptedBlobUrls[path] = finalUrl;
        } catch { continue; }
      } else {
        finalUrl = signed;
      }
    }
    if (el.tagName === 'A') el.dataset.href = finalUrl;
    else el.src = finalUrl;
  }
}
function handleFileDownload(ev, el) { ev.preventDefault(); if (el.dataset.href) window.open(el.dataset.href, '_blank'); return false; }

function bindSwipeToReply(row, msgId) {
  let startX = 0;
  row.addEventListener('touchstart', (e) => { startX = e.touches[0].clientX; }, { passive: true });
  row.addEventListener('touchend', (e) => {
    const dx = e.changedTouches[0].clientX - startX;
    if (dx > 60) { state.actionMessageId = msgId; handleReplyAction(); }
  }, { passive: true });
}

async function renderMessage(m) {
  const box = document.getElementById('messages');
  if (box.children.length === 1 && !box.children[0].dataset.messageId) box.innerHTML = '';

  const mine = m.sender_id === state.user.id;
  let row = box.querySelector(`[data-message-id="${m.id}"]`);
  if (!row) {
    row = document.createElement('div');
    row.dataset.messageId = m.id || '';
    box.appendChild(row);
    bindSwipeToReply(row, m.id);
  }
  row.className = 'msg-row ' + (mine ? 'me' : 'them');
  const time = new Date(m.created_at).toLocaleTimeString('tr-TR', { hour: '2-digit', minute: '2-digit' });

  if (m.deleted_at) {
    row.innerHTML = '<div class="bubble bubble-deleted">Bu mesaj silindi</div>';
    return;
  }

  const dec = await decryptIncomingMessage(m);
  let structured = null;
  if (dec.plaintext && dec.plaintext.startsWith('{"__qrsa_type"')) {
    try { structured = JSON.parse(dec.plaintext); } catch { structured = null; }
  }

  // Handle disappearing (timed) messages
  if (structured?.__qrsa_type === 'timed') {
    row.dataset.expiresAt = String(structured.expiresAt);
    if (Date.now() >= structured.expiresAt) {
      row.innerHTML = '<div class="bubble bubble-deleted">⏱ Süreli mesajın süresi doldu ve silindi</div>';
      return;
    }
  }

  const encAttachmentDesc = structured?.__qrsa_type === 'attachment' ? structured : null;
  let bodyHtml = '';
  if (structured?.__qrsa_type === 'poll') {
    bodyHtml = `<div class="poll-card" data-poll-id="${escapeHtml(structured.id)}" onclick="event.stopPropagation()">
      <div class="poll-q">📊 ${escapeHtml(structured.question)}</div>
      ${structured.options.map((opt, idx) => `<button type="button" class="poll-opt" data-opt-idx="${idx}" onclick="votePoll('${escapeHtml(structured.id)}', ${idx})">
        <div class="poll-opt-bar" style="width:0%"></div>
        <span>${escapeHtml(opt)}</span>
        <span class="poll-opt-pct mono" style="font-size:11px; opacity:.8;">0 (0%)</span>
      </button>`).join('')}
    </div>`;
  } else if (structured?.__qrsa_type === 'timed') {
    bodyHtml = `<div class="bubble-text">${escapeHtml(structured.text)}</div><div style="margin-top:4px;"><span class="ttl-tag">⏱ Süreli (${structured.ttlSec}s)</span></div>`;
  } else if (!encAttachmentDesc && dec.plaintext) {
    bodyHtml = `<div class="bubble-text">${escapeHtml(dec.plaintext)}</div>`;
  }

  const pfsLabel = dec.ratchetIndex !== null && dec.ratchetIndex !== undefined ? `·PFS#${dec.ratchetIndex}` : '';
  const cryptoBadge = dec.encrypted
    ? `<span class="msg-crypto-tag" title="${escapeHtml(dec.alg || 'QRSA1')}">⚛ ${dec.mode === 'rsa' ? 'RSA' : 'Q-RSA'}${pfsLabel}${dec.verified === true ? ' ✓' : ''}</span>`
    : '<span class="msg-crypto-tag plain">şifresiz</span>';

  const starHtml = state.starredIds.has(m.id) ? '<span class="star-mark">★</span>' : '';
  const pendingHtml = m._pending ? '<span class="ttl-tag">⏳ Kuyrukta</span>' : '';

  const replyBlock = m.reply_to_id ? `<div class="reply-quote" onclick="scrollToMessage('${m.reply_to_id}')">
      <div class="rq-sender">${escapeHtml(m.reply_to_sender || '')}</div>
      <div class="rq-text">${escapeHtml((m.reply_to_content || '').slice(0, 80))}</div>
    </div>` : '';

  row.innerHTML = `
    ${mine || state.activeRoom.is_direct ? '' : `<div class="msg-sender">${escapeHtml(m.sender)}</div>`}
    <div class="bubble" onclick="openMessageActions('${m.id}')">
      ${replyBlock}
      ${attachmentHtml(m, encAttachmentDesc)}
      ${bodyHtml}
    </div>
    <div class="reactions-row" id="reactions-${m.id}"></div>
    <div class="msg-time">${starHtml}${pendingHtml}${cryptoBadge}${m.edited_at ? '<span class="edited-tag">düzenlendi</span>' : ''}${time}${mine ? `<span class="msg-tick" data-tick-for="${m.id || ''}">${state.demoMode ? TICK_SVG.read : TICK_SVG.sent}</span>` : ''}</div>
  `;
  hydrateAttachments(row, m, encAttachmentDesc);
  box.scrollTop = box.scrollHeight;
}

function scrollToMessage(id) {
  const el = document.querySelector(`[data-message-id="${id}"]`);
  if (el) { el.scrollIntoView({ behavior: 'smooth', block: 'center' }); el.style.outline = '2px solid var(--cyan)'; setTimeout(() => { el.style.outline = ''; }, 900); }
}

function toggleMessageSearch() {
  state.searchOpen = !state.searchOpen;
  document.getElementById('msg-search-bar').classList.toggle('hidden', !state.searchOpen);
  if (state.searchOpen) { document.getElementById('msg-search-input').value = ''; document.getElementById('msg-search-input').focus(); }
  else clearSearchHighlights();
}
function clearSearchHighlights() {
  document.querySelectorAll('.bubble-text mark.search-hit').forEach((m) => { m.outerHTML = m.textContent; });
  document.querySelectorAll('.msg-row').forEach((r) => { r.style.display = ''; });
}
function handleMessageSearch() {
  const q = document.getElementById('msg-search-input').value.trim().toLowerCase();
  clearSearchHighlights();
  if (!q) return;
  document.querySelectorAll('.msg-row').forEach((row) => {
    const textEl = row.querySelector('.bubble-text');
    const text = textEl ? textEl.textContent : '';
    if (text.toLowerCase().includes(q)) {
      row.style.display = '';
      if (textEl) {
        const re = new RegExp('(' + q.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + ')', 'ig');
        textEl.innerHTML = escapeHtml(text).replace(re, '<mark class="search-hit">$1</mark>');
      }
    } else row.style.display = 'none';
  });
}

async function refreshMessageTicks() {
  if (state.demoMode || !state.activeRoom) return;
  const { data } = await sb.rpc('get_message_status', { p_room_id: state.activeRoom.room_id });
  (data || []).forEach((row) => {
    const el = document.querySelector(`[data-tick-for="${row.message_id}"]`);
    if (el) el.innerHTML = TICK_SVG[row.status] || TICK_SVG.sent;
  });
}
async function refreshReactions() {
  if (state.demoMode || !state.activeRoom) return;
  const { data } = await sb.rpc('get_room_reactions', { p_room_id: state.activeRoom.room_id });
  const byMessage = {};
  (data || []).forEach((r) => { (byMessage[r.message_id] = byMessage[r.message_id] || []).push(r); });
  document.querySelectorAll('.reactions-row').forEach((el) => { el.innerHTML = ''; });
  Object.entries(byMessage).forEach(([msgId, reactions]) => {
    const el = document.getElementById('reactions-' + msgId);
    if (el) el.innerHTML = reactions.map((r) => `<span class="reaction-pill ${r.reacted_by_me ? 'mine' : ''}" onclick="handleReact('${msgId}','${r.emoji}')">${r.emoji} ${r.count}</span>`).join('');
  });
}
async function handleReact(messageId, emoji) {
  if (!state.demoMode) { await sb.rpc('toggle_reaction', { p_message_id: messageId, p_emoji: emoji }); await refreshReactions(); }
  closeMessageActions();
}

function openMessageActions(messageId) {
  const row = document.querySelector(`[data-message-id="${messageId}"]`);
  if (!row || row.querySelector('.bubble-deleted')) return;
  const mine = row.classList.contains('me');
  state.actionMessageId = messageId;
  document.getElementById('ma-reactions').innerHTML = REACTION_EMOJIS.map((e) => `<button class="ma-emoji" onclick="handleReact('${messageId}','${e}')">${e}</button>`).join('');
  document.getElementById('ma-edit-btn').classList.toggle('hidden', !mine);
  document.getElementById('ma-delete-btn').classList.toggle('hidden', !mine);
  document.getElementById('message-action-overlay').classList.remove('hidden');
}
function closeMessageActions() { document.getElementById('message-action-overlay').classList.add('hidden'); }
function handleReplyAction() {
  const messageId = state.actionMessageId;
  const row = document.querySelector(`[data-message-id="${messageId}"]`);
  if (!row) return;
  state.replyingTo = {
    id: messageId,
    sender: row.classList.contains('me') ? state.user.display_name : (state.activeRoom.other_name || state.activeRoom.room_name),
    content: row.querySelector('.bubble-text')?.textContent || '📎 Ek',
  };
  document.getElementById('reply-sender').textContent = state.replyingTo.sender;
  document.getElementById('reply-text').textContent = state.replyingTo.content.slice(0, 100);
  document.getElementById('reply-preview-bar').classList.remove('hidden');
  closeMessageActions(); document.getElementById('msg-input').focus();
}
function cancelReply() { state.replyingTo = null; document.getElementById('reply-preview-bar').classList.add('hidden'); }
function handleForwardAction() { const id = state.actionMessageId; closeMessageActions(); openForwardSheet(id); }
function openForwardSheet(id) {
  state.forwardMessageId = id;
  document.getElementById('forward-room-list').innerHTML = state.rooms.map((r) => `
    <label class="row-toggle"><div class="rt-text"><div class="rt-title">${escapeHtml(r.other_name || r.room_name)}</div></div>
      <input type="checkbox" class="forward-target" value="${r.room_id}" style="width:18px;height:18px; accent-color:var(--cyan);"></label>
  `).join('');
  document.getElementById('forward-overlay').classList.remove('hidden');
}
function closeForwardSheet() { document.getElementById('forward-overlay').classList.add('hidden'); }
async function handleConfirmForward() {
  const row = document.querySelector(`[data-message-id="${state.forwardMessageId}"]`);
  const content = row?.querySelector('.bubble-text')?.textContent || '';
  const targets = Array.from(document.querySelectorAll('.forward-target:checked')).map((el) => el.value);
  for (const roomId of targets) {
    const wire = await encryptOutgoingText(content, roomId);
    if (!state.demoMode) await sb.from('chat_messages').insert({ room_id: roomId, sender: state.user.display_name, sender_id: state.user.id, content: wire });
  }
  closeForwardSheet(); await loadRooms();
}
function handleEditAction() {
  const id = state.actionMessageId;
  const row = document.querySelector(`[data-message-id="${id}"]`);
  state.editingMessageId = id;
  document.getElementById('msg-input').value = row?.querySelector('.bubble-text')?.textContent || '';
  document.getElementById('edit-indicator').classList.remove('hidden');
  closeMessageActions();
}
function cancelEdit() { state.editingMessageId = null; document.getElementById('edit-indicator').classList.add('hidden'); document.getElementById('msg-input').value = ''; }
async function handleDeleteAction() {
  const id = state.actionMessageId;
  closeMessageActions();
  if (!confirm('Bu mesajı herkes için silmek istediğine emin misin?')) return;
  if (state.demoMode) {
    const target = (state.demoMessages[state.activeRoom.room_id] || []).find((m) => m.id === id);
    if (target) { target.deleted_at = new Date().toISOString(); await renderMessage(target); }
    return;
  }
  await sb.rpc('delete_message', { p_message_id: id });
  const { data } = await sb.from('chat_messages').select('*').eq('id', id).single();
  if (data) await renderMessage(data);
}

function subscribeToRoom() {
  if (state.demoMode || !sb) return;
  if (state.channel) { sb.removeChannel(state.channel); state.channel = null; }
  state.channel = sb.channel('room-' + state.activeRoom.room_id)
    .on('postgres_changes', { event: 'INSERT', schema: 'public', table: 'chat_messages', filter: 'room_id=eq.' + state.activeRoom.room_id }, async (payload) => {
      if (payload.new.sender_id === state.user.id) return;
      if (payload.new.attachment_url) await preloadSignedUrls([payload.new.attachment_url]);
      await renderMessage(payload.new);
      await sb.rpc('mark_delivered', { p_room_id: state.activeRoom.room_id });
      await sb.rpc('mark_read', { p_room_id: state.activeRoom.room_id });
    })
    .on('postgres_changes', { event: 'UPDATE', schema: 'public', table: 'chat_messages', filter: 'room_id=eq.' + state.activeRoom.room_id }, (p) => renderMessage(p.new))
    .on('postgres_changes', { event: '*', schema: 'public', table: 'message_reads', filter: 'room_id=eq.' + state.activeRoom.room_id }, () => refreshMessageTicks())
    .on('postgres_changes', { event: '*', schema: 'public', table: 'message_reactions', filter: 'room_id=eq.' + state.activeRoom.room_id }, () => refreshReactions())
    .on('broadcast', { event: 'qrsa_pubkey' }, ({ payload }) => handleIncomingPublicKey(payload.user_id, payload.bundle))
    .on('broadcast', { event: 'qrsa_call_signal' }, ({ payload }) => { if (callManager) callManager.handleSignal(payload, { myId: state.user.id, myName: state.user.display_name }); })
    .on('broadcast', { event: 'typing' }, ({ payload }) => {
      if (payload.user_id === state.user.id) return;
      const ind = document.getElementById('typing-indicator');
      ind.textContent = (state.activeRoom.is_direct ? (state.activeRoom.other_name || 'Karşı taraf') : payload.name) + ' yazıyor...';
      ind.classList.toggle('hidden', !payload.typing);
    })
    .subscribe((status) => { if (status === 'SUBSCRIBED') broadcastMyPublicKey(); });
}

function broadcastTyping(isTyping) {
  if (!state.channel || state.demoMode) return;
  state.channel.send({ type: 'broadcast', event: 'typing', payload: { user_id: state.user.id, name: state.user.display_name, typing: isTyping } });
}
function handleTypingInput() {
  broadcastTyping(true); clearTimeout(state.typingTimeout);
  state.typingTimeout = setTimeout(() => broadcastTyping(false), 2500);
}

async function flushPendingOutboxNow() {
  if (state.demoMode || !sb) return;
  const res = await flushOfflineOutbox(async (item) => {
    const { error } = await sb.from('chat_messages').insert(item.payload);
    if (error) throw error;
  });
  if (res.sent > 0 && state.activeRoom) await loadMessages();
}

async function sendMessage() {
  const input = document.getElementById('msg-input');
  const rawContent = input.value.trim();
  if (!rawContent || !state.activeRoom || !state.user) return;
  const btn = document.getElementById('send-btn');
  btn.disabled = true; input.value = '';
  clearTimeout(state.typingTimeout); broadcastTyping(false);

  try {
    const wireContent = await encryptOutgoingText(rawContent, state.activeRoom.room_id);
    if (state.editingMessageId) {
      const id = state.editingMessageId; cancelEdit();
      if (state.demoMode) {
        const target = (state.demoMessages[state.activeRoom.room_id] || []).find((m) => m.id === id);
        if (target) { target.content = wireContent; target.edited_at = new Date().toISOString(); await renderMessage(target); }
      } else {
        await sb.rpc('edit_message', { p_message_id: id, p_content: wireContent });
        const { data } = await sb.from('chat_messages').select('*').eq('id', id).single();
        if (data) await renderMessage(data);
      }
      return;
    }

    const payload = { room_id: state.activeRoom.room_id, sender: state.user.display_name, sender_id: state.user.id, content: wireContent };
    if (state.replyingTo) {
      payload.reply_to_id = state.replyingTo.id;
      payload.reply_to_sender = state.replyingTo.sender;
      payload.reply_to_content = state.replyingTo.content;
      cancelReply();
    }

    if (state.demoMode) {
      const msg = { ...payload, id: 'demo-msg-' + Date.now(), created_at: new Date().toISOString() };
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
            plaintext: `⚛ PFS #${peerDec.ratchetIndex ?? 0} mesajın çözüldü ve RSA-PSS imzası ${peerDec.verified ? 'doğrulandı ✓' : 'kontrol edildi'}.`,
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
      const queued = await enqueueOfflineMessage({ room_id: payload.room_id, payload, plaintextPreview: rawContent });
      await renderMessage({ ...payload, id: queued.id, created_at: queued.created_at, _pending: true });
      return;
    }

    // Prefer zero-trust parameterized RPC (auth.uid() bound in PostgreSQL); fallback if schema not yet applied
    let data = null;
    let error = null;
    const rpcRes = await sb.rpc('send_encrypted_message', {
      p_room_id: payload.room_id,
      p_content: payload.content,
      p_reply_to_id: payload.reply_to_id || null,
      p_reply_to_sender: payload.reply_to_sender || null,
      p_reply_to_content: payload.reply_to_content || null,
    });
    if (!rpcRes.error && rpcRes.data) {
      data = rpcRes.data;
    } else {
      const insRes = await sb.from('chat_messages').insert(payload).select().single();
      data = insRes.data;
      error = insRes.error;
    }
    if (error) {
      const queued = await enqueueOfflineMessage({ room_id: payload.room_id, payload, plaintextPreview: rawContent });
      await renderMessage({ ...payload, id: queued.id, created_at: queued.created_at, _pending: true });
    } else {
      await renderMessage(data);
    }
  } finally {
    btn.disabled = false; input.focus();
  }
}

// ---------------- E2EE ATTACHMENTS & VOICE ----------------
function triggerAttachmentPicker() { document.getElementById('attachment-input').click(); }
async function handleAttachmentChange(ev) {
  const file = ev.target.files[0]; ev.target.value = '';
  if (!file || !state.activeRoom) return;
  if (state.demoMode) { alert('Dosya yükleme canlı Supabase oturumunda çalışır.'); return; }
  if (file.size > 25 * 1024 * 1024) { alert('Dosya 25MB sınırını aşıyor.'); return; }
  let type = 'file';
  if (file.type.startsWith('image/')) type = 'image';
  else if (file.type.startsWith('video/')) type = 'video';
  else if (file.type.startsWith('audio/')) type = 'audio';
  await uploadAndSendAttachment(file, type);
}

async function uploadAndSendAttachment(file, type) {
  const path = `${state.activeRoom.room_id}/${Date.now()}-${file.name.replace(/[^a-zA-Z0-9.\-_]/g, '_')}.qenc`;
  const input = document.getElementById('msg-input');
  const prevPlaceholder = input.placeholder;
  input.placeholder = '🔒 Dosya AES-256-GCM ile şifreleniyor...'; input.disabled = true;
  try {
    const rawBytes = new Uint8Array(await file.arrayBuffer());
    const recipientBundles = {};
    if (state.activeRoom.other_id && state.qrsa.peerBundles[state.activeRoom.other_id]) {
      recipientBundles[state.activeRoom.other_id] = state.qrsa.peerBundles[state.activeRoom.other_id];
    }
    const { encryptedBytes, metaWire } = await encryptAttachment({
      bytes: rawBytes, fileName: file.name, mimeType: file.type,
      roomId: state.activeRoom.room_id, senderId: state.user.id,
      senderIdentity: state.qrsa.identity, recipientBundles,
      quantumEntropy: state.qrsa.quantumEntropy, qrngSource: state.qrsa.qrngSource,
    });
    const encBlob = new Blob([encryptedBytes], { type: 'application/octet-stream' });
    const { error: upErr } = await sb.storage.from('chat-attachments').upload(path, encBlob, { contentType: 'application/octet-stream' });
    if (upErr) throw upErr;

    const { data, error } = await sb.from('chat_messages').insert({
      room_id: state.activeRoom.room_id, sender: state.user.display_name, sender_id: state.user.id,
      content: metaWire, attachment_url: path, attachment_type: type, attachment_name: file.name, attachment_size: file.size,
    }).select().single();
    if (error) throw error;
    await preloadSignedUrls([path]);
    await renderMessage(data);
  } catch (e) {
    alert('Şifreli dosya gönderilemedi: ' + (e.message || 'bilinmeyen hata'));
  } finally {
    input.placeholder = prevPlaceholder; input.disabled = false;
  }
}

async function toggleVoiceRecording() {
  if (state.demoMode) { alert('Sesli mesaj kaydı canlı oturumda kullanılabilir.'); return; }
  if (state.mediaRecorder?.state === 'recording') { state.mediaRecorder.stop(); return; }
  try {
    const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
    const chunks = [];
    const recorder = new MediaRecorder(stream);
    recorder.ondataavailable = (e) => chunks.push(e.data);
    recorder.onstop = async () => {
      stream.getTracks().forEach((tr) => tr.stop());
      document.getElementById('mic-btn').classList.remove('recording');
      const blob = new Blob(chunks, { type: 'audio/webm' });
      await uploadAndSendAttachment(new File([blob], `ses-kaydi-${Date.now()}.webm`, { type: 'audio/webm' }), 'audio');
    };
    recorder.start(); state.mediaRecorder = recorder;
    document.getElementById('mic-btn').classList.add('recording');
  } catch { alert('Mikrofon erişimi alınamadı.'); }
}

async function tryAutoRestoreSession() {
  if (typeof window === 'undefined' || !sb) return false;
  const saved = await loadPersistedSession();
  if (!saved || !saved.identifier || !saved.display_name) return false;

  const btn = document.getElementById('auth-submit');
  const nameInput = document.getElementById('auth-name');
  const idInput = document.getElementById('auth-id');
  if (nameInput) nameInput.value = saved.display_name;
  if (idInput) idInput.value = saved.identifier;
  setStep(1, 'done'); setLine('1-2', true); setStep(2, 'active');
  if (btn) { btn.disabled = true; btn.textContent = 'Veritabanı oturumu geri yükleniyor...'; }

  try {
    await initQuantumIdentity(4096);
    if (navigator.onLine) {
      const ok = await ensureAuthSession();
      if (ok) {
        const { data, error } = await sb.rpc('chat_login', {
          p_display_name: saved.display_name,
          p_identifier: saved.identifier,
          p_identifier_type: 'phone',
        });
        if (!error && data) {
          state.demoMode = false;
          state.user = data;
          await savePersistedSession(data);
          await enterMainScreen();
          return true;
        }
      }
    }
    // Offline fallback: open directly with cached DB profile so user can queue messages
    state.demoMode = false;
    state.user = saved;
    await enterMainScreen();
    return true;
  } catch (err) {
    console.warn('Auto session restore failed:', err);
    if (btn) { btn.disabled = false; btn.textContent = t('continueBtn'); }
    return false;
  }
}

if (typeof window !== 'undefined') {
  const syncOnlineBanner = () => {
    const bar = document.getElementById('offline-bar');
    if (bar) bar.classList.toggle('hidden', navigator.onLine);
    if (navigator.onLine) flushPendingOutboxNow();
  };
  window.addEventListener('online', syncOnlineBanner);
  window.addEventListener('offline', syncOnlineBanner);
  window.addEventListener('resize', () => {
    if (!state.activeRoom) return;
    if (!isMobile()) {
      document.getElementById('sidebar').classList.remove('mobile-hidden');
      document.getElementById('chat-pane').classList.remove('mobile-hidden');
    }
  });
  if ('serviceWorker' in navigator) {
    window.addEventListener('load', () => { navigator.serviceWorker.register('/sw.js').catch(() => {}); });
  }
  // Automatically restore saved database session without asking for phone number again
  if (document.readyState === 'loading') {
    window.addEventListener('DOMContentLoaded', () => { tryAutoRestoreSession(); });
  } else {
    tryAutoRestoreSession();
  }

  Object.assign(window, {
    state, updateStepper, handleRequestOtp, handleLogin, handleStartDemoMode, logout,
    startVoiceCall, startVideoCall, acceptIncomingCall, toggleCallMute, toggleCallCamera, hangupCall,
    cycleDisappearingTimer, toggleStarredFilter, handleStarAction,
    openPollSheet, closePollSheet, handleCreatePoll, votePoll,
    openLightbox, closeLightbox, setWallpaper, flushPendingOutboxNow,
    selectRoom, toggleShowArchived, openRoomQuickActions, closeRoomQuickActions,
    handleQuickPin, handleQuickMute, handleQuickArchive,
    openQuantumInspector, closeQuantumInspector, runFreshBB84, copyMyPublicKeyPem, publishPublicKeyToRoom,
    switchRsaModulus, handleExportRsaBackup, handleImportRsaBackup,
    openNewChatSheet, closeNewChatSheet, setNewChatMode, handleOpenSelfChat, handleStartDirect, handleStartGroup,
    openProfileSheet, closeProfileSheet, handleSaveProfile,
    openGroupSheet, closeGroupSheet, handleRenameGroup, handleAddMember, handleRemoveMember, handleLeaveGroup,
    openSettings, closeSettings, setBottomTab, backToSettingsList, openSettingsDetail,
    saveSettings, saveAccountName, confirmDeleteAccount,
    handleSaveContact, handleDeleteContact, handleChatFromContact,
    handleCreateList, handleDeleteList, setListFilter,
    handleBulkSend, requestNotifPermission, handleBackupChats, selectLanguage, handleInviteShare,
    closeActiveRoom, toggleMessageSearch, handleMessageSearch, scrollToMessage, handleFileDownload,
    openMessageActions, closeMessageActions, handleReact, handleReplyAction, cancelReply,
    handleForwardAction, closeForwardSheet, handleConfirmForward,
    handleEditAction, cancelEdit, handleDeleteAction,
    handleTypingInput, sendMessage, triggerAttachmentPicker, handleAttachmentChange, toggleVoiceRecording,
    renderChatSettings, renderAppearanceSettings, renderAccessibilitySettings,
  });
}
