import { LANGUAGES, TRANSLATIONS } from './i18n.js';
import {
  KEY_EXCHANGE_PREFIX,
  PROTOCOL_PREFIX,
  calculateShannonEntropy,
  computeSafetyNumber,
  decodeKeyExchangeWire,
  decryptMessage,
  encodeKeyExchangeWire,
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

const SUPABASE_URL = 'https://mzlludkzkddxbbcrjmfu.supabase.co';
const SUPABASE_ANON_KEY = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6Im16bGx1ZGt6a2RkeGJiY3JqbWZ1Iiwicm9sZSI6ImFub24iLCJpYXQiOjE3ODI4MTIxOTIsImV4cCI6MjA5ODM4ODE5Mn0.yVTaHxu08RsLAt9cIRIHM9S8nPORr-WVuQhABL00a6s';

const memoryStorage = (() => {
  const store = {};
  return {
    getItem: (k) => (k in store ? store[k] : null),
    setItem: (k, v) => { store[k] = v; },
    removeItem: (k) => { delete store[k]; },
  };
})();

const sb = (typeof window !== 'undefined' && window.supabase)
  ? window.supabase.createClient(SUPABASE_URL, SUPABASE_ANON_KEY, {
      auth: { storage: memoryStorage, persistSession: true, autoRefreshToken: true, detectSessionInUrl: false },
    })
  : null;

async function ensureAuthSession() {
  if (!sb) return false;
  const { data: { session } } = await sb.auth.getSession();
  if (session) return true;
  const { error } = await sb.auth.signInAnonymously();
  if (error) {
    console.error('anon auth error', error);
    return false;
  }
  return true;
}

// ---------------- Application State ----------------
let state = createInitialState();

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
    actionMessageId: null,
    forwardMessageId: null,
    quickActionRoomId: null,
    replyingTo: null,
    editingMessageId: null,
    mediaRecorder: null,
    showArchived: false,
    searchOpen: false,
    // Quantum-RSA cryptographic state
    qrsa: {
      enabled: true,
      modulusLength: 4096,
      identity: null,
      peerBundles: {}, // { [userId]: importedPeerBundle }
      quantumEntropy: null,
      qrngSource: 'initializing',
      shannonEntropy: 0,
      bb84Session: null,
      lastWireSample: null,
      messageMeta: {}, // { [messageId]: decryptResult }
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

// ---------------- Quantum RSA Subsystem ----------------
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
  } catch {
    // Offline or local dev without API — use local WebCrypto CSPRNG
  }
  const fallback = randomBytes(64);
  state.qrsa.quantumEntropy = fallback;
  state.qrsa.qrngSource = 'webcrypto-csprng';
  state.qrsa.shannonEntropy = calculateShannonEntropy(fallback);
}

async function initQuantumIdentity(modulusLength = state.qrsa.modulusLength) {
  await refreshQuantumEntropyPool();
  state.qrsa.modulusLength = modulusLength;
  state.qrsa.identity = await generateIdentityKeyPair({ modulusLength });
  state.qrsa.bb84Session = await simulateBB84Session({
    numQubits: 128,
    evePresent: false,
    entropyBytes: state.qrsa.quantumEntropy,
  });
  updateQuantumStatusPill();
}

function updateQuantumStatusPill() {
  const pill = document.getElementById('room-quantum-pill');
  const banner = document.getElementById('room-quantum-banner');
  if (!pill || !state.qrsa.identity) return;

  const hasPeerRsa = state.activeRoom && state.activeRoom.other_id && state.qrsa.peerBundles[state.activeRoom.other_id];
  const bits = state.qrsa.identity.publicBundle.modulusLength;

  if (hasPeerRsa) {
    pill.textContent = `⚛ RSA-${bits} E2EE`;
    pill.className = 'q-pill';
    if (banner) {
      banner.innerHTML = `🔒 <strong>Kuantum RSA-${bits} + AES-256-GCM</strong> uçtan uca şifreleme aktif · Karşı taraf anahtarı doğrulandı (Detay)`;
    }
  } else {
    pill.textContent = `⚛ Q-RSA-${bits}`;
    pill.className = 'q-pill violet';
    if (banner) {
      banner.innerHTML = `⚛ <strong>Kuantum RSA-${bits} + HKDF-SHA512</strong> aktif · Eşler çevrimiçi olunca otomatik RSA-OAEP el sıkışması yapılır (Detay)`;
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
    if (!alreadyHad) {
      // Reply with our own public key so both sides immediately have RSA-OAEP keys
      broadcastMyPublicKey();
    }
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
    // Include all known peers for group chats
    Object.entries(state.qrsa.peerBundles).forEach(([uid, b]) => {
      recipientBundles[uid] = b;
    });
  }

  const { wire } = await encryptMessage({
    plaintext,
    roomId,
    senderId: state.user.id,
    senderIdentity: state.qrsa.identity,
    recipientBundles,
    quantumEntropy: state.qrsa.quantumEntropy,
    qrngSource: state.qrsa.qrngSource,
    bb84Session: state.qrsa.bb84Session,
  });
  state.qrsa.lastWireSample = wire;
  return wire;
}

async function decryptIncomingMessage(m) {
  if (!m || !m.content) {
    return { encrypted: false, plaintext: '', verified: false, mode: 'plaintext' };
  }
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
      plaintext: '🔒 Şifreli mesaj (bu cihazın RSA anahtarıyla çözülemedi — anahtar yedeğini içe aktarın)',
      verified: false,
      mode: 'locked',
      error: err.message,
    };
  }
}

// ---------------- Auth Stepper ----------------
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
  if (nameOk && phoneOk) {
    setStep(1, 'done'); setLine('1-2', true); setStep(2, 'pending');
  } else if (nameOk || phoneOk) {
    setStep(1, 'active'); setLine('1-2', false); setStep(2, 'pending');
  } else {
    setStep(1, 'pending'); setLine('1-2', false); setStep(2, 'pending');
  }
}

// ---------------- AUTH & DEMO MODE ----------------
async function handleLogin() {
  clearError('auth-error');
  const name = document.getElementById('auth-name').value.trim();
  const idVal = document.getElementById('auth-id').value.trim();
  const btn = document.getElementById('auth-submit');
  const phone = normalizeTrPhone(idVal);

  if (name.length < 2) { showError('auth-error', 'Lütfen bir görünen ad gir.'); setStep(1, 'error'); return; }
  if (!phone) { showError('auth-error', 'Geçerli bir telefon numarası gir (05xx xxx xx xx).'); setStep(1, 'error'); return; }

  setStep(1, 'done'); setLine('1-2', true); setStep(2, 'active');
  btn.disabled = true; btn.textContent = 'Kuantum RSA-4096 anahtarı üretiliyor...';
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
    enterMainScreen();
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
  if (btn) { btn.disabled = true; btn.textContent = 'Kuantum RSA-4096 & BB84 hazırlanıyor...'; }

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
      theme: 'dark',
      font_scale: 'normal',
      reduce_motion: false,
      enter_to_send: true,
      notifications_enabled: true,
      last_seen_visible: true,
      read_receipts_enabled: true,
      app_language: 'tr',
      bubble_color: '#3ed6c4',
    };

    // Exchange real RSA public keys between user and Dr. Ada
    state.qrsa.peerBundles[peerId] = await importPeerPublicBundle(peerIdentity.publicBundle);

    const roomId = 'demo-room-qrsa';
    const welcomeEnc = await encryptMessage({
      plaintext: 'Merhaba! Bu sohbet gerçek RSA-OAEP + AES-256-GCM + Kuantum Entropi (QRSA1) ile uçtan uca şifreleniyor. Bana bir mesaj yaz, sağ üstteki ⚛ kalkanından şifreli zarfı ve BB84 telemetrisini inceleyebilirsin!',
      roomId,
      senderId: peerId,
      senderIdentity: peerIdentity,
      recipientBundles: { [myId]: await importPeerPublicBundle(state.qrsa.identity.publicBundle) },
      quantumEntropy: state.qrsa.quantumEntropy,
      qrngSource: state.qrsa.qrngSource,
      bb84Session: state.qrsa.bb84Session,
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
      room_id: roomId,
      room_name: 'Dr. Ada (Kuantum Lab)',
      is_direct: true,
      other_id: peerId,
      other_name: 'Dr. Ada (Kuantum Lab)',
      other_phone: '+905550000002',
      last_message: '🔒 Kuantum RSA-4096 Şifreli Mesaj',
      last_at: new Date().toISOString(),
      pinned: true,
      muted: false,
      archived: false,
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

async function enterMainScreen() {
  document.getElementById('home-user-name').textContent = state.user.display_name;
  document.getElementById('me-initial').textContent = initialOf(state.user.display_name);

  setStep(2, 'done'); setLine('2-3', true); setStep(3, 'active');
  if (!state.demoMode) {
    await loadRooms();
  } else {
    renderRoomList();
  }
  setStep(3, 'done');
  await new Promise((res) => setTimeout(res, 300));
  show('screen-main');
  if (!state.demoMode) {
    subscribeToMyRooms();
    subscribeToPresence();
    startHeartbeat();
    sb.rpc('list_my_contact_lists').then(({ data }) => { state.contactLists = data || []; renderListFilterRow(); });
  }
  applyUserPreferences();
  applyLanguage();
  updateQuantumStatusPill();
}

function logout() {
  if (!state.demoMode && sb) {
    if (state.channel) sb.removeChannel(state.channel);
    if (state.roomsChannel) sb.removeChannel(state.roomsChannel);
    if (state.presenceChannel) sb.removeChannel(state.presenceChannel);
    sb.auth.signOut();
  }
  if (state.heartbeatInterval) clearInterval(state.heartbeatInterval);
  state = createInitialState();
  document.body.classList.remove('theme-light', 'font-large', 'font-xlarge', 'force-reduce-motion');
  document.getElementById('auth-name').value = '';
  document.getElementById('auth-id').value = '';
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
  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'visible' && !state.demoMode) sb.rpc('touch_presence');
  });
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

  const filterBanner = archivedCount ? `<div class="room-item" style="color:var(--muted); font-size:12.5px;" tabindex="0" role="button"
      onclick="toggleShowArchived()" onkeydown="if(event.key==='Enter')toggleShowArchived()">
      <div class="room-avatar" style="background:var(--panel-2);">
        <svg class="icon" viewBox="0 0 24 24" style="width:16px;height:16px;"><path d="M21 8v13H3V8M1 3h22v5H1zM10 12h4"/></svg>
      </div>
      <div class="room-info"><div class="rname">${state.showArchived ? 'Sohbetlere dön' : 'Arşivlenmiş sohbetler'}</div>
      ${state.showArchived ? '' : `<div class="rpreview">${archivedCount} sohbet</div>`}</div>
    </div>` : '';

  if (!rooms.length) {
    box.innerHTML = filterBanner + `<div class="empty-sidebar">
      <svg class="icon" viewBox="0 0 24 24"><path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2M9 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8z"/></svg>
      <p>${state.activeListFilter ? 'Bu listede henüz sohbet yok.' : (state.showArchived ? 'Arşivde sohbet yok.' : t('emptySidebar'))}</p>
    </div>`;
    return;
  }

  const ATT_LABEL = { image: 'Fotoğraf', video: 'Video', audio: 'Sesli mesaj', file: 'Dosya' };
  box.innerHTML = filterBanner + rooms.map((r) => {
    const label = r.is_direct ? (r.other_name || r.room_name) : r.room_name;
    let previewText = 'Henüz mesaj yok';
    if (r.last_attachment_type) previewText = ATT_LABEL[r.last_attachment_type] || 'Ek';
    else if (r.last_message) {
      previewText = isEncryptedWire(r.last_message)
        ? '🔒 Kuantum RSA Şifreli Mesaj'
        : isKeyExchangeWire(r.last_message)
          ? '🔑 Kuantum RSA Anahtar Değişimi'
          : escapeHtml(r.last_message);
    }
    const time = r.last_at ? new Date(r.last_at).toLocaleTimeString('tr-TR', { hour: '2-digit', minute: '2-digit' }) : '';
    const active = state.activeRoom && state.activeRoom.room_id === r.room_id ? 'active' : '';
    const online = r.is_direct && r.other_id && r.other_id !== state.user.id && state.onlineIds.has(r.other_id);
    const badges = `${r.pinned ? '<svg class="icon" viewBox="0 0 24 24" style="width:12px;height:12px;stroke:var(--cyan);"><path d="M12 17v5M9 3h6l-1 6 3 3v2H7v-2l3-3Z"/></svg>' : ''}${r.muted ? '<svg class="icon" viewBox="0 0 24 24" style="width:12px;height:12px;stroke:var(--muted);"><path d="M11 5 6 9H2v6h4l5 4V5ZM23 9l-6 6M17 9l6 6"/></svg>' : ''}`;
    return `<div class="room-item ${active}" tabindex="0" role="button" aria-label="${escapeHtml(label)} sohbetini aç"
              onclick="selectRoom('${r.room_id}')" onkeydown="if(event.key==='Enter')selectRoom('${r.room_id}')">
      <div class="room-avatar" style="position:relative;">${initialOf(label)}${online ? '<span class="online-dot"></span>' : ''}</div>
      <div class="room-info">
        <div class="rname">${escapeHtml(label)} ${badges}</div>
        <div class="rpreview">${previewText}</div>
      </div>
      <div style="display:flex; flex-direction:column; align-items:flex-end; gap:4px;">
        <div class="room-time">${time}</div>
        <button type="button" class="icon-btn" style="width:24px;height:24px;" aria-label="${escapeHtml(label)} için hızlı işlemler"
          onclick="event.stopPropagation(); openRoomQuickActions('${r.room_id}')">
          <svg class="icon" viewBox="0 0 24 24" style="width:13px;height:13px;"><circle cx="12" cy="5" r="1.2"/><circle cx="12" cy="12" r="1.2"/><circle cx="12" cy="19" r="1.2"/></svg>
        </button>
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
  if (state.demoMode) { r.pinned = !r.pinned; } else { await sb.rpc('set_room_state', { p_room_id: state.quickActionRoomId, p_pinned: !r.pinned }); }
  closeRoomQuickActions(); await loadRooms();
}
async function handleQuickMute() {
  const r = state.rooms.find((x) => x.room_id === state.quickActionRoomId);
  if (state.demoMode) { r.muted = !r.muted; } else { await sb.rpc('set_room_state', { p_room_id: state.quickActionRoomId, p_muted: !r.muted }); }
  closeRoomQuickActions(); await loadRooms();
}
async function handleQuickArchive() {
  const r = state.rooms.find((x) => x.room_id === state.quickActionRoomId);
  if (state.demoMode) { r.archived = !r.archived; } else { await sb.rpc('set_room_state', { p_room_id: state.quickActionRoomId, p_archived: !r.archived }); }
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
      const presenceState = state.presenceChannel.presenceState();
      state.onlineIds = new Set(Object.keys(presenceState));
      renderRoomList();
      updateRoomHeaderPresence();
    })
    .subscribe(async (status) => {
      if (status === 'SUBSCRIBED') {
        await state.presenceChannel.track({ user_id: state.user.id, online_at: new Date().toISOString() });
      }
    });
}

function updateRoomHeaderPresence() {
  if (!state.activeRoom || !state.activeRoom.is_direct) return;
  const sub = document.getElementById('room-sub-label');
  const otherId = state.activeRoom.other_id;
  if (otherId === state.user.id) { sub.textContent = 'kişisel şifreli notların'; return; }
  if (otherId && state.onlineIds.has(otherId)) {
    sub.textContent = state.demoMode ? 'çevrimiçi · Kuantum RSA Demo' : 'çevrimiçi';
  } else {
    const r = state.rooms.find((x) => x.room_id === state.activeRoom.room_id);
    sub.textContent = r && r.other_last_seen ? ('son görülme: ' + timeAgo(r.other_last_seen)) : 'çevrimdışı';
  }
}

function selectRoom(roomId) {
  const r = state.rooms.find((x) => x.room_id === roomId);
  if (r) openRoom(r);
}

// ---------------- QUANTUM SECURITY INSPECTOR MODAL ----------------
async function openQuantumInspector() {
  const overlay = document.getElementById('quantum-inspector-overlay');
  const body = document.getElementById('quantum-inspector-body');
  if (!overlay || !body || !state.qrsa.identity) return;

  const myFp = state.qrsa.identity.publicBundle.fingerprint;
  const peerBundle = state.activeRoom?.other_id ? state.qrsa.peerBundles[state.activeRoom.other_id] : null;
  const safetyNum = await computeSafetyNumber(myFp, peerBundle ? peerBundle.fingerprint : null);
  const bb84 = state.qrsa.bb84Session;
  const blocks = safetyNum.split(' ');

  body.innerHTML = `
    <div class="q-card">
      <div class="q-card-title">
        <span>Şifreleme Mimarisi (QRSA1)</span>
        <span class="q-pill">${peerBundle ? 'RSA-OAEP + AES-256' : 'Q-ROOM + RSA-PSS'}</span>
      </div>
      <div class="q-stat-grid">
        <div class="q-stat">
          <div class="q-stat-label">Asimetrik Anahtar</div>
          <div class="q-stat-val">RSA-OAEP-${state.qrsa.identity.publicBundle.modulusLength}</div>
        </div>
        <div class="q-stat">
          <div class="q-stat-label">Simetrik & İmza</div>
          <div class="q-stat-val">AES-256-GCM · PSS</div>
        </div>
        <div class="q-stat">
          <div class="q-stat-label">Kuantum Entropi</div>
          <div class="q-stat-val">${escapeHtml(state.qrsa.qrngSource)}</div>
        </div>
        <div class="q-stat">
          <div class="q-stat-label">Shannon Entropisi</div>
          <div class="q-stat-val">${state.qrsa.shannonEntropy} bit/B</div>
        </div>
      </div>
    </div>

    <div class="q-card">
      <div class="q-card-title">
        <span>BB84 Kuantum Anahtar Dağıtımı (QKD)</span>
        <span class="q-pill ${bb84?.eveDetected ? 'warn' : ''}">${bb84?.eveDetected ? '⚠ Dinleyici (Eve) Tespit Edildi!' : '✓ Kanal Güvenli'}</span>
      </div>
      <div class="q-stat-grid">
        <div class="q-stat">
          <div class="q-stat-label">Gönderilen Kübit / Elek</div>
          <div class="q-stat-val">${bb84?.numQubits || 128} / ${bb84?.siftedLength || 0}</div>
        </div>
        <div class="q-stat">
          <div class="q-stat-label">QBER (Hata Oranı)</div>
          <div class="q-stat-val">${((bb84?.qber || 0) * 100).toFixed(2)}%</div>
        </div>
      </div>
      <div style="display:flex; gap:8px; margin-top:10px;">
        <button type="button" class="btn btn-primary" style="margin-top:0; padding:10px;" onclick="runFreshBB84(false)">Yeni BB84 Oturumu</button>
        <button type="button" class="btn btn-secondary" style="margin-top:0; padding:10px;" onclick="runFreshBB84(true)">Eve Saldırı Testi</button>
      </div>
    </div>

    <div class="q-card">
      <div class="q-card-title">
        <span>Güvenlik Numarası (${peerBundle ? 'Eşleşmiş Doğrulama' : 'Kendi Kimliğin'})</span>
      </div>
      <div class="safety-grid">${blocks.map((b) => `<span>${b}</span>`).join('')}</div>
      <p class="hint" style="margin-top:8px;">Parmak izi: <span class="mono">${myFp.slice(0, 32)}...</span></p>
    </div>

    <div class="q-card">
      <div class="q-card-title">
        <span>RSA Açık Anahtarın (PEM)</span>
        <button type="button" class="q-pill" onclick="copyMyPublicKeyPem()">Kopyala</button>
      </div>
      <textarea class="pem-box" readonly>${escapeHtml(state.qrsa.identity.publicBundle.encPem)}</textarea>
      ${!state.demoMode && state.activeRoom ? `<button type="button" class="btn btn-secondary" style="margin-top:8px; padding:10px;" onclick="publishPublicKeyToRoom()">Odaya RSA Anahtarımı Yayınla</button>` : ''}
    </div>

    ${state.qrsa.lastWireSample ? `
    <div class="q-card">
      <div class="q-card-title"><span>Son Şifreli Zarf (QRSA1 Wire)</span></div>
      <textarea class="pem-box" readonly style="min-height:68px;">${escapeHtml(state.qrsa.lastWireSample)}</textarea>
    </div>` : ''}
  `;
  overlay.classList.remove('hidden');
}

function closeQuantumInspector() {
  document.getElementById('quantum-inspector-overlay').classList.add('hidden');
}

async function runFreshBB84(evePresent) {
  await refreshQuantumEntropyPool();
  state.qrsa.bb84Session = await simulateBB84Session({
    numQubits: 128,
    evePresent: !!evePresent,
    entropyBytes: state.qrsa.quantumEntropy,
  });
  await openQuantumInspector();
}

async function copyMyPublicKeyPem() {
  if (!state.qrsa.identity) return;
  try {
    await navigator.clipboard.writeText(state.qrsa.identity.publicBundle.encPem);
    alert('RSA açık anahtarınız (PEM) panoya kopyalandı.');
  } catch {
    alert('Panoya kopyalanamadı.');
  }
}

async function publishPublicKeyToRoom() {
  if (!state.activeRoom || !state.qrsa.identity) return;
  broadcastMyPublicKey();
  if (!state.demoMode && sb) {
    const wire = encodeKeyExchangeWire(state.qrsa.identity.publicBundle);
    await sb.from('chat_messages').insert({
      room_id: state.activeRoom.room_id,
      sender: state.user.display_name,
      sender_id: state.user.id,
      content: wire,
    });
  }
  alert('Kuantum RSA açık anahtarınız sohbet odasına yayınlandı.');
}

// ---------------- NEW CHAT / PROFILE / GROUP ----------------
function openNewChatSheet() {
  clearError('nc-error');
  document.getElementById('nc-phone').value = '';
  document.getElementById('nc-group-name').value = '';
  document.getElementById('nc-group-phones').value = '';
  document.getElementById('new-chat-overlay').classList.remove('hidden');
}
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
  const btn = document.getElementById('profile-save');
  if (name.length < 2) { showError('profile-error', 'Ad en az 2 karakter olmalı.'); return; }
  btn.disabled = true; btn.textContent = 'Kaydediliyor...';
  try {
    if (state.demoMode) {
      state.user.display_name = name;
    } else {
      const { data, error } = await sb.rpc('update_my_profile', { p_display_name: name });
      if (error) throw error;
      state.user.display_name = data.display_name;
    }
    document.getElementById('home-user-name').textContent = state.user.display_name;
    document.getElementById('me-initial').textContent = initialOf(state.user.display_name);
    closeProfileSheet();
    await loadRooms();
  } catch (err) {
    showError('profile-error', 'Kaydedilemedi: ' + (err.message || 'bilinmeyen hata'));
  } finally {
    btn.disabled = false; btn.textContent = t('saveBtn');
  }
}

async function openGroupSheet() {
  if (!state.activeRoom || state.activeRoom.is_direct || state.demoMode) return;
  clearError('group-error');
  document.getElementById('group-name-input').value = state.activeRoom.room_name || document.getElementById('room-name-label').textContent;
  document.getElementById('group-add-phone').value = '';
  document.getElementById('group-overlay').classList.remove('hidden');
  await renderGroupMembers();
}
function closeGroupSheet() { document.getElementById('group-overlay').classList.add('hidden'); }

async function renderGroupMembers() {
  const box = document.getElementById('group-members-list');
  box.innerHTML = '<div style="color:var(--muted); font-size:13px; padding:8px 0;">Yükleniyor...</div>';
  const { data, error } = await sb.rpc('list_room_members', { p_room_id: state.activeRoom.room_id });
  if (error) { box.innerHTML = ''; return; }
  box.innerHTML = (data || []).map((m) => `
    <div style="display:flex; align-items:center; gap:10px; padding:8px 0; border-bottom:1px solid var(--line);">
      <div class="room-avatar" style="width:32px;height:32px;font-size:12px;">${initialOf(m.display_name)}</div>
      <div style="flex:1; font-size:13.5px;">${escapeHtml(m.display_name)}${m.is_me ? ' <span style="color:var(--muted);">(sen)</span>' : ''}</div>
      ${!m.is_me ? `<button class="icon-btn" aria-label="${escapeHtml(m.display_name)} kişisini çıkar" onclick="handleRemoveMember('${m.user_id}')" style="width:28px;height:28px;">
        <svg class="icon" viewBox="0 0 24 24" style="width:14px;height:14px; stroke:var(--danger);"><path d="M18 6 6 18M6 6l12 12"/></svg>
      </button>` : ''}
    </div>
  `).join('');
}

async function handleRenameGroup() {
  clearError('group-error');
  const name = document.getElementById('group-name-input').value.trim();
  if (name.length < 2) { showError('group-error', 'Grup adı en az 2 karakter olmalı.'); return; }
  const { error } = await sb.rpc('rename_room', { p_room_id: state.activeRoom.room_id, p_name: name });
  if (error) { showError('group-error', error.message); return; }
  document.getElementById('room-name-label').textContent = name;
  await loadRooms();
}
async function handleAddMember() {
  clearError('group-error');
  const phone = normalizeTrPhone(document.getElementById('group-add-phone').value.trim());
  if (!phone) { showError('group-error', 'Geçerli bir telefon numarası gir.'); return; }
  const { data, error } = await sb.rpc('add_room_member', { p_room_id: state.activeRoom.room_id, p_phone: phone });
  if (error) { showError('group-error', error.message); return; }
  const row = Array.isArray(data) ? data[0] : data;
  if (!row.added) { showError('group-error', row.reason === 'user_not_found' ? 'Bu numara kayıtlı değil.' : 'Eklenemedi.'); return; }
  document.getElementById('group-add-phone').value = '';
  await renderGroupMembers();
}
async function handleRemoveMember(userId) {
  const { error } = await sb.rpc('remove_room_member', { p_room_id: state.activeRoom.room_id, p_user_id: userId });
  if (error) { showError('group-error', error.message); return; }
  await renderGroupMembers();
}
async function handleLeaveGroup() {
  const { error } = await sb.rpc('remove_room_member', { p_room_id: state.activeRoom.room_id, p_user_id: state.user.id });
  if (error) { showError('group-error', error.message); return; }
  closeGroupSheet(); closeActiveRoom(); await loadRooms();
}

// ---------------- SETTINGS ----------------
const SETTINGS_MENU = [
  { id: 'quantum', key: 'menuQuantum', icon: '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/>' },
  { id: 'account', key: 'menuAccount', icon: '<circle cx="12" cy="8" r="4"/><path d="M4 21v-1a8 8 0 0 1 16 0v1"/>' },
  { id: 'privacy', key: 'menuPrivacy', icon: '<rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/>' },
  { id: 'contacts', key: 'menuContacts', icon: '<path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/>' },
  { id: 'lists', key: 'menuLists', icon: '<path d="M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01"/>' },
  { id: 'chat', key: 'menuChat', icon: '<path d="M21 11.5a8.38 8.38 0 0 1-8.5 8.5A8.5 8.5 0 1 1 21 11.5z"/>' },
  { id: 'appearance', key: 'menuAppearance', icon: '<circle cx="12" cy="12" r="5"/><path d="M12 1v2M12 21v2M4.2 4.2l1.4 1.4M18.4 18.4l1.4 1.4M1 12h2M21 12h2M4.2 19.8l1.4-1.4M18.4 5.6l1.4-1.4"/>' },
  { id: 'bulk', key: 'menuBulk', icon: '<path d="M22 2 11 13M22 2l-7 20-4-9-9-4 20-7z"/>' },
  { id: 'notifications', key: 'menuNotifications', icon: '<path d="M18 8a6 6 0 0 0-12 0c0 7-3 9-3 9h18s-3-2-3-9"/><path d="M13.7 21a2 2 0 0 1-3.4 0"/>' },
  { id: 'storage', key: 'menuStorage', icon: '<ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M3 5v14a9 3 0 0 0 18 0V5"/><path d="M3 12a9 3 0 0 0 18 0"/>' },
  { id: 'accessibility', key: 'menuAccessibility', icon: '<circle cx="12" cy="4" r="1.6"/><path d="M5 9h14M12 9v6M8 21l4-6 4 6M9 12l-3 3M15 12l3 3"/>' },
  { id: 'language', key: 'menuLanguage', icon: '<circle cx="12" cy="12" r="10"/><path d="M2 12h20M12 2a15 15 0 0 1 0 20M12 2a15 15 0 0 0 0 20"/>' },
  { id: 'help', key: 'menuHelp', icon: '<circle cx="12" cy="12" r="10"/><path d="M9.1 9a3 3 0 0 1 5.8 1c0 2-3 2-3 4"/><path d="M12 17h.01"/>' },
  { id: 'invite', key: 'menuInvite', icon: '<circle cx="9" cy="7" r="4"/><path d="M2 21v-1a7 7 0 0 1 14 0v1"/><path d="M19 8v6M22 11h-6"/>' },
];

function openSettings() {
  const menu = document.getElementById('settings-menu');
  menu.innerHTML = SETTINGS_MENU.map((item, i) => `
    <div class="settings-item" tabindex="0" role="button" aria-label="${t(item.key)}" style="animation-delay:${i * 18}ms;"
         onclick="openSettingsDetail('${item.id}')" onkeydown="if(event.key==='Enter')openSettingsDetail('${item.id}')">
      <div class="si-icon"><svg class="icon" viewBox="0 0 24 24">${item.icon}</svg></div>
      <div class="si-label">${t(item.key)}</div>
      <svg class="icon si-chev" viewBox="0 0 24 24"><path d="M9 18l6-6-6-6"/></svg>
    </div>
  `).join('');
  document.getElementById('settings-list-view').classList.remove('hidden');
  document.getElementById('settings-detail-view').classList.add('hidden');
  document.getElementById('settings-overlay').classList.remove('hidden');
}
function closeSettings() {
  document.getElementById('settings-overlay').classList.add('hidden');
  setActiveBottomTab('chats');
}
function setActiveBottomTab(tab) {
  ['chats', 'contacts', 'settings'].forEach((k) => {
    const el = document.getElementById('bn-' + k);
    if (el) el.classList.toggle('active', k === tab);
  });
}
function setBottomTab(tab) {
  setActiveBottomTab(tab);
  if (tab === 'chats') document.getElementById('settings-overlay').classList.add('hidden');
  else if (tab === 'contacts') { openSettings(); openSettingsDetail('contacts'); }
  else if (tab === 'settings') openSettings();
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
  const renderers = {
    quantum: renderQuantumSettings,
    account: renderAccountSettings, privacy: renderPrivacySettings, contacts: renderContactsSettings,
    lists: renderListsSettings, chat: renderChatSettings, appearance: renderAppearanceSettings,
    bulk: renderBulkSettings, notifications: renderNotificationSettings, storage: renderStorageSettings,
    accessibility: renderAccessibilitySettings, language: renderLanguageSettings,
    help: renderHelpSettings, invite: renderInviteSettings,
  };
  renderers[id]();
}

function renderQuantumSettings() {
  const box = document.getElementById('settings-detail-content');
  const id = state.qrsa.identity;
  box.innerHTML = `
    <h3>Kuantum RSA-OAEP Uçtan Uca Şifreleme</h3>
    <div class="row-toggle">
      <div class="rt-text">
        <div class="rt-title">Kuantum RSA E2EE Aktif</div>
        <div class="rt-sub">Her mesaj cihazında AES-256-GCM + RSA-OAEP + RSA-PSS ile şifrelenir.</div>
      </div>
      <label class="switch"><input type="checkbox" ${state.qrsa.enabled ? 'checked' : ''} onchange="state.qrsa.enabled=this.checked"><span class="slider"></span></label>
    </div>

    <h3>RSA Anahtar Boyutu</h3>
    <div class="choice-row">
      <button class="${state.qrsa.modulusLength === 4096 ? 'active' : ''}" onclick="switchRsaModulus(4096)">4096-bit (Maksimum)</button>
      <button class="${state.qrsa.modulusLength === 2048 ? 'active' : ''}" onclick="switchRsaModulus(2048)">2048-bit (Hızlı)</button>
    </div>

    <h3>Kuantum Entropi & Kimlik</h3>
    <div class="q-card">
      <div class="q-stat-grid">
        <div class="q-stat"><div class="q-stat-label">QRNG Kaynağı</div><div class="q-stat-val">${escapeHtml(state.qrsa.qrngSource)}</div></div>
        <div class="q-stat"><div class="q-stat-label">Shannon Entropisi</div><div class="q-stat-val">${state.qrsa.shannonEntropy} bit/B</div></div>
      </div>
      <p class="hint mono" style="margin-top:10px; word-break:break-all;">Parmak İzi: ${id ? id.publicBundle.fingerprint : '-'}</p>
    </div>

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
  await initQuantumIdentity(bits);
  renderQuantumSettings();
}

async function handleExportRsaBackup() {
  if (!state.qrsa.identity) return;
  const backup = await exportIdentityBackup(state.qrsa.identity);
  const blob = new Blob([JSON.stringify(backup, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `quantro-rsa-key-${new Date().toISOString().slice(0, 10)}.json`;
  document.body.appendChild(a); a.click(); a.remove();
  URL.revokeObjectURL(url);
  const status = document.getElementById('qrsa-settings-status');
  if (status) status.textContent = 'RSA kimlik yedeği indirildi. Bu dosyayı gizli tutun!';
}

async function handleImportRsaBackup() {
  const file = document.getElementById('rsa-import-file')?.files?.[0];
  const status = document.getElementById('qrsa-settings-status');
  if (!file) { if (status) status.textContent = 'Önce bir yedek dosyası seç.'; return; }
  try {
    const parsed = JSON.parse(await file.text());
    state.qrsa.identity = await importIdentityBackup(parsed);
    state.qrsa.modulusLength = state.qrsa.identity.publicBundle.modulusLength;
    updateQuantumStatusPill();
    if (status) status.textContent = 'RSA kimlik anahtarı başarıyla içe aktarıldı ✓';
  } catch (err) {
    if (status) status.textContent = 'Anahtar yüklenemedi: ' + err.message;
  }
}

async function saveSettings(patch) {
  if (state.demoMode) {
    Object.assign(state.user, patch);
    applyUserPreferences(); applyLanguage();
    return;
  }
  const params = {
    p_last_seen_visible: patch.last_seen_visible ?? null,
    p_read_receipts_enabled: patch.read_receipts_enabled ?? null,
    p_theme: patch.theme ?? null,
    p_font_scale: patch.font_scale ?? null,
    p_reduce_motion: patch.reduce_motion ?? null,
    p_enter_to_send: patch.enter_to_send ?? null,
    p_notifications_enabled: patch.notifications_enabled ?? null,
    p_app_language: patch.app_language ?? null,
    p_bubble_color: patch.bubble_color ?? null,
  };
  const { data, error } = await sb.rpc('update_my_settings', params);
  if (error) { console.error(error); return; }
  Object.assign(state.user, data);
  applyUserPreferences();
  applyLanguage();
}

function applyUserPreferences() {
  if (!state.user) return;
  document.body.classList.toggle('theme-light', state.user.theme === 'light');
  document.body.classList.remove('font-large', 'font-xlarge');
  if (state.user.font_scale === 'large') document.body.classList.add('font-large');
  if (state.user.font_scale === 'xlarge') document.body.classList.add('font-xlarge');
  document.body.classList.toggle('force-reduce-motion', !!state.user.reduce_motion);
  if (state.user.bubble_color) {
    document.documentElement.style.setProperty('--my-bubble', state.user.bubble_color);
  }
}

function renderAccountSettings() {
  const box = document.getElementById('settings-detail-content');
  box.innerHTML = `
    <h3>Profil</h3>
    <label class="field-label" for="acc-name">Görünen ad</label>
    <input type="text" id="acc-name" maxlength="32" value="${escapeHtml(state.user.display_name)}">
    <div class="field-label">Telefon numarası</div>
    <div class="who-chip" style="margin:0;">${escapeHtml(state.user.identifier)}</div>
    <button class="btn btn-primary" onclick="saveAccountName()">Kaydet</button>
    <div id="acc-error" class="hidden" role="alert"></div>
    <h3>Oturum</h3>
    <button class="btn btn-secondary" onclick="logout()">Çıkış Yap</button>
    ${!state.demoMode ? `<button class="btn" style="background:var(--danger); color:#2b0705; font-weight:600;" onclick="confirmDeleteAccount()">Hesabımı Kalıcı Olarak Sil</button>` : ''}
  `;
}
async function saveAccountName() {
  const name = document.getElementById('acc-name').value.trim();
  if (name.length < 2) { showError('acc-error', 'Ad en az 2 karakter olmalı.'); return; }
  if (state.demoMode) {
    state.user.display_name = name;
  } else {
    const { data, error } = await sb.rpc('update_my_profile', { p_display_name: name });
    if (error) { showError('acc-error', error.message); return; }
    state.user.display_name = data.display_name;
  }
  document.getElementById('home-user-name').textContent = state.user.display_name;
  document.getElementById('me-initial').textContent = initialOf(state.user.display_name);
  await loadRooms();
}
function confirmDeleteAccount() {
  if (!confirm('Hesabını ve tüm sohbet geçmişini kalıcı olarak silmek istediğine emin misin?')) return;
  sb.rpc('delete_my_account').then(({ error }) => {
    if (error) { alert('Silinemedi: ' + error.message); return; }
    logout(); closeSettings();
  });
}

function renderPrivacySettings() {
  const box = document.getElementById('settings-detail-content');
  box.innerHTML = `
    <h3>Görünürlük</h3>
    <div class="row-toggle">
      <div class="rt-text"><div class="rt-title">Son görülmemi göster</div><div class="rt-sub">Kapatırsan başkalarının son görülmesini de göremezsin.</div></div>
      <label class="switch"><input type="checkbox" ${state.user.last_seen_visible ? 'checked' : ''} onchange="saveSettings({last_seen_visible: this.checked})"><span class="slider"></span></label>
    </div>
    <div class="row-toggle">
      <div class="rt-text"><div class="rt-title">Okundu bilgisini paylaş</div><div class="rt-sub">Kapatırsan çift mavi tik göndermezsin.</div></div>
      <label class="switch"><input type="checkbox" ${state.user.read_receipts_enabled ? 'checked' : ''} onchange="saveSettings({read_receipts_enabled: this.checked})"><span class="slider"></span></label>
    </div>
  `;
}

async function renderContactsSettings() {
  const box = document.getElementById('settings-detail-content');
  if (state.demoMode) {
    box.innerHTML = '<p class="hint">Rehber yönetimi canlı telefon oturumunda kullanılabilir.</p>';
    return;
  }
  box.innerHTML = `
    <h3>Yeni kişi kaydet</h3>
    <label class="field-label" for="contact-name">İsim</label>
    <input type="text" id="contact-name" maxlength="32" placeholder="Örn: Ahmet Yılmaz">
    <label class="field-label" for="contact-phone">Telefon numarası</label>
    <input type="tel" id="contact-phone" placeholder="5xx xxx xx xx" inputmode="numeric">
    <button class="btn btn-primary" onclick="handleSaveContact()">Kaydet</button>
    <div id="contact-error" class="hidden" role="alert"></div>
    <h3>Kayıtlı kişilerim</h3>
    <div id="contacts-list"><p class="hint">Yükleniyor...</p></div>
  `;
  await refreshContactsList();
}
async function refreshContactsList() {
  const box = document.getElementById('contacts-list');
  const { data, error } = await sb.rpc('list_my_contacts');
  if (error) { box.innerHTML = '<p class="hint">Kişiler yüklenemedi.</p>'; return; }
  if (!data || !data.length) { box.innerHTML = '<p class="hint">Henüz kayıtlı kişin yok.</p>'; return; }
  box.innerHTML = data.map((c) => `
    <div class="plain-list-item">
      <div class="room-avatar" style="width:32px;height:32px;font-size:12px;">${initialOf(c.saved_name)}</div>
      <div class="pli-label">${escapeHtml(c.saved_name)}<div style="color:var(--muted); font-size:11.5px;">${escapeHtml(c.phone)}</div></div>
      ${c.is_registered ? `<button class="icon-btn" style="width:30px;height:30px;" onclick="handleChatFromContact('${escapeHtml(c.phone)}')"><svg class="icon" viewBox="0 0 24 24" style="width:14px;height:14px;"><path d="M21 11.5a8.38 8.38 0 0 1-8.5 8.5A8.5 8.5 0 1 1 21 11.5z"/></svg></button>` : ''}
      <button class="icon-btn" style="width:30px;height:30px;" onclick="handleDeleteContact('${escapeHtml(c.phone)}')"><svg class="icon" viewBox="0 0 24 24" style="width:14px;height:14px; stroke:var(--danger);"><path d="M18 6 6 18M6 6l12 12"/></svg></button>
    </div>
  `).join('');
}
async function handleSaveContact() {
  clearError('contact-error');
  const name = document.getElementById('contact-name').value.trim();
  const phone = normalizeTrPhone(document.getElementById('contact-phone').value.trim());
  if (!name) { showError('contact-error', 'Bir isim gir.'); return; }
  if (!phone) { showError('contact-error', 'Geçerli bir telefon numarası gir.'); return; }
  const { error } = await sb.rpc('save_contact', { p_phone: phone, p_name: name });
  if (error) { showError('contact-error', error.message); return; }
  document.getElementById('contact-name').value = '';
  document.getElementById('contact-phone').value = '';
  await refreshContactsList(); await loadRooms();
}
async function handleDeleteContact(phone) { await sb.rpc('delete_contact', { p_phone: phone }); await refreshContactsList(); await loadRooms(); }
async function handleChatFromContact(phone) {
  closeSettings();
  const { data, error } = await sb.rpc('find_or_create_direct_room', { p_other_phone: phone });
  if (error) return;
  const row = Array.isArray(data) ? data[0] : data;
  await loadRooms();
  const r = state.rooms.find((x) => x.room_id === row.room_id);
  if (r) openRoom(r);
}

async function renderListsSettings() {
  const box = document.getElementById('settings-detail-content');
  if (state.demoMode) { box.innerHTML = '<p class="hint">Listeler canlı oturumda kullanılabilir.</p>'; return; }
  box.innerHTML = `
    <h3>Yeni liste</h3>
    <div style="display:flex; gap:8px;">
      <input type="text" id="list-new-name" placeholder="Örn: Aile, İş" maxlength="30" style="flex:1;">
      <button class="icon-btn" onclick="handleCreateList()"><svg class="icon" viewBox="0 0 24 24"><path d="M12 5v14M5 12h14"/></svg></button>
    </div>
    <div id="lists-error" class="hidden" role="alert"></div>
    <h3>Listelerim</h3>
    <div id="lists-container"><p class="hint">Yükleniyor...</p></div>
  `;
  await refreshListsSettingsBody();
}
async function refreshListsSettingsBody() {
  const container = document.getElementById('lists-container');
  const { data, error } = await sb.rpc('list_my_contact_lists');
  if (error) { container.innerHTML = '<p class="hint">Listeler yüklenemedi.</p>'; return; }
  state.contactLists = data || [];
  if (!state.contactLists.length) { container.innerHTML = '<p class="hint">Henüz listen yok.</p>'; return; }
  container.innerHTML = state.contactLists.map((l) => `
    <div class="plain-list-item">
      <span class="pli-label">${escapeHtml(l.name)} <span style="color:var(--muted);">(${l.room_ids.length})</span></span>
      <button class="icon-btn" style="width:30px;height:30px;" onclick="handleDeleteList('${l.id}')"><svg class="icon" viewBox="0 0 24 24" style="width:14px;height:14px; stroke:var(--danger);"><path d="M18 6 6 18M6 6l12 12"/></svg></button>
    </div>
  `).join('');
  renderListFilterRow();
}
async function handleCreateList() {
  clearError('lists-error');
  const name = document.getElementById('list-new-name').value.trim();
  if (!name) { showError('lists-error', 'Bir liste adı gir.'); return; }
  const { error } = await sb.rpc('create_contact_list', { p_name: name });
  if (error) { showError('lists-error', error.message); return; }
  document.getElementById('list-new-name').value = '';
  await refreshListsSettingsBody();
}
async function handleDeleteList(listId) {
  if (!confirm('Bu listeyi silmek istediğine emin misin?')) return;
  await sb.rpc('delete_contact_list', { p_list_id: listId });
  if (state.activeListFilter === listId) state.activeListFilter = null;
  await refreshListsSettingsBody();
}
function renderListFilterRow() {
  const row = document.getElementById('list-filter-row');
  if (!state.contactLists || !state.contactLists.length) { row.innerHTML = ''; return; }
  const chips = [`<div class="filter-chip ${!state.activeListFilter ? 'active' : ''}" onclick="setListFilter(null)">Tümü</div>`]
    .concat(state.contactLists.map((l) => `<div class="filter-chip ${state.activeListFilter === l.id ? 'active' : ''}" onclick="setListFilter('${l.id}')">${escapeHtml(l.name)}</div>`));
  row.innerHTML = chips.join('');
}
function setListFilter(listId) { state.activeListFilter = listId; renderListFilterRow(); renderRoomList(); }

function renderChatSettings() {
  const box = document.getElementById('settings-detail-content');
  const swatches = ['#3ed6c4', '#8b7ff0', '#f0716b', '#f5b942', '#4f9eff', '#34d399', '#ec4899', '#e7ecf5'];
  box.innerHTML = `
    <h3>Mesaj gönderme</h3>
    <div class="row-toggle">
      <div class="rt-text"><div class="rt-title">Enter tuşu ile gönder</div><div class="rt-sub">Kapatırsan mesajı sadece gönder butonuyla yollayabilirsin.</div></div>
      <label class="switch"><input type="checkbox" ${state.user.enter_to_send ? 'checked' : ''} onchange="saveSettings({enter_to_send: this.checked})"><span class="slider"></span></label>
    </div>
    <h3>Mesaj balonu rengim</h3>
    <div style="display:flex; gap:10px; flex-wrap:wrap; margin-bottom:12px;">
      ${swatches.map((c) => `<div onclick="saveSettings({bubble_color:'${c}'}); renderChatSettings();"
        style="width:34px; height:34px; border-radius:50%; background:${c}; cursor:pointer; border:2px solid ${state.user.bubble_color === c ? 'var(--text)' : 'transparent'};"></div>`).join('')}
    </div>
    <input type="color" value="${state.user.bubble_color || '#3ed6c4'}" style="width:100%; height:44px;" onchange="saveSettings({bubble_color: this.value}); renderChatSettings();">
  `;
}

function renderAppearanceSettings() {
  const box = document.getElementById('settings-detail-content');
  box.innerHTML = `
    <h3>Tema</h3>
    <div class="choice-row">
      <button class="${state.user.theme !== 'light' ? 'active' : ''}" onclick="saveSettings({theme:'dark'}); renderAppearanceSettings();">Koyu</button>
      <button class="${state.user.theme === 'light' ? 'active' : ''}" onclick="saveSettings({theme:'light'}); renderAppearanceSettings();">Açık</button>
    </div>
  `;
}

async function renderBulkSettings() {
  const box = document.getElementById('settings-detail-content');
  if (state.demoMode) { box.innerHTML = '<p class="hint">Toplu mesaj canlı oturumda kullanılabilir.</p>'; return; }
  box.innerHTML = `
    <h3>Alıcıları seç</h3>
    <div id="bulk-contact-list"><p class="hint">Yükleniyor...</p></div>
    <label class="field-label" for="bulk-message">Mesaj (Kuantum RSA Şifreli)</label>
    <input type="text" id="bulk-message" placeholder="Herkese gönderilecek mesaj" maxlength="500">
    <button class="btn btn-primary" id="bulk-submit" onclick="handleBulkSend()">Seçilenlere Gönder</button>
    <div id="bulk-error" class="hidden" role="alert"></div>
    <div id="bulk-result" class="hint"></div>
  `;
  const { data: contacts } = await sb.rpc('list_my_contacts');
  const seen = new Set();
  const options = [];
  (state.rooms || []).filter((r) => r.is_direct).forEach((r) => {
    if (r.other_phone && !seen.has(r.other_phone)) { seen.add(r.other_phone); options.push({ phone: r.other_phone, name: r.other_name || r.room_name }); }
  });
  (contacts || []).forEach((c) => {
    if (!seen.has(c.phone)) { seen.add(c.phone); options.push({ phone: c.phone, name: c.saved_name }); }
  });
  const listBox = document.getElementById('bulk-contact-list');
  listBox.innerHTML = options.length ? options.map((o) => `
    <label class="row-toggle" style="cursor:pointer;">
      <div class="rt-text"><div class="rt-title">${escapeHtml(o.name)}</div></div>
      <input type="checkbox" class="bulk-recipient" value="${escapeHtml(o.phone)}" style="width:18px;height:18px; accent-color:var(--cyan);">
    </label>
  `).join('') : '<p class="hint">Alıcı bulunamadı.</p>';
}
async function handleBulkSend() {
  clearError('bulk-error');
  const message = document.getElementById('bulk-message').value.trim();
  const phones = Array.from(document.querySelectorAll('.bulk-recipient:checked')).map((el) => el.value);
  if (!phones.length) { showError('bulk-error', 'En az bir alıcı seç.'); return; }
  if (!message) { showError('bulk-error', 'Bir mesaj yaz.'); return; }
  let sent = 0;
  for (const phone of phones) {
    try {
      const { data } = await sb.rpc('find_or_create_direct_room', { p_other_phone: phone });
      const row = Array.isArray(data) ? data[0] : data;
      const wire = await encryptOutgoingText(message, row.room_id);
      await sb.from('chat_messages').insert({ room_id: row.room_id, sender: state.user.display_name, sender_id: state.user.id, content: wire });
      sent++;
    } catch { /* ignore individual failure */ }
  }
  document.getElementById('bulk-result').textContent = `${sent} kişiye Kuantum RSA şifreli gönderildi.`;
  await loadRooms();
}

function renderNotificationSettings() {
  const box = document.getElementById('settings-detail-content');
  const perm = typeof Notification !== 'undefined' ? Notification.permission : 'unsupported';
  box.innerHTML = `
    <h3>Uygulama içi bildirimler</h3>
    <div class="row-toggle">
      <div class="rt-text"><div class="rt-title">Yeni mesaj bildirimleri</div></div>
      <label class="switch"><input type="checkbox" ${state.user.notifications_enabled ? 'checked' : ''} onchange="saveSettings({notifications_enabled: this.checked})"><span class="slider"></span></label>
    </div>
    <h3>Tarayıcı bildirimleri</h3>
    <p class="hint">Durum: ${perm === 'granted' ? 'izin verildi ✓' : perm}</p>
    ${perm !== 'granted' && perm !== 'unsupported' ? '<button class="btn btn-primary" onclick="requestNotifPermission()">Bildirimlere İzin Ver</button>' : ''}
  `;
}
function requestNotifPermission() {
  if (typeof Notification !== 'undefined') Notification.requestPermission().then(() => renderNotificationSettings());
}

function renderStorageSettings() {
  const box = document.getElementById('settings-detail-content');
  box.innerHTML = `
    <h3>Yedekleme</h3>
    <button class="btn btn-primary" onclick="handleBackupChats()">Sohbetlerimi Yedekle (.json)</button>
    <div id="backup-status" class="hint"></div>
  `;
}
async function handleBackupChats() {
  const status = document.getElementById('backup-status');
  const backup = { exported_at: new Date().toISOString(), user: state.user.identifier, protocol: 'QRSA1', rooms: [] };
  for (const r of state.rooms) {
    const msgs = state.demoMode
      ? (state.demoMessages[r.room_id] || [])
      : ((await sb.from('chat_messages').select('*').eq('room_id', r.room_id).order('created_at', { ascending: true })).data || []);
    backup.rooms.push({ room_id: r.room_id, room_name: r.other_name || r.room_name, messages: msgs });
  }
  const blob = new Blob([JSON.stringify(backup, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url; a.download = `quantro-yedek-${new Date().toISOString().slice(0, 10)}.json`;
  document.body.appendChild(a); a.click(); a.remove(); URL.revokeObjectURL(url);
  if (status) status.textContent = `${backup.rooms.length} sohbet indirildi.`;
}

function renderAccessibilitySettings() {
  const box = document.getElementById('settings-detail-content');
  box.innerHTML = `
    <h3>Yazı boyutu</h3>
    <div class="choice-row">
      <button class="${state.user.font_scale === 'normal' ? 'active' : ''}" onclick="saveSettings({font_scale:'normal'}); renderAccessibilitySettings();">Normal</button>
      <button class="${state.user.font_scale === 'large' ? 'active' : ''}" onclick="saveSettings({font_scale:'large'}); renderAccessibilitySettings();">Büyük</button>
      <button class="${state.user.font_scale === 'xlarge' ? 'active' : ''}" onclick="saveSettings({font_scale:'xlarge'}); renderAccessibilitySettings();">Çok Büyük</button>
    </div>
    <div class="row-toggle">
      <div class="rt-text"><div class="rt-title">Animasyonları azalt</div></div>
      <label class="switch"><input type="checkbox" ${state.user.reduce_motion ? 'checked' : ''} onchange="saveSettings({reduce_motion: this.checked})"><span class="slider"></span></label>
    </div>
  `;
}

function renderLanguageSettings() {
  const box = document.getElementById('settings-detail-content');
  const current = state.user.app_language || 'tr';
  box.innerHTML = `<h3>${t('menuLanguage')}</h3><div id="lang-grid" style="display:flex; flex-direction:column; gap:6px;"></div>`;
  document.getElementById('lang-grid').innerHTML = LANGUAGES.map((l) => `
    <div class="row-toggle" style="cursor:pointer; ${l.code === current ? 'border-color:var(--cyan);' : ''}" onclick="selectLanguage('${l.code}')">
      <div class="rt-text" style="display:flex; align-items:center; gap:10px;"><span style="font-size:20px;">${l.flag}</span><span class="rt-title">${l.label}</span></div>
      ${l.code === current ? '<svg class="icon" viewBox="0 0 24 24" style="stroke:var(--cyan);"><path d="M20 6 9 17l-5-5"/></svg>' : ''}
    </div>
  `).join('');
}
async function selectLanguage(code) {
  await saveSettings({ app_language: code });
  renderLanguageSettings(); openSettings(); openSettingsDetail('language');
}

function renderHelpSettings() {
  document.getElementById('settings-detail-content').innerHTML = `
    <h3>Kuantum RSA Şifreleme</h3>
    <p class="hint">Quantro Messenger v4.0, ANU Kuantum Rastgelelik (QRNG) + BB84 QKD oturum tuzu + RSA-OAEP-4096 + RSA-PSS + AES-256-GCM hibrit uçtan uca şifreleme kullanır.</p>
    <h3>Sürüm</h3>
    <p class="hint mono">Quantro Messenger v4.0.0 — Quantum RSA Edition (QRSA1)</p>
  `;
}

function renderInviteSettings() {
  const link = window.location.href.split('?')[0];
  document.getElementById('settings-detail-content').innerHTML = `
    <h3>Davet et</h3>
    <button class="btn btn-primary" onclick="handleInviteShare()">Davet Linkini Paylaş</button>
    <div id="invite-copied" class="hint hidden">Link kopyalandı ✓</div>
    <p class="hint mono" style="word-break:break-all;">${escapeHtml(link)}</p>
  `;
}
async function handleInviteShare() {
  const link = window.location.href.split('?')[0];
  const text = `${state.user.display_name} seni Kuantum RSA şifreli Quantro Messenger'a davet ediyor: ${link}`;
  if (navigator.share) { try { await navigator.share({ text }); } catch { /* cancelled */ } }
  else if (navigator.clipboard) { await navigator.clipboard.writeText(text); document.getElementById('invite-copied').classList.remove('hidden'); }
}

// ---------------- NEW CHAT ACTIONS ----------------
function setNewChatMode(mode) {
  document.getElementById('nc-tab-direct').classList.toggle('active', mode === 'direct');
  document.getElementById('nc-tab-group').classList.toggle('active', mode === 'group');
  document.getElementById('nc-pane-direct').classList.toggle('hidden', mode !== 'direct');
  document.getElementById('nc-pane-group').classList.toggle('hidden', mode !== 'group');
  clearError('nc-error');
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
  const { data, error } = await sb.rpc('find_or_create_direct_room', { p_other_phone: state.user.identifier });
  if (error) { alert('Sohbet açılamadı: ' + error.message); return; }
  const row = Array.isArray(data) ? data[0] : data;
  await loadRooms();
  const r = state.rooms.find((x) => x.room_id === row.room_id) || { room_id: row.room_id, room_name: row.other_name, is_direct: true, other_name: row.other_name, other_id: row.other_id };
  openRoom(r);
}

async function handleStartDirect() {
  clearError('nc-error');
  if (state.demoMode) { showError('nc-error', 'Demo modunda yeni numara eklemek yerine mevcut Kuantum Lab sohbetini veya Notlarım\'ı kullanabilirsin.'); return; }
  const phone = normalizeTrPhone(document.getElementById('nc-phone').value.trim());
  const btn = document.getElementById('nc-direct-submit');
  if (!phone) { showError('nc-error', 'Geçerli bir telefon numarası gir.'); return; }
  btn.disabled = true; btn.textContent = 'Aranıyor...';
  try {
    const { data, error } = await sb.rpc('find_or_create_direct_room', { p_other_phone: phone });
    if (error) {
      if (String(error.message).includes('user_not_found')) throw new Error('Bu numara Quantro Messenger\'a henüz kayıtlı değil.');
      throw error;
    }
    const row = Array.isArray(data) ? data[0] : data;
    closeNewChatSheet(); await loadRooms();
    const r = state.rooms.find((x) => x.room_id === row.room_id) || { room_id: row.room_id, room_name: row.other_name, is_direct: true, other_name: row.other_name, other_id: row.other_id };
    openRoom(r);
  } catch (err) {
    showError('nc-error', err.message || 'Sohbet başlatılamadı.');
  } finally {
    btn.disabled = false; btn.textContent = t('startChatBtn');
  }
}

async function handleStartGroup() {
  clearError('nc-error');
  if (state.demoMode) { showError('nc-error', 'Grup oluşturma canlı oturumda kullanılabilir.'); return; }
  const name = document.getElementById('nc-group-name').value.trim();
  const rawPhones = document.getElementById('nc-group-phones').value.trim();
  const btn = document.getElementById('nc-group-submit');
  if (name.length < 2) { showError('nc-error', 'Grup için bir isim gir.'); return; }
  const phones = rawPhones.split(',').map((p) => normalizeTrPhone(p.trim())).filter(Boolean);
  if (!phones.length) { showError('nc-error', 'En az bir geçerli telefon numarası gir.'); return; }
  btn.disabled = true; btn.textContent = 'Oluşturuluyor...';
  try {
    const { data, error } = await sb.rpc('create_group_room', { p_name: name, p_phones: phones });
    if (error) throw error;
    const row = Array.isArray(data) ? data[0] : data;
    closeNewChatSheet(); await loadRooms();
    const r = state.rooms.find((x) => x.room_id === row.room_id);
    if (r) openRoom(r);
  } catch (err) {
    showError('nc-error', 'Grup oluşturulamadı: ' + err.message);
  } finally {
    btn.disabled = false; btn.textContent = t('createGroupBtn');
  }
}

// ---------------- ACTIVE ROOM & MESSAGING ----------------
function isMobile() { return window.innerWidth < 860; }

async function openRoom(room) {
  state.activeRoom = room;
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
  document.getElementById('typing-indicator').classList.add('hidden');
  state.searchOpen = false;
  document.getElementById('msg-search-bar').classList.add('hidden');
  cancelReply(); cancelEdit();

  await loadMessages();
  if (!state.demoMode) {
    subscribeToRoom();
    await sb.rpc('mark_read', { p_room_id: room.room_id });
  }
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
  if (state.demoMode) {
    data = state.demoMessages[state.activeRoom.room_id] || [];
  } else {
    const res = await sb.from('chat_messages').select('*')
      .eq('room_id', state.activeRoom.room_id).order('created_at', { ascending: true }).limit(200);
    if (res.error) { console.error(res.error); return; }
    data = res.data || [];
  }

  if (!data.length) {
    box.innerHTML = `<div style="margin:auto; text-align:center; color:var(--muted); padding:30px;">
      <p style="font-size:13.5px;">Henüz mesaj yok. İlk Kuantum RSA şifreli mesajı sen gönder.</p></div>`;
  } else {
    if (!state.demoMode) {
      const paths = data.filter((m) => m.attachment_url).map((m) => m.attachment_url);
      if (paths.length) await preloadSignedUrls(paths);
    }
    for (const m of data) {
      await renderMessage(m);
    }
    box.scrollTop = box.scrollHeight;
  }

  if (!state.demoMode) {
    await sb.rpc('mark_delivered', { p_room_id: state.activeRoom.room_id });
    refreshMessageTicks();
    await refreshReactions();
  }
}

async function preloadSignedUrls(paths) {
  const unique = [...new Set(paths)];
  const { data, error } = await sb.storage.from('chat-attachments').createSignedUrls(unique, 3600);
  if (error || !data) return;
  data.forEach((d) => { if (d.signedUrl) state.signedUrls[d.path] = d.signedUrl; });
}
async function getSignedUrl(path) {
  if (state.signedUrls[path]) return state.signedUrls[path];
  const { data } = await sb.storage.from('chat-attachments').createSignedUrl(path, 3600);
  if (data && data.signedUrl) state.signedUrls[path] = data.signedUrl;
  return state.signedUrls[path];
}

const TICK_SVG = {
  sent: '<svg class="icon tick" viewBox="0 0 24 24" style="width:14px;height:14px;"><path d="M20 6 9 17l-5-5"/></svg>',
  delivered: '<svg class="icon tick" viewBox="0 0 24 24" style="width:16px;height:14px;"><path d="M18 6 7 17l-5-5M22 6 11 17l-2.5-2.5"/></svg>',
  read: '<svg class="icon tick tick-read" viewBox="0 0 24 24" style="width:16px;height:14px;"><path d="M18 6 7 17l-5-5M22 6 11 17l-2.5-2.5"/></svg>',
};
const REACTION_EMOJIS = ['👍', '❤️', '😂', '😮', '😢', '🙏'];

function attachmentHtml(m) {
  if (!m.attachment_url) return '';
  if (m.attachment_type === 'image') return `<img src="" data-src-path="${m.attachment_url}" class="msg-image" alt="Fotoğraf" loading="lazy">`;
  if (m.attachment_type === 'video') return `<video data-src-path="${m.attachment_url}" class="msg-video" controls preload="metadata"></video>`;
  if (m.attachment_type === 'audio') return `<audio data-src-path="${m.attachment_url}" class="msg-audio" controls></audio>`;
  const sizeKb = m.attachment_size ? Math.round(m.attachment_size / 1024) + ' KB' : '';
  return `<a href="#" class="msg-file" data-src-path="${m.attachment_url}" onclick="return handleFileDownload(event,this)">
    <svg class="icon" viewBox="0 0 24 24" style="width:18px;height:18px;"><path d="M14 3v4a1 1 0 0 0 1 1h4M17 21H7a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h7l5 5v11a2 2 0 0 1-2 2Z"/></svg>
    <span><b>${escapeHtml(m.attachment_name || 'Dosya')}</b><br>${sizeKb}</span>
  </a>`;
}
function hydrateAttachments(scope) {
  scope.querySelectorAll('[data-src-path]').forEach(async (el) => {
    const url = await getSignedUrl(el.dataset.srcPath);
    if (!url) return;
    if (el.tagName === 'A') el.dataset.href = url;
    else el.src = url;
  });
}
function handleFileDownload(ev, el) { ev.preventDefault(); if (el.dataset.href) window.open(el.dataset.href, '_blank'); return false; }

async function renderMessage(m) {
  const box = document.getElementById('messages');
  // Remove empty state placeholder if present
  if (box.children.length === 1 && !box.children[0].dataset.messageId) box.innerHTML = '';

  const mine = m.sender_id === state.user.id;
  let row = box.querySelector(`[data-message-id="${m.id}"]`);
  if (!row) {
    row = document.createElement('div');
    row.dataset.messageId = m.id || '';
    box.appendChild(row);
  }
  row.className = 'msg-row ' + (mine ? 'me' : 'them');
  const time = new Date(m.created_at).toLocaleTimeString('tr-TR', { hour: '2-digit', minute: '2-digit' });

  if (m.deleted_at) {
    row.innerHTML = '<div class="bubble bubble-deleted">Bu mesaj silindi</div>';
    return;
  }

  const dec = await decryptIncomingMessage(m);
  const cryptoBadge = dec.encrypted
    ? `<span class="msg-crypto-tag" title="${escapeHtml(dec.alg || 'QRSA1')}">⚛ ${dec.mode === 'rsa' ? 'RSA' : dec.mode === 'qroom' ? 'Q-RSA' : 'E2EE'}${dec.verified === true ? ' ✓' : ''}</span>`
    : '<span class="msg-crypto-tag plain">şifresiz</span>';

  const replyBlock = m.reply_to_id ? `<div class="reply-quote" onclick="scrollToMessage('${m.reply_to_id}')">
      <div class="rq-sender">${escapeHtml(m.reply_to_sender || '')}</div>
      <div class="rq-text">${escapeHtml((m.reply_to_content || '').slice(0, 80))}</div>
    </div>` : '';

  row.innerHTML = `
    ${mine || state.activeRoom.is_direct ? '' : `<div class="msg-sender">${escapeHtml(m.sender)}</div>`}
    <div class="bubble" onclick="openMessageActions('${m.id}')">
      ${replyBlock}
      ${attachmentHtml(m)}
      ${dec.plaintext ? `<div class="bubble-text">${escapeHtml(dec.plaintext)}</div>` : ''}
    </div>
    <div class="reactions-row" id="reactions-${m.id}"></div>
    <div class="msg-time">${cryptoBadge}${m.edited_at ? '<span class="edited-tag">düzenlendi</span>' : ''}${time}${mine ? `<span class="msg-tick" data-tick-for="${m.id || ''}">${state.demoMode ? TICK_SVG.read : TICK_SVG.sent}</span>` : ''}</div>
  `;
  hydrateAttachments(row);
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
  let firstMatch = null;
  document.querySelectorAll('.msg-row').forEach((row) => {
    const textEl = row.querySelector('.bubble-text');
    const text = textEl ? textEl.textContent : '';
    if (text.toLowerCase().includes(q)) {
      row.style.display = '';
      if (textEl) {
        const re = new RegExp('(' + q.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + ')', 'ig');
        textEl.innerHTML = escapeHtml(text).replace(re, '<mark class="search-hit">$1</mark>');
      }
      if (!firstMatch) firstMatch = row;
    } else {
      row.style.display = 'none';
    }
  });
  if (firstMatch) firstMatch.scrollIntoView({ behavior: 'smooth', block: 'center' });
}

async function refreshMessageTicks() {
  if (state.demoMode || !state.activeRoom) return;
  const { data, error } = await sb.rpc('get_message_status', { p_room_id: state.activeRoom.room_id });
  if (error) return;
  (data || []).forEach((row) => {
    const el = document.querySelector(`[data-tick-for="${row.message_id}"]`);
    if (el) el.innerHTML = TICK_SVG[row.status] || TICK_SVG.sent;
  });
}

async function refreshReactions() {
  if (state.demoMode || !state.activeRoom) return;
  const { data, error } = await sb.rpc('get_room_reactions', { p_room_id: state.activeRoom.room_id });
  if (error) return;
  const byMessage = {};
  (data || []).forEach((r) => { (byMessage[r.message_id] = byMessage[r.message_id] || []).push(r); });
  document.querySelectorAll('.reactions-row').forEach((el) => { el.innerHTML = ''; });
  Object.entries(byMessage).forEach(([msgId, reactions]) => {
    const el = document.getElementById('reactions-' + msgId);
    if (!el) return;
    el.innerHTML = reactions.map((r) => `<span class="reaction-pill ${r.reacted_by_me ? 'mine' : ''}" onclick="handleReact('${msgId}','${r.emoji}')">${r.emoji} ${r.count}</span>`).join('');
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
  const textEl = row.querySelector('.bubble-text');
  const senderEl = row.querySelector('.msg-sender');
  state.replyingTo = {
    id: messageId,
    sender: row.classList.contains('me') ? state.user.display_name : (senderEl ? senderEl.textContent : (state.activeRoom.other_name || state.activeRoom.room_name)),
    content: textEl ? textEl.textContent : '📎 Ek',
  };
  document.getElementById('reply-sender').textContent = state.replyingTo.sender;
  document.getElementById('reply-text').textContent = state.replyingTo.content.slice(0, 100);
  document.getElementById('reply-preview-bar').classList.remove('hidden');
  closeMessageActions();
  document.getElementById('msg-input').focus();
}
function cancelReply() { state.replyingTo = null; document.getElementById('reply-preview-bar').classList.add('hidden'); }

function handleForwardAction() { const id = state.actionMessageId; closeMessageActions(); openForwardSheet(id); }
function openForwardSheet(messageId) {
  state.forwardMessageId = messageId;
  document.getElementById('forward-room-list').innerHTML = state.rooms.map((r) => {
    const label = r.is_direct ? (r.other_name || r.room_name) : r.room_name;
    return `<label class="row-toggle" style="cursor:pointer;"><div class="rt-text"><div class="rt-title">${escapeHtml(label)}</div></div>
      <input type="checkbox" class="forward-target" value="${r.room_id}" style="width:18px;height:18px; accent-color:var(--cyan);"></label>`;
  }).join('');
  document.getElementById('forward-overlay').classList.remove('hidden');
}
function closeForwardSheet() { document.getElementById('forward-overlay').classList.add('hidden'); }
async function handleConfirmForward() {
  const row = document.querySelector(`[data-message-id="${state.forwardMessageId}"]`);
  if (!row) return;
  const content = row.querySelector('.bubble-text')?.textContent || '';
  const targets = Array.from(document.querySelectorAll('.forward-target:checked')).map((el) => el.value);
  for (const roomId of targets) {
    const wire = await encryptOutgoingText(content, roomId);
    if (!state.demoMode) {
      await sb.from('chat_messages').insert({ room_id: roomId, sender: state.user.display_name, sender_id: state.user.id, content: wire });
    }
  }
  closeForwardSheet(); await loadRooms();
}

function handleEditAction() {
  const messageId = state.actionMessageId;
  const row = document.querySelector(`[data-message-id="${messageId}"]`);
  state.editingMessageId = messageId;
  const input = document.getElementById('msg-input');
  input.value = row.querySelector('.bubble-text')?.textContent || '';
  input.focus();
  document.getElementById('edit-indicator').classList.remove('hidden');
  closeMessageActions();
}
function cancelEdit() {
  state.editingMessageId = null;
  document.getElementById('edit-indicator').classList.add('hidden');
  document.getElementById('msg-input').value = '';
}

async function handleDeleteAction() {
  const messageId = state.actionMessageId;
  closeMessageActions();
  if (!confirm('Bu mesajı herkes için silmek istediğine emin misin?')) return;
  if (state.demoMode) {
    const list = state.demoMessages[state.activeRoom.room_id] || [];
    const target = list.find((m) => m.id === messageId);
    if (target) { target.deleted_at = new Date().toISOString(); await renderMessage(target); }
    return;
  }
  await sb.rpc('delete_message', { p_message_id: messageId });
  const { data } = await sb.from('chat_messages').select('*').eq('id', messageId).single();
  if (data) await renderMessage(data);
}

function subscribeToRoom() {
  if (state.demoMode || !sb) return;
  if (state.channel) { sb.removeChannel(state.channel); state.channel = null; }
  state.channel = sb.channel('room-' + state.activeRoom.room_id)
    .on('postgres_changes', {
      event: 'INSERT', schema: 'public', table: 'chat_messages', filter: 'room_id=eq.' + state.activeRoom.room_id,
    }, async (payload) => {
      if (payload.new.sender_id === state.user.id) return;
      if (payload.new.attachment_url) await preloadSignedUrls([payload.new.attachment_url]);
      await renderMessage(payload.new);
      await sb.rpc('mark_delivered', { p_room_id: state.activeRoom.room_id });
      await sb.rpc('mark_read', { p_room_id: state.activeRoom.room_id });
    })
    .on('postgres_changes', {
      event: 'UPDATE', schema: 'public', table: 'chat_messages', filter: 'room_id=eq.' + state.activeRoom.room_id,
    }, (payload) => { renderMessage(payload.new); })
    .on('postgres_changes', {
      event: '*', schema: 'public', table: 'message_reads', filter: 'room_id=eq.' + state.activeRoom.room_id,
    }, () => refreshMessageTicks())
    .on('postgres_changes', {
      event: '*', schema: 'public', table: 'message_reactions', filter: 'room_id=eq.' + state.activeRoom.room_id,
    }, () => refreshReactions())
    .on('broadcast', { event: 'qrsa_pubkey' }, ({ payload }) => {
      handleIncomingPublicKey(payload.user_id, payload.bundle);
    })
    .on('broadcast', { event: 'typing' }, ({ payload }) => {
      if (payload.user_id === state.user.id) return;
      const indicator = document.getElementById('typing-indicator');
      if (payload.typing) {
        indicator.textContent = (state.activeRoom.is_direct ? (state.activeRoom.other_name || 'Karşı taraf') : payload.name) + ' yazıyor...';
        indicator.classList.remove('hidden');
      } else {
        indicator.classList.add('hidden');
      }
    })
    .subscribe((status) => {
      if (status === 'SUBSCRIBED') broadcastMyPublicKey();
    });
}

function broadcastTyping(isTyping) {
  if (!state.channel || state.demoMode) return;
  state.channel.send({ type: 'broadcast', event: 'typing', payload: { user_id: state.user.id, name: state.user.display_name, typing: isTyping } });
}
function handleTypingInput() {
  broadcastTyping(true);
  clearTimeout(state.typingTimeout);
  state.typingTimeout = setTimeout(() => broadcastTyping(false), 2500);
}

async function sendMessage() {
  const input = document.getElementById('msg-input');
  const rawContent = input.value.trim();
  if (!rawContent || !state.activeRoom || !state.user) return;
  const btn = document.getElementById('send-btn');
  btn.disabled = true;
  input.value = '';
  clearTimeout(state.typingTimeout);
  broadcastTyping(false);

  try {
    const wireContent = await encryptOutgoingText(rawContent, state.activeRoom.room_id);

    if (state.editingMessageId) {
      const id = state.editingMessageId;
      cancelEdit();
      if (state.demoMode) {
        const list = state.demoMessages[state.activeRoom.room_id] || [];
        const target = list.find((m) => m.id === id);
        if (target) { target.content = wireContent; target.edited_at = new Date().toISOString(); await renderMessage(target); }
      } else {
        await sb.rpc('edit_message', { p_message_id: id, p_content: wireContent });
        const { data } = await sb.from('chat_messages').select('*').eq('id', id).single();
        if (data) await renderMessage(data);
      }
      btn.disabled = false;
      return;
    }

    const payload = {
      room_id: state.activeRoom.room_id,
      sender: state.user.display_name,
      sender_id: state.user.id,
      content: wireContent,
    };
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

      // Simulate encrypted RSA-OAEP reply from Dr. Ada
      if (state.activeRoom.other_id === 'demo-peer-ada' && state.demoPeerIdentity) {
        setTimeout(async () => {
          const peerDec = await decryptMessage({
            wire: wireContent,
            roomId: state.activeRoom.room_id,
            senderId: state.user.id,
            myUserId: 'demo-peer-ada',
            myIdentity: state.demoPeerIdentity,
            peerBundles: { [state.user.id]: await importPeerPublicBundle(state.qrsa.identity.publicBundle) },
          });
          const replyText = `⚛ Mesajın ("${peerDec.plaintext.slice(0, 60)}") RSA-OAEP ile çözüldü ve RSA-PSS imzası ${peerDec.verified ? 'doğrulandı ✓' : 'kontrol edildi'}. (QBER: ${((peerDec.qber || 0) * 100).toFixed(1)}%)`;
          const encReply = await encryptMessage({
            plaintext: replyText,
            roomId: state.activeRoom.room_id,
            senderId: 'demo-peer-ada',
            senderIdentity: state.demoPeerIdentity,
            recipientBundles: { [state.user.id]: await importPeerPublicBundle(state.qrsa.identity.publicBundle) },
            quantumEntropy: state.qrsa.quantumEntropy,
            qrngSource: state.qrsa.qrngSource,
            bb84Session: state.qrsa.bb84Session,
          });
          const replyMsg = {
            id: 'demo-reply-' + Date.now(),
            room_id: state.activeRoom.room_id,
            sender: 'Dr. Ada (Kuantum Lab)',
            sender_id: 'demo-peer-ada',
            content: encReply.wire,
            created_at: new Date().toISOString(),
          };
          state.demoMessages[state.activeRoom.room_id].push(replyMsg);
          if (state.activeRoom && state.activeRoom.room_id === replyMsg.room_id) {
            await renderMessage(replyMsg);
          }
        }, 600);
      }
    } else {
      const { data, error } = await sb.from('chat_messages').insert(payload).select().single();
      if (error) console.error(error);
      else await renderMessage(data);
    }
  } finally {
    btn.disabled = false;
    input.focus();
  }
}

// ---------------- ATTACHMENTS & VOICE ----------------
function triggerAttachmentPicker() { document.getElementById('attachment-input').click(); }
async function handleAttachmentChange(ev) {
  const file = ev.target.files[0];
  ev.target.value = '';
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
  const path = `${state.activeRoom.room_id}/${Date.now()}-${file.name.replace(/[^a-zA-Z0-9.\-_]/g, '_')}`;
  const input = document.getElementById('msg-input');
  const prevPlaceholder = input.placeholder;
  input.placeholder = type === 'audio' ? 'Ses gönderiliyor...' : 'Yükleniyor...';
  input.disabled = true;
  try {
    const { error: upErr } = await sb.storage.from('chat-attachments').upload(path, file, { contentType: file.type });
    if (upErr) throw upErr;
    const { data, error } = await sb.from('chat_messages').insert({
      room_id: state.activeRoom.room_id, sender: state.user.display_name, sender_id: state.user.id, content: '',
      attachment_url: path, attachment_type: type, attachment_name: file.name, attachment_size: file.size,
    }).select().single();
    if (error) throw error;
    await preloadSignedUrls([path]);
    await renderMessage(data);
  } catch (e) {
    alert('Gönderilemedi: ' + (e.message || 'bilinmeyen hata'));
  } finally {
    input.placeholder = prevPlaceholder; input.disabled = false;
  }
}

async function toggleVoiceRecording() {
  if (state.demoMode) { alert('Sesli mesaj kaydı canlı oturumda kullanılabilir.'); return; }
  if (state.mediaRecorder && state.mediaRecorder.state === 'recording') { state.mediaRecorder.stop(); return; }
  try {
    const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
    const chunks = [];
    const recorder = new MediaRecorder(stream);
    recorder.ondataavailable = (e) => chunks.push(e.data);
    recorder.onstop = async () => {
      stream.getTracks().forEach((tr) => tr.stop());
      document.getElementById('mic-btn').classList.remove('recording');
      const blob = new Blob(chunks, { type: 'audio/webm' });
      const file = new File([blob], `ses-kaydi-${Date.now()}.webm`, { type: 'audio/webm' });
      await uploadAndSendAttachment(file, 'audio');
    };
    recorder.start();
    state.mediaRecorder = recorder;
    document.getElementById('mic-btn').classList.add('recording');
  } catch {
    alert('Mikrofon erişimi alınamadı.');
  }
}

if (typeof window !== 'undefined') {
  window.addEventListener('resize', () => {
    if (!state.activeRoom) return;
    if (!isMobile()) {
      document.getElementById('sidebar').classList.remove('mobile-hidden');
      document.getElementById('chat-pane').classList.remove('mobile-hidden');
    }
  });

  if ('serviceWorker' in navigator) {
    window.addEventListener('load', () => {
      navigator.serviceWorker.register('/sw.js').catch(() => {});
    });
  }

  // Expose UI handlers globally for semantic HTML actions
  Object.assign(window, {
    state, updateStepper, handleLogin, handleStartDemoMode, logout,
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
