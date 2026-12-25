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
  ensureIdentityHasPqKeyPair,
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
  deliverQueuedMessage,
  cancelQueuedMessage,
  flushOfflineOutbox,
  listOfflineMessages,
  vaultDelete,
  vaultGet,
  vaultLoadCryptoIdentity,
  vaultSet,
  vaultStoreCryptoIdentity,
} from './storage.js';
import { CALL_STATES, WebRtcCallManager } from './webrtc-call.js';
import { apiFetch } from './api-client.js';
import { applyMessageClustering, pruneOffscreenMessages, rebuildDateDividers as rebuildDomDateDividers, renderChatSkeleton } from './chat-render.js';
import { avatarToneIndex, escapeHtml, initialOf, isLightHex, normalizeTrPhone } from './format-utils.js';
import { HighScaleRealtimeClient } from './realtime-client.js';
import { createInitialState } from './state-factory.js';
import { dedupeContactBatch, parseGoogleCsvContacts, parseVcardContacts } from './contacts-sync.js';
import {
  STORY_MAX_VOICE_SECONDS,
  STORY_PALETTES,
  compressStatusPhoto,
  decodeStoryPayload,
  encodeStoryPayload,
  formatVoiceDuration,
  isStoryOwnerMuted,
  summarizeStoryPayload,
} from './story-studio.js';
import { activateFocusTrap, attachUniversalModalFocusTraps, releaseFocusTrap } from './ui-a11y.js';

export { normalizeTrPhone };
import {
  applyDynamicAppIcon,
  detectDeviceInfo,
  generateOfflineQrSvg,
  hashSecretCodePBKDF2,
  mergeWpPrefs,
  playSynthTone,
  verifyPinPBKDF2,
  verifySecretCodePBKDF2,
} from './wp-extras.js';
import {
  buildContactCardPayload,
  buildLocationCardPayload,
  buildSingleRoomExportText,
  filterRoomsForSidebar,
  formatDateDividerLabel,
  formatMessageMarkdown,
  formatMuteUntilLabel,
  isRoomLocked,
  isRoomMuted,
} from './chat-features.js';
import {
  buildGroupInviteUrl,
  compressImageFile,
  extractRoomSharedItems,
  highlightMentionsHtml,
  insertMentionAtCursor,
  matchMentionQuery,
} from './chat-ergonomics.js';
import {
  decryptKeyBackupFromCloud,
  deriveAutoDeviceSyncPassphrase,
  encryptKeyBackupForCloud,
} from './cloud-key-vault.js';
import {
  buildLiveLocationPayload,
  createLinkPreviewClient,
  extractFirstHttpsUrl,
  formatLiveLocationStatus,
} from './live-features.js';
import { GroupCallManager } from './group-call.js';
import {
  VIDEO_NOTE_MAX_SEC,
  buildSilentMessagePayload,
  detectSimpleLanguage,
  sanitizeChannelHandle,
} from './competitor-parity.js';
import {
  ALL_EMOJI_CATEGORIES,
  DEFAULT_QUICK_REACTIONS,
  SKIN_TONES,
  applySkinTone,
  countStandaloneEmojis,
  matchEmojiShortcode,
  searchEmojis,
} from './emoji-data.js';
import { createWhatsAppSettingsController } from './wp-settings.js';
import {
  APP_VERSION,
  applyOtaInAppUpdate,
  checkForAppUpdates,
  checkPwaServiceWorkerUpdate,
  downloadAndVerifyApk,
  getInstalledVersionInfo,
  isAndroidNativeBridge,
} from './app-updater.js';
import {
  recordCryptoTiming,
  recordObservabilityError,
  recordTransportState,
} from './observability.js';
import {
  BUILTIN_STICKER_PACKS,
  buildStickerPayload,
  importWhatsAppStickerFiles,
  parseStickerPayload,
} from './sticker-engine.js';
import {
  WORKSPACE_PROFILES,
  buildTaskCardPayload,
  buildTaskTogglePayload,
  computeTaskProgress,
  createScheduledMessageItem,
  scheduleAfterAttempt,
  extractInviteTokenFromInput,
  filterRoomsByWorkspace,
  formatShieldWatermark,
  getDueScheduledMessages,
  getRoomWorkspace,
  isRoomMutedByWorkspace,
  isRoomShielded,
  isScreenshotShortcut,
  isWithinQuietHours,
  matchQuickTemplates,
  normalizeWorkspaceId,
  parseTaskCardPayload,
  parseTaskTogglePayload,
  searchLocalIndex,
  summarizeVoiceTranscript,
  upsertLocalSearchEntry,
} from './pro-features.js';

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
  { sec: 86400, label: '24 saat' },
  { sec: 604800, label: '7 gün' },
  { sec: 7776000, label: '90 gün' },
];

const TICK_SVG = {
  sent: '<svg class="icon tick" viewBox="0 0 24 24" style="width:14px;height:14px;"><path d="M20 6 9 17l-5-5"/></svg>',
  delivered: '<svg class="icon tick" viewBox="0 0 24 24" style="width:16px;height:14px;"><path d="M18 6 7 17l-5-5M22 6 11 17l-2.5-2.5"/></svg>',
  read: '<svg class="icon tick tick-read" viewBox="0 0 24 24" style="width:16px;height:14px;"><path d="M18 6 7 17l-5-5M22 6 11 17l-2.5-2.5"/></svg>',
};

let state = createInitialState();
let confirmResolver = null;
let callManager = null;
let groupCallManager = null;
const fetchLinkPreview = createLinkPreviewClient(apiFetch);

function hydrateLinkPreviewSlots(scope) {
  if (!scope || state.demoMode) return;
  const slots = scope.querySelectorAll('.link-preview-slot[data-preview-url]');
  for (const slot of slots) {
    if (slot.dataset.hydrated) continue;
    slot.dataset.hydrated = '1';
    const url = slot.dataset.previewUrl;
    fetchLinkPreview(url).then((p) => {
      if (!p || !slot.isConnected || !/^https:\/\//i.test(String(p.url || ''))) return;
      slot.innerHTML = `<a class="link-preview-card" href="${escapeHtml(p.url)}" target="_blank" rel="noopener noreferrer">
        <div class="link-preview-host">${escapeHtml(p.host || '')}</div>
        <div class="link-preview-title">${escapeHtml(p.title || p.host || '')}</div>
        ${p.description ? `<div class="link-preview-desc">${escapeHtml(p.description)}</div>` : ''}
      </a>`;
    }).catch(() => {});
  }
}

function renderGroupCallParticipants(list) {
  const grid = document.getElementById('group-call-grid');
  const countEl = document.getElementById('group-call-count');
  if (countEl) countEl.textContent = `${list.length} katılımcı`;
  if (!grid) return;
  grid.innerHTML = list.map((p) => `
    <div class="group-call-tile" data-peer-tile="${escapeHtml(p.id)}">
      ${p.stream && !p.camOff ? '<video autoplay playsinline muted></video>' : `<div class="room-avatar av-${avatarToneIndex(p.name)}" style="width:60px;height:60px;font-size:22px;">${escapeHtml(initialOf(p.name))}</div>`}
      <div class="group-call-tile-label">${escapeHtml(p.name)}${p.self ? ' (Siz)' : ''}${p.muted ? ' · Sessiz' : ''}</div>
    </div>`).join('');
  for (const p of list) {
    if (!p.stream || p.camOff) continue;
    const vid = grid.querySelector(`[data-peer-tile="${CSS.escape(String(p.id))}"] video`);
    if (vid) {
      vid.srcObject = p.stream;
      vid.muted = Boolean(p.self);
    }
  }
}

async function startGroupConferenceCall(mode = 'audio') {
  if (!state.activeRoom || state.activeRoom.is_direct) return;
  if (!groupCallManager) {
    groupCallManager = new GroupCallManager({
      sendSignal: (body) => apiFetch('/api/realtime', { method: 'POST', body: { action: 'signal', ...body } }),
      fetchIceConfig: () => apiFetch('/api/realtime', { method: 'POST', body: { action: 'ice_config' } }),
      onParticipantsChange: renderGroupCallParticipants,
      onStateChange: (st) => {
        document.getElementById('group-call-overlay')?.classList.toggle('hidden', !st.active);
      },
    });
  }
  const titleEl = document.getElementById('group-call-title');
  if (titleEl) titleEl.textContent = getRoomDisplayName(state.activeRoom);
  let members = Array.isArray(state.activeRoomMembers) ? state.activeRoomMembers : [];
  if (!members.length && !state.demoMode) {
    try {
      const r = await apiFetch(`/api/rooms?resource=members&room_id=${encodeURIComponent(state.activeRoom.room_id)}`);
      members = r?.members || [];
      state.activeRoomMembers = members;
    } catch { /* ignore */ }
  }
  try {
    await groupCallManager.join({
      roomId: state.activeRoom.room_id,
      myId: state.user.id,
      myName: state.user.display_name,
      callType: mode,
      memberPeers: members,
    });
  } catch (err) {
    showAppToast(err?.message || 'Grup araması başlatılamadı.', true);
  }
}

async function loadBroadcastChannelsUi() {
  const body = document.getElementById('channels-list-body');
  if (!body) return;
  if (state.demoMode) {
    body.innerHTML = `<div class="ci-doc-row">
      <div><b>Quantro Duyurular</b> <span style="color:var(--muted);font-size:11px;">@quantro · 1.2K abone</span></div>
      <span class="ci-role-badge">Demo</span>
    </div>`;
    return;
  }
  try {
    const res = await apiFetch('/api/rooms?resource=channels');
    const channels = res?.channels || [];
    if (!channels.length) {
      body.innerHTML = '<p class="hint">Henüz yayın kanalı yok. Yukarıdan ilk kanalı oluşturabilirsiniz.</p>';
      return;
    }
    body.innerHTML = `<div class="ci-list-stack">${channels.map((ch) => `
      <div class="ci-doc-row">
        <div data-action="channel-open" data-arg="${escapeHtml(ch.id)}|${ch.is_owner ? '1' : '0'}|${escapeHtml(ch.title)}" style="flex:1;cursor:pointer;">
          <b>${escapeHtml(ch.title)}</b>
          <div style="font-size:11px;color:var(--muted);">@${escapeHtml(ch.handle)} · ${Number(ch.subscriber_count || 0)} abone</div>
        </div>
        <button type="button" class="wp-pill-btn ${ch.subscribed ? 'active' : ''}" data-action="channel-subscribe" data-arg="${escapeHtml(ch.id)}|${ch.subscribed ? '0' : '1'}">
          ${ch.subscribed ? 'Abone ✓' : 'Abone Ol'}
        </button>
      </div>`).join('')}</div>`;
  } catch {
    body.innerHTML = '<p class="hint">Kanallar yüklenemedi.</p>';
  }
}

async function loadChannelPostsUi(channelId) {
  const list = document.getElementById('channel-posts-list');
  if (!list) return;
  try {
    const res = await apiFetch(`/api/rooms?resource=channel_posts&channel_id=${encodeURIComponent(channelId)}`);
    const posts = res?.posts || [];
    if (!posts.length) {
      list.innerHTML = '<p class="hint">Bu kanalda henüz yayın yok.</p>';
      return;
    }
    list.innerHTML = `<div class="ci-list-stack">${posts.map((p) => `
      <div class="q-card" style="padding:10px;">
        <div style="font-size:13px;">${formatMessageMarkdown(p.content || '')}</div>
        <div style="font-size:11px;color:var(--muted);margin-top:4px;">${p.created_at ? new Date(p.created_at).toLocaleString('tr-TR') : ''}</div>
      </div>`).join('')}</div>`;
  } catch {
    list.innerHTML = '<p class="hint">Kanal yayınları yüklenemedi.</p>';
  }
}
let callTimerInterval = null;
let ringtoneInterval = null;
let expiryInterval = null;
let pollInterval = null;
let sseSource = null;
let sseCursor = null;
let lastTypingSentAt = 0;
let typingClearTimer = null;
let identityReadyPromise = null;
let wpSettings = null;

// Initial state factory is imported from ./state-factory.js
// Same-Origin Zero-Trust BFF API client is imported from ./api-client.js

export async function loadPersistedSession() {
  if (typeof fetch !== 'function') return null;
  try {
    const res = await apiFetch('/api/auth');
    if (res?.authCapabilities) {
      state.authCapabilities = res.authCapabilities;
    }
    if (!res.authenticated && res.needs_phone && res.onboardingToken) {
      state.pendingGoogleOnboarding = {
        token: res.onboardingToken,
        email: res.googleProfile?.email || '',
        name: res.googleProfile?.name || '',
        mergeMode: false,
      };
    }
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

function setSplashProgress(pct) {
  const fill = document.getElementById('splash-progress-fill');
  if (fill) fill.style.width = `${Math.max(0, Math.min(100, pct))}%`;
}

function show(id) {
  const splash = document.getElementById('screen-splash');
  if (id !== 'screen-splash' && splash && !splash.classList.contains('hidden')) {
    setSplashProgress(100);
    ['screen-auth', 'screen-main'].forEach((s) => document.getElementById(s)?.classList.toggle('hidden', s !== id));
    clearTimeout(splash._leaveTimer);
    splash._leaveTimer = setTimeout(() => {
      splash.classList.add('splash-leaving');
      splash._hideTimer = setTimeout(() => {
        splash.classList.add('hidden');
        splash.classList.remove('splash-leaving');
      }, 200);
    }, 110);
    return;
  }
  ['screen-splash', 'screen-auth', 'screen-main'].forEach((s) => {
    const el = document.getElementById(s);
    if (!el) return;
    el.classList.remove('splash-leaving');
    el.classList.toggle('hidden', s !== id);
  });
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
function closeOverlay(id) {
  document.getElementById(id)?.classList.add('hidden');
  releaseFocusTrap(true);
}

// normalizeTrPhone, initialOf, escapeHtml, avatarToneIndex, isLightHex are imported from ./format-utils.js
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
  // Instant CSPRNG seed (0.05ms); ANU QRNG mixes asynchronously in background without ever blocking launch!
  if (!state.qrsa.quantumEntropy) {
    const seed = randomBytes(64);
    state.qrsa.quantumEntropy = seed;
    state.qrsa.qrngSource = 'webcrypto-csprng';
    state.qrsa.shannonEntropy = calculateShannonEntropy(seed);
  }
  refreshQuantumEntropyPool().catch(() => {});
  state.qrsa.modulusLength = modulusLength;

  if (!forceRegenerate) {
    try {
      const nativeSaved = await vaultLoadCryptoIdentity();
      if (nativeSaved?.encKeyPair?.privateKey && nativeSaved?.publicBundle?.modulusLength === modulusLength) {
        const { identity: healed, repaired } = ensureIdentityHasPqKeyPair({
          encKeyPair: nativeSaved.encKeyPair,
          signKeyPair: nativeSaved.signKeyPair,
          pqKeyPair: nativeSaved.pqKeyPair || null,
          publicBundle: nativeSaved.publicBundle,
        });
        state.qrsa.identity = healed;
        if (repaired) {
          vaultStoreCryptoIdentity(healed).catch(() => {});
        }
      }
    } catch { /* fall back to legacy backup */ }

    if (!state.qrsa.identity) {
      try {
        const saved = await vaultGet('rsa_identity_v6');
        if (saved && saved.publicBundle?.modulusLength === modulusLength) {
          state.qrsa.identity = await importIdentityBackup(saved);
        }
      } catch { /* regenerate */ }
    }
  }

  if (!state.qrsa.identity || forceRegenerate) {
    // Generate syncable identity so all devices logged into the same account can seamlessly decrypt history
    state.qrsa.identity = await generateIdentityKeyPair({ modulusLength, extractable: true });
    try {
      await vaultStoreCryptoIdentity(state.qrsa.identity);
    } catch { /* ignore */ }
    try {
      await vaultSet('rsa_identity_v6', await exportIdentityBackup(state.qrsa.identity));
    } catch { /* ignore quota */ }
  }

  state.qrsa.bb84Session = await simulateBB84Session({
    numQubits: 128, evePresent: false, entropyBytes: state.qrsa.quantumEntropy,
  });

  try {
    const [stars, wp, savedPrefs, pins, vo] = await Promise.all([
      vaultGet('starred_ids'),
      vaultGet('chat_wallpaper'),
      vaultGet('wp_prefs_v7'),
      vaultGet('pinned_by_room'),
      vaultGet('viewed_once_ids'),
    ]);
    if (Array.isArray(stars)) state.starredIds = new Set(stars);
    if (wp) { state.wallpaper = wp; applyWallpaper(); }
    if (savedPrefs) state.wpPrefs = mergeWpPrefs({ ...savedPrefs, ...(state.user?.preferences || {}) });
    if (pins && typeof pins === 'object') state.pinnedByRoom = pins;
    if (Array.isArray(vo)) state.viewedOnceIds = new Set(vo);
  } catch { /* noop */ }

  updateQuantumStatusPill();
}

async function syncAccountIdentityAcrossDevices() {
  if (state.demoMode || !state.user?.id) return;
  try {
    if (identityReadyPromise) await identityReadyPromise;
    const autoPass = deriveAutoDeviceSyncPassphrase(state.user.id, state.user.identifier || '');
    const remoteRes = await apiFetch('/api/settings?resource=key_backup').catch(() => null);
    const remoteEnv = remoteRes?.backup?.encrypted_blob || null;

    if (remoteEnv && remoteEnv.v === 1) {
      const localFp = state.qrsa.identity?.publicBundle?.fingerprint || '';
      if (remoteEnv.mode === 'auto-sync' && remoteEnv.fp && remoteEnv.fp !== localFp) {
        try {
          const decrypted = await decryptKeyBackupFromCloud(remoteEnv, autoPass);
          const restored = await importIdentityBackup(decrypted);
          state.qrsa.identity = restored;
          await vaultSet('rsa_identity_v6', decrypted).catch(() => {});
          await vaultStoreCryptoIdentity(restored).catch(() => {});
          updateQuantumStatusPill();
          // Re-publish restored public key bundle & refresh active room messages if open
          publishMyPrekeyBundle().catch(() => {});
          if (state.activeRoom) loadMessages(false).catch(() => {});
          return;
        } catch { /* remote backup uses custom passphrase or corrupted; do not overwrite */ }
      }
      return;
    }

    // No cloud key backup yet -> upload this device's identity automatically so future devices decrypt all messages!
    if (state.qrsa.identity && state.qrsa.identity.encKeyPair?.privateKey?.extractable !== false) {
      const backup = await exportIdentityBackup(state.qrsa.identity);
      const envelope = await encryptKeyBackupForCloud(backup, autoPass, { iterations: 100_000, mode: 'auto-sync' });
      await apiFetch('/api/settings', { method: 'POST', body: { action: 'save_key_backup', envelope } }).catch(() => {});
    }
  } catch { /* non-fatal */ }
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

async function roomRecipients(roomId) {
  const room = state.activeRoom?.room_id === roomId ? state.activeRoom : state.rooms.find(r => r.room_id === roomId);
  if (!room || !state.user) throw new Error('Unknown room');
  const self = state.user.id;
  let ids;
  if (room.other_id) ids = [room.other_id];
  else if (state.demoMode) ids = [];
  else {
    const { members } = await apiFetch('/api/rooms?resource=members&room_id=' + encodeURIComponent(roomId));
    if (!members?.some(m => m.user_id === self)) throw new Error('Membership unavailable');
    ids = members.map(m => m.user_id);
  }
  const peers = ids.filter(id => id !== self);
  if (peers.some(id => !state.qrsa.peerBundles[id])) await fetchRoomPrekeyBundles(roomId);
  if (state.user?.id !== self) throw new Error('Session changed');
  const bundles = {};
  for (const id of peers) {
    const bundle = state.qrsa.peerBundles[id];
    if (!bundle) throw new Error('Recipient key unavailable');
    bundles[id] = bundle;
  }
  return bundles;
}

async function encryptOutgoingText(plaintext, roomId, replyMeta = null) {
  const owner = state.user?.id;
  if (!state.qrsa.identity && identityReadyPromise) await identityReadyPromise;
  if (!state.qrsa.enabled || !state.qrsa.identity) throw new Error('Encryption unavailable');
  const recipientBundles = await roomRecipients(roomId);

  const safeReply = replyMeta && replyMeta.id
    ? { id: replyMeta.id, sender: String(replyMeta.sender || '').slice(0, 64), content: String(replyMeta.content || '').slice(0, 200) }
    : null;

  let bodyToEncrypt = plaintext;
  if (state.viewOnceNext && !plaintext.startsWith('{"__qrsa_type"')) {
    bodyToEncrypt = JSON.stringify({ __qrsa_type: 'view_once', text: plaintext, ...(safeReply ? { reply: safeReply } : {}) });
    state.viewOnceNext = false;
    document.getElementById('view-once-btn')?.classList.remove('active');
  } else if (state.disappearingTtlSec > 0 && !plaintext.startsWith('{"__qrsa_type"')) {
    bodyToEncrypt = JSON.stringify({
      __qrsa_type: 'timed', text: plaintext, ttlSec: state.disappearingTtlSec, expiresAt: Date.now() + state.disappearingTtlSec * 1000,
      ...(safeReply ? { reply: safeReply } : {}),
    });
  } else if (safeReply && !plaintext.startsWith('{"__qrsa_type"')) {
    bodyToEncrypt = JSON.stringify({ __qrsa_type: 'reply', text: plaintext, reply: safeReply });
  }

  const t0 = performance.now();
  const ratchet = await getRoomRatchet(roomId);
  if (!owner || state.user?.id !== owner) throw new Error('Session changed');
  const { wire, envelope } = await encryptMessage({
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
  recordCryptoTiming('encrypt', performance.now() - t0, { postQuantum: Boolean(envelope?.pqc) });
  state.qrsa.lastWireSample = wire;
  updateQuantumStatusPill();
  return wire;
}

async function publishMyPrekeyBundle() {
  if (state.demoMode || !state.user || !state.qrsa.identity?.publicBundle) return;
  try {
    await apiFetch('/api/rooms', {
      method: 'POST',
      body: { action: 'publish_prekey_bundle', bundle: state.qrsa.identity.publicBundle },
    });
  } catch { /* non-fatal if pre-v24 schema */ }
}

async function fetchRoomPrekeyBundles(roomId) {
  if (state.demoMode || !state.user || !roomId) return;
  try {
    const res = await apiFetch(`/api/rooms?resource=prekeys&room_id=${encodeURIComponent(roomId)}`);
    for (const row of (res.bundles || [])) {
      if (row?.user_id && row?.bundle_json && String(row.user_id) !== String(state.user.id)) {
        await handleIncomingPublicKey(row.user_id, row.bundle_json);
      }
    }
  } catch { /* non-fatal */ }
}

async function decryptIncomingMessage(m) {
  if (!m?.content) return { encrypted: false, plaintext: '', verified: false, mode: 'plaintext' };
  if (isKeyExchangeWire(m.content)) {
    const bundle = decodeKeyExchangeWire(m.content);
    if (bundle) await handleIncomingPublicKey(m.sender_id, bundle);
    return { encrypted: true, plaintext: 'Güvenlik anahtarı güncellendi', verified: true, mode: 'key-exchange' };
  }
  if (!isEncryptedWire(m.content)) return { encrypted: false, plaintext: m.content, verified: false, mode: 'plaintext' };
  if (!state.qrsa.identity && identityReadyPromise) await identityReadyPromise;
  try {
    const t0 = performance.now();
    const ratchet = await getRoomRatchet(m.room_id);
    const res = await decryptMessage({
      wire: m.content, roomId: m.room_id, senderId: m.sender_id,
      myUserId: state.user.id, myIdentity: state.qrsa.identity, peerBundles: state.qrsa.peerBundles,
      ratchetSession: ratchet,
    });
    recordCryptoTiming('decrypt', performance.now() - t0, { postQuantum: Boolean(res.postQuantum) });
    state.qrsa.messageMeta[m.id] = res;
    if (res.dhRatcheted) updateQuantumStatusPill();
    return res;
  } catch (err) {
    recordObservabilityError('decrypt_failed');
    return { encrypted: true, plaintext: 'Bu mesaj bu cihazda çözülemedi', verified: false, mode: 'locked', error: err.message };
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

let regOtpCooldownTimer = null;
let resetOtpCooldownTimer = null;

let cachedDeviceContacts = [];

async function pickContactsFileFallback() {
  return new Promise((resolve, reject) => {
    const inp = document.createElement('input');
    inp.type = 'file';
    inp.accept = '.vcf,.vcard,.csv,text/vcard,text/csv';
    inp.style.display = 'none';
    document.body.appendChild(inp);
    let settled = false;
    const cleanup = () => { try { inp.remove(); } catch { /* ignore */ } };
    inp.addEventListener('change', async () => {
      if (settled) return;
      settled = true;
      const file = inp.files?.[0];
      cleanup();
      if (!file) { resolve([]); return; }
      try {
        const text = await file.text();
        const isCsv = /\.csv$/i.test(file.name) || (!/BEGIN:VCARD/i.test(text) && text.includes(','));
        const parsed = isCsv ? parseGoogleCsvContacts(text) : parseVcardContacts(text);
        resolve(parsed);
      } catch (err) {
        reject(new Error(err?.message || 'Rehber dosyası okunamadı.'));
      }
    });
    inp.addEventListener('cancel', () => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve([]);
    });
    inp.click();
  });
}

async function syncContactsBatchToSystem(rawContacts = []) {
  const deduped = dedupeContactBatch(rawContacts);
  const list = deduped.map((c) => ({
    name: c.name,
    phone: c.phone,
    email: c.email || '',
    registered: false,
    username: '',
  }));

  if (!state.demoMode && list.length) {
    try {
      // Automatically bulk-save ALL contacts into user_contacts AND match registered Quantro users (with Gmail)
      const syncRes = await apiFetch('/api/rooms', {
        method: 'POST',
        body: {
          action: 'contacts_bulk_sync',
          contacts: list.slice(0, 500).map((c) => ({ name: c.name, phone: c.phone })),
        },
      });
      const byPhone = new Map((syncRes?.matches || []).map((m) => [m.phone, m]));
      for (const item of list) {
        const m = byPhone.get(item.phone);
        if (m) {
          item.registered = true;
          item.username = m.username || '';
          if (m.email) item.email = m.email;
          if (m.display_name && item.name === item.phone) item.name = m.display_name;
        }
      }
    } catch {
      // Graceful fallback to match_device_contacts if v34 RPC not yet applied
      try {
        const mRes = await apiFetch('/api/rooms', {
          method: 'POST',
          body: { action: 'match_device_contacts', phones: list.slice(0, 500).map((c) => c.phone) },
        });
        const byPhone = new Map((mRes?.matches || []).map((m) => [m.phone, m]));
        for (const item of list) {
          const m = byPhone.get(item.phone);
          if (m) {
            item.registered = true;
            item.username = m.username || '';
            if (m.email) item.email = m.email;
            if (m.display_name && item.name === item.phone) item.name = m.display_name;
          }
        }
      } catch { /* non-fatal */ }
    }
  }

  list.sort((a, b) => (Number(b.registered) - Number(a.registered)) || a.name.localeCompare(b.name, 'tr'));
  cachedDeviceContacts = list;
  return list;
}

async function fetchDeviceContactsWithMatches({ forceFilePicker = false } = {}) {
  let rawContacts = [];
  if (!forceFilePicker && typeof window !== 'undefined' && window.QuantroAndroid && typeof window.QuantroAndroid.requestDeviceContacts === 'function') {
    rawContacts = await new Promise((resolve, reject) => {
      let settled = false;
      const timer = setTimeout(() => {
        if (!settled) { settled = true; window.removeEventListener('quantro-device-contacts', onEvt); reject(new Error('Rehber okuma zaman aşımına uğradı.')); }
      }, 25000);
      function onEvt(ev) {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        window.removeEventListener('quantro-device-contacts', onEvt);
        const d = ev?.detail || {};
        if (!d.ok) { reject(new Error(d.error || 'Cihaz rehberine erişim izni verilmedi.')); return; }
        resolve(Array.isArray(d.contacts) ? d.contacts : []);
      }
      window.addEventListener('quantro-device-contacts', onEvt);
      window.QuantroAndroid.requestDeviceContacts();
    });
  } else if (!forceFilePicker && typeof navigator !== 'undefined' && navigator.contacts && typeof navigator.contacts.select === 'function') {
    const props = ['name', 'tel'];
    try {
      const supported = typeof navigator.contacts.getProperties === 'function' ? await navigator.contacts.getProperties() : [];
      if (Array.isArray(supported) && supported.includes('email')) props.push('email');
    } catch { /* ignore */ }
    const picked = await navigator.contacts.select(props, { multiple: true });
    for (const item of (picked || [])) {
      const displayName = (Array.isArray(item.name) ? item.name[0] : item.name) || '';
      const email = (Array.isArray(item.email) ? item.email[0] : item.email) || '';
      const tels = Array.isArray(item.tel) ? item.tel : [item.tel];
      for (const t of tels) {
        const norm = normalizeTrPhone(t);
        if (norm) rawContacts.push({ name: String(displayName || norm).trim().slice(0, 48), phone: norm, email });
      }
    }
  } else {
    // Universal fallback for Desktop / iOS / Firefox / Edge: import standard .vcf (iCloud/Android) or .csv (Google Contacts)
    rawContacts = await pickContactsFileFallback();
  }

  return syncContactsBatchToSystem(rawContacts);
}

async function saveContactToPhoneBook(name, rawPhone, email = '') {
  const cleanName = String(name || '').trim().slice(0, 48);
  const cleanPhone = normalizeTrPhone(rawPhone) || String(rawPhone || '').trim();
  if (!cleanName || !cleanPhone) throw new Error('Geçerli isim ve telefon numarası gerekli.');

  if (typeof window !== 'undefined' && window.QuantroAndroid && typeof window.QuantroAndroid.saveContactToDevice === 'function') {
    const res = await new Promise((resolve, reject) => {
      let settled = false;
      const timer = setTimeout(() => {
        if (!settled) { settled = true; window.removeEventListener('quantro-device-contact-saved', onSaved); resolve({ ok: true, mode: 'direct' }); }
      }, 20000);
      function onSaved(ev) {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        window.removeEventListener('quantro-device-contact-saved', onSaved);
        const d = ev?.detail || {};
        if (!d.ok) { reject(new Error(d.error || 'Kişi cihaz rehberine kaydedilemedi.')); return; }
        resolve(d);
      }
      window.addEventListener('quantro-device-contact-saved', onSaved);
      window.QuantroAndroid.saveContactToDevice(cleanName, cleanPhone, String(email || ''));
    });
    showAppToast(res.mode === 'editor' ? 'Cihaz rehber ekranı açıldı.' : `${cleanName} telefon rehberine kaydedildi.`);
    return res;
  }

  // Web / iOS fallback: standard vCard 3.0 (.vcf) download opening directly in Contacts app
  const safeVcf = (v) => String(v || '').replace(/[\r\n;]/g, ' ').trim();
  const vcf = [
    'BEGIN:VCARD',
    'VERSION:3.0',
    `FN:${safeVcf(cleanName)}`,
    `N:;${safeVcf(cleanName)};;;`,
    `TEL;TYPE=CELL:${safeVcf(cleanPhone)}`,
    email ? `EMAIL;TYPE=INTERNET:${safeVcf(email)}` : '',
    'END:VCARD',
  ].filter(Boolean).join('\r\n');
  const blob = new Blob([vcf], { type: 'text/vcard;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `${cleanName.replace(/[^a-zA-Z0-9_-]/g, '_') || 'kisi'}.vcf`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1500);
  showAppToast(`${cleanName} için rehber kartı (.vcf) indirildi.`);
  return { ok: true, mode: 'vcard' };
}

function renderNewChatDeviceContacts(filterQuery = '') {
  const listEl = document.getElementById('nc-device-list');
  const statusEl = document.getElementById('nc-device-status');
  if (!listEl) return;
  const q = String(filterQuery || '').trim().toLowerCase();
  const filtered = cachedDeviceContacts.filter((c) => !q || c.name.toLowerCase().includes(q) || c.phone.includes(q) || (c.username && c.username.toLowerCase().includes(q)) || (c.email && c.email.toLowerCase().includes(q)));
  listEl.textContent = '';
  if (statusEl) {
    const regCount = filtered.filter((c) => c.registered).length;
    statusEl.textContent = filtered.length
      ? `${filtered.length} kişi bulundu (${regCount} kişi Quantro'da)`
      : 'Eşleşen kişi bulunamadı.';
  }
  for (const c of filtered.slice(0, 60)) {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'nc-dev-row';
    btn.setAttribute('role', 'listitem');
    btn.dataset.action = 'nc-pick-device-contact';
    btn.dataset.arg = c.phone;

    const meta = document.createElement('span');
    meta.className = 'nc-dev-meta';
    const nameEl = document.createElement('span');
    nameEl.className = 'nc-dev-name';
    nameEl.textContent = c.name;
    const phoneEl = document.createElement('span');
    phoneEl.className = 'nc-dev-phone';
    const metaParts = [c.phone];
    if (c.username) metaParts.push(`@${c.username}`);
    if (c.email) metaParts.push(c.email);
    phoneEl.textContent = metaParts.join(' · ');
    meta.appendChild(nameEl);
    meta.appendChild(phoneEl);

    const tag = document.createElement('span');
    tag.className = c.registered ? 'nc-dev-tag on-quantro' : 'nc-dev-tag';
    tag.textContent = c.registered ? 'Quantro · Sohbet' : 'Seç';

    btn.appendChild(meta);
    btn.appendChild(tag);
    listEl.appendChild(btn);
  }
}

export function normalizeUniversalTarget(raw) {
  const s = String(raw || '').trim();
  if (!s || s.length < 3 || s.length > 128) return null;
  if (/[<>`"'\\;]/.test(s)) return null;
  if (/^google:[a-zA-Z0-9._-]{8,64}$/.test(s)) return s;
  if (s.includes('@') && !s.startsWith('@')) {
    return /^[^@\s<>`]+@[^@\s<>`]+\.[^@\s<>`]+$/.test(s) ? s.toLowerCase() : null;
  }
  if (s.startsWith('@')) {
    const h = s.slice(1).toLowerCase();
    return /^[a-z0-9_]{3,24}$/.test(h) ? `@${h}` : null;
  }
  const phone = normalizeTrPhone(s);
  if (phone) return phone;
  const plain = s.toLowerCase();
  if (/^[a-z0-9_]{3,24}$/.test(plain)) return `@${plain}`;
  return null;
}

const SAVED_GOOGLE_ACCOUNTS_KEY = 'quantro_google_accounts_v1';

function loadRememberedGoogleAccounts() {
  const byEmail = new Map();
  try {
    const raw = localStorage.getItem(SAVED_GOOGLE_ACCOUNTS_KEY);
    const parsed = raw ? JSON.parse(raw) : [];
    if (Array.isArray(parsed)) {
      for (const item of parsed) {
        const email = String(item?.email || '').trim().toLowerCase();
        if (!email || !email.includes('@')) continue;
        byEmail.set(email, {
          email,
          name: String(item?.name || '').trim().slice(0, 40),
          lastUsed: Number(item?.lastUsed || 0),
        });
      }
    }
  } catch { /* ignore */ }
  try {
    if (typeof window !== 'undefined' && window.QuantroAndroid && typeof window.QuantroAndroid.getVisibleGoogleAccounts === 'function') {
      const nativeRaw = window.QuantroAndroid.getVisibleGoogleAccounts();
      const nativeList = JSON.parse(nativeRaw || '[]');
      if (Array.isArray(nativeList)) {
        for (const rawEmail of nativeList) {
          const email = String(rawEmail || '').trim().toLowerCase();
          if (!email || !email.includes('@')) continue;
          if (!byEmail.has(email)) {
            byEmail.set(email, { email, name: '', lastUsed: 0 });
          }
        }
      }
    }
  } catch { /* ignore */ }
  return Array.from(byEmail.values()).sort((a, b) => (b.lastUsed || 0) - (a.lastUsed || 0));
}

function rememberGoogleAccount(email, name = '') {
  const cleanEmail = String(email || '').trim().toLowerCase();
  if (!cleanEmail || !cleanEmail.includes('@')) return;
  try {
    const existing = loadRememberedGoogleAccounts().filter((a) => a.email !== cleanEmail);
    const cleanName = String(name || '').trim().slice(0, 40);
    existing.unshift({ email: cleanEmail, name: cleanName, lastUsed: Date.now() });
    localStorage.setItem(SAVED_GOOGLE_ACCOUNTS_KEY, JSON.stringify(existing.slice(0, 8)));
  } catch { /* ignore */ }
}

function formatGoogleDisplayName(email, savedName = '') {
  if (savedName && savedName.trim().length >= 2) return savedName.trim();
  const local = String(email || '').split('@')[0] || 'Google Hesabı';
  return local
    .replace(/[._-]+/g, ' ')
    .replace(/\b\w/g, (ch) => ch.toUpperCase())
    .slice(0, 32);
}

function renderQuantroGoogleAccountsList() {
  const listEl = document.getElementById('gs-accounts-list');
  if (!listEl) return 0;
  listEl.textContent = '';
  const accounts = loadRememberedGoogleAccounts();
  accounts.forEach((acc, idx) => {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'gs-account-row';
    btn.setAttribute('role', 'listitem');
    btn.dataset.action = 'google-oauth-pick-email';
    btn.dataset.arg = acc.email;

    const displayName = formatGoogleDisplayName(acc.email, acc.name);
    const av = document.createElement('span');
    av.className = 'gs-acc-avatar';
    av.setAttribute('aria-hidden', 'true');
    av.textContent = (displayName.charAt(0) || acc.email.charAt(0) || 'G').toUpperCase();

    const meta = document.createElement('span');
    meta.className = 'gs-acc-meta';
    const nameEl = document.createElement('span');
    nameEl.className = 'gs-acc-name';
    nameEl.textContent = displayName;
    const emailEl = document.createElement('span');
    emailEl.className = 'gs-acc-email';
    emailEl.textContent = acc.email;
    meta.appendChild(nameEl);
    meta.appendChild(emailEl);

    const chev = document.createElement('span');
    chev.className = 'gs-chevron';
    chev.setAttribute('aria-hidden', 'true');
    chev.textContent = '›';

    btn.appendChild(av);
    btn.appendChild(meta);
    btn.appendChild(chev);
    listEl.appendChild(btn);
  });
  return accounts.length;
}

function openQuantroGoogleSheet(statusText = 'Quantro Messenger ile güvenle devam et', email = '', busy = false) {
  const sheet = document.getElementById('google-signin-sheet');
  const statusEl = document.getElementById('gs-sheet-status');
  const emailEl = document.getElementById('gs-sheet-email');
  const progressEl = document.getElementById('gs-progress-bar');
  renderQuantroGoogleAccountsList();
  if (statusEl && statusText) statusEl.textContent = statusText;
  if (emailEl) {
    if (email) {
      emailEl.textContent = email;
      emailEl.classList.remove('hidden');
    } else {
      emailEl.textContent = '';
      emailEl.classList.add('hidden');
    }
  }
  if (progressEl) progressEl.classList.toggle('hidden', !busy);
  if (sheet) sheet.classList.remove('hidden');
}

function closeQuantroGoogleSheet() {
  const sheet = document.getElementById('google-signin-sheet');
  if (sheet) sheet.classList.add('hidden');
}

function suggestCleanUsername(email, name) {
  const base = String(email || '').split('@')[0] || String(name || '');
  const clean = base
    .toLowerCase()
    .replace(/ç/g, 'c').replace(/ğ/g, 'g').replace(/ı/g, 'i')
    .replace(/ö/g, 'o').replace(/ş/g, 's').replace(/ü/g, 'u')
    .replace(/[^a-z0-9_]+/g, '_')
    .replace(/^_+|_+$/g, '')
    .slice(0, 20);
  if (clean.length >= 3) return clean;
  return `quantro_${Math.floor(1000 + Math.random() * 8999)}`;
}

function openGoogleOnboardingPane(token, email = '', name = '') {
  if (!token) return;
  clearError('auth-error');
  const cleanEmail = String(email || '').trim().toLowerCase();
  const cleanName = String(name || '').trim().slice(0, 32);
  state.pendingGoogleOnboarding = {
    token: String(token),
    email: cleanEmail,
    name: cleanName,
    mergeMode: false,
  };
  document.getElementById('auth-entry-chrome')?.classList.add('hidden');
  document.getElementById('auth-pane-register')?.classList.add('hidden');
  document.getElementById('auth-pane-signin')?.classList.add('hidden');
  document.getElementById('demo-submit')?.classList.add('hidden');
  document.getElementById('google-onboarding-pane')?.classList.remove('hidden');

  const emailTxt = document.getElementById('gob-email-text');
  if (emailTxt) emailTxt.textContent = cleanEmail ? `${cleanEmail} doğrulandı` : 'Google hesabı doğrulandı';

  const phoneEl = document.getElementById('gob-phone');
  const nameEl = document.getElementById('gob-name');
  const userEl = document.getElementById('gob-username');
  const pwEl = document.getElementById('gob-password');
  const mergePwEl = document.getElementById('gob-merge-password');
  if (phoneEl) phoneEl.value = '';
  if (nameEl) nameEl.value = cleanName;
  if (userEl) userEl.value = suggestCleanUsername(cleanEmail, cleanName);
  if (pwEl) pwEl.value = '';
  if (mergePwEl) mergePwEl.value = '';

  document.getElementById('gob-new-fields')?.classList.remove('hidden');
  document.getElementById('gob-merge-wrap')?.classList.add('hidden');
  const submitBtn = document.getElementById('gob-submit');
  if (submitBtn) {
    submitBtn.disabled = false;
    submitBtn.textContent = 'Numarayı Bağla ve Devam Et';
  }
  phoneEl?.focus();
}

function closeGoogleOnboardingPane() {
  state.pendingGoogleOnboarding = null;
  clearError('auth-error');
  document.getElementById('google-onboarding-pane')?.classList.add('hidden');
  document.getElementById('auth-entry-chrome')?.classList.remove('hidden');
  document.getElementById('demo-submit')?.classList.remove('hidden');
  setAuthMode('register');
}

// ---------------- Login-Screen In-App Updater (OTA + Signed Native APK) ----------------
let authUpdateManifest = null;
let authUpdateAbortCtrl = null;
let authUpdateBusy = false;

function setAuthUpdaterProgress(percent, message, visible = true) {
  const wrap = document.getElementById('auth-upd-progress-wrap');
  const fill = document.getElementById('auth-upd-progress-fill');
  const txt = document.getElementById('auth-upd-progress-text');
  if (wrap) wrap.classList.toggle('hidden', !visible);
  if (fill) fill.style.width = `${Math.max(0, Math.min(100, Number(percent) || 0))}%`;
  if (txt && message) txt.textContent = String(message);
}

function renderAuthUpdaterState(manifest, { checking = false, error = '' } = {}) {
  const installed = getInstalledVersionInfo();
  const statusEl = document.getElementById('auth-upd-status');
  const versionsEl = document.getElementById('auth-upd-versions');
  const hlEl = document.getElementById('auth-upd-highlights');
  const otaBtn = document.getElementById('auth-upd-ota-btn');
  const apkBtn = document.getElementById('auth-upd-apk-btn');

  const isNative = isAndroidNativeBridge();
  const latestVer = manifest?.latest_version || APP_VERSION;
  const apkShellNewer = Boolean(manifest?.apk_shell_newer);
  const otaNewer = Boolean(manifest?.ota_update_available || manifest?.update_available);

  if (statusEl) {
    if (checking) {
      statusEl.textContent = 'Güncelleme sunucusu kontrol ediliyor...';
    } else if (error) {
      statusEl.textContent = error;
    } else if (otaNewer) {
      statusEl.textContent = `Yeni sürüm hazır: v${latestVer} (anında uygulama içi güncellenebilir).`;
    } else if (isNative && apkShellNewer) {
      statusEl.textContent = `Yeni Android APK paketi hazır (APK v${installed.apkVersion} → v${latestVer}).`;
    } else {
      statusEl.textContent = `Uygulama güncel (v${installed.version}).`;
    }
  }

  if (versionsEl) {
    const apkSize = manifest?.apk?.size_label ? ` · ${manifest.apk.size_label}` : '';
    const installedLine = isNative
      ? `v${installed.version} (APK v${installed.apkVersion})`
      : `v${installed.version}`;
    versionsEl.innerHTML = `
      <div class="auth-upd-row"><span>Kurulu sürüm</span><span class="auth-upd-val">${escapeHtml(installedLine)}</span></div>
      <div class="auth-upd-row"><span>Son sürüm</span><span class="auth-upd-val">v${escapeHtml(latestVer)}${escapeHtml(apkSize)}</span></div>
      <div class="auth-upd-row"><span>Platform</span><span class="auth-upd-val">${escapeHtml(installed.platformLabel)}</span></div>`;
  }

  if (hlEl) {
    const latestRelease = Array.isArray(manifest?.releases) ? manifest.releases[0] : null;
    const notes = Array.isArray(latestRelease?.highlights) ? latestRelease.highlights.slice(0, 3) : [];
    if (notes.length) {
      hlEl.innerHTML = notes.map((n) => `<li>${escapeHtml(String(n))}</li>`).join('');
      hlEl.classList.remove('hidden');
    } else {
      hlEl.classList.add('hidden');
    }
  }

  if (otaBtn) {
    otaBtn.disabled = authUpdateBusy || checking;
    otaBtn.textContent = otaNewer
      ? `v${latestVer} Uygulama İçi Güncelle (OTA)`
      : 'Uygulama İçi Yenile (OTA)';
    otaBtn.className = `btn ${(!isNative || !apkShellNewer || otaNewer) ? 'btn-primary' : 'btn-secondary'}`;
  }
  if (apkBtn) {
    apkBtn.disabled = authUpdateBusy || checking || !manifest?.apk?.url;
    apkBtn.textContent = isNative
      ? (apkShellNewer ? `Yeni APK'yı İndir ve Kur (v${latestVer})` : `Android APK Yeniden Kur (v${latestVer})`)
      : `Android APK İndir (v${latestVer})`;
    apkBtn.className = `btn ${(isNative && apkShellNewer && !otaNewer) ? 'btn-primary' : 'btn-secondary'}`;
  }
}

async function runAuthUpdaterCheck() {
  if (authUpdateBusy) return;
  renderAuthUpdaterState(authUpdateManifest, { checking: true });
  setAuthUpdaterProgress(0, '', false);
  try {
    const [res, sw] = await Promise.all([
      checkForAppUpdates({ channel: 'stable', seedBaseline: false }),
      checkPwaServiceWorkerUpdate().catch(() => ({ hasWaiting: false })),
    ]);
    authUpdateManifest = res;
    if (sw?.hasWaiting) authUpdateManifest = { ...res, update_available: true, ota_update_available: true };
    renderAuthUpdaterState(authUpdateManifest, { checking: false });
  } catch (err) {
    renderAuthUpdaterState(authUpdateManifest, { checking: false, error: err?.message || 'Güncelleme sunucusuna ulaşılamadı.' });
  }
}

function openAuthUpdaterSheet() {
  const sheet = document.getElementById('auth-update-sheet');
  if (!sheet) return;
  sheet.classList.remove('hidden');
  void runAuthUpdaterCheck();
}

function closeAuthUpdaterSheet() {
  if (authUpdateAbortCtrl) {
    try { authUpdateAbortCtrl.abort(); } catch { /* ignore */ }
    authUpdateAbortCtrl = null;
  }
  authUpdateBusy = false;
  document.getElementById('auth-update-sheet')?.classList.add('hidden');
}

async function runAuthApplyOta() {
  if (authUpdateBusy) return;
  authUpdateBusy = true;
  authUpdateAbortCtrl = new AbortController();
  renderAuthUpdaterState(authUpdateManifest);
  setAuthUpdaterProgress(6, 'Uygulama içi güncelleme başlatılıyor...', true);
  try {
    const result = await applyOtaInAppUpdate({
      manifest: authUpdateManifest,
      signal: authUpdateAbortCtrl.signal,
      onProgress: (p) => {
        setAuthUpdaterProgress(p?.percent ?? 15, p?.message || 'İndiriliyor...', true);
      },
    });
    window.dispatchEvent(new CustomEvent('quantro-update-cleared'));
    showAppToast(`v${result.version} uygulandı, yeniden başlatılıyor...`);
    setTimeout(() => result.reloadNow(), 550);
  } catch (err) {
    if (err?.name !== 'AbortError') {
      setAuthUpdaterProgress(0, err?.message || 'OTA güncellemesi uygulanamadı.', true);
      showAppToast(err?.message || 'OTA güncellemesi uygulanamadı.', true);
    }
  } finally {
    authUpdateBusy = false;
    authUpdateAbortCtrl = null;
    renderAuthUpdaterState(authUpdateManifest);
  }
}

async function runAuthInstallApk() {
  if (authUpdateBusy) return;
  const manifest = authUpdateManifest || await checkForAppUpdates({ channel: 'stable' }).catch(() => null);
  if (!manifest?.apk?.url) {
    showAppToast('APK indirme bağlantısı bulunamadı.', true);
    return;
  }
  authUpdateManifest = manifest;
  authUpdateBusy = true;
  authUpdateAbortCtrl = new AbortController();
  renderAuthUpdaterState(authUpdateManifest);
  setAuthUpdaterProgress(4, 'İmzalı APK paketi indiriliyor...', true);
  try {
    await downloadAndVerifyApk({
      url: manifest.apk.url,
      filename: manifest.apk.filename || `quantro-messenger-v${manifest.latest_version}.apk`,
      expectedSha256: manifest.apk.sha256 || '',
      version: manifest.latest_version || APP_VERSION,
      signal: authUpdateAbortCtrl.signal,
      onProgress: (p) => {
        const msg = p?.message || (p?.status === 'verifying' ? 'SHA-256 doğrulanıyor...' : `APK indiriliyor (%${p?.percent ?? 0})...`);
        setAuthUpdaterProgress(p?.percent ?? 10, msg, true);
      },
    });
    window.dispatchEvent(new CustomEvent('quantro-update-cleared'));
    showAppToast(isAndroidNativeBridge() ? 'APK doğrulandı, Android kurulum ekranı açılıyor.' : 'APK doğrulandı ve indirildi.');
  } catch (err) {
    if (err?.name !== 'AbortError') {
      setAuthUpdaterProgress(0, err?.message || 'APK indirilemedi.', true);
      showAppToast(err?.message || 'APK indirilemedi.', true);
    }
  } finally {
    authUpdateBusy = false;
    authUpdateAbortCtrl = null;
    renderAuthUpdaterState(authUpdateManifest);
  }
}

async function handleSubmitGoogleOnboarding() {
  clearError('auth-error');
  const ob = state.pendingGoogleOnboarding;
  if (!ob?.token) {
    closeGoogleOnboardingPane();
    showError('auth-error', 'Google doğrulama oturumu bulunamadı. Lütfen Google ile tekrar devam et.');
    return;
  }
  const phoneRaw = document.getElementById('gob-phone')?.value.trim() || '';
  const phone = normalizeTrPhone(phoneRaw);
  if (!phone) {
    showError('auth-error', 'Geçerli bir Türkiye telefon numarası gir (5xx xxx xx xx).');
    document.getElementById('gob-phone')?.focus();
    return;
  }
  const mergePassword = ob.mergeMode ? (document.getElementById('gob-merge-password')?.value || '') : '';
  if (ob.mergeMode && !mergePassword) {
    showError('auth-error', 'Bu numaradaki mevcut hesabına Google hesabını bağlamak için şifreni gir.');
    document.getElementById('gob-merge-password')?.focus();
    return;
  }

  const displayName = document.getElementById('gob-name')?.value.trim() || ob.name || '';
  const username = (document.getElementById('gob-username')?.value.trim() || '').replace(/^@+/, '').toLowerCase();
  const password = document.getElementById('gob-password')?.value || '';

  const btn = document.getElementById('gob-submit');
  if (btn) { btn.disabled = true; btn.textContent = ob.mergeMode ? 'Hesap bağlanıyor...' : 'Doğrulanıyor...'; }
  try {
    const res = await apiFetch('/api/auth', {
      method: 'POST',
      body: {
        action: 'complete_google_onboarding',
        onboardingToken: ob.token,
        phone,
        display_name: displayName,
        username,
        password,
        merge_password: mergePassword,
      },
    });
    if (!res?.ok || !res?.user) {
      throw new Error(res?.error || 'Telefon bağlama tamamlanamadı.');
    }
    if (res.user.google_email || ob.email) {
      rememberGoogleAccount(res.user.google_email || ob.email, res.user.display_name || displayName);
    }
    try { window.QuantroAndroid?.flushCookies?.(); } catch { /* ignore */ }
    closeGoogleOnboardingPane();
    state.demoMode = false;
    state.user = res.user;
    state.otpVerified = true;
    identityReadyPromise = identityReadyPromise || initQuantumIdentity(4096).catch(() => {});
    await loadRooms().catch(() => {});
    await enterMainScreen();
    setTimeout(() => showAppToast(
      res.merged
        ? 'Google hesabın mevcut telefon hesabına bağlandı.'
        : 'Tek hesabın oluşturuldu ve telefon numaran bağlandı.',
    ), 400);
  } catch (err) {
    if (err?.code === 'PHONE_ALREADY_HAS_GOOGLE') {
      ob.mergeMode = false;
      document.getElementById('gob-merge-wrap')?.classList.add('hidden');
      document.getElementById('gob-new-fields')?.classList.remove('hidden');
      showError('auth-error', err.message || 'Bu telefon numarası zaten başka bir Gmail hesabına bağlı.');
      return;
    }
    if (err?.code === 'PHONE_EXISTS_VERIFY_PASSWORD') {
      ob.mergeMode = true;
      document.getElementById('gob-new-fields')?.classList.add('hidden');
      document.getElementById('gob-merge-wrap')?.classList.remove('hidden');
      if (btn) btn.textContent = 'Mevcut Hesaba Bağla ve Giriş Yap';
      showError('auth-error', err.message || 'Bu numara zaten kayıtlı. Google hesabını bağlamak için mevcut şifreni gir.');
      document.getElementById('gob-merge-password')?.focus();
      return;
    }
    if (err?.code === 'ONBOARDING_EXPIRED' || err?.code === 'ONBOARDING_REPLAYED') {
      closeGoogleOnboardingPane();
      showError('auth-error', err.message);
      return;
    }
    showError('auth-error', err?.message || 'İşlem tamamlanamadı. Bilgilerini kontrol et.');
  } finally {
    if (btn && state.pendingGoogleOnboarding) {
      btn.disabled = false;
      btn.textContent = state.pendingGoogleOnboarding.mergeMode ? 'Mevcut Hesaba Bağla ve Giriş Yap' : 'Numarayı Bağla ve Devam Et';
    }
  }
}

if (typeof window !== 'undefined') {
  window.__quantroGoogleAuthEvent = (phase, detail) => {
    if (phase === 'verifying') {
      if (detail) rememberGoogleAccount(String(detail));
      openQuantroGoogleSheet('Seçilen Google hesabı doğrulanıyor...', String(detail || ''), true);
    } else if (phase === 'picking') {
      openQuantroGoogleSheet('Cihazınızdaki Gmail hesapları açılıyor...', '', true);
    } else if (phase === 'cancelled') {
      const count = renderQuantroGoogleAccountsList();
      if (count > 0) {
        openQuantroGoogleSheet('Quantro Messenger ile güvenle devam et', '', false);
      } else {
        closeQuantroGoogleSheet();
      }
    } else if (phase === 'closed') {
      openQuantroGoogleSheet('Devam etmek için bir Google hesabı seçin.', String(detail || ''), false);
    }
  };

  window.__quantroGoogleNativeToken = async (idToken, email) => {
    try {
      clearError('auth-error');
      if (email) rememberGoogleAccount(String(email));
      if (state.googleAuthPurpose === 'change_google') {
        openQuantroGoogleSheet('Bağlı Gmail hesabınız değiştiriliyor...', String(email || ''), true);
        const res = await apiFetch('/api/auth', {
          method: 'POST',
          body: {
            action: 'google_native_change',
            id_token: String(idToken || ''),
            changeGrant: state.pendingGoogleChangeGrant || '',
          },
        });
        if (!res?.ok) throw new Error(res?.error || 'Gmail değiştirilemedi.');
        if (res.user && state.user) Object.assign(state.user, res.user);
        if (res.email || email) rememberGoogleAccount(res.email || email, state.user?.display_name || '');
        try { window.QuantroAndroid?.flushCookies?.(); } catch { /* ignore */ }
        closeQuantroGoogleSheet();
        state.googleAuthPurpose = 'login';
        state.pendingGoogleChangeGrant = null;
        showAppToast('Bağlı Gmail hesabın başarıyla değiştirildi.');
        if (wpSettings && typeof wpSettings.open === 'function') wpSettings.open('account:change_gmail');
        return;
      }
      if (state.googleAuthPurpose === 'link_google') {
        openQuantroGoogleSheet('Google hesabınız mevcut hesabınıza bağlanıyor...', String(email || ''), true);
        const res = await apiFetch('/api/auth', {
          method: 'POST',
          body: { action: 'google_native_link', id_token: String(idToken || '') },
        });
        if (!res?.ok) throw new Error(res?.error || 'Google hesabı bağlanamadı.');
        if (res.user && state.user) Object.assign(state.user, res.user);
        closeQuantroGoogleSheet();
        state.googleAuthPurpose = 'login';
        showAppToast('Google hesabın tek kimliğine güvenle bağlandı.');
        if (wpSettings && typeof wpSettings.open === 'function') wpSettings.open('account:linked_identities');
        return;
      }
      if (state.googleAuthPurpose === 'reset_password') {
        openQuantroGoogleSheet('Google hesabınız şifre sıfırlama için doğrulanıyor...', String(email || ''), true);
        const res = await apiFetch('/api/auth', {
          method: 'POST',
          body: { action: 'google_native_reset_verify', id_token: String(idToken || '') },
        });
        if (!res?.ok || !res?.resetGrant) {
          throw new Error(res?.error || 'Google kimlik doğrulaması tamamlanamadı.');
        }
        closeQuantroGoogleSheet();
        state.googleAuthPurpose = 'login';
        applyGoogleResetGrantUI(res.resetGrant, res.email || email || '');
        showAppToast('Google hesabın doğrulandı. Şimdi yeni şifreni belirle.');
        return;
      }
      openQuantroGoogleSheet('Google hesabınız güvenle doğrulanıyor...', String(email || ''), true);
      const res = await apiFetch('/api/auth', {
        method: 'POST',
        body: { action: 'google_native_login', id_token: String(idToken || '') },
      });
      if (res?.ok && res?.needs_phone && res?.onboardingToken) {
        closeQuantroGoogleSheet();
        state.googleAuthPurpose = 'login';
        show('screen-auth');
        openGoogleOnboardingPane(
          res.onboardingToken,
          res.googleProfile?.email || email || '',
          res.googleProfile?.name || '',
        );
        showAppToast('Google doğrulandı. Devam etmek için telefon numaranı bağla.');
        return;
      }
      if (!res?.ok || !res?.user) {
        throw new Error(res?.error || 'Google kimlik doğrulaması tamamlanamadı.');
      }
      if (res.user.google_email || email) {
        rememberGoogleAccount(res.user.google_email || email, res.user.display_name || '');
      }
      try { window.QuantroAndroid?.flushCookies?.(); } catch { /* ignore */ }
      closeQuantroGoogleSheet();
      state.demoMode = false;
      state.user = res.user;
      state.otpVerified = true;
      identityReadyPromise = identityReadyPromise || initQuantumIdentity(4096).catch(() => {});
      await loadRooms().catch(() => {});
      await enterMainScreen();
      setTimeout(() => showAppToast('Google hesabınla güvenle giriş yapıldı.'), 400);
    } catch (err) {
      closeQuantroGoogleSheet();
      state.googleAuthPurpose = 'login';
      const msg = err?.message || 'Google doğrulaması tamamlanamadı. Lütfen tekrar deneyin.';
      showError('auth-error', msg);
      try { showAppToast(msg); } catch { /* ignore */ }
    }
  };
}

function setResetChannelUI(ch) {
  const safe = ch === 'google' ? 'google' : 'email';
  state.resetChannel = safe;
  state.resetOtpToken = null;
  document.getElementById('reset-ch-google')?.classList.toggle('active', safe === 'google');
  document.getElementById('reset-ch-email')?.classList.toggle('active', safe === 'email');
  document.getElementById('reset-ch-google')?.setAttribute('aria-selected', safe === 'google' ? 'true' : 'false');
  document.getElementById('reset-ch-email')?.setAttribute('aria-selected', safe === 'email' ? 'true' : 'false');
  document.getElementById('reset-google-wrap')?.classList.toggle('hidden', safe !== 'google');
  document.getElementById('reset-email-wrap')?.classList.toggle('hidden', safe !== 'email');
  document.getElementById('reset-otp-field-wrap')?.classList.toggle('hidden', safe !== 'email');
  document.getElementById('reset-sms-status')?.classList.add('hidden');
  const caps = state.authCapabilities || {};
  document.getElementById('reset-email-provider-note')?.classList.toggle('hidden', caps.emailOtpConfigured !== false);
}

async function launchGoogleLinkFlow() {
  state.googleAuthPurpose = 'link_google';
  if (typeof window !== 'undefined' && window.QuantroAndroid) {
    if (typeof window.QuantroAndroid.startNativeGoogleLink === 'function') {
      try {
        const nonceRes = await apiFetch('/api/auth', { method: 'POST', body: { action: 'google_native_nonce' } });
        if (nonceRes?.ok && nonceRes?.clientId && nonceRes?.nonceHash) {
          window.QuantroAndroid.startNativeGoogleLink(nonceRes.clientId, nonceRes.nonceHash);
          return;
        }
      } catch { /* fall through */ }
    }
    if (typeof window.QuantroAndroid.openGoogleOAuthSheet === 'function') {
      window.QuantroAndroid.openGoogleOAuthSheet('https://quantro-messenger.vercel.app/api/auth?action=google_start&client=android_tab&mode=link_google');
      return;
    }
  }
  window.location.assign('/api/auth?action=google_start&mode=link_google');
}

async function launchGoogleChangeFlow(currentPassword) {
  const btn = document.getElementById('wp-change-gmail-btn');
  if (btn) { btn.disabled = true; btn.textContent = 'Şifre doğrulanıyor...'; }
  try {
    const authRes = await apiFetch('/api/auth', {
      method: 'POST',
      body: { action: 'authorize_google_change', current_password: String(currentPassword || '') },
    });
    if (!authRes?.ok || !authRes?.changeGrant) {
      throw new Error(authRes?.error || 'Şifre doğrulaması başarısız.');
    }
    state.pendingGoogleChangeGrant = authRes.changeGrant;
    state.googleAuthPurpose = 'change_google';
    if (typeof window !== 'undefined' && window.QuantroAndroid) {
      if (typeof window.QuantroAndroid.startNativeGoogleChange === 'function') {
        try {
          const nonceRes = await apiFetch('/api/auth', { method: 'POST', body: { action: 'google_native_nonce' } });
          if (nonceRes?.ok && nonceRes?.clientId && nonceRes?.nonceHash) {
            window.QuantroAndroid.startNativeGoogleChange(nonceRes.clientId, nonceRes.nonceHash, authRes.changeGrant);
            return;
          }
        } catch { /* fall through */ }
      }
      if (typeof window.QuantroAndroid.openGoogleOAuthSheet === 'function') {
        window.QuantroAndroid.openGoogleOAuthSheet(
          `https://quantro-messenger.vercel.app/api/auth?action=google_start&client=android_tab&mode=change_google&grant=${encodeURIComponent(authRes.changeGrant)}`,
        );
        return;
      }
    }
    window.location.assign(`/api/auth?action=google_start&mode=change_google&grant=${encodeURIComponent(authRes.changeGrant)}`);
  } catch (err) {
    state.googleAuthPurpose = 'login';
    state.pendingGoogleChangeGrant = null;
    showAppToast(err?.message || 'Gmail değiştirme başlatılamadı.', true);
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.textContent = state.user?.google_email ? 'Şifreyi Doğrula ve Yeni Gmail Seç' : 'Şifreyi Doğrula ve Gmail Bağla';
    }
  }
}

function applyGoogleResetGrantUI(resetGrant, email) {
  state.resetGoogleGrant = resetGrant;
  state.resetGoogleEmail = email || '';
  setAuthMode('signin');
  const pane = document.getElementById('auth-reset-pane');
  if (pane) pane.classList.remove('hidden');
  setResetChannelUI('google');
  const verBox = document.getElementById('reset-google-verified');
  const verTxt = document.getElementById('reset-google-verified-text');
  if (verTxt) verTxt.textContent = email ? `${email} doğrulandı` : 'Google hesabı doğrulandı';
  if (verBox) verBox.classList.remove('hidden');
  document.getElementById('reset-new-password')?.focus();
}

async function launchGooglePasswordResetFlow() {
  clearError('auth-error');
  state.googleAuthPurpose = 'reset_password';
  openQuantroGoogleSheet('Şifre sıfırlama için Google hesabınızı seçin...', '', true);
  if (typeof window !== 'undefined' && window.QuantroAndroid) {
    if (typeof window.QuantroAndroid.startNativeGoogleReset === 'function') {
      try {
        const nonceRes = await apiFetch('/api/auth', { method: 'POST', body: { action: 'google_native_nonce' } });
        if (nonceRes?.ok && nonceRes?.clientId && nonceRes?.nonceHash) {
          window.QuantroAndroid.startNativeGoogleReset(nonceRes.clientId, nonceRes.nonceHash);
          return;
        }
      } catch { /* fall through */ }
    }
    if (typeof window.QuantroAndroid.openGoogleOAuthSheet === 'function') {
      window.QuantroAndroid.openGoogleOAuthSheet('https://quantro-messenger.vercel.app/api/auth?action=google_start&client=android_tab&mode=reset_password');
      return;
    }
    if (typeof window.QuantroAndroid.openExternalUrl === 'function') {
      window.QuantroAndroid.openExternalUrl('https://quantro-messenger.vercel.app/api/auth?action=google_start&client=android&mode=reset_password');
      return;
    }
  }
  window.location.assign('/api/auth?action=google_start&mode=reset_password');
}

async function launchNativeGoogleCredentialFlow() {
  clearError('auth-error');
  state.googleAuthPurpose = 'login';
  openQuantroGoogleSheet('Cihazınızdaki Gmail hesapları açılıyor...', '', true);
  if (typeof window !== 'undefined' && window.QuantroAndroid) {
    if (typeof window.QuantroAndroid.startNativeGoogleSignIn === 'function') {
      try {
        const nonceRes = await apiFetch('/api/auth', { method: 'POST', body: { action: 'google_native_nonce' } });
        if (nonceRes?.ok && nonceRes?.clientId && nonceRes?.nonceHash) {
          window.QuantroAndroid.startNativeGoogleSignIn(nonceRes.clientId, nonceRes.nonceHash);
          return;
        }
      } catch {
        // Fall through cleanly to native picker / OAuth sheet
      }
    }
    if (typeof window.QuantroAndroid.openNativeGooglePicker === 'function') {
      window.QuantroAndroid.openNativeGooglePicker();
      return;
    }
    if (typeof window.QuantroAndroid.openGoogleOAuthSheet === 'function') {
      window.QuantroAndroid.openGoogleOAuthSheet('https://quantro-messenger.vercel.app/api/auth?action=google_start&client=android_tab');
      return;
    }
    if (typeof window.QuantroAndroid.openExternalUrl === 'function') {
      window.QuantroAndroid.openExternalUrl('https://quantro-messenger.vercel.app/api/auth?action=google_start&client=android');
      return;
    }
  }
  window.location.assign('/api/auth?action=google_start');
}

async function startQuantroGoogleSignInFlow(forcePicker = false) {
  clearError('auth-error');
  const count = renderQuantroGoogleAccountsList();
  if (!forcePicker && count > 0) {
    openQuantroGoogleSheet('Quantro Messenger ile güvenle devam et', '', false);
    return;
  }
  await launchNativeGoogleCredentialFlow();
}

async function signInWithPickedGoogleEmail(email) {
  const clean = String(email || '').trim().toLowerCase();
  if (!clean) return launchNativeGoogleCredentialFlow();
  clearError('auth-error');
  rememberGoogleAccount(clean);
  openQuantroGoogleSheet('Seçilen Google hesabı doğrulanıyor...', clean, true);
  if (typeof window !== 'undefined' && window.QuantroAndroid) {
    if (typeof window.QuantroAndroid.startNativeGoogleSignIn === 'function'
        && typeof window.QuantroAndroid.supportsNativeGoogleCredentialManager === 'function'
        && window.QuantroAndroid.supportsNativeGoogleCredentialManager()) {
      try {
        const nonceRes = await apiFetch('/api/auth', { method: 'POST', body: { action: 'google_native_nonce' } });
        if (nonceRes?.ok && nonceRes?.clientId && nonceRes?.nonceHash) {
          window.QuantroAndroid.startNativeGoogleSignIn(nonceRes.clientId, nonceRes.nonceHash);
          return;
        }
      } catch { /* fall through */ }
    }
    if (typeof window.QuantroAndroid.signInWithGoogleHint === 'function') {
      window.QuantroAndroid.signInWithGoogleHint(clean);
      return;
    }
    if (typeof window.QuantroAndroid.openGoogleOAuthSheet === 'function') {
      window.QuantroAndroid.openGoogleOAuthSheet(`https://quantro-messenger.vercel.app/api/auth?action=google_start&client=android_tab&login_hint=${encodeURIComponent(clean)}`);
      return;
    }
  }
  window.location.assign(`/api/auth?action=google_start&login_hint=${encodeURIComponent(clean)}`);
}

function startOtpCountdown(btn, seconds, idleLabel, timerKind) {
  if (!btn) return;
  let remain = Math.max(1, Number(seconds) || 60);
  const clearPrev = () => {
    if (timerKind === 'reset' && resetOtpCooldownTimer) { clearInterval(resetOtpCooldownTimer); resetOtpCooldownTimer = null; }
    if (timerKind === 'reg' && regOtpCooldownTimer) { clearInterval(regOtpCooldownTimer); regOtpCooldownTimer = null; }
  };
  clearPrev();
  btn.disabled = true;
  btn.textContent = `${remain} sn`;
  const id = setInterval(() => {
    remain -= 1;
    if (remain <= 0) {
      clearPrev();
      btn.disabled = false;
      btn.textContent = idleLabel;
    } else {
      btn.textContent = `${remain} sn`;
    }
  }, 1000);
  if (timerKind === 'reset') resetOtpCooldownTimer = id;
  else regOtpCooldownTimer = id;
}

async function handleRequestOtp() {
  clearError('auth-error');
  const phone = normalizeTrPhone(document.getElementById('auth-id').value.trim());
  if (!phone) { showError('auth-error', 'SMS kodu için geçerli bir telefon numarası gir (+90 5xx xxx xx xx).'); return; }
  const btn = document.getElementById('otp-req-btn');
  btn.disabled = true; btn.textContent = '...';
  try {
    const json = await apiFetch('/api/otp', { method: 'POST', body: { action: 'request', phone, purpose: 'register' } });
    state.otpToken = json.token;
    document.getElementById('otp-box').classList.remove('hidden');
    const hint = document.getElementById('otp-preview-hint');
    if (json.previewCode) {
      hint.textContent = `(Test Kodu: ${json.previewCode})`;
      document.getElementById('auth-otp').value = json.previewCode;
    } else {
      hint.textContent = `(${json.maskedPhone || phone} SMS gönderildi)`;
    }
    startOtpCountdown(btn, json.cooldownSec || 60, 'SMS Kodu', 'reg');
  } catch (err) {
    btn.disabled = false; btn.textContent = 'SMS Kodu';
    showError('auth-error', err.message || 'SMS kodu gönderilemedi.');
  }
}

async function handleRegister() {
  clearError('auth-error');
  const name = document.getElementById('auth-name').value.trim();
  const username = (document.getElementById('auth-username')?.value.trim() || '').replace(/^@+/, '').toLowerCase();
  const phone = normalizeTrPhone(document.getElementById('auth-id').value.trim());
  const recoveryEmail = (document.getElementById('auth-email')?.value.trim() || '').toLowerCase();
  const password = document.getElementById('auth-password')?.value || '';
  const about = document.getElementById('auth-about')?.value.trim() || 'Müsait';
  const btn = document.getElementById('auth-submit');

  if (name.length < 2) { showError('auth-error', 'Lütfen isim soyisim gir (en az 2 karakter).'); setStep(1, 'error'); return; }
  if (!/^[a-z0-9_]{3,24}$/.test(username)) { showError('auth-error', 'Kullanıcı adı 3-24 karakter olmalı ve sadece küçük harf, rakam veya _ içermelidir.'); setStep(1, 'error'); return; }
  if (!phone) { showError('auth-error', 'Geçerli bir telefon numarası gir (5xx xxx xx xx).'); setStep(1, 'error'); return; }
  if (recoveryEmail && !/^[^@\s<>`]+@[^@\s<>`]+\.[^@\s<>`]+$/.test(recoveryEmail)) { showError('auth-error', 'Geçerli bir kurtarma e-posta adresi gir (ör. ad@gmail.com).'); setStep(1, 'error'); return; }
  if (password.length < 8) { showError('auth-error', 'Hesap güvenliği için en az 8 karakterlik bir şifre belirle.'); setStep(1, 'error'); return; }

  setStep(1, 'done'); setLine('1-2', true); setStep(2, 'active');
  btn.disabled = true; btn.textContent = 'Kayıt oluşturuluyor...';
  try {
    identityReadyPromise = identityReadyPromise || initQuantumIdentity(4096).catch(() => {});
    const otpCode = state.otpToken ? document.getElementById('auth-otp').value.trim() : null;
    const res = await apiFetch('/api/auth', {
      method: 'POST',
      body: {
        action: 'register',
        phone,
        recovery_email: recoveryEmail || undefined,
        password,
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
    btn.disabled = false; btn.textContent = 'Kayıt Ol ve Başla';
  }
}

async function handlePhoneSignIn() {
  clearError('auth-error');
  const rawInput = document.getElementById('signin-phone')?.value.trim() || '';
  const password = document.getElementById('signin-password')?.value || '';
  const phone = normalizeTrPhone(rawInput);
  const emailLogin = !phone && /^[^@\s<>`]+@[^@\s<>`]+\.[^@\s<>`]+$/.test(rawInput) ? rawInput.toLowerCase() : null;
  const loginIdentifier = phone || emailLogin;
  const btn = document.getElementById('signin-submit');
  if (!loginIdentifier) { showError('auth-error', 'Geçerli bir telefon numarası (5xx xxx xx xx) veya e-posta adresi gir.'); setStep(1, 'error'); return; }

  btn.disabled = true; btn.textContent = 'Giriş yapılıyor...';
  try {
    identityReadyPromise = identityReadyPromise || initQuantumIdentity(4096).catch(() => {});
    const res = await apiFetch('/api/auth', { method: 'POST', body: { action: 'login_phone', identifier: loginIdentifier, phone: loginIdentifier, password } });
    state.demoMode = false;
    state.user = res.user;
    state.otpVerified = !!res.user?.otp_verified;
    await enterMainScreen();
  } catch (err) {
    setStep(2, 'error');
    if (err.status === 404) {
      showError('auth-error', err.message);
      const regPhone = document.getElementById('auth-id');
      if (regPhone && phone) regPhone.value = rawInput;
      setAuthMode('register');
    } else {
      showError('auth-error', err.message || 'Giriş başarısız.');
    }
  } finally {
    btn.disabled = false; btn.textContent = 'Giriş Yap';
  }
}

async function tryAutoRestoreSession() {
  if (typeof window === 'undefined') return false;
  const startedAt = Date.now();
  const MAX_SPLASH_MS = 1150; // + 110ms finish beat + 200ms fade <= 1.46s HARD MAX!
  const MIN_SPLASH_MS = 520;

  requestAnimationFrame(() => setSplashProgress(38));

  // Warm up RSA-4096 identity in parallel while server verifies HttpOnly cookie
  identityReadyPromise = initQuantumIdentity(4096).catch(() => {});

  // Seamless Android APK Chrome -> WebView OAuth 2.0 single-use encrypted handoff
  const bootQs = new URLSearchParams(window.location.search);
  const oauthHandoff = bootQs.get('oauth_handoff');
  const bootGoogleOnboarding = bootQs.get('google_onboarding');
  const bootGobEmail = bootQs.get('email') || '';
  const bootGobName = bootQs.get('name') || '';
  const bootResetGrant = bootQs.get('reset_grant');
  const bootResetEmail = bootQs.get('reset_email') || '';
  const hadGoogleOk = bootQs.get('auth') === 'google_ok';
  const initialOauthErr = bootQs.get('auth_error');
  let oauthHandoffRedeemed = false;
  let redeemedUser = null;
  let oauthRedeemError = null;
  if (bootGoogleOnboarding) {
    const isNativeApk = Boolean(typeof window !== 'undefined' && window.QuantroAndroid && typeof window.QuantroAndroid.isNativeApp === 'function' && window.QuantroAndroid.isNativeApp());
    if (!isNativeApk && bootQs.get('client') === 'android' && /Android/i.test(navigator.userAgent || '')) {
      window.location.href = `intent://quantro-messenger.vercel.app/?google_onboarding=${encodeURIComponent(bootGoogleOnboarding)}&email=${encodeURIComponent(bootGobEmail)}&name=${encodeURIComponent(bootGobName)}#Intent;scheme=https;package=com.quantro.messenger;end`;
    } else {
      try { window.history.replaceState({}, '', window.location.pathname); } catch { /* ignore */ }
    }
  }
  if (bootResetGrant) {
    const isNativeApk = Boolean(typeof window !== 'undefined' && window.QuantroAndroid && typeof window.QuantroAndroid.isNativeApp === 'function' && window.QuantroAndroid.isNativeApp());
    if (!isNativeApk && bootQs.get('client') === 'android' && /Android/i.test(navigator.userAgent || '')) {
      window.location.href = `intent://quantro-messenger.vercel.app/?reset_grant=${encodeURIComponent(bootResetGrant)}&reset_email=${encodeURIComponent(bootResetEmail)}#Intent;scheme=https;package=com.quantro.messenger;end`;
    } else {
      try { window.history.replaceState({}, '', window.location.pathname); } catch { /* ignore */ }
    }
  }
  if (oauthHandoff) {
    const isNativeApk = Boolean(typeof window !== 'undefined' && window.QuantroAndroid && typeof window.QuantroAndroid.isNativeApp === 'function' && window.QuantroAndroid.isNativeApp());
    if (!isNativeApk && bootQs.get('client') === 'android' && /Android/i.test(navigator.userAgent || '')) {
      // Bounce Chrome directly back into Quantro Android APK with the single-use encrypted handoff token
      window.location.href = `intent://quantro-messenger.vercel.app/?oauth_handoff=${encodeURIComponent(oauthHandoff)}#Intent;scheme=https;package=com.quantro.messenger;end`;
    } else {
      try {
        const redeemRes = await apiFetch('/api/auth', { method: 'POST', body: { action: 'redeem_oauth_handoff', token: oauthHandoff } });
        if (redeemRes?.ok && redeemRes?.user) {
          redeemedUser = redeemRes.user;
          oauthHandoffRedeemed = true;
          try { window.QuantroAndroid?.flushCookies?.(); } catch { /* ignore */ }
        }
      } catch (err) {
        oauthRedeemError = err?.message || 'Google oturumu aktarılamadı. Lütfen tekrar deneyin.';
      }
      try { window.history.replaceState({}, '', window.location.pathname); } catch { /* ignore */ }
    }
  }

  const persistedUser = await loadPersistedSession();
  const user = persistedUser || redeemedUser;
  setSplashProgress(74);

  if (!user || bootResetGrant || bootGoogleOnboarding) {
    const waitMs = Math.max(0, Math.min(MIN_SPLASH_MS, MAX_SPLASH_MS) - (Date.now() - startedAt));
    if (waitMs > 0) await new Promise((r) => setTimeout(r, waitMs));
    show('screen-auth');
    if (bootGoogleOnboarding) {
      openGoogleOnboardingPane(bootGoogleOnboarding, bootGobEmail, bootGobName);
      setTimeout(() => showAppToast('Google doğrulandı. Devam etmek için telefon numaranı bağla.'), 300);
      return false;
    }
    if (state.pendingGoogleOnboarding?.token) {
      openGoogleOnboardingPane(
        state.pendingGoogleOnboarding.token,
        state.pendingGoogleOnboarding.email,
        state.pendingGoogleOnboarding.name,
      );
      setTimeout(() => showAppToast('Hesabını tek kimliğe geçirmek için telefon numaranı bağla.'), 300);
      return false;
    }
    if (bootResetGrant) {
      applyGoogleResetGrantUI(bootResetGrant, bootResetEmail);
      setTimeout(() => showAppToast('Google hesabın doğrulandı. Şimdi yeni şifreni belirle.'), 300);
      return false;
    }
    const authQs = new URLSearchParams(window.location.search);
    const oauthErr = initialOauthErr || authQs.get('auth_error');
    if (oauthErr || oauthRedeemError) {
      const errMap = {
        google_not_configured: 'Google ile giriş için sunucuda GOOGLE_CLIENT_ID ve GOOGLE_CLIENT_SECRET tanımlanmalıdır.',
        google_cancelled: 'Google ile giriş iptal edildi.',
        google_invalid_state: 'Oturum doğrulama süresi doldu. Lütfen Google ile tekrar deneyin.',
        google_csrf_blocked: 'Güvenlik doğrulaması başarısız (OAuth CSRF koruması). Lütfen tekrar deneyin.',
        google_unverified: 'Google hesabınızın e-posta adresi doğrulanmamış.',
        google_token_failed: 'Google kimlik doğrulama jetonu alınamadı. Lütfen tekrar deneyin.',
        google_db_error: 'Google hesabınız veritabanına kaydedilirken geçici bir hata oluştu. Lütfen tekrar deneyin.',
        google_callback_error: 'Google giriş yanıtı işlenemedi. Lütfen tekrar deneyin.',
        google_same_account: 'Seçtiğin Gmail zaten bu hesaba bağlı. Lütfen farklı bir Gmail hesabı seç.',
        google_already_bound_other: 'Bu Gmail adresi başka bir telefon numarasına bağlı. Her Gmail yalnızca tek bir telefon numarasına bağlanabilir.',
        google_change_auth_required: 'Gmail değiştirme doğrulamasının süresi doldu. Ayarlar → Hesap → Gmail Değiştir bölümünden şifreni tekrar doğrula.',
        google_change_requires_password: 'Bu hesaba zaten bir Gmail bağlı. Değiştirmek için Ayarlar → Hesap → Gmail Değiştir bölümünü kullan.',
      };
      const msg = oauthRedeemError || errMap[oauthErr] || 'Google ile giriş tamamlanamadı. Lütfen tekrar deneyin.';
      showError('auth-error', msg);
      const errBox = document.getElementById('auth-error');
      if (errBox) errBox.scrollIntoView({ behavior: 'smooth', block: 'center' });
      try { showAppToast(msg); } catch { /* ignore */ }
      try { window.history.replaceState({}, '', window.location.pathname); } catch { /* ignore */ }
    }
    return false;
  }

  state.demoMode = false;
  state.user = user;
  state.otpVerified = !!user.otp_verified;
  if (user.google_email) {
    rememberGoogleAccount(user.google_email, user.display_name || '');
  }
  if (hadGoogleOk || oauthHandoffRedeemed) {
    setTimeout(() => showAppToast('Google hesabınla güvenle giriş yapıldı.'), 500);
    try { window.history.replaceState({}, '', window.location.pathname); } catch { /* ignore */ }
  }
  if (bootQs.get('linked') === 'google_ok') {
    setTimeout(() => showAppToast('Google hesabın mevcut hesabına güvenle bağlandı.'), 500);
    try { window.history.replaceState({}, '', window.location.pathname); } catch { /* ignore */ }
  }
  if (bootQs.get('linked') === 'google_changed') {
    const newEm = bootQs.get('email') || user.google_email || '';
    if (newEm) {
      state.user.google_email = newEm;
      rememberGoogleAccount(newEm, user.display_name || '');
    }
    setTimeout(() => showAppToast(newEm ? `Bağlı Gmail hesabın ${newEm} olarak değiştirildi.` : 'Bağlı Gmail hesabın başarıyla değiştirildi.'), 500);
    try { window.history.replaceState({}, '', window.location.pathname); } catch { /* ignore */ }
  }
  if (initialOauthErr) {
    const loggedInErrMap = {
      google_same_account: 'Seçtiğin Gmail zaten bu hesaba bağlı. Farklı bir Gmail seç.',
      google_already_bound_other: 'Bu Gmail adresi başka bir telefon numarasına bağlı. Her Gmail tek bir numaraya bağlanabilir.',
      google_change_auth_required: 'Gmail değiştirme doğrulamasının süresi doldu. Ayarlar → Hesap → Gmail Değiştir üzerinden şifreni tekrar doğrula.',
      google_change_requires_password: 'Bu hesaba zaten bir Gmail bağlı. Ayarlar → Hesap → Gmail Değiştir üzerinden şifreni doğrulayarak değiştirebilirsin.',
      google_cancelled: 'Google işlemi iptal edildi.',
    };
    if (loggedInErrMap[initialOauthErr]) {
      setTimeout(() => showAppToast(loggedInErrMap[initialOauthErr], true), 500);
      try { window.history.replaceState({}, '', window.location.pathname); } catch { /* ignore */ }
    }
  }

  // Race initial rooms fetch against the strict 1.15s budget so launch NEVER exceeds 1.5s total
  const remainingBudget = Math.max(80, MAX_SPLASH_MS - (Date.now() - startedAt));
  await Promise.race([
    loadRooms().catch(() => {}),
    new Promise((r) => setTimeout(r, remainingBudget)),
  ]);
  setSplashProgress(94);

  const minRemain = Math.max(0, MIN_SPLASH_MS - (Date.now() - startedAt));
  if (minRemain > 0) await new Promise((r) => setTimeout(r, minRemain));

  await enterMainScreen();
  return true;
}

async function handleStartDemoMode() {
  clearError('auth-error');
  const btn = document.getElementById('demo-submit');
  const nameInput = document.getElementById('auth-name').value.trim();
  setStep(1, 'done'); setLine('1-2', true); setStep(2, 'active');
  if (btn) { btn.disabled = true; btn.textContent = 'Demo açılıyor...'; }

  try {
    await initQuantumIdentity(4096);
    const peerIdentity = await generateIdentityKeyPair({ modulusLength: 2048 });
    state.demoMode = true;
    state.demoPeerIdentity = peerIdentity;

    const myId = 'demo-user-1';
    const peerId = 'demo-peer-ada';
    state.user = {
      id: myId, display_name: nameInput.length >= 2 ? nameInput : 'Misafir', identifier: '+905550000001',
      theme: 'dark', font_scale: 'normal', reduce_motion: false, enter_to_send: true,
      notifications_enabled: true, last_seen_visible: true, read_receipts_enabled: true, app_language: 'tr', bubble_color: '#233457',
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
let callWakeLock = null;
const seenCallSignalIds = new Set();

async function acquireCallWakeLock() {
  try {
    if (typeof window !== 'undefined' && window.QuantroAndroid && typeof window.QuantroAndroid.setKeepScreenOn === 'function') {
      window.QuantroAndroid.setKeepScreenOn(true);
    }
  } catch { /* ignore */ }
  try {
    if (typeof navigator !== 'undefined' && navigator.wakeLock && typeof navigator.wakeLock.request === 'function' && !callWakeLock) {
      callWakeLock = await navigator.wakeLock.request('screen');
      callWakeLock.addEventListener?.('release', () => { callWakeLock = null; });
    }
  } catch { /* ignore unsupported wake lock */ }
}

function releaseCallWakeLock() {
  try {
    if (typeof window !== 'undefined' && window.QuantroAndroid && typeof window.QuantroAndroid.setKeepScreenOn === 'function') {
      window.QuantroAndroid.setKeepScreenOn(false);
    }
  } catch { /* ignore */ }
  if (callWakeLock) {
    try { callWakeLock.release(); } catch { /* ignore */ }
    callWakeLock = null;
  }
}

async function sendCallSignalWithRetry(targetRoomId, signal) {
  const isCritical = signal.type === 'offer' || signal.type === 'answer' || signal.type === 'hangup' || signal.type === 'reject';
  const maxAttempts = isCritical ? 3 : 2;
  for (let attempt = 0; attempt < maxAttempts; attempt++) {
    try {
      await apiFetch('/api/realtime', {
        method: 'POST',
        body: {
          action: 'call_signal',
          room_id: targetRoomId,
          signal_type: signal.type,
          payload: signal,
        },
      });
      return;
    } catch {
      if (attempt + 1 < maxAttempts) {
        await new Promise((r) => setTimeout(r, attempt === 0 ? 400 : 1000));
      }
    }
  }
}

function stopRingtone() {
  if (ringtoneInterval) { clearInterval(ringtoneInterval); ringtoneInterval = null; }
}

function initCallManager() {
  callManager = new WebRtcCallManager({
    sendSignal: (signal) => {
      if (state.demoMode || !state.user) return;
      const targetRoomId = signal.roomId || state.activeRoom?.room_id;
      if (!targetRoomId) return;
      sendCallSignalWithRetry(targetRoomId, signal).catch(() => {});
    },
    onStateChange: (callState, meta) => {
      const overlay = document.getElementById('call-overlay');
      const banner = document.getElementById('incoming-call-banner');
      const statusEl = document.getElementById('call-status-text');
      const peerEl = document.getElementById('call-peer-name');
      const avatarEl = document.getElementById('call-avatar');
      const switchCamBtn = document.getElementById('call-switch-cam-btn');
      const effectsBtn = document.getElementById('call-effects-btn');
      const swapBtn = document.getElementById('call-swap-btn');
      const screenBtn = document.getElementById('call-screen-btn');
      const qualityBadge = document.getElementById('call-quality-badge');
      if (callState === CALL_STATES.IDLE) {
        const prevRoomId = state.incomingCallMeta?.roomId || meta?.roomId || '';
        overlay?.classList.add('hidden');
        overlay?.classList.remove('local-primary', 'screen-share-active');
        document.getElementById('call-effects-tray')?.classList.add('hidden');
        banner?.classList.add('hidden');
        document.getElementById('icb-quick-replies')?.classList.add('hidden');
        state.incomingCallExpanded = false;
        state.incomingCallMeta = null;
        state.callLocalPrimary = false;
        stopRingtone();
        releaseCallWakeLock();
        if (callTimerInterval) { clearInterval(callTimerInterval); callTimerInterval = null; }
        if (prevRoomId && typeof window !== 'undefined' && window.QuantroAndroid?.cancelNativeNotification) {
          try { window.QuantroAndroid.cancelNativeNotification(`quantro-call-${prevRoomId}`); } catch { /* ignore */ }
        }
        if (meta?.reason === 'connection_lost') {
          showAppToast('Arama bağlantısı koptu. Ağ bağlantınızı kontrol edip tekrar deneyin.', true);
        }
        return;
      }

      acquireCallWakeLock().catch(() => {});
      state.incomingCallMeta = meta;
      const peerName = meta.peerName || 'Quantro Arama';
      const roomMatch = (state.rooms || []).find((r) => r.room_id === meta.roomId);
      const peerAvatar = roomMatch?.other_avatar || null;
      peerEl.textContent = peerName;
      avatarEl.innerHTML = peerAvatar ? `<img src="${escapeHtml(peerAvatar)}" alt="${escapeHtml(peerName)}">` : escapeHtml(initialOf(peerName));
      document.getElementById('call-accept-btn').classList.toggle('hidden', callState !== CALL_STATES.RINGING);
      document.getElementById('call-mute-btn').classList.toggle('active', !!meta.micMuted);
      document.getElementById('call-cam-btn').classList.toggle('active', !meta.camOff && meta.mode === 'video');
      const isVideoMode = meta.mode === 'video';
      switchCamBtn?.classList.toggle('hidden', !isVideoMode || Boolean(meta.screenSharing));
      effectsBtn?.classList.toggle('hidden', !isVideoMode || Boolean(meta.screenSharing));
      effectsBtn?.classList.toggle('active', Boolean(meta.videoEffect && meta.videoEffect !== 'none'));
      swapBtn?.classList.toggle('hidden', !isVideoMode);
      screenBtn?.classList.toggle('active', Boolean(meta.screenSharing));
      if (qualityBadge) {
        qualityBadge.textContent = meta.screenSharing ? 'Ekran 1080p · Net' : (isVideoMode ? 'HD 1080p' : 'HD Ses');
      }
      document.querySelectorAll('#call-effects-tray [data-action="call-set-effect"]').forEach((btn) => {
        btn.classList.toggle('active', btn.dataset.arg === (meta.videoEffect || 'none'));
      });
      document.getElementById('call-unflip-btn')?.classList.toggle('active', Boolean(meta.hardwareUnflip));

      if (callState === CALL_STATES.RINGING) {
        const callSub = meta.mode === 'video' ? 'Gelen görüntülü arama · Uçtan uca şifreli' : 'Gelen sesli arama · Uçtan uca şifreli';
        statusEl.textContent = callSub;
        const icbName = document.getElementById('icb-name');
        const icbSub = document.getElementById('icb-sub');
        const icbAv = document.getElementById('icb-avatar');
        if (icbName) icbName.textContent = peerName;
        if (icbSub) icbSub.textContent = callSub;
        if (icbAv) {
          icbAv.className = `icb-avatar av-${avatarToneIndex(peerName)}`;
          icbAv.innerHTML = peerAvatar ? `<img src="${escapeHtml(peerAvatar)}" alt="${escapeHtml(peerName)}">` : escapeHtml(initialOf(peerName));
        }

        if (state.incomingCallExpanded) {
          banner?.classList.add('hidden');
          overlay?.classList.remove('hidden');
        } else {
          overlay?.classList.add('hidden');
          banner?.classList.remove('hidden');
        }

        const quietBlocked = isWithinQuietHours(state.wpPrefs) && state.wpPrefs?.quiet_hours_allow_calls === false;
        stopRingtone();
        if (!quietBlocked) {
          const ringId = state.wpPrefs?.call_ringtone || 'ring_quantro';
          playSynthTone(ringId);
          ringtoneInterval = setInterval(() => playSynthTone(ringId), 2400);
          if (typeof navigator !== 'undefined' && typeof navigator.vibrate === 'function') {
            try { navigator.vibrate([240, 140, 240]); } catch { /* noop */ }
          }
        }
        if (document.visibilityState !== 'visible' && !quietBlocked) {
          showOsNotification({
            title: peerName,
            body: meta.mode === 'video' ? 'Gelen görüntülü arama' : 'Gelen sesli arama',
            tag: `quantro-call-${meta.roomId || meta.callId || 'ring'}`,
            roomId: meta.roomId,
            callId: meta.callId,
            callMode: meta.mode || 'audio',
            isCall: true,
          });
        }
      } else {
        banner?.classList.add('hidden');
        document.getElementById('icb-quick-replies')?.classList.add('hidden');
        overlay?.classList.remove('hidden');
        stopRingtone();
        if (meta.reconnecting) {
          statusEl.textContent = 'Bağlantı yeniden kuruluyor...';
        } else if (callState === CALL_STATES.CALLING) {
          statusEl.textContent = 'Aranıyor...';
        } else if (callState === CALL_STATES.CONNECTED && !callTimerInterval) {
          callTimerInterval = setInterval(() => {
            if (callManager?.reconnecting) {
              statusEl.textContent = 'Bağlantı yeniden kuruluyor...';
              return;
            }
            const secs = Math.floor((Date.now() - (callManager?.startedAt || meta.startedAt || Date.now())) / 1000);
            statusEl.textContent = `${String(Math.floor(secs / 60)).padStart(2, '0')}:${String(secs % 60).padStart(2, '0')} · Şifreli`;
          }, 1000);
        }
      }
    },
    onStreamsChange: ({ localStream, remoteStream, screenSharing = false }) => {
      const overlay = document.getElementById('call-overlay');
      const lv = document.getElementById('call-local-video');
      const pip = document.getElementById('call-local-pip');
      const rv = document.getElementById('call-remote-video');
      const av = document.getElementById('call-avatar');
      const hasLocalVideo = Boolean(localStream && localStream.getVideoTracks().length);
      const hasRemoteVideo = Boolean(remoteStream && remoteStream.getVideoTracks().length);
      lv.srcObject = hasLocalVideo ? localStream : null;
      if (hasLocalVideo) lv.play?.().catch?.(() => {});
      lv.classList.toggle('hidden', !hasLocalVideo);
      pip?.classList.toggle('hidden', !hasLocalVideo);
      rv.srcObject = hasRemoteVideo ? remoteStream : null;
      if (hasRemoteVideo) rv.play?.().catch?.(() => {});
      rv.classList.toggle('hidden', !hasRemoteVideo);
      overlay?.classList.toggle('screen-share-active', Boolean(screenSharing));
      // When local camera is active without remote video yet, enlarge self-view to full screen cleanly
      const showLocalPrimary = Boolean(state.callLocalPrimary || (hasLocalVideo && !hasRemoteVideo));
      overlay?.classList.toggle('local-primary', showLocalPrimary);
      av.classList.toggle('hidden', hasRemoteVideo || (hasLocalVideo && showLocalPrimary));
    },
    onStatsUpdate: ({ height, fps, codec, screenSharing }) => {
      const qualityBadge = document.getElementById('call-quality-badge');
      if (!qualityBadge || !height) return;
      const tier = height >= 1000 ? 'FHD 1080p' : (height >= 680 ? 'HD 720p' : `${height}p`);
      const fpsStr = fps ? ` · ${fps}fps` : '';
      const codecStr = codec ? ` · ${codec}` : '';
      qualityBadge.textContent = screenSharing ? `Ekran ${tier}${fpsStr}` : `${tier}${fpsStr}${codecStr}`;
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

let realtimeClient = null;

function stopRealtimeStream() {
  if (realtimeClient) {
    realtimeClient.stop();
  }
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
  const nowMs = Date.now();
  for (const row of signals) {
    const sigKey = row.id ? String(row.id) : `${row.signal_type || ''}:${row.created_at || ''}:${row.payload?.callId || ''}`;
    if (seenCallSignalIds.has(sigKey)) continue;
    seenCallSignalIds.add(sigKey);
    if (seenCallSignalIds.size > 500) {
      const first = seenCallSignalIds.values().next().value;
      if (first) seenCallSignalIds.delete(first);
    }

    const payload = row.payload && typeof row.payload === 'object' ? { ...row.payload } : {};
    payload.type = payload.type || row.signal_type;
    payload.roomId = payload.roomId || row.room_id;
    payload.fromId = payload.fromId || row.sender_id;
    payload.fromName = payload.fromName || row.sender_name;

    // Drop stale initial offers older than 45s (prevents phantom ringing on SSE reconnect)
    if (payload.type === 'offer' && !payload.renegotiate && row.created_at) {
      const ageMs = nowMs - Date.parse(row.created_at);
      if (Number.isFinite(ageMs) && ageMs > 45_000) continue;
    }

    callManager.handleSignal(payload, { myId: state.user.id, myName: state.user.display_name }).catch(() => {});
  }
}

let dynamicWsGatewayUrl = null;

function startRealtimeStream() {
  if (state.demoMode || !state.user) {
    stopRealtimeStream();
    return;
  }
  if (!realtimeClient) {
    realtimeClient = new HighScaleRealtimeClient({
      getWsUrl: () => dynamicWsGatewayUrl,
      getStreamUrl: () => {
        if (state.demoMode || !state.user) return null;
        const qs = new URLSearchParams({ mode: 'stream' });
        if (state.activeRoom?.room_id) qs.set('room_id', state.activeRoom.room_id);
        if (sseCursor) qs.set('since', sseCursor);
        return `/api/realtime?${qs.toString()}`;
      },
      onTransportChange: (mode) => recordTransportState(mode),
      onTyping: (d) => {
        if (!d?.room_id || d.room_id === state.activeRoom?.room_id) renderTypingUsers(d?.users || []);
      },
      onCallSignals: (d) => {
        if (d?.cursor) sseCursor = d.cursor;
        handleIncomingCallSignals(d?.signals || []);
      },
      onRooms: (d) => {
        if (Array.isArray(d?.rooms)) {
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
      },
      onHeartbeat: (d) => {
        if (d?.cursor) sseCursor = d.cursor;
      },
      onFallbackPoll: () => {
        loadRooms().catch(() => {});
      },
      shouldKeepAlive: () => {
        if (callManager && callManager.state !== CALL_STATES.IDLE) return true;
        if (typeof window !== 'undefined' && window.QuantroAndroid && typeof window.QuantroAndroid.isNativeApp === 'function') {
          try { return Boolean(window.QuantroAndroid.isNativeApp()); } catch { return false; }
        }
        return false;
      },
    });
  }
  if (realtimeClient.running) realtimeClient.restart();
  else realtimeClient.start();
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

function accountKey(key) {
  if (!state.user?.id) throw new Error('Missing account');
  return key + ':' + state.user.id;
}

async function enterMainScreen() {
  const entering = state;
  try {
    const [localPrefs, savedDrafts, savedRecents, savedSkin, savedPacks, savedFavStickers, savedScheduled, savedSearchIdx, savedTaskOverrides] = await Promise.all([
      vaultGet('wp_prefs_v7'),
      vaultGet(accountKey('drafts_by_room')),
      vaultGet('recent_emojis_v10'),
      vaultGet('emoji_skin_tone_v10'),
      vaultGet('quantro_sticker_packs_v1'),
      vaultGet('quantro_fav_stickers_v1'),
      vaultGet(accountKey('scheduled_messages_v1')),
      vaultGet(accountKey('local_search_idx_v23')),
      vaultGet(accountKey('task_toggle_overrides_v23')),
    ]);
    if (entering !== state) return;
    state.wpPrefs = mergeWpPrefs({ ...(localPrefs || {}), ...(state.user?.preferences || {}) });
    if (savedDrafts && typeof savedDrafts === 'object') state.draftsByRoom = savedDrafts;
    if (Array.isArray(savedRecents)) state.recentEmojis = savedRecents.slice(0, 32);
    if (typeof savedSkin === 'string') state.skinTone = savedSkin;
    if (Array.isArray(savedPacks)) state.customStickerPacks = savedPacks;
    if (Array.isArray(savedFavStickers)) state.favoriteStickers = savedFavStickers;
    if (Array.isArray(savedScheduled)) state.scheduledMessages = savedScheduled;
    if (Array.isArray(savedSearchIdx)) state.localSearchIndex = savedSearchIdx;
    if (savedTaskOverrides && typeof savedTaskOverrides === 'object') state.taskToggleOverrides = savedTaskOverrides;
  } catch {
    state.wpPrefs = mergeWpPrefs(state.user?.preferences || null);
  }
  startScheduledMessageWatcher();
  if (!state.disappearingTtlSec && state.wpPrefs.default_timer_sec) {
    state.disappearingTtlSec = Number(state.wpPrefs.default_timer_sec);
  }

  document.getElementById('home-user-name').textContent = state.user.display_name;
  renderHeaderAvatar();
  initCallManager();
  initWhatsAppSettings();
  applyUserPreferences(); applyWallpaper(); applyLanguage(); updateQuantumStatusPill();

  // Instant snap open ("tık") — NEVER block screen render on network round-trips or artificial delays!
  show('screen-main');
  renderWorkspaceBar();
  renderListFilterRow();
  renderRoomList();
  syncShieldedRoomUi(null);
  startDisappearingWatcher();
  if (state.wpPrefs.app_lock_enabled && state.wpPrefs.app_lock_pin_hash && !state.lockedUnlocked) {
    document.getElementById('app-lock-overlay')?.classList.remove('hidden');
  }

  const qs = new URLSearchParams(window.location.search);
  const deepRoomId = qs.get('room');
  const deepInvite = qs.get('invite');
  const deepJoinCode = qs.get('join');
  const deepDraft = qs.get('draft');
  const deepAcceptCall = qs.get('accept_call');

  // Persist minimal non-secret identity metadata for Service Worker on-device E2EE notification preview
  vaultSet('sw_user_meta', { userId: state.user.id, displayName: state.user.display_name }).catch(() => {});
  // Automatically sync E2EE identity across all devices logged into this account
  syncAccountIdentityAcrossDevices().catch(() => {});
  if (typeof window !== 'undefined' && window.QuantroAndroid && typeof window.QuantroAndroid.requestDeviceContacts === 'function') {
    const lastSync = Number(localStorage.getItem('quantro_contacts_autosync_at') || 0);
    if (!lastSync || (Date.now() - lastSync) > 6 * 3600 * 1000) {
      fetchDeviceContactsWithMatches().then((synced) => {
        if (synced?.length) {
          try { localStorage.setItem('quantro_contacts_autosync_at', String(Date.now())); } catch { /* ignore */ }
        }
      }).catch(() => {});
    }
  }

  if (!state.demoMode) {
    const roomsPromise = !state.roomsLoadedOnce ? loadRooms() : Promise.resolve();
    if (deepRoomId) {
      roomsPromise.then(() => {
        const match = state.rooms.find((r) => r.room_id === deepRoomId);
        if (match) {
          openRoom(match);
          if (deepDraft) {
            const inp = document.getElementById('msg-input');
            if (inp) { inp.value = deepDraft; syncComposerPrimaryButton(); inp.focus(); }
          }
          if (deepAcceptCall && callManager?.state === CALL_STATES.RINGING) {
            callManager.acceptIncoming({ myId: state.user.id, myName: state.user.display_name }).catch(() => {});
          }
        }
        try { window.history.replaceState({}, '', window.location.pathname); } catch { /* ignore */ }
      }).catch(() => {});
    }
    if (deepInvite) {
      roomsPromise.then(() => {
        redeemEphemeralInvite(deepInvite);
        try { window.history.replaceState({}, '', window.location.pathname); } catch { /* ignore */ }
      }).catch(() => {});
    }
    if (deepJoinCode) {
      roomsPromise.then(async () => {
        try {
          const cleanCode = String(deepJoinCode).replace(/[^a-fA-F0-9]/g, '').slice(0, 48);
          if (cleanCode.length >= 12) {
            const joined = await apiFetch('/api/rooms', { method: 'POST', body: { action: 'join_by_invite', code: cleanCode } });
            await loadRooms();
            const targetRoom = state.rooms.find((x) => x.room_id === joined?.room_id);
            if (targetRoom) openRoom(targetRoom);
            showAppToast('Grup davet linkiyle sohbete katıldınız ✓');
          }
        } catch (err) {
          showAppToast(err.message || 'Grup davet linki geçersiz veya sıfırlanmış.', true);
        } finally {
          try { window.history.replaceState({}, '', window.location.pathname); } catch { /* ignore */ }
        }
      }).catch(() => {});
    }
    apiFetch('/api/rooms?resource=lists').then((r) => { state.contactLists = r.lists || []; renderListFilterRow(); }).catch(() => {});
    apiFetch('/api/realtime', { method: 'POST', body: { action: 'ice_config' } })
      .then((cfg) => {
        if (cfg?.wsUrl && !dynamicWsGatewayUrl) {
          dynamicWsGatewayUrl = cfg.wsUrl;
          startRealtimeStream();
        }
      })
      .catch(() => {});
    publishMyPrekeyBundle().catch(() => {});
    flushPendingOutboxNow().catch(() => {});
    ensureWebPushSubscription({ promptIfDefault: false }).catch(() => {});
    if (typeof window !== 'undefined' && window.QuantroAndroid) {
      try {
        if (typeof window.QuantroAndroid.requestNotificationPermission === 'function') {
          window.QuantroAndroid.requestNotificationPermission();
        }
        if (typeof window.QuantroAndroid.startBackgroundSync === 'function') {
          window.QuantroAndroid.startBackgroundSync();
        }
      } catch { /* ignore */ }
    }
    startBffSyncPolling();
  } else if (deepRoomId) {
    const match = state.rooms.find((r) => r.room_id === deepRoomId);
    if (match) openRoom(match);
  } else if (deepInvite) {
    redeemEphemeralInvite(deepInvite);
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
          bubble.textContent = 'Süreli mesajın süresi doldu';
        }
      }
    });
  }, 2000);
}

async function logout() {
  clearInterval(scheduledWatcherInterval);
  scheduledWatcherInterval = null;
  stopRealtimeStream();
  stopRingtone();
  releaseCallWakeLock();
  if (pollInterval) { clearInterval(pollInterval); pollInterval = null; }
  if (expiryInterval) { clearInterval(expiryInterval); expiryInterval = null; }
  vaultDelete('sw_user_meta').catch(() => {});
  try { window.QuantroAndroid?.stopBackgroundSync?.(); } catch { /* ignore */ }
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
// avatarToneIndex imported from ./format-utils.js

function buildAvatarHtml(label, avatarData, small = false) {
  const cls = `room-avatar av-${avatarToneIndex(label)}${small ? ' small' : ''}`;
  if (avatarData) return `<div class="${cls}"><img src="${escapeHtml(avatarData)}" alt="${escapeHtml(label)}"></div>`;
  return `<div class="${cls}">${escapeHtml(initialOf(label))}</div>`;
}

function summarizeDecryptedPlaintext(rawText) {
  if (!rawText) return '';
  if (rawText.startsWith('{"__qrsa_type"')) {
    try {
      const obj = JSON.parse(rawText);
      if (obj.__qrsa_type === 'sticker') return `Çıkartma${obj.name ? ` · ${obj.name}` : ''}`;
      if (obj.__qrsa_type === 'task_card') return `Görev: ${obj.title || ''}`;
      if (obj.__qrsa_type === 'task_toggle') return 'Görev maddesi güncellendi';
      if (obj.__qrsa_type === 'poll') return `Anket: ${obj.question || ''}`;
      if (obj.__qrsa_type === 'contact') return `Kişi: ${obj.name || ''}`;
      if (obj.__qrsa_type === 'location') return `Konum: ${obj.label || 'Paylaşıldı'}`;
      if (obj.__qrsa_type === 'voice_inline') return 'Sesli mesaj';
      if (obj.__qrsa_type === 'view_once') return 'Tek seferlik mesaj';
      if (obj.__qrsa_type === 'attachment' || obj.__qrsa_type === 'attachment_chunked') {
        return obj.caption ? `${obj.caption}` : 'Şifreli medya';
      }
      if (obj.__qrsa_type === 'timed' || obj.__qrsa_type === 'reply') return String(obj.text || '');
    } catch { /* fallback below */ }
  }
  return rawText;
}

function getRoomPreviewText(r) {
  const ATT_LABEL = { image: 'Fotoğraf', video: 'Video', audio: 'Sesli mesaj', file: 'Belge' };
  const cacheKey = `${r.last_at || ''}|${String(r.last_message || '').slice(0, 48)}`;
  const cached = state.decryptedRoomPreviews?.[r.room_id];
  if (cached && cached.key === cacheKey && cached.text) return cached.text;
  if (r.last_attachment_type) return ATT_LABEL[r.last_attachment_type] || 'Belge';
  if (!r.last_message) return 'Henüz mesaj yok';
  if (isEncryptedWire(r.last_message)) return 'Yeni mesaj';
  if (isKeyExchangeWire(r.last_message)) return 'Güvenlik anahtarı doğrulandı';
  return summarizeDecryptedPlaintext(r.last_message);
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
  if (typeof navigator !== 'undefined') {
    if (totalUnread > 0 && typeof navigator.setAppBadge === 'function') {
      navigator.setAppBadge(totalUnread).catch(() => {});
    } else if (totalUnread === 0 && typeof navigator.clearAppBadge === 'function') {
      navigator.clearAppBadge().catch(() => {});
    }
  }
}

function urlBase64ToUint8Array(base64String) {
  const padding = '='.repeat((4 - (base64String.length % 4)) % 4);
  const base64 = (base64String + padding).replace(/-/g, '+').replace(/_/g, '/');
  const raw = atob(base64);
  const out = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) out[i] = raw.charCodeAt(i);
  return out;
}

async function ensureWebPushSubscription({ promptIfDefault = false, sendTest = false } = {}) {
  if (state.demoMode || !state.user) return { ok: false, reason: 'demo_or_guest' };
  // Native Android APK uses QuantroAndroid native NotificationChannel + BackgroundService
  if (typeof window !== 'undefined' && window.QuantroAndroid && typeof window.QuantroAndroid.isNativeApp === 'function' && window.QuantroAndroid.isNativeApp()) {
    try {
      if (promptIfDefault && typeof window.QuantroAndroid.requestNotificationPermission === 'function') {
        window.QuantroAndroid.requestNotificationPermission();
      }
      if (typeof window.QuantroAndroid.startBackgroundSync === 'function') {
        window.QuantroAndroid.startBackgroundSync();
      }
      return { ok: true, nativeAndroid: true };
    } catch {
      return { ok: false, reason: 'android_bridge_err' };
    }
  }
  if (typeof Notification === 'undefined' || !('serviceWorker' in navigator) || !('PushManager' in window)) {
    return { ok: false, reason: 'unsupported' };
  }
  let perm = Notification.permission;
  if (perm === 'default' && promptIfDefault) {
    perm = await Notification.requestPermission();
  }
  if (perm !== 'granted') return { ok: false, reason: perm };

  try {
    const reg = await navigator.serviceWorker.ready;
    const cap = await apiFetch('/api/push');
    if (!cap?.vapidPublicKey) return { ok: false, reason: 'vapid_missing' };

    let sub = await reg.pushManager.getSubscription();
    if (!sub) {
      sub = await reg.pushManager.subscribe({
        userVisibleOnly: true,
        applicationServerKey: urlBase64ToUint8Array(cap.vapidPublicKey),
      });
    }
    const subJson = sub.toJSON ? sub.toJSON() : sub;
    await apiFetch('/api/push', { method: 'POST', body: { subscription: subJson } });
    if (sendTest) {
      await apiFetch('/api/push', { method: 'POST', body: { action: 'test_push', subscription: subJson } }).catch(() => {});
    }
    return { ok: true, subscribed: true };
  } catch (err) {
    return { ok: false, reason: err?.message || 'subscribe_failed' };
  }
}

async function resolveReadableRoomPreview(r) {
  const fallback = getRoomPreviewText(r);
  if (!r?.room_id) return fallback;
  const cacheKey = `${r.last_at || ''}|${String(r.last_message || '').slice(0, 48)}`;
  const cached = state.decryptedRoomPreviews?.[r.room_id];
  if (cached && cached.key === cacheKey && cached.text) return cached.text;

  const tryDecryptCandidate = async (content, senderId, attType, attName) => {
    if (!content) return '';
    if (!isEncryptedWire(content)) {
      return summarizeDecryptedPlaintext(content);
    }
    if (!state.qrsa.identity && identityReadyPromise) await identityReadyPromise;
    try {
      const dec = await decryptIncomingMessage({
        id: `preview-${r.room_id}`,
        room_id: r.room_id,
        sender_id: senderId || r.last_sender_id || r.other_id || '',
        content,
      });
      if (dec?.plaintext && dec.mode !== 'locked') {
        let readable = summarizeDecryptedPlaintext(dec.plaintext);
        if (readable === 'Şifreli medya' && attType) {
          const ATT_LABEL = { image: 'Fotoğraf', video: 'Video', audio: 'Sesli mesaj', file: 'Belge' };
          readable = attType === 'file' && attName ? `Belge · ${attName}` : (ATT_LABEL[attType] || 'Belge');
        }
        return readable;
      }
    } catch { /* retry with peek below */ }
    return '';
  };

  let readable = await tryDecryptCandidate(r.last_message, r.last_sender_id || r.other_id, r.last_attachment_type, null);

  // If room snapshot lacked complete ciphertext or peer bundle wasn't cached yet, fetch latest via peek=1 (no mark_read!)
  if (!readable && !state.demoMode && state.user) {
    try {
      const [peekRes] = await Promise.all([
        apiFetch(`/api/messages?room_id=${encodeURIComponent(r.room_id)}&limit=1&peek=1`),
        fetchRoomPrekeyBundles(r.room_id).catch(() => {}),
      ]);
      const latest = Array.isArray(peekRes?.messages) ? peekRes.messages[peekRes.messages.length - 1] : null;
      if (latest) {
        readable = await tryDecryptCandidate(latest.content, latest.sender_id, latest.attachment_type || r.last_attachment_type, latest.attachment_name);
      }
    } catch { /* keep fallback */ }
  }

  if (readable) {
    state.decryptedRoomPreviews[r.room_id] = { key: cacheKey, text: readable };
    return readable;
  }
  return fallback;
}

async function showOsNotification({ title, body, tag, roomId = null, callId = null, callMode = 'audio', isCall = false }) {
  if (state.user?.notifications_enabled === false) return;
  const safeBody = state.wpPrefs?.notification_show_preview === false && !isCall
    ? 'Yeni şifreli mesaj'
    : String(body || '');

  // Priority 1: Native Android APK Heads-Up / Lock-Screen Notification Bridge (MessagingStyle + Direct Reply + Call FullScreen)
  if (typeof window !== 'undefined' && window.QuantroAndroid && typeof window.QuantroAndroid.showNativeNotification === 'function') {
    try {
      window.QuantroAndroid.showNativeNotification(
        String(title || 'Quantro Messenger'),
        safeBody,
        String(roomId || ''),
        Boolean(isCall),
        String(callId || ''),
        String(callMode || 'audio'),
      );
      return;
    } catch { /* fall through to Web Notification API */ }
  }

  if (typeof Notification === 'undefined' || Notification.permission !== 'granted') return;
  const opts = {
    body: safeBody,
    tag: tag || (isCall ? `quantro-call-${roomId || 'ring'}` : `quantro-msg-${roomId || 'gen'}`),
    renotify: true,
    icon: '/assets/icon.svg',
    badge: '/assets/icon.svg',
    requireInteraction: Boolean(isCall),
    timestamp: Date.now(),
    vibrate: isCall ? [500, 250, 500, 250, 500, 250] : [140, 60, 140],
    data: {
      url: roomId ? `/?room=${encodeURIComponent(roomId)}` : '/',
      roomId,
      callId,
      callMode,
      isCall,
    },
  };
  try {
    if ('serviceWorker' in navigator) {
      const reg = await navigator.serviceWorker.getRegistration();
      if (reg && typeof reg.showNotification === 'function') {
        try {
          await reg.showNotification(title, {
            ...opts,
            actions: isCall
              ? [{ action: 'answer-call', title: 'Cevapla' }, { action: 'reject-call', title: 'Reddet' }]
              : [{ action: 'reply', type: 'text', title: 'Yanıtla', placeholder: 'Hızlı yanıt yaz...' }, { action: 'mark-read', title: 'Okundu' }],
          });
        } catch {
          await reg.showNotification(title, {
            ...opts,
            actions: isCall
              ? [{ action: 'answer-call', title: 'Cevapla' }, { action: 'reject-call', title: 'Reddet' }]
              : [{ action: 'open-chat', title: 'Yanıtla' }, { action: 'mark-read', title: 'Okundu' }],
          });
        }
        return;
      }
    }
  } catch { /* fallback to window Notification */ }
  try {
    const n = new Notification(title, opts);
    n.addEventListener('click', () => {
      window.focus();
      const target = roomId ? state.rooms.find((x) => x.room_id === roomId) : null;
      if (target) openRoom(target);
      n.close();
    });
  } catch { /* ignore */ }
}

function showIncomingBanner(room, readablePreview = null) {
  const toast = document.getElementById('incoming-msg-toast');
  if (!toast || !room) return;
  const label = room.is_direct ? (room.other_name || room.room_name) : room.room_name;
  const showPreview = state.wpPrefs?.notification_show_preview !== false;
  const preview = showPreview ? (readablePreview || getRoomPreviewText(room)) : 'Yeni uçtan uca şifreli mesaj';
  state.incomingToastRoomId = room.room_id;

  const av = document.getElementById('incoming-toast-avatar');
  if (av) {
    av.className = `incoming-toast-avatar av-${avatarToneIndex(label)}`;
    av.innerHTML = room.other_avatar ? `<img src="${escapeHtml(room.other_avatar)}" alt="${escapeHtml(label)}">` : escapeHtml(initialOf(label));
  }
  const nameEl = document.getElementById('incoming-toast-name');
  const prevEl = document.getElementById('incoming-toast-preview');
  const timeEl = document.getElementById('incoming-toast-time');
  const quickInput = document.getElementById('incoming-quick-reply-input');
  if (nameEl) nameEl.textContent = label;
  if (prevEl) prevEl.textContent = preview;
  if (timeEl) timeEl.textContent = new Date().toLocaleTimeString('tr-TR', { hour: '2-digit', minute: '2-digit' });
  if (quickInput) quickInput.value = '';

  toast.classList.remove('hidden');
  clearTimeout(toast._hideTimer);
  toast._hideTimer = setTimeout(() => {
    const focused = document.activeElement === quickInput;
    if (!focused) toast.classList.add('hidden');
  }, 7500);
}

async function triggerIncomingRoomEffect(room) {
  if (!room) return;
  state.justArrivedRooms.add(room.room_id);
  setTimeout(() => {
    state.justArrivedRooms.delete(room.room_id);
    const el = document.querySelector(`.room-item[data-arg="${room.room_id}"]`);
    el?.classList.remove('just-arrived');
  }, 2600);

  const label = room.is_direct ? (room.other_name || room.room_name) : room.room_name;
  const readable = await resolveReadableRoomPreview(room);
  const quiet = isWithinQuietHours(state.wpPrefs) || isRoomMutedByWorkspace(room.room_id, state.wpPrefs);

  if (!room.muted && !quiet) {
    const tone = room.is_direct ? (state.wpPrefs?.msg_tone || 'quantro_pulse') : (state.wpPrefs?.group_tone || 'crystal');
    playSynthTone(tone);
    const vib = state.wpPrefs?.msg_vibrate || 'default';
    if (vib !== 'off' && typeof navigator !== 'undefined' && typeof navigator.vibrate === 'function') {
      try { navigator.vibrate(vib === 'short' ? [60] : (vib === 'long' ? [220, 80, 220] : [110, 50, 110])); } catch { /* noop */ }
    }
  }

  const settingsOpen = !document.getElementById('settings-overlay')?.classList.contains('hidden');
  const mobileChatHidden = Boolean(document.getElementById('chat-pane')?.classList.contains('mobile-hidden'));
  const isActivelyLookingAtRoom = document.visibilityState === 'visible'
    && state.activeRoom?.room_id === room.room_id
    && !settingsOpen
    && !mobileChatHidden;

  if (document.visibilityState === 'visible') {
    if (!isActivelyLookingAtRoom && !room.muted && !quiet && state.wpPrefs?.msg_high_priority !== false) {
      showIncomingBanner(room, readable);
    }
  } else if (!room.muted && !quiet) {
    showOsNotification({
      title: label,
      body: readable,
      tag: `quantro-msg-${room.room_id}`,
      roomId: room.room_id,
      isCall: false,
    });
  }
  updateUnreadTabIndicators();
  renderRoomList();
}

function processRoomsSnapshot(incomingRooms) {
  const freshlyArrived = [];
  const settingsOpen = !document.getElementById('settings-overlay')?.classList.contains('hidden');
  const mobileChatHidden = Boolean(document.getElementById('chat-pane')?.classList.contains('mobile-hidden'));
  if (state.roomsLoadedOnce) {
    for (const r of incomingRooms) {
      const prev = state.prevRoomSnap[r.room_id];
      const newUnread = getEffectiveUnread(r);
      const prevUnread = prev ? prev.unread_count : 0;
      const isFromOther = !r.last_sender_id || r.last_sender_id !== state.user?.id;
      const hasNewerTs = prev && r.last_at && prev.last_at && new Date(r.last_at).getTime() > new Date(prev.last_at).getTime();
      const isNotViewing = state.activeRoom?.room_id !== r.room_id || document.visibilityState !== 'visible' || settingsOpen || mobileChatHidden;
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

function showAppToast(msg, isError = false) {
  const el = document.getElementById('app-toast');
  if (!el) return;
  el.textContent = msg;
  el.classList.toggle('err', Boolean(isError));
  el.classList.remove('hidden');
  clearTimeout(el._t);
  el._t = setTimeout(() => el.classList.add('hidden'), 2800);
}

function openConfirmDialog({ title = 'Onayla', message = '', confirmLabel = 'Onayla', danger = false } = {}) {
  return new Promise((resolve) => {
    const overlay = document.getElementById('confirm-dialog-overlay');
    const titleEl = document.getElementById('confirm-dialog-title');
    const msgEl = document.getElementById('confirm-dialog-message');
    const okBtn = document.getElementById('confirm-dialog-ok');
    if (!overlay) { resolve(false); return; }
    if (confirmResolver) confirmResolver(false);
    confirmResolver = resolve;
    if (titleEl) titleEl.textContent = title;
    if (msgEl) msgEl.textContent = message;
    if (okBtn) {
      okBtn.textContent = confirmLabel;
      okBtn.className = danger ? 'btn btn-danger' : 'btn btn-primary';
      okBtn.style.marginTop = '0';
    }
    overlay.classList.remove('hidden');
    activateFocusTrap(overlay);
  });
}

function resolveConfirmDialog(accepted) {
  document.getElementById('confirm-dialog-overlay')?.classList.add('hidden');
  releaseFocusTrap(true);
  const fn = confirmResolver;
  confirmResolver = null;
  if (fn) fn(Boolean(accepted));
}

function getRoomDisplayName(r) {
  if (!r) return 'Sohbet';
  return r.is_direct ? (r.other_name || r.room_name) : r.room_name;
}

function renderRoomList() {
  const box = document.getElementById('room-list');
  if (!box) return;

  const lockedRooms = (state.rooms || []).filter((r) => isRoomLocked(r, state.wpPrefs));
  const archivedCount = (state.rooms || []).filter((r) => r.archived && !isRoomLocked(r, state.wpPrefs)).length;
  const q = (state.sidebarSearch || '').trim();

  const workspaceRooms = filterRoomsByWorkspace(state.rooms || [], state.activeWorkspace, state.wpPrefs);
  const rooms = filterRoomsForSidebar({
    rooms: workspaceRooms,
    wpPrefs: state.wpPrefs,
    activeFilter: state.activeListFilter,
    showArchived: state.showArchived,
    showLocked: state.showLocked,
    searchQuery: q,
    contactLists: state.contactLists,
    getUnread: getEffectiveUnread,
  });
  renderWorkspaceBar();

  const lockSvg = '<svg class="icon" viewBox="0 0 24 24" style="width:19px;height:19px;color:var(--cyan);"><rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/></svg>';
  const archiveSvg = '<svg class="icon" viewBox="0 0 24 24" style="width:19px;height:19px;color:var(--cyan);"><polyline points="21 8 21 21 3 21 3 8"/><rect x="1" y="3" width="22" height="5"/><line x1="10" y1="12" x2="14" y2="12"/></svg>';

  const hideLockedFolder = Boolean(state.wpPrefs?.chat_lock_hide_folder) && !state.lockedFolderUnlocked;
  let topBanners = '';
  if (state.showLocked) {
    topBanners += `<div class="room-item" tabindex="0" role="button" data-action="close-locked-folder">
      <div class="room-avatar">${lockSvg}</div>
      <div class="room-info"><div class="rname">Kilitli sohbetlerden çık</div><div class="rpreview">${lockedRooms.length} kilitli sohbet · Tekrar kilitle</div></div></div>`;
  } else if (lockedRooms.length > 0 && !hideLockedFolder && !q && !state.showArchived) {
    topBanners += `<div class="room-item" tabindex="0" role="button" data-action="open-locked-folder">
      <div class="room-avatar">${lockSvg}</div>
      <div class="room-info"><div class="rname">Kilitli sohbetler</div><div class="rpreview">${lockedRooms.length} sohbet</div></div></div>`;
  }

  if (archivedCount > 0 && !q && !state.showLocked) {
    topBanners += `<div class="room-item" tabindex="0" role="button" data-action="toggle-archived">
      <div class="room-avatar">${archiveSvg}</div>
      <div class="room-info"><div class="rname">${state.showArchived ? 'Sohbetlere dön' : 'Arşivlenmiş'}</div>
      ${state.showArchived ? '' : `<div class="rpreview">${archivedCount} sohbet</div>`}</div></div>`;
  }

  if (!rooms.length) {
    const emptyText = q
      ? 'Eşleşen sohbet bulunamadı.'
      : (state.showLocked ? 'Kilitli sohbet yok.' : (state.showArchived ? 'Arşivlenmiş sohbet yok.' : t('emptySidebar')));
    box.innerHTML = topBanners + `<div class="empty-sidebar">${escapeHtml(emptyText)}</div>`;
    return;
  }

  const moreSvg = '<svg class="icon" viewBox="0 0 24 24" style="width:15px;height:15px;"><circle cx="12" cy="5" r="1.5"/><circle cx="12" cy="12" r="1.5"/><circle cx="12" cy="19" r="1.5"/></svg>';
  const pinSvg = '<svg class="icon" viewBox="0 0 24 24" aria-label="Sabitli"><path d="M12 17v5"/><path d="M9 10.76a2 2 0 0 1-1.11 1.79l-1.78.9A2 2 0 0 0 5 15.24V16h14v-.76a2 2 0 0 0-1.11-1.79l-1.78-.9A2 2 0 0 1 15 10.76V7a1 1 0 0 1 1-1 2 2 0 0 0 0-4H8a2 2 0 0 0 0 4 1 1 0 0 1 1 1z"/></svg>';
  const muteSvg = '<svg class="icon" viewBox="0 0 24 24" aria-label="Sessiz"><path d="M13.73 21a2 2 0 0 1-3.46 0"/><path d="M18.63 13A17.89 17.89 0 0 1 18 8"/><path d="M6.26 6.26A5.86 5.86 0 0 0 6 8c0 7-3 9-3 9h14"/><line x1="1" y1="1" x2="23" y2="23"/></svg>';
  const favSvg = '<svg class="icon" viewBox="0 0 24 24" aria-label="Favori" style="color:var(--amber);"><polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2"/></svg>';

  box.innerHTML = topBanners + rooms.map((r) => {
    const label = getRoomDisplayName(r);
    const draft = (state.draftsByRoom[r.room_id] || '').trim();
    const previewHtml = draft
      ? `<span class="room-draft-tag">Taslak:</span> ${escapeHtml(draft)}`
      : escapeHtml(getRoomPreviewText(r));
    const time = r.last_at ? new Date(r.last_at).toLocaleTimeString('tr-TR', { hour: '2-digit', minute: '2-digit' }) : '';
    const unread = getEffectiveUnread(r);
    const hasManualUnread = Boolean(r.marked_unread) && unread === 0;
    const isJustArrived = state.justArrivedRooms.has(r.room_id);
    const active = state.activeRoom?.room_id === r.room_id ? 'active' : '';
    const unreadCls = (unread > 0 || hasManualUnread) ? 'has-unread' : '';
    const arrivedCls = isJustArrived ? 'just-arrived' : '';
    const badges = [
      r.favorite ? favSvg : '',
      isRoomMuted(r) ? muteSvg : '',
      r.pinned ? pinSvg : '',
    ].filter(Boolean).join('');

    return `<div class="room-item ${active} ${unreadCls} ${arrivedCls}" tabindex="0" role="button" data-action="select-room" data-arg="${escapeHtml(r.room_id)}" data-room-id="${escapeHtml(r.room_id)}">
      <div class="room-avatar-wrap">
        ${buildAvatarHtml(label, r.other_avatar, false)}
        ${(unread > 0 || hasManualUnread) ? '<span class="room-unread-dot" aria-hidden="true"></span>' : ''}
      </div>
      <div class="room-info">
        <div class="rname">${escapeHtml(label)}</div>
        <div class="rpreview">${previewHtml}</div>
      </div>
      <div class="room-meta-col">
        <div class="room-time">${time}</div>
        <div class="room-meta-bottom">
          ${badges ? `<span class="room-badges-inline">${badges}</span>` : ''}
          ${unread > 0 ? `<span class="unread-badge" aria-label="${unread} okunmamış mesaj">${unread > 99 ? '99+' : unread}</span>` : (hasManualUnread ? '<span class="unread-dot-only" aria-label="Okunmadı işaretli"></span>' : '')}
          <button type="button" class="icon-btn ghost room-more-btn" aria-label="Sohbet seçenekleri" data-action="room-quick-actions" data-arg="${escapeHtml(r.room_id)}">${moreSvg}</button>
        </div>
      </div></div>`;
  }).join('');
}

function renderListFilterRow() {
  const row = document.getElementById('list-filter-row');
  if (!row) return;
  const visibleRooms = (state.rooms || []).filter((r) => !isRoomLocked(r, state.wpPrefs) && !r.archived);
  const unreadRooms = visibleRooms.filter((r) => getEffectiveUnread(r) > 0 || Boolean(r.marked_unread)).length;
  const favCount = visibleRooms.filter((r) => Boolean(r.favorite)).length;
  const chips = [
    `<div class="filter-chip ${!state.activeListFilter && !state.showLocked ? 'active' : ''}" data-action="list-filter" data-arg="">Tümü</div>`,
    `<div class="filter-chip ${state.activeListFilter === '__unread__' ? 'active' : ''}" data-action="list-filter" data-arg="__unread__">Okunmamış${unreadRooms ? ` (${unreadRooms})` : ''}</div>`,
    `<div class="filter-chip ${state.activeListFilter === '__favorites__' ? 'active' : ''}" data-action="list-filter" data-arg="__favorites__">Favoriler${favCount ? ` (${favCount})` : ''}</div>`,
    `<div class="filter-chip ${state.activeListFilter === '__groups__' ? 'active' : ''}" data-action="list-filter" data-arg="__groups__">Gruplar</div>`,
    `<div class="filter-chip ${state.activeListFilter === '__pinned__' ? 'active' : ''}" data-action="list-filter" data-arg="__pinned__">Sabitli</div>`,
  ];
  for (const l of (state.contactLists || [])) {
    chips.push(`<div class="filter-chip ${state.activeListFilter === l.id ? 'active' : ''}" data-action="list-filter" data-arg="${escapeHtml(l.id)}">${escapeHtml(l.name)}</div>`);
  }
  row.innerHTML = chips.join('');
}

// ---------------- v9.0 Full Chat Controls (Delete, Clear, Lock PIN, Mute, Info, Lists, Export, Multi-Select, Emoji) ----------------
async function updateRoomState(roomId, patch, toastMsg = '') {
  const r = state.rooms.find((x) => x.room_id === roomId);
  if (!r) return;
  if (state.demoMode) {
    Object.assign(r, patch);
    if (patch.muted_duration === 'off') { r.muted = false; r.muted_until = null; }
    else if (patch.muted_duration === '8h') { r.muted = true; r.muted_until = new Date(Date.now() + 8 * 3600 * 1000).toISOString(); }
    else if (patch.muted_duration === '1w') { r.muted = true; r.muted_until = new Date(Date.now() + 7 * 86400 * 1000).toISOString(); }
    else if (patch.muted_duration === 'always') { r.muted = true; r.muted_until = null; }
    if (patch.custom_wallpaper !== undefined) r.custom_wallpaper = patch.custom_wallpaper === 'default' ? null : patch.custom_wallpaper;
    if (state.activeRoom?.room_id === roomId) Object.assign(state.activeRoom, r);
  } else {
    await apiFetch('/api/rooms', { method: 'POST', body: { action: 'set_state', room_id: roomId, ...patch } });
    await loadRooms();
    if (state.activeRoom?.room_id === roomId) {
      const fresh = state.rooms.find((x) => x.room_id === roomId);
      if (fresh) state.activeRoom = fresh;
    }
  }
  if (patch.locked !== undefined) {
    const set = new Set(state.wpPrefs?.locked_room_ids || []);
    if (patch.locked) set.add(roomId); else set.delete(roomId);
    await patchWpPrefs({ locked_room_ids: Array.from(set) });
    if (patch.locked && state.activeRoom?.room_id === roomId) closeActiveRoom();
  }
  if (patch.archived && state.activeRoom?.room_id === roomId && !state.showArchived) {
    closeActiveRoom();
  }
  renderListFilterRow();
  renderRoomList();
  applyWallpaper();
  if (toastMsg) showAppToast(toastMsg);
}

let localSearchSaveTimer = null;
let clipboardWipeTimer = null;

function persistWpPrefsPatch(patch) {
  state.wpPrefs = mergeWpPrefs({ ...(state.wpPrefs || {}), ...(patch || {}) });
  vaultSet('wp_prefs_v7', state.wpPrefs).catch(() => {});
  if (!state.demoMode && state.user) {
    apiFetch('/api/settings', { method: 'POST', body: { action: 'update_prefs', preferences: state.wpPrefs } }).catch(() => {});
  }
}

function renderWorkspaceBar() {
  const bar = document.getElementById('workspace-switcher-bar');
  if (!bar) return;
  const enabled = Boolean(state.wpPrefs?.pro_workspace_mode);
  if (!enabled) {
    if (state.activeWorkspace && state.activeWorkspace !== 'all') {
      state.activeWorkspace = 'all';
    }
    bar.classList.add('hidden');
    bar.innerHTML = '';
    return;
  }
  bar.classList.remove('hidden');
  const active = state.activeWorkspace || 'all';
  const mutedMap = state.wpPrefs?.muted_workspaces || {};
  // Render only concrete workspaces (İş / Aile / Kişisel) — clicking active pill resets to all rooms (zero duplicate "Tümü" bar).
  const concreteProfiles = WORKSPACE_PROFILES.filter((ws) => ws.id !== 'all');
  bar.innerHTML = concreteProfiles.map((ws) => {
    const isAct = active === ws.id;
    const isMuted = Boolean(mutedMap[ws.id]);
    return `<button type="button" class="ws-pill ${isAct ? 'active' : ''}${isMuted ? ' muted' : ''}" role="tab" aria-selected="${isAct ? 'true' : 'false'}" data-action="select-workspace" data-arg="${escapeHtml(ws.id)}" title="${escapeHtml(ws.label)} çalışma alanı${isMuted ? ' (Sessiz)' : ''}">
      <span>${escapeHtml(ws.label)}</span>${isMuted ? '<span class="ws-mute-dot" aria-label="Sessiz"></span>' : ''}
    </button>`;
  }).join('') + (active !== 'all'
    ? `<button type="button" class="ws-mute-toggle" data-action="toggle-workspace-mute" data-arg="${escapeHtml(active)}" title="${mutedMap[active] ? 'Alan bildirimlerini aç' : 'Bu alanın bildirimlerini sustur'}">${mutedMap[active] ? 'Sesi Aç' : 'Sustur'}</button>`
    : '');
}

function syncShieldedRoomUi(room) {
  const shielded = Boolean(room && isRoomShielded(room.room_id, state.wpPrefs))
    || Boolean(!room && state.wpPrefs?.global_screen_shield);
  const pane = document.getElementById('chat-pane');
  const badge = document.getElementById('room-shield-badge');
  const wm = document.getElementById('shield-watermark');
  pane?.classList.toggle('shielded-room-active', Boolean(room && shielded));
  badge?.classList.toggle('hidden', !(room && shielded));
  if (wm) {
    if (room && shielded) {
      const txt = formatShieldWatermark(state.user);
      wm.innerHTML = Array.from({ length: 8 }, () => `<span>${escapeHtml(txt)}</span>`).join('');
      wm.classList.remove('hidden');
    } else {
      wm.classList.add('hidden');
    }
  }
  if (!room || !shielded) {
    document.getElementById('shield-privacy-curtain')?.classList.add('hidden');
  }
  try {
    if (typeof window !== 'undefined' && window.QuantroAndroid && typeof window.QuantroAndroid.setScreenShield === 'function') {
      window.QuantroAndroid.setScreenShield(Boolean(shielded));
    }
  } catch { /* non-Android browser */ }
}

function triggerShieldCurtain(reason = 'Kalkanlı oda koruması aktif edildi.') {
  const activeShield = Boolean(state.activeRoom && isRoomShielded(state.activeRoom.room_id, state.wpPrefs));
  if (!activeShield) return;
  const curtain = document.getElementById('shield-privacy-curtain');
  if (curtain) {
    const sub = curtain.querySelector('.shield-curtain-sub');
    if (sub) sub.textContent = reason;
    curtain.classList.remove('hidden');
  }
}

function toggleRoomShield(roomId) {
  if (!roomId) return;
  const nextMap = { ...(state.wpPrefs?.shielded_rooms || {}) };
  const nextVal = !nextMap[roomId];
  if (nextVal) nextMap[roomId] = true;
  else delete nextMap[roomId];
  persistWpPrefsPatch({ shielded_rooms: nextMap });
  if (state.activeRoom?.room_id === roomId) syncShieldedRoomUi(state.activeRoom);
  renderRoomList();
  showAppToast(nextVal ? 'Kalkanlı Gizli Oda açıldı (ekran görüntüsü ve pano korumalı).' : 'Kalkanlı Gizli Oda kapatıldı.');
}

function scheduleClipboardAutoWipe(copiedText) {
  if (state.wpPrefs?.clipboard_auto_wipe === false) return;
  clearTimeout(clipboardWipeTimer);
  clipboardWipeTimer = setTimeout(async () => {
    try {
      if (navigator.clipboard?.writeText) {
        const cur = navigator.clipboard.readText ? await navigator.clipboard.readText().catch(() => copiedText) : copiedText;
        if (!cur || cur === copiedText) {
          await navigator.clipboard.writeText('').catch(() => {});
        }
      }
    } catch { /* ignore */ }
  }, 30_000);
}

function recordLocalSearchIndex(entry) {
  if (!entry?.msgId || !entry?.text) return;
  state.localSearchIndex = upsertLocalSearchEntry(state.localSearchIndex, entry);
  clearTimeout(localSearchSaveTimer);
  localSearchSaveTimer = setTimeout(() => {
    vaultSet(accountKey('local_search_idx_v23'), state.localSearchIndex).catch(() => {});
  }, 600);
}

function openGlobalSearchModal() {
  const overlay = document.getElementById('global-search-overlay');
  const inp = document.getElementById('global-search-input');
  if (!overlay) return;
  overlay.classList.remove('hidden');
  renderGlobalSearchResults();
  setTimeout(() => inp?.focus(), 60);
}

function renderGlobalSearchResults() {
  const listEl = document.getElementById('global-search-results');
  const inp = document.getElementById('global-search-input');
  if (!listEl) return;
  const query = (inp?.value || '').trim();
  const kind = state.globalSearchKind || 'all';
  const kindLabels = { text: 'Metin', voice: 'Sesli Döküm', task: 'Görev' };

  if (!query) {
    const recent = (state.localSearchIndex || [])
      .filter((x) => kind === 'all' || x.kind === kind)
      .slice(0, 12);
    if (!recent.length) {
      listEl.innerHTML = '<div class="gs-empty">Henüz yerelde dizinlenmiş mesaj yok. Sohbetleri açtıkça mesajlar, görev kartları ve sesli mesaj dökümleri otomatik olarak yalnızca bu cihazda dizinlenir.</div>';
      return;
    }
    listEl.innerHTML = `<div class="gs-hint">Son dizinlenenler (${state.localSearchIndex.length} yerel kayıt)</div>` + recent.map((h) => `
      <button type="button" class="gs-hit" data-action="jump-global-hit" data-arg="${escapeHtml(h.roomId)}|${escapeHtml(h.msgId)}">
        <div class="gs-hit-head">
          <span class="gs-hit-room">${escapeHtml(h.roomName)}</span>
          <span class="gs-hit-kind">${kindLabels[h.kind] || 'Metin'}</span>
        </div>
        <div class="gs-hit-text">${escapeHtml(h.text.slice(0, 140))}</div>
      </button>`).join('');
    return;
  }

  const hits = searchLocalIndex(state.localSearchIndex, query, kind);
  if (!hits.length) {
    listEl.innerHTML = `<div class="gs-empty">"${escapeHtml(query)}" için cihaz içi şifreli dizinde eşleşme bulunamadı.</div>`;
    return;
  }
  listEl.innerHTML = `<div class="gs-hint">${hits.length} sonuç bulundu (yalnızca bu cihazda arandı)</div>` + hits.map((h) => `
    <button type="button" class="gs-hit" data-action="jump-global-hit" data-arg="${escapeHtml(h.roomId)}|${escapeHtml(h.msgId)}">
      <div class="gs-hit-head">
        <span class="gs-hit-room">${escapeHtml(h.roomName)}${h.senderName ? ` · ${escapeHtml(h.senderName)}` : ''}</span>
        <span class="gs-hit-kind">${kindLabels[h.kind] || 'Metin'}</span>
      </div>
      <div class="gs-hit-text">${escapeHtml(h.text.slice(0, 160))}</div>
    </button>`).join('');
}

function buildTaskCardHtml(task) {
  const overrides = state.taskToggleOverrides?.[task.id] || null;
  const prog = computeTaskProgress(task.items, overrides);
  return `<div class="task-card" data-task-id="${escapeHtml(task.id)}">
    <div class="task-card-head">
      <span class="task-card-badge">E2EE GÖREV</span>
      <span class="task-card-pct mono">${prog.doneCount}/${prog.total} · %${prog.percent}</span>
    </div>
    <div class="task-card-title">${escapeHtml(task.title)}</div>
    ${(task.assignee || task.dueDate) ? `<div class="task-card-meta">
      ${task.assignee ? `<span>Sorumlu: ${escapeHtml(task.assignee)}</span>` : ''}
      ${task.dueDate ? `<span>Tarih: ${escapeHtml(task.dueDate)}</span>` : ''}
    </div>` : ''}
    <div class="task-progress-track"><div class="task-progress-fill" style="width:${prog.percent}%"></div></div>
    <div class="task-items-list">
      ${prog.items.map((it) => `
        <button type="button" class="task-item-btn ${it.done ? 'done' : ''}" data-action="toggle-task-item" data-arg="${escapeHtml(task.id)}|${escapeHtml(it.id)}">
          <span class="task-check">${it.done ? '✓' : ''}</span>
          <span class="task-item-text">${escapeHtml(it.text)}</span>
        </button>`).join('')}
    </div>
  </div>`;
}

function refreshRenderedTaskCard(taskId) {
  const cards = document.querySelectorAll(`.task-card[data-task-id="${CSS.escape(taskId)}"]`);
  if (!cards.length) return;
  const overrides = state.taskToggleOverrides?.[taskId] || {};
  cards.forEach((card) => {
    const btns = card.querySelectorAll('.task-item-btn');
    let doneCount = 0;
    btns.forEach((btn) => {
      const [, itemId] = String(btn.dataset.arg || '').split('|');
      if (Object.prototype.hasOwnProperty.call(overrides, itemId)) {
        const isDone = Boolean(overrides[itemId]);
        btn.classList.toggle('done', isDone);
        const chk = btn.querySelector('.task-check');
        if (chk) chk.textContent = isDone ? '✓' : '';
      }
      if (btn.classList.contains('done')) doneCount++;
    });
    const total = btns.length || 1;
    const pct = Math.round((doneCount / total) * 100);
    const pctEl = card.querySelector('.task-card-pct');
    const fillEl = card.querySelector('.task-progress-fill');
    if (pctEl) pctEl.textContent = `${doneCount}/${total} · %${pct}`;
    if (fillEl) fillEl.style.width = `${pct}%`;
  });
}

function openTaskCreatorModal(prefillTitle = '') {
  closeOverlay('attach-menu-overlay');
  closeOverlay('message-action-overlay');
  const titleEl = document.getElementById('task-title-input');
  const itemsEl = document.getElementById('task-items-input');
  const assigneeEl = document.getElementById('task-assignee-input');
  const dueEl = document.getElementById('task-due-input');
  if (titleEl) titleEl.value = prefillTitle ? String(prefillTitle).slice(0, 100) : '';
  if (itemsEl) itemsEl.value = prefillTitle ? String(prefillTitle).slice(0, 140) : '';
  if (assigneeEl) assigneeEl.value = '';
  if (dueEl) dueEl.value = '';
  document.getElementById('task-card-overlay')?.classList.remove('hidden');
  setTimeout(() => titleEl?.focus(), 60);
}

async function sendTaskCard() {
  if (!state.activeRoom || !state.user) return;
  const title = document.getElementById('task-title-input')?.value.trim() || '';
  const assignee = document.getElementById('task-assignee-input')?.value.trim() || '';
  const dueDate = document.getElementById('task-due-input')?.value.trim() || '';
  const rawLines = (document.getElementById('task-items-input')?.value || '')
    .split('\n')
    .map((s) => s.trim())
    .filter(Boolean);
  try {
    const payload = buildTaskCardPayload({ title, assignee, dueDate, items: rawLines });
    closeOverlay('task-card-overlay');
    const msgInput = document.getElementById('msg-input');
    if (msgInput) {
      msgInput.value = payload;
      await sendMessage();
    }
  } catch (err) {
    showAppToast(err?.message || 'Görev kartı oluşturulamadı.', true);
  }
}

async function toggleTaskCardItem(taskId, itemId) {
  if (!state.activeRoom || !state.user || !taskId || !itemId) return;
  const prev = Boolean(state.taskToggleOverrides?.[taskId]?.[itemId]);
  const nextDone = !prev;
  state.taskToggleOverrides = {
    ...(state.taskToggleOverrides || {}),
    [taskId]: { ...(state.taskToggleOverrides?.[taskId] || {}), [itemId]: nextDone },
  };
  vaultSet(accountKey('task_toggle_overrides_v23'), state.taskToggleOverrides).catch(() => {});
  refreshRenderedTaskCard(taskId);
  try {
    const wirePayload = buildTaskTogglePayload({
      taskId,
      itemId,
      done: nextDone,
      by: state.user.display_name || '',
    });
    const wire = await encryptOutgoingText(wirePayload, state.activeRoom.room_id, null);
    if (!state.demoMode) {
      await apiFetch('/api/messages', {
        method: 'POST',
        body: { action: 'send', room_id: state.activeRoom.room_id, content: wire },
      });
    }
  } catch { /* local state already updated */ }
}

async function generateEphemeralInvite() {
  const alias = document.getElementById('inv-alias-input')?.value.trim() || state.user?.display_name || 'Quantro Kullanıcısı';
  const ttlSec = Number(document.getElementById('inv-ttl-select')?.value || 3600);
  const oneTime = Boolean(document.getElementById('inv-onetime-check')?.checked);
  const shielded = Boolean(document.getElementById('inv-shielded-check')?.checked);
  const resBox = document.getElementById('inv-result-box');
  try {
    let data;
    if (state.demoMode) {
      const demoTok = `QINV1.demo_${Date.now().toString(36)}.sealed.token`;
      data = {
        invite_token: demoTok,
        invite_url: `${window.location.origin}/?invite=${demoTok}${shielded ? '&shield=1' : ''}`,
        alias,
        one_time: oneTime,
        shielded,
        expires_at: new Date(Date.now() + ttlSec * 1000).toISOString(),
      };
    } else {
      data = await apiFetch('/api/rooms', {
        method: 'POST',
        body: { action: 'create_invite', alias, ttl_sec: ttlSec, one_time: oneTime },
      });
      if (shielded && data?.invite_url && !data.invite_url.includes('shield=1')) {
        data.invite_url = `${data.invite_url}${data.invite_url.includes('?') ? '&' : '?'}shield=1`;
      }
      data.shielded = shielded;
    }
    state.lastCreatedInvite = data;
    if (resBox) {
      const expStr = new Date(data.expires_at).toLocaleString('tr-TR', { dateStyle: 'short', timeStyle: 'short' });
      const qrSvg = generateOfflineQrSvg(data.invite_url, 152);
      resBox.innerHTML = `
        <div class="inv-qr-wrap">${qrSvg}</div>
        <div class="inv-meta-line"><strong>${escapeHtml(data.alias)}</strong> · ${data.one_time ? 'Tek kullanımlık' : 'Çoklu kullanım'} · Bitiş: ${escapeHtml(expStr)}</div>
        <div class="inv-url-code mono">${escapeHtml(data.invite_url)}</div>
        <button type="button" class="wp-pill-btn active" style="width:100%; margin-top:8px;" data-action="copy-ephemeral-invite">Şifreli Davet Linkini Kopyala</button>
      `;
      resBox.classList.remove('hidden');
    }
    showAppToast('Numarasız şifreli davet linki oluşturuldu ✓');
  } catch (err) {
    showError('nc-error', err?.message || 'Davet linki oluşturulamadı.');
  }
}

async function redeemEphemeralInvite(rawInput) {
  const token = extractInviteTokenFromInput(rawInput);
  const wantsShield = /[?&]shield=1\b/i.test(String(rawInput || ''))
    || new URLSearchParams(window.location.search).get('shield') === '1';
  if (!token) {
    showError('nc-error', 'Geçerli bir QINV1 davet bağlantısı yapıştırın.');
    return;
  }
  try {
    if (state.demoMode) {
      closeOverlay('new-chat-overlay');
      const id = 'demo-invite-' + Date.now().toString(36);
      const room = { room_id: id, room_name: wantsShield ? 'Kalkanlı Misafir Odası' : 'Anonim Misafir', is_direct: true, other_id: 'demo-inv', other_name: wantsShield ? 'Kalkanlı Misafir Odası' : 'Anonim Misafir', last_at: new Date().toISOString() };
      state.rooms.unshift(room);
      state.demoMessages[id] = [];
      if (wantsShield) {
        persistWpPrefsPatch({ shielded_rooms: { ...(state.wpPrefs?.shielded_rooms || {}), [id]: true } });
      }
      renderRoomList();
      openRoom(room);
      showAppToast(wantsShield ? 'Kalkanlı misafir odası açıldı (ekran görüntüsü engeli aktif)' : 'Numarasız anonim davet ile sohbet açıldı');
      return;
    }
    const r = await apiFetch('/api/rooms', { method: 'POST', body: { action: 'redeem_invite', invite_token: token } });
    closeOverlay('new-chat-overlay');
    if (wantsShield && r.room?.room_id) {
      persistWpPrefsPatch({ shielded_rooms: { ...(state.wpPrefs?.shielded_rooms || {}), [r.room.room_id]: true } });
    }
    await loadRooms();
    const found = state.rooms.find((x) => x.room_id === r.room?.room_id);
    if (found) openRoom(found);
    showAppToast(wantsShield
      ? `${r.invited_by || 'Davetli'} ile kalkanlı misafir odası açıldı`
      : `${r.invited_by || 'Davetli'} ile numarasız şifreli sohbet başlatıldı`);
  } catch (err) {
    showError('nc-error', err?.message || 'Davet bağlantısı kullanılamadı.');
  }
}

function openRoomQuickActions(roomId) {
  const r = state.rooms.find((x) => x.room_id === roomId);
  if (!r) return;
  state.quickActionRoomId = roomId;
  const locked = isRoomLocked(r, state.wpPrefs);
  const muted = isRoomMuted(r);
  const unread = getEffectiveUnread(r) > 0 || Boolean(r.marked_unread);

  document.getElementById('qa-room-title').textContent = getRoomDisplayName(r);
  document.getElementById('qa-info-label').textContent = r.is_direct ? 'Kişi ve sohbet bilgisi' : 'Grup ve sohbet bilgisi';
  document.getElementById('qa-pin-label').textContent = r.pinned ? 'Sabitlemeyi kaldır' : 'Sohbeti sabitle';
  document.getElementById('qa-favorite-label').textContent = r.favorite ? 'Favorilerden çıkar' : 'Favorilere ekle';
  document.getElementById('qa-unread-label').textContent = unread ? 'Okundu olarak işaretle' : 'Okunmadı olarak işaretle';
  document.getElementById('qa-mute-label').textContent = muted ? `Sesi aç (${formatMuteUntilLabel(r)})` : 'Bildirimleri sessize al';
  document.getElementById('qa-archive-label').textContent = r.archived ? 'Arşivden çıkar' : 'Sohbeti arşivle';
  document.getElementById('qa-lock-label').textContent = locked ? 'Sohbet kilidini kaldır' : 'Sohbeti kilitle (PIN)';
  const shieldLbl = document.getElementById('qa-shield-label');
  if (shieldLbl) {
    const sh = isRoomShielded(roomId, state.wpPrefs);
    shieldLbl.textContent = sh ? 'Kalkanlı odayı kapat' : 'Kalkanlı gizli oda aç';
  }
  document.getElementById('qa-delete-label').textContent = r.is_direct ? 'Sohbeti sil' : 'Gruptan ayrıl ve sil';

  const multiBtn = document.getElementById('qa-multiselect-btn');
  if (multiBtn) multiBtn.classList.toggle('hidden', state.activeRoom?.room_id !== roomId);

  const isSelf = r.is_direct && r.other_id === state.user?.id;
  const blockBtn = document.getElementById('qa-block-btn');
  if (blockBtn) {
    blockBtn.classList.toggle('hidden', !r.is_direct || isSelf || !r.other_phone);
    document.getElementById('qa-block-label').textContent = r.is_blocked ? 'Kişinin engelini kaldır' : 'Kişiyi engelle';
  }
  document.getElementById('room-quick-actions-overlay').classList.remove('hidden');
}

function openMuteSheet(roomId) {
  const r = state.rooms.find((x) => x.room_id === roomId);
  if (!r) return;
  state.muteTargetRoomId = roomId;
  document.getElementById('mute-off-btn')?.classList.toggle('hidden', !isRoomMuted(r));
  document.getElementById('mute-duration-overlay')?.classList.remove('hidden');
}

function openChatLockModal(mode, roomId = null) {
  state.chatLockModalMode = mode;
  state.chatLockPendingRoomId = roomId;
  const titleEl = document.getElementById('chat-lock-title');
  const subEl = document.getElementById('chat-lock-sub');
  const inputEl = document.getElementById('chat-lock-pin-input');
  const hideRow = document.getElementById('chat-lock-hide-row');
  const hideSwitch = document.getElementById('chat-lock-hide-switch');
  const errEl = document.getElementById('chat-lock-error');

  if (inputEl) inputEl.value = '';
  if (errEl) { errEl.textContent = ''; errEl.classList.add('hidden'); }

  if (mode === 'setup_and_lock') {
    if (titleEl) titleEl.textContent = 'Sohbet Kilidi PIN / Gizli Kodu Oluştur';
    if (subEl) subEl.textContent = 'Kilitli sohbetlerini korumak için 4-24 karakterlik bir PIN veya gizli kod belirle.';
    hideRow?.classList.remove('hidden');
    if (hideSwitch) hideSwitch.checked = Boolean(state.wpPrefs?.chat_lock_hide_folder);
  } else if (mode === 'change_code') {
    if (titleEl) titleEl.textContent = 'Sohbet Kilidi Gizli Kodunu Güncelle';
    if (subEl) subEl.textContent = 'Yeni PIN veya gizli kodunu gir.';
    hideRow?.classList.remove('hidden');
    if (hideSwitch) hideSwitch.checked = Boolean(state.wpPrefs?.chat_lock_hide_folder);
  } else {
    if (titleEl) titleEl.textContent = 'Kilitli sohbetler';
    if (subEl) subEl.textContent = 'Kilitli sohbetleri görmek için PIN veya gizli kodunu gir.';
    hideRow?.classList.add('hidden');
  }
  document.getElementById('chat-lock-pin-overlay')?.classList.remove('hidden');
  setTimeout(() => inputEl?.focus(), 60);
}

async function handleSubmitChatLockPin() {
  const inputEl = document.getElementById('chat-lock-pin-input');
  const errEl = document.getElementById('chat-lock-error');
  const code = (inputEl?.value || '').trim();
  const showLockErr = (msg) => {
    if (!errEl) return;
    errEl.textContent = msg;
    errEl.classList.remove('hidden');
  };

  if (state.chatLockModalMode === 'setup_and_lock' || state.chatLockModalMode === 'change_code') {
    try {
      const hash = await hashSecretCodePBKDF2(code);
      const hideFolder = Boolean(document.getElementById('chat-lock-hide-switch')?.checked);
      await patchWpPrefs({ chat_lock_pin_hash: hash, chat_lock_hide_folder: hideFolder });
      closeOverlay('chat-lock-pin-overlay');
      if (state.chatLockModalMode === 'setup_and_lock' && state.chatLockPendingRoomId) {
        await updateRoomState(state.chatLockPendingRoomId, { locked: true }, 'Sohbet kilitlendi ve Kilitli Sohbetler klasörüne taşındı.');
      } else {
        showAppToast('Sohbet kilidi gizli kodu güncellendi.');
      }
    } catch (err) {
      showLockErr(err.message);
    }
    return;
  }

  const storedHash = state.wpPrefs?.chat_lock_pin_hash || state.wpPrefs?.app_lock_pin_hash;
  if (!storedHash) {
    state.lockedFolderUnlocked = true;
    state.showLocked = true;
    state.showArchived = false;
    closeOverlay('chat-lock-pin-overlay');
    renderListFilterRow();
    renderRoomList();
    return;
  }
  const ok = await verifySecretCodePBKDF2(code, storedHash);
  if (!ok) { showLockErr('Hatalı PIN veya gizli kod.'); return; }
  state.lockedFolderUnlocked = true;
  state.showLocked = true;
  state.showArchived = false;
  state.activeListFilter = null;
  closeOverlay('chat-lock-pin-overlay');
  renderListFilterRow();
  renderRoomList();
  showAppToast('Kilitli sohbetler açıldı.');
}

async function toggleRoomLock(roomId) {
  const r = state.rooms.find((x) => x.room_id === roomId);
  if (!r) return;
  const currentlyLocked = isRoomLocked(r, state.wpPrefs);
  if (!currentlyLocked) {
    const existingPin = state.wpPrefs?.chat_lock_pin_hash || state.wpPrefs?.app_lock_pin_hash;
    if (!existingPin) {
      openChatLockModal('setup_and_lock', roomId);
      return;
    }
    await updateRoomState(roomId, { locked: true }, 'Sohbet kilitlendi.');
  } else {
    await updateRoomState(roomId, { locked: false }, 'Sohbet kilidi kaldırıldı.');
  }
}

function openRoomListsSheet(roomId) {
  state.listsTargetRoomId = roomId;
  const body = document.getElementById('room-lists-body');
  if (!body) return;
  const lists = state.contactLists || [];
  if (!lists.length) {
    body.innerHTML = '<p class="hint" style="margin-bottom:12px;">Henüz özel listen yok. Ayarlar → Listeler bölümünden yeni liste oluşturabilirsin.</p>';
  } else {
    body.innerHTML = lists.map((l) => {
      const checked = Array.isArray(l.room_ids) && l.room_ids.includes(roomId);
      return `<label class="wp-toggle-row">
        <div class="wp-toggle-text"><div class="wp-t-title">${escapeHtml(l.name)}</div></div>
        <input type="checkbox" class="wp-switch" data-room-list-id="${escapeHtml(l.id)}" ${checked ? 'checked' : ''}>
      </label>`;
    }).join('');
  }
  document.getElementById('room-lists-overlay')?.classList.remove('hidden');
}

async function clearRoomChat(roomId) {
  const r = state.rooms.find((x) => x.room_id === roomId);
  if (!r) return;
  const ok = await openConfirmDialog({
    title: 'Sohbeti temizle',
    message: `"${getRoomDisplayName(r)}" sohbetindeki tüm mesajlar yalnızca senin için temizlenecek.`,
    confirmLabel: 'Temizle',
    danger: true,
  });
  if (!ok) return;
  if (state.demoMode) {
    state.demoMessages[roomId] = [];
    r.last_message = null;
    r.unread_count = 0;
  } else {
    await apiFetch('/api/rooms', { method: 'POST', body: { action: 'clear_room', room_id: roomId } });
    await loadRooms();
  }
  delete state.pinnedByRoom[roomId];
  if (state.activeRoom?.room_id === roomId) {
    state.renderedMsgSig = '';
    renderPinnedBar();
    await loadMessages(false);
  }
  showAppToast('Sohbet geçmişi temizlendi.');
}

async function deleteRoomChat(roomId) {
  const r = state.rooms.find((x) => x.room_id === roomId);
  if (!r) return;
  const label = getRoomDisplayName(r);
  const ok = await openConfirmDialog({
    title: 'Sohbeti sil',
    message: `"${label}" sohbeti listeden kalıcı olarak kaldırılacak.`,
    confirmLabel: 'Sil',
    danger: true,
  });
  if (!ok) return;
  if (state.demoMode) {
    state.rooms = state.rooms.filter((x) => x.room_id !== roomId);
    delete state.demoMessages[roomId];
  } else {
    await apiFetch('/api/rooms', { method: 'POST', body: { action: 'delete_room', room_id: roomId } });
    await loadRooms();
  }
  delete state.draftsByRoom[roomId];
  delete state.pinnedByRoom[roomId];
  const lockSet = new Set(state.wpPrefs?.locked_room_ids || []);
  if (lockSet.delete(roomId)) await patchWpPrefs({ locked_room_ids: Array.from(lockSet) });
  if (state.activeRoom?.room_id === roomId) closeActiveRoom();
  renderListFilterRow();
  renderRoomList();
  showAppToast('Sohbet silindi.');
}

async function exportSingleRoomChat(roomId) {
  const r = state.rooms.find((x) => x.room_id === roomId);
  if (!r) return;
  let exportRows = [];
  if (state.activeRoom?.room_id === roomId && state.activeMessagesCache.length) {
    exportRows = state.activeMessagesCache;
  } else if (state.demoMode) {
    exportRows = (state.demoMessages[roomId] || []).map((m) => ({
      created_at: m.created_at,
      mine: m.sender_id === state.user?.id,
      sender: m.sender,
      deleted: Boolean(m.deleted_at),
      plaintext: isEncryptedWire(m.content) ? '[Şifreli mesaj]' : m.content,
    }));
  } else {
    const res = await apiFetch(`/api/messages?room_id=${encodeURIComponent(roomId)}`);
    for (const m of (res.messages || [])) {
      const dec = m.deleted_at ? { plaintext: '' } : await decryptIncomingMessage(m);
      exportRows.push({
        created_at: m.created_at,
        mine: m.sender_id === state.user?.id,
        sender: m.sender,
        deleted: Boolean(m.deleted_at),
        plaintext: dec.plaintext,
      });
    }
  }
  const txt = buildSingleRoomExportText({ room: r, messages: exportRows, myName: state.user?.display_name || 'Ben' });
  const url = URL.createObjectURL(new Blob([txt], { type: 'text/plain;charset=utf-8' }));
  const a = document.createElement('a');
  const safeName = getRoomDisplayName(r).replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 32) || 'sohbet';
  a.href = url;
  a.download = `quantro-${safeName}.txt`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
  showAppToast('Sohbet .txt olarak indirildi.');
}

function openChatInfo(roomId) {
  const r = state.rooms.find((x) => x.room_id === roomId);
  if (!r) return;
  state.quickActionRoomId = roomId;
  const body = document.getElementById('chat-info-body');
  if (!body) return;

  const label = getRoomDisplayName(r);
  const locked = isRoomLocked(r, state.wpPrefs);
  const muted = isRoomMuted(r);
  const isSelf = r.is_direct && r.other_id === state.user?.id;
  const roomMsgs = state.activeRoom?.room_id === roomId ? state.activeMessagesCache : [];
  const shared = extractRoomSharedItems(roomMsgs, state.decryptedBlobUrls);
  const totalShared = shared.media.length + shared.docs.length + shared.links.length;
  const activeTab = state.ciGalleryTab || (shared.media.length ? 'media' : (shared.docs.length ? 'docs' : 'links'));
  state.ciGalleryTab = activeTab;
  const starCount = roomMsgs.filter((m) => state.starredIds.has(m.id)).length;
  const curTtl = Number(r.disappear_ttl_sec || state.disappearingTtlSec || 0);
  const curWp = r.custom_wallpaper || 'default';

  const renderGalleryBody = (tab) => {
    if (tab === 'media') {
      if (!shared.media.length) return '<p class="hint">Bu sohbette paylaşılan fotoğraf veya video yok.</p>';
      return `<div class="ci-media-grid">${shared.media.slice(0, 12).map((item) => `
        <button type="button" class="ci-media-thumb" data-action="scroll-msg-close" data-arg="${escapeHtml(item.id)}" title="${escapeHtml(item.name)}">
          ${item.blobUrl && item.type === 'image'
            ? `<img src="${escapeHtml(item.blobUrl)}" alt="${escapeHtml(item.name)}">`
            : `<span style="padding:6px;text-align:center;">${item.type === 'video' ? '🎬' : '🖼️'} ${escapeHtml(item.name.slice(0, 14))}</span>`}
        </button>`).join('')}</div>`;
    }
    if (tab === 'docs') {
      if (!shared.docs.length) return '<p class="hint">Bu sohbette paylaşılan belge veya ses dosyası yok.</p>';
      return `<div class="ci-list-stack">${shared.docs.slice(0, 10).map((d) => `
        <button type="button" class="ci-doc-row" data-action="scroll-msg-close" data-arg="${escapeHtml(d.id)}">
          <span>${d.type === 'audio' ? '🎙️' : '📄'} ${escapeHtml(d.name.slice(0, 32))}</span>
          <span class="mono" style="font-size:11px;color:var(--muted);">${d.size ? `${Math.max(1, Math.round(d.size / 1024))} KB` : 'Aç'}</span>
        </button>`).join('')}</div>`;
    }
    if (!shared.links.length) return '<p class="hint">Bu sohbette paylaşılan bağlantı yok.</p>';
    return `<div class="ci-list-stack">${shared.links.slice(0, 10).map((lk) => `
      <a class="ci-link-row" href="${escapeHtml(lk.url)}" target="_blank" rel="noopener noreferrer">
        <span>🔗 ${escapeHtml(lk.host)}</span>
        <span style="font-size:11px;color:var(--muted);">Aç ↗</span>
      </a>`).join('')}</div>`;
  };

  const mediaHtml = `
    <div class="ci-gallery-tabs" role="tablist">
      <button type="button" class="ci-gallery-tab ${activeTab === 'media' ? 'active' : ''}" data-action="ci-gallery-tab" data-arg="media">Medya (${shared.media.length})</button>
      <button type="button" class="ci-gallery-tab ${activeTab === 'docs' ? 'active' : ''}" data-action="ci-gallery-tab" data-arg="docs">Belgeler (${shared.docs.length})</button>
      <button type="button" class="ci-gallery-tab ${activeTab === 'links' ? 'active' : ''}" data-action="ci-gallery-tab" data-arg="links">Bağlantılar (${shared.links.length})</button>
    </div>
    ${renderGalleryBody(activeTab)}`;
  const groupAdminCardHtml = !r.is_direct
    ? `<div class="q-card" id="ci-group-admin-box">
        <div class="q-card-title"><span>Grup Yönetimi & Roller</span><span class="wp-badge">Yükleniyor</span></div>
        <p class="hint">Yönetici rolleri, duyuru modu ve grup davet linki yükleniyor...</p>
      </div>`
    : '';

  body.innerHTML = `
    <div class="chat-info-hero">
      <div class="room-avatar av-${avatarToneIndex(label)} clickable-avatar" role="button" tabindex="0" title="Profil fotoğrafını tam ekran görüntüle" data-action="view-chat-info-avatar" style="width:76px;height:76px;font-size:28px;">
        ${r.other_avatar ? `<img src="${escapeHtml(r.other_avatar)}" alt="${escapeHtml(label)}">` : escapeHtml(initialOf(label))}
      </div>
      <div style="font-size:19px;font-weight:600;margin-top:10px;">${escapeHtml(label)}</div>
      <div style="font-size:13px;color:var(--muted);margin-top:2px;">
        ${r.is_direct ? `${r.other_username ? '@' + escapeHtml(r.other_username) + ' · ' : ''}${escapeHtml(r.other_phone || '')}` : 'Şifreli Grup Sohbeti'}
      </div>
      ${r.is_direct && r.other_email ? `<div style="font-size:12.5px;color:var(--accent);margin-top:3px;">${escapeHtml(r.other_email)}</div>` : ''}
      ${r.other_about ? `<div style="font-size:12.5px;color:var(--muted);margin-top:6px;">${escapeHtml(r.other_about)}</div>` : ''}
      <div class="chat-info-actions">
        <button type="button" class="chat-info-act-btn" data-action="ci-call-audio">
          <svg class="icon" viewBox="0 0 24 24"><path d="M22 16.92v3a2 2 0 0 1-2.18 2 19.79 19.79 0 0 1-8.63-3.07 19.5 19.5 0 0 1-6-6 19.79 19.79 0 0 1-3.07-8.67A2 2 0 0 1 4.11 2h3a2 2 0 0 1 2 1.72c.12.96.36 1.9.7 2.81a2 2 0 0 1-.45 2.11L8.09 9.91a16 16 0 0 0 6 6l1.27-1.27a2 2 0 0 1 2.11-.45c.91.34 1.85.58 2.81.7A2 2 0 0 1 22 16.92z"/></svg>
          <span>Sesli Ara</span>
        </button>
        <button type="button" class="chat-info-act-btn" data-action="ci-call-video">
          <svg class="icon" viewBox="0 0 24 24"><polygon points="23 7 16 12 23 17 23 7"/><rect x="1" y="5" width="15" height="14" rx="2"/></svg>
          <span>Görüntülü</span>
        </button>
        <button type="button" class="chat-info-act-btn" data-action="ci-search">
          <svg class="icon" viewBox="0 0 24 24"><circle cx="11" cy="11" r="7"/><path d="m21 21-4.3-4.3"/></svg>
          <span>Ara</span>
        </button>
        ${r.is_direct && !isSelf && /^\+905\d{9}$/.test(r.other_phone || '') ? `
        <button type="button" class="chat-info-act-btn" data-action="ci-save-device-contact">
          <svg class="icon" viewBox="0 0 24 24"><path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><line x1="19" y1="8" x2="19" y2="14"/><line x1="22" y1="11" x2="16" y2="11"/></svg>
          <span>Rehbere Kaydet</span>
        </button>` : ''}
      </div>
    </div>

    <div class="q-card">
      <div class="q-card-title"><span>Medya, Bağlantılar ve Belgeler</span><span class="wp-badge">${totalShared}</span></div>
      ${mediaHtml}
    </div>
    ${groupAdminCardHtml}

    <div class="wp-sub-row" data-action="ci-starred">
      <div class="wp-set-body"><div class="wp-set-title">Yıldızlı mesajlar</div><div class="wp-set-sub">${starCount} yıldızlı mesaj</div></div>
      <span class="wp-chev">›</span>
    </div>
    <div class="wp-sub-row" data-action="qa-mute">
      <div class="wp-set-body"><div class="wp-set-title">Bildirimleri sessize al</div><div class="wp-set-sub">${escapeHtml(formatMuteUntilLabel(r))}</div></div>
      <span class="wp-badge ${muted ? 'ok' : ''}">${muted ? 'Sessiz' : 'Açık'}</span>
    </div>

    <div class="q-card">
      <div class="q-card-title"><span>Süreli mesajlar (bu sohbet)</span></div>
      <div class="wp-quick-chips">
        ${TTL_STEPS.map((st) => `<button type="button" class="wp-pill-btn ${curTtl === st.sec ? 'active' : ''}" data-action="ci-set-ttl" data-arg="${st.sec}">${st.label}</button>`).join('')}
      </div>
    </div>

    <div class="q-card">
      <div class="q-card-title"><span>Bu sohbete özel duvar kağıdı</span></div>
      <div class="wp-quick-chips">
        ${[['default', 'Varsayılan'], ['grid', 'Izgara'], ['nebula', 'Bulutsu'], ['matte', 'Mat']].map(([id, lbl]) =>
          `<button type="button" class="wp-pill-btn ${curWp === id ? 'active' : ''}" data-action="ci-set-wallpaper" data-arg="${id}">${lbl}</button>`
        ).join('')}
      </div>
    </div>

    <div class="q-card">
      <div class="q-card-title"><span>Çalışma Alanı (Klasör Profili)</span></div>
      <div class="wp-quick-chips">
        ${WORKSPACE_PROFILES.filter((w) => w.id !== 'all').map((w) => {
          const curWs = getRoomWorkspace(roomId, state.wpPrefs);
          return `<button type="button" class="wp-pill-btn ${curWs === w.id ? 'active' : ''}" data-action="set-room-workspace" data-arg="${escapeHtml(roomId)}|${escapeHtml(w.id)}">${escapeHtml(w.label)}</button>`;
        }).join('')}
      </div>
    </div>

    <div class="wp-sub-row" data-action="toggle-room-shield" data-arg="${escapeHtml(roomId)}">
      <div class="wp-set-body"><div class="wp-set-title">Kalkanlı gizli oda</div><div class="wp-set-sub">${isRoomShielded(roomId, state.wpPrefs) ? 'Android FLAG_SECURE, filigran, pano temizleme ve odak bulanıklaştırma AÇIK' : 'Ekran görüntüsü koruması, dinamik filigran ve otomatik pano temizlemeyi aç'}</div></div>
      <span class="wp-badge ${isRoomShielded(roomId, state.wpPrefs) ? 'ok' : ''}">${isRoomShielded(roomId, state.wpPrefs) ? 'Korumalı' : 'Kapalı'}</span>
    </div>

    <div class="wp-sub-row" data-action="ci-toggle-lock">
      <div class="wp-set-body"><div class="wp-set-title">Sohbet kilidi</div><div class="wp-set-sub">${locked ? 'Bu sohbet PIN / gizli kod ile kilitli' : 'Sohbeti PIN / gizli kod ile gizle ve kilitle'}</div></div>
      <span class="wp-badge ${locked ? 'ok' : ''}">${locked ? 'Kilitli' : 'Kapalı'}</span>
    </div>
    ${(state.wpPrefs?.chat_lock_pin_hash) ? `<div class="wp-sub-row" data-action="ci-change-lock-code"><div class="wp-set-body"><div class="wp-set-title">Kilitli sohbet gizli kodunu değiştir</div><div class="wp-set-sub">${state.wpPrefs?.chat_lock_hide_folder ? 'Klasör listeden gizli' : 'Klasör listede görünür'}</div></div><span class="wp-chev">›</span></div>` : ''}

    <div class="wp-sub-row" data-action="ci-open-inspector">
      <div class="wp-set-body"><div class="wp-set-title">Şifreleme</div><div class="wp-set-sub">Mesajlar ve aramalar Kuantum RSA-4096 ile uçtan uca şifrelenir. Doğrulamak için dokun.</div></div>
      <span class="wp-chev">›</span>
    </div>

    <div class="wp-quick-chips" style="margin:12px 0;">
      <button type="button" class="wp-pill-btn ${r.favorite ? 'active' : ''}" data-action="qa-favorite">${r.favorite ? 'Favorilerde ✓' : 'Favoriye ekle'}</button>
      <button type="button" class="wp-pill-btn ${r.pinned ? 'active' : ''}" data-action="qa-pin">${r.pinned ? 'Sabitli ✓' : 'Sabitle'}</button>
      <button type="button" class="wp-pill-btn ${r.archived ? 'active' : ''}" data-action="qa-archive">${r.archived ? 'Arşivde ✓' : 'Arşivle'}</button>
      <button type="button" class="wp-pill-btn" data-action="qa-lists">Listeye ekle</button>
      ${!r.is_direct ? '<button type="button" class="wp-pill-btn" data-action="ci-open-group">Grup üyeleri</button>' : ''}
    </div>

    <div class="ma-actions" style="margin-top:8px;">
      <button type="button" class="ma-action" data-action="qa-export"><span>Sohbeti dışa aktar (.txt)</span></button>
      <button type="button" class="ma-action" data-action="qa-clear"><span>Sohbeti temizle</span></button>
      <button type="button" class="ma-action danger" data-action="qa-delete"><span>${r.is_direct ? 'Sohbeti sil' : 'Gruptan ayrıl ve sil'}</span></button>
      ${(r.is_direct && !isSelf && r.other_phone) ? `<button type="button" class="ma-action danger" data-action="qa-block"><span>${r.is_blocked ? 'Engeli kaldır' : 'Kişiyi engelle'}</span></button>` : ''}
      ${!isSelf ? '<button type="button" class="ma-action danger" data-action="ci-report"><span>Sohbeti şikayet et</span></button>' : ''}
    </div>
  `;
  document.getElementById('chat-info-overlay')?.classList.remove('hidden');
  if (!r.is_direct) loadGroupAdminPanel(roomId);
}

async function loadGroupAdminPanel(roomId) {
  const box = document.getElementById('ci-group-admin-box');
  if (!box) return;
  if (state.demoMode) {
    box.innerHTML = `<div class="q-card-title"><span>Grup Yönetimi & Roller</span><span class="wp-badge ok">Demo</span></div>
      <p class="hint">Canlı oturumda yönetici atama, duyuru modu ve grup davet linki buradan yönetilir.</p>`;
    return;
  }
  try {
    const res = await apiFetch(`/api/rooms?resource=group_admin&room_id=${encodeURIComponent(roomId)}`);
    const g = res?.group;
    if (!g) return;
    if (Array.isArray(g.members)) state.activeRoomMembers = g.members;
    const isAdmin = g.my_role === 'owner' || g.my_role === 'admin';
    const inviteUrl = g.invite_code ? buildGroupInviteUrl(window.location.origin, g.invite_code) : '';
    const roleLabel = (role) => (role === 'owner' ? 'Kurucu' : (role === 'admin' ? 'Yönetici' : 'Üye'));
    box.innerHTML = `
      <div class="q-card-title"><span>Grup Yönetimi & Roller</span><span class="wp-badge ok">${roleLabel(g.my_role)}</span></div>
      ${isAdmin ? `
        <div class="wp-sub-row" style="margin:6px 0;" data-action="group-toggle-announcement" data-arg="${escapeHtml(roomId)}|${g.only_admins_can_send ? '0' : '1'}">
          <div class="wp-set-body"><div class="wp-set-title">Yalnızca yöneticiler yazsın</div><div class="wp-set-sub">${g.only_admins_can_send ? 'Duyuru modu AÇIK' : 'Tüm üyeler mesaj gönderebilir'}</div></div>
          <span class="wp-badge ${g.only_admins_can_send ? 'ok' : ''}">${g.only_admins_can_send ? 'Açık' : 'Kapalı'}</span>
        </div>
        <div style="display:flex; gap:6px; flex-wrap:wrap; margin:8px 0;">
          ${inviteUrl ? `<button type="button" class="wp-pill-btn active" data-action="group-copy-invite" data-arg="${escapeHtml(inviteUrl)}">Davet Linkini Kopyala</button>` : ''}
          <button type="button" class="wp-pill-btn" data-action="group-rotate-invite" data-arg="${escapeHtml(roomId)}">${inviteUrl ? 'Linki Sıfırla' : 'Davet Linki Oluştur'}</button>
        </div>
      ` : (g.only_admins_can_send ? '<p class="hint" style="margin:4px 0;">Bu grupta yalnızca yöneticiler mesaj gönderebilir.</p>' : '')}
      <div class="ci-list-stack" style="margin-top:8px;">
        ${(g.members || []).slice(0, 20).map((m) => `
          <div class="ci-doc-row">
            <div>
              <b>${escapeHtml(m.display_name || 'Üye')}</b>
              ${m.username ? `<span style="color:var(--muted);font-size:11px;"> @${escapeHtml(m.username)}</span>` : ''}
            </div>
            <div style="display:flex; gap:6px; align-items:center;">
              <span class="ci-role-badge">${roleLabel(m.role)}</span>
              ${isAdmin && m.role !== 'owner' && m.user_id !== state.user?.id ? `
                <button type="button" class="wp-pill-btn" data-action="group-set-role" data-arg="${escapeHtml(roomId)}|${escapeHtml(m.user_id)}|${m.role === 'admin' ? 'member' : 'admin'}">
                  ${m.role === 'admin' ? 'Üye Yap' : 'Yönetici Yap'}
                </button>` : ''}
            </div>
          </div>`).join('')}
      </div>`;
  } catch {
    box.innerHTML = `<div class="q-card-title"><span>Grup Yönetimi & Roller</span></div>
      <p class="hint">Grup yönetim bilgileri şu an yüklenemedi.</p>`;
  }
}

function getQuickReactions() {
  const out = [];
  const seen = new Set();
  for (const e of [...(state.recentEmojis || []), ...DEFAULT_QUICK_REACTIONS]) {
    if (!e || seen.has(e)) continue;
    seen.add(e);
    out.push(e);
    if (out.length >= 6) break;
  }
  return out;
}

function recordRecentEmoji(emoji) {
  if (!emoji) return;
  state.recentEmojis = [emoji, ...(state.recentEmojis || []).filter((x) => x !== emoji)].slice(0, 32);
  vaultSet('recent_emojis_v10', state.recentEmojis).catch(() => {});
}

function openEmojiPicker({ mode = 'composer', messageId = null } = {}) {
  state.emojiPickerMode = mode;
  state.emojiPickerTargetMsgId = messageId;
  state.emojiSearchQuery = '';
  const pop = document.getElementById('emoji-picker-popover');
  const modeBar = document.getElementById('emoji-picker-mode-bar');
  const mainTabs = document.getElementById('picker-main-tabs');
  const searchInp = document.getElementById('emoji-search-input');
  document.getElementById('quick-react-bar')?.classList.add('hidden');
  if (modeBar) modeBar.classList.toggle('hidden', mode !== 'reaction');
  if (mainTabs) mainTabs.classList.toggle('hidden', mode === 'reaction');
  if (mode === 'reaction') state.pickerTab = 'emoji';
  if (searchInp) searchInp.value = '';
  syncPickerTabVisibility();
  renderEmojiPicker();
  if (state.pickerTab === 'stickers') renderStickerPicker();
  pop?.classList.remove('hidden');
  if (state.pickerTab === 'emoji') setTimeout(() => searchInp?.focus(), 40);
}

function syncPickerTabVisibility() {
  const tab = state.pickerTab || 'emoji';
  document.getElementById('picker-tab-emoji')?.classList.toggle('active', tab === 'emoji');
  document.getElementById('picker-tab-stickers')?.classList.toggle('active', tab === 'stickers');
  document.getElementById('picker-tab-import')?.classList.toggle('active', tab === 'import');
  document.getElementById('picker-emoji-view')?.classList.toggle('hidden', tab !== 'emoji');
  document.getElementById('picker-sticker-view')?.classList.toggle('hidden', tab !== 'stickers');
  document.getElementById('picker-import-view')?.classList.toggle('hidden', tab !== 'import');
}

function getAllStickerPacks() {
  const favPack = state.favoriteStickers?.length
    ? [{ id: 'favorites', name: 'Favoriler', icon: '⭐', builtin: true, stickers: state.favoriteStickers }]
    : [];
  return [...favPack, ...(state.customStickerPacks || []), ...BUILTIN_STICKER_PACKS];
}

function renderStickerPicker() {
  const tabsEl = document.getElementById('sticker-pack-tabs');
  const gridEl = document.getElementById('sticker-grid');
  if (!tabsEl || !gridEl) return;
  const packs = getAllStickerPacks();
  if (!packs.some((p) => p.id === state.stickerPackId)) {
    state.stickerPackId = packs[0]?.id || 'tr_daily';
  }
  const activePack = packs.find((p) => p.id === state.stickerPackId) || packs[0];

  tabsEl.innerHTML = packs.map((p) => `
    <button type="button" class="sticker-pack-tab ${p.id === activePack?.id ? 'active' : ''}" data-action="select-sticker-pack" data-arg="${escapeHtml(p.id)}" title="${escapeHtml(p.name)}">
      <span>${escapeHtml(p.icon || '🎨')}</span>
      <span class="sticker-pack-tab-label">${escapeHtml(p.name)}</span>
    </button>`).join('');

  if (!activePack || !activePack.stickers?.length) {
    gridEl.innerHTML = '<div style="grid-column:1/-1; text-align:center; padding:26px 8px; font-size:13px; color:var(--muted);">Bu pakette henüz çıkartma yok. ➕ WP / Ekle sekmesinden WhatsApp çıkartmalarını aktarabilirsin.</div>';
    return;
  }

  const headerRow = !activePack.builtin
    ? `<div class="sticker-pack-head">
        <span>${escapeHtml(activePack.name)} (${activePack.stickers.length})</span>
        <button type="button" class="wp-pill-btn danger" data-action="delete-sticker-pack" data-arg="${escapeHtml(activePack.id)}">Paketi Sil</button>
      </div>`
    : '';

  gridEl.innerHTML = headerRow + activePack.stickers.map((stk) => `
    <button type="button" class="sticker-cell" data-action="send-sticker" data-pack-id="${escapeHtml(activePack.id)}" data-arg="${escapeHtml(stk.id)}" title="${escapeHtml(stk.name)}">
      <img src="${escapeHtml(stk.dataUrl)}" alt="${escapeHtml(stk.name)}" loading="lazy">
    </button>`).join('');
}

async function sendStickerById(packId, stickerId) {
  if (!state.activeRoom || !state.user) return;
  const packs = getAllStickerPacks();
  const pack = packs.find((p) => p.id === packId) || packs[0];
  const stk = pack?.stickers?.find((s) => s.id === stickerId);
  if (!stk) return;
  closeEmojiPicker();
  try {
    const payload = buildStickerPayload({ id: stk.id, name: stk.name, pack: pack.name, dataUrl: stk.dataUrl });
    await sendTextToRoom(state.activeRoom.room_id, payload, { renderInActive: true });
  } catch (err) {
    showAppToast(err?.message || 'Çıkartma gönderilemedi.', true);
  }
}

async function saveStickerToFavorites(stk) {
  if (!stk?.dataUrl) return;
  const exists = (state.favoriteStickers || []).some((s) => s.dataUrl === stk.dataUrl);
  if (exists) {
    showAppToast('Bu çıkartma zaten favorilerinde.');
    return;
  }
  state.favoriteStickers = [{ id: stk.id || `fav-${Date.now()}`, name: stk.name || 'Favori', dataUrl: stk.dataUrl }, ...(state.favoriteStickers || [])].slice(0, 60);
  await vaultSet('quantro_fav_stickers_v1', state.favoriteStickers).catch(() => {});
  showAppToast('Çıkartma favorilere eklendi');
}

function openAvatarViewer({ name = 'Profil Fotoğrafı', sub = '', avatarData = null } = {}) {
  const overlay = document.getElementById('avatar-viewer-overlay');
  const img = document.getElementById('avv-img');
  const mono = document.getElementById('avv-monogram');
  const nameEl = document.getElementById('avv-name');
  const subEl = document.getElementById('avv-sub');
  const dlBtn = document.getElementById('avv-download-btn');
  if (!overlay) return;

  if (nameEl) nameEl.textContent = name || 'Profil Fotoğrafı';
  if (subEl) subEl.textContent = sub || '';
  img?.classList.remove('zoomed');

  if (avatarData) {
    img.src = avatarData;
    img.classList.remove('hidden');
    mono.classList.add('hidden');
    if (dlBtn) {
      dlBtn.href = avatarData;
      dlBtn.download = `${String(name || 'quantro-profil').replace(/[^a-z0-9_-]/gi, '_')}.jpg`;
      dlBtn.classList.remove('hidden');
    }
  } else {
    img.src = '';
    img.classList.add('hidden');
    mono.className = `avv-monogram av-${avatarToneIndex(name)}`;
    mono.textContent = initialOf(name);
    mono.classList.remove('hidden');
    dlBtn?.classList.add('hidden');
  }
  overlay.classList.remove('hidden');
  activateFocusTrap(overlay);
}

let scheduledWatcherInterval = null;
function startScheduledMessageWatcher() {
  if (scheduledWatcherInterval) clearInterval(scheduledWatcherInterval);
  const session = state;
  let sending = false;
  scheduledWatcherInterval = setInterval(async () => {
    if (sending || session !== state || !state.user || !state.scheduledMessages?.length) return;
    if (!navigator.onLine && !state.demoMode) return;
    const now = Date.now();
    const { due } = getDueScheduledMessages(state.scheduledMessages, now);
    const item = due.find(row => !row.retryAt || row.retryAt <= now);
    if (!item) return;
    sending = true;
    try {
      let delivered = false;
      try {
        const msg = await sendTextToRoom(item.roomId, item.text, { clientId: item.clientId });
        delivered = Boolean(msg?.id);
      } catch { /* retain for retry */ }
      if (session !== state) return;
      state.scheduledMessages = scheduleAfterAttempt(state.scheduledMessages, item, delivered);
      await vaultSet(accountKey('scheduled_messages_v1'), state.scheduledMessages);
      if (session !== state) return;
      if (delivered) showAppToast('Zamanlanan mesaj g\u00f6nderildi.');
      else if (!item.attempts) showAppToast('Teslim bekleniyor. Yeniden denenecek.', true);
      if (!document.getElementById('schedule-msg-overlay')?.classList.contains('hidden')) renderScheduledPendingList();
    } catch {
      showAppToast('Zamanlama kaydedilemedi.', true);
    } finally {
      sending = false;
    }
  }, 5000);
}

function renderScheduledPendingList() {
  const wrap = document.getElementById('sched-pending-wrap');
  if (!wrap) return;
  const list = state.scheduledMessages || [];
  if (!list.length) {
    wrap.innerHTML = '<p class="hint">Bekleyen zamanlanmış mesaj yok.</p>';
    return;
  }
  wrap.innerHTML = `<h3 style="margin:0 0 8px; font-size:12.5px; color:var(--muted);">Bekleyen Zamanlanmış Mesajlar (${list.length})</h3>` + list.map((item) => `
    <div class="wp-device-row">
      <div style="min-width:0;">
        <div class="wp-t-title">${escapeHtml(item.roomName)} · <span class="mono" style="font-size:11px; color:var(--cyan);">${new Date(item.sendAt).toLocaleString('tr-TR', { dateStyle: 'short', timeStyle: 'short' })}</span></div>
        <div class="wp-t-sub" style="overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">${escapeHtml(item.text)}</div>
      </div>
      <button type="button" class="wp-pill-btn danger" data-action="cancel-scheduled-msg" data-arg="${escapeHtml(item.id)}">İptal</button>
    </div>`).join('');
}

function formatDatetimeLocalValue(date) {
  const pad = (n) => String(n).padStart(2, '0');
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`;
}

function openScheduleModal() {
  if (!state.activeRoom) return;
  const txtEl = document.getElementById('sched-msg-text');
  const timeEl = document.getElementById('sched-msg-time');
  const currentComposer = document.getElementById('msg-input')?.value?.trim() || '';
  if (txtEl) txtEl.value = currentComposer;
  const defTime = new Date(Date.now() + 15 * 60_000);
  if (timeEl) timeEl.value = formatDatetimeLocalValue(defTime);
  renderScheduledPendingList();
  document.getElementById('schedule-msg-overlay')?.classList.remove('hidden');
}

async function sendTextToRoom(roomId, rawContent, { renderInActive = true, clientId = crypto.randomUUID() } = {}) {
  const ownerId = state.user?.id;
  if (!roomId || !rawContent || !state.user) return null;
  const wireContent = await encryptOutgoingText(rawContent, roomId, null);
  if (ownerId !== state.user?.id) throw new Error('Session changed');
  if (state.demoMode) {
    const msg = {
      id: 'demo-msg-' + Date.now() + '-' + Math.random().toString(36).slice(2, 5),
      room_id: roomId,
      sender: state.user.display_name,
      sender_id: state.user.id,
      content: wireContent,
      created_at: new Date().toISOString(),
    };
    (state.demoMessages[roomId] = state.demoMessages[roomId] || []).push(msg);
    if (renderInActive && state.activeRoom?.room_id === roomId) await renderMessage(msg);
    return msg;
  }
  const body = { action: 'send', room_id: roomId, content: wireContent, client_id: clientId, owner_id: ownerId };
  const res = await apiFetch('/api/messages', { method: 'POST', body, timeoutMs: 20000 });
  if (ownerId !== state.user?.id) return res.message;
  if (res.message && renderInActive && state.activeRoom?.room_id === roomId) {
    await renderMessage(res.message);
  }
  if (state.wpPrefs?.conversation_tones) playSynthTone('send_pop');
  return res.message || null;
}

function closeEmojiPicker() {
  document.getElementById('emoji-picker-popover')?.classList.add('hidden');
  state.emojiPickerMode = 'composer';
  state.emojiPickerTargetMsgId = null;
}

function renderEmojiPicker() {
  const skinRow = document.getElementById('emoji-skin-row');
  const tabs = document.getElementById('emoji-cat-tabs');
  const grid = document.getElementById('emoji-grid');
  if (!tabs || !grid) return;

  if (skinRow) {
    skinRow.innerHTML = SKIN_TONES.map((st) =>
      `<button type="button" class="emoji-skin-btn ${state.skinTone === st.id ? 'active' : ''}" title="${st.label}" data-action="set-skin-tone" data-arg="${escapeHtml(st.id)}">${st.sample}</button>`
    ).join('');
  }

  const allTabs = [
    ...(state.recentEmojis.length ? [{ id: 'recent', label: 'Sık Kullanılanlar', icon: '🕒', items: state.recentEmojis }] : []),
    ...ALL_EMOJI_CATEGORIES,
  ];
  if (!allTabs.some((t) => t.id === state.emojiCategory)) {
    state.emojiCategory = state.recentEmojis.length ? 'recent' : 'smileys';
  }

  tabs.innerHTML = allTabs.map((c) =>
    `<button type="button" class="emoji-cat-tab ${!state.emojiSearchQuery && state.emojiCategory === c.id ? 'active' : ''}" title="${escapeHtml(c.label)}" data-action="emoji-cat" data-arg="${c.id}">${c.icon}</button>`
  ).join('');

  let list;
  if (state.emojiSearchQuery.trim()) {
    list = searchEmojis(state.emojiSearchQuery, 120);
  } else {
    const cat = allTabs.find((c) => c.id === state.emojiCategory) || allTabs[0];
    list = cat.items;
  }

  if (!list.length) {
    grid.innerHTML = '<div style="grid-column:1/-1; text-align:center; padding:24px 8px; font-size:13px; color:var(--muted);">Eşleşen emoji bulunamadı.</div>';
    return;
  }

  const applyTone = state.emojiCategory !== 'recent' && !state.emojiSearchQuery.trim()
    ? (e) => applySkinTone(e, state.skinTone)
    : (e) => (state.skinTone ? applySkinTone(e, state.skinTone) : e);

  grid.innerHTML = list.map((raw) => {
    const e = applyTone(raw);
    return `<button type="button" class="emoji-cell" data-action="pick-emoji" data-arg="${escapeHtml(e)}">${e}</button>`;
  }).join('');
}

function openQuickReactBar(messageId) {
  const bar = document.getElementById('quick-react-bar');
  if (!bar) return;
  state.actionMessageId = messageId;
  const quick = getQuickReactions();
  bar.innerHTML = quick.map((e) =>
    `<button type="button" class="qr-btn" data-action="react" data-arg="${escapeHtml(messageId)}|${escapeHtml(e)}">${e}</button>`
  ).join('') + `<button type="button" class="qr-plus-btn" aria-label="Tüm emojilerden seç" title="Tüm emojiler (1.800+)" data-action="open-reaction-picker" data-arg="${escapeHtml(messageId)}">+</button>`;
  bar.classList.remove('hidden');
}

async function toggleMessageReaction(msgId, emoji) {
  if (!msgId || !emoji) return;
  recordRecentEmoji(emoji);
  document.getElementById('quick-react-bar')?.classList.add('hidden');
  closeOverlay('message-action-overlay');
  closeEmojiPicker();

  if (state.demoMode) {
    const map = (state.demoReactions[msgId] = state.demoReactions[msgId] || {});
    if (map[emoji]) delete map[emoji];
    else map[emoji] = 1;
    const rows = [];
    for (const [mid, obj] of Object.entries(state.demoReactions)) {
      for (const [em, cnt] of Object.entries(obj)) {
        if (cnt > 0) rows.push({ message_id: mid, emoji: em, count: cnt, reacted_by_me: true });
      }
    }
    applyReactions(rows);
    return;
  }

  try {
    await apiFetch('/api/messages', { method: 'POST', body: { action: 'react', message_id: msgId, emoji } });
    await loadMessages(false);
  } catch (err) {
    showAppToast(err.message || 'İfade eklenemedi.', true);
  }
}

async function openReactionDetailsSheet(msgId, clickedEmoji) {
  const body = document.getElementById('reaction-details-body');
  const title = document.getElementById('reaction-details-title');
  if (!body) return;
  if (title) title.textContent = `İfadeler ${clickedEmoji || ''}`;
  body.innerHTML = '<p class="hint">Yükleniyor...</p>';
  document.getElementById('reaction-details-overlay')?.classList.remove('hidden');

  let users = [];
  if (state.demoMode) {
    const map = state.demoReactions[msgId] || {};
    users = Object.keys(map).map((em) => ({ emoji: em, display_name: state.user?.display_name || 'Sen', is_me: true }));
  } else {
    const res = await apiFetch(`/api/messages?resource=reaction_users&message_id=${encodeURIComponent(msgId)}`).catch(() => ({ users: [] }));
    users = res.users || [];
  }

  if (!users.length) {
    body.innerHTML = '<p class="hint">Henüz ifade yok.</p>';
    return;
  }
  body.innerHTML = users.map((u) => `
    <div class="reaction-user-row" data-action="${u.is_me ? 'react' : 'close-overlay'}" data-arg="${u.is_me ? `${escapeHtml(msgId)}|${escapeHtml(u.emoji)}` : 'reaction-details-overlay'}">
      <div>
        <div style="font-size:14px;font-weight:500;">${escapeHtml(u.display_name || 'Kullanıcı')}${u.is_me ? ' (Sen)' : ''}</div>
        ${u.is_me ? '<div style="font-size:11.5px;color:var(--muted);">Kaldırmak için dokun</div>' : ''}
      </div>
      <span style="font-size:22px;">${escapeHtml(u.emoji)}</span>
    </div>`).join('')
    + `<button type="button" class="btn btn-secondary" style="margin-top:12px;" data-action="open-reaction-picker" data-arg="${escapeHtml(msgId)}">Başka bir ifade ekle (+)</button>`;
}

function autoResizeComposer() {
  const inp = document.getElementById('msg-input');
  if (!inp) return;
  inp.style.height = 'auto';
  inp.style.height = Math.min(120, Math.max(40, inp.scrollHeight)) + 'px';
  syncComposerPrimaryButton();
}

function updateEmojiAutocomplete() {
  const inp = document.getElementById('msg-input');
  const bar = document.getElementById('emoji-autocomplete-bar');
  if (!inp || !bar) return;
  const cursor = inp.selectionStart ?? inp.value.length;
  const before = inp.value.slice(0, cursor);

  // 1. Check /command Quick Templates first
  const tplMatch = matchQuickTemplates(before, state.wpPrefs?.quick_templates);
  if (tplMatch) {
    state.emojiAcState = null;
    state.templateAcState = tplMatch;
    bar.innerHTML = tplMatch.hits.map((tpl, idx) =>
      `<button type="button" class="emoji-ac-item ${idx === 0 ? 'active' : ''}" data-action="accept-template-ac" data-arg="${escapeHtml(tpl.cmd)}"><span class="mono" style="color:var(--cyan);font-weight:600;">${escapeHtml(tpl.cmd)}</span><span style="opacity:.82;">${escapeHtml(tpl.title)}</span></button>`
    ).join('');
    bar.classList.remove('hidden');
    return;
  }
  state.templateAcState = null;

  // 2. Check @Mention autocomplete in group chats
  if (state.activeRoom && !state.activeRoom.is_direct && Array.isArray(state.activeRoomMembers) && state.activeRoomMembers.length) {
    const mentionHit = matchMentionQuery(inp.value, cursor, state.activeRoomMembers);
    if (mentionHit) {
      state.emojiAcState = null;
      state.mentionAcState = mentionHit;
      bar.innerHTML = mentionHit.items.map((u, idx) =>
        `<button type="button" class="emoji-ac-item ${idx === 0 ? 'active' : ''}" data-action="accept-mention-ac" data-arg="${escapeHtml(u.user_id || u.id || '')}"><span class="mono" style="color:var(--cyan);font-weight:600;">@${escapeHtml(u.username || u.display_name || 'uye')}</span><span style="opacity:.82;">${escapeHtml(u.display_name || '')}</span></button>`
      ).join('');
      bar.classList.remove('hidden');
      return;
    }
  }
  state.mentionAcState = null;

  const found = matchEmojiShortcode(before);
  if (!found) {
    state.emojiAcState = null;
    bar.classList.add('hidden');
    bar.innerHTML = '';
    return;
  }
  state.emojiAcState = { ...found, activeIndex: 0 };
  bar.innerHTML = found.matches.map((m, idx) =>
    `<button type="button" class="emoji-ac-item ${idx === 0 ? 'active' : ''}" data-action="accept-emoji-ac" data-arg="${escapeHtml(m.emoji)}"><span>${m.emoji}</span><span class="mono" style="opacity:.75;">:${escapeHtml(m.hint)}</span></button>`
  ).join('');
  bar.classList.remove('hidden');
}

function acceptTemplateAutocomplete(cmd) {
  const inp = document.getElementById('msg-input');
  const ac = state.templateAcState;
  if (!inp || !ac) return;
  const hit = ac.hits.find((h) => h.cmd === cmd) || ac.hits[0];
  if (!hit) return;
  const cursor = inp.selectionStart ?? inp.value.length;
  inp.value = inp.value.slice(0, ac.matchStart) + hit.text + inp.value.slice(cursor);
  const nextPos = ac.matchStart + hit.text.length;
  inp.setSelectionRange?.(nextPos, nextPos);
  state.templateAcState = null;
  document.getElementById('emoji-autocomplete-bar')?.classList.add('hidden');
  autoResizeComposer();
  inp.focus();
}

function acceptMentionAutocomplete(userId) {
  const inp = document.getElementById('msg-input');
  const ac = state.mentionAcState;
  if (!inp || !ac) return;
  const hit = ac.items.find((u) => String(u.user_id || u.id || '') === String(userId)) || ac.items[0];
  if (!hit) return;
  const cursor = inp.selectionStart ?? inp.value.length;
  const next = insertMentionAtCursor(inp.value, cursor, hit);
  inp.value = next.value;
  inp.setSelectionRange?.(next.cursor, next.cursor);
  state.mentionAcState = null;
  document.getElementById('emoji-autocomplete-bar')?.classList.add('hidden');
  autoResizeComposer();
  inp.focus();
}

function acceptEmojiAutocomplete(emoji) {
  const inp = document.getElementById('msg-input');
  const ac = state.emojiAcState;
  if (!inp || !ac) return;
  const cursor = inp.selectionStart ?? inp.value.length;
  const start = Math.max(0, cursor - ac.replaceLength);
  const chosen = applySkinTone(emoji, state.skinTone);
  inp.value = inp.value.slice(0, start) + chosen + ' ' + inp.value.slice(cursor);
  const nextPos = start + chosen.length + 1;
  inp.setSelectionRange?.(nextPos, nextPos);
  recordRecentEmoji(chosen);
  state.emojiAcState = null;
  document.getElementById('emoji-autocomplete-bar')?.classList.add('hidden');
  autoResizeComposer();
  inp.focus();
}

function wrapSelectionMarkdown(marker) {
  const inp = document.getElementById('msg-input');
  if (!inp) return;
  const s = inp.selectionStart ?? inp.value.length;
  const e = inp.selectionEnd ?? inp.value.length;
  const selected = inp.value.slice(s, e) || 'metin';
  inp.value = inp.value.slice(0, s) + marker + selected + marker + inp.value.slice(e);
  inp.setSelectionRange?.(s + marker.length, s + marker.length + selected.length);
  autoResizeComposer();
}

function scrollToMessageWithFlash(msgId) {
  const target = document.querySelector(`[data-message-id="${msgId}"]`);
  if (!target) return;
  target.scrollIntoView({ behavior: 'smooth', block: 'center' });
  target.classList.remove('msg-flash');
  void target.offsetWidth;
  target.classList.add('msg-flash');
}

function updateInChatSearch(query) {
  const q = String(query || '').trim().toLowerCase();
  document.querySelectorAll('.msg-row.search-active-hit').forEach((r) => r.classList.remove('search-active-hit'));
  const cntEl = document.getElementById('msg-search-count');
  if (!q) {
    state.searchMatchIds = [];
    state.searchMatchIndex = -1;
    if (cntEl) cntEl.textContent = '';
    return;
  }
  const matches = [];
  document.querySelectorAll('#messages .msg-row[data-message-id]').forEach((row) => {
    const txt = (row.querySelector('.bubble-text')?.textContent || '').toLowerCase();
    if (txt.includes(q)) matches.push(row.dataset.messageId);
  });
  state.searchMatchIds = matches;
  state.searchMatchIndex = matches.length ? matches.length - 1 : -1;
  jumpInChatSearch(0);
}

function jumpInChatSearch(delta) {
  const cntEl = document.getElementById('msg-search-count');
  const total = state.searchMatchIds.length;
  document.querySelectorAll('.msg-row.search-active-hit').forEach((r) => r.classList.remove('search-active-hit'));
  if (!total) {
    if (cntEl) cntEl.textContent = '0 / 0';
    return;
  }
  state.searchMatchIndex = (state.searchMatchIndex + delta + total) % total;
  const id = state.searchMatchIds[state.searchMatchIndex];
  const row = document.querySelector(`[data-message-id="${id}"]`);
  if (row) {
    row.classList.add('search-active-hit');
    scrollToMessageWithFlash(id);
  }
  if (cntEl) cntEl.textContent = `${state.searchMatchIndex + 1} / ${total}`;
}

function openMediaPreviewSheet(file) {
  if (!file || !state.activeRoom) return;
  if (file.size > E2EE_MAX_FILE_BYTES) {
    showAppToast('Maksimum uçtan uca şifreli dosya sınırı 50 MB.', true);
    return;
  }
  let type = 'file';
  if (file.type.startsWith('image/')) type = 'image';
  else if (file.type.startsWith('video/')) type = 'video';
  else if (file.type.startsWith('audio/')) type = 'audio';

  if (state.pendingMediaPreviewUrl) {
    try { URL.revokeObjectURL(state.pendingMediaPreviewUrl); } catch { /* noop */ }
  }
  state.pendingMediaFile = file;
  state.pendingMediaType = type;
  state.pendingMediaRotateDeg = 0;
  state.pendingMediaHd = false;
  state.pendingMediaPreviewUrl = URL.createObjectURL(file);

  const imgTools = document.getElementById('media-image-tools');
  const hdBtn = document.getElementById('media-hd-btn');
  if (imgTools) imgTools.classList.toggle('hidden', type !== 'image');
  if (hdBtn) {
    hdBtn.classList.remove('active');
    hdBtn.setAttribute('aria-pressed', 'false');
    hdBtn.textContent = 'HD: Kapalı (Hızlı)';
  }

  const metaEl = document.getElementById('media-preview-meta');
  const stageEl = document.getElementById('media-preview-stage');
  const capEl = document.getElementById('media-caption-input');
  const sizeStr = file.size >= 1024 * 1024 ? `${(file.size / (1024 * 1024)).toFixed(2)} MB` : `${Math.max(1, Math.round(file.size / 1024))} KB`;
  if (metaEl) metaEl.textContent = `${file.name || 'pano-goruntusu.png'} · ${sizeStr} · AES-256-GCM`;
  if (capEl) capEl.value = '';
  if (stageEl) {
    if (type === 'image') {
      stageEl.innerHTML = `<img src="${state.pendingMediaPreviewUrl}" alt="Önizleme">`;
    } else if (type === 'video') {
      stageEl.innerHTML = `<video src="${state.pendingMediaPreviewUrl}" controls></video>`;
    } else {
      stageEl.innerHTML = `<div style="text-align:center;"><div style="font-weight:600;font-size:14px;">${escapeHtml(file.name || 'Dosya')}</div><div style="font-size:12px;color:var(--muted);margin-top:4px;">${sizeStr}</div></div>`;
    }
  }
  document.getElementById('media-preview-overlay')?.classList.remove('hidden');
  setTimeout(() => capEl?.focus(), 60);
}

function clearPendingMediaPreview() {
  if (state.pendingMediaPreviewUrl) {
    try { URL.revokeObjectURL(state.pendingMediaPreviewUrl); } catch { /* noop */ }
  }
  state.pendingMediaFile = null;
  state.pendingMediaType = null;
  state.pendingMediaPreviewUrl = null;
  state.mediaViewOnceNext = false;
  const voBtn = document.getElementById('media-view-once-btn');
  if (voBtn) { voBtn.classList.remove('active'); voBtn.setAttribute('aria-pressed', 'false'); }
  closeOverlay('media-preview-overlay');
}

function buildViewOnceCardHtml(msgId, { opened = false, mediaType = null } = {}) {
  const TYPE_LABELS = { image: 'Fotoğraf', video: 'Video', audio: 'Sesli mesaj', file: 'Dosya' };
  const title = opened ? 'Açıldı' : (mediaType ? (TYPE_LABELS[mediaType] || 'Tek seferlik medya') : 'Tek seferlik mesaj');
  const sub = opened ? 'Tek seferlik · Görüntülendi' : 'Görüntülemek için dokun';
  const iconSvg = opened
    ? '<svg class="icon" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9" stroke-dasharray="3 4"/><path d="M9 12h6"/></svg>'
    : '<svg class="icon" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9" stroke-dasharray="18 5"/><path d="M12 8v8M10 10l2-2"/></svg>';
  if (opened) {
    return `<div class="vo-bubble-card opened" data-vo-card="${escapeHtml(msgId)}">
      <span class="vo-bubble-icon">${iconSvg}</span>
      <span class="vo-bubble-meta"><span class="vo-bubble-title">${title}</span><span class="vo-bubble-sub">${sub}</span></span>
    </div>`;
  }
  return `<button type="button" class="vo-bubble-card" data-vo-card="${escapeHtml(msgId)}" data-action="reveal-view-once" data-arg="${escapeHtml(msgId)}">
    <span class="vo-bubble-icon">${iconSvg}</span>
    <span class="vo-bubble-meta"><span class="vo-bubble-title">${title}</span><span class="vo-bubble-sub">${sub}</span></span>
  </button>`;
}

async function openViewOnceViewer(msgId) {
  if (!msgId || state.viewedOnceIds.has(msgId)) return;
  const entry = state.viewOnceRegistry[msgId];
  if (!entry) return;

  state.activeViewOnceId = msgId;
  const viewer = document.getElementById('view-once-viewer-overlay');
  const stage = document.getElementById('vo-stage');
  const avEl = document.getElementById('vo-sender-avatar');
  const nameEl = document.getElementById('vo-sender-name');
  const metaEl = document.getElementById('vo-sender-meta');
  const txtEl = document.getElementById('vo-countdown-text');
  if (!viewer || !stage) return;

  const senderName = entry.sender || state.user?.display_name || 'Quantro';
  const timeStr = entry.created_at ? new Date(entry.created_at).toLocaleTimeString('tr-TR', { hour: '2-digit', minute: '2-digit' }) : '';
  if (avEl) {
    avEl.className = `room-avatar small av-${avatarToneIndex(senderName)}`;
    avEl.textContent = initialOf(senderName);
  }
  if (nameEl) nameEl.textContent = senderName;
  if (metaEl) metaEl.textContent = `${timeStr ? timeStr + ' · ' : ''}Uçtan uca şifreli`;
  if (txtEl) txtEl.textContent = 'Tek seferlik';

  viewer.classList.remove('hidden', 'vo-privacy-blur');
  try {
    if (typeof window !== 'undefined' && window.QuantroAndroid && typeof window.QuantroAndroid.setScreenShield === 'function') {
      window.QuantroAndroid.setScreenShield(true);
    }
  } catch { /* non-Android */ }

  if (entry.kind === 'text') {
    const txt = entry.text || '';
    const emojiCnt = countStandaloneEmojis(txt);
    const jumboCls = emojiCnt >= 1 && emojiCnt <= 3 ? ' vo-jumbo' : '';
    stage.innerHTML = `<div class="vo-text-card${jumboCls}">${formatMessageMarkdown(txt)}</div>`;
    return;
  }

  // View-Once E2EE Media: decrypt strictly on-demand in RAM, NEVER store in decryptedBlobUrls!
  // Zero time limit: stays open until the user explicitly closes it.
  stage.innerHTML = '<div class="vo-loading">Şifreli medya bellek içinde çözülüyor...</div>';
  try {
    const m = entry.message;
    const desc = entry.descriptor;
    let blob;
    if (desc?.__qrsa_type === 'attachment_chunked' && Array.isArray(desc.paths)) {
      const encryptedChunks = [];
      for (const cp of desc.paths) {
        const r = await fetch(`/api/attachments?path=${encodeURIComponent(cp)}`, { credentials: 'same-origin' });
        if (!r.ok) throw new Error('Parça indirilemedi');
        encryptedChunks.push(new Uint8Array(await r.arrayBuffer()));
      }
      const dec = await decryptChunkedAttachment({ encryptedChunks, descriptor: desc, roomId: m.room_id, senderId: m.sender_id });
      blob = new Blob([dec.bytes], { type: dec.mimeType });
    } else {
      const resp = await fetch(`/api/attachments?path=${encodeURIComponent(m.attachment_url)}`, { credentials: 'same-origin' });
      if (!resp.ok) throw new Error('Medya indirilemedi');
      const cipherBytes = new Uint8Array(await resp.arrayBuffer());
      const dec = await decryptAttachment({ encryptedBytes: cipherBytes, descriptor: desc, roomId: m.room_id, senderId: m.sender_id });
      blob = new Blob([dec.bytes], { type: dec.mimeType });
    }
    if (state.activeViewOnceId !== msgId) return; // user closed early
    const blobUrl = URL.createObjectURL(blob);
    state.activeViewOnceBlobUrl = blobUrl;
    const captionHtml = desc?.caption ? `<div class="vo-caption-bar">${formatMessageMarkdown(desc.caption)}</div>` : '';

    if (m.attachment_type === 'image') {
      stage.innerHTML = `<img src="${blobUrl}" class="vo-media-img" alt="Tek seferlik fotoğraf" draggable="false">${captionHtml}`;
    } else if (m.attachment_type === 'video') {
      stage.innerHTML = `<video src="${blobUrl}" class="vo-media-video" controls controlsList="nodownload" autoplay playsinline></video>${captionHtml}`;
    } else if (m.attachment_type === 'audio') {
      stage.innerHTML = `<div class="vo-text-card"><audio src="${blobUrl}" controls controlsList="nodownload" autoplay style="width:100%;"></audio></div>${captionHtml}`;
    } else {
      stage.innerHTML = `<div class="vo-text-card">${escapeHtml(m.attachment_name || 'Tek seferlik dosya')}</div>${captionHtml}`;
    }
  } catch (err) {
    stage.innerHTML = `<div class="vo-loading">Şifreli medya çözülemedi: ${escapeHtml(err.message)}</div>`;
  }
}

async function closeViewOnceViewer() {
  if (state.viewOnceCountdownInterval) {
    clearInterval(state.viewOnceCountdownInterval);
    state.viewOnceCountdownInterval = null;
  }
  const msgId = state.activeViewOnceId;
  state.activeViewOnceId = null;

  if (state.activeViewOnceBlobUrl) {
    try { URL.revokeObjectURL(state.activeViewOnceBlobUrl); } catch { /* noop */ }
    state.activeViewOnceBlobUrl = null;
  }

  const viewer = document.getElementById('view-once-viewer-overlay');
  const stage = document.getElementById('vo-stage');
  if (viewer) viewer.classList.add('hidden');
  if (stage) stage.innerHTML = '';
  syncShieldedRoomUi(state.activeRoom);

  if (msgId) {
    const entry = state.viewOnceRegistry[msgId];
    const mediaType = entry?.kind === 'media' ? entry.message?.attachment_type : null;
    delete state.viewOnceRegistry[msgId];
    state.viewedOnceIds.add(msgId);
    await vaultSet('viewed_once_ids', Array.from(state.viewedOnceIds)).catch(() => {});
    const card = document.querySelector(`[data-vo-card="${msgId}"]`);
    if (card) {
      const wrap = document.createElement('div');
      wrap.innerHTML = buildViewOnceCardHtml(msgId, { opened: true, mediaType });
      if (wrap.firstElementChild) card.replaceWith(wrap.firstElementChild);
    }
  }
}

function stopVoiceRecordUi() {
  if (state.voiceRecTimerInterval) {
    clearInterval(state.voiceRecTimerInterval);
    state.voiceRecTimerInterval = null;
  }
  document.getElementById('voice-record-bar')?.classList.add('hidden');
  document.getElementById('composer-form')?.classList.remove('hidden');
  document.getElementById('mic-btn')?.classList.remove('recording');
}

function updateMultiSelectBar() {
  const bar = document.getElementById('multi-select-bar');
  const cnt = document.getElementById('multi-select-count');
  if (bar) bar.classList.toggle('hidden', !state.multiSelectMode);
  if (cnt) cnt.textContent = `${state.selectedMessageIds.size} seçili`;
  document.querySelectorAll('#messages .msg-row[data-message-id]').forEach((row) => {
    row.classList.toggle('selecting', state.multiSelectMode);
    row.classList.toggle('selected', state.multiSelectMode && state.selectedMessageIds.has(row.dataset.messageId));
  });
}

function enterMultiSelectMode(initialMsgId = null) {
  state.multiSelectMode = true;
  state.selectedMessageIds = new Set();
  if (initialMsgId) state.selectedMessageIds.add(initialMsgId);
  updateMultiSelectBar();
}

function exitMultiSelectMode() {
  state.multiSelectMode = false;
  state.selectedMessageIds = new Set();
  updateMultiSelectBar();
}

function openDeleteMessageModal(messageIds) {
  const ids = Array.isArray(messageIds) ? messageIds.filter(Boolean) : [messageIds].filter(Boolean);
  if (!ids.length) return;
  const allMine = ids.every((id) => {
    const row = document.querySelector(`[data-message-id="${id}"]`);
    return row && row.classList.contains('me');
  });
  state.deleteModalMessageIds = ids;
  state.deleteModalCanEveryone = allMine;
  document.getElementById('msg-delete-title').textContent = ids.length > 1 ? `${ids.length} mesajı sil` : 'Mesajı sil';
  document.getElementById('msg-delete-sub').textContent = allMine
    ? '"Benden sil" yalnızca sende gizler; "Herkes için sil" tüm katılımcılardan kaldırır.'
    : 'Bu mesaj yalnızca senin cihazından ve hesabından gizlenecek.';
  document.getElementById('btn-del-everyone')?.classList.toggle('hidden', !allMine);
  document.getElementById('msg-delete-overlay')?.classList.remove('hidden');
}

function openMessageInfoSheet(messageId) {
  const cached = state.activeMessagesCache.find((m) => m.id === messageId);
  const meta = state.qrsa.messageMeta[messageId] || {};
  const tick = state.activeTicksMap[messageId] || (cached?.mine ? 'sent' : 'received');
  const tickLabel = tick === 'read' ? 'Okundu (Çift Mavi Tik)' : (tick === 'delivered' ? 'İletildi (Çift Tik)' : (tick === 'sent' ? 'Gönderildi (Tek Tik)' : 'Alındı'));
  const body = document.getElementById('msg-info-body');
  if (!body) return;
  body.innerHTML = `
    <div class="q-card">
      <div class="q-card-title"><span>Teslimat ve Zaman</span></div>
      <div class="q-stat-grid">
        <div class="q-stat"><div class="q-stat-label">Durum</div><div class="q-stat-val">${escapeHtml(tickLabel)}</div></div>
        <div class="q-stat"><div class="q-stat-label">Gönderen</div><div class="q-stat-val">${escapeHtml(cached?.sender || state.user?.display_name || '-')}</div></div>
        <div class="q-stat"><div class="q-stat-label">Gönderilme</div><div class="q-stat-val">${cached?.created_at ? escapeHtml(new Date(cached.created_at).toLocaleString('tr-TR')) : '-'}</div></div>
        <div class="q-stat"><div class="q-stat-label">Düzenlenme</div><div class="q-stat-val">${cached?.edited_at ? escapeHtml(new Date(cached.edited_at).toLocaleString('tr-TR')) : 'Düzenlenmedi'}</div></div>
      </div>
    </div>
    <div class="q-card">
      <div class="q-card-title"><span>Uçtan Uca Şifreleme (QRSA1)</span></div>
      <div class="q-stat-grid">
        <div class="q-stat"><div class="q-stat-label">Protokol</div><div class="q-stat-val">${escapeHtml(meta.alg || 'QRSA1 + AES-256-GCM')}</div></div>
        <div class="q-stat"><div class="q-stat-label">RSA-PSS İmza</div><div class="q-stat-val">${meta.verified === true ? 'Doğrulandı ✓' : (meta.verified === false ? 'Uyarı' : 'Oda Anahtarı')}</div></div>
        <div class="q-stat"><div class="q-stat-label">PFS Ratchet</div><div class="q-stat-val">${meta.ratchetIndex !== null && meta.ratchetIndex !== undefined ? '#' + meta.ratchetIndex : 'Standart'}</div></div>
        <div class="q-stat"><div class="q-stat-label">Kuantum Kaynak</div><div class="q-stat-val">${escapeHtml(meta.qrngSource || state.qrsa.qrngSource || 'CSPRNG')}</div></div>
      </div>
    </div>`;
  document.getElementById('msg-info-overlay')?.classList.remove('hidden');
}

// ---------------- Active Room & Messages ----------------
function isMobile() { return window.innerWidth < 860; }

async function openRoom(room) {
  // Save current room's draft before switching
  const msgInputEl = document.getElementById('msg-input');
  if (state.activeRoom && msgInputEl && !state.editingMessageId) {
    const prevDraft = msgInputEl.value;
    if (prevDraft.trim()) state.draftsByRoom[state.activeRoom.room_id] = prevDraft;
    else delete state.draftsByRoom[state.activeRoom.room_id];
    vaultSet(accountKey('drafts_by_room'), state.draftsByRoom).catch(() => {});
  }

  exitMultiSelectMode();
  document.getElementById('emoji-picker-popover')?.classList.add('hidden');
  state.activeRoom = room;
  state.renderedMsgSig = '';
  state.starredFilterOn = false;
  state.inRoomUnread = 0;
  state.lastRenderedDateKey = '';
  state.activeMessagesCache = [];
  state.disappearingTtlSec = Number(room.disappear_ttl_sec || state.wpPrefs?.default_timer_sec || 0);
  state.localReadAt[room.room_id] = Date.now() + 2000;
  room.unread_count = 0;
  room.marked_unread = false;
  state.justArrivedRooms.delete(room.room_id);
  document.getElementById('scroll-new-pill')?.classList.add('hidden');
  if (state.incomingToastRoomId === room.room_id) {
    document.getElementById('incoming-msg-toast')?.classList.add('hidden');
  }
  updateUnreadTabIndicators();
  renderListFilterRow();
  renderRoomList();

  const label = getRoomDisplayName(room);
  document.getElementById('room-name-label').textContent = label;
  const hdrAv = document.getElementById('room-header-avatar');
  if (hdrAv) {
    hdrAv.className = `room-avatar small av-${avatarToneIndex(label)}`;
    hdrAv.innerHTML = room.other_avatar ? `<img src="${escapeHtml(room.other_avatar)}" alt="${escapeHtml(label)}">` : escapeHtml(initialOf(label));
  }
  document.getElementById('room-group-badge').classList.toggle('hidden', room.is_direct);
  document.getElementById('room-sub-label').textContent = state.demoMode
    ? 'çevrimiçi'
    : (room.is_blocked ? 'engellendi' : (room.other_last_seen ? 'son görülme: ' + timeAgo(room.other_last_seen) : 'çevrimiçi'));
  const ttlBtn = document.getElementById('ttl-btn');
  if (ttlBtn) ttlBtn.style.borderColor = state.disappearingTtlSec > 0 ? 'var(--amber)' : '';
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
  syncShieldedRoomUi(room);
  if (msgInputEl) msgInputEl.value = state.draftsByRoom[room.room_id] || '';
  if (!state.demoMode) {
    fetchRoomPrekeyBundles(room.room_id).catch(() => {});
    startRealtimeStream();
  }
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
  syncShieldedRoomUi(null);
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
  const boxEl = document.getElementById('messages');
  if (!isPoll && !state.demoMode && boxEl) renderChatSkeleton(boxEl);
  let data = [];
  let ticks = [];
  let reactions = [];
  let hasMore = false;
  let nextCursor = null;
  if (state.demoMode) {
    data = state.demoMessages[state.activeRoom.room_id] || [];
  } else {
    const res = await apiFetch(`/api/messages?room_id=${encodeURIComponent(state.activeRoom.room_id)}&limit=60`);
    data = res.messages || [];
    ticks = res.ticks || [];
    reactions = res.reactions || [];
    hasMore = Boolean(res.has_more);
    nextCursor = res.next_cursor || null;
    if (Array.isArray(res.starred_ids)) {
      res.starred_ids.forEach((sid) => state.starredIds.add(sid));
    }
    if (res.pinned_message && res.pinned_message.message_id) {
      state.pinnedByRoom[state.activeRoom.room_id] = {
        id: res.pinned_message.message_id,
        text: res.pinned_message.preview || 'Sabitlenen mesaj',
      };
      renderPinnedBar();
    } else if (res.pinned_message === null && state.pinnedByRoom[state.activeRoom.room_id]) {
      delete state.pinnedByRoom[state.activeRoom.room_id];
      renderPinnedBar();
    }
    state.localReadAt[state.activeRoom.room_id] = Date.now() + 2000;
  }

  const sig = `${data.length}:${data[data.length - 1]?.id || ''}:${data[data.length - 1]?.edited_at || ''}:${data[data.length - 1]?.deleted_at || ''}:${reactions.length}:${state.starredIds.size}`;
  if (isPoll && sig === state.renderedMsgSig) {
    applyTicks(ticks);
    return;
  }

  const box = document.getElementById('messages');
  const existingIds = new Set(Array.from(box.querySelectorAll('[data-message-id]')).map((n) => n.dataset.messageId));
  const wasAtBottom = !isPoll || (box.scrollHeight - box.scrollTop - box.clientHeight < 110);
  state.renderedMsgSig = sig;
  if (!isPoll) {
    state.hasMoreMessages = hasMore;
    state.oldestMessageCursor = nextCursor;
  }

  const lockSvg = '<svg class="icon" viewBox="0 0 24 24" style="width:12px;height:12px;"><rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/></svg>';
  const systemPill = `<div class="e2ee-system-pill" role="button" tabindex="0" data-action="open-inspector">${lockSvg}<span>Mesajlar ve aramalar uçtan uca şifrelenir.</span></div>`;
  const loadOlderBtn = (!isPoll && hasMore && nextCursor)
    ? '<button type="button" id="load-older-btn" class="load-older-pill" data-action="load-older-messages">Daha eski mesajları yükle</button>'
    : '';

  let newFromOtherCount = 0;
  if (!isPoll) {
    box.innerHTML = systemPill + loadOlderBtn;
    state.lastRenderedDateKey = '';
    state.activeMessagesCache = [];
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
  applyMessageClustering(box);
  pruneOffscreenMessages(box, 250);
  applyTicks(ticks);
  applyReactions(reactions);
  if (state.multiSelectMode) updateMultiSelectBar();
}

function rebuildDateDividers(box) {
  state.lastRenderedDateKey = rebuildDomDateDividers(box);
}

async function loadOlderMessages() {
  if (!state.activeRoom || state.demoMode || !state.oldestMessageCursor || state.loadingOlder) return;
  const btn = document.getElementById('load-older-btn');
  const box = document.getElementById('messages');
  if (!box) return;
  state.loadingOlder = true;
  if (btn) { btn.disabled = true; btn.textContent = 'Yükleniyor...'; }
  try {
    const prevHeight = box.scrollHeight;
    const prevTop = box.scrollTop;
    const res = await apiFetch(
      `/api/messages?room_id=${encodeURIComponent(state.activeRoom.room_id)}&before=${encodeURIComponent(state.oldestMessageCursor)}&limit=60`,
    );
    const older = res.messages || [];
    state.hasMoreMessages = Boolean(res.has_more);
    state.oldestMessageCursor = res.next_cursor || null;

    const anchor = box.querySelector('.msg-row[data-message-id]') || null;
    for (const m of older) {
      if (box.querySelector(`[data-message-id="${m.id}"]`)) continue;
      await renderMessage(m, { autoScroll: false, insertBeforeEl: anchor, skipDateDivider: true });
    }
    rebuildDateDividers(box);
    applyMessageClustering(box);
    state.activeMessagesCache.sort((a, b) => new Date(a.created_at || 0) - new Date(b.created_at || 0));

    if (!state.hasMoreMessages || !state.oldestMessageCursor) {
      btn?.remove();
    } else if (btn) {
      btn.disabled = false;
      btn.textContent = 'Daha eski mesajları yükle';
    }
    box.scrollTop = prevTop + (box.scrollHeight - prevHeight);
  } catch (err) {
    if (btn) { btn.disabled = false; btn.textContent = 'Daha eski mesajları yükle'; }
    showAppToast(err.message || 'Eski mesajlar yüklenemedi.', true);
  } finally {
    state.loadingOlder = false;
  }
}

function applyTicks(ticks) {
  state.activeTicksMap = {};
  (ticks || []).forEach((row) => {
    state.activeTicksMap[row.message_id] = row.status;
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
    if (el) {
      el.innerHTML = list.map((r) =>
        `<span class="reaction-pill ${r.reacted_by_me ? 'mine' : ''}" data-action="open-reaction-details" data-arg="${escapeHtml(msgId)}|${escapeHtml(r.emoji)}">${escapeHtml(r.emoji)} ${r.count}</span>`
      ).join('');
    }
  });
}

function attachmentHtml(m, encDescriptor = null) {
  if (!m.attachment_url) return '';
  if (m.attachment_type === 'image') return `<img src="" data-src-path="${escapeHtml(m.attachment_url)}" class="msg-image" alt="Fotoğraf" loading="lazy" data-action="open-lightbox" data-name="${escapeHtml(m.attachment_name || 'photo.png')}">`;
  if (m.attachment_type === 'video') {
    const isNote = String(m.attachment_name || '').startsWith('video-note-');
    return `<video data-src-path="${escapeHtml(m.attachment_url)}" class="msg-video${isNote ? ' video-note-circle' : ''}" controls preload="metadata" playsinline></video>`;
  }
  if (m.attachment_type === 'audio') {
    const showTranscript = state.wpPrefs?.voice_transcripts !== false;
    const tx = encDescriptor?.transcript || '';
    const summary = tx ? summarizeVoiceTranscript(tx) : '';
    return `<audio data-src-path="${escapeHtml(m.attachment_url)}" class="msg-audio" controls></audio>
      ${summary ? `<div class="voice-summary-pill">🎙️ ${escapeHtml(summary)}</div>` : ''}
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

async function renderMessage(m, { isNewIncoming = false, autoScroll = true, insertBeforeEl = null, skipDateDivider = false } = {}) {
  const box = document.getElementById('messages');
  if (!box) return;
  const emptyHint = box.querySelector('div:not(.e2ee-system-pill):not(.date-divider):not([data-message-id])');
  if (emptyHint) emptyHint.remove();

  const mine = m.sender_id === state.user.id;
  let row = box.querySelector(`[data-message-id="${m.id}"]`);
  if (!row) {
    // Insert date divider when crossing into a new calendar day (unless prepending older page)
    if (!skipDateDivider && m.created_at) {
      const dt = new Date(m.created_at);
      const dayKey = `${dt.getFullYear()}-${dt.getMonth()}-${dt.getDate()}`;
      if (dayKey !== state.lastRenderedDateKey) {
        state.lastRenderedDateKey = dayKey;
        const lbl = formatDateDividerLabel(dt);
        if (lbl) {
          const div = document.createElement('div');
          div.className = 'date-divider';
          div.textContent = lbl;
          if (insertBeforeEl) box.insertBefore(div, insertBeforeEl);
          else box.appendChild(div);
        }
      }
    }
    row = document.createElement('div');
    row.dataset.messageId = m.id || '';
    row.dataset.createdAt = m.created_at || '';
    row.dataset.senderId = m.sender_id || '';
    if (insertBeforeEl) box.insertBefore(row, insertBeforeEl);
    else box.appendChild(row);
    bindSwipeToReply(row, m.id);
  } else {
    if (m.created_at) row.dataset.createdAt = m.created_at;
    if (m.sender_id) row.dataset.senderId = m.sender_id;
  }
  const selCls = state.multiSelectMode ? (' selecting' + (state.selectedMessageIds.has(m.id) ? ' selected' : '')) : '';
  row.className = 'msg-row ' + (mine ? 'me' : 'them') + (isNewIncoming ? ' msg-incoming-pop' : '') + selCls;
  const time = new Date(m.created_at).toLocaleTimeString('tr-TR', { hour: '2-digit', minute: '2-digit' });
  if (m.deleted_at) {
    row.innerHTML = '<div class="bubble bubble-deleted">Bu mesaj silindi</div>';
    return;
  }

  const dec = await decryptIncomingMessage(m);
  let structured = null;
  if (dec.plaintext?.startsWith('{"__qrsa_type"')) {
    try { structured = JSON.parse(dec.plaintext); } catch { structured = null; }
  }

  // Fold encrypted task_toggle events silently into live task card state (zero chat clutter)
  const taskToggle = parseTaskTogglePayload(structured);
  if (taskToggle) {
    state.taskToggleOverrides = {
      ...(state.taskToggleOverrides || {}),
      [taskToggle.taskId]: {
        ...(state.taskToggleOverrides?.[taskToggle.taskId] || {}),
        [taskToggle.itemId]: taskToggle.done,
      },
    };
    refreshRenderedTaskCard(taskToggle.taskId);
    row.remove();
    return;
  }

  const taskCardObj = parseTaskCardPayload(structured);

  // Track message cache for export, media gallery, copy, and message info
  const cacheEntry = {
    id: m.id,
    sender: m.sender,
    mine,
    created_at: m.created_at,
    edited_at: m.edited_at,
    deleted: Boolean(m.deleted_at),
    attachment_url: m.attachment_url,
    attachment_type: m.attachment_type,
    attachment_name: m.attachment_name,
    plaintext: (structured?.__qrsa_type === 'timed' || structured?.__qrsa_type === 'reply') ? structured.text
      : (structured?.__qrsa_type === 'sticker' ? `🎨 Çıkartma (${structured.name || 'Sticker'})`
      : (taskCardObj ? `📋 Görev: ${taskCardObj.title} — ${taskCardObj.items.map((x) => x.text).join(', ')}`
      : (structured?.__qrsa_type === 'contact' ? `Kişi: ${structured.name} (${structured.phone})`
      : (structured?.__qrsa_type === 'location' ? `Konum: ${structured.label} (${structured.lat}, ${structured.lng})`
      : (structured?.__qrsa_type === 'poll' ? `Anket: ${structured.question}`
      : (structured?.__qrsa_type === 'view_once' ? '[Tek seferlik mesaj]' : dec.plaintext)))))),
  };
  const existingIdx = state.activeMessagesCache.findIndex((x) => x.id === m.id);
  if (existingIdx >= 0) state.activeMessagesCache[existingIdx] = cacheEntry;
  else state.activeMessagesCache.push(cacheEntry);

  // Index decrypted text, task cards, and voice transcripts on-device for instant private global search
  if (state.activeRoom && m.id && !m.deleted_at) {
    const rName = getRoomDisplayName(state.activeRoom);
    const tsMs = m.created_at ? new Date(m.created_at).getTime() : Date.now();
    if (structured?.transcript) {
      recordLocalSearchIndex({ msgId: m.id, roomId: state.activeRoom.room_id, roomName: rName, senderName: m.sender, kind: 'voice', text: structured.transcript, ts: tsMs });
    } else if (taskCardObj) {
      recordLocalSearchIndex({ msgId: m.id, roomId: state.activeRoom.room_id, roomName: rName, senderName: m.sender, kind: 'task', text: `${taskCardObj.title} ${taskCardObj.assignee || ''} ${taskCardObj.items.map((x) => x.text).join(' ')}`, ts: tsMs });
    } else if (!structured || structured.__qrsa_type === 'reply' || structured.__qrsa_type === 'timed') {
      const idxText = structured?.text || dec.plaintext || '';
      if (idxText && !idxText.startsWith('QRSA1:')) {
        recordLocalSearchIndex({ msgId: m.id, roomId: state.activeRoom.room_id, roomName: rName, senderName: m.sender, kind: 'text', text: idxText, ts: tsMs });
      }
    }
  }

  if (structured?.__qrsa_type === 'timed') {
    row.dataset.expiresAt = String(structured.expiresAt);
    if (Date.now() >= structured.expiresAt) {
      row.innerHTML = '<div class="bubble bubble-deleted">Süreli mesajın süresi doldu</div>';
      return;
    }
  }

  const encAttachmentDesc = (structured?.__qrsa_type === 'attachment' || structured?.__qrsa_type === 'attachment_chunked') ? structured : null;
  const isViewOnceMedia = Boolean(encAttachmentDesc?.viewOnce);
  const stickerObj = parseStickerPayload(structured);
  let bodyHtml = '';
  if (stickerObj) {
    state.viewOnceRegistry[`stk-${m.id}`] = stickerObj;
    bodyHtml = `<div class="sticker-msg-wrap">
      <img class="msg-sticker-img" src="${escapeHtml(stickerObj.dataUrl)}" alt="${escapeHtml(stickerObj.name)}" loading="lazy">
      <button type="button" class="sticker-fav-pill" title="Çıkartmalarıma ekle" data-action="save-received-sticker" data-arg="${escapeHtml(m.id)}">★ Kaydet</button>
    </div>`;
  } else if (taskCardObj) {
    bodyHtml = buildTaskCardHtml(taskCardObj);
  } else if (isViewOnceMedia) {
    const opened = state.viewedOnceIds.has(m.id);
    if (!opened) {
      state.viewOnceRegistry[m.id] = {
        kind: 'media',
        message: m,
        descriptor: encAttachmentDesc,
        sender: m.sender,
        created_at: m.created_at,
      };
    }
    bodyHtml = buildViewOnceCardHtml(m.id, { opened, mediaType: m.attachment_type || 'image' });
  } else if (structured?.__qrsa_type === 'voice_inline' && typeof structured.dataUrl === 'string' && /^data:audio\/(webm|mp4|mpeg|ogg|wav|x-m4a|aac)(?:;[a-z0-9=._-]+)*;base64,/i.test(structured.dataUrl)) {
    const dur = Number(structured.duration || 0);
    const durLabel = dur ? `${Math.floor(dur / 60)}:${String(dur % 60).padStart(2, '0')}` : '';
    let blobSrc = state.inlineAudioBlobUrls?.[m.id] || '';
    if (!blobSrc) {
      try {
        const commaIdx = structured.dataUrl.indexOf(',');
        const header = structured.dataUrl.slice(5, commaIdx);
        const mime = header.split(';')[0] || 'audio/webm';
        const bin = atob(structured.dataUrl.slice(commaIdx + 1));
        const bytes = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
        blobSrc = URL.createObjectURL(new Blob([bytes], { type: mime }));
        state.inlineAudioBlobUrls = state.inlineAudioBlobUrls || {};
        state.inlineAudioBlobUrls[m.id] = blobSrc;
      } catch {
        blobSrc = '';
      }
    }
    bodyHtml = `<audio class="msg-audio" controls preload="metadata" src="${escapeHtml(blobSrc)}"></audio>
      <div class="audio-tools">
        <button type="button" class="audio-speed-btn" data-action="audio-speed" data-arg="${escapeHtml(m.id)}">1x</button>
        ${durLabel ? `<span class="mono" style="font-size:11px; color:var(--muted); align-self:center;">${durLabel}</span>` : ''}
      </div>`;
  } else if (structured?.__qrsa_type === 'poll') {
    bodyHtml = `<div class="poll-card" data-poll-id="${escapeHtml(structured.id)}">
      <div class="poll-q">${escapeHtml(structured.question)}</div>
      ${structured.options.map((opt, idx) => `<button type="button" class="poll-opt" data-action="vote-poll" data-arg="${escapeHtml(structured.id)}|${idx}" data-opt-idx="${idx}">
        <div class="poll-opt-bar" style="width:0%"></div><span>${escapeHtml(opt)}</span><span class="poll-opt-pct mono" style="font-size:11px; opacity:.8;">0 (0%)</span>
      </button>`).join('')}</div>`;
  } else if (structured?.__qrsa_type === 'contact') {
    bodyHtml = `<div class="chat-card-box">
      <div class="chat-card-head">
        <div class="room-avatar small av-${avatarToneIndex(structured.name)}">${escapeHtml(initialOf(structured.name))}</div>
        <div><div class="chat-card-title">${escapeHtml(structured.name)}</div><div class="chat-card-sub">${escapeHtml(structured.phone)}</div></div>
      </div>
      <button type="button" class="chat-card-btn" data-action="start-chat-from-card" data-arg="${escapeHtml(structured.phone)}">Mesaj Gönder</button>
    </div>`;
  } else if (structured?.__qrsa_type === 'location') {
    const mapUrl = `https://www.openstreetmap.org/?mlat=${encodeURIComponent(structured.lat)}&mlon=${encodeURIComponent(structured.lng)}#map=16/${encodeURIComponent(structured.lat)}/${encodeURIComponent(structured.lng)}`;
    bodyHtml = `<div class="chat-card-box">
      <div class="chat-card-title">${escapeHtml(structured.label || 'Konum')}</div>
      <div class="chat-card-sub mono">${escapeHtml(String(structured.lat))}, ${escapeHtml(String(structured.lng))}</div>
      <a class="chat-card-btn" href="${escapeHtml(mapUrl)}" target="_blank" rel="noopener noreferrer">Haritada Aç</a>
    </div>`;
  } else if (structured?.__qrsa_type === 'live_location') {
    const st = formatLiveLocationStatus(structured.expiresAt);
    const mapUrl = `https://www.openstreetmap.org/?mlat=${encodeURIComponent(structured.lat)}&mlon=${encodeURIComponent(structured.lng)}#map=16/${encodeURIComponent(structured.lat)}/${encodeURIComponent(structured.lng)}`;
    bodyHtml = `<div class="chat-card-box">
      <span class="live-loc-pill ${st.active ? '' : 'expired'}">${st.active ? '● ' : ''}${escapeHtml(st.label)}</span>
      <div class="chat-card-title">${escapeHtml(structured.label || 'Canlı Konum')}</div>
      <div class="chat-card-sub mono">${escapeHtml(String(structured.lat))}, ${escapeHtml(String(structured.lng))}</div>
      <a class="chat-card-btn" href="${escapeHtml(mapUrl)}" target="_blank" rel="noopener noreferrer">Canlı Haritada Aç</a>
    </div>`;
  } else if (structured?.__qrsa_type === 'view_once') {
    const opened = state.viewedOnceIds.has(m.id);
    if (!opened) {
      state.viewOnceRegistry[m.id] = {
        kind: 'text',
        text: structured.text || '',
        sender: m.sender,
        created_at: m.created_at,
      };
    }
    bodyHtml = buildViewOnceCardHtml(m.id, { opened, mediaType: null });
  } else if (structured?.__qrsa_type === 'timed') {
    bodyHtml = `<div class="bubble-text">${highlightMentionsHtml(formatMessageMarkdown(structured.text), state.user)}</div><div style="margin-top:4px;"><span class="ttl-tag">Süreli (${structured.ttlSec}s)</span></div>`;
  } else if (structured?.__qrsa_type === 'silent') {
    bodyHtml = `<div class="bubble-text"><span class="silent-tag">Sessiz</span>${highlightMentionsHtml(formatMessageMarkdown(structured.text || ''), state.user)}</div>`;
  } else if (structured?.__qrsa_type === 'reply') {
    const replyText = structured.text || '';
    const emojiCount = countStandaloneEmojis(replyText);
    const jumboCls = emojiCount === 1 ? ' jumbo-1' : (emojiCount > 1 ? ' jumbo-2' : '');
    const previewUrl = extractFirstHttpsUrl(replyText);
    bodyHtml = `<div class="bubble-text${jumboCls}">${highlightMentionsHtml(formatMessageMarkdown(replyText), state.user)}</div>${previewUrl ? `<div class="link-preview-slot" data-preview-url="${escapeHtml(previewUrl)}"></div>` : ''}`;
  } else if (!encAttachmentDesc && dec.plaintext) {
    const emojiCount = countStandaloneEmojis(dec.plaintext);
    const jumboCls = emojiCount === 1 ? ' jumbo-1' : (emojiCount > 1 ? ' jumbo-2' : '');
    const previewUrl = extractFirstHttpsUrl(dec.plaintext);
    bodyHtml = `<div class="bubble-text${jumboCls}">${highlightMentionsHtml(formatMessageMarkdown(dec.plaintext), state.user)}</div>${previewUrl ? `<div class="link-preview-slot" data-preview-url="${escapeHtml(previewUrl)}"></div>` : ''}`;
  }

  const starHtml = state.starredIds.has(m.id) ? '<span class="star-mark">★</span>' : '';
  const pendingHtml = m._pending ? '<span class="ttl-tag">Kuyrukta</span>' : '';
  const encReply = structured?.reply || null;
  const replyId = encReply?.id || m.reply_to_id || '';
  const replySender = encReply?.sender || m.reply_to_sender || '';
  const replyContent = encReply?.content || m.reply_to_content || '';
  const replyBlock = replyId ? `<div class="reply-quote" data-action="scroll-msg" data-arg="${escapeHtml(replyId)}">
      <div class="rq-sender">${escapeHtml(replySender)}</div>
      <div class="rq-text">${escapeHtml(replyContent.slice(0, 80))}</div></div>` : '';

  const hoverBar = `<div class="msg-hover-bar">
    <button type="button" class="mh-btn" aria-label="İfade bırak" title="İfade bırak" data-action="open-quick-react" data-arg="${escapeHtml(m.id)}">
      <svg class="icon" viewBox="0 0 24 24"><circle cx="12" cy="12" r="10"/><path d="M8 14s1.5 2 4 2 4-2 4-2"/><line x1="9" y1="9" x2="9.01" y2="9"/><line x1="15" y1="9" x2="15.01" y2="9"/></svg>
    </button>
    <button type="button" class="mh-btn" aria-label="Yanıtla" title="Yanıtla" data-action="quick-reply-msg" data-arg="${escapeHtml(m.id)}">
      <svg class="icon" viewBox="0 0 24 24"><polyline points="9 17 4 12 9 7"/><path d="M20 18v-2a4 4 0 0 0-4-4H4"/></svg>
    </button>
    <button type="button" class="mh-btn" aria-label="Mesaj seçenekleri" title="Seçenekler" data-action="open-msg-actions" data-arg="${escapeHtml(m.id)}">
      <svg class="icon" viewBox="0 0 24 24"><path d="m6 9 6 6 6-6"/></svg>
    </button>
  </div>`;

  row.innerHTML = `
    ${mine || state.activeRoom.is_direct ? '' : `<div class="msg-sender">${escapeHtml(m.sender)}</div>`}
    <div class="msg-bubble-wrap">
      <div class="bubble${stickerObj ? ' bubble-sticker' : ''}" data-action="open-msg-actions" data-arg="${escapeHtml(m.id)}">
        ${replyBlock}${isViewOnceMedia ? '' : attachmentHtml(m, encAttachmentDesc)}${bodyHtml}
        <div class="bubble-meta">${starHtml}${pendingHtml}${m.edited_at ? '<span class="edited-tag">düzenlendi</span>' : ''}<span>${time}</span>${mine ? `<span class="msg-tick" data-tick-for="${escapeHtml(m.id || '')}">${state.demoMode ? TICK_SVG.read : TICK_SVG.sent}</span>` : ''}</div>
      </div>
      ${hoverBar}
    </div>
    <div class="reactions-row" id="reactions-${escapeHtml(m.id)}"></div>`;
  if (!isViewOnceMedia) hydrateAttachments(row, m, encAttachmentDesc);
  hydrateLinkPreviewSlots(row);
  if (!skipDateDivider) applyMessageClustering(box);
  if (autoScroll) box.scrollTop = box.scrollHeight;
}

// ---------------- Send, Edit, Delete, Attachments ----------------
async function sendMessage() {
  const input = document.getElementById('msg-input');
  const rawContent = input.value.trim();
  if (!rawContent || !state.activeRoom || !state.user) return;
  const ownerId = state.user.id;
  const roomId = state.activeRoom.room_id;
  const editId = state.editingMessageId;
  const btn = document.getElementById('send-btn');
  btn.disabled = true; input.value = '';
  autoResizeComposer();
  syncComposerPrimaryButton();
  closeEmojiPicker();
  document.getElementById('emoji-autocomplete-bar')?.classList.add('hidden');
  state.emojiAcState = null;
  const restoreDraft = () => {
    if (state.user?.id !== ownerId) return;
    if (state.activeRoom?.room_id === roomId && !input.value) {
      input.value = rawContent;
      autoResizeComposer();
      syncComposerPrimaryButton();
    }
    if (!editId && !state.draftsByRoom[roomId]) {
      state.draftsByRoom[roomId] = rawContent;
      vaultSet(accountKey('drafts_by_room'), state.draftsByRoom).catch(() => {});
    }
  };
  const clearSentDraft = () => {
    if (state.user?.id !== ownerId || state.draftsByRoom[roomId]?.trim() !== rawContent) return;
    delete state.draftsByRoom[roomId];
    vaultSet(accountKey('drafts_by_room'), state.draftsByRoom).catch(() => {});
  };

  try {
    const pendingReply = state.replyingTo ? { ...state.replyingTo } : null;
    let wireContent;
    try {
      wireContent = await encryptOutgoingText(rawContent, roomId, editId ? null : pendingReply);
    } catch {
      restoreDraft();
      showAppToast('Mesaj \u015fifrelenemedi ve g\u00f6nderilmedi.', true);
      return;
    }
    if (state.user?.id !== ownerId || state.activeRoom?.room_id !== roomId || state.editingMessageId !== editId) {
      restoreDraft();
      return;
    }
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
    if (pendingReply) {
      body.reply_to_id = pendingReply.id;
      // Never send plaintext reply quotes to server when message is E2EE encrypted
      if (!wireContent.startsWith('QRSA1:')) {
        body.reply_to_sender = pendingReply.sender;
        body.reply_to_content = pendingReply.content;
      }
      cancelReply();
    }

    if (state.demoMode) {
      clearSentDraft();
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
            plaintext: 'Mesajın ulaştı, birazdan dönüş yapıyorum.',
            roomId: state.activeRoom.room_id, senderId: 'demo-peer-ada', senderIdentity: state.demoPeerIdentity,
            recipientBundles: { [state.user.id]: await importPeerPublicBundle(state.qrsa.identity.publicBundle) },
            quantumEntropy: state.qrsa.quantumEntropy, qrngSource: state.qrsa.qrngSource, bb84Session: state.qrsa.bb84Session,
          });
          const replyMsg = { id: 'demo-reply-' + Date.now(), room_id: state.activeRoom.room_id, sender: 'Ada Yılmaz', sender_id: 'demo-peer-ada', content: encReply.wire, created_at: new Date().toISOString() };
          state.demoMessages[state.activeRoom.room_id].push(replyMsg);
          if (state.activeRoom?.room_id === replyMsg.room_id) await renderMessage(replyMsg);
        }, 550);
      }
      return;
    }

    let queued;
    try {
      queued = await enqueueOfflineMessage({ room_id: roomId, payload: body, ownerId });
    } catch {
      restoreDraft();
      showAppToast('Mesaj kaydedilemedi. Depolama alanını kontrol edin.', true);
      return;
    }

    clearSentDraft();
    const visible = () => state.user?.id === ownerId && state.activeRoom?.room_id === roomId;
    let receipt;
    if (navigator.onLine) {
      try {
        receipt = await deliverQueuedMessage(queued, postQueuedMessage);
      } catch {
        if (visible()) showAppToast('Teslim doğrulanamadı. Mesaj kuyrukta.', true);
      }
    }
    if (!visible()) return;
    if (!receipt) {
      await renderMessage({ id: queued.id, room_id: roomId, sender: state.user.display_name, sender_id: ownerId, content: wireContent, created_at: queued.created_at, _pending: true });
      return;
    }
    await renderMessage(receipt.message);
    if (state.wpPrefs?.conversation_tones) playSynthTone('send_pop');
    const ns = state.wpPrefs?.net_stats || {};
    patchWpPrefs({ net_stats: { ...ns, sent_messages: (ns.sent_messages || 0) + 1 } });
  } finally {
    btn.disabled = false; input.focus();
  }
}

async function postQueuedMessage(item) {
  if (state.demoMode || item.ownerId !== state.user?.id) throw new Error('Session changed');
  const result = await apiFetch('/api/messages', { method: 'POST', body: item.payload, timeoutMs: 20000 });
  if (!result.message?.id) throw new Error('Missing delivery receipt');
  return result;
}

async function flushPendingOutboxNow() {
  if (state.demoMode || !state.user || !navigator.onLine) return;
  const ownerId = state.user.id;
  const res = await flushOfflineOutbox(postQueuedMessage, ownerId);
  if (res.sent > 0 && state.activeRoom && ownerId === state.user?.id) await loadMessages(false);
  return res;
}

function uint8ToBase64(bytes) {
  let bin = '';
  const step = 0x8000;
  for (let i = 0; i < bytes.length; i += step) {
    bin += String.fromCharCode(...bytes.subarray(i, i + step));
  }
  return btoa(bin);
}

async function uploadAndSendAttachment(file, type, transcript = null, { viewOnce = false, caption = null, throwOnError = false } = {}) {
  if (state.demoMode) { showAppToast('Dosya yükleme canlı oturumda çalışır.'); return false; }
  if (file.size > E2EE_MAX_FILE_BYTES) { showAppToast('Maksimum uçtan uca şifreli dosya sınırı 50 MB.', true); return false; }
  const roomId = state.activeRoom?.room_id;
  const ownerId = state.user?.id;
  const checkSession = () => {
    if (!roomId || !ownerId || ownerId !== state.user?.id || state.demoMode) throw new Error('Session changed');
  };
  if (!state.qrsa.identity && identityReadyPromise) await identityReadyPromise;
  const input = document.getElementById('msg-input');
  const prev = input.placeholder;
  input.placeholder = 'Dosya AES-256-GCM ile şifreleniyor...'; input.disabled = true;
  try {
    const rawBytes = new Uint8Array(await file.arrayBuffer());
    checkSession();
    const recipientBundles = await roomRecipients(roomId);
    checkSession();

    let res;
    if (rawBytes.length <= E2EE_CHUNK_BYTES) {
      const { encryptedBytes, metaWire } = await encryptAttachment({
        bytes: rawBytes, fileName: file.name, mimeType: file.type, roomId: roomId,
        senderId: state.user.id, senderIdentity: state.qrsa.identity, recipientBundles,
        quantumEntropy: state.qrsa.quantumEntropy, qrngSource: state.qrsa.qrngSource, transcript, viewOnce, caption,
      });
      checkSession();
      res = await apiFetch('/api/attachments', {
        method: 'POST',
        body: {
          room_id: roomId, meta_wire: metaWire, attachment_type: type,
          attachment_name: file.name, attachment_size: file.size, cipher_base64: uint8ToBase64(encryptedBytes),
        },
      });
    } else {
      // Chunked 50 MB Zero-Trust E2EE upload (keeps strict connect-src 'self')
      const enc = await encryptChunkedAttachment({
        bytes: rawBytes, fileName: file.name, mimeType: file.type, roomId: roomId,
        senderId: state.user.id, senderIdentity: state.qrsa.identity, recipientBundles,
        quantumEntropy: state.qrsa.quantumEntropy, qrngSource: state.qrsa.qrngSource, transcript, viewOnce, caption,
      });
      const uploadId = `u${Date.now()}_${Math.random().toString(36).slice(2, 8)}`;
      const chunkPaths = [];
      for (const ch of enc.chunks) {
        const pct = Math.round(((ch.index + 1) / enc.totalChunks) * 100);
        input.placeholder = `Şifreli yükleniyor... %${pct} (${ch.index + 1}/${enc.totalChunks})`;
        checkSession();
        const up = await apiFetch('/api/attachments', {
          method: 'POST',
          body: {
            action: 'upload_chunk',
            room_id: roomId,
            upload_id: uploadId,
            chunk_index: ch.index,
            cipher_base64: uint8ToBase64(ch.encryptedBytes),
          },
        });
        chunkPaths.push(up.path);
      }
      const metaWire = await enc.buildMetaWire(chunkPaths);
      checkSession();
      res = await apiFetch('/api/attachments', {
        method: 'POST',
        body: {
          action: 'finalize_chunked',
          room_id: roomId,
          primary_path: chunkPaths[0],
          meta_wire: metaWire,
          attachment_type: type,
          attachment_name: file.name,
          attachment_size: file.size,
        },
      });
    }

    if (state.user?.id !== ownerId || state.activeRoom?.room_id !== roomId) return true;
    if (res?.message) await renderMessage(res.message);
    const ns = state.wpPrefs?.net_stats || {};
    patchWpPrefs({ net_stats: { ...ns, media_sent_kb: (ns.media_sent_kb || 0) + Math.max(1, Math.round(file.size / 1024)) } });
    return true;
  } catch (e) {
    if (throwOnError) throw e;
    showAppToast('Dosya gönderilemedi: ' + e.message, true);
    return false;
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
  const outboxCount = (await listOfflineMessages(state.user?.id)).length;

  const hasPqKey = Boolean(state.qrsa.identity?.pqKeyPair?.publicKey?.length === 1184);
  const peerHasPq = Boolean(peerBundle?.pqPublicKey?.length === 1184);

  body.innerHTML = `
    <div class="q-card">
      <div class="q-card-title"><span>Gerçek Post-Kuantum Hibrit E2EE</span><span class="q-pill">${hasPqKey ? 'ML-KEM-768 Aktif' : 'RSA'}</span></div>
      <div class="q-stat-grid">
        <div class="q-stat"><div class="q-stat-label">NIST FIPS 203 KEM</div><div class="q-stat-val">${hasPqKey ? 'ML-KEM-768 (1184B)' : 'Hazırlanıyor'}</div></div>
        <div class="q-stat"><div class="q-stat-label">Klasik + PFS</div><div class="q-stat-val">RSA-${state.qrsa.identity.publicBundle.modulusLength} · #${ratchet ? ratchet.step : 0}</div></div>
        <div class="q-stat"><div class="q-stat-label">Karşı Taraf PQC</div><div class="q-stat-val">${peerHasPq ? 'ML-KEM-768 Doğrulandı ✓' : (peerBundle ? 'RSA-4096' : 'PreKey Bekleniyor')}</div></div>
        <div class="q-stat"><div class="q-stat-label">Oturum / Kuyruk</div><div class="q-stat-val">HttpOnly GCM · ${outboxCount} bekleyen</div></div>
      </div>
    </div>
    <div class="q-card">
      <div class="q-card-title"><span>BB84 Kanal Simülatörü (Eğitim / Test)</span><span class="q-pill ${bb84?.eveDetected ? 'warn' : ''}">${bb84?.eveDetected ? 'Eve Simülasyonu' : 'Temiz Simülasyon'}</span></div>
      <div class="q-stat-grid">
        <div class="q-stat"><div class="q-stat-label">Kübit / Elek</div><div class="q-stat-val">${bb84?.numQubits || 128} / ${bb84?.siftedLength || 0}</div></div>
        <div class="q-stat"><div class="q-stat-label">QBER (Eğitim)</div><div class="q-stat-val">${((bb84?.qber || 0) * 100).toFixed(2)}%</div></div>
      </div>
      <p class="hint" style="margin:6px 0 0; font-size:11.5px;">Not: Gerçek şifrelemeyi üstteki <strong>NIST FIPS 203 ML-KEM-768 + RSA-4096 + AES-256-GCM</strong> sağlar; BB84 paneli etkileşimli eğitim simülatörüdür.</p>
      <div style="display:flex; gap:8px; margin-top:10px;">
        <button type="button" class="btn btn-primary" style="margin-top:0; padding:10px;" data-action="run-bb84" data-arg="clean">Temiz Simülasyon</button>
        <button type="button" class="btn btn-secondary" style="margin-top:0; padding:10px;" data-action="run-bb84" data-arg="eve">Eve Müdahale Testi</button>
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
      confirmDialog: openConfirmDialog,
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
      refreshRoomList: () => { renderWorkspaceBar(); renderListFilterRow(); renderRoomList(); },
      setDefaultTtl: (sec) => { state.disappearingTtlSec = sec; updateQuantumStatusPill(); },
      openInspector: () => openQuantumInspector(),
      openAvatarViewer: (opts) => openAvatarViewer(opts),
      enableWebPush: (opts) => ensureWebPushSubscription(opts),
      loadDeviceContacts: (opts) => fetchDeviceContactsWithMatches(opts),
      getCachedDeviceContacts: () => cachedDeviceContacts,
      saveContactToDevice: (name, phone, email) => saveContactToPhoneBook(name, phone, email),
      linkGoogleAccount: () => launchGoogleLinkFlow(),
      changeGoogleAccount: (pw) => launchGoogleChangeFlow(pw),
      mergeUserState: (updated) => {
        if (updated && state.user) Object.assign(state.user, updated);
        if (state.user?.display_name) {
          const el = document.getElementById('home-user-name');
          if (el) el.textContent = state.user.display_name;
        }
        renderHeaderAvatar();
      },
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
      collectBackupData: async () => {
        let rsaBackup = null;
        if (state.qrsa.identity?.encKeyPair?.privateKey?.extractable !== false && state.qrsa.identity) {
          try { rsaBackup = await exportIdentityBackup(state.qrsa.identity); } catch { rsaBackup = null; }
        }
        return {
          version: '13.0.0',
          user: { display_name: state.user?.display_name, username: state.user?.username, about: state.user?.about },
          preferences: state.wpPrefs,
          wallpaper: state.wallpaper,
          starredIds: Array.from(state.starredIds),
          pinnedByRoom: state.pinnedByRoom,
          publicFingerprint: state.qrsa.identity?.publicBundle?.fingerprint || null,
          rsaBackup,
        };
      },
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
      listOfflineOutbox: () => listOfflineMessages(state.user?.id),
      flushOutbox: () => flushPendingOutboxNow(),
      cancelOutbox: async id => {
        const removed = await cancelQueuedMessage(state.user?.id, id);
        if (removed) {
          for (const row of document.querySelectorAll('#messages [data-message-id]')) {
            if (row.dataset.messageId === id) row.remove();
          }
        }
        return removed;
      },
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

// ---------------- Quantro Editorial Anlar / Durumlar (v27.2 Full Story Studio + Interactive Viewer) ----------------
let storyGroupsCache = [];
let storyViewerState = { groupIdx: 0, itemIdx: 0, paused: false, timer: null, elapsedMs: 0, durationMs: 5000 };
const STORY_DURATION_MS = 5000;
const storyComposerState = {
  mode: 'text',
  photoDataUrl: null,
  voiceDataUrl: null,
  voiceDuration: 0,
  voiceRecorder: null,
  voiceChunks: [],
  voiceTimer: null,
  voiceElapsed: 0,
  voiceStream: null,
};

function getMutedStatusOwners() {
  try {
    const raw = localStorage.getItem('quantro_muted_status_owners');
    const parsed = raw ? JSON.parse(raw) : [];
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

function saveMutedStatusOwners(list) {
  try { localStorage.setItem('quantro_muted_status_owners', JSON.stringify(list.slice(0, 200))); } catch { /* ignore */ }
}

const SV_ICON_PAUSE = '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="6" y="4" width="4" height="16"/><rect x="14" y="4" width="4" height="16"/></svg>';
const SV_ICON_PLAY = '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polygon points="6 4 20 12 6 20 6 4"/></svg>';
const SV_ICON_MUTED = '<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M8.7 3A6 6 0 0 1 18 8a21.3 21.3 0 0 0 .6 5"/><path d="M17 17H3s3-2 3-9a4.67 4.67 0 0 1 .3-1.7"/><path d="M10.3 21a1.94 1.94 0 0 0 3.4 0"/><line x1="2" y1="2" x2="22" y2="22"/></svg>';
const SV_ICON_BELL = '<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9"/><path d="M13.73 21a2 2 0 0 1-3.46 0"/></svg>';
const SC_ICON_MIC = '<svg width="26" height="26" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 2a3 3 0 0 0-3 3v7a3 3 0 0 0 6 0V5a3 3 0 0 0-3-3Z"/><path d="M19 10v2a7 7 0 0 1-14 0v-2"/><line x1="12" y1="19" x2="12" y2="22"/></svg>';
const SC_ICON_STOP = '<svg width="22" height="22" viewBox="0 0 24 24" fill="currentColor"><rect x="5" y="5" width="14" height="14" rx="2"/></svg>';

function openStatusComposer(mode = 'text') {
  document.getElementById('status-composer-card')?.classList.remove('hidden');
  setStoryComposerMode(mode);
  syncStatusLivePreview();
  if (mode === 'text') {
    document.getElementById('status-text-input')?.focus();
  }
}

function closeStatusComposer() {
  clearStatusVoice();
  document.getElementById('status-composer-card')?.classList.add('hidden');
}

function setStoryComposerMode(mode = 'text') {
  const safe = ['text', 'photo', 'voice'].includes(mode) ? mode : 'text';
  storyComposerState.mode = safe;
  document.querySelectorAll('.sc-mode-switch .sc-mode-btn').forEach((btn) => {
    const active = btn.dataset.arg === safe;
    btn.classList.toggle('active', active);
    btn.setAttribute('aria-selected', active ? 'true' : 'false');
  });
  document.getElementById('status-panel-text')?.classList.toggle('hidden', safe !== 'text');
  document.getElementById('status-panel-photo')?.classList.toggle('hidden', safe !== 'photo');
  document.getElementById('status-panel-voice')?.classList.toggle('hidden', safe !== 'voice');
  document.getElementById('sc-text-tools')?.classList.toggle('hidden', safe !== 'text');
  document.getElementById('status-photo-caption')?.classList.toggle('hidden', safe !== 'photo');
  document.getElementById('status-voice-caption')?.classList.toggle('hidden', safe !== 'voice');
  const shell = document.getElementById('status-live-preview');
  if (shell && safe !== 'text') {
    shell.style.background = '#0a0b0e';
    shell.style.color = '#f8fafc';
  } else {
    syncStatusLivePreview();
  }
}

function clearStatusPhoto() {
  storyComposerState.photoDataUrl = null;
  const inp = document.getElementById('status-photo-input');
  if (inp) inp.value = '';
  const img = document.getElementById('status-photo-preview-img');
  if (img) img.removeAttribute('src');
  document.getElementById('status-photo-preview-wrap')?.classList.add('hidden');
  document.getElementById('status-photo-drop')?.classList.remove('hidden');
}

async function handleStatusPhotoFile(file) {
  if (!file) return;
  try {
    const compressed = await compressStatusPhoto(file, 900);
    storyComposerState.photoDataUrl = compressed;
    const img = document.getElementById('status-photo-preview-img');
    if (img) img.src = compressed;
    document.getElementById('status-photo-preview-wrap')?.classList.remove('hidden');
    document.getElementById('status-photo-drop')?.classList.add('hidden');
    showAppToast('Fotoğraf hazırlandı ✓');
  } catch (err) {
    showAppToast(err?.message || 'Fotoğraf işlenemedi.');
  }
}

function stopStatusVoiceTracks() {
  if (storyComposerState.voiceTimer) { clearInterval(storyComposerState.voiceTimer); storyComposerState.voiceTimer = null; }
  if (storyComposerState.voiceStream) {
    storyComposerState.voiceStream.getTracks().forEach((t) => { try { t.stop(); } catch { /* ignore */ } });
    storyComposerState.voiceStream = null;
  }
}

function clearStatusVoice() {
  if (storyComposerState.voiceRecorder && storyComposerState.voiceRecorder.state === 'recording') {
    try { storyComposerState.voiceRecorder.stop(); } catch { /* ignore */ }
  }
  stopStatusVoiceTracks();
  storyComposerState.voiceRecorder = null;
  storyComposerState.voiceDataUrl = null;
  storyComposerState.voiceDuration = 0;
  storyComposerState.voiceElapsed = 0;
  const btn = document.getElementById('status-voice-rec-btn');
  if (btn) { btn.classList.remove('recording'); btn.innerHTML = SC_ICON_MIC; }
  const timer = document.getElementById('status-voice-timer');
  if (timer) timer.textContent = `0:00 / 0:${STORY_MAX_VOICE_SECONDS}`;
  const audio = document.getElementById('status-voice-audio');
  if (audio) { audio.pause(); audio.removeAttribute('src'); audio.classList.add('hidden'); }
  document.getElementById('status-voice-clear-btn')?.classList.add('hidden');
}

async function toggleStatusVoiceRecording() {
  const btn = document.getElementById('status-voice-rec-btn');
  const timer = document.getElementById('status-voice-timer');
  if (storyComposerState.voiceRecorder && storyComposerState.voiceRecorder.state === 'recording') {
    try { storyComposerState.voiceRecorder.stop(); } catch { /* ignore */ }
    return;
  }
  if (!navigator.mediaDevices?.getUserMedia || typeof MediaRecorder === 'undefined') {
    showAppToast('Bu tarayıcıda ses kaydı desteklenmiyor.');
    return;
  }
  try {
    const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
    storyComposerState.voiceStream = stream;
    storyComposerState.voiceChunks = [];
    storyComposerState.voiceElapsed = 0;
    const mimeCandidates = ['audio/webm;codecs=opus', 'audio/webm', 'audio/ogg;codecs=opus', 'audio/mp4'];
    const mimeType = mimeCandidates.find((m) => MediaRecorder.isTypeSupported?.(m)) || '';
    const rec = mimeType ? new MediaRecorder(stream, { mimeType, audioBitsPerSecond: 24000 }) : new MediaRecorder(stream);
    storyComposerState.voiceRecorder = rec;

    rec.ondataavailable = (ev) => {
      if (ev.data && ev.data.size > 0) storyComposerState.voiceChunks.push(ev.data);
    };
    rec.onstop = async () => {
      stopStatusVoiceTracks();
      if (btn) { btn.classList.remove('recording'); btn.innerHTML = SC_ICON_MIC; }
      const blob = new Blob(storyComposerState.voiceChunks, { type: rec.mimeType || 'audio/webm' });
      if (!blob.size) return;
      const dataUrl = await new Promise((resolve) => {
        const reader = new FileReader();
        reader.addEventListener('load', () => resolve(String(reader.result || '')));
        reader.addEventListener('error', () => resolve(''));
        reader.readAsDataURL(blob);
      });
      if (!dataUrl) return;
      storyComposerState.voiceDataUrl = dataUrl;
      storyComposerState.voiceDuration = Math.max(1, Math.min(STORY_MAX_VOICE_SECONDS, storyComposerState.voiceElapsed || 1));
      const audio = document.getElementById('status-voice-audio');
      if (audio) { audio.src = dataUrl; audio.classList.remove('hidden'); }
      document.getElementById('status-voice-clear-btn')?.classList.remove('hidden');
      showAppToast(`Sesli an kaydedildi (${formatVoiceDuration(storyComposerState.voiceDuration)}) ✓`);
    };

    rec.start(250);
    if (btn) { btn.classList.add('recording'); btn.innerHTML = SC_ICON_STOP; }
    if (timer) timer.textContent = `0:00 / 0:${STORY_MAX_VOICE_SECONDS}`;
    storyComposerState.voiceTimer = setInterval(() => {
      storyComposerState.voiceElapsed += 1;
      if (timer) timer.textContent = `${formatVoiceDuration(storyComposerState.voiceElapsed)} / 0:${STORY_MAX_VOICE_SECONDS}`;
      if (storyComposerState.voiceElapsed >= STORY_MAX_VOICE_SECONDS && rec.state === 'recording') {
        try { rec.stop(); } catch { /* ignore */ }
      }
    }, 1000);
  } catch {
    showAppToast('Mikrofon izni alınamadı.');
  }
}

async function sendStoryEngagementToChat(grp, item, bodyText, { openChat = false } = {}) {
  if (!grp || !item || grp.isMine) return false;
  const snippet = summarizeStoryPayload(item.content).slice(0, 72);
  const fullText = `Durumuna yanıt · «${snippet}»\n${bodyText}`;
  const targetRoom = (state.rooms || []).find((r) =>
    r.room_type === 'direct' && ((grp.ownerId && r.other_id === grp.ownerId) || r.name === grp.ownerName),
  );
  if (!targetRoom) return false;

  try {
    const wireContent = await encryptOutgoingText(fullText, targetRoom.room_id, null);
    if (state.demoMode) {
      const msg = {
        id: 'demo-story-reply-' + Date.now(),
        room_id: targetRoom.room_id,
        sender: state.user?.display_name || 'Sen',
        sender_id: state.user?.id,
        content: wireContent,
        created_at: new Date().toISOString(),
      };
      (state.demoMessages[targetRoom.room_id] = state.demoMessages[targetRoom.room_id] || []).push(msg);
    } else {
      await apiFetch('/api/messages', {
        method: 'POST',
        body: { action: 'send', room_id: targetRoom.room_id, content: wireContent },
      });
    }
    if (openChat) {
      await openRoom(targetRoom);
    }
    return true;
  } catch {
    return false;
  }
}

function syncStatusLivePreview() {
  const prev = document.getElementById('status-live-preview');
  if (!prev) return;
  const bg = state.statusBgColor || '#0f131d';
  const isLight = isLightHex(bg);
  prev.style.background = bg;
  prev.style.color = isLight ? '#0f172a' : '#f8fafc';
  prev.classList.remove('font-serif', 'font-mono');
  if (state.statusFont === 'serif') prev.classList.add('font-serif');
  if (state.statusFont === 'mono') prev.classList.add('font-mono');
}

function groupStatusesByOwner(list = []) {
  const map = new Map();
  for (const s of list) {
    const key = String(s.owner_id || s.owner_name || 'user');
    if (!map.has(key)) {
      map.set(key, { key, ownerId: s.owner_id || null, ownerName: s.owner_name || 'Kullanıcı', isMine: Boolean(s.is_mine), items: [] });
    }
    map.get(key).items.push(s);
  }
  return Array.from(map.values()).sort((a, b) => (b.isMine ? 1 : 0) - (a.isMine ? 1 : 0));
}

function closeStoryViewer() {
  if (storyViewerState.timer) { clearInterval(storyViewerState.timer); storyViewerState.timer = null; }
  const voiceEl = document.getElementById('sv-voice-audio');
  if (voiceEl) { try { voiceEl.pause(); } catch { /* ignore */ } }
  document.getElementById('sv-viewers-drawer')?.classList.add('hidden');
  document.getElementById('story-viewer-overlay')?.classList.add('hidden');
}

function renderActiveStorySlide() {
  const grp = storyGroupsCache[storyViewerState.groupIdx];
  const item = grp?.items?.[storyViewerState.itemIdx];
  if (!grp || !item) { closeStoryViewer(); return; }

  state.seenStatusIds = state.seenStatusIds || new Set();
  const isFirstView = !state.seenStatusIds.has(item.id);
  state.seenStatusIds.add(item.id);

  // Record real view in backend for non-owner statuses
  if (isFirstView && !grp.isMine && !state.demoMode && item.id) {
    apiFetch('/api/settings', { method: 'POST', body: { action: 'record_status_view', status_id: item.id } }).catch(() => {});
  }

  const decoded = decodeStoryPayload(item.content);
  const bg = item.bg_color || '#0f131d';
  const isLight = isLightHex(bg);
  const stage = document.getElementById('sv-stage');
  const content = document.getElementById('sv-content');
  const av = document.getElementById('sv-avatar');
  const nameEl = document.getElementById('sv-name');
  const timeEl = document.getElementById('sv-time');
  const delBtn = document.getElementById('sv-delete-btn');
  const muteBtn = document.getElementById('sv-mute-btn');
  const ownerBar = document.getElementById('sv-owner-bar');
  const engageBar = document.getElementById('sv-engage-bar');
  const viewersDrawer = document.getElementById('sv-viewers-drawer');
  const viewersBtn = document.getElementById('sv-viewers-btn');
  const bars = document.getElementById('sv-progress-bars');

  if (viewersDrawer) { viewersDrawer.classList.add('hidden'); viewersDrawer.innerHTML = ''; }
  if (viewersBtn) viewersBtn.textContent = '👁️ Görüntüleyenleri Gör';

  if (stage) {
    stage.classList.toggle('has-photo', decoded.kind === 'photo');
    stage.style.background = decoded.kind === 'photo' ? '#050608' : bg;
    stage.style.color = decoded.kind === 'photo' ? '#f8fafc' : (isLight ? '#0f172a' : '#f8fafc');
  }
  if (content) {
    content.className = 'sv-content';
    content.innerHTML = '';
    if (decoded.kind === 'photo' && decoded.mediaDataUrl) {
      const img = document.createElement('img');
      img.className = 'sv-photo-img';
      img.alt = decoded.caption || 'Durum fotoğrafı';
      img.src = decoded.mediaDataUrl;
      content.appendChild(img);
      if (decoded.caption) {
        const cap = document.createElement('div');
        cap.className = 'sv-photo-caption';
        cap.textContent = decoded.caption;
        content.appendChild(cap);
      }
    } else if (decoded.kind === 'voice' && decoded.mediaDataUrl) {
      const card = document.createElement('div');
      card.className = 'sv-voice-card';
      const cap = document.createElement('div');
      cap.className = 'sv-voice-caption';
      cap.textContent = decoded.caption || `Sesli durum · ${formatVoiceDuration(decoded.durationSec)}`;
      const audio = document.createElement('audio');
      audio.id = 'sv-voice-audio';
      audio.className = 'sv-voice-audio';
      audio.controls = true;
      audio.src = decoded.mediaDataUrl;
      audio.addEventListener('play', () => { storyViewerState.paused = true; });
      audio.addEventListener('ended', () => { storyViewerState.paused = false; advanceStorySlide(1); });
      card.append(cap, audio);
      content.appendChild(card);
    } else {
      if (decoded.font === 'serif') content.classList.add('font-serif');
      if (decoded.font === 'mono') content.classList.add('font-mono');
      content.textContent = decoded.text || '';
    }
  }

  if (av) {
    av.className = `room-avatar small av-${avatarToneIndex(grp.ownerName)}`;
    av.textContent = initialOf(grp.ownerName);
  }
  if (nameEl) nameEl.textContent = `${grp.ownerName}${grp.isMine ? ' (Sen)' : ''}`;
  const scopeLabel = item.privacy_scope === 'everyone' ? ' · Herkes' : item.privacy_scope === 'private' ? ' · Yalnızca ben' : '';
  if (timeEl) timeEl.textContent = `${timeAgo(item.created_at)}${scopeLabel}`;
  if (delBtn) delBtn.classList.toggle('hidden', !grp.isMine);
  if (muteBtn) {
    muteBtn.classList.toggle('hidden', grp.isMine);
    const muted = isStoryOwnerMuted(grp.key, getMutedStatusOwners());
    muteBtn.innerHTML = muted ? SV_ICON_BELL : SV_ICON_MUTED;
    muteBtn.title = muted ? 'Susturmayı kaldır' : 'Bu kişinin durumlarını sustur';
  }
  const viewersLabel = document.getElementById('sv-viewers-label');
  if (viewersLabel) viewersLabel.textContent = 'Görüntüleyenler';
  if (ownerBar) ownerBar.classList.toggle('hidden', !grp.isMine);
  if (engageBar) engageBar.classList.toggle('hidden', grp.isMine);

  if (bars) {
    bars.innerHTML = grp.items.map((_, i) => `
      <div class="sv-bar-track"><div class="sv-bar-fill ${i < storyViewerState.itemIdx ? 'done' : ''}" data-sv-bar="${i}"></div></div>`).join('');
  }

  storyViewerState.durationMs = decoded.kind === 'voice'
    ? Math.max(STORY_DURATION_MS, (decoded.durationSec || 5) * 1000)
    : (decoded.kind === 'photo' ? 7000 : STORY_DURATION_MS);
  storyViewerState.elapsedMs = 0;
  if (storyViewerState.timer) clearInterval(storyViewerState.timer);
  storyViewerState.timer = setInterval(() => {
    if (storyViewerState.paused) return;
    storyViewerState.elapsedMs += 100;
    const pct = Math.min(100, (storyViewerState.elapsedMs / storyViewerState.durationMs) * 100);
    const fill = document.querySelector(`[data-sv-bar="${storyViewerState.itemIdx}"]`);
    if (fill) fill.style.width = `${pct}%`;
    if (storyViewerState.elapsedMs >= storyViewerState.durationMs) {
      advanceStorySlide(1);
    }
  }, 100);
}

function advanceStorySlide(delta) {
  const voiceEl = document.getElementById('sv-voice-audio');
  if (voiceEl) { try { voiceEl.pause(); } catch { /* ignore */ } }
  const grp = storyGroupsCache[storyViewerState.groupIdx];
  if (!grp) { closeStoryViewer(); return; }
  const nextItem = storyViewerState.itemIdx + delta;
  if (nextItem >= 0 && nextItem < grp.items.length) {
    storyViewerState.itemIdx = nextItem;
    return renderActiveStorySlide();
  }
  const nextGroup = storyViewerState.groupIdx + (delta >= 0 ? 1 : -1);
  if (nextGroup >= 0 && nextGroup < storyGroupsCache.length) {
    storyViewerState.groupIdx = nextGroup;
    storyViewerState.itemIdx = delta >= 0 ? 0 : Math.max(0, storyGroupsCache[nextGroup].items.length - 1);
    return renderActiveStorySlide();
  }
  closeStoryViewer();
}

function openStoryViewer(groupIdx, itemIdx = 0) {
  if (!storyGroupsCache[groupIdx]) return;
  storyViewerState = { groupIdx, itemIdx, paused: false, timer: null, elapsedMs: 0, durationMs: STORY_DURATION_MS };
  const pauseBtn = document.getElementById('sv-pause-btn');
  if (pauseBtn) pauseBtn.innerHTML = SV_ICON_PAUSE;
  const stage = document.getElementById('sv-stage');
  if (stage && !stage.dataset.holdBound) {
    stage.dataset.holdBound = '1';
    stage.addEventListener('pointerdown', (ev) => {
      if (ev.target?.closest('audio, button')) return;
      storyViewerState.paused = true;
    });
    const resumeHold = () => {
      if (document.getElementById('sv-viewers-drawer')?.classList.contains('hidden')) {
        storyViewerState.paused = false;
      }
    };
    stage.addEventListener('pointerup', resumeHold);
    stage.addEventListener('pointercancel', resumeHold);
  }
  if (!window.__quantroStoryKeyBound) {
    window.__quantroStoryKeyBound = true;
    document.addEventListener('keydown', (ev) => {
      const ov = document.getElementById('story-viewer-overlay');
      if (!ov || ov.classList.contains('hidden')) return;
      if (document.activeElement?.id === 'sv-reply-input') {
        if (ev.key === 'Enter') { ev.preventDefault(); document.querySelector('[data-action="story-send-reply"]')?.click(); }
        return;
      }
      if (ev.key === 'ArrowRight') advanceStorySlide(1);
      else if (ev.key === 'ArrowLeft') advanceStorySlide(-1);
      else if (ev.key === 'Escape') closeStoryViewer();
    });
  }
  document.getElementById('story-viewer-overlay')?.classList.remove('hidden');
  renderActiveStorySlide();
}

function renderStatusContactRowHtml(g, gIdx, allSeen) {
  const latest = g.items[0];
  const decoded = decodeStoryPayload(latest?.content || '');
  const kindHint = decoded.kind === 'photo'
    ? 'Fotoğraf'
    : decoded.kind === 'voice'
      ? `Sesli durum (${formatVoiceDuration(decoded.durationSec)})`
      : '';
  const countHint = g.items.length > 1 ? ` · ${g.items.length} güncelleme` : '';
  const subText = `${timeAgo(latest?.created_at)}${kindHint ? ` · ${kindHint}` : ''}${countHint}`;
  const thumbStyle = decoded.kind === 'photo' && decoded.mediaDataUrl
    ? `background-image:url('${decoded.mediaDataUrl}');color:transparent;`
    : `background:${escapeHtml(latest?.bg_color || '#181c24')};color:${isLightHex(latest?.bg_color || '#181c24') ? '#0f172a' : '#f8fafc'};`;
  const innerLabel = decoded.kind === 'photo' && decoded.mediaDataUrl ? '' : escapeHtml(initialOf(g.ownerName));
  return `<button type="button" class="status-contact-row" data-action="open-story-group" data-arg="${gIdx}">
    <div class="status-avatar-ring ${allSeen ? 'seen' : 'unseen'}">
      <div class="status-avatar-inner" style="${thumbStyle}">${innerLabel}</div>
    </div>
    <div class="status-row-meta">
      <div class="status-row-name">${escapeHtml(g.ownerName)}</div>
      <div class="status-row-sub">${escapeHtml(subText)}</div>
    </div>
  </button>`;
}

async function openStatusOverlay() {
  document.getElementById('status-overlay')?.classList.remove('hidden');
  closeStatusComposer();
  const myAv = document.getElementById('status-my-avatar');
  if (myAv && state.user?.display_name) {
    myAv.textContent = initialOf(state.user.display_name);
  }
  const photoInp = document.getElementById('status-photo-input');
  if (photoInp && !photoInp.dataset.bound) {
    photoInp.dataset.bound = '1';
    photoInp.addEventListener('change', (ev) => {
      const f = ev.target?.files?.[0];
      if (f) handleStatusPhotoFile(f);
    });
  }
  const privSel = document.getElementById('status-privacy-select');
  if (privSel && state.wpPrefs?.status_scope) {
    privSel.value = state.wpPrefs.status_scope;
  }
  if (!state.statusBgColor || state.statusBgColor === '#134e4a') state.statusBgColor = '#0f131d';
  syncStatusLivePreview();

  let list = state.demoStatuses || [];
  if (!state.demoMode) {
    try {
      const r = await apiFetch('/api/settings?resource=statuses');
      list = r.statuses || [];
    } catch { /* fallback to local statuses */ }
  }
  storyGroupsCache = groupStatusesByOwner(list);
  state.seenStatusIds = state.seenStatusIds || new Set();
  const mutedOwners = getMutedStatusOwners();

  // 1. Update "Durumum" hero row (exact WhatsApp behavior)
  const myGroupIdx = storyGroupsCache.findIndex((g) => g.isMine);
  const myRing = document.getElementById('status-my-ring');
  const mySub = document.getElementById('status-my-sub');
  const myAddBadge = document.getElementById('status-my-add-badge');
  if (myGroupIdx >= 0) {
    const mine = storyGroupsCache[myGroupIdx];
    const latest = mine.items[0];
    if (myRing) { myRing.classList.add('unseen'); myRing.classList.remove('seen'); }
    if (mySub) mySub.textContent = `${timeAgo(latest?.created_at)} · ${mine.items.length} güncelleme`;
    if (myAddBadge) myAddBadge.classList.add('hidden');
  } else {
    if (myRing) { myRing.classList.remove('unseen', 'seen'); }
    if (mySub) mySub.textContent = 'Durum güncellemesi eklemek için dokunun';
    if (myAddBadge) myAddBadge.classList.remove('hidden');
  }

  // 2. Partition others into Recent (unseen), Viewed (all seen), and Muted
  const recentGroups = [];
  const viewedGroups = [];
  const mutedGroups = [];
  storyGroupsCache.forEach((g, idx) => {
    if (g.isMine) return;
    if (isStoryOwnerMuted(g.key, mutedOwners)) {
      mutedGroups.push({ g, idx });
      return;
    }
    const allSeen = g.items.every((it) => state.seenStatusIds.has(it.id));
    if (allSeen) viewedGroups.push({ g, idx });
    else recentGroups.push({ g, idx });
  });

  const recentSec = document.getElementById('status-recent-section');
  const recentList = document.getElementById('status-recent-list');
  const viewedSec = document.getElementById('status-viewed-section');
  const viewedList = document.getElementById('status-viewed-list');
  const emptyEl = document.getElementById('status-empty-state');
  const mutedSection = document.getElementById('status-muted-section');
  const mutedLabel = document.getElementById('status-muted-label');
  const mutedListEl = document.getElementById('status-muted-list');

  if (recentSec && recentList) {
    recentSec.classList.toggle('hidden', recentGroups.length === 0);
    recentList.innerHTML = recentGroups.map(({ g, idx }) => renderStatusContactRowHtml(g, idx, false)).join('');
  }
  if (viewedSec && viewedList) {
    viewedSec.classList.toggle('hidden', viewedGroups.length === 0);
    viewedList.innerHTML = viewedGroups.map(({ g, idx }) => renderStatusContactRowHtml(g, idx, true)).join('');
  }
  if (emptyEl) {
    emptyEl.classList.toggle('hidden', recentGroups.length > 0 || viewedGroups.length > 0);
  }
  if (mutedSection && mutedLabel && mutedListEl) {
    mutedSection.classList.toggle('hidden', mutedGroups.length === 0);
    mutedLabel.textContent = `Susturulanlar (${mutedGroups.length})`;
    mutedListEl.innerHTML = mutedGroups.map(({ g, idx }) => renderStatusContactRowHtml(g, idx, true)).join('');
  }
}

async function saveSettings(patch) {
  if (state.demoMode) { Object.assign(state.user, patch); applyUserPreferences(); applyLanguage(); return; }
  const res = await apiFetch('/api/rooms', { method: 'POST', body: { action: 'update_settings', ...patch } });
  if (res.user) Object.assign(state.user, res.user);
  applyUserPreferences(); applyLanguage();
}

// isLightHex imported from ./format-utils.js

function applyThemeMode(theme = 'dark') {
  const prefersLight = typeof window !== 'undefined' && window.matchMedia?.('(prefers-color-scheme: light)')?.matches;
  const isLight = theme === 'light' || (theme === 'system' && prefersLight);
  document.body.classList.toggle('theme-light', isLight);
  document.body.classList.toggle('theme-amoled', theme === 'amoled');
  const metaTheme = document.querySelector('meta[name="theme-color"]');
  if (metaTheme) metaTheme.setAttribute('content', isLight ? '#f5f6f8' : (theme === 'amoled' ? '#000000' : '#0a0b0e'));
  try { localStorage.setItem('quantro_theme', theme); } catch { /* ignore */ }
  return isLight;
}

function applyUserPreferences() {
  if (!state.user) return;
  const theme = state.user.theme || 'dark';
  const isLight = applyThemeMode(theme);
  document.body.classList.remove('font-large', 'font-xlarge');
  if (state.user.font_scale === 'large') document.body.classList.add('font-large');
  if (state.user.font_scale === 'xlarge') document.body.classList.add('font-xlarge');
  document.body.classList.toggle('force-reduce-motion', !!state.user.reduce_motion);
  document.body.classList.toggle('high-contrast', !!state.wpPrefs?.high_contrast);
  document.body.classList.toggle('large-targets', !!state.wpPrefs?.large_targets);

  const rawBubble = state.user.bubble_color;
  const legacyBubbles = new Set(['#3ed6c4', '#005c4b', '#d9fdd3']);
  const isLegacyDefault = !rawBubble || legacyBubbles.has(rawBubble.toLowerCase());
  const effectiveBubble = isLegacyDefault ? (isLight ? '#223a70' : '#233457') : rawBubble;
  document.documentElement.style.setProperty('--my-bubble', effectiveBubble);
  document.documentElement.style.setProperty('--my-bubble-text', isLightHex(effectiveBubble) ? '#12151c' : '#eef3ff');

  updateUnreadTabIndicators();
  const msgEl = document.getElementById('messages');
  if (msgEl) msgEl.setAttribute('aria-live', state.wpPrefs?.screen_reader_live === false ? 'off' : 'polite');
}
function applyWallpaper() {
  const box = document.getElementById('messages');
  if (!box) return;
  box.classList.remove('wp-grid', 'wp-nebula', 'wp-matte');
  const roomWp = state.activeRoom?.custom_wallpaper;
  if (roomWp && roomWp !== 'default') {
    box.style.backgroundImage = '';
    box.style.backgroundSize = '';
    box.style.backgroundPosition = '';
    if (roomWp === 'grid') box.classList.add('wp-grid');
    else if (roomWp === 'nebula') box.classList.add('wp-nebula');
    else if (roomWp === 'matte') box.classList.add('wp-matte');
    return;
  }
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
function syncComposerPrimaryButton() {
  const input = document.getElementById('msg-input');
  const micBtn = document.getElementById('mic-btn');
  const sendBtn = document.getElementById('send-btn');
  const hasText = Boolean(input && input.value.trim().length > 0);
  if (micBtn) micBtn.classList.toggle('hidden', hasText);
  if (sendBtn) sendBtn.classList.toggle('hidden', !hasText);
}

function pickSupportedAudioMimeType() {
  if (typeof MediaRecorder === 'undefined' || typeof MediaRecorder.isTypeSupported !== 'function') return '';
  const candidates = [
    'audio/webm;codecs=opus',
    'audio/webm',
    'audio/mp4;codecs=mp4a.40.2',
    'audio/mp4',
    'audio/ogg;codecs=opus',
  ];
  for (const mime of candidates) {
    try { if (MediaRecorder.isTypeSupported(mime)) return mime; } catch { /* ignore */ }
  }
  return '';
}

function cancelEdit() { state.editingMessageId = null; document.getElementById('edit-indicator')?.classList.add('hidden'); const i = document.getElementById('msg-input'); if (i) i.value = ''; syncComposerPrimaryButton(); }

// ---------------- Single Delegated Event Router (Zero Inline JS!) ----------------
function setupEventDelegation() {
  document.getElementById('auth-name')?.addEventListener('input', updateStepper);
  document.getElementById('auth-username')?.addEventListener('input', updateStepper);
  document.getElementById('auth-id')?.addEventListener('input', updateStepper);
  document.getElementById('gob-phone')?.addEventListener('input', () => {
    if (state.pendingGoogleOnboarding?.mergeMode) {
      state.pendingGoogleOnboarding.mergeMode = false;
      document.getElementById('gob-merge-wrap')?.classList.add('hidden');
      document.getElementById('gob-new-fields')?.classList.remove('hidden');
      const mp = document.getElementById('gob-merge-password');
      if (mp) mp.value = '';
      const btn = document.getElementById('gob-submit');
      if (btn) btn.textContent = 'Numarayı Bağla ve Devam Et';
      clearError('auth-error');
    }
  });
  document.getElementById('gob-merge-password')?.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') { e.preventDefault(); handleSubmitGoogleOnboarding(); }
  });
  document.getElementById('nc-device-search')?.addEventListener('input', (ev) => {
    renderNewChatDeviceContacts(ev.target?.value || '');
  });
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
  let draftSaveTimer = null;
  document.getElementById('msg-input')?.addEventListener('input', () => {
    autoResizeComposer();
    syncComposerPrimaryButton();
    updateEmojiAutocomplete();
    if (!state.activeRoom) return;
    const rawVal = document.getElementById('msg-input')?.value || '';
    if (!state.editingMessageId) {
      if (rawVal.trim()) state.draftsByRoom[state.activeRoom.room_id] = rawVal;
      else delete state.draftsByRoom[state.activeRoom.room_id];
      clearTimeout(draftSaveTimer);
      const session = state;
      draftSaveTimer = setTimeout(() => { if (session === state && state.user) vaultSet(accountKey('drafts_by_room'), state.draftsByRoom).catch(() => {}); }, 400);
    }
    if (state.demoMode) return;
    const hasVal = Boolean(rawVal.trim());
    if (hasVal) {
      sendTypingStatus(true);
      clearTimeout(typingClearTimer);
      typingClearTimer = setTimeout(() => sendTypingStatus(false), 4500);
    } else {
      sendTypingStatus(false);
    }
  });
  document.getElementById('msg-input')?.addEventListener('keydown', (e) => {
    // 0. /command Quick Template autocomplete acceptance
    if (state.templateAcState && (e.key === 'Tab' || (e.key === 'Enter' && !e.shiftKey))) {
      e.preventDefault();
      const firstTpl = state.templateAcState.hits[0];
      if (firstTpl) acceptTemplateAutocomplete(firstTpl.cmd);
      return;
    }
    // 1. :shortcode Emoji Autocomplete acceptance with Tab or Enter
    if (state.emojiAcState && (e.key === 'Tab' || (e.key === 'Enter' && !e.shiftKey))) {
      e.preventDefault();
      const first = state.emojiAcState.matches[0];
      if (first) acceptEmojiAutocomplete(first.emoji);
      return;
    }
    // 2. Enter sends (Shift+Enter inserts newline!)
    if (e.key === 'Enter' && !e.shiftKey && (!state.user || state.user.enter_to_send !== false)) {
      e.preventDefault();
      sendTypingStatus(false);
      sendMessage();
      return;
    }
    // 3. WhatsApp/Desktop Markdown keyboard shortcuts
    if (e.ctrlKey || e.metaKey) {
      const k = e.key.toLowerCase();
      if (k === 'b') { e.preventDefault(); wrapSelectionMarkdown('*'); return; }
      if (k === 'i') { e.preventDefault(); wrapSelectionMarkdown('_'); return; }
      if (k === 'e') { e.preventDefault(); wrapSelectionMarkdown('`'); return; }
      if (k === 'x' && e.shiftKey) { e.preventDefault(); wrapSelectionMarkdown('~'); return; }
    }
    // 4. ArrowUp on empty composer -> edit last sent message instantly!
    if (e.key === 'ArrowUp' && !e.target.value && !state.editingMessageId && state.activeRoom) {
      const lastMine = [...state.activeMessagesCache].reverse().find((m) => m.mine && !m.deleted && m.plaintext);
      if (lastMine) {
        e.preventDefault();
        state.editingMessageId = lastMine.id;
        e.target.value = lastMine.plaintext;
        autoResizeComposer();
        document.getElementById('edit-indicator')?.classList.remove('hidden');
      }
    }
  });
  // Ctrl+V clipboard image / file paste -> instant encrypted media preview modal
  document.getElementById('msg-input')?.addEventListener('paste', (ev) => {
    const items = ev.clipboardData?.items;
    if (!items || !state.activeRoom) return;
    for (const item of items) {
      if (item.kind === 'file') {
        const f = item.getAsFile();
        if (f) {
          ev.preventDefault();
          const named = f.name ? f : new File([f], `pano-${Date.now()}.png`, { type: f.type || 'image/png' });
          openMediaPreviewSheet(named);
          return;
        }
      }
    }
  });
  document.getElementById('incoming-quick-reply-input')?.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') {
      e.preventDefault();
      document.querySelector('[data-action="send-incoming-quick-reply"]')?.click();
    }
  });
  document.getElementById('sticker-import-input')?.addEventListener('change', async (ev) => {
    const files = ev.target.files;
    const statusEl = document.getElementById('sticker-import-status');
    if (!files?.length) return;
    const packName = document.getElementById('sticker-pack-name-input')?.value.trim() || 'WhatsApp Çıkartmalarım';
    const caption = document.getElementById('sticker-caption-input')?.value.trim() || '';
    const shape = document.getElementById('sticker-shape-select')?.value || 'original';
    if (statusEl) statusEl.textContent = `${files.length} dosya dönüştürülüyor...`;
    try {
      const pack = await importWhatsAppStickerFiles(files, { packName, caption, shape });
      state.customStickerPacks = [pack, ...(state.customStickerPacks || [])].slice(0, 20);
      await vaultSet('quantro_sticker_packs_v1', state.customStickerPacks).catch(() => {});
      state.stickerPackId = pack.id;
      state.pickerTab = 'stickers';
      syncPickerTabVisibility();
      renderStickerPicker();
      if (statusEl) statusEl.textContent = '';
      showAppToast(`${pack.stickers.length} çıkartma "${pack.name}" paketine eklendi ✓`);
    } catch (err) {
      if (statusEl) statusEl.textContent = err?.message || 'İçe aktarılamadı.';
      showAppToast(err?.message || 'Çıkartma aktarılamadı.', true);
    } finally {
      ev.target.value = '';
    }
  });
  document.getElementById('emoji-search-input')?.addEventListener('input', (ev) => {
    state.emojiSearchQuery = ev.target.value || '';
    renderEmojiPicker();
  });
  document.getElementById('attachment-input')?.addEventListener('change', (ev) => {
    const file = ev.target.files[0]; ev.target.value = '';
    if (!file || !state.activeRoom) return;
    openMediaPreviewSheet(file);
  });
  // Drag & Drop E2EE file upload onto active chat
  const chatActiveEl = document.getElementById('chat-active');
  let dragDepth = 0;
  chatActiveEl?.addEventListener('dragenter', (ev) => {
    if (!state.activeRoom) return;
    ev.preventDefault();
    dragDepth++;
    document.getElementById('chat-drop-overlay')?.classList.remove('hidden');
  });
  chatActiveEl?.addEventListener('dragover', (ev) => { if (state.activeRoom) ev.preventDefault(); });
  chatActiveEl?.addEventListener('dragleave', () => {
    dragDepth = Math.max(0, dragDepth - 1);
    if (dragDepth === 0) document.getElementById('chat-drop-overlay')?.classList.add('hidden');
  });
  chatActiveEl?.addEventListener('drop', (ev) => {
    ev.preventDefault();
    dragDepth = 0;
    document.getElementById('chat-drop-overlay')?.classList.add('hidden');
    const file = ev.dataTransfer?.files?.[0];
    if (file && state.activeRoom) openMediaPreviewSheet(file);
  });
  // Double-click any message bubble -> instant ❤️ reaction
  document.getElementById('messages')?.addEventListener('dblclick', (ev) => {
    const bubble = ev.target.closest('.bubble[data-arg]');
    if (!bubble || state.multiSelectMode || bubble.classList.contains('bubble-deleted')) return;
    toggleMessageReaction(bubble.dataset.arg, '❤️');
  });
  // Global Escape shortcut closes popovers, overlays, reply/edit, or multi-select cleanly
  document.addEventListener('keydown', (e) => {
    if (e.key !== 'Escape') return;
    if (confirmResolver) { resolveConfirmDialog(false); return; }
    if (state.activeViewOnceId) { closeViewOnceViewer(); return; }
    document.getElementById('quick-react-bar')?.classList.add('hidden');
    document.getElementById('emoji-autocomplete-bar')?.classList.add('hidden');
    state.emojiAcState = null;
    if (!document.getElementById('emoji-picker-popover')?.classList.contains('hidden')) { closeEmojiPicker(); return; }
    const openOverlay = document.querySelector('.overlay:not(.hidden)');
    if (openOverlay) { openOverlay.classList.add('hidden'); return; }
    if (state.multiSelectMode) { exitMultiSelectMode(); return; }
    if (state.editingMessageId) { cancelEdit(); return; }
    if (state.replyingTo) { cancelReply(); return; }
  });
  // View-Once Privacy Shield: disable right-click and blur on tab switch / window blur
  document.getElementById('view-once-viewer-overlay')?.addEventListener('contextmenu', (e) => e.preventDefault());
  document.addEventListener('visibilitychange', () => {
    const v = document.getElementById('view-once-viewer-overlay');
    if (v && state.activeViewOnceId) v.classList.toggle('vo-privacy-blur', document.hidden);
  });
  window.addEventListener('blur', () => {
    const v = document.getElementById('view-once-viewer-overlay');
    if (v && state.activeViewOnceId) v.classList.add('vo-privacy-blur');
  });
  window.addEventListener('focus', () => {
    const v = document.getElementById('view-once-viewer-overlay');
    if (v && state.activeViewOnceId) v.classList.remove('vo-privacy-blur');
  });
  document.getElementById('global-search-input')?.addEventListener('input', () => renderGlobalSearchResults());

  document.getElementById('sidebar-search-input')?.addEventListener('input', async (ev) => {
    const val = ev.target.value || '';
    state.sidebarSearch = val;
    // WhatsApp Secret Code: typing the hidden chat-lock secret code into search reveals Locked Chats!
    if (val.trim().length >= 4 && state.wpPrefs?.chat_lock_pin_hash) {
      const ok = await verifySecretCodePBKDF2(val.trim(), state.wpPrefs.chat_lock_pin_hash);
      if (ok) {
        ev.target.value = '';
        state.sidebarSearch = '';
        state.lockedFolderUnlocked = true;
        state.showLocked = true;
        state.showArchived = false;
        renderListFilterRow();
        renderRoomList();
        showAppToast('Gizli kod doğrulandı — Kilitli sohbetler açıldı.');
        return;
      }
    }
    renderRoomList();
  });
  document.getElementById('chat-lock-pin-input')?.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') { e.preventDefault(); handleSubmitChatLockPin(); }
  });
  document.getElementById('room-lists-body')?.addEventListener('change', async (ev) => {
    const cb = ev.target.closest('input[data-room-list-id]');
    if (!cb || !state.listsTargetRoomId) return;
    const listId = cb.dataset.roomListId;
    const assign = Boolean(cb.checked);
    const list = (state.contactLists || []).find((l) => l.id === listId);
    if (list) {
      const s = new Set(list.room_ids || []);
      if (assign) s.add(state.listsTargetRoomId); else s.delete(state.listsTargetRoomId);
      list.room_ids = Array.from(s);
    }
    if (!state.demoMode) {
      await apiFetch('/api/settings', { method: 'POST', body: { action: 'assign_room_to_list', list_id: listId, room_id: state.listsTargetRoomId, assign } }).catch(() => {});
    }
    renderListFilterRow();
    showAppToast(assign ? 'Sohbet listeye eklendi.' : 'Sohbet listeden çıkarıldı.');
  });
  // Desktop right-click & mobile long-press on any chat list row -> full WhatsApp chat actions sheet
  const roomListEl = document.getElementById('room-list');
  roomListEl?.addEventListener('contextmenu', (ev) => {
    const item = ev.target.closest('.room-item[data-room-id]');
    if (!item) return;
    ev.preventDefault();
    openRoomQuickActions(item.dataset.roomId);
  });
  let longPressTimer = null;
  roomListEl?.addEventListener('touchstart', (ev) => {
    const item = ev.target.closest('.room-item[data-room-id]');
    if (!item) return;
    const rid = item.dataset.roomId;
    clearTimeout(longPressTimer);
    longPressTimer = setTimeout(() => { openRoomQuickActions(rid); }, 520);
  }, { passive: true });
  roomListEl?.addEventListener('touchend', () => clearTimeout(longPressTimer), { passive: true });
  roomListEl?.addEventListener('touchmove', () => clearTimeout(longPressTimer), { passive: true });
  document.getElementById('messages')?.addEventListener('scroll', (ev) => {
    const box = ev.target;
    const distFromBottom = box.scrollHeight - box.scrollTop - box.clientHeight;
    const pill = document.getElementById('scroll-new-pill');
    const lbl = document.getElementById('scroll-new-label');
    if (distFromBottom < 60) {
      state.inRoomUnread = 0;
      pill?.classList.add('hidden');
    } else if (distFromBottom > 240) {
      if (lbl) lbl.textContent = state.inRoomUnread > 0 ? `${state.inRoomUnread} yeni mesaj` : 'En alta in';
      pill?.classList.remove('hidden');
    }
  });
  document.getElementById('msg-search-input')?.addEventListener('input', (ev) => {
    updateInChatSearch(ev.target.value || '');
  });
  document.getElementById('msg-search-input')?.addEventListener('keydown', (ev) => {
    if (ev.key === 'Enter') {
      ev.preventDefault();
      jumpInChatSearch(ev.shiftKey ? -1 : 1);
    }
  });

  document.addEventListener('click', async (ev) => {
    // Dismiss quick-react bar when clicking outside it
    if (!ev.target.closest('#quick-react-bar') && !ev.target.closest('[data-action="open-quick-react"]')) {
      document.getElementById('quick-react-bar')?.classList.add('hidden');
    }
    // Backdrop click to close overlays
    if (ev.target.dataset?.backdrop) { closeOverlay(ev.target.dataset.backdrop); return; }

    const el = ev.target.closest('[data-action]');
    if (!el) return;
    const action = el.dataset.action;
    const arg = el.dataset.arg || '';

    switch (action) {
      case 'confirm-dialog-yes': return resolveConfirmDialog(true);
      case 'confirm-dialog-no': return resolveConfirmDialog(false);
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
      case 'send-incoming-quick-reply': {
        ev.stopPropagation();
        const inputEl = document.getElementById('incoming-quick-reply-input');
        const replyText = (inputEl?.value || '').trim();
        const targetRoomId = state.incomingToastRoomId;
        if (!replyText || !targetRoomId) return;
        if (inputEl) inputEl.value = '';
        document.getElementById('incoming-msg-toast')?.classList.add('hidden');
        try {
          await sendTextToRoom(targetRoomId, replyText, { renderInActive: state.activeRoom?.room_id === targetRoomId });
          state.localReadAt[targetRoomId] = Date.now() + 2000;
          const rObj = state.rooms.find((x) => x.room_id === targetRoomId);
          if (rObj) rObj.unread_count = 0;
          updateUnreadTabIndicators();
          renderRoomList();
          showAppToast('Hızlı yanıt gönderildi ✓');
        } catch (err) {
          showAppToast(err?.message || 'Yanıt gönderilemedi.', true);
        }
        return;
      }
      case 'mark-incoming-read': {
        ev.stopPropagation();
        const targetRoomId = state.incomingToastRoomId;
        document.getElementById('incoming-msg-toast')?.classList.add('hidden');
        if (targetRoomId) {
          state.localReadAt[targetRoomId] = Date.now() + 2000;
          const rObj = state.rooms.find((x) => x.room_id === targetRoomId);
          if (rObj) { rObj.unread_count = 0; rObj.marked_unread = false; }
          if (!state.demoMode) {
            apiFetch(`/api/messages?room_id=${encodeURIComponent(targetRoomId)}&limit=1`).catch(() => {});
          }
          updateUnreadTabIndicators();
          renderRoomList();
          showAppToast('Okundu olarak işaretlendi ✓');
        }
        return;
      }
      case 'expand-call-overlay':
        state.incomingCallExpanded = true;
        document.getElementById('incoming-call-banner')?.classList.add('hidden');
        document.getElementById('call-overlay')?.classList.remove('hidden');
        return;
      case 'toggle-call-quick-replies':
        document.getElementById('icb-quick-replies')?.classList.toggle('hidden');
        return;
      case 'call-decline-reply': {
        const roomId = state.incomingCallMeta?.roomId || state.activeRoom?.room_id;
        callManager?.hangup(state.user?.id, state.user?.display_name, true);
        if (roomId && arg) {
          await sendTextToRoom(roomId, arg, { renderInActive: state.activeRoom?.room_id === roomId }).catch(() => {});
          showAppToast('Arama reddedildi ve mesaj gönderildi ✓');
        }
        return;
      }
      case 'call-switch-cam': {
        const mode = await callManager?.switchCamera();
        showAppToast(mode === 'environment' ? 'Arka kameraya geçildi' : 'Ön kameraya geçildi');
        return;
      }
      case 'call-swap-view': {
        const overlay = document.getElementById('call-overlay');
        if (!overlay) return;
        state.callLocalPrimary = !overlay.classList.contains('local-primary');
        overlay.classList.toggle('local-primary', state.callLocalPrimary);
        return;
      }
      case 'call-effects-toggle': {
        const tray = document.getElementById('call-effects-tray');
        const isNowOpen = tray ? !tray.classList.toggle('hidden') : false;
        document.getElementById('call-effects-btn')?.classList.toggle('active', isNowOpen);
        return;
      }
      case 'call-set-effect': {
        try {
          const eff = await callManager?.setVideoEffect(arg || 'none');
          document.querySelectorAll('#call-effects-tray [data-action="call-set-effect"]').forEach((btn) => {
            btn.classList.toggle('active', btn.dataset.arg === eff);
          });
        } catch {
          showAppToast('Video efekti bu cihazda uygulanamadı.', true);
        }
        return;
      }
      case 'call-toggle-unflip': {
        const flipped = await callManager?.toggleHardwareUnflip();
        document.getElementById('call-unflip-btn')?.classList.toggle('active', Boolean(flipped));
        showAppToast(flipped ? 'Kamera yatay yönü ters çevrildi' : 'Kamera doğal yönüne döndürüldü');
        return;
      }
      case 'call-screen-share': {
        try {
          const active = await callManager?.toggleScreenShare();
          showAppToast(active ? 'HD 1080p ekran paylaşımı başlatıldı' : 'Ekran paylaşımı durduruldu');
        } catch (err) {
          showAppToast(err?.message || 'Ekran paylaşımı başlatılamadı.', true);
        }
        return;
      }
      case 'view-room-avatar': {
        ev.stopPropagation();
        if (!state.activeRoom) return;
        const r = state.activeRoom;
        const label = getRoomDisplayName(r);
        const parts = [r.other_username ? '@' + r.other_username : '', r.other_phone || '', r.other_email || ''].filter(Boolean);
        const sub = r.is_direct ? parts.join(' · ') : 'Grup Sohbeti';
        openAvatarViewer({ name: label, sub, avatarData: r.other_avatar || null });
        return;
      }
      case 'view-chat-info-avatar': {
        ev.stopPropagation();
        const r = state.rooms.find((x) => x.room_id === state.quickActionRoomId) || state.activeRoom;
        if (!r) return;
        const label = getRoomDisplayName(r);
        const parts = [r.other_username ? '@' + r.other_username : '', r.other_phone || '', r.other_email || ''].filter(Boolean);
        const sub = r.is_direct ? parts.join(' · ') : 'Grup Sohbeti';
        openAvatarViewer({ name: label, sub, avatarData: r.other_avatar || null });
        return;
      }
      case 'toggle-avatar-zoom': {
        const img = document.getElementById('avv-img');
        if (img && !img.classList.contains('hidden')) img.classList.toggle('zoomed');
        return;
      }
      case 'switch-picker-tab': {
        state.pickerTab = arg || 'emoji';
        syncPickerTabVisibility();
        if (state.pickerTab === 'stickers') renderStickerPicker();
        return;
      }
      case 'select-sticker-pack': {
        state.stickerPackId = arg;
        renderStickerPicker();
        return;
      }
      case 'delete-sticker-pack': {
        state.customStickerPacks = (state.customStickerPacks || []).filter((p) => p.id !== arg);
        await vaultSet('quantro_sticker_packs_v1', state.customStickerPacks).catch(() => {});
        state.stickerPackId = 'tr_daily';
        renderStickerPicker();
        showAppToast('Özel çıkartma paketi silindi.');
        return;
      }
      case 'send-sticker': {
        return sendStickerById(el.dataset.packId, arg);
      }
      case 'save-received-sticker': {
        ev.stopPropagation();
        const stk = state.viewOnceRegistry[`stk-${arg}`];
        if (stk) await saveStickerToFavorites(stk);
        return;
      }
      case 'accept-template-ac':
        return acceptTemplateAutocomplete(arg);
      case 'open-schedule-modal':
        return openScheduleModal();
      case 'sched-preset': {
        const timeEl = document.getElementById('sched-msg-time');
        if (!timeEl) return;
        const now = new Date();
        let target = new Date(now.getTime() + 15 * 60_000);
        if (arg === '1h') target = new Date(now.getTime() + 60 * 60_000);
        else if (arg === '3h') target = new Date(now.getTime() + 180 * 60_000);
        else if (arg === 'tomorrow9') {
          target = new Date(now.getFullYear(), now.getMonth(), now.getDate() + 1, 9, 0, 0);
        }
        timeEl.value = formatDatetimeLocalValue(target);
        return;
      }
      case 'save-scheduled-msg': {
        if (!state.activeRoom) return;
        const text = (document.getElementById('sched-msg-text')?.value || '').trim();
        const rawTime = document.getElementById('sched-msg-time')?.value || '';
        const ts = rawTime ? new Date(rawTime).getTime() : 0;
        try {
          const item = createScheduledMessageItem({
            roomId: state.activeRoom.room_id,
            roomName: getRoomDisplayName(state.activeRoom),
            text,
            sendAtMs: ts,
          });
          const scheduled = [...(state.scheduledMessages || []), item].sort((a, b) => a.sendAt - b.sendAt);
          const session = state;
          await vaultSet(accountKey('scheduled_messages_v1'), scheduled);
          if (session !== state) return;
          state.scheduledMessages = scheduled;
          const comp = document.getElementById('msg-input');
          if (comp && comp.value.trim() === text) { comp.value = ''; autoResizeComposer(); }
          renderScheduledPendingList();
          showAppToast('Mesaj zamanlandı ⏱️');
        } catch (err) {
          showAppToast(err?.message || 'Zamanlama kaydedilemedi.', true);
        }
        return;
      }
      case 'cancel-scheduled-msg': {
        state.scheduledMessages = (state.scheduledMessages || []).filter((x) => x.id !== arg);
        await vaultSet(accountKey('scheduled_messages_v1'), state.scheduledMessages).catch(() => {});
        renderScheduledPendingList();
        showAppToast('Zamanlanmış mesaj iptal edildi.');
        return;
      }
      case 'scroll-to-bottom': {
        const box = document.getElementById('messages');
        if (box) box.scrollTo({ top: box.scrollHeight, behavior: 'smooth' });
        state.inRoomUnread = 0;
        document.getElementById('scroll-new-pill')?.classList.add('hidden');
        return;
      }
      case 'auth-mode': return setAuthMode(arg);
      case 'google-oauth': {
        void startQuantroGoogleSignInFlow(false);
        return;
      }
      case 'google-oauth-retry': {
        void startQuantroGoogleSignInFlow(true);
        return;
      }
      case 'google-oauth-pick-email': {
        void signInWithPickedGoogleEmail(arg);
        return;
      }
      case 'google-oauth-backdrop': {
        if (ev.target && ev.target.id === 'google-signin-sheet') closeQuantroGoogleSheet();
        return;
      }
      case 'google-oauth-web-sheet': {
        clearError('auth-error');
        openQuantroGoogleSheet('Google doğrulama penceresi açılıyor...', '', true);
        if (typeof window !== 'undefined' && window.QuantroAndroid?.openGoogleOAuthSheet) {
          window.QuantroAndroid.openGoogleOAuthSheet('https://quantro-messenger.vercel.app/api/auth?action=google_start&client=android_tab');
          return;
        }
        window.location.assign('/api/auth?action=google_start');
        return;
      }
      case 'google-oauth-cancel': {
        closeQuantroGoogleSheet();
        return;
      }
      case 'submit-google-onboarding': return handleSubmitGoogleOnboarding();
      case 'cancel-google-onboarding': {
        closeGoogleOnboardingPane();
        return;
      }
      case 'request-otp': return handleRequestOtp();
      case 'register': case 'login': return handleRegister();
      case 'login-phone': return handlePhoneSignIn();
      case 'set-reset-channel': {
        clearError('auth-error');
        setResetChannelUI(arg);
        if (state.resetChannel === 'email') document.getElementById('reset-email')?.focus();
        return;
      }
      case 'start-reset-google': {
        void launchGooglePasswordResetFlow();
        return;
      }
      case 'toggle-reset-pane': {
        clearError('auth-error');
        const pane = document.getElementById('auth-reset-pane');
        if (!pane) return;
        const willShow = pane.classList.contains('hidden');
        pane.classList.toggle('hidden');
        if (willShow) {
          const caps = state.authCapabilities || {};
          const defaultCh = state.resetChannel || (caps.emailOtpConfigured ? 'email' : (caps.googleOAuthConfigured !== false ? 'google' : 'email'));
          setResetChannelUI(defaultCh);
          if (state.resetChannel === 'email') document.getElementById('reset-email')?.focus();
        }
        return;
      }
      case 'request-reset-otp': {
        clearError('auth-error');
        const statusEl = document.getElementById('reset-sms-status');
        const email = (document.getElementById('reset-email')?.value.trim() || '').toLowerCase();
        if (!/^[^@\s<>`]+@[^@\s<>`]+\.[^@\s<>`]+$/.test(email)) {
          showError('auth-error', 'Şifre sıfırlama kodu için geçerli e-posta adresini gir (ör. ad@gmail.com).');
          return;
        }
        const btn = document.getElementById('reset-otp-btn');
        if (btn) { btn.disabled = true; btn.textContent = '...'; }
        try {
          const res = await apiFetch('/api/otp', { method: 'POST', body: { action: 'request', channel: 'email', email, purpose: 'reset_password' } });
          state.resetOtpToken = res.token;
          const hint = document.getElementById('reset-otp-hint');
          if (hint) hint.textContent = res.previewCode ? `(Test Kodu: ${res.previewCode})` : '';
          if (statusEl) {
            statusEl.textContent = `${res.maskedEmail || email} adresine 6 haneli doğrulama kodu gönderildi (spam klasörünü de kontrol edin).`;
            statusEl.classList.remove('hidden');
          }
          startOtpCountdown(btn, res.cooldownSec || 60, 'Kod Gönder', 'reset');
          document.getElementById('reset-otp')?.focus();
          showAppToast('Doğrulama kodu e-posta adresine gönderildi.');
        } catch (err) {
          if (btn) { btn.disabled = false; btn.textContent = 'Kod Gönder'; }
          if (statusEl) statusEl.classList.add('hidden');
          showError('auth-error', err.message || 'E-posta kodu gönderilemedi.');
        }
        return;
      }
      case 'submit-reset-password': {
        clearError('auth-error');
        const ch = state.resetChannel === 'google' ? 'google' : 'email';
        const email = (document.getElementById('reset-email')?.value.trim() || '').toLowerCase();
        const otpCode = document.getElementById('reset-otp')?.value.trim() || '';
        const newPassword = document.getElementById('reset-new-password')?.value || '';
        const confirmPassword = document.getElementById('reset-confirm-password')?.value || '';
        if (ch === 'google' && !state.resetGoogleGrant) {
          showError('auth-error', 'Önce "Google Hesabınla Doğrula" butonuna dokunarak hesabını doğrula.');
          return;
        }
        if (ch === 'email' && !/^[^@\s<>`]+@[^@\s<>`]+\.[^@\s<>`]+$/.test(email)) {
          showError('auth-error', 'Geçerli bir e-posta adresi gir (ör. ad@gmail.com).');
          return;
        }
        if (ch === 'email' && (!state.resetOtpToken || otpCode.length !== 6)) {
          showError('auth-error', 'Önce "Kod Gönder" ile e-posta kodunu al ve 6 haneli kodu gir.');
          return;
        }
        if (newPassword.length < 8) { showError('auth-error', 'Yeni şifre en az 8 karakter olmalıdır.'); return; }
        if (confirmPassword && newPassword !== confirmPassword) { showError('auth-error', 'Yeni şifre ve tekrar alanı eşleşmiyor.'); return; }
        const btn = document.getElementById('reset-submit');
        if (btn) btn.disabled = true;
        try {
          const payload = ch === 'google'
            ? { action: 'reset_password', channel: 'google', resetGrant: state.resetGoogleGrant, new_password: newPassword }
            : { action: 'reset_password', channel: 'email', email, otpCode, otpToken: state.resetOtpToken, new_password: newPassword };
          await apiFetch('/api/auth', { method: 'POST', body: payload });
          state.resetOtpToken = null;
          state.resetGoogleGrant = null;
          state.resetGoogleEmail = '';
          document.getElementById('reset-google-verified')?.classList.add('hidden');
          document.getElementById('auth-reset-pane')?.classList.add('hidden');
          document.getElementById('reset-sms-status')?.classList.add('hidden');
          const pwEl = document.getElementById('signin-password');
          if (pwEl) pwEl.value = newPassword;
          const resetOtpEl = document.getElementById('reset-otp');
          if (resetOtpEl) resetOtpEl.value = '';
          const resetNewEl = document.getElementById('reset-new-password');
          if (resetNewEl) resetNewEl.value = '';
          const resetConfEl = document.getElementById('reset-confirm-password');
          if (resetConfEl) resetConfEl.value = '';
          showAppToast('Şifren sıfırlandı ve diğer cihazlardaki oturumlar sonlandırıldı. Şimdi giriş yapabilirsin.');
        } catch (err) {
          showError('auth-error', err.message || 'Şifre sıfırlanamadı.');
        } finally {
          if (btn) btn.disabled = false;
        }
        return;
      }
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
      case 'open-my-status': {
        const myIdx = storyGroupsCache.findIndex((g) => g.isMine);
        if (myIdx >= 0) return openStoryViewer(myIdx, 0);
        return openStatusComposer('text');
      }
      case 'open-status-composer':
        openStatusComposer(arg || 'text');
        return;
      case 'close-status-composer':
        closeStatusComposer();
        return;
      case 'toggle-status-composer':
        openStatusComposer('text');
        return;
      case 'cycle-status-bg': {
        const curIdx = STORY_PALETTES.findIndex((p) => p.hex === (state.statusBgColor || '#0f131d'));
        const next = STORY_PALETTES[(curIdx + 1) % STORY_PALETTES.length];
        state.statusBgColor = next.hex;
        syncStatusLivePreview();
        return;
      }
      case 'cycle-status-font': {
        const fonts = ['sans', 'serif', 'mono'];
        const nextFont = fonts[(fonts.indexOf(state.statusFont || 'sans') + 1) % fonts.length];
        state.statusFont = nextFont;
        syncStatusLivePreview();
        return;
      }
      case 'pick-status-mode':
        setStoryComposerMode(arg || 'text');
        return;
      case 'pick-status-photo':
        document.getElementById('status-photo-input')?.click();
        return;
      case 'clear-status-photo':
        clearStatusPhoto();
        return;
      case 'toggle-status-voice-rec':
        return toggleStatusVoiceRecording();
      case 'clear-status-voice':
        clearStatusVoice();
        return;
      case 'toggle-muted-statuses':
        document.getElementById('status-muted-list')?.classList.toggle('hidden');
        return;
      case 'pick-status-bg':
        state.statusBgColor = arg || '#0f131d';
        syncStatusLivePreview();
        return;
      case 'pick-status-font':
        state.statusFont = arg || 'sans';
        syncStatusLivePreview();
        return;
      case 'open-story-group': return openStoryViewer(Number(arg) || 0, 0);
      case 'open-story-item': {
        const [gIdx, iIdx] = String(arg || '0|0').split('|').map(Number);
        return openStoryViewer(gIdx || 0, iIdx || 0);
      }
      case 'story-prev': return advanceStorySlide(-1);
      case 'story-next': return advanceStorySlide(1);
      case 'story-close': return closeStoryViewer();
      case 'story-toggle-pause': {
        storyViewerState.paused = !storyViewerState.paused;
        const btn = document.getElementById('sv-pause-btn');
        if (btn) btn.innerHTML = storyViewerState.paused ? SV_ICON_PLAY : SV_ICON_PAUSE;
        return;
      }
      case 'story-toggle-mute': {
        const grp = storyGroupsCache[storyViewerState.groupIdx];
        if (!grp || grp.isMine) return;
        const muted = getMutedStatusOwners();
        const idx = muted.indexOf(grp.key);
        if (idx >= 0) {
          muted.splice(idx, 1);
          showAppToast(`${grp.ownerName} durumları tekrar açıldı.`);
        } else {
          muted.push(grp.key);
          showAppToast(`${grp.ownerName} durumları susturuldu.`);
        }
        saveMutedStatusOwners(muted);
        const btn = document.getElementById('sv-mute-btn');
        if (btn) btn.innerHTML = idx >= 0 ? SV_ICON_MUTED : SV_ICON_BELL;
        return;
      }
      case 'story-show-viewers': {
        const grp = storyGroupsCache[storyViewerState.groupIdx];
        const item = grp?.items?.[storyViewerState.itemIdx];
        const drawer = document.getElementById('sv-viewers-drawer');
        const labelEl = document.getElementById('sv-viewers-label');
        if (!grp?.isMine || !item || !drawer) return;
        if (!drawer.classList.contains('hidden')) {
          drawer.classList.add('hidden');
          storyViewerState.paused = false;
          return;
        }
        storyViewerState.paused = true;
        drawer.classList.remove('hidden');
        drawer.innerHTML = '<div class="sv-viewer-row"><span>Yükleniyor...</span></div>';
        let viewers = [];
        if (!state.demoMode && item.id) {
          try {
            const res = await apiFetch(`/api/settings?resource=status_viewers&status_id=${encodeURIComponent(item.id)}`);
            viewers = res.viewers || [];
          } catch { viewers = []; }
        }
        if (labelEl) labelEl.textContent = `${viewers.length} Görüntüleme`;
        if (!viewers.length) {
          drawer.innerHTML = '<div class="sv-viewer-row"><span>Henüz görüntüleyen yok.</span></div>';
        } else {
          drawer.innerHTML = viewers.map((v) => `
            <div class="sv-viewer-row">
              <strong>${escapeHtml(v.viewer_name || 'Kullanıcı')}</strong>
              <span>${timeAgo(v.viewed_at)}</span>
            </div>`).join('');
        }
        return;
      }
      case 'story-delete-current': {
        const grp = storyGroupsCache[storyViewerState.groupIdx];
        const item = grp?.items?.[storyViewerState.itemIdx];
        if (!item) return;
        closeStoryViewer();
        if (state.demoMode) {
          state.demoStatuses = state.demoStatuses.filter((s) => s.id !== item.id);
        } else {
          await apiFetch('/api/settings', { method: 'POST', body: { action: 'delete_status', status_id: item.id } }).catch(() => {});
        }
        showAppToast('Paylaşım silindi.');
        return openStatusOverlay();
      }
      case 'story-react': {
        const grp = storyGroupsCache[storyViewerState.groupIdx];
        const item = grp?.items?.[storyViewerState.itemIdx];
        const delivered = await sendStoryEngagementToChat(grp, item, arg, { openChat: false });
        showAppToast(delivered ? `Duruma ${arg} ifadesi sohbete iletildi ✓` : `Duruma ${arg} ifadesi bırakıldı ✓`);
        return;
      }
      case 'story-send-reply': {
        const grp = storyGroupsCache[storyViewerState.groupIdx];
        const item = grp?.items?.[storyViewerState.itemIdx];
        const replyInp = document.getElementById('sv-reply-input');
        const txt = replyInp?.value.trim() || '';
        if (!txt) return;
        replyInp.value = '';
        closeStoryViewer();
        closeOverlay('status-overlay');
        const delivered = await sendStoryEngagementToChat(grp, item, txt, { openChat: true });
        showAppToast(delivered ? 'Durum yanıtınız sohbete iletildi ✓' : 'Durum yanıtınız kaydedildi ✓');
        return;
      }
      case 'post-status': {
        const mode = storyComposerState.mode || 'text';
        const privacyScope = document.getElementById('status-privacy-select')?.value || state.wpPrefs?.status_scope || 'contacts';
        let encodedContent = '';
        try {
          if (mode === 'photo') {
            if (!storyComposerState.photoDataUrl) { showAppToast('Lütfen önce bir fotoğraf seçin.'); return; }
            const caption = document.getElementById('status-photo-caption')?.value.trim() || '';
            encodedContent = encodeStoryPayload({ kind: 'photo', mediaDataUrl: storyComposerState.photoDataUrl, caption });
          } else if (mode === 'voice') {
            if (!storyComposerState.voiceDataUrl) { showAppToast('Lütfen önce ses kaydı yapın.'); return; }
            const caption = document.getElementById('status-voice-caption')?.value.trim() || '';
            encodedContent = encodeStoryPayload({
              kind: 'voice',
              mediaDataUrl: storyComposerState.voiceDataUrl,
              durationSec: storyComposerState.voiceDuration || 1,
              caption,
            });
          } else {
            const text = document.getElementById('status-text-input')?.value.trim() || '';
            if (!text) return;
            encodedContent = encodeStoryPayload({ kind: 'text', text, font: state.statusFont || 'sans' });
          }
        } catch (err) {
          showAppToast(err?.message || 'Durum hazırlanamadı.');
          return;
        }

        const txtEl = document.getElementById('status-text-input');
        if (txtEl) txtEl.value = '';
        const photoCapEl = document.getElementById('status-photo-caption');
        if (photoCapEl) photoCapEl.value = '';
        const voiceCapEl = document.getElementById('status-voice-caption');
        if (voiceCapEl) voiceCapEl.value = '';
        clearStatusPhoto();
        clearStatusVoice();
        document.getElementById('status-composer-card')?.classList.add('hidden');

        if (state.demoMode) {
          state.demoStatuses.unshift({
            id: 'st-' + Date.now(),
            owner_id: state.user?.id,
            owner_name: state.user.display_name,
            content: encodedContent,
            bg_color: state.statusBgColor,
            privacy_scope: privacyScope,
            created_at: new Date().toISOString(),
            is_mine: true,
          });
        } else {
          try {
            await apiFetch('/api/settings', {
              method: 'POST',
              body: { action: 'post_status', content: encodedContent, bg_color: state.statusBgColor, privacy_scope: privacyScope },
            });
          } catch {
            state.demoStatuses.unshift({
              id: 'st-' + Date.now(),
              owner_id: state.user?.id,
              owner_name: state.user.display_name,
              content: encodedContent,
              bg_color: state.statusBgColor,
              privacy_scope: privacyScope,
              created_at: new Date().toISOString(),
              is_mine: true,
            });
          }
        }
        showAppToast('Durum paylaşıldı.');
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
      case 'toggle-archived': state.showArchived = !state.showArchived; state.showLocked = false; renderRoomList(); return;
      case 'open-locked-folder':
        if (state.lockedFolderUnlocked) {
          state.showLocked = true; state.showArchived = false; renderListFilterRow(); renderRoomList();
        } else {
          openChatLockModal('unlock');
        }
        return;
      case 'close-locked-folder':
        state.showLocked = false;
        state.lockedFolderUnlocked = false;
        if (state.activeRoom && isRoomLocked(state.activeRoom, state.wpPrefs)) closeActiveRoom();
        renderListFilterRow();
        renderRoomList();
        showAppToast('Kilitli sohbetler klasörü kilitlendi.');
        return;
      case 'submit-chat-lock-pin': return handleSubmitChatLockPin();
      case 'list-filter': state.activeListFilter = arg || null; state.showLocked = false; state.showArchived = false; renderListFilterRow(); renderRoomList(); return;
      case 'open-active-chat-menu':
        if (state.activeRoom) openRoomQuickActions(state.activeRoom.room_id);
        return;
      case 'open-chat-info':
        if (state.activeRoom) openChatInfo(state.activeRoom.room_id);
        return;
      case 'room-quick-actions':
        ev.stopPropagation();
        openRoomQuickActions(arg);
        return;
      case 'qa-info':
        closeOverlay('room-quick-actions-overlay');
        if (state.quickActionRoomId) openChatInfo(state.quickActionRoomId);
        return;
      case 'qa-lock':
        closeOverlay('room-quick-actions-overlay');
        if (state.quickActionRoomId) await toggleRoomLock(state.quickActionRoomId);
        return;
      case 'qa-shield':
        closeOverlay('room-quick-actions-overlay');
        if (state.quickActionRoomId) toggleRoomShield(state.quickActionRoomId);
        return;
      case 'toggle-room-shield': {
        const rid = arg || state.quickActionRoomId || state.activeRoom?.room_id;
        if (!rid) return;
        toggleRoomShield(rid);
        if (!document.getElementById('chat-info-overlay')?.classList.contains('hidden')) openChatInfo(rid);
        return;
      }
      case 'dismiss-shield-curtain':
        document.getElementById('shield-privacy-curtain')?.classList.add('hidden');
        return;
      case 'select-workspace': {
        const targetWs = arg || 'all';
        state.activeWorkspace = (state.activeWorkspace === targetWs) ? 'all' : targetWs;
        renderWorkspaceBar();
        renderRoomList();
        return;
      }
      case 'toggle-workspace-mute': {
        const ws = normalizeWorkspaceId(arg);
        const nextMuted = { ...(state.wpPrefs?.muted_workspaces || {}), [ws]: !state.wpPrefs?.muted_workspaces?.[ws] };
        persistWpPrefsPatch({ muted_workspaces: nextMuted });
        renderWorkspaceBar();
        const lbl = WORKSPACE_PROFILES.find((w) => w.id === ws)?.label || ws;
        showAppToast(nextMuted[ws] ? `"${lbl}" çalışma alanı sessize alındı.` : `"${lbl}" çalışma alanı bildirimleri açıldı.`);
        return;
      }
      case 'set-room-workspace': {
        const [rid, ws] = String(arg || '').split('|');
        if (!rid) return;
        const cleanWs = normalizeWorkspaceId(ws);
        const nextMap = { ...(state.wpPrefs?.room_workspaces || {}), [rid]: cleanWs };
        persistWpPrefsPatch({ room_workspaces: nextMap });
        renderRoomList();
        if (!document.getElementById('chat-info-overlay')?.classList.contains('hidden')) openChatInfo(rid);
        const lbl = WORKSPACE_PROFILES.find((w) => w.id === cleanWs)?.label || cleanWs;
        showAppToast(`Sohbet "${lbl}" çalışma alanına taşındı.`);
        return;
      }
      case 'open-global-search':
        return openGlobalSearchModal();
      case 'set-global-search-kind': {
        state.globalSearchKind = arg || 'all';
        document.querySelectorAll('#global-search-overlay [data-action="set-global-search-kind"]').forEach((b) => {
          b.classList.toggle('active', b.dataset.arg === state.globalSearchKind);
        });
        renderGlobalSearchResults();
        return;
      }
      case 'jump-global-hit': {
        const [roomId, msgId] = String(arg || '').split('|');
        closeOverlay('global-search-overlay');
        const target = state.rooms.find((x) => x.room_id === roomId);
        if (target) {
          await openRoom(target);
          if (msgId) setTimeout(() => scrollToMessageWithFlash(msgId), 180);
        }
        return;
      }
      case 'open-task-creator':
        return openTaskCreatorModal('');
      case 'create-task-card':
        return sendTaskCard();
      case 'toggle-task-item': {
        ev.stopPropagation();
        const [taskId, itemId] = String(arg || '').split('|');
        return toggleTaskCardItem(taskId, itemId);
      }
      case 'msg-to-task': {
        const cached = state.activeMessagesCache.find((m) => m.id === state.actionMessageId);
        const row = document.querySelector(`[data-message-id="${state.actionMessageId}"]`);
        const txt = cached?.plaintext || row?.querySelector('.bubble-text')?.textContent || '';
        return openTaskCreatorModal(txt);
      }
      case 'generate-ephemeral-invite':
        return generateEphemeralInvite();
      case 'copy-ephemeral-invite': {
        const url = state.lastCreatedInvite?.invite_url;
        if (url) {
          await navigator.clipboard?.writeText(url).catch(() => {});
          showAppToast('Numarasız şifreli davet linki kopyalandı ✓');
        }
        return;
      }
      case 'redeem-ephemeral-invite': {
        const raw = document.getElementById('inv-redeem-input')?.value || '';
        return redeemEphemeralInvite(raw);
      }
      case 'guest-join-invite': {
        const tok = new URLSearchParams(window.location.search).get('invite') || '';
        await handleStartDemoMode();
        if (tok) await redeemEphemeralInvite(tok);
        return;
      }
      case 'qa-pin': {
        const r = state.rooms.find((x) => x.room_id === state.quickActionRoomId); if (!r) return;
        closeOverlay('room-quick-actions-overlay');
        await updateRoomState(r.room_id, { pinned: !r.pinned }, !r.pinned ? 'Sohbet sabitlendi.' : 'Sabitleme kaldırıldı.');
        if (!document.getElementById('chat-info-overlay')?.classList.contains('hidden')) openChatInfo(r.room_id);
        return;
      }
      case 'qa-favorite': {
        const r = state.rooms.find((x) => x.room_id === state.quickActionRoomId); if (!r) return;
        closeOverlay('room-quick-actions-overlay');
        await updateRoomState(r.room_id, { favorite: !r.favorite }, !r.favorite ? 'Favorilere eklendi.' : 'Favorilerden çıkarıldı.');
        if (!document.getElementById('chat-info-overlay')?.classList.contains('hidden')) openChatInfo(r.room_id);
        return;
      }
      case 'qa-unread': {
        const r = state.rooms.find((x) => x.room_id === state.quickActionRoomId); if (!r) return;
        closeOverlay('room-quick-actions-overlay');
        const currentlyUnread = getEffectiveUnread(r) > 0 || Boolean(r.marked_unread);
        if (currentlyUnread) {
          state.localReadAt[r.room_id] = Date.now() + 2000;
          r.unread_count = 0;
          await updateRoomState(r.room_id, { marked_unread: false }, 'Okundu olarak işaretlendi.');
        } else {
          await updateRoomState(r.room_id, { marked_unread: true }, 'Okunmadı olarak işaretlendi.');
        }
        return;
      }
      case 'qa-mute':
        closeOverlay('room-quick-actions-overlay');
        if (state.quickActionRoomId) openMuteSheet(state.quickActionRoomId);
        return;
      case 'apply-mute-duration': {
        const rid = state.muteTargetRoomId;
        closeOverlay('mute-duration-overlay');
        if (!rid) return;
        const labels = { '8h': '8 saat sessize alındı.', '1w': '1 hafta sessize alındı.', always: 'Her zaman sessize alındı.', off: 'Bildirim sesi açıldı.' };
        await updateRoomState(rid, { muted_duration: arg }, labels[arg] || 'Bildirim güncellendi.');
        if (!document.getElementById('chat-info-overlay')?.classList.contains('hidden')) openChatInfo(rid);
        return;
      }
      case 'qa-archive': {
        const r = state.rooms.find((x) => x.room_id === state.quickActionRoomId); if (!r) return;
        closeOverlay('room-quick-actions-overlay');
        await updateRoomState(r.room_id, { archived: !r.archived }, !r.archived ? 'Sohbet arşivlendi.' : 'Sohbet arşivden çıkarıldı.');
        if (!document.getElementById('chat-info-overlay')?.classList.contains('hidden')) openChatInfo(r.room_id);
        return;
      }
      case 'qa-lists':
        closeOverlay('room-quick-actions-overlay');
        if (state.quickActionRoomId) openRoomListsSheet(state.quickActionRoomId);
        return;
      case 'qa-multiselect':
        closeOverlay('room-quick-actions-overlay');
        if (state.activeRoom) enterMultiSelectMode();
        return;
      case 'qa-export':
        closeOverlay('room-quick-actions-overlay');
        if (state.quickActionRoomId) await exportSingleRoomChat(state.quickActionRoomId);
        return;
      case 'qa-clear':
        closeOverlay('room-quick-actions-overlay');
        closeOverlay('chat-info-overlay');
        if (state.quickActionRoomId) await clearRoomChat(state.quickActionRoomId);
        return;
      case 'qa-delete':
        closeOverlay('room-quick-actions-overlay');
        closeOverlay('chat-info-overlay');
        if (state.quickActionRoomId) await deleteRoomChat(state.quickActionRoomId);
        return;
      case 'qa-block': {
        const r = state.rooms.find((x) => x.room_id === state.quickActionRoomId);
        if (!r || !r.other_phone) return;
        closeOverlay('room-quick-actions-overlay');
        const nextBlock = !r.is_blocked;
        if (nextBlock) {
          const ok = await openConfirmDialog({
            title: 'Kişiyi engelle',
            message: `${getRoomDisplayName(r)} artık sana mesaj gönderemeyecek.`,
            confirmLabel: 'Engelle',
            danger: true,
          });
          if (!ok) return;
        }
        if (state.demoMode) {
          r.is_blocked = nextBlock;
        } else {
          await apiFetch('/api/settings', {
            method: 'POST',
            body: { action: nextBlock ? 'block_user' : 'unblock_user', phone: r.other_phone },
          });
          await loadRooms();
        }
        if (state.activeRoom?.room_id === r.room_id) {
          state.activeRoom.is_blocked = nextBlock;
          document.getElementById('room-sub-label').textContent = nextBlock ? 'engellendi' : 'çevrimiçi';
        }
        if (!document.getElementById('chat-info-overlay')?.classList.contains('hidden')) openChatInfo(r.room_id);
        showAppToast(nextBlock ? 'Kişi engellendi.' : 'Kişinin engeli kaldırıldı.');
        return;
      }
      case 'ci-call-audio':
        closeOverlay('chat-info-overlay');
        if (state.activeRoom && callManager) {
          return callManager.startCall({ myId: state.user.id, myName: state.user.display_name, peerName: getRoomDisplayName(state.activeRoom), roomId: state.activeRoom.room_id, mode: 'audio', demoMode: state.demoMode });
        }
        return;
      case 'ci-call-video':
        closeOverlay('chat-info-overlay');
        if (state.activeRoom && callManager) {
          return callManager.startCall({ myId: state.user.id, myName: state.user.display_name, peerName: getRoomDisplayName(state.activeRoom), roomId: state.activeRoom.room_id, mode: 'video', demoMode: state.demoMode });
        }
        return;
      case 'ci-search':
        closeOverlay('chat-info-overlay');
        state.searchOpen = true;
        document.getElementById('msg-search-bar')?.classList.remove('hidden');
        document.getElementById('msg-search-input')?.focus();
        return;
      case 'ci-starred':
        closeOverlay('chat-info-overlay');
        state.starredFilterOn = true;
        document.getElementById('star-filter-btn').style.borderColor = 'var(--amber)';
        document.querySelectorAll('.msg-row').forEach((row) => { row.style.display = state.starredIds.has(row.dataset.messageId) ? '' : 'none'; });
        showAppToast('Yıldızlı mesajlar filtrelendi.');
        return;
      case 'ci-set-ttl': {
        const sec = Number(arg) || 0;
        const rid = state.quickActionRoomId || state.activeRoom?.room_id;
        if (!rid) return;
        state.disappearingTtlSec = sec;
        const ttlBtn = document.getElementById('ttl-btn');
        if (ttlBtn) ttlBtn.style.borderColor = sec > 0 ? 'var(--amber)' : '';
        await updateRoomState(rid, { disappear_ttl_sec: sec }, sec > 0 ? `Süreli mesajlar aktif (${TTL_STEPS.find((x) => x.sec === sec)?.label || sec + 's'}).` : 'Süreli mesajlar kapatıldı.');
        openChatInfo(rid);
        return;
      }
      case 'ci-set-wallpaper': {
        const rid = state.quickActionRoomId || state.activeRoom?.room_id;
        if (!rid) return;
        await updateRoomState(rid, { custom_wallpaper: arg }, 'Bu sohbetin duvar kağıdı güncellendi.');
        openChatInfo(rid);
        return;
      }
      case 'ci-toggle-lock':
        closeOverlay('chat-info-overlay');
        if (state.quickActionRoomId) await toggleRoomLock(state.quickActionRoomId);
        return;
      case 'ci-change-lock-code':
        closeOverlay('chat-info-overlay');
        openChatLockModal('change_code');
        return;
      case 'ci-open-inspector':
        closeOverlay('chat-info-overlay');
        return openQuantumInspector();
      case 'ci-open-group':
        closeOverlay('chat-info-overlay');
        document.getElementById('room-group-badge')?.click();
        return;
      case 'ci-report': {
        const r = state.rooms.find((x) => x.room_id === state.quickActionRoomId);
        if (!r) return;
        const ok = await openConfirmDialog({
          title: 'Sohbeti şikayet et',
          message: `"${getRoomDisplayName(r)}" sohbeti incelenmek üzere bildirilecek.`,
          confirmLabel: 'Şikayet Et',
          danger: true,
        });
        if (!ok) return;
        if (!state.demoMode) {
          await apiFetch('/api/settings', {
            method: 'POST',
            body: { action: 'submit_feedback', category: 'security', message: `Sohbet şikayeti: room_id=${r.room_id} (${getRoomDisplayName(r)})`, include_diagnostics: false },
          }).catch(() => {});
        }
        closeOverlay('chat-info-overlay');
        showAppToast('Şikayet kaydı güvenle iletildi.');
        return;
      }
      case 'scroll-msg-close':
        closeOverlay('chat-info-overlay');
        document.querySelector(`[data-message-id="${arg}"]`)?.scrollIntoView({ behavior: 'smooth', block: 'center' });
        return;
      case 'nc-mode':
        document.getElementById('nc-tab-direct')?.classList.toggle('active', arg === 'direct');
        document.getElementById('nc-tab-group')?.classList.toggle('active', arg === 'group');
        document.getElementById('nc-tab-invite')?.classList.toggle('active', arg === 'invite');
        document.getElementById('nc-pane-direct')?.classList.toggle('hidden', arg !== 'direct');
        document.getElementById('nc-pane-group')?.classList.toggle('hidden', arg !== 'group');
        document.getElementById('nc-pane-invite')?.classList.toggle('hidden', arg !== 'invite');
        if (arg === 'invite') {
          const al = document.getElementById('inv-alias-input');
          if (al && !al.value) al.value = state.user?.display_name || '';
        }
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
      case 'load-nc-device-contacts': {
        clearError('nc-error');
        const box = document.getElementById('nc-device-contacts-box');
        const statusEl = document.getElementById('nc-device-status');
        if (box) box.classList.remove('hidden');
        if (statusEl) statusEl.textContent = 'Telefon rehberi okunuyor...';
        try {
          await fetchDeviceContactsWithMatches();
          renderNewChatDeviceContacts(document.getElementById('nc-device-search')?.value || '');
        } catch (err) {
          if (statusEl) statusEl.textContent = err?.message || 'Rehber okunamadı.';
        }
        return;
      }
      case 'nc-pick-device-contact': {
        const phone = normalizeTrPhone(arg);
        if (!phone) return;
        const inp = document.getElementById('nc-phone');
        if (inp) inp.value = phone;
        const matched = cachedDeviceContacts.find((c) => c.phone === phone);
        if (matched?.registered && !state.demoMode) {
          try {
            const r = await apiFetch('/api/rooms', { method: 'POST', body: { action: 'direct', target: phone, phone } });
            closeOverlay('new-chat-overlay');
            await loadRooms();
            const found = state.rooms.find((x) => x.room_id === r.room?.room_id);
            if (found) openRoom(found);
          } catch (err) { showError('nc-error', err.message); }
        }
        return;
      }
      case 'ci-save-device-contact': {
        const r = state.rooms.find((x) => x.room_id === state.quickActionRoomId) || state.activeRoom;
        if (!r || !r.other_phone) return;
        const label = getRoomDisplayName(r);
        try {
          if (!state.demoMode && /^\+905\d{9}$/.test(r.other_phone)) {
            await apiFetch('/api/rooms', { method: 'POST', body: { action: 'contact_save', name: label, phone: r.other_phone } }).catch(() => {});
          }
          await saveContactToPhoneBook(label, r.other_phone);
        } catch (err) {
          showAppToast(err?.message || 'Cihaz rehberine kaydedilemedi.', true);
        }
        return;
      }
      case 'start-direct': {
        if (state.demoMode) { showError('nc-error', 'Demo modunda mevcut sohbeti veya Notlarım\'ı kullan.'); return; }
        const target = normalizeUniversalTarget(document.getElementById('nc-phone').value.trim());
        if (!target) { showError('nc-error', 'Geçerli bir @kullanıcıadı, telefon numarası veya e-posta gir.'); return; }
        try {
          const r = await apiFetch('/api/rooms', { method: 'POST', body: { action: 'direct', target, phone: target } });
          closeOverlay('new-chat-overlay'); await loadRooms();
          const found = state.rooms.find((x) => x.room_id === r.room?.room_id); if (found) openRoom(found);
        } catch (err) { showError('nc-error', err.message); }
        return;
      }
      case 'start-group': {
        if (state.demoMode) { showError('nc-error', 'Grup oluşturma canlı oturumda aktiftir.'); return; }
        const name = document.getElementById('nc-group-name').value.trim();
        const targets = document.getElementById('nc-group-phones').value.split(',').map((p) => normalizeUniversalTarget(p.trim())).filter(Boolean);
        if (!targets.length) { showError('nc-error', 'En az bir geçerli @kullanıcıadı, telefon veya e-posta gir.'); return; }
        try {
          const r = await apiFetch('/api/rooms', { method: 'POST', body: { action: 'group', name, targets, phones: targets } });
          closeOverlay('new-chat-overlay'); await loadRooms();
          const found = state.rooms.find((x) => x.room_id === r.room?.room_id); if (found) openRoom(found);
        } catch (err) { showError('nc-error', err.message); }
        return;
      }
      case 'add-member': {
        if (state.demoMode || !state.activeRoom) return;
        const input = document.getElementById('group-add-phone');
        const target = normalizeUniversalTarget(input?.value.trim() || '');
        if (!target) { showError('group-error', 'Geçerli bir @kullanıcıadı, telefon veya e-posta gir.'); return; }
        try {
          const r = await apiFetch('/api/rooms', { method: 'POST', body: { action: 'add_member', room_id: state.activeRoom.room_id, target, phone: target } });
          if (r?.result?.added === false) { showError('group-error', 'Bu bilgiye sahip kullanıcı bulunamadı.'); return; }
          if (input) input.value = '';
          clearError('group-error');
          showAppToast('Üye gruba eklendi.');
        } catch (err) { showError('group-error', err.message || 'Üye eklenemedi.'); }
        return;
      }
      case 'call-audio': case 'call-video': {
        if (!state.activeRoom || !callManager) return;
        const mode = action === 'call-video' ? 'video' : 'audio';
        if (!state.activeRoom.is_direct) {
          return startGroupConferenceCall(mode);
        }
        const label = state.activeRoom.other_name || state.activeRoom.room_name;
        return callManager.startCall({
          myId: state.user.id,
          myName: state.user.display_name,
          peerName: label,
          roomId: state.activeRoom.room_id,
          mode,
          demoMode: state.demoMode,
        });
      }
      case 'group-call-mute': {
        const muted = groupCallManager?.toggleMute();
        document.getElementById('group-call-mute-btn')?.classList.toggle('active', Boolean(muted));
        return;
      }
      case 'group-call-cam': {
        const off = groupCallManager?.toggleCamera();
        document.getElementById('group-call-cam-btn')?.classList.toggle('active', Boolean(off));
        return;
      }
      case 'group-call-leave': {
        groupCallManager?.leave();
        return;
      }
      case 'reveal-spoiler': {
        ev.stopPropagation();
        const el = ev.target?.closest?.('.msg-spoiler');
        if (el) el.classList.toggle('revealed');
        return;
      }
      case 'msg-translate': {
        const msgId = state.actionMessageId;
        closeOverlay('message-action-overlay');
        const cached = state.activeMessagesCache.find((x) => x.id === msgId);
        const text = String(cached?.plaintext || '').trim();
        if (!text) { showAppToast('Bu mesajda çevrilecek metin bulunamadı.', true); return; }
        const from = detectSimpleLanguage(text);
        const to = from === 'tr' ? 'en' : 'tr';
        try {
          const res = state.demoMode
            ? { translated: `[${to.toUpperCase()}] ${text}` }
            : await apiFetch('/api/settings', { method: 'POST', body: { action: 'translate_text', text, from, to } });
          const row = document.querySelector(`.msg-row[data-message-id="${CSS.escape(String(msgId))}"] .bubble`);
          if (row && res?.translated) {
            row.querySelector('.msg-translated-box')?.remove();
            const box = document.createElement('div');
            box.className = 'msg-translated-box';
            box.textContent = `Çeviri (${to.toUpperCase()}): ${res.translated}`;
            row.appendChild(box);
          }
        } catch (err) { showAppToast(err.message || 'Çeviri yapılamadı.', true); }
        return;
      }
      case 'send-silent-from-attach': {
        closeOverlay('attach-menu-overlay');
        const inp = document.getElementById('msg-input');
        const raw = inp?.value.trim() || '';
        if (!raw) {
          showAppToast('Önce mesajınızı yazın, ardından Ekle → Sessiz Gönder seçin.');
          inp?.focus();
          return;
        }
        inp.value = buildSilentMessagePayload(raw);
        return sendMessage();
      }
      case 'record-video-note': {
        closeOverlay('attach-menu-overlay');
        if (!state.activeRoom) return;
        if (typeof navigator === 'undefined' || !navigator.mediaDevices?.getUserMedia || typeof MediaRecorder === 'undefined') {
          showAppToast('Bu tarayıcı video notu kaydını desteklemiyor.', true);
          return;
        }
        try {
          const stream = await navigator.mediaDevices.getUserMedia({ audio: true, video: { width: { ideal: 480 }, height: { ideal: 480 }, facingMode: 'user' } });
          const chunks = [];
          const rec = new MediaRecorder(stream);
          rec.ondataavailable = (e) => { if (e.data?.size) chunks.push(e.data); };
          rec.onstop = async () => {
            stream.getTracks().forEach((t) => t.stop());
            if (!chunks.length) return;
            const blob = new Blob(chunks, { type: rec.mimeType || 'video/webm' });
            const file = new File([blob], `video-note-${Date.now()}.webm`, { type: blob.type });
            await uploadAndSendAttachment(file, 'video');
          };
          rec.start();
          showAppToast(`Yuvarlak Video Notu kaydediliyor (5 sn otomatik gönderim, maks ${VIDEO_NOTE_MAX_SEC} sn)...`);
          setTimeout(() => { if (rec.state === 'recording') rec.stop(); }, 5000);
        } catch {
          showAppToast('Kamera veya mikrofon izni alınamadı.', true);
        }
        return;
      }
      case 'open-channels': {
        document.getElementById('channels-overlay')?.classList.remove('hidden');
        return loadBroadcastChannelsUi();
      }
      case 'channel-create': {
        const handle = sanitizeChannelHandle(document.getElementById('ch-create-handle')?.value || '');
        const title = (document.getElementById('ch-create-title')?.value || '').trim();
        if (!handle || title.length < 2) { showAppToast('Geçerli @kanal_adi (3+ karakter) ve başlık girin.', true); return; }
        if (state.demoMode) { showAppToast('Demo modunda kanal oluşturuldu ✓'); return; }
        try {
          await apiFetch('/api/rooms', { method: 'POST', body: { action: 'channel_create', handle, title } });
          document.getElementById('ch-create-handle').value = '';
          document.getElementById('ch-create-title').value = '';
          showAppToast(`@${handle} kanalı oluşturuldu ✓`);
          return loadBroadcastChannelsUi();
        } catch (err) { showAppToast(err.message, true); }
        return;
      }
      case 'channel-subscribe': {
        const [chId, subFlag] = String(arg || '').split('|');
        if (state.demoMode) { showAppToast('Abonelik güncellendi ✓'); return; }
        try {
          await apiFetch('/api/rooms', { method: 'POST', body: { action: 'channel_subscribe', channel_id: chId, subscribe: subFlag === '1' } });
          showAppToast(subFlag === '1' ? 'Kanala abone olundu ✓' : 'Abonelikten çıkıldı');
          return loadBroadcastChannelsUi();
        } catch (err) { showAppToast(err.message, true); }
        return;
      }
      case 'channel-open': {
        const [chId, isOwnerFlag, chTitle] = String(arg || '').split('|');
        state.activeChannelId = chId;
        state.activeChannelIsOwner = isOwnerFlag === '1';
        const box = document.getElementById('channel-posts-box');
        const titleEl = document.getElementById('channel-posts-title');
        const compEl = document.getElementById('channel-post-compose');
        if (titleEl) titleEl.textContent = chTitle || 'Kanal Yayınları';
        if (box) box.classList.remove('hidden');
        if (compEl) compEl.classList.toggle('hidden', !state.activeChannelIsOwner);
        return loadChannelPostsUi(chId);
      }
      case 'channel-publish-post': {
        const chId = state.activeChannelId;
        const inp = document.getElementById('ch-post-input');
        const content = inp?.value.trim() || '';
        if (!chId || !content) return;
        try {
          await apiFetch('/api/rooms', { method: 'POST', body: { action: 'channel_post', channel_id: chId, content } });
          inp.value = '';
          showAppToast('Duyuru abonelere yayınlandı ✓');
          return loadChannelPostsUi(chId);
        } catch (err) { showAppToast(err.message, true); }
        return;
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
        if (state.searchOpen) {
          document.getElementById('msg-search-input').focus();
        } else {
          document.getElementById('msg-search-input').value = '';
          updateInChatSearch('');
        }
        return;
      }
      case 'msg-search-prev': return jumpInChatSearch(-1);
      case 'msg-search-next': return jumpInChatSearch(1);
      case 'toggle-media-view-once': {
        state.mediaViewOnceNext = !state.mediaViewOnceNext;
        const btn = document.getElementById('media-view-once-btn');
        if (btn) {
          btn.classList.toggle('active', state.mediaViewOnceNext);
          btn.setAttribute('aria-pressed', String(state.mediaViewOnceNext));
        }
        showAppToast(state.mediaViewOnceNext ? 'Medya tek seferlik (1x) gönderilecek.' : 'Tek seferlik medya kapatıldı.');
        return;
      }
      case 'rotate-pending-media': {
        state.pendingMediaRotateDeg = ((state.pendingMediaRotateDeg || 0) + 90) % 360;
        const img = document.querySelector('#media-preview-stage img');
        if (img) img.style.transform = `rotate(${state.pendingMediaRotateDeg}deg)`;
        return;
      }
      case 'toggle-media-hd': {
        state.pendingMediaHd = !state.pendingMediaHd;
        const hdBtn = document.getElementById('media-hd-btn');
        if (hdBtn) {
          hdBtn.classList.toggle('active', state.pendingMediaHd);
          hdBtn.setAttribute('aria-pressed', String(state.pendingMediaHd));
          hdBtn.textContent = state.pendingMediaHd ? 'HD: Açık' : 'HD: Kapalı (Hızlı)';
        }
        return;
      }
      case 'ci-gallery-tab': {
        state.ciGalleryTab = arg || 'media';
        if (state.quickActionRoomId) openChatInfo(state.quickActionRoomId);
        return;
      }
      case 'accept-mention-ac': return acceptMentionAutocomplete(arg);
      case 'group-toggle-announcement': {
        const [roomId, nextFlag] = String(arg || '').split('|');
        try {
          await apiFetch('/api/rooms', { method: 'POST', body: { action: 'set_announcement_mode', room_id: roomId, only_admins: nextFlag === '1' } });
          showAppToast(nextFlag === '1' ? 'Duyuru modu açıldı (yalnızca yöneticiler).' : 'Duyuru modu kapatıldı.');
          loadGroupAdminPanel(roomId);
        } catch (err) { showAppToast(err.message, true); }
        return;
      }
      case 'group-rotate-invite': {
        try {
          const r = await apiFetch('/api/rooms', { method: 'POST', body: { action: 'rotate_invite_code', room_id: arg } });
          if (r?.invite_url) {
            await navigator.clipboard?.writeText?.(r.invite_url).catch(() => {});
            showAppToast('Grup davet linki oluşturuldu ve kopyalandı ✓');
          }
          loadGroupAdminPanel(arg);
        } catch (err) { showAppToast(err.message, true); }
        return;
      }
      case 'group-copy-invite': {
        await navigator.clipboard?.writeText?.(arg).catch(() => {});
        showAppToast('Grup davet linki kopyalandı ✓');
        return;
      }
      case 'group-set-role': {
        const [roomId, userId, role] = String(arg || '').split('|');
        try {
          await apiFetch('/api/rooms', { method: 'POST', body: { action: 'set_member_role', room_id: roomId, user_id: userId, role } });
          showAppToast(role === 'admin' ? 'Kullanıcı yönetici yapıldı ✓' : 'Yönetici yetkisi kaldırıldı');
          loadGroupAdminPanel(roomId);
        } catch (err) { showAppToast(err.message, true); }
        return;
      }
      case 'confirm-send-media': {
        let file = state.pendingMediaFile;
        const type = state.pendingMediaType || 'file';
        const rotateDeg = state.pendingMediaRotateDeg || 0;
        const hd = Boolean(state.pendingMediaHd);
        const caption = document.getElementById('media-caption-input')?.value.trim() || '';
        const viewOnce = Boolean(state.mediaViewOnceNext);
        clearPendingMediaPreview();
        if (!file) return;
        if (type === 'image') {
          const res = await compressImageFile(file, { rotateDeg, hd });
          file = res.file;
        }
        await uploadAndSendAttachment(file, type, null, { viewOnce, caption: viewOnce ? caption : null });
        if (caption && !viewOnce) {
          document.getElementById('msg-input').value = caption;
          await sendMessage();
        }
        return;
      }
      case 'cancel-send-media': return clearPendingMediaPreview();
      case 'pick-attachment':
        closeOverlay('attach-menu-overlay');
        document.getElementById('attachment-input').click();
        return;
      case 'open-attach-menu':
        document.getElementById('emoji-picker-popover')?.classList.add('hidden');
        document.getElementById('attach-menu-overlay')?.classList.remove('hidden');
        return;
      case 'open-poll-from-attach':
        closeOverlay('attach-menu-overlay');
        document.getElementById('poll-overlay')?.classList.remove('hidden');
        return;
      case 'open-share-contact':
        closeOverlay('attach-menu-overlay');
        document.getElementById('share-contact-overlay')?.classList.remove('hidden');
        return;
      case 'open-share-location':
        closeOverlay('attach-menu-overlay');
        document.getElementById('share-location-overlay')?.classList.remove('hidden');
        return;
      case 'toggle-view-once-from-attach':
        closeOverlay('attach-menu-overlay');
        state.viewOnceNext = !state.viewOnceNext;
        document.getElementById('view-once-btn')?.classList.toggle('active', state.viewOnceNext);
        document.getElementById('view-once-active-pill')?.classList.toggle('hidden', !state.viewOnceNext);
        showAppToast(state.viewOnceNext ? 'Sonraki mesaj tek seferlik gönderilecek.' : 'Tek seferlik mesaj kapatıldı.');
        return;
      case 'open-schedule-from-attach':
        closeOverlay('attach-menu-overlay');
        return openScheduleModal();
      case 'detect-gps-location':
        if (typeof navigator === 'undefined' || !navigator.geolocation) {
          showAppToast('Tarayıcı konum servisi desteklemiyor.', true);
          return;
        }
        navigator.geolocation.getCurrentPosition(
          (pos) => {
            document.getElementById('loc-lat').value = pos.coords.latitude.toFixed(6);
            document.getElementById('loc-lng').value = pos.coords.longitude.toFixed(6);
            if (!document.getElementById('loc-label').value.trim()) {
              document.getElementById('loc-label').value = 'Mevcut Konumum';
            }
            showAppToast('GPS konumu alındı.');
          },
          () => showAppToast('Konum izni alınamadı; koordinatları elle girebilirsin.', true),
          { enableHighAccuracy: true, timeout: 8000 }
        );
        return;
      case 'send-contact-card': {
        const name = document.getElementById('sc-name')?.value.trim() || '';
        const phone = normalizeTrPhone(document.getElementById('sc-phone')?.value.trim() || '');
        if (name.length < 2 || !phone) { showAppToast('Geçerli ad ve telefon numarası gir.', true); return; }
        closeOverlay('share-contact-overlay');
        document.getElementById('sc-name').value = '';
        document.getElementById('sc-phone').value = '';
        document.getElementById('msg-input').value = buildContactCardPayload(name, phone);
        return sendMessage();
      }
      case 'send-location-card': {
        const label = document.getElementById('loc-label')?.value.trim() || '';
        const lat = document.getElementById('loc-lat')?.value.trim() || '';
        const lng = document.getElementById('loc-lng')?.value.trim() || '';
        const durMin = Number(document.getElementById('loc-duration-select')?.value || 0);
        try {
          const payload = durMin > 0
            ? buildLiveLocationPayload({ label, lat, lng, durationMin: durMin })
            : buildLocationCardPayload(label, lat, lng);
          closeOverlay('share-location-overlay');
          document.getElementById('loc-label').value = '';
          const durEl = document.getElementById('loc-duration-select');
          if (durEl) durEl.value = '0';
          document.getElementById('msg-input').value = payload;
          return sendMessage();
        } catch (err) {
          showAppToast(err.message, true);
          return;
        }
      }
      case 'start-chat-from-card': {
        ev.stopPropagation();
        if (state.demoMode) { showAppToast('Kişi kartından sohbet canlı oturumda açılır.'); return; }
        const phone = normalizeTrPhone(arg);
        if (!phone) return;
        try {
          const r = await apiFetch('/api/rooms', { method: 'POST', body: { action: 'direct', phone } });
          await loadRooms();
          const found = state.rooms.find((x) => x.room_id === r.room?.room_id);
          if (found) openRoom(found);
        } catch (err) { showAppToast(err.message, true); }
        return;
      }
      case 'toggle-emoji-picker': {
        const pop = document.getElementById('emoji-picker-popover');
        if (!pop) return;
        if (pop.classList.contains('hidden') || state.emojiPickerMode !== 'composer') {
          openEmojiPicker({ mode: 'composer' });
        } else {
          closeEmojiPicker();
        }
        return;
      }
      case 'close-emoji-picker': return closeEmojiPicker();
      case 'set-skin-tone':
        state.skinTone = arg;
        vaultSet('emoji_skin_tone_v10', state.skinTone).catch(() => {});
        renderEmojiPicker();
        return;
      case 'emoji-cat':
        state.emojiCategory = arg || 'smileys';
        state.emojiSearchQuery = '';
        const esInp = document.getElementById('emoji-search-input');
        if (esInp) esInp.value = '';
        renderEmojiPicker();
        return;
      case 'pick-emoji':
      case 'insert-emoji': {
        if (state.emojiPickerMode === 'reaction' && state.emojiPickerTargetMsgId) {
          return toggleMessageReaction(state.emojiPickerTargetMsgId, arg);
        }
        recordRecentEmoji(arg);
        const inp = document.getElementById('msg-input');
        if (!inp) return;
        const start = inp.selectionStart ?? inp.value.length;
        const end = inp.selectionEnd ?? inp.value.length;
        inp.value = inp.value.slice(0, start) + arg + inp.value.slice(end);
        const pos = start + arg.length;
        inp.setSelectionRange?.(pos, pos);
        autoResizeComposer();
        inp.focus();
        return;
      }
      case 'accept-emoji-ac': return acceptEmojiAutocomplete(arg);
      case 'open-quick-react':
        ev.stopPropagation();
        return openQuickReactBar(arg);
      case 'open-reaction-picker':
        ev.stopPropagation();
        closeOverlay('message-action-overlay');
        closeOverlay('reaction-details-overlay');
        return openEmojiPicker({ mode: 'reaction', messageId: arg });
      case 'open-reaction-details': {
        ev.stopPropagation();
        const [msgId, emoji] = arg.split('|');
        return openReactionDetailsSheet(msgId, emoji);
      }
      case 'quick-reply-msg':
        ev.stopPropagation();
        state.actionMessageId = arg;
        return handleReplyAction();
      case 'open-poll': document.getElementById('poll-overlay').classList.remove('hidden'); return;
      case 'create-poll': {
        const q = document.getElementById('poll-question').value.trim();
        const opts = [1, 2, 3].map((i) => document.getElementById('poll-opt-' + i).value.trim()).filter(Boolean);
        if (!q || opts.length < 2) { showAppToast('Soru ve en az 2 seçenek girin.', true); return; }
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
        if (state.multiSelectMode) {
          if (state.selectedMessageIds.has(arg)) state.selectedMessageIds.delete(arg);
          else state.selectedMessageIds.add(arg);
          updateMultiSelectBar();
          return;
        }
        state.actionMessageId = arg;
        const mine = row.classList.contains('me');
        const quickEmojis = getQuickReactions();
        document.getElementById('ma-reactions').innerHTML = quickEmojis.map((e) =>
          `<button type="button" class="ma-emoji" data-action="react" data-arg="${escapeHtml(arg)}|${escapeHtml(e)}">${e}</button>`
        ).join('') + `<button type="button" class="qr-plus-btn" aria-label="Tüm emojilerden seç" title="Tüm emojiler (1.800+)" data-action="open-reaction-picker" data-arg="${escapeHtml(arg)}">+</button>`;
        document.getElementById('ma-edit-btn').classList.toggle('hidden', !mine);
        // Delete is ALWAYS visible: own messages offer "Herkes için sil" + "Benden sil"; incoming messages offer "Benden sil"
        document.getElementById('ma-delete-btn').classList.remove('hidden');
        document.getElementById('message-action-overlay').classList.remove('hidden');
        return;
      }
      case 'react': {
        const [msgId, emoji] = arg.split('|');
        closeOverlay('reaction-details-overlay');
        return toggleMessageReaction(msgId, emoji);
      }
      case 'msg-reply': return handleReplyAction();
      case 'cancel-reply': return cancelReply();
      case 'msg-copy': {
        const cached = state.activeMessagesCache.find((m) => m.id === state.actionMessageId);
        const row = document.querySelector(`[data-message-id="${state.actionMessageId}"]`);
        const txt = cached?.plaintext || row?.querySelector('.bubble-text')?.textContent || '';
        closeOverlay('message-action-overlay');
        if (txt) {
          const shielded = Boolean(state.activeRoom && isRoomShielded(state.activeRoom.room_id, state.wpPrefs));
          await navigator.clipboard?.writeText(txt).catch(() => {});
          if (shielded) {
            scheduleClipboardAutoWipe(txt);
            showAppToast('Mesaj kopyalandı (Kalkanlı oda: pano 30 sn sonra otomatik temizlenir).');
          } else {
            showAppToast('Mesaj kopyalandı.');
          }
        }
        return;
      }
      case 'msg-info':
        closeOverlay('message-action-overlay');
        if (state.actionMessageId) openMessageInfoSheet(state.actionMessageId);
        return;
      case 'msg-select-start':
        closeOverlay('message-action-overlay');
        enterMultiSelectMode(state.actionMessageId);
        return;
      case 'cancel-multi-select':
        exitMultiSelectMode();
        return;
      case 'multi-copy': {
        const ids = Array.from(state.selectedMessageIds);
        const lines = ids
          .map((id) => state.activeMessagesCache.find((m) => m.id === id))
          .filter(Boolean)
          .map((m) => `${m.sender}: ${m.plaintext || ''}`);
        if (lines.length) {
          await navigator.clipboard?.writeText(lines.join('\n')).catch(() => {});
          showAppToast(`${lines.length} mesaj kopyalandı.`);
        }
        exitMultiSelectMode();
        return;
      }
      case 'multi-star': {
        const ids = Array.from(state.selectedMessageIds);
        for (const id of ids) {
          if (state.starredIds.has(id)) state.starredIds.delete(id); else state.starredIds.add(id);
          if (!state.demoMode) await apiFetch('/api/messages', { method: 'POST', body: { action: 'star', message_id: id } }).catch(() => {});
        }
        await vaultSet('starred_ids', Array.from(state.starredIds)).catch(() => {});
        exitMultiSelectMode();
        await loadMessages(false);
        showAppToast('Seçili mesajların yıldız durumu güncellendi.');
        return;
      }
      case 'multi-forward': {
        const ids = Array.from(state.selectedMessageIds);
        if (!ids.length) return;
        state.forwardMessageId = ids;
        document.getElementById('forward-room-list').innerHTML = state.rooms.map((r) => `<label class="row-toggle"><span class="rt-title">${escapeHtml(getRoomDisplayName(r))}</span><input type="checkbox" class="forward-target" value="${escapeHtml(r.room_id)}"></label>`).join('');
        document.getElementById('forward-overlay').classList.remove('hidden');
        return;
      }
      case 'multi-delete': {
        const ids = Array.from(state.selectedMessageIds);
        if (!ids.length) return;
        openDeleteMessageModal(ids);
        return;
      }
      case 'msg-pin': {
        const row = document.querySelector(`[data-message-id="${state.actionMessageId}"]`);
        const cached = state.activeMessagesCache.find((m) => m.id === state.actionMessageId);
        if (row && state.activeRoom) {
          const preview = (cached?.plaintext || row.querySelector('.bubble-text')?.textContent || 'Ek').slice(0, 120);
          state.pinnedByRoom[state.activeRoom.room_id] = { id: state.actionMessageId, text: preview };
          await vaultSet('pinned_by_room', state.pinnedByRoom).catch(() => {});
          if (!state.demoMode) {
            await apiFetch('/api/rooms', { method: 'POST', body: { action: 'pin_message', room_id: state.activeRoom.room_id, message_id: state.actionMessageId, preview } }).catch(() => {});
          }
          renderPinnedBar();
          showAppToast('Mesaj sohbette sabitlendi.');
        }
        closeOverlay('message-action-overlay');
        return;
      }
      case 'jump-pinned': {
        const pin = state.activeRoom && state.pinnedByRoom[state.activeRoom.room_id];
        if (pin) scrollToMessageWithFlash(pin.id);
        return;
      }
      case 'unpin-msg':
        ev.stopPropagation();
        if (state.activeRoom) {
          delete state.pinnedByRoom[state.activeRoom.room_id];
          await vaultSet('pinned_by_room', state.pinnedByRoom).catch(() => {});
          if (!state.demoMode) {
            await apiFetch('/api/rooms', { method: 'POST', body: { action: 'unpin_message', room_id: state.activeRoom.room_id } }).catch(() => {});
          }
          renderPinnedBar();
          showAppToast('Sabitlenen mesaj kaldırıldı.');
        }
        return;
      case 'toggle-view-once':
        state.viewOnceNext = !state.viewOnceNext;
        document.getElementById('view-once-btn')?.classList.toggle('active', state.viewOnceNext);
        document.getElementById('view-once-active-pill')?.classList.toggle('hidden', !state.viewOnceNext);
        return;
      case 'reveal-view-once': {
        ev.stopPropagation();
        return openViewOnceViewer(arg);
      }
      case 'close-view-once-viewer':
        return closeViewOnceViewer();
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
        const nextStar = !state.starredIds.has(id);
        if (nextStar) state.starredIds.add(id); else state.starredIds.delete(id);
        await vaultSet('starred_ids', Array.from(state.starredIds)).catch(() => {});
        if (!state.demoMode) {
          await apiFetch('/api/messages', { method: 'POST', body: { action: 'star', message_id: id } }).catch(() => {});
        }
        await loadMessages(false);
        showAppToast(nextStar ? 'Mesaj yıldızlandı.' : 'Yıldız kaldırıldı.');
        return;
      }
      case 'msg-edit': {
        const row = document.querySelector(`[data-message-id="${state.actionMessageId}"]`);
        const cached = state.activeMessagesCache.find((m) => m.id === state.actionMessageId);
        state.editingMessageId = state.actionMessageId;
        document.getElementById('msg-input').value = cached?.plaintext || row?.querySelector('.bubble-text')?.textContent || '';
        document.getElementById('edit-indicator').classList.remove('hidden');
        closeOverlay('message-action-overlay'); return;
      }
      case 'cancel-edit': return cancelEdit();
      case 'msg-delete': {
        const id = state.actionMessageId;
        closeOverlay('message-action-overlay');
        openDeleteMessageModal([id]);
        return;
      }
      case 'confirm-delete-msg': {
        const mode = arg === 'for_everyone' ? 'for_everyone' : 'for_me';
        const ids = state.deleteModalMessageIds.slice();
        closeOverlay('msg-delete-overlay');
        if (!ids.length) return;
        if (state.demoMode) {
          const list = state.demoMessages[state.activeRoom.room_id] || [];
          if (mode === 'for_me') {
            state.demoMessages[state.activeRoom.room_id] = list.filter((m) => !ids.includes(m.id));
          } else {
            list.forEach((m) => { if (ids.includes(m.id)) m.deleted_at = new Date().toISOString(); });
          }
          state.renderedMsgSig = '';
          exitMultiSelectMode();
          await loadMessages(false);
          showAppToast(mode === 'for_everyone' ? 'Mesaj herkes için silindi.' : 'Mesaj benden silindi.');
          return;
        }
        if (ids.length === 1) {
          const body = mode === 'for_everyone'
            ? { action: 'delete', message_id: ids[0] }
            : { action: 'delete_for_me', message_id: ids[0] };
          await apiFetch('/api/messages', { method: 'POST', body });
        } else {
          await apiFetch('/api/messages', { method: 'POST', body: { action: 'bulk_delete', message_ids: ids, mode } });
        }
        state.renderedMsgSig = '';
        exitMultiSelectMode();
        await loadMessages(false);
        await loadRooms();
        showAppToast(mode === 'for_everyone' ? 'Seçilenler herkes için silindi.' : 'Seçilenler benden silindi.');
        return;
      }
      case 'load-older-messages':
        return loadOlderMessages();
      case 'msg-forward': {
        state.forwardMessageId = [state.actionMessageId]; closeOverlay('message-action-overlay');
        document.getElementById('forward-room-list').innerHTML = state.rooms.map((r) => `<label class="row-toggle"><span class="rt-title">${escapeHtml(getRoomDisplayName(r))}</span><input type="checkbox" class="forward-target" value="${escapeHtml(r.room_id)}"></label>`).join('');
        document.getElementById('forward-overlay').classList.remove('hidden'); return;
      }
      case 'confirm-forward': {
        const msgIds = Array.isArray(state.forwardMessageId) ? state.forwardMessageId : [state.forwardMessageId].filter(Boolean);
        const targets = Array.from(document.querySelectorAll('.forward-target:checked')).map((i) => i.value);
        for (const msgId of msgIds) {
          const cached = state.activeMessagesCache.find((m) => m.id === msgId);
          const row = document.querySelector(`[data-message-id="${msgId}"]`);
          const content = cached?.plaintext || row?.querySelector('.bubble-text')?.textContent || '';
          if (!content) continue;
          for (const roomId of targets) {
            const wire = await encryptOutgoingText(content, roomId);
            if (!state.demoMode) await apiFetch('/api/messages', { method: 'POST', body: { action: 'send', room_id: roomId, content: wire } });
          }
        }
        closeOverlay('forward-overlay');
        exitMultiSelectMode();
        if (targets.length) showAppToast(`${msgIds.length} mesaj ${targets.length} sohbete iletildi.`);
        return;
      }
      case 'open-lightbox': {
        ev.stopPropagation();
        if (!el.src) return;
        document.getElementById('lightbox-img').src = el.src;
        const dl = document.getElementById('lightbox-download'); dl.href = el.src; dl.download = el.dataset.name || 'media';
        document.getElementById('lightbox-overlay').classList.remove('hidden'); return;
      }
      case 'download-file': ev.preventDefault(); if (el.dataset.href) window.open(el.dataset.href, '_blank'); return;
      case 'scroll-msg': return scrollToMessageWithFlash(arg);
      case 'run-bb84':
        await refreshQuantumEntropyPool();
        state.qrsa.bb84Session = await simulateBB84Session({ numQubits: 128, evePresent: arg === 'eve', entropyBytes: state.qrsa.quantumEntropy });
        return openQuantumInspector();
      case 'copy-pem':
        await navigator.clipboard?.writeText(state.qrsa.identity.publicBundle.encPem); showAppToast('Açık anahtar (PEM) kopyalandı.'); return;
      case 'publish-pubkey':
        if (state.activeRoom && !state.demoMode) {
          await apiFetch('/api/messages', { method: 'POST', body: { action: 'send', room_id: state.activeRoom.room_id, content: encodeKeyExchangeWire(state.qrsa.identity.publicBundle) } });
          showAppToast('Açık anahtarın odaya yayınlandı.');
        }
        return;
      case 'switch-rsa': await initQuantumIdentity(Number(arg), true); return openSettingsDetail('quantum');
      case 'export-rsa': {
        if (!state.qrsa.identity || state.qrsa.identity.encKeyPair?.privateKey?.extractable === false) {
          showAppToast('Bu cihazdaki özel anahtar çıkarılamaz (non-extractable) koruma altında; güvenlik gereği dışa aktarılamaz.');
          return;
        }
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
      case 'cloud-vault-save': {
        const pass = document.getElementById('cloud-vault-pass')?.value || '';
        const statusEl = document.getElementById('cloud-vault-status');
        if (pass.length < 8) { showAppToast('Kurtarma parolası en az 8 karakter olmalıdır.', true); return; }
        if (!state.qrsa.identity || state.qrsa.identity.encKeyPair?.privateKey?.extractable === false) {
          showAppToast('Bu cihazdaki anahtar non-extractable koruma altında; yeni cihaz aktarımı için Ayarlar → Cihaz Aktarımı kullanın.');
          return;
        }
        try {
          if (statusEl) statusEl.textContent = 'Anahtarınız tarayıcıda şifreleniyor (310K PBKDF2)...';
          const backup = await exportIdentityBackup(state.qrsa.identity);
          const envelope = await encryptKeyBackupForCloud(backup, pass);
          if (!state.demoMode) {
            await apiFetch('/api/settings', { method: 'POST', body: { action: 'save_key_backup', envelope } });
          } else {
            await vaultSet('demo_cloud_key_backup', envelope);
          }
          if (statusEl) statusEl.textContent = 'Şifreli bulut anahtar yedeği kaydedildi ✓';
          showAppToast('Şifreli bulut anahtar yedeğiniz oluşturuldu ✓');
        } catch (err) {
          if (statusEl) statusEl.textContent = err.message;
          showAppToast(err.message, true);
        }
        return;
      }
      case 'cloud-vault-restore': {
        const pass = document.getElementById('cloud-vault-pass')?.value || '';
        const statusEl = document.getElementById('cloud-vault-status');
        if (pass.length < 8) { showAppToast('Kurtarma parolanızı girin (en az 8 karakter).', true); return; }
        try {
          if (statusEl) statusEl.textContent = 'Şifreli yedek indiriliyor ve çözülüyor...';
          const envelope = state.demoMode
            ? await vaultGet('demo_cloud_key_backup')
            : (await apiFetch('/api/settings?resource=key_backup'))?.backup?.encrypted_blob;
          if (!envelope) {
            if (statusEl) statusEl.textContent = 'Kayıtlı bulut anahtar yedeği bulunamadı.';
            showAppToast('Kayıtlı bulut anahtar yedeği bulunamadı.', true);
            return;
          }
          const decrypted = await decryptKeyBackupFromCloud(envelope, pass);
          state.qrsa.identity = await importIdentityBackup(decrypted);
          await vaultSet('rsa_identity_v6', decrypted);
          if (statusEl) statusEl.textContent = 'E2EE anahtarlarınız buluttan başarıyla geri yüklendi ✓';
          showAppToast('Anahtarlarınız geri yüklendi ✓');
        } catch (err) {
          if (statusEl) statusEl.textContent = err.message;
          showAppToast(err.message, true);
        }
        return;
      }
      case 'cloud-vault-delete': {
        const ok = await showConfirmDialog('Bulut anahtar yedeğini sil', 'Sunucudaki şifreli anahtar yedeğiniz kalıcı olarak silinecek. Devam edilsin mi?', 'Sil', true);
        if (!ok) return;
        try {
          if (!state.demoMode) {
            await apiFetch('/api/settings', { method: 'POST', body: { action: 'delete_key_backup' } });
          } else {
            await vaultSet('demo_cloud_key_backup', null);
          }
          const statusEl = document.getElementById('cloud-vault-status');
          if (statusEl) statusEl.textContent = 'Bulut anahtar yedeği silindi.';
          showAppToast('Bulut yedeği silindi.');
        } catch (err) {
          showAppToast(err.message, true);
        }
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
      case 'copy-invite': await navigator.clipboard?.writeText(window.location.href.split('?')[0]); showAppToast('Davet bağlantısı kopyalandı.'); return;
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
      case 'open-updates': {
        document.getElementById('update-available-banner')?.classList.add('hidden');
        if (!state.user) return openAuthUpdaterSheet();
        if (wpSettings) return wpSettings.openRoute('updates');
        return openSettingsDetail('updates');
      }
      case 'open-auth-updater': return openAuthUpdaterSheet();
      case 'close-auth-updater': return closeAuthUpdaterSheet();
      case 'auth-updater-backdrop': {
        if (ev.target && ev.target.id === 'auth-update-sheet') closeAuthUpdaterSheet();
        return;
      }
      case 'auth-check-updates': return runAuthUpdaterCheck();
      case 'auth-apply-ota': return runAuthApplyOta();
      case 'auth-install-apk': return runAuthInstallApk();
      case 'dismiss-update-banner':
        document.getElementById('update-available-banner')?.classList.add('hidden');
        return;
      case 'pause-voice': {
        const rec = state.mediaRecorder;
        if (!rec) return;
        const hintEl = document.getElementById('voice-rec-hint');
        if (rec.state === 'recording' && typeof rec.pause === 'function') {
          rec.pause();
          state.voiceRecPausedAt = Date.now();
          if (hintEl) hintEl.textContent = 'Duraklatıldı';
        } else if (rec.state === 'paused' && typeof rec.resume === 'function') {
          if (state.voiceRecPausedAt && state.voiceRecStartedAt) {
            state.voiceRecStartedAt += (Date.now() - state.voiceRecPausedAt);
          }
          state.voiceRecPausedAt = 0;
          rec.resume();
          if (hintEl) hintEl.textContent = 'Kaydediliyor...';
        }
        return;
      }
      case 'cancel-voice': {
        if (state.mediaRecorder?.state === 'recording' || state.mediaRecorder?.state === 'paused') {
          state.voiceRecCancelled = true;
          state.mediaRecorder.stop();
        }
        stopVoiceRecordUi();
        showAppToast('Sesli kayıt iptal edildi.');
        return;
      }
      case 'toggle-voice': {
        if (!state.activeRoom) { showAppToast('Önce bir sohbet seçin.'); return; }
        if (state.mediaRecorder?.state === 'recording' || state.mediaRecorder?.state === 'paused') {
          state.voiceRecCancelled = false;
          try { if (typeof state.mediaRecorder.requestData === 'function') state.mediaRecorder.requestData(); } catch { /* noop */ }
          state.mediaRecorder.stop();
          return;
        }
        if (typeof navigator === 'undefined' || !navigator.mediaDevices?.getUserMedia || typeof MediaRecorder === 'undefined') {
          showAppToast('Bu tarayıcı sesli mesaj kaydını desteklemiyor.', true);
          return;
        }
        try {
          const stream = await navigator.mediaDevices.getUserMedia({
            audio: { echoCancellation: true, noiseSuppression: true, autoGainControl: true },
          });
          const chunks = [];
          const chosenMime = pickSupportedAudioMimeType();
          const recOpts = chosenMime
            ? { mimeType: chosenMime, audioBitsPerSecond: 32000 }
            : { audioBitsPerSecond: 32000 };
          let rec;
          try {
            rec = new MediaRecorder(stream, recOpts);
          } catch {
            rec = new MediaRecorder(stream);
          }
          state.voiceRecCancelled = false;
          state.voiceRecStartedAt = Date.now();
          document.getElementById('composer-form')?.classList.add('hidden');
          document.getElementById('voice-record-bar')?.classList.remove('hidden');
          const timerEl = document.getElementById('voice-rec-timer');
          if (timerEl) timerEl.textContent = '00:00';
          state.voiceRecTimerInterval = setInterval(() => {
            const sec = Math.floor((Date.now() - state.voiceRecStartedAt) / 1000);
            if (timerEl) timerEl.textContent = `${String(Math.floor(sec / 60)).padStart(2, '0')}:${String(sec % 60).padStart(2, '0')}`;
          }, 250);

          rec.addEventListener('dataavailable', (e) => {
            if (e.data && e.data.size > 0) chunks.push(e.data);
          });
          rec.addEventListener('stop', async () => {
            const elapsedSec = Math.max(1, Math.round((Date.now() - (state.voiceRecStartedAt || Date.now())) / 1000));
            stream.getTracks().forEach((tr) => tr.stop());
            stopVoiceRecordUi();
            state.mediaRecorder = null;
            if (state.voiceRecCancelled) return;

            const finalMime = (rec.mimeType || chosenMime || 'audio/webm').split(';')[0] || 'audio/webm';
            const ext = finalMime.includes('mp4') ? 'm4a' : (finalMime.includes('ogg') ? 'ogg' : 'webm');
            const blob = new Blob(chunks, { type: finalMime });
            if (blob.size < 200) {
              showAppToast('Ses kaydı çok kısa, lütfen en az 1 saniye konuşun.', true);
              return;
            }
            const voiceFile = new File([blob], `ses-${Date.now()}.${ext}`, { type: finalMime });
            if (state.demoMode) {
              const dataUrl = await new Promise((resolve) => {
                const fr = new FileReader();
                fr.addEventListener('load', () => resolve(String(fr.result || '')));
                fr.addEventListener('error', () => resolve(''));
                fr.readAsDataURL(blob);
              });
              const payload = JSON.stringify({
                __qrsa_type: 'voice_inline',
                mime: finalMime,
                duration: elapsedSec,
                dataUrl,
              });
              const wire = await encryptOutgoingText(payload, state.activeRoom.room_id, null);
              const msg = {
                id: 'demo-v-' + Date.now(),
                room_id: state.activeRoom.room_id,
                sender: state.user?.display_name || 'Siz',
                sender_id: state.user?.id || 'demo-me',
                content: wire,
                created_at: new Date().toISOString(),
              };
              state.demoMessages[state.activeRoom.room_id] = state.demoMessages[state.activeRoom.room_id] || [];
              state.demoMessages[state.activeRoom.room_id].push(msg);
              await renderMessage(msg);
              return;
            }

            // Primary path: Encrypted Storage upload -> automatic inline E2EE fallback if storage rejects!
            try {
              const sentOk = await uploadAndSendAttachment(voiceFile, 'audio', null, { throwOnError: true });
              if (sentOk) return;
            } catch {
              if (blob.size <= 220 * 1024) {
                try {
                  const dataUrl = await new Promise((resolve, reject) => {
                    const fr = new FileReader();
                    fr.addEventListener('load', () => resolve(String(fr.result || '')));
                    fr.addEventListener('error', () => reject(new Error('Ses verisi okunamadı')));
                    fr.readAsDataURL(blob);
                  });
                  const inlinePayload = JSON.stringify({
                    __qrsa_type: 'voice_inline',
                    mime: finalMime,
                    duration: elapsedSec,
                    dataUrl,
                  });
                  const wire = await encryptOutgoingText(inlinePayload, state.activeRoom.room_id, null);
                  const res = await apiFetch('/api/messages', {
                    method: 'POST',
                    body: { action: 'send', room_id: state.activeRoom.room_id, content: wire },
                  });
                  if (res?.message) await renderMessage(res.message);
                  return;
                } catch (fbErr) {
                  showAppToast('Sesli mesaj gönderilemedi: ' + (fbErr?.message || 'Bağlantı hatası'), true);
                  return;
                }
              }
              showAppToast('Sesli mesaj yüklenemedi. Lütfen tekrar deneyin.', true);
            }
          });
          // 250ms timeslice guarantees chunks flush reliably on Android WebView, Chrome & iOS Safari
          rec.start(250);
          state.mediaRecorder = rec;
          document.getElementById('mic-btn')?.classList.add('recording');
        } catch (err) {
          stopVoiceRecordUi();
          showAppToast('Mikrofon izni alınamadı: ' + (err?.name === 'NotAllowedError' ? 'Lütfen mikrofon izni verin.' : (err?.message || 'Cihaz hatası')), true);
        }
        return;
      }
      default: break;
    }
  });
}

if (typeof window !== 'undefined') {
  const syncOnline = () => {
    document.getElementById('offline-bar')?.classList.toggle('hidden', navigator.onLine);
    if (navigator.onLine) flushPendingOutboxNow().catch(() => {});
  };
  window.addEventListener('online', syncOnline);
  window.addEventListener('offline', syncOnline);
  const syncViewportHeight = () => {
    const vv = window.visualViewport;
    const h = vv ? vv.height : window.innerHeight;
    if (h > 100) {
      document.documentElement.style.setProperty('--app-height', `${Math.round(h)}px`);
    }
    if (window.scrollY !== 0 || window.scrollX !== 0) {
      window.scrollTo(0, 0);
    }
  };
  syncViewportHeight();
  window.visualViewport?.addEventListener('resize', syncViewportHeight);
  window.visualViewport?.addEventListener('scroll', syncViewportHeight);
  window.addEventListener('orientationchange', () => setTimeout(syncViewportHeight, 120));
  window.addEventListener('resize', () => {
    syncViewportHeight();
    if (state.activeRoom && !isMobile()) {
      document.getElementById('sidebar')?.classList.remove('mobile-hidden');
      document.getElementById('chat-pane')?.classList.remove('mobile-hidden');
    }
  });
  const handleExternalNotificationAction = async (msg) => {
    if (!msg || !state.user) return;
    const roomId = msg.data?.roomId;
    if (msg.action === 'mark-read' && roomId) {
      state.localReadAt[roomId] = Date.now() + 2000;
      const rObj = state.rooms.find((x) => x.room_id === roomId);
      if (rObj) { rObj.unread_count = 0; rObj.marked_unread = false; }
      if (!state.demoMode) apiFetch(`/api/messages?room_id=${encodeURIComponent(roomId)}&limit=1`).catch(() => {});
      updateUnreadTabIndicators();
      renderRoomList();
      return;
    }
    if (msg.action === 'reject-call') {
      callManager?.hangup(state.user?.id, state.user?.display_name, true);
      return;
    }
    if (msg.action === 'answer-call') {
      document.getElementById('incoming-call-banner')?.classList.add('hidden');
      document.getElementById('call-overlay')?.classList.remove('hidden');
      if (callManager?.state === CALL_STATES.RINGING) {
        callManager.acceptIncoming({ myId: state.user.id, myName: state.user.display_name }).catch(() => {});
      }
      return;
    }
    if (msg.action === 'quick-reply' && roomId && msg.data?.text) {
      const replyText = String(msg.data.text).trim();
      if (replyText && !state.demoMode) {
        try {
          const wire = await encryptOutgoingText(replyText, roomId, null);
          await apiFetch('/api/messages', { method: 'POST', body: { action: 'send', room_id: roomId, content: wire } });
          state.localReadAt[roomId] = Date.now() + 2000;
          loadRooms().catch(() => {});
        } catch { /* ignore */ }
      }
      return;
    }
    if (roomId) {
      const target = state.rooms.find((x) => x.room_id === roomId);
      if (target) openRoom(target);
      else loadRooms().then(() => {
        const m = state.rooms.find((x) => x.room_id === roomId);
        if (m) openRoom(m);
      }).catch(() => {});
    }
  };

  window.addEventListener('quantro-native-action', (ev) => {
    const d = ev?.detail;
    if (d) handleExternalNotificationAction({ action: d.action, data: d }).catch(() => {});
  });

  // Android BackgroundService on-device E2EE decryption bridge: makes outside-app notifications show the EXACT readable message!
  window.__quantroDecryptForNativePush = async (reqId, roomId, title, rawContent, senderId, attType) => {
    try {
      const hidePreview = state.wpPrefs?.notification_show_preview === false;
      let body = 'Yeni mesaj';
      if (hidePreview) {
        body = 'Yeni şifreli mesaj';
      } else {
        const fakeRoom = {
          room_id: roomId,
          last_message: rawContent || '',
          last_sender_id: senderId || '',
          last_attachment_type: attType || null,
          last_at: String(Date.now()),
        };
        body = await resolveReadableRoomPreview(fakeRoom);
      }
      if (window.QuantroAndroid && typeof window.QuantroAndroid.onDecryptedNotification === 'function') {
        window.QuantroAndroid.onDecryptedNotification(String(reqId || ''), String(title || 'Quantro'), String(body || 'Yeni mesaj'), String(roomId || ''));
      }
    } catch {
      if (window.QuantroAndroid && typeof window.QuantroAndroid.onDecryptedNotification === 'function') {
        window.QuantroAndroid.onDecryptedNotification(String(reqId || ''), String(title || 'Quantro'), '', String(roomId || ''));
      }
    }
  };

  if ('serviceWorker' in navigator) {
    window.addEventListener('load', () => {
      navigator.serviceWorker.register('/sw.js', { type: 'module' })
        .catch(() => navigator.serviceWorker.register('/sw.js'))
        .catch(() => {});
    });
    navigator.serviceWorker.addEventListener('message', (ev) => {
      const msg = ev.data;
      if (!msg || msg.type !== 'NOTIFICATION_ACTION') return;
      handleExternalNotificationAction(msg).catch(() => {});
    });
  }
  const boot = () => {
    try {
      const savedTheme = localStorage.getItem('quantro_theme');
      if (savedTheme) applyThemeMode(savedTheme);
    } catch { /* ignore */ }
    window.matchMedia?.('(prefers-color-scheme: light)')?.addEventListener?.('change', () => {
      if ((state.user?.theme || localStorage.getItem('quantro_theme')) === 'system') {
        if (state.user) applyUserPreferences();
        else applyThemeMode('system');
      }
    });
    let lastTelemetryAt = 0;
    const reportClientTelemetry = (kind, rawMsg) => {
      try {
        recordObservabilityError(kind);
        const msg = String(rawMsg || 'Unexpected error').slice(0, 220);
        console.warn('[Quantro Telemetry]', JSON.stringify({ ts: new Date().toISOString(), type: kind, msg }));
        const now = Date.now();
        if (state.user && !state.demoMode && now - lastTelemetryAt > 15_000) {
          lastTelemetryAt = now;
          apiFetch('/api/settings', { method: 'POST', body: { action: 'client_telemetry', kind, message: msg, route: state.activeRoom ? '/chat' : '/home' } }).catch(() => {});
        }
      } catch { /* ignore */ }
    };
    window.addEventListener('error', (ev) => reportClientTelemetry('client_error', ev?.message));
    window.addEventListener('unhandledrejection', (ev) => reportClientTelemetry('unhandled_rejection', ev?.reason?.message || ev?.reason));
    window.addEventListener('keydown', (e) => {
      if (state.activeRoom && isRoomShielded(state.activeRoom.room_id, state.wpPrefs) && isScreenshotShortcut(e)) {
        e.preventDefault();
        triggerShieldCurtain('Ekran görüntüsü kısayolu algılandı — kalkanlı gizli oda içeriği anında koruma altına alındı.');
        showAppToast('Kalkanlı gizli odada ekran görüntüsü koruması tetiklendi.', true);
        return;
      }
      if ((e.ctrlKey || e.metaKey) && e.shiftKey && e.key.toLowerCase() === 'f') {
        if (!state.user) return;
        e.preventDefault();
        openGlobalSearchModal();
        return;
      }
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        const search = document.getElementById('sidebar-search-input');
        if (!search || !state.user) return;
        e.preventDefault();
        if (isMobile()) {
          document.getElementById('sidebar')?.classList.remove('mobile-hidden');
          document.getElementById('chat-pane')?.classList.add('mobile-hidden');
        }
        search.focus();
        search.select();
      }
    });
    window.addEventListener('blur', () => {
      triggerShieldCurtain('Pencere odağını kaybetti — gizli sohbet içeriği koruma perdesiyle gizlendi.');
    });
    document.addEventListener('visibilitychange', () => {
      if (document.visibilityState === 'hidden') {
        triggerShieldCurtain('Uygulama arka plana alındı — kalkanlı gizli oda içeriği korundu.');
      }
    });
    setupEventDelegation();
    attachUniversalModalFocusTraps();
    const pendingGuestInvite = new URLSearchParams(window.location.search).get('invite');
    if (pendingGuestInvite && pendingGuestInvite.startsWith('QINV1.')) {
      document.getElementById('guest-invite-banner')?.classList.remove('hidden');
    }
    tryAutoRestoreSession();
    let lastUpdatePollAt = 0;
    const setSettingsUpdateDot = (hasUpdate, manifest = null) => {
      if (manifest) authUpdateManifest = manifest;
      const desktopDot = document.getElementById('settings-update-dot');
      const mobileDot = document.getElementById('bn-settings-update-dot');
      const authDot = document.getElementById('auth-update-dot');
      const authBtn = document.getElementById('auth-update-btn');
      const settingsBtn = document.getElementById('btn-open-settings');
      desktopDot?.classList.toggle('hidden', !hasUpdate);
      mobileDot?.classList.toggle('hidden', !hasUpdate);
      authDot?.classList.toggle('hidden', !hasUpdate);
      if (settingsBtn) {
        const verLabel = manifest?.latest_version ? ` (v${manifest.latest_version} güncellemesi hazır)` : ' (Yeni güncelleme hazır)';
        settingsBtn.title = hasUpdate ? `Ayarlar${verLabel}` : 'Ayarlar';
      }
      if (authBtn) {
        const verLabel = manifest?.latest_version ? `v${manifest.latest_version} güncellemesi hazır` : 'Uygulama güncellemelerini denetle';
        authBtn.title = hasUpdate ? verLabel : 'Uygulama güncellemelerini denetle';
      }
      // Keep top intrusive banner hidden; notify cleanly via blue dot on Settings & Login header.
      document.getElementById('update-available-banner')?.classList.add('hidden');
      window.dispatchEvent(new CustomEvent('quantro-update-status', {
        detail: { hasUpdate: Boolean(hasUpdate), manifest },
      }));
    };

    const runRealtimeUpdateCheck = async ({ seedBaseline = false } = {}) => {
      try {
        if (state.wpPrefs?.auto_check_updates === false) return;
        lastUpdatePollAt = Date.now();
        const [res, sw] = await Promise.all([
          checkForAppUpdates({ channel: state.wpPrefs?.update_channel || 'stable', seedBaseline }).catch(() => null),
          checkPwaServiceWorkerUpdate().catch(() => ({ hasWaiting: false })),
        ]);
        const hasNew = Boolean(res?.ota_update_available || res?.update_available || sw?.hasWaiting);
        setSettingsUpdateDot(hasNew, res);
      } catch { /* silent background check */ }
    };

    window.addEventListener('quantro-update-cleared', () => {
      setSettingsUpdateDot(false, null);
    });

    setTimeout(() => runRealtimeUpdateCheck({ seedBaseline: true }), 2500);
    setInterval(() => {
      if (document.visibilityState === 'visible') {
        runRealtimeUpdateCheck({ seedBaseline: false });
      }
    }, 180_000);
    document.addEventListener('visibilitychange', () => {
      if (document.visibilityState === 'visible' && Date.now() - lastUpdatePollAt > 30_000) {
        runRealtimeUpdateCheck({ seedBaseline: false });
      }
    });
    if ('serviceWorker' in navigator) {
      navigator.serviceWorker.getRegistration().then((reg) => {
        if (!reg) return;
        reg.addEventListener('updatefound', () => {
          const sw = reg.installing;
          if (!sw) return;
          sw.addEventListener('statechange', () => {
            if (sw.state === 'installed' && navigator.serviceWorker.controller) {
              setSettingsUpdateDot(true, null);
            }
          });
        });
      }).catch(() => {});
    }
  };
  if (document.readyState === 'loading') window.addEventListener('DOMContentLoaded', boot);
  else boot();
}
