import { LANGUAGES } from './i18n.js';
import {
  createDeviceTransferOffer,
  decryptDeviceTransferBundle,
  encryptDeviceTransferBundle,
} from './quantum-rsa.js';
import {
  APP_ICONS,
  CALL_RINGTONES,
  CHAT_THEMES,
  NOTIFICATION_TONES,
  applyDynamicAppIcon,
  buildAppIconSvg,
  computePrivacyScore,
  decryptBackupBundle,
  detectDeviceInfo,
  encryptBackupBundle,
  estimateStorageUsage,
  generateOfflineQrSvg,
  generatePairingCode,
  hashPinPBKDF2,
  playSynthTone,
  registerWebAuthnPasskey,
} from './wp-extras.js';
import {
  APP_VERSION,
  applyOtaInAppUpdate,
  applyWaitingPwaUpdate,
  checkForAppUpdates,
  checkPwaServiceWorkerUpdate,
  downloadAndVerifyApk,
  formatBytes as fmtUpdateBytes,
  getInstalledVersionInfo,
  isAndroidNativeBridge,
} from './app-updater.js';
import {
  QUANTRO_PLANS,
  buildKvkkComplianceReportJson,
  getPlanEntitlements,
} from './billing-admin.js';
import { getSlaSnapshot } from './observability.js';
import { mergeQuickTemplates, normalizeTemplateCommand } from './pro-features.js';

/**
 * Quantro Messenger v7.0 — Complete WhatsApp Settings & Sub-Branches Engine
 * - Matches every single WhatsApp Settings category and sub-branch.
 * - ZERO inline event handlers (100% strict CSP script-src 'self' compliant).
 * - ZERO external CDNs, ZERO DB credentials in frontend.
 */

function esc(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function fmtBytes(b) {
  if (!b || b < 1024) return `${b || 0} B`;
  if (b < 1024 * 1024) return `${(b / 1024).toFixed(1)} KB`;
  return `${(b / (1024 * 1024)).toFixed(2)} MB`;
}

function fmtDate(iso) {
  if (!iso) return '—';
  try {
    return new Date(iso).toLocaleString('tr-TR', { dateStyle: 'short', timeStyle: 'short' });
  } catch { return String(iso); }
}

const ICONS = {
  subscriptions: '<svg class="icon" viewBox="0 0 24 24"><path d="M21 12a9 9 0 0 0-9-9 9.75 9.75 0 0 0-6.74 2.74L3 8"/><path d="M3 3v5h5"/><path d="M3 12a9 9 0 0 0 9 9 9.75 9.75 0 0 0 6.74-2.74L21 16"/><path d="M16 16h5v5"/><path d="M12 7v10M14.5 9.5c0-1-1.1-1.7-2.5-1.7s-2.5.7-2.5 1.7c0 2.5 5 1.5 5 4 0 1-1.1 1.8-2.5 1.8s-2.5-.8-2.5-1.8"/></svg>',
  devices: '<svg class="icon" viewBox="0 0 24 24"><rect x="2" y="4" width="14" height="10" rx="2"/><path d="M6 18h6"/><rect x="16" y="10" width="6" height="10" rx="1.5"/></svg>',
  account: '<svg class="icon" viewBox="0 0 24 24"><circle cx="7.5" cy="15.5" r="4.5"/><path d="m21 2-9.6 9.6"/><path d="m15.5 7.5 3 3L22 7l-3-3"/></svg>',
  privacy: '<svg class="icon" viewBox="0 0 24 24"><rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/></svg>',
  lists: '<svg class="icon" viewBox="0 0 24 24"><rect x="3" y="4" width="14" height="14" rx="2"/><path d="M7 20h12a2 2 0 0 0 2-2V8"/><circle cx="10" cy="10" r="2"/><path d="M6.5 15c.6-1.5 2-2.2 3.5-2.2s2.9.7 3.5 2.2"/></svg>',
  chats: '<svg class="icon" viewBox="0 0 24 24"><path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/><path d="M8 9h8M8 13h5"/></svg>',
  appearance: '<svg class="icon" viewBox="0 0 24 24"><circle cx="13.5" cy="6.5" r=".8"/><circle cx="17.5" cy="10.5" r=".8"/><circle cx="8.5" cy="7.5" r=".8"/><circle cx="6.5" cy="12.5" r=".8"/><path d="M12 2C6.5 2 2 6.5 2 12s4.5 10 10 10c.9 0 1.6-.7 1.6-1.6 0-.4-.2-.8-.4-1.1-.3-.3-.4-.7-.4-1.1 0-.9.7-1.6 1.6-1.6H16c3.3 0 6-2.7 6-6 0-5-4.5-8.6-10-8.6z"/></svg>',
  notifications: '<svg class="icon" viewBox="0 0 24 24"><path d="M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9"/><path d="M13.73 21a2 2 0 0 1-3.46 0"/></svg>',
  storage: '<svg class="icon" viewBox="0 0 24 24"><path d="M21 12a9 9 0 1 1-6.22-8.56"/></svg>',
  accessibility: '<svg class="icon" viewBox="0 0 24 24"><circle cx="12" cy="4.5" r="2"/><path d="m5 8 7 1.5L19 8"/><path d="M12 9.5v5l-3.5 6M12 14.5l3.5 6"/></svg>',
  language: '<svg class="icon" viewBox="0 0 24 24"><circle cx="12" cy="12" r="10"/><path d="M2 12h20"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/></svg>',
  help: '<svg class="icon" viewBox="0 0 24 24"><circle cx="12" cy="12" r="10"/><path d="M9.09 9a3 3 0 0 1 5.83 1c0 2-3 3-3 3"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>',
  invite: '<svg class="icon" viewBox="0 0 24 24"><path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M23 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/></svg>',
  quantum: '<svg class="icon" viewBox="0 0 24 24"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/></svg>',
  contacts: '<svg class="icon" viewBox="0 0 24 24"><path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/></svg>',
  qr: '<svg class="icon" viewBox="0 0 24 24"><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><path d="M14 14h3v3h-3zM18 18h3v3h-3zM18 14h3M14 20h3"/></svg>',
  plusCircle: '<svg class="icon" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M12 8v8M8 12h8"/></svg>',
  sun: '<svg class="icon" viewBox="0 0 24 24"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41"/></svg>',
  moon: '<svg class="icon" viewBox="0 0 24 24"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></svg>',
  monitor: '<svg class="icon" viewBox="0 0 24 24"><rect x="2" y="3" width="20" height="14" rx="2"/><path d="M8 21h8M12 17v4"/></svg>',
  updates: '<svg class="icon" viewBox="0 0 24 24"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>',
};

export const WP_SETTINGS_CATEGORIES = [
  { id: 'subscriptions', title: 'Pro, Teams & Kurumsal Yönetim', sub: 'Planlar, koltuk lisansı, KVKK denetim & Admin Console', keywords: 'pro teams sovereign kurumsal admin yonetim plan fatura koltuk kvkk audit', icon: 'subscriptions' },
  { id: 'devices', title: 'Bağlı cihazlar', sub: "Quantro'yu başka cihazlarda da kullanın", keywords: 'qr cihaz bagla oturum cikis web masaustu', icon: 'devices' },
  { id: 'account', title: 'Hesap', sub: 'Güvenlik bildirimleri, numara değiştirme', keywords: 'guvenlik bildirimi passkey gecis anahtari eposta iki adimli pin 2fa numara degistir hesap bilgisi talep et sil', icon: 'account' },
  { id: 'privacy', title: 'Gizlilik', sub: 'Engellenmiş hesaplar, süreli mesajlar', keywords: 'son gorulme cevrimici profil fotografi hakkimda durum okundu bilgisi sureli mesaj gruplar canli konum aramalar sessize al engellenmis uygulama kilidi sohbet kilidi gelismis ip koruma baglanti onizleme gizlilik kontrolu', icon: 'privacy' },
  { id: 'lists', title: 'Listeler', sub: 'Kişi ve grupları yönetin', keywords: 'filtre favori okunmamis grup ozel liste klasor', icon: 'lists' },
  { id: 'chats', title: 'Sohbetler', sub: 'Tema, duvar kağıtları, sohbet geçmişi', keywords: 'duvar kagidi enter gonder medya gorunurlugu yazi tipi sesli mesaj dokum arsiv yedek backup aktar gecmis disa aktar temizle sil', icon: 'chats' },
  { id: 'appearance', title: 'Görünüm', sub: 'Sohbet teması, uygulama simgesi, uygulama teması', keywords: 'tema koyu acik amoled sistem vurgu rengi balon uygulama simgesi ikon logo', icon: 'appearance' },
  { id: 'notifications', title: 'Bildirimler', sub: 'Mesaj, grup ve arama sesleri', keywords: 'ses ton zil sesi titresim konusma sesleri hatirlatici tepki push masaustu sifirla', icon: 'notifications' },
  { id: 'storage', title: 'Depolama ve veriler', sub: 'Ağ kullanımı, otomatik indirme', keywords: 'depolama onbellek kuyruk ag kullanimi daha az veri proxy kalite hd standart otomatik indirme mobil wifi dolasim', icon: 'storage' },
  { id: 'accessibility', title: 'Erişilebilirlik', sub: 'Kontrastı artır, animasyon', keywords: 'kontrast yuksek animasyon azalt buyuk yazi ekran okuyucu aria', icon: 'accessibility' },
  { id: 'language', title: 'Uygulama dili', sub: 'Türkçe (cihaz dili)', keywords: 'dil turkce english arapca almanca fransizca cihaz dili', icon: 'language' },
  { id: 'updates', title: 'Uygulama güncellemeleri', sub: 'Sürüm denetimi, OTA güncelleme ve sürüm notları', keywords: 'guncelleme update apk indir surum yeni surum changelog sha256 pwa ota', icon: 'updates' },
  { id: 'help', title: 'Yardım ve geri bildirim', sub: 'Yardım Merkezi, bize ulaşın, gizlilik ilkesi', keywords: 'yardim sss destek bize ulasin geri bildirim gizlilik ilkesi kosullar denetim gunlugu audit surum bilgi', icon: 'help' },
  { id: 'invite', title: 'Kişi davet et', sub: 'Arkadaşlarını Quantro\'ya davet et', keywords: 'davet paylas link qr rehber', icon: 'invite' },
  { id: 'quantum', title: 'Kuantum RSA Güvenlik', sub: 'RSA-4096, Double Ratchet PFS, BB84 QKD', keywords: 'rsa 4096 2048 kuantum bb84 anahtar yedek pem', icon: 'quantum' },
  { id: 'contacts', title: 'Rehber', sub: 'Kayıtlı kişileri ekle ve yönet', keywords: 'kisi rehber telefon kaydet sil', icon: 'contacts' },
];

// Sub-items searchable directly from the top Ayarlar 🔍 search bar
export const WP_SEARCH_INDEX = [
  { label: 'Profil & @Kullanıcı Adı Düzenle', parent: 'Profil', route: 'profile_edit', keywords: 'profil ad kullanici adi username hakkimda bio avatar fotograf' },
  { label: 'Profil QR Kodum', parent: 'Profil', route: 'profile_qr', keywords: 'qr kod paylas tara' },
  { label: 'Hesap Ekle / Değiştir', parent: 'Profil', route: 'account:add_account', keywords: 'coklu hesap ekle degistir' },
  { label: 'Quantro Pro, Teams & Kurumsal Yönetim', parent: 'Abonelikler', route: 'subscriptions', keywords: 'pro teams sovereign admin kurumsal koltuk abonelik kvkk' },
  { label: 'Sistem Sağlığı, ML-KEM-768 & SLA Metrikleri', parent: 'Yardım ve geri bildirim', route: 'help:sla', keywords: 'sla metrik gecikme ml-kem post kuantum websocket saglik performans' },
  { label: 'Cihaz Bağla (QR / Eşleştirme Kodu)', parent: 'Bağlı cihazlar', route: 'devices', keywords: 'cihaz bagla kod qr oturum' },
  { label: 'Bağlı Giriş Yöntemleri (Google ↔ Telefon)', parent: 'Hesap', route: 'account:linked_identities', keywords: 'google gmail telefon bagla birlestir tek hesap kimlik' },
  { label: 'Gmail Değiştir (Bağlı Google Hesabı)', parent: 'Hesap', route: 'account:change_gmail', keywords: 'gmail google degistir eposta hesap 1:1' },
  { label: 'Güvenlik Bildirimleri', parent: 'Hesap', route: 'account:security_notifications', keywords: 'guvenlik kodu degisimi safety number' },
  { label: 'Geçiş Anahtarları (Passkeys)', parent: 'Hesap', route: 'account:passkeys', keywords: 'passkey webauthn parmak izi yuz tanima' },
  { label: 'E-posta Adresi (Kurtarma)', parent: 'Hesap', route: 'account:email', keywords: 'eposta mail kurtarma' },
  { label: 'İki Adımlı Doğrulama (6 Haneli PIN)', parent: 'Hesap', route: 'account:two_step', keywords: '2fa pin dogrulama iki adimli' },
  { label: 'Numara Değiştir', parent: 'Hesap', route: 'account:change_number', keywords: 'telefon numara degistir tasi' },
  { label: 'Hesap Bilgilerini Talep Et (KVKK/GDPR)', parent: 'Hesap', route: 'account:export_info', keywords: 'rapor indir kvkk gdpr hesap bilgisi' },
  { label: 'Hesabımı Sil', parent: 'Hesap', route: 'account:delete_account', keywords: 'hesap sil kalici kapat' },
  { label: 'Son Görülme ve Çevrimiçi', parent: 'Gizlilik', route: 'privacy:last_seen', keywords: 'son gorulme cevrimici online' },
  { label: 'Profil Fotoğrafı Gizliliği', parent: 'Gizlilik', route: 'privacy:photo', keywords: 'profil foto gizlilik' },
  { label: 'Hakkımda & Durum Gizliliği', parent: 'Gizlilik', route: 'privacy:about_status', keywords: 'hakkimda durum hikaye gizlilik' },
  { label: 'Varsayılan Mesaj Süresi (Süreli Mesajlar)', parent: 'Gizlilik', route: 'privacy:default_timer', keywords: 'sureli kaybolan mesaj 24 saat 7 gun 90 gun' },
  { label: 'Gruplar & Bilinmeyen Aramalar', parent: 'Gizlilik', route: 'privacy:groups_calls', keywords: 'grup ekleme bilinmeyen arayan sessize al canli konum' },
  { label: 'Engellenmiş Kişiler', parent: 'Gizlilik', route: 'privacy:blocked', keywords: 'engelli engelle blok kaldir' },
  { label: 'Uygulama Kilidi (PIN Kilidi)', parent: 'Gizlilik', route: 'privacy:app_lock', keywords: 'uygulama kilidi pin kilit ekrani' },
  { label: 'Sohbet Kilidi (Gizli Kasa)', parent: 'Gizlilik', route: 'privacy:chat_lock', keywords: 'sohbet kilitle gizli sohbet' },
  { label: 'Gelişmiş Gizlilik (IP Koruma, Link Önizleme)', parent: 'Gizlilik', route: 'privacy:advanced', keywords: 'ip koru webrtc link onizleme spam' },
  { label: 'Gizlilik Kontrolü (Güvenlik Skoru)', parent: 'Gizlilik', route: 'privacy:checkup', keywords: 'gizlilik kontrolu skor denetim' },
  { label: 'Duvar Kağıdı ve Karartma', parent: 'Sohbetler', route: 'chats:wallpaper', keywords: 'duvar kagidi resim karartma arkaplan' },
  { label: 'Şifreli Sohbet Yedeği (.qbackup)', parent: 'Sohbetler', route: 'chats:backup', keywords: 'yedek backup disa aktar ice aktar' },
  { label: 'Sohbetleri Aktar', parent: 'Sohbetler', route: 'chats:transfer', keywords: 'aktar transfer cihaz' },
  { label: 'Sohbet Geçmişi (Dışa Aktar / Arşivle / Sil)', parent: 'Sohbetler', route: 'chats:history', keywords: 'gecmis arsivle temizle sil export' },
  { label: 'Uygulama Simgesi (6 İkon)', parent: 'Görünüm', route: 'appearance', keywords: 'ikon simge logo degistir' },
  { label: 'Uygulama Teması (AMOLED / Koyu / Açık)', parent: 'Görünüm', route: 'appearance', keywords: 'amoled koyu acik sistem tema' },
  { label: 'Mesaj, Grup ve Arama Sesleri', parent: 'Bildirimler', route: 'notifications', keywords: 'zil sesi bildirim tonu titresim' },
  { label: 'Depolamayı Yönet & Önbellek', parent: 'Depolama ve veriler', route: 'storage:manage', keywords: 'depolama mb kb onbellek temizle' },
  { label: 'Ağ Kullanımı İstatistikleri', parent: 'Depolama ve veriler', route: 'storage:network', keywords: 'ag kullanimi veri istatistik' },
  { label: 'Medya Otomatik İndirme & Kalite', parent: 'Depolama ve veriler', route: 'storage:autodownload', keywords: 'otomatik indirme mobil wifi hd kalite proxy' },
  { label: 'Kontrastı Artır & Animasyonlar', parent: 'Erişilebilirlik', route: 'accessibility', keywords: 'kontrast animasyon erisilebilirlik' },
  { label: 'Yardım Merkezi (SSS)', parent: 'Yardım ve geri bildirim', route: 'help:faq', keywords: 'sss yardim nasil calisir' },
  { label: 'Bize Ulaşın (Geri Bildirim)', parent: 'Yardım ve geri bildirim', route: 'help:contact', keywords: 'destek iletisim geri bildirim' },
  { label: 'Güvenlik Denetim Günlüğü (Audit Log)', parent: 'Yardım ve geri bildirim', route: 'help:audit', keywords: 'audit denetim kaydi log' },
  { label: 'Gizlilik İlkesi ve Koşullar', parent: 'Yardım ve geri bildirim', route: 'help:terms', keywords: 'gizlilik ilkesi kvkk kosullar' },
  { label: 'Güncellemeleri Denetle & APK İndir', parent: 'Uygulama güncellemeleri', route: 'updates', keywords: 'guncelleme ota apk indir surum kontrol sha256 pwa changelog' },
  { label: 'Sürüm Notları (Changelog)', parent: 'Uygulama güncellemeleri', route: 'updates', keywords: 'surum notlari yenilikler changelog v22' },
  { label: 'Hızlı Mesaj Şablonları (/komut)', parent: 'Sohbetler', route: 'chats:templates', keywords: 'sablon hizli yanit slash komut template' },
  { label: 'Odak Modu / Sessiz Saatler', parent: 'Bildirimler', route: 'notifications', keywords: 'odak modu sessiz saatler rahatsiz etme dnd quiet' },
];

export function createWhatsAppSettingsController(ctx) {
  let navStack = []; // stack of { route, title }
  let searchOpen = false;
  let searchQuery = '';
  let cachedBlocked = null;
  let cachedDevices = null;
  let cachedAudit = null;
  let activePairingCode = null;
  let activeListEditId = null;
  let activeTransferOffer = null;
  let lastTransferBundle = '';
  let cachedOrgData = null;
  let cachedUpdateState = null;
  let updateDownloadCtrl = null;
  let updateProgress = null;
  let swUpdateWaiting = false;
  let hasPendingUpdate = false;
  let advancedSettingsOpen = false;

  if (typeof window !== 'undefined') {
    window.addEventListener('quantro-update-status', (ev) => {
      const next = Boolean(ev?.detail?.hasUpdate);
      if (ev?.detail?.manifest) cachedUpdateState = ev.detail.manifest;
      if (next !== hasPendingUpdate) {
        hasPendingUpdate = next;
        if (!navStack.length) renderRootList();
      }
    });
  }

  function getPrefs() { return ctx.getPrefs(); }
  function getUser() { return ctx.getUser(); }

  function toast(msg, isError = false) {
    const el = document.getElementById('wp-settings-toast');
    if (!el) return;
    el.textContent = msg;
    el.className = `wp-toast ${isError ? 'err' : 'ok'}`;
    clearTimeout(el._t);
    el._t = setTimeout(() => { el.className = 'wp-toast hidden'; }, 3200);
  }

  async function askConfirm(opts) {
    if (typeof ctx.confirmDialog === 'function') return ctx.confirmDialog(opts);
    return false;
  }

  function langLabel() {
    const prefs = getPrefs();
    const code = getUser()?.app_language || 'tr';
    const found = LANGUAGES.find((l) => l.code === code) || LANGUAGES[0];
    return prefs.use_device_language ? `${found.label} (cihaz dili)` : found.label;
  }

  function renderProfileAvatarHtml(size = 56) {
    const u = getUser();
    const prefs = getPrefs();
    if (u?.avatar_data) {
      return `<img class="wp-avatar-img" src="${esc(u.avatar_data)}" alt="Profil" style="width:${size}px;height:${size}px;">`;
    }
    const svg = buildAppIconSvg(prefs.app_icon || 'classic');
    return `<div class="wp-avatar-svg" style="width:${size}px;height:${size}px;">${svg}</div>`;
  }

  function renderRootList() {
    const u = getUser() || {};
    const prefs = getPrefs();
    const menuEl = document.getElementById('settings-menu');
    if (!menuEl) return;

    const q = searchQuery.trim().toLowerCase();
    if (q) {
      const catHits = WP_SETTINGS_CATEGORIES.filter((c) =>
        `${c.title} ${c.sub} ${c.keywords}`.toLowerCase().includes(q),
      );
      const subHits = WP_SEARCH_INDEX.filter((s) =>
        `${s.label} ${s.parent} ${s.keywords}`.toLowerCase().includes(q),
      );
      if (!catHits.length && !subHits.length) {
        menuEl.innerHTML = `<div class="wp-empty-search">"${esc(searchQuery)}" için eşleşen ayar bulunamadı.</div>`;
        return;
      }
      menuEl.innerHTML = `
        ${catHits.map((c) => `
          <div class="wp-set-row" tabindex="0" role="button" data-wp-action="nav" data-arg="${c.id}">
            <div class="wp-set-ico">${ICONS[c.icon] || ''}</div>
            <div class="wp-set-body">
              <div class="wp-set-title">${esc(c.title)}</div>
              <div class="wp-set-sub">${esc(c.id === 'language' ? langLabel() : c.sub)}</div>
            </div>
          </div>`).join('')}
        ${subHits.length ? '<div class="wp-section-cap">Alt Özellikler</div>' : ''}
        ${subHits.map((s) => `
          <div class="wp-set-row compact" tabindex="0" role="button" data-wp-action="nav" data-arg="${s.route}">
            <div class="wp-set-body">
              <div class="wp-set-title">${esc(s.label)}</div>
              <div class="wp-set-sub">${esc(s.parent)}</div>
            </div>
            <span class="wp-chev">›</span>
          </div>`).join('')}`;
      return;
    }

    const planBadge = u.subscription_plan && u.subscription_plan !== 'free'
      ? `<span class="wp-plan-badge">${esc(u.subscription_plan.toUpperCase())}</span>` : '';
    const handle = u.username ? `@${esc(u.username)}` : esc(u.identifier || '');
    const curTheme = u.theme || 'dark';
    const themeSubMap = { dark: 'Koyu mod aktif', light: 'Açık mod aktif', system: 'Sistem teması', amoled: 'AMOLED siyah' };

    menuEl.innerHTML = `
      <div class="wp-profile-card">
        <div class="wp-profile-left">
          <div class="clickable-avatar" role="button" tabindex="0" title="Profil fotoğrafını tam ekran görüntüle" data-wp-action="view-my-avatar">${renderProfileAvatarHtml(58)}</div>
          <div class="wp-profile-meta" role="button" tabindex="0" data-wp-action="nav" data-arg="profile_edit">
            <div class="wp-profile-name">${esc(u.display_name || 'Quantro')} ${planBadge}</div>
            <div class="wp-profile-handle">${handle}</div>
            <div class="wp-profile-about">${esc(u.about || 'Müsait')}</div>
          </div>
        </div>
        <div class="wp-profile-actions">
          <button type="button" class="wp-icon-circle" aria-label="QR Kodum" title="Profil QR Kodum" data-wp-action="nav" data-arg="profile_qr">${ICONS.qr}</button>
          <button type="button" class="wp-icon-circle" aria-label="Hesap Ekle veya Değiştir" title="Hesap Ekle / Değiştir" data-wp-action="nav" data-arg="account:add_account">${ICONS.plusCircle}</button>
        </div>
      </div>
      <div class="theme-quick-bar" role="group" aria-label="Uygulama teması">
        <div class="theme-quick-label">
          <span class="theme-quick-title">Tema</span>
          <span class="theme-quick-sub">${themeSubMap[curTheme] || 'Koyu mod aktif'}</span>
        </div>
        <div class="theme-quick-seg">
          <button type="button" class="theme-quick-btn ${curTheme === 'dark' || curTheme === 'amoled' ? 'active' : ''}" data-wp-action="set-theme-quick" data-arg="dark" aria-pressed="${curTheme === 'dark' || curTheme === 'amoled'}">${ICONS.moon}<span>Koyu</span></button>
          <button type="button" class="theme-quick-btn ${curTheme === 'light' ? 'active' : ''}" data-wp-action="set-theme-quick" data-arg="light" aria-pressed="${curTheme === 'light'}">${ICONS.sun}<span>Açık</span></button>
          <button type="button" class="theme-quick-btn ${curTheme === 'system' ? 'active' : ''}" data-wp-action="set-theme-quick" data-arg="system" aria-pressed="${curTheme === 'system'}">${ICONS.monitor}<span>Sistem</span></button>
        </div>
      </div>
      ${(() => {
        const ADVANCED_IDS = new Set(['subscriptions', 'lists', 'quantum', 'accessibility', 'invite', 'contacts']);
        const coreCats = WP_SETTINGS_CATEGORIES.filter((c) => !ADVANCED_IDS.has(c.id));
        const advCats = WP_SETTINGS_CATEGORIES.filter((c) => ADVANCED_IDS.has(c.id));
        const showAdv = advancedSettingsOpen || Boolean(prefs.pro_workspace_mode);
        const renderCatRow = (c) => {
          const showUpdateBadge = c.id === 'updates' && hasPendingUpdate;
          const rowSub = c.id === 'language'
            ? langLabel()
            : (showUpdateBadge ? 'Yeni güncelleme hazır — dokunup güncelleyin' : c.sub);
          return `
          <div class="wp-set-row" tabindex="0" role="button" data-wp-action="nav" data-arg="${c.id}">
            <div class="wp-set-ico">${ICONS[c.icon] || ''}</div>
            <div class="wp-set-body">
              <div class="wp-set-title">${esc(c.title)}</div>
              <div class="wp-set-sub">${esc(rowSub)}</div>
            </div>
            ${showUpdateBadge ? '<span class="wp-update-badge-row"><span class="wp-update-pill-tag">Yeni</span><span class="wp-green-dot" aria-label="Yeni güncelleme var"></span></span>' : ''}
          </div>`;
        };
        return `
      <div class="wp-set-list">
        ${coreCats.map(renderCatRow).join('')}
      </div>
      <div class="wp-adv-toggle-wrap" style="padding:4px 12px 0;">
        <button type="button" class="wp-pill-btn" style="width:100%; justify-content:space-between; display:flex; align-items:center; padding:10px 14px;" data-wp-action="toggle-advanced-settings" aria-expanded="${showAdv}">
          <span>İş, Kurumsal ve Gelişmiş Araçlar (${advCats.length})</span>
          <span>${showAdv ? 'Gizle' : 'Göster'}</span>
        </button>
      </div>
      ${showAdv ? `
      <div style="padding:8px 14px 2px;">
        <label class="wp-toggle-row" style="padding:8px 2px;">
          <div class="wp-toggle-text">
            <div class="wp-t-title">Çalışma Alanı Çubuğu (İş / Aile / Kişisel)</div>
            <div class="wp-t-sub">Sohbet listesi üstünde alan filtrelerini açar (varsayılan sade görünüm için kapalıdır).</div>
          </div>
          <input type="checkbox" class="wp-switch" data-wp-change="toggle-pref" data-arg="pro_workspace_mode" ${prefs.pro_workspace_mode ? 'checked' : ''}>
        </label>
      </div>
      <div class="wp-set-list">
        ${advCats.map(renderCatRow).join('')}
      </div>` : ''}`;
      })()}
      <div class="wp-footer-brand">
        <strong>Quantro Messenger</strong>
        <span>Uçtan uca şifreli iletişim</span>
      </div>`;
  }

  function openRoot() {
    navStack = [];
    searchOpen = false;
    searchQuery = '';
    document.getElementById('wp-settings-search-bar')?.classList.add('hidden');
    const searchInput = document.getElementById('wp-settings-search-input');
    if (searchInput) searchInput.value = '';
    renderRootList();
    document.getElementById('settings-list-view').classList.remove('hidden');
    document.getElementById('settings-detail-view').classList.add('hidden');
    document.getElementById('settings-overlay').classList.remove('hidden');
  }

  function closeAll() {
    document.getElementById('settings-overlay')?.classList.add('hidden');
  }

  async function navigate(route, pushHistory = true) {
    if (pushHistory) {
      const top = navStack[navStack.length - 1];
      if (!top || top.route !== route) navStack.push({ route });
    }
    document.getElementById('settings-list-view').classList.add('hidden');
    document.getElementById('settings-detail-view').classList.remove('hidden');
    await renderRoute(route);
  }

  async function goBack() {
    navStack.pop();
    if (!navStack.length) {
      renderRootList();
      document.getElementById('settings-list-view').classList.remove('hidden');
      document.getElementById('settings-detail-view').classList.add('hidden');
    } else {
      await renderRoute(navStack[navStack.length - 1].route);
    }
  }

  function setDetailTitle(title) {
    const el = document.getElementById('settings-detail-title');
    if (el) el.textContent = title;
  }

  function toggleHtml(label, sub, prefKey, checked) {
    return `
      <label class="wp-toggle-row">
        <div class="wp-toggle-text">
          <div class="wp-t-title">${esc(label)}</div>
          ${sub ? `<div class="wp-t-sub">${esc(sub)}</div>` : ''}
        </div>
        <input type="checkbox" class="wp-switch" data-wp-change="toggle-pref" data-arg="${esc(prefKey)}" ${checked ? 'checked' : ''}>
      </label>`;
  }

  function radioGroupHtml(prefKey, currentVal, options) {
    return `<div class="wp-radio-group">${options.map((o) => `
      <label class="wp-radio-row ${String(currentVal) === String(o.val) ? 'active' : ''}">
        <input type="radio" name="rg-${esc(prefKey)}" value="${esc(o.val)}" data-wp-change="set-pref" data-arg="${esc(prefKey)}" ${String(currentVal) === String(o.val) ? 'checked' : ''}>
        <div>
          <div class="wp-t-title">${esc(o.label)}</div>
          ${o.sub ? `<div class="wp-t-sub">${esc(o.sub)}</div>` : ''}
        </div>
      </label>`).join('')}</div>`;
  }

  function subRowHtml(title, sub, route, badge = '') {
    return `
      <div class="wp-sub-row" tabindex="0" role="button" data-wp-action="nav" data-arg="${esc(route)}">
        <div class="wp-set-body">
          <div class="wp-set-title">${esc(title)}</div>
          ${sub ? `<div class="wp-set-sub">${esc(sub)}</div>` : ''}
        </div>
        ${badge ? `<span class="wp-badge">${esc(badge)}</span>` : ''}
        <span class="wp-chev">›</span>
      </div>`;
  }

  function scopeText(v) {
    if (v === 'everyone') return 'Herkes';
    if (v === 'contacts') return 'Kişilerim';
    if (v === 'nobody' || v === 'private') return 'Hiç kimse';
    if (v === 'same_as_last_seen') return 'Son görülme ile aynı';
    return v;
  }

  function timerText(sec) {
    const n = Number(sec || 0);
    if (n === 86400) return '24 saat';
    if (n === 604800) return '7 gün';
    if (n === 7776000) return '90 gün';
    return 'Kapalı';
  }

  // ---------------- Route Renderer (All 15 Categories + All Sub-Branches) ----------------
  async function renderRoute(route) {
    const box = document.getElementById('settings-detail-content');
    if (!box) return;
    const u = getUser() || {};
    const prefs = getPrefs();

    // ---- PROFIL DÜZENLEME ----
    if (route === 'profile_edit') {
      setDetailTitle('Profil');
      box.innerHTML = `
        <div class="wp-profile-hero">
          ${renderProfileAvatarHtml(88)}
          <div style="display:flex; gap:8px; margin-top:12px;">
            <label class="wp-pill-btn">
              Fotoğraf Seç
              <input type="file" id="wp-avatar-file" accept="image/png,image/jpeg,image/webp" class="visually-hidden" data-wp-change="pick-avatar">
            </label>
            ${u.avatar_data ? '<button type="button" class="wp-pill-btn danger" data-wp-action="clear-avatar">Kaldır</button>' : ''}
          </div>
        </div>
        <label class="field-label" for="wp-prof-name">Görünen Ad</label>
        <input type="text" id="wp-prof-name" maxlength="32" value="${esc(u.display_name || '')}">
        <label class="field-label" for="wp-prof-user">Kullanıcı Adı (@username)</label>
        <input type="text" id="wp-prof-user" maxlength="24" placeholder="farukk_3840" value="${esc(u.username || '')}">
        <p class="hint">Sadece küçük harf, rakam ve alt çizgi (3–24 karakter). İnsanlar seni @kullanıcıadı ile bulabilir.</p>
        <label class="field-label" for="wp-prof-about">Hakkımda</label>
        <input type="text" id="wp-prof-about" maxlength="140" value="${esc(u.about || 'Müsait — Quantum RSA aktif')}">
        <div class="wp-quick-chips">
          ${['Müsait', 'Meşgul', 'Sadece acil aramalar', 'Toplantıda', 'Quantum RSA aktif 🔒'].map((s) =>
            `<button type="button" class="wp-chip-sm" data-wp-action="fill-about" data-arg="${esc(s)}">${esc(s)}</button>`,
          ).join('')}
        </div>
        <label class="field-label">Telefon Numarası</label>
        <div class="wp-readonly-box">${esc(u.identifier || '')} <button type="button" class="wp-link-inline" data-wp-action="nav" data-arg="account:change_number">Değiştir</button></div>
        <button type="button" class="btn btn-primary" data-wp-action="save-profile-ext">Profili Kaydet</button>`;
      return;
    }

    // ---- PROFIL QR KODUM ----
    if (route === 'profile_qr') {
      setDetailTitle('QR Kodum');
      const link = `${window.location.origin}/?chat=${encodeURIComponent(u.username ? '@' + u.username : (u.identifier || ''))}`;
      const qrSvg = generateOfflineQrSvg(link, 220);
      box.innerHTML = `
        <div class="wp-qr-card">
          ${renderProfileAvatarHtml(52)}
          <div class="wp-qr-name">${esc(u.display_name || 'Quantro')}</div>
          <div class="wp-qr-sub">${u.username ? '@' + esc(u.username) : esc(u.identifier || '')}</div>
          <div class="wp-qr-frame">${qrSvg}</div>
          <p class="hint" style="text-align:center;">Bu QR kod tamamen çevrimdışı (tarayıcınızda) üretildi — harici sunucuya hiçbir veri gönderilmez.</p>
          <div style="display:flex; gap:8px; width:100%;">
            <button type="button" class="btn btn-primary" style="margin-top:0;" data-wp-action="copy-text" data-arg="${esc(link)}">Linki Kopyala</button>
            <button type="button" class="btn btn-secondary" style="margin-top:0;" data-wp-action="share-link" data-arg="${esc(link)}">Paylaş</button>
          </div>
        </div>`;
      return;
    }

    // ---- 1. ABONELİKLER & KURUMSAL YÖNETİM (ADMIN CONSOLE) ----
    if (route === 'subscriptions') {
      setDetailTitle('Pro, Teams & Kurumsal Yönetim');
      const curPlan = u.subscription_plan || 'free';
      const activePlanObj = getPlanEntitlements(curPlan);
      if (!ctx.isDemoMode() && !cachedOrgData) {
        try {
          cachedOrgData = await ctx.apiFetch('/api/settings', { method: 'POST', body: { action: 'get_billing_org' } });
        } catch {
          cachedOrgData = { organization: null, members: [], audits: [], payment_providers: { stripe: false, iyzico: false } };
        }
      } else if (ctx.isDemoMode() && !cachedOrgData) {
        cachedOrgData = {
          organization: {
            id: 'demo-org-1',
            name: 'Quantro Hukuk & Ar-Ge (Demo)',
            plan_tier: 'teams',
            seat_limit: 25,
            enforce_shield_mode: true,
            watermark_prefix: 'QUANTRO KURUMSAL',
            kvkk_retention_days: 365,
          },
          members: [
            { user_id: u.id, display_name: u.display_name || 'Siz', phone: '+905550000001', role: 'owner', status: 'active' },
            { user_id: 'demo-peer-ada', display_name: 'Ada Yılmaz', phone: '+905550000002', role: 'member', status: 'active' },
          ],
          audits: [
            { event_type: 'org_created', target_label: 'Quantro Hukuk & Ar-Ge (Demo)', created_at: new Date().toISOString() },
          ],
          payment_providers: { stripe: false, iyzico: false },
        };
      }
      const org = cachedOrgData?.organization || null;
      const members = cachedOrgData?.members || [];
      const audits = cachedOrgData?.audits || [];
      const transactions = cachedOrgData?.transactions || [];
      const providers = cachedOrgData?.payment_providers || {};
      const liveBillingReady = Boolean(providers.any_live || providers.iyzico || providers.paddle || providers.stripe);
      const activeProviderNames = [
        providers.iyzico ? 'iyzico' : null,
        providers.paddle ? 'Paddle' : null,
        providers.stripe ? 'Stripe' : null,
      ].filter(Boolean).join(' · ');

      box.innerHTML = `
        <div class="wp-info-banner">
          <strong>Aktif Plan: ${esc(activePlanObj.name)}</strong> (${activePlanObj.maxFileMb >= 1024 ? `${(activePlanObj.maxFileMb / 1024).toFixed(0)} GB` : `${activePlanObj.maxFileMb} MB`} E2EE dosya · ${activePlanObj.maxWorkspaces} çalışma alanı)
          <div class="wp-t-sub">NIST FIPS 203 ML-KEM-768 + RSA-4096 uçtan uca şifreleme tüm planlarda standarttır.</div>
          <div class="wp-t-sub" style="margin-top:6px;">Ödeme Altyapısı: <strong>${liveBillingReady ? `Canlı Tahsilat Aktif (${esc(activeProviderNames)})` : 'Erken Erişim · Tüm Temel Özellikler Ücretsiz (Pro & Teams Yakında)'}</strong></div>
        </div>

        <div class="wp-section-cap">Planlar & Lisanslama (Bireysel · KOBİ · On-Premise)</div>
        ${QUANTRO_PLANS.map((p) => `
          <div class="wp-plan-card ${curPlan === p.id ? 'active' : ''}">
            <div class="wp-plan-head">
              <div>
                <div class="wp-plan-name">${esc(p.name)} <span class="wp-plan-badge">${esc(p.badge)}</span></div>
                <div class="wp-plan-price">${esc(p.priceTr)} <span style="font-size:11px;opacity:.75;">${esc(p.period)} · ${esc(p.priceUsd)}</span></div>
              </div>
              <button type="button" class="wp-pill-btn ${curPlan === p.id ? 'active' : ''}" data-wp-action="checkout-plan" data-arg="${p.id}">
                ${curPlan === p.id ? 'Aktif' : (p.id === 'sovereign' ? 'On-Premise' : (p.id === 'free' ? 'Ücretsiz Plan' : (liveBillingReady ? 'Öde & Geç' : 'Yakında')))}
              </button>
            </div>
            <ul class="wp-perk-list">${p.features.map((k) => `<li>✓ ${esc(k)}</li>`).join('')}</ul>
          </div>`).join('')}

        ${transactions.length ? `
          <div class="wp-section-cap">Doğrulanmış Ödeme Makbuzları</div>
          <div class="q-card">
            ${transactions.slice(0, 8).map((tx) => `
              <div class="wp-device-row" style="padding:6px 0;">
                <div class="wp-t-sub">${esc(String(tx.provider || '').toUpperCase())} · ${esc(String(tx.plan_tier || '').toUpperCase())} (${Number(tx.seats || 1)} koltuk) · ${esc(tx.status)}</div>
                <span class="mono" style="font-size:11px; color:var(--muted);">${(Number(tx.amount_minor || 0) / 100).toFixed(2)} ${esc(tx.currency || 'TRY')}</span>
              </div>`).join('')}
          </div>` : ''}

        <div class="wp-section-cap" style="margin-top:18px;">Kurumsal Yönetim Paneli (Admin Console)</div>
        ${!org ? `
          <div class="q-card">
            <div class="q-card-title"><span>Kurum / Ekip Çalışma Alanı Oluştur</span></div>
            <p class="hint">Hukuk bürosu, klinik, finans veya Ar-Ge ekibiniz için koltuk yönetimi, zorunlu Kalkanlı Oda (FLAG_SECURE) ve KVKK denetim kaydını başlatın.</p>
            <label class="field-label" for="wp-org-name-in">Kurum Adı</label>
            <input type="text" id="wp-org-name-in" maxlength="60" placeholder="Örn: Yılmaz Hukuk Bürosu / Sağlık Kliniği">
            <button type="button" class="btn btn-primary" data-wp-action="org-create">Kurumu Oluştur (Vault Teams)</button>
          </div>
        ` : `
          <div class="q-card">
            <div class="q-card-title"><span>${esc(org.name)}</span><span class="wp-badge ok">${esc(String(org.plan_tier || 'teams').toUpperCase())} · ${members.filter((m) => m.status === 'active').length}/${org.seat_limit} Koltuk</span></div>
            <label class="wp-toggle-row" style="margin-top:8px;">
              <div class="wp-toggle-text">
                <div class="wp-t-title">Zorunlu Kalkanlı Oda (FLAG_SECURE)</div>
                <div class="wp-t-sub">Tüm ekip üyelerinde ekran görüntüsü engeli ve kurumsal filigranı zorunlu kılar.</div>
              </div>
              <input type="checkbox" id="wp-org-shield-chk" class="wp-switch" ${org.enforce_shield_mode ? 'checked' : ''}>
            </label>
            <div style="display:flex; gap:8px; margin-top:8px;">
              <div style="flex:1;">
                <label class="field-label" for="wp-org-wm-in">Kurumsal Filigran Öneki</label>
                <input type="text" id="wp-org-wm-in" maxlength="48" value="${esc(org.watermark_prefix || 'QUANTRO KURUMSAL')}">
              </div>
              <div style="width:120px;">
                <label class="field-label" for="wp-org-kvkk-in">KVKK (Gün)</label>
                <input type="number" id="wp-org-kvkk-in" min="7" max="3650" value="${Number(org.kvkk_retention_days || 365)}">
              </div>
            </div>
            <button type="button" class="btn btn-secondary" style="margin-top:10px;" data-wp-action="org-save-policy" data-arg="${esc(org.id)}">Kurumsal Politikayı Kaydet</button>
          </div>

          <div class="q-card" style="margin-top:10px;">
            <div class="q-card-title"><span>Ekip Koltukları & Anında Oturum İptali</span></div>
            <div style="display:flex; gap:8px; margin:8px 0;">
              <input type="tel" id="wp-org-member-phone" placeholder="Üye telefonu: 5xx xxx xx xx" style="flex:1;">
              <button type="button" class="wp-pill-btn active" data-wp-action="org-add-member" data-arg="${esc(org.id)}">+ Ekle</button>
            </div>
            ${members.map((m) => `
              <div class="wp-device-row">
                <div>
                  <div class="wp-t-title">${esc(m.display_name || m.phone)} <span class="wp-badge ${m.status === 'active' ? 'ok' : ''}">${m.role === 'owner' ? 'Sahip' : (m.status === 'active' ? 'Aktif' : 'İptal')}</span></div>
                  <div class="wp-t-sub mono">${esc(m.phone || '')}</div>
                </div>
                ${m.role !== 'owner' && m.status === 'active'
                  ? `<button type="button" class="wp-pill-btn danger" data-wp-action="org-revoke-member" data-arg="${esc(org.id)}|${esc(m.phone)}">Yetki & Oturum İptal</button>`
                  : ''}
              </div>`).join('')}
          </div>

          <div class="q-card" style="margin-top:10px;">
            <div class="q-card-title"><span>KVKK / GDPR Denetim Kaydı (Sıfır Düz Metin)</span><button type="button" class="wp-pill-btn" data-wp-action="org-export-kvkk">JSON Rapor İndir</button></div>
            ${audits.length ? audits.slice(0, 8).map((a) => `
              <div class="wp-device-row">
                <div>
                  <div class="wp-t-title mono" style="font-size:12px;">${esc(a.event_type)}</div>
                  <div class="wp-t-sub">${esc(a.target_label || '')}</div>
                </div>
                <span class="mono" style="font-size:11px; color:var(--muted);">${fmtDate(a.created_at)}</span>
              </div>`).join('') : '<p class="hint">Henüz denetim kaydı yok.</p>'}
          </div>
        `}`;
      return;
    }

    // ---- 2. BAĞLI CİHAZLAR ----
    if (route === 'devices') {
      setDetailTitle('Bağlı cihazlar');
      let devices = cachedDevices || [];
      if (!ctx.isDemoMode()) {
        try {
          const r = await ctx.apiFetch('/api/settings?resource=devices');
          devices = r.devices || [];
          cachedDevices = devices;
        } catch { /* fallback to current device info */ }
      }
      const thisDev = detectDeviceInfo();
      const myFp = ctx.getIdentityFingerprint() || 'RSA-4096';
      box.innerHTML = `
        <div class="wp-info-banner">
          <strong>Quantro'yu başka cihazlarda da kullanın</strong>
          <div class="wp-t-sub">Tüm bağlı cihazlar kendi RSA-4096 anahtar çiftiyle uçtan uca şifrelenir.</div>
        </div>
        <button type="button" class="btn btn-primary" data-wp-action="generate-device-code">Cihaz Bağla (Eşleştirme Kodu / QR Üret)</button>
        ${activePairingCode ? `
          <div class="wp-qr-card" style="margin-top:12px;">
            <div class="wp-t-sub">Yeni cihazda bu 8 haneli kodu girin veya QR'ı okutun:</div>
            <div class="wp-pairing-code mono">${esc(activePairingCode)}</div>
            <div class="wp-qr-frame">${generateOfflineQrSvg('quantro-link:' + activePairingCode, 160)}</div>
            <button type="button" class="btn btn-secondary" data-wp-action="register-this-device">Bu Cihazı Bağlı Olarak Kaydet</button>
          </div>` : ''}
        <h3>Bu Cihaz (Aktif Oturum)</h3>
        <div class="wp-device-row current">
          <div>
            <div class="wp-t-title">${esc(thisDev.name)}</div>
            <div class="wp-t-sub mono">Parmak İzi: ${esc(myFp.slice(0, 22))}… · Şimdi aktif</div>
          </div>
          <span class="wp-badge ok">Aktif</span>
        </div>
        <h3>Bağlı Diğer Cihazlar (${devices.length})</h3>
        ${devices.length ? devices.map((d) => `
          <div class="wp-device-row">
            <div>
              <div class="wp-t-title">${esc(d.device_name)}</div>
              <div class="wp-t-sub">${esc(d.platform)} · Son görülme: ${fmtDate(d.last_active)}</div>
            </div>
            <button type="button" class="wp-pill-btn danger" data-wp-action="revoke-device" data-arg="${esc(d.id)}">Çıkış Yap</button>
          </div>`).join('') : '<p class="hint">Henüz başka bir cihaz bağlanmadı. Yukarıdan "Cihaz Bağla" ile ekleyebilirsiniz.</p>'}
        <button type="button" class="btn btn-danger-soft" style="margin-top:14px;" data-wp-action="revoke-all-devices">Diğer Tüm Oturumları Sonlandır</button>`;
      return;
    }

    // ---- 3. HESAP VE TÜM ALT DALLARI ----
    if (route === 'account') {
      setDetailTitle('Hesap');
      const linkedPhone = u.phone_number || (/^\+905\d{9}$/.test(u.identifier || '') ? u.identifier : '');
      const linkedGoogle = u.google_email || '';
      const linkedSummary = linkedPhone && linkedGoogle
        ? 'Google ve Telefon tek hesapta bağlı'
        : (linkedGoogle ? `Google bağlı (${linkedGoogle}) · Telefon ekle` : (linkedPhone ? `Telefon bağlı (${linkedPhone}) · Google bağla` : 'Giriş yöntemlerini bağla'));
      box.innerHTML = `
        ${subRowHtml('Bağlı giriş yöntemleri', esc(linkedSummary), 'account:linked_identities', linkedPhone && linkedGoogle ? 'Birleşik' : '')}
        ${subRowHtml('Gmail değiştir', esc(linkedGoogle ? `${linkedGoogle} · 1:1 kilitli` : 'Bağlı Gmail yok'), 'account:change_gmail', linkedGoogle ? 'Değiştir' : '')}
        ${subRowHtml('Hesap şifresi', 'Giriş şifreni belirle veya değiştir (scrypt korumalı)', 'account:password')}
        ${subRowHtml('Güvenlik bildirimleri', prefs.security_notifications ? 'Açık — RSA-4096 kod değişiminde uyar' : 'Kapalı', 'account:security_notifications')}
        ${subRowHtml('Geçiş anahtarları (Passkeys)', `${(prefs.passkeys || []).length} kayıtlı anahtar`, 'account:passkeys')}
        ${subRowHtml('E-posta adresi', u.recovery_email || u.google_email || 'Henüz eklenmedi', 'account:email')}
        ${subRowHtml('İki adımlı doğrulama', (prefs.two_step_enabled || u.two_step_pin_hash) ? 'Açık (6 haneli PIN korumalı)' : 'Kapalı', 'account:two_step', (prefs.two_step_enabled || u.two_step_pin_hash) ? 'Aktif' : '')}
        ${subRowHtml('Numara değiştir', esc(linkedPhone || (u.username ? '@' + u.username : 'Henüz eklenmedi')), 'account:change_number')}
        ${subRowHtml('Hesap bilgilerini talep et', 'KVKK / GDPR hesap & denetim raporu indir', 'account:export_info')}
        ${subRowHtml('Hesap ekle', 'Çoklu hesap ekle veya hızlı geçiş yap', 'account:add_account')}
        ${subRowHtml('Hesabımı sil', 'Hesabı ve tüm mesajları kalıcı olarak sil', 'account:delete_account')}
        <div style="margin-top:20px;">
          <button type="button" class="btn btn-secondary" data-wp-action="logout">Bu Cihazdan Çıkış Yap</button>
        </div>`;
      return;
    }

    if (route === 'account:linked_identities') {
      setDetailTitle('Bağlı giriş yöntemleri');
      const linkedPhone = u.phone_number || (/^\+905\d{9}$/.test(u.identifier || '') ? u.identifier : '');
      const linkedGoogle = u.google_email || '';
      box.innerHTML = `
        <div class="wp-info-banner">
          <strong>Tek hesap, çift giriş — sıfır karışıklık</strong>
          <div class="wp-t-sub">Telefonunu ve Google hesabını aynı kimliğe bağladığında hangi yöntemle girersen gir aynı sohbetlerin açılır; arkadaşların seni @${esc(u.username || 'kullaniciadi')}, telefon veya e-posta ile bulabilir.</div>
        </div>
        <div class="wp-card" style="margin-bottom:12px;">
          <div class="wp-t-title" style="margin-bottom:4px;">Google Hesabı (Gmail · 1:1 Kilitli)</div>
          <div class="wp-t-sub" style="margin-bottom:10px;">${linkedGoogle ? `${esc(linkedGoogle)} bu numaraya kilitli olarak bağlı. Bir numara yalnızca tek bir Gmail ile kullanılabilir.` : 'Henüz bağlı değil. Google hesabını bağlarsan bu numarayla tek kimlik olarak kilitlenir.'}</div>
          ${linkedGoogle
            ? '<button type="button" class="btn btn-secondary" data-wp-route="account:change_gmail">Gmail Hesabını Değiştir</button>'
            : '<button type="button" class="btn btn-primary" data-wp-action="link-google-account">Google Hesabını Bağla</button>'}
        </div>
        <div class="wp-card">
          <div class="wp-t-title" style="margin-bottom:4px;">Telefon Numarası</div>
          <div class="wp-t-sub" style="margin-bottom:10px;">${linkedPhone ? `${esc(linkedPhone)} bu hesaba bağlı.` : 'Telefon numaranı bağlarsan numaranı bilen kişiler doğrudan bu hesabına mesaj atabilir.'}</div>
          <label class="field-label" for="wp-link-phone">Telefon Numarası (+90 5xx...)</label>
          <input type="tel" id="wp-link-phone" placeholder="5xx xxx xx xx" value="${esc(linkedPhone ? linkedPhone.replace(/^\+90/, '') : '')}" inputmode="numeric">
          <div id="wp-link-merge-wrap" class="hidden" style="margin-top:8px;">
            <label class="field-label" for="wp-link-merge-pass">Bu numaradaki eski hesabın şifresi (birleştirme onayı)</label>
            <input type="password" id="wp-link-merge-pass" placeholder="Eski telefon hesabının şifresi" autocomplete="current-password">
          </div>
          <button type="button" class="btn btn-primary" style="margin-top:10px;" data-wp-action="link-phone-account">${linkedPhone ? 'Telefon Numarasını Güncelle' : 'Telefon Numarasını Bağla'}</button>
        </div>`;
      return;
    }

    if (route === 'account:change_gmail') {
      setDetailTitle('Gmail değiştir');
      const linkedPhone = u.phone_number || (/^\+905\d{9}$/.test(u.identifier || '') ? u.identifier : '');
      const linkedGoogle = u.google_email || '';
      box.innerHTML = `
        <div class="wp-info-banner">
          <strong>Tek numara, tek Gmail kuralı (1:1)</strong>
          <div class="wp-t-sub">Bir telefon numarası yalnızca tek bir Google hesabına bağlı olabilir. Yeni bir Gmail seçtiğinde eski Gmail bağlantısı tamamen kaldırılır ve artık bu numaraya giriş yapamaz.</div>
        </div>
        <div class="wp-card" style="margin-bottom:12px;">
          <div class="wp-t-title" style="margin-bottom:6px;">Mevcut Kimlik Bilgileri</div>
          <div class="wp-t-sub">Telefon: <strong style="color:var(--text);">${esc(linkedPhone || 'Bağlı değil')}</strong></div>
          <div class="wp-t-sub" style="margin-top:4px;">Bağlı Gmail: <strong style="color:var(--text);">${esc(linkedGoogle || 'Henüz bağlı değil')}</strong></div>
        </div>
        <div class="wp-card">
          <div class="wp-t-title" style="margin-bottom:4px;">${linkedGoogle ? 'Yeni Gmail Hesabına Geç' : 'İlk Gmail Hesabını Bağla'}</div>
          <div class="wp-t-sub" style="margin-bottom:10px;">Güvenlik için önce mevcut hesap şifreni doğrula, ardından bağlamak istediğin yeni Gmail hesabını seç.</div>
          <label class="field-label" for="wp-change-gmail-pw">Mevcut Hesap Şifresi</label>
          <input type="password" id="wp-change-gmail-pw" placeholder="Mevcut Quantro şifren" maxlength="128" autocomplete="current-password">
          <button type="button" class="btn btn-primary" id="wp-change-gmail-btn" style="margin-top:10px;" data-wp-action="start-change-google-email">${linkedGoogle ? 'Şifreyi Doğrula ve Yeni Gmail Seç' : 'Şifreyi Doğrula ve Gmail Bağla'}</button>
        </div>`;
      return;
    }

    if (route === 'account:password') {
      setDetailTitle('Hesap şifresi');
      box.innerHTML = `
        <div class="wp-info-banner">
          <strong>Hesap giriş şifresi</strong>
          <div class="wp-t-sub">Yeni bir cihazdan giriş yapılırken yalnızca telefon numarası yetmez; bu şifre scrypt ile sunucuda doğrulanır.</div>
        </div>
        <label class="field-label" for="wp-cur-pass">Mevcut Şifre (ilk kez belirliyorsan boş bırak)</label>
        <input type="password" id="wp-cur-pass" placeholder="Mevcut şifren" autocomplete="current-password">
        <label class="field-label" for="wp-new-pass">Yeni Şifre (en az 6 karakter)</label>
        <input type="password" id="wp-new-pass" placeholder="Yeni güçlü şifre" minlength="6" maxlength="128" autocomplete="new-password">
        <label class="field-label" for="wp-new-pass2">Yeni Şifre (tekrar)</label>
        <input type="password" id="wp-new-pass2" placeholder="Yeni şifreyi tekrar gir" minlength="6" maxlength="128" autocomplete="new-password">
        <button type="button" class="btn btn-primary" data-wp-action="save-account-password">Şifreyi Güncelle</button>`;
      return;
    }

    if (route === 'account:security_notifications') {
      setDetailTitle('Güvenlik bildirimleri');
      box.innerHTML = `
        <div class="wp-info-banner">
          <strong>Uçtan uca şifreleme doğrulaması</strong>
          <div class="wp-t-sub">Mesajlarınız, aramalarınız, medya dosyalarınız ve durumlarınız Quantum RSA-4096 + Double Ratchet PFS ile korunur.</div>
        </div>
        ${toggleHtml('Bu cihazda güvenlik bildirimlerini göster', 'Bir kişinin RSA-4096 güvenlik numarası değiştiğinde bildirim al.', 'security_notifications', prefs.security_notifications)}
        <button type="button" class="btn btn-secondary" data-wp-action="open-inspector-from-settings">Güvenlik Numarasını ve BB84 Denetimini Aç</button>`;
      return;
    }

    if (route === 'account:passkeys') {
      setDetailTitle('Geçiş anahtarları (Passkeys)');
      const list = prefs.passkeys || [];
      box.innerHTML = `
        <div class="wp-info-banner">
          <strong>Parolasız, biyometrik giriş</strong>
          <div class="wp-t-sub">Parmak izi, yüz tanıma veya cihaz ekran kilidiyle (WebAuthn FIDO2) hesabınızı doğrulayın.</div>
        </div>
        <button type="button" class="btn btn-primary" data-wp-action="add-passkey">+ Geçiş Anahtarı Oluştur</button>
        <h3>Kayıtlı Geçiş Anahtarları (${list.length})</h3>
        ${list.length ? list.map((pk, idx) => `
          <div class="wp-device-row">
            <div>
              <div class="wp-t-title">${esc(pk.label)}</div>
              <div class="wp-t-sub">Eklendi: ${fmtDate(pk.created_at)}</div>
            </div>
            <button type="button" class="wp-pill-btn danger" data-wp-action="remove-passkey" data-arg="${idx}">Kaldır</button>
          </div>`).join('') : '<p class="hint">Henüz geçiş anahtarı eklenmedi.</p>'}`;
      return;
    }

    if (route === 'account:email') {
      setDetailTitle('E-posta adresi');
      box.innerHTML = `
        <p class="hint">E-posta adresiniz hesabınıza erişim ve iki adımlı doğrulama kurtarması için kullanılır. Diğer kullanıcılar tarafından görülmez.</p>
        <label class="field-label" for="wp-rec-email">Kurtarma E-postası</label>
        <input type="email" id="wp-rec-email" placeholder="ornek@alanadi.com" value="${esc(u.recovery_email || '')}">
        <button type="button" class="btn btn-primary" data-wp-action="save-email">E-postayı Kaydet</button>`;
      return;
    }

    if (route === 'account:two_step') {
      setDetailTitle('İki adımlı doğrulama');
      const active = Boolean(prefs.two_step_enabled || u.two_step_pin_hash);
      box.innerHTML = `
        <div class="wp-info-banner">
          <strong>Durum: ${active ? 'Açık (PBKDF2-SHA256 100K Korumalı)' : 'Kapalı'}</strong>
          <div class="wp-t-sub">PIN kodunuz cihazınızda 100.000 turlu PBKDF2-SHA256 ile özetlenir; sunucuya asla düz metin PIN gönderilmez.</div>
        </div>
        <label class="field-label" for="wp-2fa-pin">6 Haneli Yeni PIN</label>
        <input type="password" id="wp-2fa-pin" maxlength="6" inputmode="numeric" placeholder="••••••">
        <label class="field-label" for="wp-2fa-pin2">PIN Tekrar</label>
        <input type="password" id="wp-2fa-pin2" maxlength="6" inputmode="numeric" placeholder="••••••">
        <button type="button" class="btn btn-primary" data-wp-action="save-2fa-pin">${active ? 'PIN Kodunu Güncelle' : 'İki Adımlı Doğrulamayı Aç'}</button>
        ${active ? '<button type="button" class="btn btn-danger-soft" data-wp-action="disable-2fa-pin">İki Adımlı Doğrulamayı Kapat</button>' : ''}`;
      return;
    }

    if (route === 'account:change_number') {
      setDetailTitle('Numara değiştir');
      box.innerHTML = `
        <div class="wp-info-banner">
          <strong>Hesap bilgilerinizi, gruplarınızı ve ayarlarınızı taşıyın</strong>
          <div class="wp-t-sub">Sunucu tarafında %100 parametreli işlemle numaranız güncellenir ve HttpOnly oturum çereziniz otomatik yenilenir.</div>
        </div>
        <label class="field-label" for="wp-old-phone">Mevcut Telefon Numaranız</label>
        <input type="tel" id="wp-old-phone" placeholder="5xx xxx xx xx" value="${esc((u.identifier || '').replace(/^\+90/, ''))}">
        <label class="field-label" for="wp-new-phone">Yeni Telefon Numaranız</label>
        <input type="tel" id="wp-new-phone" placeholder="5xx xxx xx xx">
        <button type="button" class="btn btn-primary" data-wp-action="change-phone">Numarayı Değiştir</button>`;
      return;
    }

    if (route === 'account:export_info') {
      setDetailTitle('Hesap bilgilerini talep et');
      box.innerHTML = `
        <div class="wp-info-banner">
          <strong>KVKK / GDPR Hesap Raporu</strong>
          <div class="wp-t-sub">Profil bilgileriniz, bağlı cihazlarınız, engellenen kişileriniz, rehberiniz ve güvenlik denetim günlüğünüz tek bir JSON raporunda indirilir.</div>
        </div>
        <button type="button" class="btn btn-primary" data-wp-action="download-account-info">Raporu Oluştur ve İndir (.json)</button>`;
      return;
    }

    if (route === 'account:add_account') {
      setDetailTitle('Hesaplar');
      const saved = prefs.saved_accounts || [];
      box.innerHTML = `
        <div class="wp-device-row current">
          <div style="display:flex; align-items:center; gap:10px;">
            ${renderProfileAvatarHtml(42)}
            <div>
              <div class="wp-t-title">${esc(u.display_name || 'Quantro')}</div>
              <div class="wp-t-sub">${esc(u.identifier || '')}</div>
            </div>
          </div>
          <span class="wp-badge ok">Aktif</span>
        </div>
        ${saved.filter((a) => a.identifier !== u.identifier).map((a) => `
          <div class="wp-device-row">
            <div>
              <div class="wp-t-title">${esc(a.display_name)}</div>
              <div class="wp-t-sub">${esc(a.identifier)}</div>
            </div>
            <button type="button" class="wp-pill-btn" data-wp-action="switch-account" data-arg="${esc(a.identifier)}|${esc(a.display_name)}">Geç</button>
          </div>`).join('')}
        <button type="button" class="btn btn-primary" data-wp-action="add-new-account">+ Yeni Hesap Ekle</button>
        <p class="hint">Güvenlik gereği geçiş sırasında mevcut HttpOnly çerezi sunucuda sıfırlanır ve yeni hesapla güvenli giriş ekranı açılır.</p>`;
      return;
    }

    if (route === 'account:delete_account') {
      setDetailTitle('Hesabımı sil');
      box.innerHTML = `
        <div class="wp-danger-banner">
          <strong>Bu işlem geri alınamaz.</strong>
          <div class="wp-t-sub">Hesabınız, gruplarınız, mesaj geçmişiniz, bağlı cihazlarınız ve tüm ayarlarınız kalıcı olarak silinir.</div>
        </div>
        <label class="field-label" for="wp-del-phone">Onaylamak için telefon numaranızı yazın (${esc(u.identifier || '')})</label>
        <input type="tel" id="wp-del-phone" placeholder="5xx xxx xx xx">
        <button type="button" class="btn btn-danger" data-wp-action="delete-account-confirm">Hesabımı Kalıcı Olarak Sil</button>`;
      return;
    }

    // ---- 4. GİZLİLİK VE TÜM 14 ALT DALI ----
    if (route === 'privacy') {
      setDetailTitle('Gizlilik');
      const { score } = computePrivacyScore(u, prefs);
      box.innerHTML = `
        <div class="wp-checkup-banner" role="button" tabindex="0" data-wp-action="nav" data-arg="privacy:checkup">
          <div>
            <div class="wp-t-title">Gizlilik Kontrolü</div>
            <div class="wp-t-sub">Güvenlik skorunuz: <b>${score}/100</b> — Adım adım güçlendirin</div>
          </div>
          <span class="wp-chev">›</span>
        </div>
        <div class="wp-section-cap">Kişisel Bilgilerimi Kimler Görebilir</div>
        ${subRowHtml('Son görülme ve çevrimiçi', `${scopeText(prefs.last_seen_scope)} · ${scopeText(prefs.online_scope)}`, 'privacy:last_seen')}
        ${subRowHtml('Profil fotoğrafı', scopeText(prefs.photo_scope), 'privacy:photo')}
        ${subRowHtml('Hakkımda & Durum', `Hakkımda: ${scopeText(prefs.about_scope)} · Durum: ${scopeText(prefs.status_scope)}`, 'privacy:about_status')}
        ${toggleHtml('Okundu bilgisi', 'Kapatırsanız siz de başkalarının okundu bilgisini göremezsiniz.', 'read_receipts_enabled_db', u.read_receipts_enabled !== false)}
        <div class="wp-section-cap">Süreli Mesajlar</div>
        ${subRowHtml('Varsayılan mesaj süresi', timerText(prefs.default_timer_sec), 'privacy:default_timer')}
        <div class="wp-section-cap">Etkileşim & Güvenlik</div>
        ${subRowHtml('Gruplar, Aramalar ve Canlı Konum', `Gruplar: ${scopeText(prefs.groups_scope)} · Bilinmeyenler: ${prefs.silence_unknown_callers ? 'Sessiz' : 'Açık'}`, 'privacy:groups_calls')}
        ${subRowHtml('Engellenmiş kişiler', cachedBlocked ? `${cachedBlocked.length} engelli kişi` : 'Engellenen numaraları yönet', 'privacy:blocked')}
        ${subRowHtml('Uygulama kilidi', prefs.app_lock_enabled ? `Açık (${prefs.app_lock_timeout_min === 0 ? 'Hemen' : prefs.app_lock_timeout_min + ' dk'})` : 'Kapalı', 'privacy:app_lock')}
        ${subRowHtml('Sohbet kilidi', `${(prefs.locked_room_ids || []).length} kilitli sohbet`, 'privacy:chat_lock')}
        ${subRowHtml('Gelişmiş gizlilik', 'Aramalarda IP koruma, bağlantı önizlemeleri, spam kalkanı', 'privacy:advanced')}`;
      return;
    }

    if (route === 'privacy:checkup') {
      setDetailTitle('Gizlilik Kontrolü');
      const { score, checks } = computePrivacyScore(u, prefs);
      box.innerHTML = `
        <div class="wp-score-card">
          <div class="wp-score-num">${score}<span>/100</span></div>
          <div class="wp-t-sub">Zero-Trust Gizlilik & Güvenlik Skoru</div>
        </div>
        ${checks.map((c) => `
          <div class="wp-device-row">
            <div>
              <div class="wp-t-title">${esc(c.label)}</div>
              <div class="wp-t-sub">+${c.points} puan</div>
            </div>
            ${!c.ok && c.jump ? `<button type="button" class="wp-pill-btn" data-wp-action="nav" data-arg="${c.jump}">Aç</button>` : '<span class="wp-badge ok">Aktif</span>'}
          </div>`).join('')}`;
      return;
    }

    if (route === 'privacy:last_seen') {
      setDetailTitle('Son görülme ve çevrimiçi');
      box.innerHTML = `
        <h3>Son görülme zamanımı kimler görebilir?</h3>
        ${radioGroupHtml('last_seen_scope', prefs.last_seen_scope, [
          { val: 'everyone', label: 'Herkes' },
          { val: 'contacts', label: 'Kişilerim' },
          { val: 'nobody', label: 'Hiç kimse' },
        ])}
        <h3>Çevrimiçi olduğumu kimler görebilir?</h3>
        ${radioGroupHtml('online_scope', prefs.online_scope, [
          { val: 'everyone', label: 'Herkes' },
          { val: 'same_as_last_seen', label: 'Son görülme zamanıyla aynı' },
        ])}`;
      return;
    }

    if (route === 'privacy:photo') {
      setDetailTitle('Profil fotoğrafı');
      box.innerHTML = `
        <h3>Profil fotoğrafımı kimler görebilir?</h3>
        ${radioGroupHtml('photo_scope', prefs.photo_scope, [
          { val: 'everyone', label: 'Herkes' },
          { val: 'contacts', label: 'Kişilerim' },
          { val: 'nobody', label: 'Hiç kimse' },
        ])}`;
      return;
    }

    if (route === 'privacy:about_status') {
      setDetailTitle('Hakkımda ve Durum');
      box.innerHTML = `
        <h3>Hakkımda bilgimi kimler görebilir?</h3>
        ${radioGroupHtml('about_scope', prefs.about_scope, [
          { val: 'everyone', label: 'Herkes' },
          { val: 'contacts', label: 'Kişilerim' },
          { val: 'nobody', label: 'Hiç kimse' },
        ])}
        <h3>24 saatlik Durum güncellemelerimi kimler görebilir?</h3>
        ${radioGroupHtml('status_scope', prefs.status_scope, [
          { val: 'contacts', label: 'Kişilerim' },
          { val: 'everyone', label: 'Herkes' },
          { val: 'private', label: 'Sadece ben' },
        ])}`;
      return;
    }

    if (route === 'privacy:default_timer') {
      setDetailTitle('Varsayılan mesaj süresi');
      box.innerHTML = `
        <p class="hint">Yeni birebir sohbetleri seçtiğiniz süre sonunda otomatik silinecek şekilde başlatın. Mevcut sohbetleri etkilemez.</p>
        ${radioGroupHtml('default_timer_sec', Number(prefs.default_timer_sec || 0), [
          { val: 86400, label: '24 saat' },
          { val: 604800, label: '7 gün' },
          { val: 7776000, label: '90 gün' },
          { val: 0, label: 'Kapalı' },
        ])}`;
      return;
    }

    if (route === 'privacy:groups_calls') {
      setDetailTitle('Gruplar, Aramalar ve Konum');
      box.innerHTML = `
        <h3>Beni gruplara kimler ekleyebilir?</h3>
        ${radioGroupHtml('groups_scope', prefs.groups_scope, [
          { val: 'everyone', label: 'Herkes' },
          { val: 'contacts', label: 'Kişilerim' },
          { val: 'nobody', label: 'Hiç kimse (yalnızca davet linki)' },
        ])}
        <h3>Aramalar</h3>
        ${toggleHtml('Bilinmeyen arayanları sessize al', 'Rehberinizde olmayan numaralardan gelen aramalar çalmaz, arama kaydında görünür.', 'silence_unknown_callers', prefs.silence_unknown_callers)}
        <h3>Canlı Konum</h3>
        ${toggleHtml('Canlı konum paylaşımına izin ver', prefs.live_location_active ? 'Aktif konum izni açık.' : 'Şu anda hiçbir sohbette canlı konum paylaşmıyorsunuz.', 'live_location_active', prefs.live_location_active)}`;
      return;
    }

    if (route === 'privacy:blocked') {
      setDetailTitle('Engellenmiş kişiler');
      let blocked = cachedBlocked || [];
      if (!ctx.isDemoMode()) {
        try {
          const r = await ctx.apiFetch('/api/settings?resource=blocked');
          blocked = r.blocked || [];
          cachedBlocked = blocked;
        } catch { /* ignore */ }
      }
      box.innerHTML = `
        <h3>Numara Engelle</h3>
        <div style="display:flex; gap:8px;">
          <input type="tel" id="wp-block-phone" placeholder="5xx xxx xx xx" style="flex:1;">
          <button type="button" class="wp-pill-btn danger" data-wp-action="block-phone">Engelle</button>
        </div>
        <h3>Engellenenler (${blocked.length})</h3>
        ${blocked.length ? blocked.map((b) => `
          <div class="wp-device-row">
            <div>
              <div class="wp-t-title">🚫 ${esc(b.blocked_phone)}</div>
              <div class="wp-t-sub">Engellendi: ${fmtDate(b.created_at)}</div>
            </div>
            <button type="button" class="wp-pill-btn" data-wp-action="unblock-phone" data-arg="${esc(b.blocked_phone)}">Engeli Kaldır</button>
          </div>`).join('') : '<p class="hint">Engellenmiş kişi yok.</p>'}`;
      return;
    }

    if (route === 'privacy:app_lock') {
      setDetailTitle('Uygulama kilidi');
      box.innerHTML = `
        <div class="wp-info-banner">
          <strong>Uygulama Kilidi: ${prefs.app_lock_enabled ? 'Aktif' : 'Kapalı'}</strong>
          <div class="wp-t-sub">Quantro Messenger açılırken 6 haneli PIN kodu ister.</div>
        </div>
        <label class="field-label" for="wp-lock-pin">6 Haneli Kilit PIN'i</label>
        <input type="password" id="wp-lock-pin" maxlength="6" inputmode="numeric" placeholder="6 haneli rakam">
        <button type="button" class="btn btn-primary" data-wp-action="enable-app-lock">${prefs.app_lock_enabled ? 'Kilit PIN\'ini Değiştir' : 'Uygulama Kilidini Etkinleştir'}</button>
        ${prefs.app_lock_enabled ? `
          <h3>Otomatik kilitle</h3>
          ${radioGroupHtml('app_lock_timeout_min', Number(prefs.app_lock_timeout_min ?? 1), [
            { val: 0, label: 'Hemen' },
            { val: 1, label: '1 dakika sonra' },
            { val: 30, label: '30 dakika sonra' },
          ])}
          <button type="button" class="btn btn-secondary" data-wp-action="lock-now">Şimdi Kilitle</button>
          <button type="button" class="btn btn-danger-soft" data-wp-action="disable-app-lock">Uygulama Kilidini Kapat</button>` : ''}`;
      return;
    }

    if (route === 'privacy:chat_lock') {
      setDetailTitle('Sohbet kilidi');
      const rooms = ctx.getRooms() || [];
      const lockedSet = new Set(prefs.locked_room_ids || []);
      box.innerHTML = `
        <p class="hint">Kilitli sohbetler ana listeden gizlenir ve yalnızca "Kilitli" filtresinden PIN ile açılır.</p>
        ${rooms.length ? rooms.map((r) => `
          <label class="wp-toggle-row">
            <div class="wp-toggle-text">
              <div class="wp-t-title">${esc(r.other_name || r.room_name)}${lockedSet.has(r.room_id) ? ' (Kilitli)' : ''}</div>
              <div class="wp-t-sub">${r.is_direct ? 'Birebir sohbet' : 'Grup sohbeti'}</div>
            </div>
            <input type="checkbox" class="wp-switch" data-wp-change="toggle-room-lock" data-arg="${esc(r.room_id)}" ${lockedSet.has(r.room_id) ? 'checked' : ''}>
          </label>`).join('') : '<p class="hint">Henüz sohbet bulunmuyor.</p>'}`;
      return;
    }

    if (route === 'privacy:advanced') {
      setDetailTitle('Gelişmiş gizlilik');
      box.innerHTML = `
        ${toggleHtml('Tüm uygulamada ekran görüntüsü koruması', 'Android cihazlarda işletim sistemi düzeyinde (FLAG_SECURE) ekran görüntüsü ve ekran kaydını engeller; masaüstünde pencere bulanıklaştırma korumasını açar.', 'global_screen_shield', Boolean(prefs.global_screen_shield))}
        ${toggleHtml('Kalkanlı odalarda otomatik pano temizleme (30 sn)', 'Kalkanlı gizli bir sohbetten kopyalanan metinler 30 saniye sonra panodan otomatik temizlenir.', 'clipboard_auto_wipe', prefs.clipboard_auto_wipe !== false)}
        ${toggleHtml('Aramalarda IP adresini koru', 'WebRTC aramalarında doğrudan P2P yerine aktarım (relay) tercih ederek IP adresinizin karşı tarafa görünmesini zorlaştırır.', 'protect_ip_calls', prefs.protect_ip_calls)}
        ${toggleHtml('Bağlantı önizlemelerini devre dışı bırak', 'Sohbetlerde gönderilen linkler için harici sunuculara önizleme isteği yapılmaz (IP sızıntısı önlenir).', 'disable_link_previews', prefs.disable_link_previews)}
        ${toggleHtml('Bilinmeyen hesap mesajlarını engelle', 'Rehberinizde olmayan hesaplardan yüksek hacimli mesaj gelirse otomatik engeller.', 'block_unknown_messages', prefs.block_unknown_messages)}`;
      return;
    }

    // ---- 5. LİSTELER ----
    if (route === 'lists') {
      setDetailTitle('Listeler');
      let lists = ctx.getContactLists() || [];
      if (!ctx.isDemoMode()) {
        try {
          const r = await ctx.apiFetch('/api/rooms?resource=lists');
          lists = r.lists || [];
          ctx.setContactLists(lists);
        } catch { /* ignore */ }
      }
      const rooms = ctx.getRooms() || [];
      box.innerHTML = `
        <div class="wp-section-cap">Hazır Akıllı Listeler</div>
        <div class="wp-quick-chips" style="margin-bottom:16px;">
          <span class="wp-badge">Tümü (${rooms.length})</span>
          <span class="wp-badge">Gruplar (${rooms.filter((r) => !r.is_direct).length})</span>
          <span class="wp-badge">Sabitli (${rooms.filter((r) => r.pinned).length})</span>
          <span class="wp-badge">Kilitli (${(prefs.locked_room_ids || []).length})</span>
        </div>
        <h3>Yeni Özel Liste Oluştur</h3>
        <div style="display:flex; gap:8px;">
          <input type="text" id="wp-list-new-name" placeholder="Örn: Aile, İş, VIP" maxlength="32" style="flex:1;">
          <button type="button" class="wp-pill-btn active" data-wp-action="create-list-wp">+ Ekle</button>
        </div>
        <h3>Özel Listelerim (${lists.length})</h3>
        ${lists.length ? lists.map((l) => `
          <div class="wp-plan-card" style="padding:12px 14px;">
            <div class="wp-plan-head" style="margin-bottom:6px;">
              <div class="wp-t-title">${esc(l.name)} <span class="wp-t-sub">(${(l.room_ids || []).length} sohbet)</span></div>
              <div style="display:flex; gap:6px;">
                <button type="button" class="wp-pill-btn" data-wp-action="edit-list-members" data-arg="${esc(l.id)}">Sohbetleri Yönet</button>
                <button type="button" class="wp-pill-btn danger" data-wp-action="delete-list-wp" data-arg="${esc(l.id)}">Sil</button>
              </div>
            </div>
            ${activeListEditId === l.id ? `
              <div style="margin-top:8px; border-top:1px solid var(--line); padding-top:8px;">
                ${rooms.length ? rooms.map((rm) => {
                  const inList = (l.room_ids || []).includes(rm.room_id);
                  return `<label class="wp-toggle-row" style="padding:8px 0;">
                    <span class="wp-t-title">${esc(rm.other_name || rm.room_name)}</span>
                    <input type="checkbox" class="wp-switch" data-wp-change="assign-list-room" data-arg="${esc(l.id)}|${esc(rm.room_id)}" ${inList ? 'checked' : ''}>
                  </label>`;
                }).join('') : '<p class="hint">Listeye eklenecek sohbet yok.</p>'}
              </div>` : ''}
          </div>`).join('') : '<p class="hint">Henüz özel liste oluşturmadınız.</p>'}`;
      return;
    }

    // ---- 6. SOHBETLER VE ALT DALLARI ----
    if (route === 'chats') {
      setDetailTitle('Sohbetler');
      box.innerHTML = `
        <div class="wp-section-cap">Görünüm</div>
        ${subRowHtml('Tema ve Sohbet Rengi', `Aktif tema: ${esc(u.theme || 'dark')}`, 'appearance')}
        ${subRowHtml('Duvar kağıdı', `Aktif: ${esc(ctx.getWallpaper())} · Karartma %${prefs.wallpaper_dim || 0}`, 'chats:wallpaper')}
        <div class="wp-section-cap">Sohbet Ayarları</div>
        ${toggleHtml('Enter tuşu ile gönder', 'Enter tuşu mesajınızı doğrudan gönderir.', 'enter_to_send_db', u.enter_to_send !== false)}
        ${toggleHtml('Medya görünürlüğü', 'Yeni indirilen şifreli medyaları galeri/önizlemede göster.', 'media_visibility', prefs.media_visibility)}
        ${toggleHtml('Sesli mesaj dökümleri', 'Gelen sesli mesajların yanında metin dökümü butonu göster (Web Speech).', 'voice_transcripts', prefs.voice_transcripts)}
        ${toggleHtml('Arşivlenen sohbetleri arşivde tut', 'Yeni mesaj gelse bile arşivlenmiş sohbetler arşivde kalır.', 'keep_chats_archived', prefs.keep_chats_archived)}
        <h3>Yazı tipi boyutu</h3>
        <div class="choice-row">
          <button type="button" class="${(u.font_scale || 'normal') === 'normal' ? 'active' : ''}" data-wp-action="set-font-db" data-arg="normal">Orta</button>
          <button type="button" class="${u.font_scale === 'large' ? 'active' : ''}" data-wp-action="set-font-db" data-arg="large">Büyük</button>
          <button type="button" class="${u.font_scale === 'xlarge' ? 'active' : ''}" data-wp-action="set-font-db" data-arg="xlarge">Çok Büyük</button>
        </div>
        <div class="wp-section-cap">Üretkenlik &amp; Geçmiş</div>
        ${subRowHtml('Hızlı mesaj şablonları (/komut)', 'Tek tıkla genişleyen /selam, /mesgul, /iban kısayolları', 'chats:templates')}
        ${subRowHtml('Sohbet yedeği', prefs.last_backup_at ? `Son yedek: ${fmtDate(prefs.last_backup_at)}` : 'AES-256-GCM parola korumalı .qbackup', 'chats:backup')}
        ${subRowHtml('Sohbetleri aktar', 'Şifreli transfer paketiyle başka cihaza taşı', 'chats:transfer')}
        ${subRowHtml('Sohbet geçmişi', 'Dışa aktar, tümünü arşivle, temizle veya sil', 'chats:history')}`;
      return;
    }

    if (route === 'chats:templates') {
      setDetailTitle('Hızlı mesaj şablonları');
      const allTpls = mergeQuickTemplates(prefs.quick_templates);
      box.innerHTML = `
        <div class="wp-info-banner">
          <strong>/komut Hızlı Şablonlar</strong>
          <div class="wp-t-sub">Sohbette <code>/</code> yazdığında şablonların anında önerilir. <code>Tab</code> veya <code>Enter</code> ile saniyeler içinde tam metne dönüştür.</div>
        </div>
        <h3>Yeni Şablon Ekle</h3>
        <input type="text" id="wp-tpl-cmd" placeholder="Kısayol (örn: /iban veya /adres)" maxlength="20">
        <input type="text" id="wp-tpl-title" placeholder="Başlık (örn: IBAN Bilgim)" maxlength="32" style="margin-top:8px;">
        <textarea id="wp-tpl-text" rows="3" maxlength="500" placeholder="Otomatik yazılacak tam metin..." style="margin-top:8px;"></textarea>
        <button type="button" class="btn btn-primary" data-wp-action="save-quick-template">Şablonu Kaydet</button>
        <h3>Aktif Şablonlar (${allTpls.length})</h3>
        ${allTpls.map((t) => `
          <div class="wp-device-row">
            <div style="min-width:0;">
              <div class="wp-t-title"><span class="mono" style="color:var(--cyan);">${esc(t.cmd)}</span> · ${esc(t.title)}</div>
              <div class="wp-t-sub">${esc(t.text)}</div>
            </div>
            ${t.custom ? `<button type="button" class="wp-pill-btn danger" data-wp-action="delete-quick-template" data-arg="${esc(t.cmd)}">Sil</button>` : '<span class="wp-badge">Varsayılan</span>'}
          </div>`).join('')}`;
      return;
    }

    if (route === 'chats:wallpaper') {
      setDetailTitle('Duvar kağıdı');
      const curWp = ctx.getWallpaper();
      box.innerHTML = `
        <div class="wp-wallpaper-grid">
          ${[
            { id: 'default', label: 'Varsayılan' },
            { id: 'grid', label: 'Kuantum Izgara' },
            { id: 'nebula', label: 'Nebula' },
            { id: 'matte', label: 'Mat Siyah' },
          ].map((w) => `
            <button type="button" class="wp-wp-tile wp-prev-${w.id} ${curWp === w.id ? 'active' : ''}" data-wp-action="set-wp" data-arg="${w.id}">
              <span>${esc(w.label)}</span>
            </button>`).join('')}
        </div>
        <h3>Duvar Kağıdı Karartma (%${prefs.wallpaper_dim || 0})</h3>
        <input type="range" min="0" max="70" step="5" value="${prefs.wallpaper_dim || 0}" data-wp-input="wallpaper-dim" style="width:100%;">
        <h3>Özel Fotoğraf Yükle</h3>
        <label class="wp-pill-btn" style="display:inline-block;">
          Galeriden Duvar Kağıdı Seç
          <input type="file" accept="image/png,image/jpeg,image/webp" class="visually-hidden" data-wp-change="pick-wallpaper">
        </label>
        ${prefs.custom_wallpaper ? '<button type="button" class="wp-pill-btn danger" style="margin-left:8px;" data-wp-action="clear-custom-wp">Özel Resmi Kaldır</button>' : ''}`;
      return;
    }

    if (route === 'chats:backup') {
      setDetailTitle('Sohbet yedeği');
      box.innerHTML = `
        <div class="wp-info-banner">
          <strong>Uçtan Uca Şifreli Yedekleme (.qbackup)</strong>
          <div class="wp-t-sub">Yedeğiniz PBKDF2-SHA256 (100.000 tur) + AES-256-GCM ile yalnızca sizin bildiğiniz parolayla şifrelenir.<br>Son yedek: <b>${fmtDate(prefs.last_backup_at)}</b></div>
        </div>
        <h3>Otomatik yedekleme sıklığı</h3>
        ${radioGroupHtml('auto_backup_freq', prefs.auto_backup_freq || 'weekly', [
          { val: 'off', label: 'Kapalı' },
          { val: 'daily', label: 'Günlük' },
          { val: 'weekly', label: 'Haftalık' },
          { val: 'monthly', label: 'Aylık' },
        ])}
        <h3>Şifreli Yedek Oluştur (.qbackup)</h3>
        <input type="password" id="wp-backup-pass" placeholder="Yedekleme parolası (en az 6 karakter)">
        <button type="button" class="btn btn-primary" data-wp-action="export-encrypted-backup">Şifreli Yedeği İndir (.qbackup)</button>
        <h3>Yedekten Geri Yükle</h3>
        <input type="file" id="wp-backup-file" accept=".qbackup,application/json">
        <input type="password" id="wp-restore-pass" placeholder="Yedek parolası" style="margin-top:8px;">
        <button type="button" class="btn btn-secondary" data-wp-action="import-encrypted-backup">Yedeği Çöz ve Geri Yükle</button>`;
      return;
    }

    if (route === 'chats:transfer') {
      setDetailTitle('Sohbetleri aktar (ECDH)');
      const offerJson = activeTransferOffer ? JSON.stringify({ code: activeTransferOffer.pairingCode, pub: activeTransferOffer.publicJwk }) : '';
      box.innerHTML = `
        <div class="wp-info-banner">
          <strong>Ephemeral ECDH P-256 Cihazdan Cihaza Aktarım</strong>
          <div class="wp-t-sub">Sunucu veriyi asla görmez. Yeni cihazda tek kullanımlık ECDH teklifi üretin, eski cihazda şifreleyip aktarın.</div>
        </div>
        <h3>1. Yeni Cihaz (Veri Al)</h3>
        <button type="button" class="btn btn-primary" data-wp-action="ecdh-create-offer">Tek Kullanımlık ECDH Teklifi Üret</button>
        ${activeTransferOffer ? `
          <div class="wp-qr-card" style="margin-top:10px;">
            <div class="wp-t-sub">Eşleştirme Kodu</div>
            <div class="wp-pairing-code mono">${esc(activeTransferOffer.pairingCode)}</div>
            <label class="field-label" for="wp-ecdh-offer-out" style="width:100%;">Açık ECDH Teklif Kodu (eski cihaza kopyala)</label>
            <textarea id="wp-ecdh-offer-out" class="pem-box" readonly>${esc(offerJson)}</textarea>
            <label class="field-label" for="wp-ecdh-bundle-in" style="width:100%;">Eski Cihazdan Gelen Şifreli Paketi Yapıştır</label>
            <textarea id="wp-ecdh-bundle-in" class="pem-box" placeholder='{"v":1,"alg":"ECDH-P256..."}'></textarea>
            <button type="button" class="btn btn-primary" data-wp-action="ecdh-decrypt-bundle">Şifreyi Çöz ve Cihaza Aktar</button>
          </div>` : ''}
        <h3>2. Eski Cihaz (Şifreli Gönder)</h3>
        <label class="field-label" for="wp-ecdh-offer-in">Yeni Cihazın ECDH Teklif Kodunu Yapıştır</label>
        <textarea id="wp-ecdh-offer-in" class="pem-box" placeholder='{"code":"QTR-...","pub":{"kty":"EC",...}}'></textarea>
        <button type="button" class="btn btn-secondary" data-wp-action="ecdh-encrypt-bundle">Verilerimi ECDH ile Şifrele</button>
        ${lastTransferBundle ? `
          <label class="field-label" for="wp-ecdh-bundle-out">Şifreli Aktarım Paketi (yeni cihaza kopyala)</label>
          <textarea id="wp-ecdh-bundle-out" class="pem-box" readonly>${esc(lastTransferBundle)}</textarea>` : ''}
        <button type="button" class="btn btn-secondary" style="margin-top:16px;" data-wp-action="nav" data-arg="chats:backup">Dosya Olarak Yedekle (.qbackup)</button>`;
      return;
    }

    if (route === 'chats:history') {
      setDetailTitle('Sohbet geçmişi');
      box.innerHTML = `
        <div class="wp-sub-row" tabindex="0" role="button" data-wp-action="export-active-chat">
          <div class="wp-set-body">
            <div class="wp-set-title">Sohbeti dışa aktar (.txt)</div>
            <div class="wp-t-sub">Aktif veya tüm sohbet listesini metin olarak indir</div>
          </div>
        </div>
        <div class="wp-sub-row" tabindex="0" role="button" data-wp-action="archive-all-chats">
          <div class="wp-set-body">
            <div class="wp-set-title">Tüm sohbetleri arşivle</div>
            <div class="wp-t-sub">Ana sohbet listesini temizle, sohbetler arşivde kalsın</div>
          </div>
        </div>
        <div class="wp-sub-row" tabindex="0" role="button" data-wp-action="clear-all-chats">
          <div class="wp-set-body">
            <div class="wp-set-title" style="color:var(--amber);">Tüm mesajlarımı temizle</div>
            <div class="wp-t-sub">Gönderdiğiniz mesaj içeriklerini temizler, odalar kalır</div>
          </div>
        </div>
        <div class="wp-sub-row" tabindex="0" role="button" data-wp-action="delete-all-chats">
          <div class="wp-set-body">
            <div class="wp-set-title" style="color:var(--danger);">Tüm sohbetleri sil</div>
            <div class="wp-t-sub">Tüm sohbet odalarından ayrılır ve geçmişi temizler</div>
          </div>
        </div>`;
      return;
    }

    // ---- 7. GÖRÜNÜM ----
    if (route === 'appearance') {
      setDetailTitle('Görünüm');
      const curTheme = u.theme || 'dark';
      const curColor = u.bubble_color || '#233457';
      const curIcon = prefs.app_icon || 'classic';
      box.innerHTML = `
        <h3>Uygulama teması</h3>
        <div class="choice-row">
          <button type="button" class="${curTheme === 'system' ? 'active' : ''}" data-wp-action="set-theme-db" data-arg="system">Sistem</button>
          <button type="button" class="${curTheme === 'light' ? 'active' : ''}" data-wp-action="set-theme-db" data-arg="light">Açık</button>
          <button type="button" class="${curTheme === 'dark' ? 'active' : ''}" data-wp-action="set-theme-db" data-arg="dark">Koyu</button>
          <button type="button" class="${curTheme === 'amoled' ? 'active' : ''}" data-wp-action="set-theme-db" data-arg="amoled">AMOLED</button>
        </div>
        <h3>Sohbet teması & Önizleme</h3>
        <div class="wp-theme-preview">
          <div class="wp-prev-bubble them">Akşam 8'de buluşuyor muyuz?</div>
          <div class="wp-prev-bubble me" style="background:${esc(curColor)};">Evet, orada olacağım.</div>
        </div>
        <div class="wp-swatch-grid">
          ${CHAT_THEMES.map((th) => `
            <button type="button" class="wp-swatch ${curColor.toLowerCase() === th.bubble.toLowerCase() ? 'active' : ''}" data-wp-action="set-chat-theme" data-arg="${th.id}" title="${esc(th.label)}">
              <span class="wp-swatch-dot" style="background:${th.bubble};"></span>
              <span>${esc(th.label)}</span>
            </button>`).join('')}
        </div>
        <div style="display:flex; align-items:center; gap:10px; margin-top:10px;">
          <label class="field-label" style="margin:0;">Özel Balon Rengi:</label>
          <input type="color" value="${esc(curColor)}" data-wp-change="set-custom-bubble-color" style="width:48px; height:34px; padding:2px; border-radius:8px;">
        </div>
        <h3>Uygulama simgesi</h3>
        <div class="wp-icon-grid">
          ${APP_ICONS.map((ic) => `
            <button type="button" class="wp-app-icon-tile ${curIcon === ic.id ? 'active' : ''}" data-wp-action="set-app-icon" data-arg="${ic.id}">
              <div class="wp-app-icon-svg">${buildAppIconSvg(ic.id)}</div>
              <span>${esc(ic.label)}</span>
            </button>`).join('')}
        </div>`;
      return;
    }

    // ---- 8. BİLDİRİMLER ----
    if (route === 'notifications') {
      setDetailTitle('Bildirimler');
      const isIosBrowser = typeof navigator !== 'undefined'
        && /iPad|iPhone|iPod/.test(navigator.userAgent || '')
        && !window.navigator?.standalone
        && !window.matchMedia?.('(display-mode: standalone)')?.matches;
      box.innerHTML = `
        ${isIosBrowser ? `
          <div class="wp-info-banner" style="margin-bottom:12px;">
            <strong>iPhone / iPad Bildirim Rehberi</strong>
            <div class="wp-t-sub">iOS Safari, anlık bildirimleri yalnızca uygulama ana ekrana eklendiğinde etkinleştirir. Alt çubuktan <strong>Paylaş → Ana Ekrana Ekle</strong> yapıp uygulamayı oradan açın.</div>
          </div>` : ''}
        ${toggleHtml('Konuşma sesleri', 'Gelen ve giden mesajlarda hafif tıklama sesi çal.', 'conversation_tones', prefs.conversation_tones)}
        ${toggleHtml('Hatırlatıcılar', 'Görmediğiniz önemli mesajlar için periyodik hatırlatma.', 'reminders', prefs.reminders)}
        <div class="wp-section-cap">Mesajlar</div>
        <div class="wp-tone-row">
          <div style="flex:1;">
            <label class="field-label" style="margin-top:0;">Bildirim sesi</label>
            <select class="wp-select" data-wp-change="set-pref" data-arg="msg_tone">
              ${NOTIFICATION_TONES.map((tn) => `<option value="${tn.id}" ${prefs.msg_tone === tn.id ? 'selected' : ''}>${esc(tn.label)}</option>`).join('')}
            </select>
          </div>
          <button type="button" class="wp-pill-btn" data-wp-action="preview-tone" data-arg="msg_tone">▶ Dinle</button>
        </div>
        <label class="field-label">Titreşim</label>
        <select class="wp-select" data-wp-change="set-pref" data-arg="msg_vibrate">
          ${[['off', 'Kapalı'], ['short', 'Kısa'], ['default', 'Varsayılan'], ['long', 'Uzun']].map(([v, l]) =>
            `<option value="${v}" ${prefs.msg_vibrate === v ? 'selected' : ''}>${l}</option>`).join('')}
        </select>
        ${toggleHtml('Yüksek öncelikli bildirimler', 'Ekranın üst kısmında hızlı yanıtlı WhatsApp tarzı bildirim kartı göster.', 'msg_high_priority', prefs.msg_high_priority)}
        ${toggleHtml('Bildirimde mesaj önizlemesi göster', 'Gelen şifreli mesajları cihazda çözerek bildirimde okunabilir olarak göster.', 'notification_show_preview', prefs.notification_show_preview !== false)}
        ${toggleHtml('Tepki bildirimleri', 'Mesajlarınıza gelen emoji tepkilerinde bildir.', 'reaction_notifications', prefs.reaction_notifications)}
        <div class="wp-section-cap">Odak Modu · Sessiz Saatler</div>
        ${toggleHtml('Sessiz saatleri etkinleştir', 'Belirlediğiniz saat aralığında mesaj seslerini ve üst bildirim kartlarını susturur.', 'quiet_hours_enabled', Boolean(prefs.quiet_hours_enabled))}
        <div style="display:flex; gap:10px; margin-top:8px;">
          <div style="flex:1;">
            <label class="field-label" for="wp-quiet-start" style="margin-top:0;">Başlangıç</label>
            <input type="time" id="wp-quiet-start" value="${esc(prefs.quiet_hours_start || '23:00')}" data-wp-change="set-pref" data-arg="quiet_hours_start">
          </div>
          <div style="flex:1;">
            <label class="field-label" for="wp-quiet-end" style="margin-top:0;">Bitiş</label>
            <input type="time" id="wp-quiet-end" value="${esc(prefs.quiet_hours_end || '08:00')}" data-wp-change="set-pref" data-arg="quiet_hours_end">
          </div>
        </div>
        ${toggleHtml('Sessiz saatlerde acil aramalara izin ver', 'Odak modundayken gelen sesli/görüntülü aramalar çalmaya devam eder.', 'quiet_hours_allow_calls', prefs.quiet_hours_allow_calls !== false)}
        <div class="wp-section-cap">Gruplar</div>
        <div class="wp-tone-row">
          <div style="flex:1;">
            <label class="field-label" style="margin-top:0;">Grup bildirim sesi</label>
            <select class="wp-select" data-wp-change="set-pref" data-arg="group_tone">
              ${NOTIFICATION_TONES.map((tn) => `<option value="${tn.id}" ${prefs.group_tone === tn.id ? 'selected' : ''}>${esc(tn.label)}</option>`).join('')}
            </select>
          </div>
          <button type="button" class="wp-pill-btn" data-wp-action="preview-tone" data-arg="group_tone">▶ Dinle</button>
        </div>
        <div class="wp-section-cap">Aramalar</div>
        <div class="wp-tone-row">
          <div style="flex:1;">
            <label class="field-label" style="margin-top:0;">Zil sesi</label>
            <select class="wp-select" data-wp-change="set-pref" data-arg="call_ringtone">
              ${CALL_RINGTONES.map((tn) => `<option value="${tn.id}" ${prefs.call_ringtone === tn.id ? 'selected' : ''}>${esc(tn.label)}</option>`).join('')}
            </select>
          </div>
          <button type="button" class="wp-pill-btn" data-wp-action="preview-tone" data-arg="call_ringtone">▶ Dinle</button>
        </div>
        <div style="display:flex; gap:8px; margin-top:16px;">
          <button type="button" class="btn btn-primary" style="margin-top:0;" data-wp-action="enable-push">Tarayıcı Bildirim İzni Ver</button>
          <button type="button" class="btn btn-secondary" style="margin-top:0;" data-wp-action="reset-notifications">Sıfırla</button>
        </div>`;
      return;
    }

    // ---- 9. DEPOLAMA VE VERİLER ----
    if (route === 'storage') {
      setDetailTitle('Depolama ve veriler');
      const est = await estimateStorageUsage();
      const queued = await ctx.listOfflineOutbox();
      const ns = prefs.net_stats || {};
      box.innerHTML = `
        ${subRowHtml('Depolamayı yönet', `${fmtBytes(est.usageBytes)} kullanılıyor · ${queued.length} bekleyen çevrimdışı mesaj`, 'storage:manage')}
        ${subRowHtml('Ağ kullanımı', `${ns.sent_messages || 0} gönderilen · ${ns.recv_messages || 0} alınan mesaj`, 'storage:network')}
        ${toggleHtml('Aramalar için daha az veri kullan', 'WebRTC ses/görüntü bit hızını düşürerek mobil veri tasarrufu sağlar.', 'use_less_data_calls', prefs.use_less_data_calls)}
        ${subRowHtml('Proxy', prefs.proxy_enabled && prefs.proxy_host ? `Aktif: ${prefs.proxy_host}` : 'Kapalı', 'storage:proxy')}
        <div class="wp-section-cap">Medya Kalitesi ve Otomatik İndirme</div>
        ${subRowHtml('Medya yükleme kalitesi', prefs.media_upload_quality === 'hd' ? 'HD Kalite' : 'Standart Kalite', 'storage:autodownload')}
        ${subRowHtml('Otomatik indirme kuralları', 'Mobil veri, Wi-Fi ve dolaşım ayarları', 'storage:autodownload')}`;
      return;
    }

    if (route === 'storage:manage') {
      setDetailTitle('Depolamayı yönet');
      const est = await estimateStorageUsage();
      const queued = await ctx.listOfflineOutbox();
      const pct = est.quotaBytes ? Math.min(100, Math.max(2, Math.round((est.usageBytes / est.quotaBytes) * 100))) : 5;
      box.innerHTML = `
        <div class="wp-info-banner">
          <strong>Kullanılan Depolama: ${fmtBytes(est.usageBytes)}</strong>
          <div class="wp-t-sub">Tarayıcı kotası: ${est.quotaBytes ? fmtBytes(est.quotaBytes) : 'Dinamik'} · Çevrimdışı kuyruk: ${queued.length} mesaj</div>
          <div class="wp-bar-track"><div class="wp-bar-fill" style="width:${pct}%;"></div></div>
        </div>
        ${queued.map((item, index) => `
          <div class="wp-device-row">
            <div class="wp-t-sub">#${index + 1} &middot; ${esc(new Date(item.created_at).toLocaleString('tr-TR'))}</div>
            <button type="button" class="btn btn-secondary" data-wp-action="cancel-outbox-wp" data-arg="${esc(item.id)}">Kuyruktan kaldır</button>
          </div>`).join('')}
        <button type="button" class="btn btn-primary" data-wp-action="flush-outbox-wp">Çevrimdışı Kuyruğu Şimdi Gönder (${queued.length})</button>
        <button type="button" class="btn btn-secondary" data-wp-action="clear-media-cache">Şifreli Medya Önbelleğini Temizle</button>`;
      return;
    }

    if (route === 'storage:network') {
      setDetailTitle('Ağ kullanımı');
      const ns = prefs.net_stats || {};
      box.innerHTML = `
        <div class="q-stat-grid">
          <div class="q-stat"><div class="q-stat-label">Gönderilen Mesaj</div><div class="q-stat-val">${ns.sent_messages || 0}</div></div>
          <div class="q-stat"><div class="q-stat-label">Alınan Mesaj</div><div class="q-stat-val">${ns.recv_messages || 0}</div></div>
          <div class="q-stat"><div class="q-stat-label">Gönderilen Medya</div><div class="q-stat-val">${ns.media_sent_kb || 0} KB</div></div>
          <div class="q-stat"><div class="q-stat-label">QRNG Entropi Çağrısı</div><div class="q-stat-val">${ns.qrng_calls || 1}</div></div>
        </div>
        <button type="button" class="btn btn-secondary" data-wp-action="reset-net-stats">İstatistikleri Sıfırla</button>`;
      return;
    }

    if (route === 'storage:proxy') {
      setDetailTitle('Proxy');
      box.innerHTML = `
        <p class="hint">Web tarayıcıları güvenlik gereği HTTP/SOCKS proxy yönlendirmesini işletim sistemi seviyesinde yönetir. Bu alan yalnızca kurumsal aktarım tercihini kaydeder.</p>
        ${toggleHtml('Proxy kullan', 'Özel aktarım sunucusu yapılandırması', 'proxy_enabled', prefs.proxy_enabled)}
        <label class="field-label" for="wp-proxy-host">Proxy Sunucu Adresi</label>
        <input type="text" id="wp-proxy-host" placeholder="proxy.sirket.com:443" value="${esc(prefs.proxy_host || '')}">
        <button type="button" class="btn btn-primary" data-wp-action="save-proxy">Proxy Ayarını Kaydet</button>`;
      return;
    }

    if (route === 'storage:autodownload') {
      setDetailTitle('Medya kalitesi ve otomatik indirme');
      const renderDlGroup = (key, title) => {
        const obj = prefs[key] || {};
        return `
          <h3>${title}</h3>
          <div class="wp-dl-grid">
            ${[['photo', 'Fotoğraflar'], ['audio', 'Ses'], ['video', 'Videolar'], ['doc', 'Belgeler']].map(([m, lbl]) => `
              <label class="wp-dl-item">
                <input type="checkbox" data-wp-change="toggle-autodl" data-arg="${key}|${m}" ${obj[m] ? 'checked' : ''}>
                <span>${lbl}</span>
              </label>`).join('')}
          </div>`;
      };
      box.innerHTML = `
        <h3>Medya yükleme kalitesi</h3>
        ${radioGroupHtml('media_upload_quality', prefs.media_upload_quality || 'hd', [
          { val: 'standard', label: 'Standart kalite', sub: 'Daha hızlı gönderim, daha az veri' },
          { val: 'hd', label: 'HD kalite', sub: 'Yüksek çözünürlüklü E2EE dosya eki' },
        ])}
        ${renderDlGroup('auto_dl_mobile', 'Mobil veri kullanırken')}
        ${renderDlGroup('auto_dl_wifi', 'Wi-Fi ağına bağlıyken')}
        ${renderDlGroup('auto_dl_roaming', 'Dolaşımdayken (Roaming)')}`;
      return;
    }

    // ---- 10. ERİŞİLEBİLİRLİK ----
    if (route === 'accessibility') {
      setDetailTitle('Erişilebilirlik');
      box.innerHTML = `
        ${toggleHtml('Kontrastı artır', 'Metin, kenarlık ve butonlarda WCAG AAA yüksek kontrastlı görünüm uygular.', 'high_contrast', prefs.high_contrast)}
        ${toggleHtml('Animasyonları azalt', 'Geçiş efektlerini, hareketli çıkartmaları ve nabız animasyonlarını durdurur.', 'reduce_motion_db', !!u.reduce_motion)}
        ${toggleHtml('Büyük dokunma alanları', 'Buton ve satır yüksekliklerini artırarak kolay tıklama sağlar.', 'large_targets', prefs.large_targets)}
        ${toggleHtml('Ekran okuyucu canlı duyurular', 'Gelen mesajları aria-live bölgesi üzerinden sesli okuyuculara bildirir.', 'screen_reader_live', prefs.screen_reader_live)}
        <h3>Yazı tipi boyutu</h3>
        <div class="choice-row">
          <button type="button" class="${(u.font_scale || 'normal') === 'normal' ? 'active' : ''}" data-wp-action="set-font-db" data-arg="normal">Normal</button>
          <button type="button" class="${u.font_scale === 'large' ? 'active' : ''}" data-wp-action="set-font-db" data-arg="large">Büyük</button>
          <button type="button" class="${u.font_scale === 'xlarge' ? 'active' : ''}" data-wp-action="set-font-db" data-arg="xlarge">Çok Büyük</button>
        </div>`;
      return;
    }

    // ---- 11. UYGULAMA DİLİ ----
    if (route === 'language') {
      setDetailTitle('Uygulama dili');
      const cur = u.app_language || 'tr';
      box.innerHTML = `
        ${toggleHtml('Cihaz dilini kullan (Otomatik)', 'Tarayıcı dilinize göre otomatik seçer.', 'use_device_language', prefs.use_device_language)}
        <div class="wp-radio-group" style="margin-top:12px;">
          ${LANGUAGES.map((l) => `
            <label class="wp-radio-row ${l.code === cur ? 'active' : ''}" data-wp-action="set-lang-db" data-arg="${l.code}">
              <input type="radio" name="app-lang" ${l.code === cur ? 'checked' : ''}>
              <div class="wp-t-title">${l.flag} ${esc(l.label)}</div>
            </label>`).join('')}
        </div>`;
      return;
    }

    // ---- 11.5 UYGULAMA GÜNCELLEMELERİ (IN-APP UPDATER) ----
    if (route === 'updates') {
      setDetailTitle('Uygulama güncellemeleri');
      const installed = getInstalledVersionInfo();
      if (!cachedUpdateState) {
        try {
          cachedUpdateState = await checkForAppUpdates({ channel: prefs.update_channel || 'stable', seedBaseline: true });
        } catch (err) {
          cachedUpdateState = {
            error: err?.message || 'Sunucu erişilemedi',
            installed,
            latest_version: APP_VERSION,
            apk: {
              filename: `quantro-messenger-v${APP_VERSION}.apk`,
              url: `/downloads/quantro-messenger-v${APP_VERSION}.apk`,
              size_label: '52.8 KB',
              min_android: 'Android 8.0+ (API 26)',
              sha256: '',
            },
            releases: [],
            update_available: false,
          };
        }
      }
      const swState = await checkPwaServiceWorkerUpdate();
      swUpdateWaiting = Boolean(swState.hasWaiting);

      const upd = cachedUpdateState;
      const apk = upd.apk || {};
      const ota = upd.ota || {};
      const hasOta = Boolean(upd.ota_update_available || swUpdateWaiting);
      const hasApk = Boolean(upd.apk_update_available);
      const hasNew = hasOta || hasApk;
      hasPendingUpdate = hasNew;
      if (typeof window !== 'undefined') {
        document.getElementById('settings-update-dot')?.classList.toggle('hidden', !hasNew);
        document.getElementById('bn-settings-update-dot')?.classList.toggle('hidden', !hasNew);
      }
      const isNative = isAndroidNativeBridge();
      const prog = updateProgress;
      const isDownloading = prog && (prog.status === 'downloading' || prog.status === 'verifying');
      const shaShort = apk.sha256 ? `${apk.sha256.slice(0, 14)}…${apk.sha256.slice(-10)}` : 'Doğrulanıyor';

      box.innerHTML = `
        <div class="upd-hero-card ${hasNew ? 'has-update' : ''}">
          <div class="upd-hero-top">
            <div class="wp-avatar-svg" style="width:52px;height:52px;">${buildAppIconSvg(prefs.app_icon || 'classic')}</div>
            <div class="upd-hero-meta">
              <div class="upd-hero-title">
                <span>Quantro Messenger</span>
                <span class="upd-status-pill ${hasNew ? 'new' : 'ok'}">${hasNew ? 'Yeni Güncelleme Hazır' : 'Güncel'}</span>
              </div>
              <div class="upd-hero-sub mono">Kurulu: v${esc(installed.version)} · En Son: v${esc(upd.latest_version || APP_VERSION)}</div>
              <div class="upd-platform-tag">${esc(installed.platformLabel)} · Yapı: ${esc(ota.build_id || `v${APP_VERSION}`)}</div>
            </div>
          </div>
          <div class="q-stat-grid" style="margin-top:14px;">
            <div class="q-stat"><div class="q-stat-label">Güncelleme Türü</div><div class="q-stat-val">Anlık OTA</div></div>
            <div class="q-stat"><div class="q-stat-label">Yeni APK Gerekir mi?</div><div class="q-stat-val">${hasApk && isNative ? 'İsteğe Bağlı' : 'Hayır ✓'}</div></div>
            <div class="q-stat"><div class="q-stat-label">Android Kabuk</div><div class="q-stat-val mono">${esc(apk.size_label || '52.8 KB')}</div></div>
            <div class="q-stat"><div class="q-stat-label">Son Kontrol</div><div class="q-stat-val">${upd.checked_at ? fmtDate(upd.checked_at) : 'Şimdi'}</div></div>
          </div>
          ${apk.sha256 ? `
            <div class="upd-sha-row">
              <span class="upd-sha-label">SHA-256</span>
              <code class="mono upd-sha-code">${esc(shaShort)}</code>
              <button type="button" class="wp-pill-btn" data-wp-action="copy-text" data-arg="${esc(apk.sha256)}">Kopyala</button>
            </div>` : ''}
        </div>

        <div id="wp-update-progress-box" class="upd-progress-box ${prog ? '' : 'hidden'}">
          <div class="upd-progress-head">
            <span id="wp-update-progress-msg">${esc(prog?.message || 'İndiriliyor...')}</span>
            <span id="wp-update-progress-pct" class="mono">${Number(prog?.percent || 0)}%</span>
          </div>
          <div class="wp-bar-track"><div id="wp-update-progress-fill" class="wp-bar-fill" style="width:${Number(prog?.percent || 0)}%;"></div></div>
          <div id="wp-update-progress-sub" class="wp-t-sub mono" style="margin-top:6px;">
            ${prog?.downloaded ? `${fmtUpdateBytes(prog.downloaded)}${prog.total ? ` / ${fmtUpdateBytes(prog.total)}` : ''}` : ''}
          </div>
        </div>

        <div class="upd-actions-stack">
          ${isDownloading
            ? '<button type="button" class="btn btn-secondary" data-wp-action="cancel-apk-download">İndirmeyi İptal Et</button>'
            : `<button type="button" class="btn btn-primary" data-wp-action="apply-ota-update">Uygulama İçi Güncelle (OTA · APK Gerektirmez)</button>`}
          <div style="display:flex; gap:8px; flex-wrap:wrap;">
            <button type="button" class="btn btn-secondary" style="margin-top:0; flex:1;" data-wp-action="check-updates-now">Güncellemeleri Denetle</button>
            <button type="button" class="btn btn-secondary" style="margin-top:0; flex:1;" data-wp-action="download-apk-update">${isNative ? 'Android Kabuk APK İndir' : `Android APK İndir (${esc(apk.size_label || '76.8 KB')})`}</button>
          </div>
          <a class="btn btn-secondary" style="display:block; text-align:center; text-decoration:none; margin-top:8px;" href="/downloads/quantro-messenger-latest.exe" download="quantro-messenger-latest.exe">Windows Kurulum Sihirbazı (.exe) İndir (32 KB)</a>
        </div>

        <div class="wp-info-banner" style="margin-top:12px;">
          <strong>Yeni APK İndirmeden Otomatik Güncelleme (OTA)</strong>
          <div class="wp-t-sub">Quantro Messenger'daki yeni özellikler, güvenlik yamaları ve arayüz iyileştirmeleri doğrudan uygulama içinden (OTA) indirilir ve saniyeler içinde etkinleşir. Yalnızca ilk Android kurulumunda veya yerel izin değişikliklerinde yeni APK gerekir.</div>
        </div>

        <div class="wp-section-cap">Güncelleme Tercihleri</div>
        ${toggleHtml('Otomatik güncelleme kontrolü', 'Uygulama açılışında yeni sürüm olup olmadığını arka planda denetler.', 'auto_check_updates', prefs.auto_check_updates !== false)}
        <h3>Sürüm Kanalı</h3>
        <div class="choice-row">
          <button type="button" class="${(prefs.update_channel || 'stable') === 'stable' ? 'active' : ''}" data-wp-action="set-update-channel" data-arg="stable">Kararlı (Stable)</button>
          <button type="button" class="${prefs.update_channel === 'beta' ? 'active' : ''}" data-wp-action="set-update-channel" data-arg="beta">Beta Erken Erişim</button>
        </div>

        <div class="wp-section-cap">Sürüm Geçmişi (Changelog)</div>
        ${(upd.releases || []).length ? (upd.releases || []).map((rel, idx) => `
          <div class="q-card upd-release-card">
            <div class="q-card-title">
              <span>v${esc(rel.version)} — ${esc(rel.title)}</span>
              ${idx === 0 ? '<span class="wp-badge ok">Son Sürüm</span>' : `<span class="mono" style="font-size:11px; color:var(--muted);">${esc(rel.date || '')}</span>`}
            </div>
            <ul class="upd-release-list">
              ${(rel.highlights || []).map((h) => `<li>${esc(h)}</li>`).join('')}
            </ul>
          </div>`).join('') : '<p class="hint">Sürüm geçmişi bilgisi alınamadı.</p>'}

        <div class="upd-footer-links">
          <a class="wp-pill-btn" href="${esc(upd.landing_url || '/tanitim/')}" target="_blank" rel="noopener noreferrer">Tanıtım Sitesi & APK Merkezi ↗</a>
        </div>`;
      return;
    }

    // ---- 12. YARDIM VE GERİ BİLDİRİM ----
    if (route === 'help') {
      setDetailTitle('Yardım ve geri bildirim');
      box.innerHTML = `
        ${subRowHtml('Yardım Merkezi', 'Sık sorulan sorular ve Quantum RSA rehberi', 'help:faq')}
        ${subRowHtml('Bize ulaşın', 'Hata bildir, öneri veya güvenlik geri bildirimi gönder', 'help:contact')}
        ${subRowHtml('Kötüye Kullanım / İhlal Bildir', 'Spam, taciz veya güvenlik ihlali raporla', 'help:report')}
        ${subRowHtml('Koşullar ve KVKK Gizlilik İlkesi', '6698 sayılı KVKK Aydınlatma Metni & Kullanım Koşulları', 'help:terms')}
        ${subRowHtml('Güvenlik Denetim Günlüğü', 'Hesabınızdaki giriş, cihaz ve kilit olayları (Audit Log)', 'help:audit', 'Canlı')}
        ${subRowHtml('Sistem Sağlığı, ML-KEM-768 & SLA Metrikleri', 'Canlı şifreleme gecikmesi, WebSocket/SSE hattı ve hata oranı', 'help:sla', 'SLA')}
        ${subRowHtml('Uygulama güncellemeleri', 'Yeni sürüm denetle ve uygulama içi OTA güncelle', 'updates', 'v24.0')}
        ${subRowHtml('Uygulama bilgisi', 'Quantro Messenger v24.0.0 · Sovereign Post-Kuantum', 'help:info')}`;
      return;
    }

    if (route === 'help:sla') {
      setDetailTitle('Sistem Sağlığı & SLA Metrikleri');
      const sla = getSlaSnapshot();
      box.innerHTML = `
        <div class="wp-info-banner">
          <strong>Gerçek NIST FIPS 203 ML-KEM-768 + Zero-Trust Gözlemlenebilirlik</strong>
          <div class="wp-t-sub">Tüm performans ve SLA ölçümleri kişisel veri veya mesaj içeriği olmadan yerelde hesaplanır.</div>
        </div>
        <div class="q-card">
          <div class="q-card-title"><span>Canlı Kriptografi & İletim Telemetrisi</span><span class="wp-badge ok">${esc(sla.transport.toUpperCase())}</span></div>
          <div class="wp-device-row"><div class="wp-t-title">Post-Kuantum (ML-KEM-768) İşlenen Mesaj</div><span class="mono">${sla.pqMessagesCount}</span></div>
          <div class="wp-device-row"><div class="wp-t-title">Şifreleme Gecikmesi (p50 / p95)</div><span class="mono">${sla.encryptP50Ms} ms / ${sla.encryptP95Ms} ms</span></div>
          <div class="wp-device-row"><div class="wp-t-title">Şifre Çözme Gecikmesi (p50 / p95)</div><span class="mono">${sla.decryptP50Ms} ms / ${sla.decryptP95Ms} ms</span></div>
          <div class="wp-device-row"><div class="wp-t-title">Yeniden Bağlanma / İstemci Hatası</div><span class="mono">${sla.reconnects} / ${sla.errors}</span></div>
          <div class="wp-device-row"><div class="wp-t-title">Oturum Çalışma Süresi</div><span class="mono">${sla.uptimeSec} sn</span></div>
        </div>
        <div class="q-card" style="margin-top:10px;">
          <div class="q-card-title"><span>On-Premise Sovereign Stack Hazır</span></div>
          <p class="hint" style="margin:0;">Kurum içi barındırma için repodaki <code>docker-compose.sovereign.yml</code> ile PostgreSQL 16 + Redis 7 + Kalıcı WebSocket Gateway (50K+ bağlantı) + <code>coturn</code> TLS TURN sunucusu tek komutla ayağa kalkar.</p>
        </div>`;
      return;
    }

    if (route === 'help:faq') {
      setDetailTitle('Yardım Merkezi');
      const faqs = [
        ['Mesajlarımı sunucu okuyabilir mi?', 'Hayır. Tüm mesajlar, anketler ve dosya ekleri cihazınızda RSA-OAEP-4096 + AES-256-GCM + Double Ratchet PFS ile şifrelenir. Sunucu yalnızca şifreli metin görür.'],
        ['Oturumum nasıl hatırlanıyor?', 'Sunucu tarafında AES-256-GCM ile şifrelenmiş HttpOnly + Secure + SameSite=Strict çerezi kullanılır. JavaScript bu çerezi okuyamaz; XSS ile çalınamaz.'],
        ['SQL Injection ve IDOR nasıl önleniyor?', 'Frontend hiçbir zaman doğrudan veritabanına bağlanmaz. Tüm çağrılar sunucu BFF API üzerinden %100 parametreli PL/pgSQL RPC fonksiyonlarına ve PostgreSQL FORCE ROW LEVEL SECURITY politikalarına gider.'],
        ['İki adımlı doğrulama PIN\'im güvende mi?', 'PIN\'iniz tarayıcınızda 100.000 turlu PBKDF2-SHA256 ile özetlenir; düz metin PIN asla saklanmaz.'],
      ];
      box.innerHTML = faqs.map(([q, a]) => `
        <div class="q-card">
          <div class="q-card-title"><span>${esc(q)}</span></div>
          <p class="hint" style="margin:0;">${esc(a)}</p>
        </div>`).join('');
      return;
    }

    if (route === 'help:contact') {
      setDetailTitle('Bize ulaşın');
      box.innerHTML = `
        <label class="field-label" for="wp-fb-cat">Kategori</label>
        <select id="wp-fb-cat" class="wp-select">
          <option value="feature">Özellik Önerisi</option>
          <option value="bug">Hata Bildirimi</option>
          <option value="security">Güvenlik Bildirimi</option>
          <option value="account">Hesap Sorunu</option>
          <option value="other">Diğer</option>
        </select>
        <label class="field-label" for="wp-fb-msg">Açıklamanız</label>
        <textarea id="wp-fb-msg" rows="5" maxlength="2000" placeholder="Nasıl yardımcı olabiliriz? (en az 5 karakter)"></textarea>
        <label class="wp-toggle-row" style="margin-top:8px;">
          <span class="wp-t-title">Anonim teknik sürüm bilgisini ekle</span>
          <input type="checkbox" id="wp-fb-diag" class="wp-switch" checked>
        </label>
        <button type="button" class="btn btn-primary" data-wp-action="submit-feedback">Geri Bildirimi Gönder</button>`;
      return;
    }

    if (route === 'help:report') {
      setDetailTitle('Kötüye Kullanım Bildir');
      box.innerHTML = `
        <p class="hint">Uçtan uca şifreli içerikler sunucu tarafından okunamaz; bildiriminizle birlikte ilettiğiniz açıklama güvenlik ekibi incelemesine alınır ve denetim günlüğüne işlenir.</p>
        <label class="field-label" for="wp-abuse-reason">İhlal Kategorisi</label>
        <select id="wp-abuse-reason" class="wp-select">
          <option value="spam">Spam veya İstenmeyen Mesaj</option>
          <option value="harassment">Taciz veya Tehdit</option>
          <option value="impersonation">Kimlik Taklidi</option>
          <option value="malware">Zararlı Bağlantı / Dosya</option>
          <option value="illegal">Yasadışı İçerik</option>
          <option value="other">Diğer</option>
        </select>
        <label class="field-label" for="wp-abuse-details">Olay Açıklaması</label>
        <textarea id="wp-abuse-details" rows="5" maxlength="1000" placeholder="Kullanıcı adı, tarih ve kısa detay belirtin (en az 5 karakter)"></textarea>
        <button type="button" class="btn btn-primary" data-wp-action="submit-abuse-report">İhlal Bildirimini Gönder</button>`;
      return;
    }

    if (route === 'help:terms') {
      setDetailTitle('Koşullar ve KVKK İlkesi');
      box.innerHTML = `
        <div class="q-card">
          <div class="q-card-title"><span>6698 Sayılı KVKK & GDPR Aydınlatma Metni</span></div>
          <p class="hint"><strong>1. Sıfır Bilgi (Zero-Knowledge) E2EE:</strong> Mesaj metinleri, yanıtlar ve medya dosyaları yalnızca kullanıcı cihazlarında üretilen RSA-OAEP-4096 + ECDH P-256 + AES-256-GCM anahtarları ile şifrelenir. Sunucu düz metin içeriğe erişemez.<br><br>
          <strong>2. İşlenen Asgari Meta Veriler:</strong> Hesap oluşturma ve teslimat için yalnızca telefon/kullanıcı adı, genel şifreleme anahtarı (public key), oda üyelikleri ve şifreli oturum tanımlayıcıları işlenir.<br><br>
          <strong>3. Veri Saklama ve Otomatik İmha:</strong> Süreli mesajlar, süresi dolmuş hikayeler (24 saat) ve çağrı sinyalleri zamanlanmış sunucu temizliği ile otomatik silinir.<br><br>
          <strong>4. KVKK Madde 11 Haklarınız:</strong> İstediğiniz an <em>Hesap → Hesap bilgilerini talep et</em> ile verilerinizi JSON olarak dışa aktarabilir, <em>Diğer Tüm Oturumları Sonlandır</em> ile erişimi iptal edebilir veya <em>Hesabımı sil</em> ile tüm kayıtlarınızı kalıcı olarak silebilirsiniz.</p>
        </div>
        <div class="q-card" style="margin-top:10px;">
          <div class="q-card-title"><span>Kullanım Koşulları & Topluluk Kuralları</span></div>
          <p class="hint">Spam, otomatik kötüye kullanım, kimlik taklidi ve yasa dışı içerik paylaşımı yasaktır. İhlalleri <em>Yardım → Kötüye Kullanım Bildir</em> üzerinden raporlayabilirsiniz.</p>
        </div>`;
      return;
    }

    if (route === 'help:audit') {
      setDetailTitle('Güvenlik Denetim Günlüğü');
      let logs = cachedAudit || [];
      if (!ctx.isDemoMode()) {
        try {
          const r = await ctx.apiFetch('/api/settings?resource=audit');
          logs = r.logs || [];
          cachedAudit = logs;
        } catch { /* ignore */ }
      }
      box.innerHTML = `
        <p class="hint">Hesabınızda gerçekleşen son güvenlik olayları (yalnızca sizin oturumunuz görebilir — değiştirilemez append-only kayıt).</p>
        ${logs.length ? logs.map((l) => `
          <div class="wp-device-row">
            <div>
              <div class="wp-t-title mono">${esc(l.action)}</div>
              <div class="wp-t-sub">${fmtDate(l.created_at)}</div>
            </div>
            <span class="wp-badge ok">Doğrulandı</span>
          </div>`).join('') : '<p class="hint">Henüz güvenlik olayı kaydı yok.</p>'}`;
      return;
    }

    if (route === 'help:info') {
      setDetailTitle('Uygulama bilgisi');
      let health = null;
      try {
        const resp = await fetch('/api/health', { cache: 'no-store' });
        health = await resp.json();
      } catch { /* ignore */ }
      box.innerHTML = `
        <div class="wp-qr-card">
          <div class="wp-avatar-svg" style="width:76px;height:76px;">${buildAppIconSvg(prefs.app_icon || 'classic')}</div>
          <div class="wp-qr-name">Quantro Messenger</div>
          <div class="wp-qr-sub mono">Sürüm ${esc(health?.version || '7.0.0')} · Zero-Trust Quantum RSA</div>
          <div class="q-stat-grid" style="width:100%; margin-top:12px;">
            <div class="q-stat"><div class="q-stat-label">Veritabanı</div><div class="q-stat-val">${health?.database_configured ? 'Bağlı' : 'Demo'}</div></div>
            <div class="q-stat"><div class="q-stat-label">CSP Politikası</div><div class="q-stat-val">script-src 'self'</div></div>
            <div class="q-stat"><div class="q-stat-label">Şifreleme</div><div class="q-stat-val">RSA-4096 + PFS</div></div>
            <div class="q-stat"><div class="q-stat-label">Oturum</div><div class="q-stat-val">HttpOnly AES-GCM</div></div>
          </div>
          <button type="button" class="btn btn-primary" style="margin-top:14px; width:100%;" data-wp-action="nav" data-arg="updates">Güncellemeleri Denetle & APK İndir</button>
        </div>`;
      return;
    }

    // ---- 13. KİŞİ DAVET ET ----
    if (route === 'invite') {
      setDetailTitle('Kişi davet et');
      const link = `${window.location.origin}/?invite=${encodeURIComponent(u.username || 'quantro')}`;
      const inviteText = `Kuantum RSA-4096 uçtan uca şifreli Quantro Messenger'a katıl: ${link}`;
      let contacts = [];
      if (!ctx.isDemoMode()) {
        try { contacts = (await ctx.apiFetch('/api/rooms?resource=contacts')).contacts || []; } catch { /* ignore */ }
      }
      const unregistered = contacts.filter((c) => !c.is_registered);
      box.innerHTML = `
        <div class="wp-qr-card">
          <div class="wp-t-title">Arkadaşlarını Quantro'ya Davet Et</div>
          <div class="wp-qr-frame">${generateOfflineQrSvg(link, 160)}</div>
          <div class="wp-readonly-box mono" style="width:100%; font-size:12px;">${esc(link)}</div>
          <div style="display:flex; gap:8px; width:100%;">
            <button type="button" class="btn btn-primary" style="margin-top:0;" data-wp-action="copy-text" data-arg="${esc(inviteText)}">Daveti Kopyala</button>
            <button type="button" class="btn btn-secondary" style="margin-top:0;" data-wp-action="share-link" data-arg="${esc(link)}">Paylaş</button>
          </div>
        </div>
        <h3>Rehberden Davet Et (${unregistered.length})</h3>
        ${unregistered.length ? unregistered.map((c) => `
          <div class="wp-device-row">
            <div>
              <div class="wp-t-title">${esc(c.saved_name)}</div>
              <div class="wp-t-sub">${esc(c.phone)}</div>
            </div>
            <button type="button" class="wp-pill-btn" data-wp-action="copy-text" data-arg="${esc(inviteText)}">Davet Et</button>
          </div>`).join('') : '<p class="hint">Rehberinizdeki tüm kayıtlı kişiler zaten Quantro kullanıyor veya henüz kişi eklenmemiş.</p>'}`;
      return;
    }

    // ---- 14. KUANTUM RSA GÜVENLİK ----
    if (route === 'quantum') {
      setDetailTitle('Kuantum RSA Güvenlik');
      const bits = ctx.getModulusLength();
      box.innerHTML = `
        <div class="wp-info-banner" style="margin-bottom:12px;">
          <strong>Cihaz Değişikliği & Anahtar Yedeği</strong>
          <div class="wp-t-sub">Uçtan uca şifreleme anahtarlarınız yalnızca bu cihazda saklanır. Telefon değiştirir veya tarayıcı verilerini temizlerseniz eski mesajlarınızı okuyabilmek için anahtar yedeğinizi indirip güvenli bir yerde saklayın.</div>
        </div>
        <div class="q-card" style="margin-bottom:14px;">
          <div class="q-card-title"><span>Şifreli Bulut Anahtar Yedeği</span><span class="wp-badge ok">Zero-Knowledge</span></div>
          <p class="hint" style="margin:6px 0 8px;">Anahtarınız tarayıcınızda 310.000 turlu PBKDF2-SHA256 + AES-256-GCM ile şifrelenir. Sunucu parolanızı veya özel anahtarınızı asla göremez.</p>
          <label class="field-label" for="cloud-vault-pass">Kurtarma Parolası (en az 8 karakter)</label>
          <input type="password" id="cloud-vault-pass" minlength="8" maxlength="128" autocomplete="new-password" placeholder="Güçlü bir kurtarma parolası girin">
          <div style="display:flex; gap:8px; flex-wrap:wrap; margin-top:10px;">
            <button type="button" class="btn btn-primary" style="margin-top:0; flex:1;" data-action="cloud-vault-save">Buluta Yedekle</button>
            <button type="button" class="btn btn-secondary" style="margin-top:0; flex:1;" data-action="cloud-vault-restore">Buluttan Geri Yükle</button>
          </div>
          <button type="button" class="link-btn" style="color:var(--danger); margin-top:8px;" data-action="cloud-vault-delete">Bulut Yedeğini Sil</button>
          <div id="cloud-vault-status" class="hint" style="margin-top:6px;"></div>
        </div>
        <h3>RSA Anahtar Boyutu</h3>
        <div class="choice-row">
          <button type="button" class="${bits === 4096 ? 'active' : ''}" data-action="switch-rsa" data-arg="4096">4096-bit</button>
          <button type="button" class="${bits === 2048 ? 'active' : ''}" data-action="switch-rsa" data-arg="2048">2048-bit</button>
        </div>
        <button type="button" class="btn btn-primary" data-action="export-rsa">RSA Anahtar Yedeğini İndir (.json)</button>
        <input type="file" id="rsa-import-file" accept="application/json" style="margin-top:12px;">
        <button type="button" class="btn btn-secondary" data-action="import-rsa">Anahtarı İçe Aktar</button>
        <button type="button" class="btn btn-secondary" data-wp-action="open-inspector-from-settings">Canlı BB84 & Güvenlik Numarası Denetimi</button>
        <div id="qrsa-settings-status" class="hint"></div>`;
      return;
    }

    // ---- 15. REHBER ----
    if (route === 'contacts') {
      setDetailTitle('Rehber');
      let contacts = [];
      if (!ctx.isDemoMode()) {
        try { contacts = (await ctx.apiFetch('/api/rooms?resource=contacts')).contacts || []; } catch { /* ignore */ }
      }
      const cachedDevice = Array.isArray(ctx.getCachedDeviceContacts?.()) ? ctx.getCachedDeviceContacts() : [];
      box.innerHTML = `
        <div class="wp-card" style="margin-bottom:14px;">
          <div class="wp-t-title" style="margin-bottom:4px;">Cihaz Rehberi Otomatik Eşitleme</div>
          <div class="wp-t-sub" style="margin-bottom:10px;">Cihazındaki veya Google/iCloud rehber dosyasındaki (.vcf / .csv) tüm numaralar sisteme otomatik aktarılır ve Quantro kullananlar Gmail/kullanıcı adlarıyla eşleştirilir.</div>
          <div style="display:flex; gap:8px; flex-wrap:wrap;">
            <button type="button" class="btn btn-primary" style="margin:0;flex:1;" data-wp-action="sync-device-contacts-wp">Rehberi Otomatik Aktar</button>
            <button type="button" class="btn btn-secondary" style="margin:0;" data-wp-action="import-contacts-file-wp">.vcf / .csv İçe Aktar</button>
          </div>
          <div id="wp-device-contacts-list" style="margin-top:10px;">
            ${cachedDevice.length ? cachedDevice.slice(0, 40).map((d) => `
              <div class="wp-device-row">
                <div>
                  <div class="wp-t-title">${esc(d.name)} ${d.registered ? '<span class="wp-badge ok">Quantro</span>' : ''}</div>
                  <div class="wp-t-sub">${esc(d.phone)}${d.username ? ' · @' + esc(d.username) : ''}${d.email ? ' · ' + esc(d.email) : ''}</div>
                </div>
                <div style="display:flex; gap:6px;">
                  ${d.registered ? `<button type="button" class="wp-pill-btn active" data-wp-action="chat-with-contact" data-arg="${esc(d.phone)}">Mesaj</button>` : ''}
                </div>
              </div>`).join('') : ''}
          </div>
        </div>
        <h3>Yeni Kişi Ekle</h3>
        <input type="text" id="contact-name" placeholder="İsim Soyisim" maxlength="32">
        <input type="tel" id="contact-phone" placeholder="5xx xxx xx xx" style="margin-top:8px;">
        <label class="wp-check-row" style="display:flex;align-items:center;gap:8px;margin:10px 0 6px;font-size:13px;color:var(--muted);cursor:pointer;">
          <input type="checkbox" id="contact-save-device" checked>
          <span>Cihaz telefon rehberine de kaydet</span>
        </label>
        <button type="button" class="btn btn-primary" data-wp-action="save-contact-wp">Kişiyi Kaydet</button>
        <h3>Kişilerim (${contacts.length})</h3>
        ${contacts.length ? contacts.map((c) => `
          <div class="wp-device-row">
            <div>
              <div class="wp-t-title">${esc(c.saved_name)} ${c.is_registered ? '<span class="wp-badge ok">Quantro</span>' : ''}</div>
              <div class="wp-t-sub">${esc(c.phone)}${c.username ? ' · @' + esc(c.username) : ''}${c.email ? ' · ' + esc(c.email) : ''}</div>
            </div>
            <div style="display:flex; gap:6px; flex-wrap:wrap;">
              ${c.is_registered ? `<button type="button" class="wp-pill-btn active" data-wp-action="chat-with-contact" data-arg="${esc(c.phone)}">Mesaj</button>` : ''}
              <button type="button" class="wp-pill-btn" data-wp-action="save-existing-to-device-wp" data-arg="${esc(c.phone)}|${esc(c.saved_name)}">Telefona Kaydet</button>
              <button type="button" class="wp-pill-btn danger" data-wp-action="delete-contact-wp" data-arg="${esc(c.phone)}">Sil</button>
            </div>
          </div>`).join('') : '<p class="hint">Henüz kayıtlı kişi yok.</p>'}`;
    }
  }

  // ---------------- Delegated Event Handlers (Zero Inline JS!) ----------------
  async function handleAction(action, arg) {
    const u = getUser() || {};
    const prefs = getPrefs();

    switch (action) {
      case 'toggle-search':
        searchOpen = !searchOpen;
        document.getElementById('wp-settings-search-bar')?.classList.toggle('hidden', !searchOpen);
        if (searchOpen) document.getElementById('wp-settings-search-input')?.focus();
        else { searchQuery = ''; renderRootList(); }
        return;
      case 'nav': return navigate(arg, true);
      case 'fill-about': {
        const el = document.getElementById('wp-prof-about');
        if (el) el.value = arg;
        return;
      }
      case 'clear-avatar':
        await ctx.updateProfileExt({ avatar_data: '' });
        toast('Profil fotoğrafı kaldırıldı');
        return renderRoute('profile_edit');
      case 'save-profile-ext': {
        const display_name = document.getElementById('wp-prof-name')?.value.trim();
        const username = document.getElementById('wp-prof-user')?.value.trim().replace(/^@+/, '');
        const about = document.getElementById('wp-prof-about')?.value.trim();
        try {
          await ctx.updateProfileExt({ display_name, username, about });
          toast('Profil güncellendi ✓');
          renderRootList();
        } catch (err) { toast(err.message, true); }
        return;
      }
      case 'copy-text':
        await navigator.clipboard?.writeText(arg);
        toast('Panoya kopyalandı ✓');
        return;
      case 'share-link':
        if (navigator.share) {
          try { await navigator.share({ title: 'Quantro Messenger', text: 'Quantro Messenger ile uçtan uca şifreli sohbet et', url: arg }); return; } catch { /* fallback */ }
        }
        await navigator.clipboard?.writeText(arg);
        toast('Link panoya kopyalandı ✓');
        return;
      case 'set-plan':
        try {
          await ctx.setSubscriptionPlan(arg);
          toast('Abonelik planı güncellendi ✓');
          return renderRoute('subscriptions');
        } catch (err) { toast(err.message, true); return; }
      case 'generate-device-code':
        activePairingCode = generatePairingCode();
        return renderRoute('devices');
      case 'register-this-device': {
        const dev = detectDeviceInfo();
        try {
          const r = await ctx.linkDevice({
            device_name: dev.name,
            platform: dev.platform,
            fingerprint: ctx.getIdentityFingerprint() || '',
            pairing_code: activePairingCode || '',
          });
          activePairingCode = null;
          if (r?.device) cachedDevices = [r.device, ...(cachedDevices || [])];
          toast('Cihaz güvenle bağlandı ✓');
          return renderRoute('devices');
        } catch (err) { toast(err.message, true); return; }
      }
      case 'revoke-device':
        try {
          await ctx.revokeDevice(arg);
          cachedDevices = (cachedDevices || []).filter((d) => d.id !== arg);
          toast('Cihaz oturumu kapatıldı ✓');
          return renderRoute('devices');
        } catch (err) { toast(err.message, true); return; }
      case 'revoke-all-devices': {
        const ok = await askConfirm({
          title: 'Diğer tüm oturumları sonlandır',
          message: 'Bu cihaz dışındaki tüm tarayıcı ve cihazların oturum çerezleri anında geçersiz kılınacak.',
          confirmLabel: 'Oturumları Kapat',
          danger: true,
        });
        if (!ok) return;
        try {
          if (!ctx.isDemoMode()) {
            await ctx.apiFetch('/api/auth', { method: 'POST', body: { action: 'revoke_all_sessions' } });
          }
          await ctx.revokeAllDevices();
          cachedDevices = [];
          toast('Diğer tüm oturumlar sunucu tarafında geçersiz kılındı.');
          return renderRoute('devices');
        } catch (err) { toast(err.message, true); return; }
      }
      case 'open-inspector-from-settings':
        closeAll();
        return ctx.openInspector();
      case 'add-passkey':
        try {
          const pk = await registerWebAuthnPasskey(u);
          await ctx.patchPrefs({ passkeys: [...(prefs.passkeys || []), pk] });
          toast('Geçiş anahtarı (Passkey) eklendi ✓');
          return renderRoute('account:passkeys');
        } catch (err) { toast(err.message, true); return; }
      case 'remove-passkey': {
        const next = (prefs.passkeys || []).filter((_, i) => i !== Number(arg));
        await ctx.patchPrefs({ passkeys: next });
        toast('Geçiş anahtarı kaldırıldı');
        return renderRoute('account:passkeys');
      }
      case 'save-email': {
        const email = document.getElementById('wp-rec-email')?.value.trim() || '';
        try {
          await ctx.updateProfileExt({ recovery_email: email });
          toast('Kurtarma e-postası kaydedildi ✓');
        } catch (err) { toast(err.message, true); }
        return;
      }
      case 'save-2fa-pin': {
        const p1 = document.getElementById('wp-2fa-pin')?.value.trim() || '';
        const p2 = document.getElementById('wp-2fa-pin2')?.value.trim() || '';
        if (!/^\d{6}$/.test(p1)) { toast('PIN tam olarak 6 rakam olmalıdır.', true); return; }
        if (p1 !== p2) { toast('PIN kodları eşleşmiyor.', true); return; }
        try {
          const hash = await hashPinPBKDF2(p1);
          await ctx.setTwoStepPin(hash);
          await ctx.patchPrefs({ two_step_enabled: true });
          toast('İki adımlı doğrulama PIN kodu etkinleştirildi ✓');
          return renderRoute('account:two_step');
        } catch (err) { toast(err.message, true); return; }
      }
      case 'disable-2fa-pin':
        try {
          await ctx.setTwoStepPin(null);
          await ctx.patchPrefs({ two_step_enabled: false });
          toast('İki adımlı doğrulama kapatıldı');
          return renderRoute('account:two_step');
        } catch (err) { toast(err.message, true); return; }
      case 'change-phone': {
        const oldP = ctx.normalizePhone(document.getElementById('wp-old-phone')?.value.trim());
        const newP = ctx.normalizePhone(document.getElementById('wp-new-phone')?.value.trim());
        if (!oldP || !newP) { toast('Geçerli telefon numaraları girin (5xx xxx xx xx).', true); return; }
        try {
          await ctx.changePhone(oldP, newP);
          toast('Telefon numaranız güncellendi ve oturum çerezi yenilendi ✓');
          return renderRoute('account');
        } catch (err) { toast(err.message, true); return; }
      }
      case 'download-account-info': {
        try {
          const report = await ctx.exportAccountInfo();
          const url = URL.createObjectURL(new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' }));
          const a = document.createElement('a');
          a.href = url; a.download = `quantro-hesap-bilgileri-${Date.now()}.json`;
          document.body.appendChild(a); a.click(); a.remove(); URL.revokeObjectURL(url);
          toast('KVKK / GDPR hesap raporu indirildi ✓');
        } catch (err) { toast(err.message, true); }
        return;
      }
      case 'add-new-account': {
        const saved = prefs.saved_accounts || [];
        if (u.identifier && !saved.some((a) => a.identifier === u.identifier)) {
          await ctx.patchPrefs({ saved_accounts: [...saved, { identifier: u.identifier, display_name: u.display_name }] });
        }
        closeAll();
        return ctx.logout();
      }
      case 'switch-account': {
        const [phone, name] = arg.split('|');
        closeAll();
        await ctx.logout();
        const nameEl = document.getElementById('auth-name');
        const idEl = document.getElementById('auth-id');
        if (nameEl) nameEl.value = name || '';
        if (idEl) idEl.value = (phone || '').replace(/^\+90/, '');
        toast('Hesap seçildi — giriş yapmak için Devam Et\'e basın');
        return;
      }
      case 'delete-account-confirm': {
        const typed = ctx.normalizePhone(document.getElementById('wp-del-phone')?.value.trim());
        if (!typed || typed !== u.identifier) { toast('Telefon numarası hesabınızla eşleşmiyor.', true); return; }
        const ok = await askConfirm({
          title: 'Hesabı kalıcı olarak sil',
          message: 'Hesabın, profilin ve tüm sohbet üyeliklerin kalıcı olarak silinecek.',
          confirmLabel: 'Hesabı Sil',
          danger: true,
        });
        if (!ok) return;
        try {
          await ctx.deleteAccount();
          closeAll();
        } catch (err) { toast(err.message, true); }
        return;
      }
      case 'block-phone': {
        const phone = ctx.normalizePhone(document.getElementById('wp-block-phone')?.value.trim());
        if (!phone) { toast('Geçerli telefon numarası girin (5xx xxx xx xx).', true); return; }
        try {
          await ctx.blockUser(phone);
          cachedBlocked = [{ blocked_phone: phone, created_at: new Date().toISOString() }, ...(cachedBlocked || []).filter((x) => x.blocked_phone !== phone)];
          toast(`${phone} engellendi`);
          return renderRoute('privacy:blocked');
        } catch (err) { toast(err.message, true); return; }
      }
      case 'unblock-phone':
        try {
          await ctx.unblockUser(arg);
          cachedBlocked = (cachedBlocked || []).filter((x) => x.blocked_phone !== arg);
          toast(`${arg} engeli kaldırıldı`);
          return renderRoute('privacy:blocked');
        } catch (err) { toast(err.message, true); return; }
      case 'enable-app-lock': {
        const pin = document.getElementById('wp-lock-pin')?.value.trim() || '';
        if (!/^\d{6}$/.test(pin)) { toast('Kilit PIN\'i tam olarak 6 rakam olmalıdır.', true); return; }
        const hash = await hashPinPBKDF2(pin);
        await ctx.patchPrefs({ app_lock_enabled: true, app_lock_pin_hash: hash });
        toast('Uygulama kilidi etkinleştirildi.');
        return renderRoute('privacy:app_lock');
      }
      case 'disable-app-lock':
        await ctx.patchPrefs({ app_lock_enabled: false, app_lock_pin_hash: '' });
        toast('Uygulama kilidi kapatıldı');
        return renderRoute('privacy:app_lock');
      case 'lock-now':
        closeAll();
        return ctx.lockAppNow();
      case 'create-list-wp': {
        const name = document.getElementById('wp-list-new-name')?.value.trim();
        if (!name || name.length < 2) { toast('Liste adı en az 2 karakter olmalıdır.', true); return; }
        try {
          await ctx.createList(name);
          toast('Liste oluşturuldu ✓');
          return renderRoute('lists');
        } catch (err) { toast(err.message, true); return; }
      }
      case 'edit-list-members':
        activeListEditId = activeListEditId === arg ? null : arg;
        return renderRoute('lists');
      case 'delete-list-wp':
        try {
          await ctx.deleteList(arg);
          toast('Liste silindi');
          return renderRoute('lists');
        } catch (err) { toast(err.message, true); return; }
      case 'set-wp':
        await ctx.setWallpaper(arg);
        toast('Duvar kağıdı uygulandı ✓');
        return renderRoute('chats:wallpaper');
      case 'clear-custom-wp':
        await ctx.patchPrefs({ custom_wallpaper: '' });
        ctx.applyPreferences();
        return renderRoute('chats:wallpaper');
      case 'export-encrypted-backup': {
        const pass = document.getElementById('wp-backup-pass')?.value || '';
        try {
          const payload = await ctx.collectBackupData();
          const bundle = await encryptBackupBundle(payload, pass);
          const url = URL.createObjectURL(new Blob([JSON.stringify(bundle, null, 2)], { type: 'application/json' }));
          const a = document.createElement('a');
          a.href = url; a.download = `quantro-yedek-${Date.now()}.qbackup`;
          document.body.appendChild(a); a.click(); a.remove(); URL.revokeObjectURL(url);
          await ctx.patchPrefs({ last_backup_at: new Date().toISOString() });
          toast('Şifreli .qbackup yedeği indirildi.');
          return renderRoute('chats:backup');
        } catch (err) { toast(err.message, true); return; }
      }
      case 'import-encrypted-backup': {
        const file = document.getElementById('wp-backup-file')?.files?.[0];
        const pass = document.getElementById('wp-restore-pass')?.value || '';
        if (!file) { toast('Önce bir .qbackup dosyası seçin.', true); return; }
        try {
          const parsed = JSON.parse(await file.text());
          const restored = await decryptBackupBundle(parsed, pass);
          await ctx.applyBackupData(restored);
          toast('Yedek başarıyla çözüldü ve geri yüklendi ✓');
        } catch (err) { toast('Geri yükleme başarısız: ' + (err.message || 'Yanlış parola'), true); }
        return;
      }
      case 'export-active-chat': {
        const txt = ctx.buildChatExportText();
        const url = URL.createObjectURL(new Blob([txt], { type: 'text/plain;charset=utf-8' }));
        const a = document.createElement('a');
        a.href = url; a.download = `quantro-sohbet-${Date.now()}.txt`;
        document.body.appendChild(a); a.click(); a.remove(); URL.revokeObjectURL(url);
        toast('Sohbet geçmişi dışa aktarıldı ✓');
        return;
      }
      case 'archive-all-chats': {
        const ok = await askConfirm({ title: 'Tüm sohbetleri arşivle', message: 'Aktif sohbetlerinin tamamı Arşivlenmiş klasörüne taşınacak.', confirmLabel: 'Arşivle' });
        if (!ok) return;
        try { await ctx.archiveAllChats(); toast('Tüm sohbetler arşivlendi.'); } catch (err) { toast(err.message, true); }
        return;
      }
      case 'clear-all-chats': {
        const ok = await askConfirm({ title: 'Tüm mesajları temizle', message: 'Gönderdiğin tüm mesaj içerikleri temizlenecek.', confirmLabel: 'Temizle', danger: true });
        if (!ok) return;
        try { await ctx.clearAllChats(); toast('Tüm mesajlarınız temizlendi.'); } catch (err) { toast(err.message, true); }
        return;
      }
      case 'delete-all-chats': {
        const ok = await askConfirm({ title: 'Tüm sohbetleri sil', message: 'Tüm sohbet odalarından ayrılıp sohbet listen temizlenecek.', confirmLabel: 'Hepsini Sil', danger: true });
        if (!ok) return;
        try { await ctx.deleteAllChats(); toast('Tüm sohbetler silindi.'); } catch (err) { toast(err.message, true); }
        return;
      }
      case 'ecdh-create-offer': {
        try {
          const code = generatePairingCode();
          activeTransferOffer = await createDeviceTransferOffer(code);
          toast('Ephemeral ECDH aktarım teklifi oluşturuldu.');
          return renderRoute('chats:transfer');
        } catch (err) { toast(err.message || 'Teklif üretilemedi.', true); return; }
      }
      case 'ecdh-encrypt-bundle': {
        const raw = document.getElementById('wp-ecdh-offer-in')?.value.trim() || '';
        if (!raw) { toast('Yeni cihazın ECDH teklif kodunu yapıştırın.', true); return; }
        try {
          const offer = JSON.parse(raw);
          const payload = await ctx.collectBackupData();
          const bundle = await encryptDeviceTransferBundle({
            payload,
            receiverPublicJwk: offer.pub,
            pairingCode: offer.code,
          });
          lastTransferBundle = JSON.stringify(bundle);
          toast('Veriler ephemeral ECDH + AES-256-GCM ile şifrelendi.');
          return renderRoute('chats:transfer');
        } catch (err) { toast('Teklif kodu geçersiz veya şifreleme başarısız.', true); return; }
      }
      case 'ecdh-decrypt-bundle': {
        if (!activeTransferOffer) { toast('Önce yeni cihazda ECDH teklifi üretin.', true); return; }
        const raw = document.getElementById('wp-ecdh-bundle-in')?.value.trim() || '';
        if (!raw) { toast('Şifreli aktarım paketini yapıştırın.', true); return; }
        try {
          const bundle = JSON.parse(raw);
          const restored = await decryptDeviceTransferBundle({
            bundle,
            receiverPrivateKey: activeTransferOffer.privateKey,
            pairingCode: activeTransferOffer.pairingCode,
          });
          await ctx.applyBackupData(restored);
          activeTransferOffer = null;
          toast('Veriler ECDH kanalıyla doğrulandı ve cihaza aktarıldı.');
          return renderRoute('chats:transfer');
        } catch { toast('Şifre çözme başarısız — eşleştirme kodu veya paket bozuk.', true); return; }
      }
      case 'link-google-account': {
        if (ctx.isDemoMode()) return toast('Demo modunda hesap bağlanamaz.', true);
        if (typeof ctx.linkGoogleAccount === 'function') {
          return ctx.linkGoogleAccount();
        }
        return toast('Google bağlama akışı başlatılamadı.', true);
      }
      case 'start-change-google-email': {
        if (ctx.isDemoMode()) return toast('Demo modunda Gmail değiştirilemez.', true);
        const curPw = document.getElementById('wp-change-gmail-pw')?.value || '';
        if (!curPw) {
          document.getElementById('wp-change-gmail-pw')?.focus();
          return toast('Gmail değiştirmek için mevcut hesap şifreni gir.', true);
        }
        if (typeof ctx.changeGoogleAccount === 'function') {
          return ctx.changeGoogleAccount(curPw);
        }
        return toast('Gmail değiştirme akışı başlatılamadı.', true);
      }
      case 'link-phone-account': {
        if (ctx.isDemoMode()) return toast('Demo modunda telefon bağlanamaz.', true);
        const raw = document.getElementById('wp-link-phone')?.value.trim() || '';
        const phone = ctx.normalizePhone(raw);
        if (!phone) return toast('Geçerli bir telefon numarası gir (5xx xxx xx xx).', true);
        const mergePass = document.getElementById('wp-link-merge-pass')?.value || '';
        try {
          const res = await ctx.apiFetch('/api/auth', {
            method: 'POST',
            body: { action: 'link_phone', phone, ...(mergePass ? { merge_password: mergePass } : {}) },
          });
          if (res?.user && typeof ctx.mergeUserState === 'function') {
            ctx.mergeUserState(res.user);
          }
          toast(res?.merged ? 'Eski telefon hesabın mevcut hesabınla birleştirildi!' : 'Telefon numaran hesabına bağlandı.');
          return renderRoute('account:linked_identities');
        } catch (err) {
          if (err?.code === 'PHONE_MERGE_PASSWORD_REQUIRED') {
            document.getElementById('wp-link-merge-wrap')?.classList.remove('hidden');
            document.getElementById('wp-link-merge-pass')?.focus();
          }
          return toast(err.message || 'Telefon bağlanamadı.', true);
        }
      }
      case 'save-account-password': {
        const curPass = document.getElementById('wp-cur-pass')?.value || '';
        const newPass = document.getElementById('wp-new-pass')?.value || '';
        const newPass2 = document.getElementById('wp-new-pass2')?.value || '';
        if (newPass.length < 6) return toast('Yeni şifre en az 6 karakter olmalıdır.', true);
        if (newPass !== newPass2) return toast('Yeni şifreler eşleşmiyor.', true);
        if (ctx.isDemoMode()) return toast('Demo modunda şifre kaydedilemez.', true);
        try {
          await ctx.apiFetch('/api/auth', { method: 'POST', body: { action: 'change_password', current_password: curPass, new_password: newPass } });
          toast('Hesap şifren başarıyla güncellendi.');
          return goBack();
        } catch (err) {
          return toast(err.message || 'Şifre güncellenemedi.', true);
        }
      }
      case 'set-theme-quick':
        await ctx.saveDbSettings({ theme: arg });
        renderRootList();
        return;
      case 'set-theme-db':
        await ctx.saveDbSettings({ theme: arg });
        return renderRoute('appearance');
      case 'set-chat-theme': {
        const th = CHAT_THEMES.find((x) => x.id === arg);
        if (!th) return;
        await ctx.saveDbSettings({ bubble_color: th.bubble });
        await ctx.patchPrefs({ chat_theme_preset: th.id });
        await ctx.setWallpaper(th.bg);
        toast(`${th.label} teması uygulandı.`);
        return renderRoute('appearance');
      }
      case 'set-app-icon':
        await ctx.patchPrefs({ app_icon: arg });
        applyDynamicAppIcon(arg);
        toast('Uygulama simgesi güncellendi.');
        return renderRoute('appearance');
      case 'set-font-db':
        await ctx.saveDbSettings({ font_scale: arg });
        return renderRoute(navStack[navStack.length - 1]?.route || 'accessibility');
      case 'set-lang-db':
        await ctx.patchPrefs({ use_device_language: false });
        await ctx.saveDbSettings({ app_language: arg });
        return renderRoute('language');
      case 'preview-tone': {
        const toneId = prefs[arg] || 'quantro_pulse';
        playSynthTone(toneId);
        return;
      }
      case 'enable-push': {
        if (typeof ctx.enableWebPush === 'function') {
          const res = await ctx.enableWebPush({ promptIfDefault: true, sendTest: true });
          if (res?.ok) {
            await ctx.saveDbSettings({ notifications_enabled: true });
            toast(res.nativeAndroid
              ? 'Android kilit ekranı ve arka plan bildirimleri etkinleştirildi'
              : 'Kilit ekranı ve arka plan push bildirimleri etkinleştirildi');
            return;
          }
          if (res?.reason === 'denied') {
            toast('Bildirim izni tarayıcı ayarlarından engellenmiş. Lütfen izin verin.', true);
            return;
          }
        }
        if (typeof Notification === 'undefined') { toast('Bu tarayıcı bildirimleri desteklemiyor.', true); return; }
        const perm = await Notification.requestPermission();
        if (perm === 'granted') {
          await ctx.saveDbSettings({ notifications_enabled: true });
          toast('Bildirim izni verildi');
        } else {
          toast('Bildirim izni reddedildi.', true);
        }
        return;
      }
      case 'reset-notifications':
        await ctx.patchPrefs({
          conversation_tones: true, reminders: true, msg_tone: 'quantro_pulse',
          msg_vibrate: 'default', msg_high_priority: true, reaction_notifications: true,
          group_tone: 'crystal', call_ringtone: 'ring_quantro',
        });
        toast('Bildirim ayarları varsayılana sıfırlandı ✓');
        return renderRoute('notifications');
      case 'cancel-outbox-wp': {
        const ok = await askConfirm({
          title: 'Yeniden deneme durdurulsun mu?',
          message: 'Bu cihazdaki bekleyen kayıt silinecek. Sunucuya ulaşan mesajlar geri alınmaz.',
          confirmLabel: 'Kuyruktan kaldır',
          danger: true,
        });
        if (!ok) return;
        const removed = await ctx.cancelOutbox(arg);
        toast(removed ? 'Kuyruktan kaldırıldı.' : 'Kayıt bulunamadı veya gönderim devam ediyor.');
        return renderRoute('storage:manage');
      }
      case 'flush-outbox-wp':
        {
          const result = await ctx.flushOutbox();
          if (!result) toast('Aktif bir internet oturumu gerekiyor.');
          else toast('Teslim edilen: ' + result.sent + ' / Bekleyen: ' + result.remaining);
          return renderRoute('storage:manage');
        }
      case 'clear-media-cache':
        ctx.clearDecryptedMediaCache();
        toast('Şifreli medya önbelleği temizlendi ✓');
        return renderRoute('storage:manage');
      case 'reset-net-stats':
        await ctx.patchPrefs({ net_stats: { sent_messages: 0, recv_messages: 0, media_sent_kb: 0, media_recv_kb: 0, call_seconds: 0, qrng_calls: 0 } });
        toast('Ağ istatistikleri sıfırlandı ✓');
        return renderRoute('storage:network');
      case 'save-proxy': {
        const host = document.getElementById('wp-proxy-host')?.value.trim() || '';
        await ctx.patchPrefs({ proxy_host: host });
        toast('Proxy ayarı kaydedildi ✓');
        return;
      }
      case 'submit-feedback': {
        const category = document.getElementById('wp-fb-cat')?.value || 'other';
        const message = document.getElementById('wp-fb-msg')?.value.trim() || '';
        const include_diagnostics = Boolean(document.getElementById('wp-fb-diag')?.checked);
        if (message.length < 5) { toast('Lütfen en az 5 karakter açıklama yazın.', true); return; }
        try {
          await ctx.submitFeedback({ category, message, include_diagnostics });
          document.getElementById('wp-fb-msg').value = '';
          toast('Geri bildiriminiz iletildi, teşekkürler ✓');
        } catch (err) { toast(err.message, true); }
        return;
      }
      case 'sync-device-contacts-wp': {
        if (typeof ctx.loadDeviceContacts !== 'function') {
          toast('Cihaz rehberine erişim bu ortamda desteklenmiyor.', true);
          return;
        }
        try {
          toast('Rehber okunuyor ve sisteme aktarılıyor...');
          const list = await ctx.loadDeviceContacts();
          toast(list.length ? `${list.length} kişi sisteme otomatik kaydedildi ve eşleştirildi.` : 'Aktarılacak geçerli numara bulunamadı.');
          return renderRoute('contacts');
        } catch (err) {
          toast(err?.message || 'Cihaz rehberine erişilemedi.', true);
          return;
        }
      }
      case 'import-contacts-file-wp': {
        if (typeof ctx.loadDeviceContacts !== 'function') return;
        try {
          const list = await ctx.loadDeviceContacts({ forceFilePicker: true });
          toast(list.length ? `${list.length} kişi dosyadan sisteme aktarıldı.` : 'Dosyada geçerli numara bulunamadı.');
          return renderRoute('contacts');
        } catch (err) {
          toast(err?.message || 'Rehber dosyası içe aktarılamadı.', true);
          return;
        }
      }
      case 'import-device-contact-wp': {
        const sep = String(arg || '').indexOf('|');
        const phone = sep > 0 ? arg.slice(0, sep) : '';
        const name = sep > 0 ? arg.slice(sep + 1) : '';
        if (!phone || !name) return;
        try {
          await ctx.saveContact(name, phone);
          toast(`${name} Quantro rehberine eklendi.`);
          return renderRoute('contacts');
        } catch (err) { toast(err.message, true); return; }
      }
      case 'save-existing-to-device-wp': {
        const sep = String(arg || '').indexOf('|');
        const phone = sep > 0 ? arg.slice(0, sep) : '';
        const name = sep > 0 ? arg.slice(sep + 1) : '';
        if (!phone || !name) return;
        try {
          await ctx.saveContactToDevice?.(name, phone);
        } catch (err) { toast(err?.message || 'Cihaz rehberine kaydedilemedi.', true); }
        return;
      }
      case 'save-contact-wp': {
        const name = document.getElementById('contact-name')?.value.trim();
        const phone = ctx.normalizePhone(document.getElementById('contact-phone')?.value.trim());
        const alsoSaveDevice = Boolean(document.getElementById('contact-save-device')?.checked);
        if (!name || !phone) { toast('Geçerli isim ve telefon numarası girin.', true); return; }
        try {
          await ctx.saveContact(name, phone);
          if (alsoSaveDevice && typeof ctx.saveContactToDevice === 'function') {
            await ctx.saveContactToDevice(name, phone).catch(() => {});
          }
          toast(alsoSaveDevice ? 'Kişi hem Quantro hem cihaz rehberine kaydedildi.' : 'Kişi kaydedildi.');
          return renderRoute('contacts');
        } catch (err) { toast(err.message, true); return; }
      }
      case 'delete-contact-wp':
        try {
          await ctx.deleteContact(arg);
          toast('Kişi silindi');
          return renderRoute('contacts');
        } catch (err) { toast(err.message, true); return; }
      case 'chat-with-contact':
        closeAll();
        return ctx.openDirectByPhone(arg);
      case 'logout':
        closeAll();
        return ctx.logout();
      case 'submit-abuse-report': {
        const reason = document.getElementById('wp-abuse-reason')?.value || 'other';
        const details = (document.getElementById('wp-abuse-details')?.value || '').trim();
        if (details.length < 5) { toast('Açıklama en az 5 karakter olmalıdır', true); return; }
        if (ctx.isDemoMode()) { toast('Demo modunda ihlal bildirimi kaydedildi ✓'); return goBack(); }
        try {
          await ctx.apiFetch('/api/settings', {
            method: 'POST',
            body: JSON.stringify({ action: 'report_abuse', reason, details }),
          });
          toast('İhlal bildiriminiz güvenlik ekibine iletildi ✓');
          goBack();
        } catch (err) { toast(err.message, true); }
        return;
      }
      case 'view-my-avatar': {
        const curUser = getUser() || {};
        ctx.openAvatarViewer?.({
          name: curUser.display_name || 'Profilim',
          sub: curUser.username ? `@${curUser.username}` : (curUser.identifier || ''),
          avatarData: curUser.avatar_data || null,
        });
        return;
      }
      case 'save-quick-template': {
        const cmd = normalizeTemplateCommand(document.getElementById('wp-tpl-cmd')?.value || '');
        const title = (document.getElementById('wp-tpl-title')?.value || '').trim();
        const text = (document.getElementById('wp-tpl-text')?.value || '').trim();
        if (!cmd || text.length < 2) {
          toast('Geçerli bir /kısayol ve mesaj metni girin.', true);
          return;
        }
        const existing = (prefs.quick_templates || []).filter((t) => t.cmd !== cmd);
        await ctx.patchPrefs({
          quick_templates: [{ cmd, title: title || cmd.slice(1), text }, ...existing].slice(0, 30),
        });
        toast(`${cmd} şablonu kaydedildi ✓`);
        return renderRoute('chats:templates');
      }
      case 'delete-quick-template': {
        const nextList = (prefs.quick_templates || []).filter((t) => t.cmd !== arg);
        await ctx.patchPrefs({ quick_templates: nextList });
        toast('Şablon silindi.');
        return renderRoute('chats:templates');
      }
      case 'apply-ota-update': {
        updateDownloadCtrl = new AbortController();
        updateProgress = { status: 'downloading', percent: 4, downloaded: 0, total: 0, message: 'Uygulama içi güncelleme başlatılıyor...' };
        await renderRoute('updates');

        const syncOtaProgress = (p) => {
          updateProgress = p;
          const pBox = document.getElementById('wp-update-progress-box');
          const pMsg = document.getElementById('wp-update-progress-msg');
          const pPct = document.getElementById('wp-update-progress-pct');
          const pFill = document.getElementById('wp-update-progress-fill');
          const pSub = document.getElementById('wp-update-progress-sub');
          if (pBox) pBox.classList.remove('hidden');
          if (pMsg && p.message) pMsg.textContent = p.message;
          if (pPct) pPct.textContent = `${Number(p.percent || 0)}%`;
          if (pFill) pFill.style.width = `${Math.max(0, Math.min(100, Number(p.percent || 0)))}%`;
          if (pSub && p.downloaded) pSub.textContent = `${fmtUpdateBytes(p.downloaded)} indirildi`;
        };

        try {
          const res = await applyOtaInAppUpdate({
            manifest: cachedUpdateState,
            onProgress: syncOtaProgress,
            signal: updateDownloadCtrl.signal,
          });
          updateDownloadCtrl = null;
          hasPendingUpdate = false;
          if (cachedUpdateState) {
            cachedUpdateState = {
              ...cachedUpdateState,
              update_available: false,
              ota_update_available: false,
              apk_update_available: false,
            };
          }
          if (typeof window !== 'undefined') {
            window.dispatchEvent(new CustomEvent('quantro-update-cleared'));
          }
          toast(`v${res.version} uygulama içinden güncellendi`);
          setTimeout(() => res.reloadNow(), 900);
        } catch (err) {
          updateDownloadCtrl = null;
          if (err?.name === 'AbortError') {
            updateProgress = null;
            toast('Güncelleme iptal edildi.');
          } else {
            updateProgress = { status: 'error', percent: 0, message: err?.message || 'Güncelleme indirilemedi.' };
            toast(err?.message || 'OTA güncellemesi başarısız.', true);
          }
          await renderRoute('updates');
        }
        return;
      }
      case 'check-updates-now': {
        toast('Güncellemeler denetleniyor...');
        try {
          cachedUpdateState = await checkForAppUpdates({ channel: prefs.update_channel || 'stable', seedBaseline: false });
          const swRes = await checkPwaServiceWorkerUpdate();
          swUpdateWaiting = Boolean(swRes.hasWaiting);
          const foundNew = Boolean(cachedUpdateState.update_available || swUpdateWaiting);
          hasPendingUpdate = foundNew;
          if (typeof window !== 'undefined') {
            window.dispatchEvent(new CustomEvent('quantro-update-status', {
              detail: { hasUpdate: foundNew, manifest: cachedUpdateState },
            }));
          }
          if (foundNew) {
            toast(`Yeni sürüm hazır: v${cachedUpdateState.latest_version}`);
          } else {
            toast(`Uygulamanız güncel (v${cachedUpdateState.latest_version})`);
          }
        } catch (err) {
          toast(err?.message || 'Güncelleme kontrolü başarısız oldu.', true);
        }
        return renderRoute('updates');
      }
      case 'set-update-channel': {
        const ch = arg === 'beta' ? 'beta' : 'stable';
        await ctx.patchPrefs({ update_channel: ch });
        cachedUpdateState = null;
        toast(ch === 'beta' ? 'Beta erken erişim kanalı seçildi.' : 'Kararlı (Stable) kanal seçildi.');
        return renderRoute('updates');
      }
      case 'check-pwa-update': {
        const swRes = await checkPwaServiceWorkerUpdate();
        swUpdateWaiting = Boolean(swRes.hasWaiting);
        if (swUpdateWaiting) {
          toast('Yeni Web/PWA güncellemesi indirildi, uygulamak için yenileyin ✓');
        } else {
          toast('Web/PWA önbelleği zaten güncel ✓');
        }
        return renderRoute('updates');
      }
      case 'apply-pwa-update': {
        const applied = await applyWaitingPwaUpdate();
        if (applied) {
          toast('Yeni sürüm etkinleştiriliyor...');
          setTimeout(() => window.location.reload(), 650);
        } else {
          window.location.reload();
        }
        return;
      }
      case 'cancel-apk-download': {
        if (updateDownloadCtrl) {
          updateDownloadCtrl.abort();
          updateDownloadCtrl = null;
        }
        updateProgress = null;
        toast('İndirme iptal edildi.');
        return renderRoute('updates');
      }
      case 'download-apk-update': {
        const manifest = cachedUpdateState || await checkForAppUpdates({ channel: prefs.update_channel || 'stable' }).catch(() => null);
        const apk = manifest?.apk || {
          url: `/downloads/quantro-messenger-v${APP_VERSION}.apk`,
          filename: `quantro-messenger-v${APP_VERSION}.apk`,
          sha256: '',
        };
        updateDownloadCtrl = new AbortController();
        updateProgress = { status: 'downloading', percent: 2, downloaded: 0, total: apk.size_bytes || 0, message: 'İndirme başlatılıyor...' };
        await renderRoute('updates');

        const syncDomProgress = (p) => {
          updateProgress = p;
          const pBox = document.getElementById('wp-update-progress-box');
          const pMsg = document.getElementById('wp-update-progress-msg');
          const pPct = document.getElementById('wp-update-progress-pct');
          const pFill = document.getElementById('wp-update-progress-fill');
          const pSub = document.getElementById('wp-update-progress-sub');
          if (pBox) pBox.classList.remove('hidden');
          if (pMsg && p.message) pMsg.textContent = p.message;
          if (pPct) pPct.textContent = `${Number(p.percent || 0)}%`;
          if (pFill) pFill.style.width = `${Math.max(0, Math.min(100, Number(p.percent || 0)))}%`;
          if (pSub && p.downloaded) {
            pSub.textContent = `${fmtUpdateBytes(p.downloaded)}${p.total ? ` / ${fmtUpdateBytes(p.total)}` : ''}`;
          }
        };

        try {
          const res = await downloadAndVerifyApk({
            url: apk.url || apk.latest_url || `/downloads/quantro-messenger-v${APP_VERSION}.apk`,
            filename: apk.filename || `quantro-messenger-v${APP_VERSION}.apk`,
            expectedSha256: apk.sha256 || '',
            version: manifest?.latest_version || APP_VERSION,
            onProgress: syncDomProgress,
            signal: updateDownloadCtrl.signal,
          });
          updateDownloadCtrl = null;
          toast(res.mode === 'native' ? 'APK doğrulandı, Android yükleyici açılıyor ✓' : 'APK SHA-256 ile doğrulandı ve indirildi ✓');
          await renderRoute('updates');
        } catch (err) {
          updateDownloadCtrl = null;
          if (err?.name === 'AbortError') {
            updateProgress = null;
            toast('İndirme iptal edildi.');
          } else {
            updateProgress = { status: 'error', percent: 0, message: err?.message || 'APK indirilemedi.' };
            toast(err?.message || 'APK indirilemedi.', true);
          }
          await renderRoute('updates');
        }
        return;
      }
      case 'toggle-advanced-settings': {
        advancedSettingsOpen = !advancedSettingsOpen;
        renderRootList();
        return;
      }
      case 'checkout-plan': {
        const tier = arg || 'pro';
        if (tier === 'sovereign') {
          toast('On-Premise Sovereign Docker kurulum paketi repoda hazırdır (docker-compose.sovereign.yml).');
          return;
        }
        try {
          if (tier === 'free') {
            await ctx.setSubscriptionPlan('free');
            toast('Ücretsiz plana geçildi.');
            await renderRoute('subscriptions');
            return;
          }
          if (ctx.isDemoMode()) {
            await ctx.setSubscriptionPlan(tier);
            toast(`${getPlanEntitlements(tier).name} (Demo önizleme) etkinleştirildi`);
            await renderRoute('subscriptions');
            return;
          }
          const res = await ctx.apiFetch('/api/settings', { method: 'POST', body: { action: 'create_checkout', plan_tier: tier, seats: tier === 'teams' ? 5 : 1 } });
          if (res?.checkout_url) {
            window.open(res.checkout_url, '_blank', 'noopener,noreferrer');
            toast(`${String(res.mode || 'Ödeme').toUpperCase()} güvenli ödeme sayfası açılıyor...`);
            return;
          }
          toast(res?.error || 'Canlı ödeme sağlayıcısı henüz yapılandırılmadı.', true);
        } catch (err) {
          toast(err?.message || 'Canlı ödeme başlatılamadı (iyzico/Paddle/Stripe anahtarları gerekli).', true);
        }
        return;
      }
      case 'org-create': {
        const name = document.getElementById('wp-org-name-in')?.value.trim() || '';
        if (name.length < 2) { toast('En az 2 karakterli bir kurum adı girin.', true); return; }
        try {
          if (ctx.isDemoMode()) {
            cachedOrgData = {
              organization: { id: 'demo-org-' + Date.now(), name, plan_tier: 'teams', seat_limit: 25, enforce_shield_mode: true, watermark_prefix: name.toUpperCase().slice(0, 24), kvkk_retention_days: 365 },
              members: [{ user_id: ctx.getUser()?.id, display_name: ctx.getUser()?.display_name || 'Siz', phone: '+905550000001', role: 'owner', status: 'active' }],
              audits: [{ event_type: 'org_created', target_label: name, created_at: new Date().toISOString() }],
            };
          } else {
            await ctx.apiFetch('/api/settings', { method: 'POST', body: { action: 'org_create', name, plan_tier: 'teams' } });
            cachedOrgData = null;
          }
          toast('Kurumsal çalışma alanı oluşturuldu ✓');
          await renderRoute('subscriptions');
        } catch (err) {
          toast(err?.message || 'Kurum oluşturulamadı.', true);
        }
        return;
      }
      case 'org-save-policy': {
        const enforce = Boolean(document.getElementById('wp-org-shield-chk')?.checked);
        const wm = document.getElementById('wp-org-wm-in')?.value.trim() || 'QUANTRO KURUMSAL';
        const days = Number(document.getElementById('wp-org-kvkk-in')?.value || 365);
        try {
          if (ctx.isDemoMode() && cachedOrgData?.organization) {
            cachedOrgData.organization = { ...cachedOrgData.organization, enforce_shield_mode: enforce, watermark_prefix: wm, kvkk_retention_days: days };
            cachedOrgData.audits.unshift({ event_type: 'policy_updated', target_label: wm, created_at: new Date().toISOString() });
          } else {
            await ctx.apiFetch('/api/settings', { method: 'POST', body: { action: 'org_update_policy', org_id: arg, enforce_shield_mode: enforce, watermark_prefix: wm, kvkk_retention_days: days } });
            cachedOrgData = null;
          }
          if (enforce) await ctx.patchPrefs({ global_screen_shield: true });
          toast('Kurumsal güvenlik ve KVKK politikası kaydedildi ✓');
          await renderRoute('subscriptions');
        } catch (err) {
          toast(err?.message || 'Politika kaydedilemedi.', true);
        }
        return;
      }
      case 'org-add-member': {
        const rawPhone = document.getElementById('wp-org-member-phone')?.value.trim() || '';
        const digits = rawPhone.replace(/\D/g, '');
        const phone = digits.length === 10 && digits.startsWith('5') ? `+90${digits}` : (digits.length === 11 && digits.startsWith('05') ? `+9${digits}` : (digits.length === 12 && digits.startsWith('905') ? `+${digits}` : rawPhone));
        if (!/^\+905\d{9}$/.test(phone)) { toast('Geçerli bir GSM numarası girin (5xx xxx xx xx).', true); return; }
        try {
          if (ctx.isDemoMode() && cachedOrgData) {
            cachedOrgData.members.push({ user_id: 'u-' + Date.now(), display_name: `Üye ${phone.slice(-4)}`, phone, role: 'member', status: 'active' });
            cachedOrgData.audits.unshift({ event_type: 'member_added', target_label: phone, created_at: new Date().toISOString() });
          } else {
            await ctx.apiFetch('/api/settings', { method: 'POST', body: { action: 'org_add_member', org_id: arg, phone } });
            cachedOrgData = null;
          }
          toast('Ekip üyesi koltuğa eklendi ✓');
          await renderRoute('subscriptions');
        } catch (err) {
          toast(err?.message || 'Üye eklenemedi.', true);
        }
        return;
      }
      case 'org-revoke-member': {
        const [orgId, phone] = String(arg || '').split('|');
        try {
          if (ctx.isDemoMode() && cachedOrgData) {
            const m = cachedOrgData.members.find((x) => x.phone === phone);
            if (m) m.status = 'revoked';
            cachedOrgData.audits.unshift({ event_type: 'member_revoked_and_sessions_wiped', target_label: phone, created_at: new Date().toISOString() });
          } else {
            await ctx.apiFetch('/api/settings', { method: 'POST', body: { action: 'org_revoke_member', org_id: orgId, phone } });
            cachedOrgData = null;
          }
          toast('Üyenin kurumsal yetkisi ve tüm aktif oturumları anında iptal edildi ✓');
          await renderRoute('subscriptions');
        } catch (err) {
          toast(err?.message || 'İptal işlemi başarısız.', true);
        }
        return;
      }
      case 'org-export-kvkk': {
        const json = buildKvkkComplianceReportJson({
          organization: cachedOrgData?.organization || null,
          members: cachedOrgData?.members || [],
          audits: cachedOrgData?.audits || [],
          exportedBy: ctx.getUser()?.display_name || 'Kurum Yöneticisi',
        });
        const url = URL.createObjectURL(new Blob([json], { type: 'application/json' }));
        const a = document.createElement('a');
        a.href = url;
        a.download = `quantro-kvkk-audit-${new Date().toISOString().slice(0, 10)}.json`;
        document.body.appendChild(a);
        a.click();
        a.remove();
        URL.revokeObjectURL(url);
        toast('KVKK / GDPR uyumluluk raporu indirildi ✓');
        return;
      }
      default: break;
    }
  }

  async function handleChange(changeType, arg, target) {
    const prefs = getPrefs();
    if (changeType === 'toggle-pref') {
      const checked = Boolean(target.checked);
      if (arg === 'read_receipts_enabled_db') { await ctx.saveDbSettings({ read_receipts_enabled: checked }); return; }
      if (arg === 'enter_to_send_db') { await ctx.saveDbSettings({ enter_to_send: checked }); return; }
      if (arg === 'reduce_motion_db') { await ctx.saveDbSettings({ reduce_motion: checked }); return; }
      await ctx.patchPrefs({ [arg]: checked });
      if (arg === 'pro_workspace_mode') {
        ctx.refreshRoomList?.();
      }
      if (arg === 'global_screen_shield') {
        try {
          if (typeof window !== 'undefined' && window.QuantroAndroid && typeof window.QuantroAndroid.setScreenShield === 'function') {
            window.QuantroAndroid.setScreenShield(checked);
          }
        } catch { /* non-Android */ }
      }
      if (arg === 'use_device_language' && checked) {
        const navLang = (navigator.language || 'tr').slice(0, 2).toLowerCase();
        const supported = LANGUAGES.some((l) => l.code === navLang) ? navLang : 'tr';
        await ctx.saveDbSettings({ app_language: supported });
      }
      return;
    }
    if (changeType === 'set-pref') {
      const val = /^\d+$/.test(target.value) ? Number(target.value) : target.value;
      await ctx.patchPrefs({ [arg]: val });
      if (arg === 'last_seen_scope') {
        await ctx.saveDbSettings({ last_seen_visible: val !== 'nobody' });
      }
      if (arg === 'default_timer_sec') {
        ctx.setDefaultTtl(Number(val));
      }
      const curRoute = navStack[navStack.length - 1]?.route;
      if (curRoute) await renderRoute(curRoute);
      return;
    }
    if (changeType === 'toggle-autodl') {
      const [group, media] = arg.split('|');
      const nextGroup = { ...(prefs[group] || {}), [media]: Boolean(target.checked) };
      await ctx.patchPrefs({ [group]: nextGroup });
      return;
    }
    if (changeType === 'toggle-room-lock') {
      const set = new Set(prefs.locked_room_ids || []);
      if (target.checked) set.add(arg); else set.delete(arg);
      await ctx.patchPrefs({ locked_room_ids: Array.from(set) });
      ctx.refreshRoomList();
      return;
    }
    if (changeType === 'assign-list-room') {
      const [listId, roomId] = arg.split('|');
      try {
        await ctx.assignRoomToList(listId, roomId, Boolean(target.checked));
        toast(target.checked ? 'Sohbet listeye eklendi ✓' : 'Sohbet listeden çıkarıldı');
      } catch (err) { toast(err.message, true); }
      return;
    }
    if (changeType === 'set-custom-bubble-color') {
      await ctx.saveDbSettings({ bubble_color: target.value });
      return renderRoute('appearance');
    }
    if (changeType === 'pick-avatar' || changeType === 'pick-wallpaper') {
      const file = target.files?.[0];
      target.value = '';
      if (!file) return;
      const maxSize = changeType === 'pick-avatar' ? 90_000 : 250_000;
      const reader = new FileReader();
      reader.addEventListener('load', async () => {
        const dataUrl = String(reader.result || '');
        if (dataUrl.length > maxSize * 1.45) {
          toast(`Dosya çok büyük (maks. ${Math.round(maxSize / 1000)}KB).`, true);
          return;
        }
        try {
          if (changeType === 'pick-avatar') {
            await ctx.updateProfileExt({ avatar_data: dataUrl });
            toast('Profil fotoğrafı güncellendi ✓');
            await renderRoute('profile_edit');
          } else {
            await ctx.patchPrefs({ custom_wallpaper: dataUrl });
            ctx.applyPreferences();
            toast('Özel duvar kağıdı uygulandı ✓');
            await renderRoute('chats:wallpaper');
          }
        } catch (err) { toast(err.message, true); }
      });
      reader.readAsDataURL(file);
    }
  }

  function bindEvents() {
    const overlay = document.getElementById('settings-overlay');
    if (!overlay || overlay.dataset.wpBound === '1') return;
    overlay.dataset.wpBound = '1';

    overlay.addEventListener('click', (ev) => {
      const el = ev.target.closest('[data-wp-action]');
      if (!el) return;
      handleAction(el.dataset.wpAction, el.dataset.arg || '');
    });

    overlay.addEventListener('change', (ev) => {
      const el = ev.target.closest('[data-wp-change]');
      if (!el) return;
      handleChange(el.dataset.wpChange, el.dataset.arg || '', el);
    });

    overlay.addEventListener('input', (ev) => {
      if (ev.target.id === 'wp-settings-search-input') {
        searchQuery = ev.target.value;
        renderRootList();
        return;
      }
      if (ev.target.dataset?.wpInput === 'wallpaper-dim') {
        const val = Number(ev.target.value) || 0;
        ctx.patchPrefs({ wallpaper_dim: val });
      }
    });
  }

  return {
    openRoot,
    openRoute: async (route) => {
      openRoot();
      await navigate(route, true);
    },
    closeAll,
    goBack,
    bindEvents,
    renderRootList,
  };
}
