import fs from 'node:fs';
import path from 'node:path';
import { checkRateLimitDistributed, getClientIp } from './_security.js';

const ROOT = path.resolve(import.meta.dirname, '..');
const MANIFEST_PATH = path.join(ROOT, 'releases', 'latest.json');

export const OTA_CORE_ASSETS = [
  '/',
  '/index.html',
  '/css/styles.css',
  '/js/quantum-rsa.js',
  '/js/ml-kem-768.js',
  '/js/billing-admin.js',
  '/js/observability.js',
  '/js/storage.js',
  '/js/video-effects.js',
  '/js/webrtc-call.js',
  '/js/api-client.js',
  '/js/chat-render.js',
  '/js/format-utils.js',
  '/js/state-factory.js',
  '/js/realtime-client.js',
  '/js/ui-a11y.js',
  '/js/i18n.js',
  '/js/wp-extras.js',
  '/js/wp-settings.js',
  '/js/app-updater.js',
  '/js/sticker-engine.js',
  '/js/pro-features.js',
  '/js/chat-features.js',
  '/js/chat-ergonomics.js',
  '/js/cloud-key-vault.js',
  '/js/live-features.js',
  '/js/group-call.js',
  '/js/competitor-parity.js',
  '/js/story-studio.js',
  '/js/contacts-sync.js',
  '/js/emoji-data.js',
  '/js/app.js',
  '/assets/icon.svg',
  '/manifest.webmanifest',
  '/sw.js',
];

const FALLBACK_MANIFEST = Object.freeze({
  latest_version: '26.1.0',
  version_code: 26100,
  release_date: '2026-12-17',
  channel: 'stable',
  min_supported_version: '10.0.0',
  mandatory: false,
  origin_base: 'https://quantro-messenger.vercel.app',
  landing_url: 'https://quantro-messenger-site.vercel.app',
  github_release_url: 'https://github.com/quantro11/Quantro-Messenger/releases',
  ota: {
    version: '26.1.0',
    build_id: 'v26.1.0',
    requires_apk_update: false,
    assets: OTA_CORE_ASSETS,
  },
  apk: {
    filename: 'quantro-messenger-v26.1.0.apk',
    url: '/downloads/quantro-messenger-v26.1.0.apk',
    latest_url: '/downloads/quantro-messenger-latest.apk',
    package_id: 'com.quantro.messenger',
    size_bytes: 78657,
    size_label: '76.8 KB',
    sha256: '8603715bfbd60315fcfd250ababebb42ee6e2cbb598954e5d96b33ede3eaba09',
    min_android: 'Android 8.0+ (API 26)',
    target_android: 'Android 14 (API 34)',
    signed_schemes: ['APK Signature v2', 'APK Signature v3'],
  },
  web: {
    version: '26.1.0',
    sw_cache: 'quantro-messenger-v27.6.0-r3',
  },
  releases: [
    {
      version: '26.1.0',
      version_code: 26100,
      date: '2026-12-17',
      title: 'Giriş Ekranından Doğrudan Uygulama İçi (OTA) ve İmzalı APK Güncellemesi',
      highlights: [
        'Giriş ekranı üst çubuğuna tek renkli Güncelle düğmesi ve gerçek zamanlı mavi bildirim noktası eklendi',
        'Oturum açmadan önce bile doğrudan OTA modül yenileme veya SHA-256 doğrulamalı Android APK kurulumu yapılabilir',
      ],
    },
    {
      version: '26.0.0',
      version_code: 26000,
      date: '2026-12-17',
      title: 'Kesin 1:1 Numara ↔ Gmail Kuralı & Ayarlar\'dan Şifre Doğrulamalı Gmail Değiştirme',
      highlights: [
        'Her telefon numarası yalnızca tek bir Gmail hesabına bağlanabilir; ikinci Gmail ile aynı numaraya giriş engellenir',
        'Ayarlar → Hesap → Gmail Değiştir üzerinden mevcut şifre doğrulanarak bağlı Gmail değiştirilebilir',
      ],
    },
    {
      version: '25.9.0',
      version_code: 25900,
      date: '2026-12-17',
      title: 'Numarasız Google Hesaplarını Tamamen Engelleme & Tek Kimlik Zorunlu Telefon Bağlama',
      highlights: [
        'Google ile girişte artık asla numarasız çift hesap açılmaz; yeni kullanıcılar 1 adımlık Telefon Numaranı Bağla ekranından tek birleşik hesap oluşturur',
        'Girilen numara zaten kayıtlıysa şifre doğrulaması ile Google hesabı mevcut telefon hesabına bağlanır',
      ],
    },
    {
      version: '25.8.0',
      version_code: 25800,
      date: '2026-12-17',
      title: 'Cihaz Rehberine Erişim, Quantro Kişi Eşleştirme & Telefon Rehberine Kaydetme',
      highlights: [
        'Android cihaz rehberinden kişi okuma ve Quantro kullananları tek tıkla eşleştirme',
        'Yeni kişi eklerken veya sohbet bilgisinden doğrudan telefon rehberine kaydetme (Android + vCard)',
      ],
    },
    {
      version: '25.7.0',
      version_code: 25700,
      date: '2026-12-17',
      title: 'Tek Birleşik Kimlik (Google ↔ Telefon Bağlama), Evrensel Sohbet Başlatıcı & Yalnızca E-posta/Google Şifre Sıfırlama',
      highlights: [
        'Evrensel Yeni Sohbet: @kullanıcıadı, telefon veya e-posta ile tüm kullanıcıları tek kutudan bulup mesajlaşma',
        'Ayarlar → Hesap → Bağlı Giriş Yöntemleri ile Google ↔ Telefon tek kimlikte birleştirme ve SMS doğrulamanın kaldırılması',
      ],
    },
    {
      version: '25.6.0',
      version_code: 25600,
      date: '2026-12-17',
      title: 'Sade Tek Renkli Google Hesap Seçici & Google Doğrulamalı Şifremi Unuttum',
      highlights: [
        'Sitenin sade tek renkli tasarımına birebir uyan Google hesap seçici (sıfır renkli gradyan)',
        'Canlı çalışan Google ile Doğrula & Şifre Sıfırla akışı (tek kullanımlık AES-256-GCM yetki + oturum iptali)',
      ],
    },
    {
      version: '25.5.0',
      version_code: 25500,
      date: '2026-12-17',
      title: 'Quantro Obsidian Uygulama İçi Google Hesap Seçici Tasarımı',
      highlights: [
        'Uygulamaya özel koyu Obsidian Google hesap listesi alt kartı, dairesel gradyan avatarlar ve tek dokunuşla giriş',
        'Android cihaz hesap köprüsü (getVisibleGoogleAccounts) ve koyu tema uyumlu sistem diyalog renkleri',
      ],
    },
    {
      version: '25.4.0',
      version_code: 25400,
      date: '2026-12-17',
      title: 'Sıfır-Chrome %100 Uygulama İçi Yerel Google Girişi (Android Credential Manager + RS256 JWKS)',
      highlights: [
        'Chrome penceresi açmadan doğrudan uygulama içi Android Credential Manager Google alt kartı',
        'Sunucuda gerçek RS256 Google JWKS imza doğrulaması ve tek kullanımlık nonce koruması',
      ],
    },
    {
      version: '25.3.0',
      version_code: 25300,
      date: '2026-12-17',
      title: 'Quantro Özel Google Giriş Ekranı, Yerel Android Gmail Seçici & Kesin Google Oturum Düzeltmesi',
      highlights: [
        'Supabase chat_login_google RPC gen_random_bytes hatası çözüldü; Google ile giriş artık başlangıç ekranına geri atmaz',
        'Uygulamaya özel koyu Quantro · Google giriş ekranı ve Android yerel sistem Gmail seçicisi (AccountManager + login_hint)',
      ],
    },
    {
      version: '25.2.0',
      version_code: 25200,
      date: '2026-12-17',
      title: 'Uygulama İçi Google Hesap Seçici Alt Paneli, Google OAuth 2.0 (PKCE) & E-posta Şifre Sıfırlama',
      highlights: [
        'Uygulama içi koyu temalı Google hesap seçici alt paneli (Partial Chrome Custom Tab) ve quantro://oauth anında dönüş',
        'Sunucu taraflı Google OAuth 2.0 (PKCE S256 + Nonce + AES-256-GCM) ve tek kullanımlık 90 sn oturum aktarım jetonu',
        'Ücretsiz E-posta OTP şifre sıfırlama ve sıfır kod sızıntılı üretim güvenlik koruması',
      ],
    },
    {
      version: '25.0.0',
      version_code: 25000,
      date: '2026-12-16',
      title: 'Kesintisiz HD 1080p Aramalar, WhatsApp Kilit Ekranı & Arka Plan Bildirim Motoru + Saf Arayüz',
      highlights: [
        'Geçici ağ kopmalarında otomatik ICE Restart + 16 sn yeniden bağlanma koruması ve ekran uyanık tutma',
        'Service Worker cihaz içi E2EE çözme + Android MessagingStyle/RemoteInput kilit ekranı ve arka plan bildirimleri',
        'HD 1080p görüntülü arama, 4.5 Mbps ekran paylaşımı, 6 arka plan efekti, sesli mesaj onarımı ve ferah arayüz',
      ],
    },
    {
      version: '24.0.0',
      version_code: 24000,
      date: '2026-12-16',
      title: 'Sovereign Post-Kuantum (Gerçek NIST FIPS 203 ML-KEM-768), Arka Plan Push, WebSocket & Kurumsal Admin Paneli',
      highlights: [
        'Gerçek NIST FIPS 203 ML-KEM-768 (1184B pk / 1088B ct) + RSA-OAEP-4096 + ECDH P-256 hibrit post-kuantum E2EE (sıfır CDN, 30.8 KB)',
        'Çevrimdışı PreKey Bundle sunucusu: karşı taraf çevrimdışı olsa bile ilk mesajdan itibaren tam ML-KEM-768 E2EE',
        'Gerçek arka plan VAPID Web Push gönderici (mesaj + gelen arama uyandırma) ve 50K+ bağlantılı kalıcı WebSocket Gateway',
        'Tek komut Docker Sovereign On-Premise kurulum paketi (PostgreSQL 16 + Redis 7 + WS Gateway + coturn TLS TURN)',
        'Quantro Pro / Vault Teams / Sovereign plan motoru, Kurumsal Yönetim Paneli (anında oturum iptali + KVKK JSON rapor), SLA metrikleri ve Android Share Sheet',
      ],
    },
    {
      version: '23.0.0',
      version_code: 23000,
      date: '2026-12-16',
      title: 'WhatsApp Ötesi Katma Değer Paketi: Çalışma Alanları, E2EE Görevler, Kalkanlı Odalar & Anonim Davetler',
      highlights: [
        'Çoklu Çalışma Alanı (Tümü · İş · Aile · Kişisel) ve alan bazlı tek dokunuşlu bildirim susturma',
        'Sohbet içi şifreli E2EE Görev / Karar Kartları ve mesajdan tek tıkla göreve dönüştürme',
        'Cihaz içi küresel E2EE & sesli mesaj dökümü arama (Ctrl+Shift+F) + sesli mesaj özeti',
        'Telefon numarası paylaşmadan AES-256-GCM şifreli tek kullanımlık / süreli anonim davet linkleri + QR',
        'Kalkanlı Gizli Oda: Android FLAG_SECURE ekran görüntüsü engeli, dinamik filigran ve 30 sn pano temizleme',
      ],
    },
    {
      version: '22.0.0',
      version_code: 22000,
      date: '2026-12-15',
      title: 'Uygulama İçi OTA Güncelleme, WhatsApp Tarzı Bildirim/Arama & Sticker Stüdyosu',
      highlights: [
        'Yeni APK indirmeden uygulama içinden tek dokunuşla OTA (Over-The-Air) anında güncelleme & önbellek yenileme',
        'Şifre sıfırlama veritabanı göç zinciri (v14/v15/v17/v20) kalıcı olarak onarıldı',
        'Görüntülü aramalarda aynalama kaldırıldı ve ön/arka canlı kamera değiştirici eklendi',
        'WhatsApp tarzı okunabilir E2EE mesaj bildirimi (hızlı yanıt & okundu işaretleme) ve kayan arama kartı',
        'Tam Sticker Stüdyosu: 4 dahili paket (26 çıkartma) ve WhatsApp .webp / .wastickers doğrudan aktarım',
        'Tam ekran profil fotoğrafı görüntüleyici, zamanlanmış E2EE mesajlar, /komut şablonları ve Odak Modu',
      ],
    },
    {
      version: '21.0.0',
      version_code: 21000,
      date: '2026-12-15',
      title: 'Uygulama İçi Otonom Güncelleme & Yerel Android APK',
      highlights: [
        'Ayarlar → Uygulama Güncellemeleri ile uygulama içinden sürüm kontrolü ve SHA-256 doğrulamalı APK indirme',
        'Yeni 21st.dev premium tanıtım sitesi ve QR kodlu APK indirme merkezi',
      ],
    },
  ],
});

export function compareSemver(a, b) {
  const parse = (v) => String(v || '0.0.0')
    .trim()
    .replace(/^v/i, '')
    .split('-')[0]
    .split('.')
    .slice(0, 3)
    .map((n) => {
      const parsed = Number.parseInt(n, 10);
      return Number.isFinite(parsed) && parsed >= 0 ? parsed : 0;
    });
  const pa = parse(a);
  const pb = parse(b);
  for (let i = 0; i < 3; i++) {
    const da = pa[i] || 0;
    const db = pb[i] || 0;
    if (da > db) return 1;
    if (da < db) return -1;
  }
  return 0;
}

export function loadLocalReleaseManifest() {
  try {
    if (fs.existsSync(MANIFEST_PATH)) {
      const raw = JSON.parse(fs.readFileSync(MANIFEST_PATH, 'utf8'));
      if (raw && typeof raw === 'object' && typeof raw.latest_version === 'string') {
        return raw;
      }
    }
  } catch { /* fallback to bundled manifest */ }
  return JSON.parse(JSON.stringify(FALLBACK_MANIFEST));
}

function normalizeChannel(raw) {
  const c = String(raw || 'stable').trim().toLowerCase();
  return c === 'beta' ? 'beta' : 'stable';
}

function sanitizeVersionQuery(raw) {
  const s = String(raw || '').trim().replace(/^v/i, '');
  if (!/^\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(s)) return null;
  return s;
}

function sanitizeBuildId(raw) {
  const s = String(raw || '').trim();
  if (!/^[a-zA-Z0-9._-]{2,48}$/.test(s)) return null;
  return s;
}

function applyPublicCors(res) {
  // Public read-only release metadata (zero PII, zero auth cookies)
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
}

export default async function handler(req, res) {
  applyPublicCors(res);

  if (req.method === 'OPTIONS') {
    return res.status(204).end();
  }

  if (req.method !== 'GET') {
    res.setHeader('Allow', 'GET, OPTIONS');
    return res.status(405).json({ ok: false, error: 'Method Not Allowed' });
  }

  const ip = getClientIp(req);
  const allowed = await checkRateLimitDistributed(`updates:${ip}`, 90, 60_000);
  if (!allowed) {
    return res.status(429).json({ ok: false, error: 'Too many update checks. Please retry shortly.' });
  }

  const channel = normalizeChannel(req.query?.channel);
  const currentVersion = sanitizeVersionQuery(req.query?.current);
  const currentOtaBuild = sanitizeBuildId(req.query?.ota);
  const installedApkCode = Number.parseInt(String(req.query?.apkCode || ''), 10);

  const manifest = loadLocalReleaseManifest();
  const commitShort = String(process.env.VERCEL_GIT_COMMIT_SHA || '').trim().slice(0, 8);
  const liveBuildId = commitShort
    ? `v${manifest.latest_version}-${commitShort}`
    : (manifest.ota?.build_id || `v${manifest.latest_version}`);

  const versionNewer = currentVersion
    ? compareSemver(manifest.latest_version, currentVersion) > 0
    : false;
  const requiresApkUpdate = Boolean(manifest.ota?.requires_apk_update);
  const otaUpdateAvailable = Boolean(
    versionNewer || (currentOtaBuild && currentOtaBuild !== liveBuildId),
  );
  const apkShellNewer = Number.isFinite(installedApkCode) && installedApkCode > 0
    ? Number(manifest.version_code) > installedApkCode
    : versionNewer;
  const apkUpdateAvailable = Boolean(versionNewer || (requiresApkUpdate && apkShellNewer));
  const mandatoryUpgrade = currentVersion && manifest.min_supported_version
    ? compareSemver(manifest.min_supported_version, currentVersion) > 0
    : Boolean(manifest.mandatory);

  const originBase = manifest.origin_base || 'https://quantro-messenger.vercel.app';
  const apkMeta = {
    ...(manifest.apk || FALLBACK_MANIFEST.apk),
    absolute_url: `${originBase}${manifest.apk?.url || '/downloads/quantro-messenger-latest.apk'}`,
    absolute_latest_url: `${originBase}${manifest.apk?.latest_url || '/downloads/quantro-messenger-latest.apk'}`,
  };

  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('X-Content-Type-Options', 'nosniff');

  return res.status(200).json({
    ok: true,
    channel,
    current_version: currentVersion,
    latest_version: manifest.latest_version,
    version_code: manifest.version_code,
    release_date: manifest.release_date,
    update_available: otaUpdateAvailable || apkUpdateAvailable,
    ota_update_available: otaUpdateAvailable,
    apk_update_available: apkUpdateAvailable,
    apk_shell_newer: apkShellNewer,
    mandatory: mandatoryUpgrade,
    origin_base: originBase,
    landing_url: manifest.landing_url || '/tanitim/',
    github_release_url: manifest.github_release_url,
    ota: {
      version: manifest.latest_version,
      build_id: liveBuildId,
      requires_apk_update: false,
      assets: Array.isArray(manifest.ota?.assets) && manifest.ota.assets.length
        ? manifest.ota.assets
        : OTA_CORE_ASSETS,
    },
    apk: apkMeta,
    web: manifest.web || { version: manifest.latest_version, sw_cache: `quantro-messenger-v${manifest.latest_version}` },
    releases: Array.isArray(manifest.releases) ? manifest.releases : [],
    checked_at: new Date().toISOString(),
  });
}
