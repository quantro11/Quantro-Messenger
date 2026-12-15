# Changelog

Tüm önemli değişiklikler [Keep a Changelog](https://keepachangelog.com/tr/1.1.0/) ve [SemVer](https://semver.org/) standartlarına göre kaydedilir.

## [21.0.0] — 2026-12-15 (In-App Update Engine, Signed Android APK & 21st.dev Promotional Site)

### Added
- **Uygulama İçi Güncelleme Bölümü (`js/app-updater.js`, `js/wp-settings.js`, `api/updates.js`):**
  - `Ayarlar → Uygulama güncellemeleri` kategorisi, sürüm denetimi, canlı ilerleme çubuğu, iptal desteği ve sürüm geçmişi (Changelog).
  - Açılışta arka planda sessiz sürüm denetimi ve kapatılabilir üst bildirim şeridi (`#update-available-banner`).
  - İstemci tarafı Web Crypto / Android `SHA-256` kriptografik bütünlük doğrulaması + tek tıkla PWA Service Worker güncellemesi (`SKIP_WAITING`).
- **İmzalı Yerel Android APK (`android/`, `downloads/quantro-messenger-v21.0.0.apk`, `.github/workflows/build-apk.yml`):**
  - APK Signature Scheme v2 + v3 imzalı `com.quantro.messenger` Android uygulaması (minSdk 26 / targetSdk 34).
  - Yerleşik `window.QuantroAndroid` Java köprüsü ve `ApkContentProvider` ile uygulama içinden doğrudan APK indirip Android Paket Yükleyici'yi başlatma.
- **21st.dev Premium Tanıtım Sitesi & APK İndirme Merkezi (`/tanitim/`, `/root/projects/quantro-messenger-site`):**
  - HeroSpotlight, BackgroundBeams, ContainerScroll, BorderBeam, AnimatedBeam, GlowingEffect Bento Grid, ShimmerButton, Marquee, NumberTicker ve taranabilir QR kodlu APK İndirme Merkezi.

## [6.0.0] — 2026-11-25 (Ultra-Hardened Zero-Trust BFF Architecture)

### Security & Breaking Architecture Upgrade
- **Sıfır Tarayıcı Anahtarı / Sıfır Veritabanı Kodu (Zero-Trust BFF):** `index.html`, `js/*` ve `sw.js` içindeki tüm `SUPABASE_URL`, `SUPABASE_ANON_KEY`, `@supabase/supabase-js` CDN scriptleri ve doğrudan veritabanı çağrıları **tamamen kaldırıldı**.
- **Sunucu Taraflı Supabase BFF Katmanı (`api/_supabase.js`, `api/auth.js`, `api/rooms.js`, `api/messages.js`, `api/attachments.js`):** Veritabanı erişimi yalnızca Vercel sunucu ortam değişkenleri (`SUPABASE_URL`, `SUPABASE_ANON_KEY` / `SUPABASE_SERVICE_ROLE_KEY`) üzerinden ve %100 parametreli RPC/sorgularla yapılır.
- **AES-256-GCM Şifreli `HttpOnly` Oturum Çerezi (`api/_security.js`):** İçerideki Supabase erişim/yenileme token'ları dahil tüm oturum verisi sunucuda HKDF-SHA-256 + AES-256-GCM ile şifrelenip `HttpOnly; Secure; SameSite=Strict` çerezinde tutulur; tarayıcı JS bu veriyi asla okuyamaz.
- **Sıkı CSP (`script-src 'self'; connect-src 'self'`):** Tüm inline `onclick`/`oninput`/`onsubmit` JS işleyicileri kaldırıldı (`data-action` delegasyonu); `'unsafe-inline'` `script-src` içinden tamamen silindi.
- **Otomatik Sızma & Sızıntı Denetim Testleri:** 34/34 geçen test (`ZERO-LEAK AUDIT` ve `STRICT CSP AUDIT` dahil).

## [5.0.0] — 2026-11-25 (Full-Stack Quantum E2EE Suite)

### Added
- **Double Ratchet / Forward Secrecy (`QuantumRatchetSession`):** Her mesajda `HMAC-SHA-512` zincir anahtarı ilerletilir ve eski zincir anahtarı bellekten sıfırlanır (`PFS`).
- **İstemci Taraflı E2EE Medya & Dosya Şifreleme (`encryptAttachment` / `decryptAttachment`):** Fotoğraf, video, sesli not ve belgeler Supabase Storage'a yüklenmeden önce tarayıcıda AES-256-GCM + SHA-256 bütünlük doğrulamasıyla şifrelenir.
- **WebRTC Şifreli Sesli & Görüntülü Arama (`js/webrtc-call.js`):** DTLS-SRTP şifreli sesli/görüntülü çağrı, mikrofon/kamera kontrolü, Supabase Realtime sinyalleşme ve Demo Modu çağrı testi.
- **IndexedDB Kalıcı Anahtar Kasası & Çevrimdışı Mesaj Kuyruğu (`js/storage.js`):** RSA-4096 kimliği, yıldızlı mesajlar, duvar kağıdı tercihi ve çevrimdışı bekleyen mesajlar IndexedDB'de saklanır; bağlantı dönünce otomatik gönderilir.
- **2FA OTP & Web Push API'leri (`/api/otp`, `/api/push`, `sw.js`):** Stateles HMAC-SHA-256 6 haneli OTP doğrulama ve Service Worker Web Push bildirim desteği.
- **Süreli Mesajlar, Şifreli Anketler, Yıldızlı Mesajlar, Medya Lightbox, Duvar Kağıdı ve Mobil Swipe-to-Reply:** Tüm zengin sohbet deneyimi bileşenleri eklendi.
- **Test Paketi:** 27/27 geçen otomatik test (`test/v5-features.test.js` dahil).

## [4.0.0] — 2026-11-23 (Quantum RSA Edition)

### Added
- **Kuantum RSA Uçtan Uca Şifreleme Motoru (`js/quantum-rsa.js`):**
  - ANU QRNG + yerel Web Crypto CSPRNG XOR entropi karıştırıcısı.
  - BB84 QKD oturum simülasyonu, QBER ölçümü ve Eve dinleyici tespit testi.
  - RSA-OAEP-4096 (ve 2048-bit seçeneği) + RSA-PSS imza + AES-256-GCM + HKDF-SHA-512 hibrit zarf protokolü (`QRSA1`).
  - 60 haneli deterministik Güvenlik Numarası (Safety Number) ve PEM/JWK anahtar yedeği dışa/içe aktarma.
- **Vercel Serverless API'leri:** `/api/qrng` (canlı ANU kuantum rastgelelik + CSPRNG yedeği) ve `/api/health`.
- **Kuantum RSA Güvenlik Denetçisi & Demo Modu:** Her sohbetten erişilebilen canlı kripto telemetri paneli ve çevrimdışı iki yönlü şifreli Demo Modu.
- **Modüler Mimari & PWA:** `index.html`, `css/styles.css`, `js/app.js`, `js/i18n.js`, `manifest.webmanifest`, `sw.js`, `vercel.json` (CSP + güvenlik başlıkları + legacy rewrite).
- **Tam Otomatik Test Paketi & CI:** `test/quantum-rsa.test.js`, `test/api.test.js`, `test/app-integrity.test.js` ve `.github/workflows/ci.yml`.

## [3.0.0] — 2026-07-12

### Added
- Tek dosyalık (`quantro-messenger.html`) Supabase gerçek zamanlı mesajlaşma ilk sürümü.
