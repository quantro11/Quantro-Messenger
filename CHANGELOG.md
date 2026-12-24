# Changelog

Tüm önemli değişiklikler [Keep a Changelog](https://keepachangelog.com/tr/1.1.0/) ve [SemVer](https://semver.org/) standartlarına göre kaydedilir.

## [26.5.0] — 2026-12-24 (Cloudflare Global TURN, Zero-Knowledge Cloud Key Vault, Group Admin, Link Previews, Live Location & Group Conference Calls)

### Added
- **Cloudflare Global Anycast TURN (`api/realtime.js`):** Ayda 1 TB ücretsiz global anycast WebRTC rölesi (`CF_TURN_KEY_ID` + `CF_TURN_API_TOKEN`) ile mobil 4.5G/5G ve kurumsal Wi-Fi ağlarında kesintisiz sesli/görüntülü aramalar.
- **Grup Sesli / Görüntülü Konferans Araması (`js/group-call.js`, `#group-call-overlay`):** 6 katılımcıya kadar mesh WebRTC grup araması (mikrofon, kamera, katılımcı ızgarası).
- **Zero-Knowledge Şifreli Bulut Anahtar Yedeği (`js/cloud-key-vault.js`, `sql/v29_cloud_key_vault.sql`):** Tarayıcıda 310.000 turlu PBKDF2-SHA256 + AES-256-GCM (AAD) ile şifrelenmiş bulut anahtar yedeği; yeni cihazda tek parolayla tüm eski E2EE sohbetleri geri yükleme.
- **Sohbet İçi Link Önizleme Kartları & Canlı Konum (15 dk / 1 saat) (`js/live-features.js`, `api/settings.js`):** SSRF korumalı, kullanıcı IP'si sızdırmayan otomatik HTTPS link önizleme kartları ve süreli canlı konum paylaşımı.
- **3 Sekmeli Medya/Belge/Bağlantı Galerisi, Gelişmiş Grup Yönetimi, `@Bahsetme`, Ses Kayıt Duraklat/Devam Et & İstemci Fotoğraf Sıkıştırma (`js/chat-ergonomics.js`, `sql/v28_group_admin_controls.sql`):** Yönetici rolleri, duyuru modu, sıfırlanabilir `/?join=` grup davet linkleri, `@kullanıcıadı` tamamlama ve gönderim öncesi `<canvas>` fotoğraf sıkıştırma/90° döndürme.

## [24.0.0] — 2026-12-16 (Sovereign Post-Quantum ML-KEM-768, PreKey Bundles, Background Web Push, Persistent WS/Docker Stack & Enterprise Admin Console)

### Security & Cryptography
- **Gerçek NIST FIPS 203 ML-KEM-768 Post-Kuantum KEM (`js/ml-kem-768.js`, `js/quantum-rsa.js`):**
  - Denetlenmiş `@noble/post-quantum` ML-KEM-768 (1184B public key, 2400B secret key, 1088B ciphertext) 30.8 KB sıfır-CDN ES modülü olarak derlendi ve `combineHybridSecrets` üzerinden RSA-OAEP-4096 + AES-256-GCM ile kırılmaz hibrit şifrelemeye bağlandı.
  - BB84 paneli şeffaf biçimde *"BB84 Kanal Simülatörü (Eğitim / Test)"* olarak etiketlendi.
- **Çevrimdışı PreKey Bundle Sunucusu (`sql/v24_sovereign_pqc_enterprise.sql`, `api/rooms.js`):**
  - `user_prekey_bundles` tablosu (FORCE RLS) ile karşı taraf çevrimdışı olsa dahi ilk mesajdan itibaren gerçek ML-KEM-768 + RSA-4096 E2EE sağlanır.

### Infrastructure & Scale
- **Gerçek Arka Plan VAPID Web Push Gönderici (`api/_push-sender.js`, `api/messages.js`, `api/realtime.js`, `api/push.js`):**
  - Yeni mesaj ve gelen WebRTC arama tekliflerinde çevrimdışı oda üyelerinin cihazlarına sıfır düz metinli arka plan push bildirimi gönderilir.
- **Kalıcı WebSocket Gateway & Tek Komut Docker Sovereign On-Premise (`server/ws-gateway.mjs`, `docker-compose.sovereign.yml`, `Dockerfile`, `deploy/coturn/turnserver.conf`):**
  - 50.000+ eşzamanlı bağlantılı kalıcı WebSocket sunucusu, çift-taşıyıcı istemci (`WebSocket` → `SSE` otomatik geçiş) ve kurum içi `PostgreSQL 16 + Redis 7 + WS Gateway + coturn TLS TURN` kurulum paketi eklendi.

### Revenue, Enterprise & Observability
- **Pro / Vault Teams / Sovereign Planları & Kurumsal Yönetim Paneli (`js/billing-admin.js`, `api/settings.js`, `js/wp-settings.js`):**
  - Koltuk bazlı ekip yönetimi, üye çıkarınca sunucu tarafı anında oturum iptali (`session_version` + dağıtık Redis önbellek temizliği), zorunlu `FLAG_SECURE` & kurumsal filigran politikası, Stripe Checkout / pilot aktivasyonu ve KVKK/GDPR JSON uyumluluk raporu dışa aktarımı.
- **Sıfır-PII İstemci SLA & Performans Gözlemlenebilirliği (`js/observability.js`)** ve **Kurulumsuz Misafir Davet Girişi (`#guest-invite-banner`)**.
- **Android APK v24.0.0:** Yerel Android Share Sheet (`ACTION_SEND`) hedefi ve `getNativeSecurityCapabilities()` köprüsü.

## [23.0.0] — 2026-12-16 (Beyond-WhatsApp Value Suite: Workspaces, E2EE Task Cards, Global Voice/Text Search, Ephemeral Invites & Android FLAG_SECURE Shielded Rooms)

### Added
- **Çoklu Çalışma Alanı Profilleri (`js/pro-features.js`, `js/app.js`, `index.html`):**
  - Kenar çubuğu üstünde `🌐 Tümü`, `💼 İş`, `🏡 Aile`, `✨ Kişisel` çalışma alanı çubuğu, sohbet başına alan atama ve her çalışma alanı için bağımsız tek dokunuşlu bildirim susturma.
- **Sohbet İçi Şifreli E2EE Görev / Karar Kartları (`task_card` & `task_toggle`):**
  - Ekle (`+`) menüsünden veya herhangi bir mesajı `📋 Göreve Dönüştür` ile sorumlu, son tarih, canlı ilerleme yüzdesi ve karşılıklı anlık senkronize olan onay kutulu şifreli görev kartları.
- **Cihaz İçi Küresel E2EE & Sesli Mesaj Dökümü Arama (`Ctrl+Shift+F`, `#global-search-overlay`):**
  - Sunucuya tek bir düz metin göndermeden tüm sohbetlerdeki mesajları, görev kartlarını ve sesli mesaj dökümlerini yerelde indeksler ve anında eşleşen mesaja zıplar; sesli mesajlara otomatik tek satırlık özet çipi ekler.
- **Telefon Numarası Paylaşmadan Anonim / Tek Kullanımlık Davet Linkleri (`api/_security.js`, `api/rooms.js`, `#nc-pane-invite`):**
  - AES-256-GCM şifreli `QINV1` davet jetonları (`15 dk`, `1 saat`, `24 saat`, `7 gün`, tek kullanımlık Upstash/dağıtık koruma) ve çevrimdışı QR kodu; davet edenin telefon numarası linkte asla açık görünmez.
- **Kalkanlı Gizli Oda & Yerel Android `FLAG_SECURE` Köprüsü (`MainActivity.java`, `js/app.js`, `js/wp-settings.js`):**
  - Oda bazlı veya uygulama geneli `setScreenShield(true)` Android `WindowManager.LayoutParams.FLAG_SECURE` ekran görüntüsü/kayıt engeli, dinamik adli filigran, pencere odak kaybında anında bulanık koruma perdesi, ekran görüntüsü kısayol algılama ve 30 saniyede otomatik pano temizleme.

## [22.0.0] — 2026-12-15 (True OTA In-App Updates, Password Reset DB Fix, WhatsApp Notifications/Calls, Sticker Studio & Pro Productivity)

### Fixed
- **Şifre Sıfırlama Veritabanı Göç Zinciri (`sql/v13`–`v20`, `scripts/migrate.mjs`, `api/auth.js`):**
  - `v14_session_revocation.sql` içindeki `42P13` dönüş tipi çatışması (`DROP FUNCTION IF EXISTS public.set_my_account_password(TEXT)`), `v15`/`v17` içindeki `typing_indicators`→`room_typing` / `message_deletions`→`hidden_messages` tablo adları ve `v20` içindeki `chat_users`/`chat_rooms` FK referansları onarıldı.
  - `scripts/migrate.mjs` her göç dosyasını bağımsız olarak çalıştırıp sonunda her koşulda `NOTIFY pgrst, 'reload schema'` tetikleyecek şekilde sertleştirildi; `public.reset_account_password_by_identifier` artık PostgREST şema önbelleğinde daima kayıtlı.
- **Görüntülü Aramada Aynalama Kaldırıldı (`css/styles.css`, `js/webrtc-call.js`, `index.html`):**
  - Yerel ve uzak video akışlarında aynalama (`scaleX(-1)`) tamamen kaldırıldı (`transform: none !important`) ve canlı ön/arka kamera değiştirici (`#call-switch-cam-btn`) eklendi.

### Added
- **Gerçek Uygulama İçi OTA Güncelleme — Yeni APK Gerektirmez (`js/app-updater.js`, `api/updates.js`, `android/MainActivity.java`, `sw.js`):**
  - `applyOtaInAppUpdate()` yeni sürüm varlıklarını doğrudan uygulama içinden canlı ilerleme çubuğuyla indirir, Service Worker + `QuantroAndroid.clearWebCacheAndReload()` ile önbelleği tazeler; kullanıcılar her güncellemede yeni APK kurmak zorunda kalmaz.
- **Otomatik Uygulama ↔ Tanıtım Sitesi CI/CD Senkronizasyonu (`api/updates.js`, `vercel.json`, `.github/workflows/build-apk.yml`):**
  - CORS destekli `/api/updates` ve `/downloads/*.apk` başlıklarıyla tanıtım sitesi her dağıtımda en güncel sürümü, OTA build ID'sini, SHA-256 özetini, QR kodunu ve APK dosyasını otomatik olarak canlı çeker.
  - GitHub Actions CI/CD her güncellemede APK'yı yeniden imzalayıp `latest` GitHub Release'ini otomatik senkronize eder.
- **WhatsApp Tarzı Okunabilir Bildirim & Kayan Arama Sistemi (`index.html`, `js/app.js`, `sw.js`, `css/styles.css`):**
  - Gelen E2EE mesajlar cihazda çözülerek okunabilir 2 satırlık premium bildirim kartında (hızlı yanıt & okundu işaretleme) ve OS bildiriminde aksiyon butonlarıyla gösterilir.
  - Gelen sesli/görüntülü aramalar kayan bildirim kartıyla (`Yanıtla`, `Reddet`, hızlı reddetme mesajları, `Tam Ekran`) gelir.
- **Tam Sticker Stüdyosu + WhatsApp Sticker Aktarımı (`js/sticker-engine.js`, `index.html`, `js/app.js`):**
  - 4 dahili sıfır-CDN çıkartma paketi (26 çıkartma), kenarlıksız E2EE çıkartma balonları, gelen çıkartmaları favorilere ekleme, görselden özel çıkartma üretme ve WhatsApp `.webp` / `.wastickers` ZIP paketlerini doğrudan içe aktarma.
- **Tam Ekran WhatsApp Tarzı Profil Fotoğrafı Görüntüleyici (`#avatar-viewer-overlay`):**
  - Sohbet başlığı, kişi bilgisi ve profil ayarlarındaki avatarlara tıklayınca yakınlaştırılabilir, indirilebilir tam ekran görüntüleyici açılır.
- **WhatsApp Ötesi Katma Değerli Üretkenlik Özellikleri (`js/pro-features.js`):**
  - Zamanlanmış E2EE mesaj gönderimi, `/komut` hızlı metin şablonları (otomatik tamamlama + yönetici) ve Odak Modu (Sessiz Saatler).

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
