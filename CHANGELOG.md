# Changelog

Tüm önemli değişiklikler [Keep a Changelog](https://keepachangelog.com/tr/1.1.0/) ve [SemVer](https://semver.org/) standartlarına göre kaydedilir.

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
