# Changelog

Tüm önemli değişiklikler [Keep a Changelog](https://keepachangelog.com/tr/1.1.0/) ve [SemVer](https://semver.org/) standartlarına göre kaydedilir.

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
