# Quantro Messenger — Quantum RSA Suite (`v5.0.0`)

[![License: MIT](https://img.shields.io/badge/License-MIT-3ed6c4.svg)](./LICENSE)
[![Crypto: QRSA1+PFS](https://img.shields.io/badge/Crypto-Quantum%20RSA--4096%20%2B%20Double%20Ratchet%20PFS-8b7ff0.svg)](./SECURITY.md)
[![Tests: 27/27](https://img.shields.io/badge/Tests-27%2F27%20Passed-34d399.svg)](./test/)
[![Dependencies: 0](https://img.shields.io/badge/Runtime%20Dependencies-0-34d399.svg)](./package.json)

**Quantro Messenger v5**, **Kuantum Entropi (ANU QRNG + BB84) + Double Ratchet PFS + RSA-OAEP-4096 + E2EE Medya Şifreleme + WebRTC Şifreli Sesli/Görüntülü Arama + IndexedDB Çevrimdışı Kuyruk + 2FA OTP** özelliklerini sıfır harici bağımlılıkla birleştiren tam kapsamlı PWA mesajlaşma platformudur.

> **Canlı Yayın:** <https://quantro-messenger.vercel.app>

---

## Özellikler

- **Kuantum RSA Hibrit Uçtan Uca Şifreleme (`QRSA1`)**
  - **Kuantum Entropi Karıştırıcısı (`/api/qrng`):** Avustralya Ulusal Üniversitesi (ANU) kuantum vakum dalgalanması entropisi, yerel Web Crypto CSPRNG ile `XOR`lanarak karıştırılır (ağ kesintisinde güvenli CSPRNG yedeğine düşer).
  - **BB84 QKD Oturum Katmanı:** 128–512 kübitlik BB84 kuantum anahtar dağıtımı simülasyonu, QBER (Quantum Bit Error Rate) telemetrisi ve %11 Shor–Preskill eşiği ile dinleyici (Eve) tespit testi.
  - **RSA-OAEP-4096 (SHA-256) + RSA-PSS (SHA-256):** Her kullanıcı cihazında asimetrik anahtar çifti üretir; mesaj anahtarları (CEK) alıcıların açık RSA anahtarlarıyla sarılır ve RSA-PSS ile imzalanır.
  - **AES-256-GCM + AAD Bağlama:** Her mesaj benzersiz kuantum-karışımlı 256-bit anahtar ve 96-bit IV ile şifrelenir; `roomId` ve `senderId` AAD olarak bağlanarak odalar arası tekrar (replay) saldırıları engellenir.
  - **60 Haneli Güvenlik Numarası (Safety Number):** İki kullanıcı arasındaki parmak izlerinden deterministik, sıradan bağımsız doğrulama kodu üretilir.
  - **Geriye Dönük Uyumluluk:** Eski istemcilerden gelen şifresiz mesajlar bozulmadan okunur ve "şifresiz" etiketiyle ayrıştırılır.
- **Gerçek Zamanlı Mesajlaşma (Supabase + Çevrimdışı Demo Modu)**
  - Birebir sohbet, grup sohbeti, kişisel şifreli notlar, çevrimiçi durumu, okundu tikleri, tepkiler, yanıtlama, iletme, düzenleme, silme, sohbet içi arama, dosya/medya/sesli mesaj, arşivleme/sabitleme/sessize alma.
  - **Kuantum RSA Demo Modu:** Giriş ekranından tek tıkla çevrimdışı olarak gerçek RSA-4096 + AES-256-GCM + BB84 iki yönlü mesajlaşma testi yapılabilir.
- **10 Dil Desteği:** Türkçe, İngilizce, Arapça (RTL), İspanyolca, Fransızca, İtalyanca, Rusça, Japonca, Korece, Çince.
- **PWA & Sıfır Harici Bağımlılık:** `manifest.webmanifest` + `sw.js` ile kurulabilir; Node.js ≥ 20 ve tarayıcı Web Crypto API üzerinde sıfır npm runtime bağımlılığıyla çalışır.
- **Uygulama İçi Güncelleme & İmzalı Android APK (`v21.0.0`):**
  - `Ayarlar → Uygulama güncellemeleri` ve `/api/updates` üzerinden sürüm denetimi, canlı ilerleme çubuğuyla SHA-256 doğrulamalı APK indirme ve PWA anlık önbellek güncellemesi.
  - `android/` altında APK Signature v2 + v3 imzalı yerel Android uygulaması (`com.quantro.messenger`) ve yerleşik `window.QuantroAndroid` güncelleme köprüsü.
  - `/tanitim/` altında **21st.dev** premium bileşen kompozitiyle oluşturulmuş tanıtım sitesi ve QR kodlu APK indirme merkezi.

---

## Proje Yapısı

```text
Quantro-Messenger/
├── index.html              # Ana PWA uygulama girişi
├── css/styles.css          # Koyu/Açık tema + Kuantum RSA arayüz bileşenleri
├── js/
│   ├── quantum-rsa.js      # İzomorfik QRSA1 kripto motoru (Browser + Node.js)
│   ├── i18n.js             # 10 dil çeviri tablosu
│   └── app.js              # Mesajlaşma, anahtar değişimi ve güvenlik denetçisi
├── api/
│   ├── qrng.js             # Vercel Serverless ANU QRNG + CSPRNG karıştırıcı
│   └── health.js           # Sistem ve kripto yetenek sağlık ucu
├── test/
│   ├── quantum-rsa.test.js # Kriptografik doğrulama, BB84 ve saldırı testleri
│   ├── api.test.js         # Serverless API birim testleri
│   └── app-integrity.test.js # Dosya, güvenlik başlığı ve i18n bütünlük testleri
├── vercel.json             # Güvenlik başlıkları (CSP), rewrite ve fonksiyon ayarları
├── manifest.webmanifest    # PWA manifesti
└── sw.js                   # Service Worker
```

---

## Kurulum ve Test

```bash
# Tüm test paketini çalıştır (Node.js >= 20, sıfır npm kurulumu gerekir)
npm test

# Yerel geliştirme sunucusu
npm run dev
```

## Lisans

MIT — bkz. [LICENSE](./LICENSE).
