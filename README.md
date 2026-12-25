# Quantro Messenger

Kurulabilir web istemcisi, Android ve Windows başlatıcıları, mesajlaşma API’leri ve PostgreSQL şema değişiklikleri aynı depoda bulunur. Web istemcisi Web Crypto ve IndexedDB kullanır. BB84 bölümü eğitim amaçlı bir simülasyondur.

[Web uygulaması](https://quantro-messenger.vercel.app) · [Bağımlılıklar](./package.json) · [Testler](./test/) · [Sürüm bilgileri](./releases/latest.json)

Android paket sürümü ve Windows başlatıcı sürümü ayrı izlenir. Web önbelleği kimliği sw.js ile sürüm manifestinde eşleşmelidir. /api/health içindeki version alanı eski istemcilerin beklediği API sözleşmesini korur.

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
- **PWA** uygulaması manifest.webmanifest ve sw.js üzerinden kurulabilir.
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
# Node.js 22 ile bağımlılıkları kur ve yerel kontrolleri çalıştır
npm ci
npm test

node scripts/verify-release.mjs
node scripts/local-health.mjs

# Yerel geliştirme sunucusu
npm run dev
```

## Yayın öncesi

node scripts/ci-check.mjs komutu public klasörünü yeniler. npm run build ayrıca yapılandırılmış veritabanına SQL uygulayabilir. İlk olarak ayrı bir prova veritabanı kullanın. GitHub Actions içindeki delivery, browser ve windows işlerini doğrulayın.

Android güncellemesi mevcut sertifikayla imzalanmalıdır. GitHub Actions için QUANTRO_KEYSTORE_BASE64 ve QUANTRO_KEY_PASS değerlerini depo sırlarında tutun. Standart dışı takma ad gerekiyorsa QUANTRO_KEY_ALIAS kullanın. Anahtar dosyasını veya parolayı repoya yazmayın.

## Lisans

MIT — bkz. [LICENSE](./LICENSE).
