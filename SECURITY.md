# Güvenlik Politikası — Quantro Messenger (`QRSA1`)

## Kriptografik Tasarım

Quantro Messenger `v4.0.0`, mesaj içeriklerini sunucuya (Supabase) ulaşmadan önce istemci tarafında Web Crypto API ile şifreler:

| Katman | Algoritma / Standart | Amaç |
| :--- | :--- | :--- |
| **Entropi Karıştırma** | `ANU QRNG XOR crypto.getRandomValues` | Harici kuantum entropi gözlemlense bile güvenliği yerel CSPRNG seviyesinin altına düşürmez. |
| **BB84 QKD Oturum Tuzu** | BB84 simülasyonu + SHA-256 gizlilik büyütme | Oturum tuzu üretimi ve %11 QBER eşiğiyle dinleyici (Eve) tespiti. |
| **Anahtar Türetme** | `HKDF-SHA-512` | Mesaj başına benzersiz 256-bit içerik şifreleme anahtarı (CEK) türetimi. |
| **Asimetrik Anahtar Sarma** | `RSA-OAEP-4096 (SHA-256)` (veya 2048-bit) | CEK'in alıcıların ve gönderenin açık anahtarlarıyla sarılması. |
| **Kimlik & İmza** | `RSA-PSS-2048 (SHA-256, salt=32)` | Zarf bütünlüğü ve gönderen kimlik doğrulaması. |
| **Simetrik Şifreleme** | `AES-256-GCM (128-bit tag + AAD)` | Mesaj gizliliği ve `roomId`/`senderId` bağlam doğrulaması. |

## Dürüst Konumlandırma

- **BB84 QKD** tarayıcı ortamında gerçek optik fiber kuantum kanalı bulunmadığından **eğitim/telemetri ve oturum tuzu katmanı** olarak simüle edilir; gerçek kriptografik gizlilik **AES-256-GCM + RSA-OAEP-4096 + HKDF-SHA-512** ve **ANU QRNG XOR CSPRNG** katmanları tarafından sağlanır.
- RSA özel anahtarları varsayılan olarak **yalnızca tarayıcı belleğinde (in-memory)** tutulur; kullanıcı dilerse Ayarlar → Kuantum RSA Güvenlik altından `.json` yedeğini alıp başka cihaza aktarabilir.

## Güvenlik Açığı Bildirimi

Güvenlik açıklarını herkese açık issue açmak yerine GitHub Private Vulnerability Reporting üzerinden bildirin.
