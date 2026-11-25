export default function handler(req, res) {
  if (req.method !== 'GET') {
    res.setHeader('Allow', 'GET');
    return res.status(405).json({ error: 'Method Not Allowed' });
  }

  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  return res.status(200).json({
    ok: true,
    service: 'quantro-messenger',
    version: '5.0.0',
    crypto: {
      protocol: 'QRSA1',
      asymmetric: 'RSA-OAEP-4096 (SHA-256) + RSA-PSS (SHA-256)',
      symmetric: 'AES-256-GCM',
      forward_secrecy: 'HMAC-SHA-512 Quantum Symmetric Ratchet (PFS)',
      media_e2ee: 'Client-side AES-256-GCM + SHA-256 Integrity',
      kdf: 'HKDF-SHA-512',
      quantum_entropy: 'ANU QRNG XOR WebCrypto CSPRNG + BB84 QKD Session Salt',
    },
    features: {
      webrtc_calls: true,
      otp_2fa: true,
      web_push: true,
      offline_outbox: true,
      disappearing_messages: true,
      polls: true,
      starred_messages: true,
    },
    timestamp: new Date().toISOString(),
  });
}
