import { getSupabaseConfig } from './_supabase.js';

export default function handler(req, res) {
  if (req.method !== 'GET') {
    res.setHeader('Allow', 'GET');
    return res.status(405).json({ error: 'Method Not Allowed' });
  }

  const db = getSupabaseConfig();
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  return res.status(200).json({
    ok: true,
    service: 'quantro-messenger',
    version: '7.0.0',
    architecture: 'Zero-Trust BFF (Zero DB credentials or SDK in frontend)',
    database_configured: db.configured,
    env_diagnostics: {
      has_supabase_url: db.hasUrl,
      supabase_url_valid_https: db.urlValidHttps,
      supabase_url_is_postgres_uri: db.urlIsPostgresUri,
      supabase_url_is_placeholder: db.urlIsPlaceholder,
      has_supabase_key: db.hasKey,
      has_dedicated_session_secret: Boolean(process.env.QUANTRO_SESSION_SECRET),
    },
    security: {
      zero_trust_auth: 'AES-256-GCM Encrypted HttpOnly + Secure + SameSite=Strict Cookie',
      csp_strict_script_self: true,
      parameterized_sql: '100% PL/pgSQL typed params + FORCE RLS + auth.uid() binding',
      rate_limiting: 'Server-side IP sliding window + DB-level enforce_rate_limit',
    },
    crypto: {
      protocol: 'QRSA1',
      asymmetric: 'RSA-OAEP-4096 (SHA-256) + RSA-PSS (SHA-256)',
      symmetric: 'AES-256-GCM',
      forward_secrecy: 'HMAC-SHA-512 Quantum Symmetric Ratchet (PFS)',
      media_e2ee: 'Client-side AES-256-GCM + SHA-256 Integrity',
      kdf: 'HKDF-SHA-512',
      quantum_entropy: 'ANU QRNG XOR WebCrypto CSPRNG + BB84 QKD Session Salt',
    },
    timestamp: new Date().toISOString(),
  });
}
