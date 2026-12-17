import { timingSafeEqual } from 'node:crypto';
import { callSupabaseRpc, createAnonymousSupabaseSession, getSupabaseConfig } from './_supabase.js';
import { getEmailProviderStatus, getSmsProviderStatus } from './otp.js';
import { buildIceConfig } from './realtime.js';

function verifyCronSecret(req) {
  const expected = String(process.env.CRON_SECRET || '').trim();
  if (!expected) return false;
  const auth = String(req.headers?.authorization || '');
  const prefix = 'Bearer ';
  if (!auth.startsWith(prefix)) return false;
  const supplied = auth.slice(prefix.length);
  const a = Buffer.from(supplied, 'utf8');
  const b = Buffer.from(expected, 'utf8');
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

async function handleRetentionCron(req, res) {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  if (!verifyCronSecret(req)) {
    return res.status(401).json({ ok: false, error: 'Unauthorized cron invocation' });
  }
  const db = getSupabaseConfig();
  if (!db.configured) {
    return res.status(200).json({ ok: true, skipped: true, reason: 'db_not_configured' });
  }
  try {
    const sbAuth = await createAnonymousSupabaseSession();
    const result = await callSupabaseRpc('cleanup_expired_ephemeral_data', {}, sbAuth.accessToken);
    return res.status(200).json({ ok: true, retention: result });
  } catch (err) {
    return res.status(502).json({ ok: false, error: err?.message || 'Retention cleanup failed' });
  }
}

export default function handler(req, res) {
  if (req.method !== 'GET') {
    res.setHeader('Allow', 'GET');
    return res.status(405).json({ error: 'Method Not Allowed' });
  }

  if (req.query?.cron === 'retention') {
    return handleRetentionCron(req, res);
  }

  const db = getSupabaseConfig();
  const sms = getSmsProviderStatus();
  const emailOtp = getEmailProviderStatus();
  const ice = buildIceConfig();

  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  return res.status(200).json({
    ok: true,
    service: 'quantro-messenger',
    version: '10.0.0',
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
    capabilities: {
      realtime_sse: true,
      webrtc_live_signaling: true,
      live_typing_indicator: true,
      full_chat_controls: true,
      all_unicode_emoji_reactions: true,
      chunked_e2ee_max_mb: 50,
      turn_configured: ice.hasTurn,
      sms_provider_configured: sms.configured,
      email_otp_provider_configured: emailOtp.configured,
      google_oauth_configured: Boolean((process.env.GOOGLE_CLIENT_ID || '').trim() && (process.env.GOOGLE_CLIENT_SECRET || '').trim()),
      otp_preview_disabled_in_prod: true,
      vapid_push_configured: Boolean(process.env.VAPID_PUBLIC_KEY && process.env.VAPID_PRIVATE_KEY),
      upstash_redis_configured: Boolean(process.env.UPSTASH_REDIS_REST_URL && process.env.UPSTASH_REDIS_REST_TOKEN),
      otp_password_reset: true,
      session_revocation: true,
      single_query_realtime_delta: true,
      abuse_reporting: true,
      hybrid_pqc_combiner: true,
      ml_kem_768_pqc: true,
      offline_prekey_bundles: true,
      background_web_push_dispatch: true,
      persistent_ws_gateway: Boolean((process.env.WS_GATEWAY_URL || '').trim()),
      enterprise_admin_console: true,
      on_premise_docker_stack: true,
      kvkk_legal_notices: true,
      in_app_updater: true,
      android_apk_distribution: true,
      stripe_configured: Boolean((process.env.STRIPE_SECRET_KEY || '').trim() && (process.env.STRIPE_PRICE_PRO || process.env.STRIPE_PRICE_TEAMS)),
      paddle_configured: Boolean((process.env.PADDLE_API_KEY || '').trim() && (process.env.PADDLE_PRICE_PRO || process.env.PADDLE_PRICE_TEAMS)),
      iyzico_configured: Boolean((process.env.IYZICO_API_KEY || '').trim() && (process.env.IYZICO_SECRET_KEY || '').trim()),
      billing_webhook_configured: Boolean((process.env.STRIPE_WEBHOOK_SECRET || process.env.PADDLE_WEBHOOK_SECRET || process.env.IYZICO_SECRET_KEY || '').trim()),
      r2_large_upload_configured: Boolean((process.env.R2_ENDPOINT || '').trim() && (process.env.R2_BUCKET || '').trim() && (process.env.R2_ACCESS_KEY_ID || '').trim() && (process.env.R2_SECRET_ACCESS_KEY || '').trim()),
      billing_configured: Boolean(
        ((process.env.STRIPE_SECRET_KEY || '').trim() && (process.env.STRIPE_PRICE_PRO || process.env.STRIPE_PRICE_TEAMS))
        || ((process.env.PADDLE_API_KEY || '').trim() && (process.env.PADDLE_PRICE_PRO || process.env.PADDLE_PRICE_TEAMS))
        || ((process.env.IYZICO_API_KEY || '').trim() && (process.env.IYZICO_SECRET_KEY || '').trim())
      ),
    },
    security: {
      zero_trust_auth: 'AES-256-GCM Encrypted HttpOnly + Secure + SameSite=Strict Cookie (365d sliding)',
      csp_strict_script_self: true,
      parameterized_sql: '100% PL/pgSQL typed params + FORCE RLS + auth.uid() binding',
      rate_limiting: 'Server-side IP sliding window + DB-level enforce_rate_limit',
    },
    crypto: {
      protocol: 'QRSA1',
      post_quantum_kem: 'NIST FIPS 203 ML-KEM-768 (1184B pk / 1088B ct)',
      asymmetric: 'RSA-OAEP-4096 (SHA-256) + ML-KEM-768 + RSA-PSS (SHA-256)',
      symmetric: 'AES-256-GCM',
      forward_secrecy: 'ECDH P-256 DH Ratchet + HMAC-SHA-512 Symmetric Ratchet (PFS)',
      media_e2ee: 'Chunked Client-side AES-256-GCM (up to 50 MB) + SHA-256 Integrity',
      kdf: 'HKDF-SHA-512 (NIST SP 800-227 Hybrid Combiner)',
      quantum_entropy: 'ANU QRNG XOR WebCrypto CSPRNG (+ Educational BB84 Simulator)',
    },
    timestamp: new Date().toISOString(),
  });
}
