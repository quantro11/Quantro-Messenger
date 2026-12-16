import { createHmac, randomBytes, randomInt, timingSafeEqual } from 'node:crypto';
import {
  applySecurityHeaders,
  checkRateLimitDistributed,
  checkSmsCooldownDistributed,
  isTrustedOrigin,
  logSecurityEvent,
  parseJsonBody,
} from './_security.js';

const OTP_TTL_MS = 5 * 60 * 1000; // 5 minutes
const VALID_PURPOSES = new Set(['any', 'register', 'login', 'reset_password']);

function isProductionRuntime() {
  return process.env.VERCEL === '1' || process.env.NODE_ENV === 'production';
}

function getSecret() {
  const secret =
    process.env.QUANTRO_OTP_SECRET ||
    process.env.QUANTRO_SESSION_SECRET ||
    process.env.SUPABASE_SECRET_KEY ||
    process.env.SUPABASE_SERVICE_ROLE_KEY;
  if (!secret && isProductionRuntime()) {
    throw new Error('OTP secret is not configured in production environment');
  }
  return secret || 'quantro-messenger-local-test-otp-secret-v6';
}

function normalizePurpose(raw) {
  const p = String(raw || 'any').trim().toLowerCase();
  return VALID_PURPOSES.has(p) ? p : 'any';
}

function signChallengeV6(phone, code, exp, jti, purpose, delivery) {
  return createHmac('sha256', getSecret())
    .update(`QRSA-OTP-V6|${purpose}|${delivery}|${phone}|${code}|${exp}|${jti}`)
    .digest('base64url');
}

function signLegacyV5(phone, code, exp) {
  return createHmac('sha256', getSecret())
    .update(`QRSA-OTP-V5|${phone}|${code}|${exp}`)
    .digest('base64url');
}

export function createOtpChallenge(phone, nowMs = Date.now(), { purpose = 'any', delivery = 'sms' } = {}) {
  const cleanPhone = String(phone || '').trim();
  if (!/^\+905\d{9}$/.test(cleanPhone)) {
    throw new Error('Geçerli bir +905xxxxxxxxx telefon numarası gerekli');
  }
  const safePurpose = normalizePurpose(purpose);
  const safeDelivery = delivery === 'sms' ? 'sms' : 'dev';
  const code = String(randomInt(100000, 1000000));
  const exp = nowMs + OTP_TTL_MS;
  const jti = randomBytes(9).toString('base64url');
  const sig = signChallengeV6(cleanPhone, code, exp, jti, safePurpose, safeDelivery);
  const token = `${exp}.${jti}.${safePurpose}.${safeDelivery}.${sig}`;
  return { phone: cleanPhone, code, exp, jti, purpose: safePurpose, delivery: safeDelivery, token };
}

export function verifyOtpChallenge({ phone, code, token, expectedPurpose = null, requireSmsInProd = false, nowMs = Date.now() }) {
  const cleanPhone = String(phone || '').trim();
  const cleanCode = String(code || '').replace(/\D/g, '');
  if (!cleanPhone || cleanCode.length !== 6 || typeof token !== 'string' || !token.includes('.')) {
    return { valid: false, reason: 'invalid_format' };
  }
  const parts = token.split('.');

  // v6 format: exp.jti.purpose.delivery.sig
  if (parts.length === 5) {
    const [expStr, jti, purpose, delivery, providedSig] = parts;
    const exp = Number.parseInt(expStr, 10);
    if (!Number.isFinite(exp) || nowMs > exp) {
      return { valid: false, reason: 'expired' };
    }
    if (!jti || jti.length < 8 || !VALID_PURPOSES.has(purpose)) {
      return { valid: false, reason: 'invalid_format' };
    }
    if (expectedPurpose && purpose !== 'any' && purpose !== expectedPurpose) {
      return { valid: false, reason: 'purpose_mismatch' };
    }
    if (requireSmsInProd && isProductionRuntime() && delivery !== 'sms') {
      return { valid: false, reason: 'sms_delivery_required' };
    }
    const expectedSig = signChallengeV6(cleanPhone, cleanCode, exp, jti, purpose, delivery);
    const a = Buffer.from(providedSig, 'utf8');
    const b = Buffer.from(expectedSig, 'utf8');
    if (a.length !== b.length || !timingSafeEqual(a, b)) {
      return { valid: false, reason: 'mismatch' };
    }
    return {
      valid: true,
      phone: cleanPhone,
      jti,
      exp,
      purpose,
      delivery,
      verifiedAt: new Date(nowMs).toISOString(),
    };
  }

  // Backward-compatible legacy v5 format (exp.sig) — blocked for sensitive prod flows
  if (parts.length === 2) {
    if (requireSmsInProd && isProductionRuntime()) {
      return { valid: false, reason: 'sms_delivery_required' };
    }
    const [expStr, providedSig] = parts;
    const exp = Number.parseInt(expStr, 10);
    if (!Number.isFinite(exp) || nowMs > exp) {
      return { valid: false, reason: 'expired' };
    }
    const expectedSig = signLegacyV5(cleanPhone, cleanCode, exp);
    const a = Buffer.from(providedSig, 'utf8');
    const b = Buffer.from(expectedSig, 'utf8');
    if (a.length !== b.length || !timingSafeEqual(a, b)) {
      return { valid: false, reason: 'mismatch' };
    }
    return {
      valid: true,
      phone: cleanPhone,
      jti: `legacy_${expStr}_${providedSig.slice(0, 12)}`,
      exp,
      purpose: 'any',
      delivery: 'dev',
      verifiedAt: new Date(nowMs).toISOString(),
    };
  }

  return { valid: false, reason: 'invalid_format' };
}

export function getSmsProviderStatus() {
  if (process.env.NETGSM_USERCODE && process.env.NETGSM_PASSWORD && process.env.NETGSM_MSGHEADER) {
    return { configured: true, provider: 'netgsm' };
  }
  if (process.env.ILETIMERKEZI_API_KEY && process.env.ILETIMERKEZI_API_HASH && process.env.ILETIMERKEZI_SENDER) {
    return { configured: true, provider: 'iletimerkezi' };
  }
  if (process.env.TWILIO_ACCOUNT_SID && process.env.TWILIO_AUTH_TOKEN && process.env.TWILIO_FROM_NUMBER) {
    return { configured: true, provider: 'twilio' };
  }
  if (process.env.VONAGE_API_KEY && process.env.VONAGE_API_SECRET) {
    return { configured: true, provider: 'vonage' };
  }
  if (process.env.SMS_WEBHOOK_URL) {
    return { configured: true, provider: 'webhook' };
  }
  return { configured: false, provider: 'preview' };
}

export async function dispatchSms(phone, code, { purpose = 'any', fetchImpl = globalThis.fetch } = {}) {
  const purposeLabel = purpose === 'reset_password'
    ? 'Quantro Messenger sifre sifirlama kodunuz'
    : 'Quantro Messenger dogrulama kodunuz';
  const message = `${purposeLabel}: ${code} (5 dk gecerlidir. Kimseyle paylasmayin.)`;

  // 1. Netgsm (Türkiye GSM operatör standardı)
  if (process.env.NETGSM_USERCODE && process.env.NETGSM_PASSWORD && process.env.NETGSM_MSGHEADER) {
    const gsmno = phone.replace(/^\+/, '');
    const resp = await fetchImpl('https://api.netgsm.com.tr/sms/rest/v2/send', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: 'Basic ' + Buffer.from(`${process.env.NETGSM_USERCODE}:${process.env.NETGSM_PASSWORD}`).toString('base64'),
      },
      body: JSON.stringify({
        msgheader: process.env.NETGSM_MSGHEADER,
        messages: [{ msg: message, no: gsmno }],
        encoding: 'TR',
      }),
    });
    if (!resp.ok) throw new Error(`Netgsm SMS failed (${resp.status})`);
    return { delivery: 'sms', provider: 'netgsm' };
  }

  // 2. İleti Merkezi (Türkiye GSM SMS API)
  if (process.env.ILETIMERKEZI_API_KEY && process.env.ILETIMERKEZI_API_HASH && process.env.ILETIMERKEZI_SENDER) {
    const gsmno = phone.replace(/^\+90/, '');
    const resp = await fetchImpl('https://api.iletimerkezi.com/v1/send-sms/json', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        request: {
          authentication: {
            key: process.env.ILETIMERKEZI_API_KEY,
            hash: process.env.ILETIMERKEZI_API_HASH,
          },
          order: {
            sender: process.env.ILETIMERKEZI_SENDER,
            iys: '0',
            message: {
              text: message,
              receipents: { number: [gsmno] },
            },
          },
        },
      }),
    });
    if (!resp.ok) throw new Error(`İleti Merkezi SMS failed (${resp.status})`);
    return { delivery: 'sms', provider: 'iletimerkezi' };
  }

  // 3. Twilio Programmable Messaging
  if (process.env.TWILIO_ACCOUNT_SID && process.env.TWILIO_AUTH_TOKEN && process.env.TWILIO_FROM_NUMBER) {
    const sid = process.env.TWILIO_ACCOUNT_SID;
    const form = new URLSearchParams({
      To: phone,
      From: process.env.TWILIO_FROM_NUMBER,
      Body: message,
    });
    const resp = await fetchImpl(`https://api.twilio.com/2010-04-01/Accounts/${encodeURIComponent(sid)}/Messages.json`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Authorization: 'Basic ' + Buffer.from(`${sid}:${process.env.TWILIO_AUTH_TOKEN}`).toString('base64'),
      },
      body: form.toString(),
    });
    if (!resp.ok) throw new Error(`Twilio SMS failed (${resp.status})`);
    return { delivery: 'sms', provider: 'twilio' };
  }

  // 4. Vonage SMS API
  if (process.env.VONAGE_API_KEY && process.env.VONAGE_API_SECRET) {
    const resp = await fetchImpl('https://rest.nexmo.com/sms/json', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        api_key: process.env.VONAGE_API_KEY,
        api_secret: process.env.VONAGE_API_SECRET,
        from: process.env.VONAGE_FROM || 'Quantro',
        to: phone.replace(/^\+/, ''),
        text: message,
      }),
    });
    if (!resp.ok) throw new Error(`Vonage SMS failed (${resp.status})`);
    return { delivery: 'sms', provider: 'vonage' };
  }

  // 5. Generic HTTPS SMS Webhook
  if (process.env.SMS_WEBHOOK_URL) {
    const resp = await fetchImpl(process.env.SMS_WEBHOOK_URL, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...(process.env.SMS_WEBHOOK_SECRET ? { 'X-Webhook-Secret': process.env.SMS_WEBHOOK_SECRET } : {}),
      },
      body: JSON.stringify({ to: phone, message, purpose }),
    });
    if (!resp.ok) throw new Error(`SMS webhook failed (${resp.status})`);
    return { delivery: 'sms', provider: 'webhook' };
  }

  return { delivery: 'instant-preview', provider: 'preview' };
}

export default async function handler(req, res) {
  applySecurityHeaders(req, res);
  if (req.method !== 'POST') {
    res.setHeader('Allow', 'POST');
    return res.status(405).json({ error: 'Method Not Allowed' });
  }
  if (!isTrustedOrigin(req)) {
    return res.status(403).json({ ok: false, error: 'Untrusted origin' });
  }
  const rl = await checkRateLimitDistributed(req, 'otp', 12, 60_000);
  if (!rl.allowed) {
    res.setHeader('Retry-After', String(rl.retryAfterSec));
    return res.status(429).json({ ok: false, error: 'Çok fazla SMS kodu isteği. Lütfen biraz bekleyin.' });
  }
  res.setHeader('Content-Type', 'application/json; charset=utf-8');

  let body;
  try {
    body = parseJsonBody(req, 4096);
  } catch (err) {
    return res.status(400).json({ ok: false, error: err.message });
  }
  const { action, phone, code, token, purpose } = body;

  if (action === 'request') {
    try {
      const safePurpose = normalizePurpose(purpose);
      const status = getSmsProviderStatus();

      // P0 SECURITY: NEVER leak previewCode in production! Fail closed if no SMS gateway is configured!
      if (!status.configured && isProductionRuntime()) {
        logSecurityEvent('otp_blocked_sms_unconfigured', { phone, purpose: safePurpose });
        return res.status(503).json({
          ok: false,
          code: 'SMS_NOT_CONFIGURED',
          error: 'SMS gönderim servisi (Netgsm, İleti Merkezi, Twilio veya Vonage) henüz sunucuda yapılandırılmadı. Güvenlik gereği doğrulama kodu ekranda gösterilmez.',
        });
      }

      // Per-phone 60s SMS anti-bombing cooldown when sending real SMS or in production
      if (status.configured || isProductionRuntime()) {
        const cleanPhoneCheck = String(phone || '').trim();
        if (/^\+905\d{9}$/.test(cleanPhoneCheck)) {
          const cd = await checkSmsCooldownDistributed(cleanPhoneCheck, 60);
          if (!cd.allowed) {
            res.setHeader('Retry-After', String(cd.retryAfterSec));
            return res.status(429).json({
              ok: false,
              code: 'SMS_COOLDOWN',
              retryAfterSec: cd.retryAfterSec,
              error: `Yeni SMS kodu istemek için ${cd.retryAfterSec} saniye bekleyin.`,
            });
          }
        }
      }

      const challenge = createOtpChallenge(phone, Date.now(), {
        purpose: safePurpose,
        delivery: status.configured ? 'sms' : 'dev',
      });
      let sent = { delivery: 'instant-preview', provider: 'preview' };

      if (status.configured) {
        try {
          sent = await dispatchSms(challenge.phone, challenge.code, { purpose: safePurpose });
        } catch (smsErr) {
          // Fail closed when a real SMS provider is configured — NEVER leak OTP in response!
          logSecurityEvent('sms_dispatch_failed', { phone: challenge.phone, provider: status.provider });
          return res.status(502).json({ ok: false, error: `SMS gönderilemedi (${status.provider}): ${smsErr.message}` });
        }
      }

      const maskedPhone = `${challenge.phone.slice(0, 6)}***${challenge.phone.slice(-2)}`;
      const response = {
        ok: true,
        delivery: sent.delivery,
        provider: sent.provider,
        maskedPhone,
        purpose: safePurpose,
        token: challenge.token,
        expiresInSec: Math.round(OTP_TTL_MS / 1000),
        cooldownSec: 60,
      };
      // Preview code allowed ONLY in non-production local development/unit tests!
      if (sent.delivery !== 'sms' && !isProductionRuntime()) {
        response.previewCode = challenge.code;
      }
      return res.status(200).json(response);
    } catch (err) {
      return res.status(400).json({ ok: false, error: err.message });
    }
  }

  if (action === 'verify') {
    const result = verifyOtpChallenge({
      phone,
      code,
      token,
      expectedPurpose: purpose ? normalizePurpose(purpose) : null,
      requireSmsInProd: isProductionRuntime(),
    });
    if (!result.valid) {
      return res.status(401).json({ ok: false, reason: result.reason });
    }
    return res.status(200).json({ ok: true, ...result });
  }

  return res.status(400).json({ ok: false, error: 'action must be "request" or "verify"' });
}
