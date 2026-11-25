import { createHmac, randomInt, timingSafeEqual } from 'node:crypto';
import { applySecurityHeaders, checkRateLimit, isTrustedOrigin, parseJsonBody } from './_security.js';

const OTP_TTL_MS = 5 * 60 * 1000; // 5 minutes

function getSecret() {
  return process.env.QUANTRO_OTP_SECRET || 'quantro-messenger-ephemeral-otp-secret-v5';
}

function signChallenge(phone, code, exp) {
  return createHmac('sha256', getSecret())
    .update(`QRSA-OTP-V5|${phone}|${code}|${exp}`)
    .digest('base64url');
}

export function createOtpChallenge(phone, nowMs = Date.now()) {
  const cleanPhone = String(phone || '').trim();
  if (!/^\+905\d{9}$/.test(cleanPhone)) {
    throw new Error('Geçerli bir +905xxxxxxxxx telefon numarası gerekli');
  }
  const code = String(randomInt(100000, 1000000));
  const exp = nowMs + OTP_TTL_MS;
  const sig = signChallenge(cleanPhone, code, exp);
  const token = `${exp}.${sig}`;
  return { phone: cleanPhone, code, exp, token };
}

export function verifyOtpChallenge({ phone, code, token, nowMs = Date.now() }) {
  const cleanPhone = String(phone || '').trim();
  const cleanCode = String(code || '').replace(/\D/g, '');
  if (!cleanPhone || cleanCode.length !== 6 || typeof token !== 'string' || !token.includes('.')) {
    return { valid: false, reason: 'invalid_format' };
  }
  const [expStr, providedSig] = token.split('.');
  const exp = Number.parseInt(expStr, 10);
  if (!Number.isFinite(exp) || nowMs > exp) {
    return { valid: false, reason: 'expired' };
  }
  const expectedSig = signChallenge(cleanPhone, cleanCode, exp);
  const a = Buffer.from(providedSig, 'utf8');
  const b = Buffer.from(expectedSig, 'utf8');
  if (a.length !== b.length || !timingSafeEqual(a, b)) {
    return { valid: false, reason: 'mismatch' };
  }
  return { valid: true, phone: cleanPhone, verifiedAt: new Date(nowMs).toISOString() };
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
  const rl = checkRateLimit(req, 'otp', 15, 60_000);
  if (!rl.allowed) {
    res.setHeader('Retry-After', String(rl.retryAfterSec));
    return res.status(429).json({ ok: false, error: 'Too many OTP requests' });
  }
  res.setHeader('Content-Type', 'application/json; charset=utf-8');

  let body;
  try {
    body = parseJsonBody(req, 4096);
  } catch (err) {
    return res.status(400).json({ ok: false, error: err.message });
  }
  const { action, phone, code, token } = body;

  if (action === 'request') {
    try {
      const challenge = createOtpChallenge(phone);
      const smsWebhook = process.env.SMS_WEBHOOK_URL;
      let delivery = 'instant-preview';

      if (smsWebhook) {
        try {
          await fetch(smsWebhook, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ to: challenge.phone, message: `Quantro Messenger doğrulama kodunuz: ${challenge.code}` }),
          });
          delivery = 'sms';
        } catch {
          delivery = 'instant-preview';
        }
      }

      const response = {
        ok: true,
        delivery,
        token: challenge.token,
        expiresInSec: Math.round(OTP_TTL_MS / 1000),
      };
      // When no external SMS provider is configured, return previewCode for transparent 2FA verification
      if (delivery !== 'sms') {
        response.previewCode = challenge.code;
      }
      return res.status(200).json(response);
    } catch (err) {
      return res.status(400).json({ ok: false, error: err.message });
    }
  }

  if (action === 'verify') {
    const result = verifyOtpChallenge({ phone, code, token });
    if (!result.valid) {
      return res.status(401).json({ ok: false, reason: result.reason });
    }
    return res.status(200).json({ ok: true, ...result });
  }

  return res.status(400).json({ ok: false, error: 'action must be "request" or "verify"' });
}
