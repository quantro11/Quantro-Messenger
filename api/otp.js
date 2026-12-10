import { createHmac, randomInt, timingSafeEqual } from 'node:crypto';
import { applySecurityHeaders, checkRateLimitDistributed, isTrustedOrigin, parseJsonBody } from './_security.js';

const OTP_TTL_MS = 5 * 60 * 1000; // 5 minutes

function getSecret() {
  return process.env.QUANTRO_OTP_SECRET || process.env.QUANTRO_SESSION_SECRET || 'quantro-messenger-ephemeral-otp-secret-v5';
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

export function getSmsProviderStatus() {
  if (process.env.NETGSM_USERCODE && process.env.NETGSM_PASSWORD && process.env.NETGSM_MSGHEADER) {
    return { configured: true, provider: 'netgsm' };
  }
  if (process.env.TWILIO_ACCOUNT_SID && process.env.TWILIO_AUTH_TOKEN && process.env.TWILIO_FROM_NUMBER) {
    return { configured: true, provider: 'twilio' };
  }
  if (process.env.SMS_WEBHOOK_URL) {
    return { configured: true, provider: 'webhook' };
  }
  return { configured: false, provider: 'preview' };
}

async function dispatchSms(phone, code, fetchImpl = globalThis.fetch) {
  const message = `Quantro Messenger doğrulama kodunuz: ${code} (5 dakika geçerlidir)`;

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

  // 2. Twilio Programmable Messaging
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

  // 3. Generic HTTPS SMS Webhook
  if (process.env.SMS_WEBHOOK_URL) {
    const resp = await fetchImpl(process.env.SMS_WEBHOOK_URL, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...(process.env.SMS_WEBHOOK_SECRET ? { 'X-Webhook-Secret': process.env.SMS_WEBHOOK_SECRET } : {}),
      },
      body: JSON.stringify({ to: phone, message }),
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
  const rl = await checkRateLimitDistributed(req, 'otp', 15, 60_000);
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
      const status = getSmsProviderStatus();
      let sent = { delivery: 'instant-preview', provider: 'preview' };

      if (status.configured) {
        try {
          sent = await dispatchSms(challenge.phone, challenge.code);
        } catch (smsErr) {
          // Fail closed when a real SMS provider is explicitly configured — never leak OTP in response!
          return res.status(502).json({ ok: false, error: `SMS gönderilemedi (${status.provider}): ${smsErr.message}` });
        }
      }

      const response = {
        ok: true,
        delivery: sent.delivery,
        provider: sent.provider,
        token: challenge.token,
        expiresInSec: Math.round(OTP_TTL_MS / 1000),
      };
      if (sent.delivery !== 'sms') {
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
