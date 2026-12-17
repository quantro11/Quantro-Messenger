import { createHmac, randomBytes, randomInt, timingSafeEqual } from 'node:crypto';
import {
  applySecurityHeaders,
  checkRateLimitDistributed,
  checkSmsCooldownDistributed,
  isTrustedOrigin,
  logSecurityEvent,
  parseJsonBody,
  validateEmail,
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

function signChallengeV6(target, code, exp, jti, purpose, delivery) {
  return createHmac('sha256', getSecret())
    .update(`QRSA-OTP-V6|${purpose}|${delivery}|${target}|${code}|${exp}|${jti}`)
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
  return { phone: cleanPhone, target: cleanPhone, channel: 'sms', code, exp, jti, purpose: safePurpose, delivery: safeDelivery, token };
}

export function createEmailOtpChallenge(email, nowMs = Date.now(), { purpose = 'reset_password', delivery = 'email' } = {}) {
  const cleanEmail = validateEmail(email);
  if (!cleanEmail) {
    throw new Error('Geçerli bir e-posta adresi gerekli (ör. ad@ornek.com)');
  }
  const safePurpose = normalizePurpose(purpose);
  const safeDelivery = delivery === 'email' ? 'email' : 'dev';
  const code = String(randomInt(100000, 1000000));
  const exp = nowMs + OTP_TTL_MS;
  const jti = randomBytes(9).toString('base64url');
  const targetKey = `email:${cleanEmail}`;
  const sig = signChallengeV6(targetKey, code, exp, jti, safePurpose, safeDelivery);
  const token = `${exp}.${jti}.${safePurpose}.${safeDelivery}.${sig}`;
  return { email: cleanEmail, target: targetKey, channel: 'email', code, exp, jti, purpose: safePurpose, delivery: safeDelivery, token };
}

export function verifyOtpChallenge({
  phone = null,
  email = null,
  code,
  token,
  expectedPurpose = null,
  requireSmsInProd = false,
  requireRealDeliveryInProd = false,
  nowMs = Date.now(),
}) {
  const isEmailTarget = Boolean(email && !phone);
  const cleanEmail = isEmailTarget ? validateEmail(email) : '';
  const cleanPhone = !isEmailTarget ? String(phone || '').trim() : '';
  const target = isEmailTarget ? (cleanEmail ? `email:${cleanEmail}` : '') : cleanPhone;
  const cleanCode = String(code || '').replace(/\D/g, '');
  if (!target || cleanCode.length !== 6 || typeof token !== 'string' || !token.includes('.')) {
    return { valid: false, reason: 'invalid_format' };
  }
  const parts = token.split('.');
  const mustBeRealInProd = Boolean(requireSmsInProd || requireRealDeliveryInProd);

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
    if (mustBeRealInProd && isProductionRuntime()) {
      const validReal = isEmailTarget ? delivery === 'email' : delivery === 'sms';
      if (!validReal) {
        return { valid: false, reason: isEmailTarget ? 'email_delivery_required' : 'sms_delivery_required' };
      }
    }
    const expectedSig = signChallengeV6(target, cleanCode, exp, jti, purpose, delivery);
    const a = Buffer.from(providedSig, 'utf8');
    const b = Buffer.from(expectedSig, 'utf8');
    if (a.length !== b.length || !timingSafeEqual(a, b)) {
      return { valid: false, reason: 'mismatch' };
    }
    return {
      valid: true,
      phone: cleanPhone || null,
      email: cleanEmail || null,
      channel: isEmailTarget ? 'email' : 'sms',
      jti,
      exp,
      purpose,
      delivery,
      verifiedAt: new Date(nowMs).toISOString(),
    };
  }

  // Backward-compatible legacy v5 format (exp.sig) — phone only, blocked for sensitive prod flows
  if (parts.length === 2 && !isEmailTarget) {
    if (mustBeRealInProd && isProductionRuntime()) {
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
      email: null,
      channel: 'sms',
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

export function getEmailProviderStatus() {
  if ((process.env.RESEND_API_KEY || '').trim()) {
    return { configured: true, provider: 'resend' };
  }
  if ((process.env.BREVO_API_KEY || '').trim() && (process.env.BREVO_FROM_EMAIL || '').trim()) {
    return { configured: true, provider: 'brevo' };
  }
  if ((process.env.EMAIL_WEBHOOK_URL || '').trim()) {
    return { configured: true, provider: 'webhook' };
  }
  return { configured: false, provider: 'preview' };
}

function buildOtpEmailContent(code, purpose) {
  const isReset = purpose === 'reset_password';
  const subject = isReset
    ? `Quantro Messenger — Şifre Sıfırlama Kodunuz: ${code}`
    : `Quantro Messenger — Doğrulama Kodunuz: ${code}`;
  const headline = isReset ? 'Şifre Sıfırlama Doğrulama Kodu' : 'Hesap Doğrulama Kodu';
  const text = `${headline}\n\n6 haneli tek kullanımlık kodunuz: ${code}\n\nBu kod 5 dakika geçerlidir. Güvenliğiniz için kimseyle paylaşmayın. Bu isteği siz yapmadıysanız bu e-postayı yok sayabilirsiniz.\n\n— Quantro Messenger`;
  const html = `<!doctype html><html lang="tr"><body style="margin:0;padding:24px;background:#0a0b0e;color:#f1f5f9;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;">
  <div style="max-width:460px;margin:0 auto;background:#11131a;border:1px solid #222634;border-radius:16px;padding:28px;">
    <div style="font-size:13px;font-weight:600;color:#5b8cff;letter-spacing:.04em;text-transform:uppercase;">Quantro Messenger</div>
    <h1 style="margin:10px 0 8px;font-size:20px;color:#ffffff;">${headline}</h1>
    <p style="margin:0 0 20px;font-size:14px;line-height:1.55;color:#94a3b8;">Aşağıdaki tek kullanımlık doğrulama kodunu 5 dakika içinde uygulamaya girin:</p>
    <div style="text-align:center;padding:18px 14px;background:#0a0b0e;border:1px solid #2c3449;border-radius:12px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:30px;font-weight:700;letter-spacing:8px;color:#ffffff;">${code}</div>
    <p style="margin:20px 0 0;font-size:12px;line-height:1.5;color:#64748b;">Bu kodu asla kimseyle paylaşmayın. Bu talebi siz oluşturmadıysanız hesabınız güvendedir; bu e-postayı silebilirsiniz.</p>
  </div></body></html>`;
  return { subject, text, html };
}

export async function dispatchEmailOtp(email, code, { purpose = 'reset_password', fetchImpl = globalThis.fetch } = {}) {
  const { subject, text, html } = buildOtpEmailContent(code, purpose);

  // 1. Resend (Free forever: 3,000 emails/month, 100/day, zero credit card)
  const resendKey = (process.env.RESEND_API_KEY || '').trim();
  if (resendKey) {
    const from = (process.env.RESEND_FROM_EMAIL || 'Quantro Messenger <onboarding@resend.dev>').trim();
    const resp = await fetchImpl('https://api.resend.com/emails', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${resendKey}`,
      },
      body: JSON.stringify({
        from,
        to: [email],
        subject,
        html,
        text,
      }),
    });
    if (!resp.ok) {
      const errTxt = await resp.text().catch(() => '');
      throw new Error(`Resend e-posta gönderimi başarısız (${resp.status})${errTxt ? `: ${errTxt.slice(0, 120)}` : ''}`);
    }
    return { delivery: 'email', provider: 'resend' };
  }

  // 2. Brevo (Free forever: 300 emails/day = 9,000/month, works with verified Gmail sender)
  const brevoKey = (process.env.BREVO_API_KEY || '').trim();
  const brevoFrom = (process.env.BREVO_FROM_EMAIL || '').trim();
  if (brevoKey && brevoFrom) {
    const resp = await fetchImpl('https://api.brevo.com/v3/smtp/email', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'api-key': brevoKey,
      },
      body: JSON.stringify({
        sender: { name: 'Quantro Messenger', email: brevoFrom },
        to: [{ email }],
        subject,
        htmlContent: html,
        textContent: text,
      }),
    });
    if (!resp.ok) {
      const errTxt = await resp.text().catch(() => '');
      throw new Error(`Brevo e-posta gönderimi başarısız (${resp.status})${errTxt ? `: ${errTxt.slice(0, 120)}` : ''}`);
    }
    return { delivery: 'email', provider: 'brevo' };
  }

  // 3. Generic HTTPS Email Webhook
  const emailHook = (process.env.EMAIL_WEBHOOK_URL || '').trim();
  if (emailHook) {
    const resp = await fetchImpl(emailHook, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...(process.env.EMAIL_WEBHOOK_SECRET ? { 'X-Webhook-Secret': process.env.EMAIL_WEBHOOK_SECRET } : {}),
      },
      body: JSON.stringify({ to: email, subject, text, html, purpose }),
    });
    if (!resp.ok) throw new Error(`Email webhook failed (${resp.status})`);
    return { delivery: 'email', provider: 'webhook' };
  }

  return { delivery: 'instant-preview', provider: 'preview' };
}

export async function dispatchSms(phone, code, { purpose = 'any', fetchImpl = globalThis.fetch } = {}) {
  const purposeLabel = purpose === 'reset_password'
    ? 'Quantro Messenger sifre sifirlama kodunuz'
    : 'Quantro Messenger dogrulama kodunuz';
  const message = `${purposeLabel}: ${code} (5 dk gecerlidir. Kimseyle paylasmayin.)`;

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

function maskEmailAddress(email) {
  const [local, domain] = String(email || '').split('@');
  if (!local || !domain) return '***';
  const head = local.length <= 2 ? local[0] : local.slice(0, 2);
  return `${head}***@${domain}`;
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
    return res.status(429).json({ ok: false, error: 'Çok fazla doğrulama kodu isteği. Lütfen biraz bekleyin.' });
  }
  res.setHeader('Content-Type', 'application/json; charset=utf-8');

  let body;
  try {
    body = parseJsonBody(req, 4096);
  } catch (err) {
    return res.status(400).json({ ok: false, error: err.message });
  }
  const { action, channel, phone, email, code, token, purpose } = body;
  const isEmailChannel = channel === 'email' || (Boolean(email) && !phone);

  if (action === 'request') {
    try {
      const safePurpose = normalizePurpose(purpose);

      // ---- CHANNEL A: FREE LONG-TERM EMAIL OTP (Brevo 9K/mo / Resend 3K/mo / Webhook) ----
      if (isEmailChannel) {
        const cleanEmail = validateEmail(email);
        if (!cleanEmail) {
          return res.status(400).json({ ok: false, error: 'Geçerli bir e-posta adresi girin (ör. ad@gmail.com).' });
        }
        const emailStatus = getEmailProviderStatus();
        if (!emailStatus.configured && isProductionRuntime()) {
          logSecurityEvent('email_otp_blocked_unconfigured', { purpose: safePurpose });
          return res.status(503).json({
            ok: false,
            code: 'EMAIL_NOT_CONFIGURED',
            error: 'E-posta gönderim servisi (Brevo veya Resend) henüz sunucuda yapılandırılmadı. Güvenlik gereği kod ekranda gösterilmez.',
          });
        }
        if (emailStatus.configured || isProductionRuntime()) {
          const cd = await checkSmsCooldownDistributed(`email:${cleanEmail}`, 60);
          if (!cd.allowed) {
            res.setHeader('Retry-After', String(cd.retryAfterSec));
            return res.status(429).json({
              ok: false,
              code: 'EMAIL_COOLDOWN',
              retryAfterSec: cd.retryAfterSec,
              error: `Yeni e-posta kodu istemek için ${cd.retryAfterSec} saniye bekleyin.`,
            });
          }
        }
        const challenge = createEmailOtpChallenge(cleanEmail, Date.now(), {
          purpose: safePurpose,
          delivery: emailStatus.configured ? 'email' : 'dev',
        });
        let sent = { delivery: 'instant-preview', provider: 'preview' };
        if (emailStatus.configured) {
          try {
            sent = await dispatchEmailOtp(challenge.email, challenge.code, { purpose: safePurpose });
          } catch (mailErr) {
            logSecurityEvent('email_dispatch_failed', { provider: emailStatus.provider });
            return res.status(502).json({ ok: false, error: `E-posta gönderilemedi (${emailStatus.provider}): ${mailErr.message}` });
          }
        }
        const response = {
          ok: true,
          channel: 'email',
          delivery: sent.delivery,
          provider: sent.provider,
          maskedEmail: maskEmailAddress(challenge.email),
          purpose: safePurpose,
          token: challenge.token,
          expiresInSec: Math.round(OTP_TTL_MS / 1000),
          cooldownSec: 60,
        };
        if (sent.delivery !== 'email' && !isProductionRuntime()) {
          response.previewCode = challenge.code;
        }
        return res.status(200).json(response);
      }

      // ---- CHANNEL B: SMS OTP (Netgsm / İleti Merkezi / Twilio / Vonage / Webhook) ----
      const status = getSmsProviderStatus();
      if (!status.configured && isProductionRuntime()) {
        logSecurityEvent('otp_blocked_sms_unconfigured', { phone, purpose: safePurpose });
        return res.status(503).json({
          ok: false,
          code: 'SMS_NOT_CONFIGURED',
          error: 'SMS gönderim servisi henüz yapılandırılmadı. Ücretsiz ve anında çalışan "E-posta ile" sıfırlama sekmesini kullanabilirsiniz.',
        });
      }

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
          logSecurityEvent('sms_dispatch_failed', { phone: challenge.phone, provider: status.provider });
          return res.status(502).json({ ok: false, error: `SMS gönderilemedi (${status.provider}): ${smsErr.message}` });
        }
      }

      const maskedPhone = `${challenge.phone.slice(0, 6)}***${challenge.phone.slice(-2)}`;
      const response = {
        ok: true,
        channel: 'sms',
        delivery: sent.delivery,
        provider: sent.provider,
        maskedPhone,
        purpose: safePurpose,
        token: challenge.token,
        expiresInSec: Math.round(OTP_TTL_MS / 1000),
        cooldownSec: 60,
      };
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
      phone: isEmailChannel ? null : phone,
      email: isEmailChannel ? email : null,
      code,
      token,
      expectedPurpose: purpose ? normalizePurpose(purpose) : null,
      requireRealDeliveryInProd: isProductionRuntime(),
    });
    if (!result.valid) {
      return res.status(401).json({ ok: false, reason: result.reason });
    }
    return res.status(200).json({ ok: true, ...result });
  }

  return res.status(400).json({ ok: false, error: 'action must be "request" or "verify"' });
}
