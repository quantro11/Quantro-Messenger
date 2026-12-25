import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import {
  applySecurityHeaders,
  buildSetCookieHeader,
  checkRateLimitDistributed,
  invalidateCachedSessionVersionDistributed,
  isTrustedOrigin,
  parseJsonBody,
  signSessionToken,
  validateDisplayName,
  validateEmail,
  validateHexColor,
  validatePhone,
  validatePinHash,
  validateSafeText,
  validateUsername,
  validateUuid,
} from './_security.js';
import { callSupabaseRpc, getSupabaseConfig } from './_supabase.js';
import { ensureFreshDbSession } from './auth.js';

const VALID_PLANS = new Set(['free', 'pro', 'teams', 'sovereign', 'ultra']);
const VALID_SCOPES = new Set(['everyone', 'contacts', 'private']);
const VALID_FEEDBACK_CATS = new Set(['bug', 'security', 'feature', 'account', 'other']);
const VALID_ABUSE_REASONS = new Set(['spam', 'harassment', 'impersonation', 'malware', 'illegal', 'other']);
const VALID_STORY_FONTS = new Set(['sans', 'serif', 'mono']);
const SAFE_STORY_PHOTO_RE = /^data:image\/(jpeg|png|webp);base64,[A-Za-z0-9+/=]+$/i;
const SAFE_STORY_VOICE_RE = /^data:audio\/(webm|ogg|mp4|mpeg|wav)(;codecs=[a-z0-9.,_-]+)?;base64,[A-Za-z0-9+/=]+$/i;

export function validateStoryContent(rawInput) {
  const raw = String(rawInput || '').trim();
  if (!raw) return null;
  if (!raw.startsWith('QST1:')) {
    return validateSafeText(raw, 500);
  }
  if (raw.length > 145_000) return null;
  try {
    const obj = JSON.parse(raw.slice(5));
    if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return null;
    if (obj.k === 'photo') {
      const m = String(obj.m || '').trim();
      if (!m || m.length > 135_000 || !SAFE_STORY_PHOTO_RE.test(m)) return null;
      const cap = obj.c ? validateSafeText(String(obj.c).trim(), 240) : '';
      if (obj.c && !cap) return null;
      return raw;
    }
    if (obj.k === 'voice') {
      const m = String(obj.m || '').trim();
      if (!m || m.length > 135_000 || !SAFE_STORY_VOICE_RE.test(m)) return null;
      const cap = obj.c ? validateSafeText(String(obj.c).trim(), 160) : '';
      if (obj.c && !cap) return null;
      const dur = Number(obj.d);
      if (!Number.isFinite(dur) || dur < 1 || dur > 30) return null;
      return raw;
    }
    if (obj.k === 'text') {
      const t = validateSafeText(String(obj.t || '').trim(), 500);
      if (!t) return null;
      if (obj.f && !VALID_STORY_FONTS.has(obj.f)) return null;
      return raw;
    }
    return null;
  } catch {
    return null;
  }
}

export function isPrivateOrReservedIp(ip) {
  const raw = String(ip || '').trim().toLowerCase();
  if (!raw) return true;
  // Unwrap IPv4-mapped IPv6 (e.g. ::ffff:127.0.0.1)
  const v4 = raw.startsWith('::ffff:') ? raw.slice(7) : raw;
  if (/^\d+\.\d+\.\d+\.\d+$/.test(v4)) {
    const parts = v4.split('.').map(Number);
    if (parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return true;
    const [a, b] = parts;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT 100.64.0.0/10
    if (a === 169 && b === 254) return true;           // AWS/GCP/Azure metadata link-local
    if (a === 172 && b >= 16 && b <= 31) return true;  // RFC1918
    if (a === 192 && b === 168) return true;           // RFC1918
    if (a >= 224) return true;                         // Multicast / Reserved
    return false;
  }
  // IPv6 loopback, link-local, unique-local, unspecified
  if (raw === '::' || raw === '::1' || raw.startsWith('fe80:') || raw.startsWith('fc') || raw.startsWith('fd') || raw.startsWith('ff')) {
    return true;
  }
  return false;
}

export function isSafePreviewUrl(rawUrl) {
  try {
    const u = new URL(String(rawUrl || '').trim());
    if (u.protocol !== 'https:') return false;
    if (u.username || u.password) return false;
    if (u.port && u.port !== '443') return false;
    const host = u.hostname.toLowerCase();
    if (!host || !host.includes('.') || host.includes(':')) return false;
    if (/^[\d.]+$/.test(host)) return false; // Block all raw IPv4 literals (127.x, 10.x, 169.254.x, 192.168.x, etc.)
    if (
      host === 'localhost'
      || host.endsWith('.localhost')
      || host.endsWith('.local')
      || host.endsWith('.internal')
      || host.endsWith('.lan')
      || host.endsWith('.arpa')
    ) return false;
    return true;
  } catch {
    return false;
  }
}

function extractMetaPreview(html, urlObj) {
  const clean = (s, max) => String(s || '')
    .replace(/<[^>]+>/g, ' ')
    .replace(/&amp;/gi, '&')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;|&apos;/gi, "'")
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, max);
  const ogTitle = html.match(/<meta[^>]+property=["']og:title["'][^>]+content=["']([^"']{1,200})["']/i)?.[1]
    || html.match(/<meta[^>]+content=["']([^"']{1,200})["'][^>]+property=["']og:title["']/i)?.[1];
  const docTitle = html.match(/<title[^>]*>([^<]{1,200})<\/title>/i)?.[1];
  const ogDesc = html.match(/<meta[^>]+property=["']og:description["'][^>]+content=["']([^"']{1,300})["']/i)?.[1]
    || html.match(/<meta[^>]+name=["']description["'][^>]+content=["']([^"']{1,300})["']/i)?.[1];
  return {
    url: urlObj.toString(),
    host: urlObj.hostname,
    title: clean(ogTitle || docTitle || urlObj.hostname, 120),
    description: clean(ogDesc || '', 180),
  };
}

function isHttpsRequest(req) {
  return req.headers?.['x-forwarded-proto'] === 'https' || process.env.VERCEL === '1';
}

function isMissingRpcError(err) {
  const msg = String(err?.message || '').toLowerCase();
  return msg.includes('could not find the function') || msg.includes('does not exist') || msg.includes('pgrst202');
}

export default async function handler(req, res) {
  applySecurityHeaders(req, res);
  res.setHeader('Content-Type', 'application/json; charset=utf-8');

  if (!isTrustedOrigin(req)) return res.status(403).json({ ok: false, error: 'Untrusted origin' });
  const rl = await checkRateLimitDistributed(req, 'settings', 120, 60_000);
  if (!rl.allowed) {
    res.setHeader('Retry-After', String(rl.retryAfterSec));
    return res.status(429).json({ ok: false, error: 'Too many requests' });
  }

  const session = await ensureFreshDbSession(req, res);
  if (!session) return res.status(401).json({ ok: false, error: 'Oturum doğrulanamadı' });

  // Client telemetry works even if DB is degraded (SRE best practice)
  if (req.method === 'POST') {
    const preBody = (() => { try { return parseJsonBody(req, 160_000); } catch { return null; } })();
    if (preBody?.action === 'client_telemetry') {
      const kind = String(preBody.kind || 'client_error').replace(/[^a-z0-9_-]/gi, '').slice(0, 32) || 'client_error';
      const msg = validateSafeText(String(preBody.message || '').slice(0, 240), 240);
      if (!msg) return res.status(400).json({ ok: false, error: 'Geçersiz telemetri mesajı' });
      const record = {
        ts: new Date().toISOString(),
        type: 'client_telemetry',
        kind,
        uid: String(session.uid || '').slice(0, 12),
        message: msg,
        route: String(preBody.route || '/').slice(0, 64),
      };
      if (process.env.NODE_ENV !== 'test') {
        try { console.warn(JSON.stringify(record)); } catch { /* ignore */ }
      }
      const webhookUrl = String(process.env.ERROR_WEBHOOK_URL || '').trim();
      if (webhookUrl && /^https:\/\//i.test(webhookUrl)) {
        fetch(webhookUrl, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ text: `[Quantro ${kind}] ${msg}`, ...record }),
        }).catch(() => {});
      }
      return res.status(200).json({ ok: true, recorded: true });
    }
    if (preBody?.action === 'link_preview') {
      const rawUrl = String(preBody.url || '').trim();
      if (!isSafePreviewUrl(rawUrl)) {
        return res.status(400).json({ ok: false, error: 'Yalnızca güvenli herkese açık HTTPS bağlantıları önizlenebilir.' });
      }
      try {
        const urlObj = new URL(rawUrl);
        // DNS-rebinding & localtest.me SSRF guard: verify ALL resolved IPs are public
        const resolved = await dns.lookup(urlObj.hostname, { all: true });
        if (!resolved?.length || resolved.some((r) => isPrivateOrReservedIp(r.address))) {
          return res.status(400).json({ ok: false, error: 'Özel veya yerel ağ adresleri önizlenemez.' });
        }
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), 3000);
        const resp = await fetch(urlObj.toString(), {
          method: 'GET',
          redirect: 'error',
          headers: { 'User-Agent': 'QuantroLinkPreview/1.0 (+https://quantro-messenger.vercel.app)' },
          signal: controller.signal,
        });
        clearTimeout(timer);
        if (!resp.ok) return res.status(200).json({ ok: true, preview: { url: urlObj.toString(), host: urlObj.hostname, title: urlObj.hostname, description: '' } });
        const ct = String(resp.headers.get('content-type') || '').toLowerCase();
        if (!ct.includes('text/html')) {
          return res.status(200).json({ ok: true, preview: { url: urlObj.toString(), host: urlObj.hostname, title: urlObj.hostname, description: '' } });
        }
        const html = (await resp.text()).slice(0, 65536);
        return res.status(200).json({ ok: true, preview: extractMetaPreview(html, urlObj) });
      } catch {
        const urlObj = new URL(rawUrl);
        return res.status(200).json({ ok: true, preview: { url: urlObj.toString(), host: urlObj.hostname, title: urlObj.hostname, description: '' } });
      }
    }
    if (preBody?.action === 'translate_text') {
      const ALLOWED_LANGS = new Set(['tr', 'en', 'de', 'fr', 'es', 'ar']);
      const text = validateSafeText(String(preBody.text || '').trim(), 600);
      const from = ALLOWED_LANGS.has(preBody.from) ? preBody.from : 'en';
      const to = ALLOWED_LANGS.has(preBody.to) ? preBody.to : 'tr';
      if (!text) return res.status(400).json({ ok: false, error: 'Çevrilecek metin geçersiz.' });
      if (from === to) return res.status(200).json({ ok: true, translated: text, from, to });
      try {
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), 3500);
        const resp = await fetch(
          `https://api.mymemory.translated.net/get?q=${encodeURIComponent(text)}&langpair=${encodeURIComponent(`${from}|${to}`)}`,
          { method: 'GET', signal: controller.signal },
        );
        clearTimeout(timer);
        if (resp.ok) {
          const data = await resp.json();
          const out = validateSafeText(String(data?.responseData?.translatedText || '').trim(), 800);
          if (out) return res.status(200).json({ ok: true, translated: out, from, to });
        }
      } catch { /* graceful fallback */ }
      return res.status(200).json({ ok: true, translated: text, from, to, fallback: true });
    }
  }

  if (!getSupabaseConfig().configured) return res.status(503).json({ ok: false, error: 'Veritabanı yapılandırılmadı' });

  const token = session.sbAccess;

  try {
    if (req.method === 'GET') {
      const resource = String(req.query?.resource || '');
      if (resource === 'blocked') {
        const data = await callSupabaseRpc('list_blocked_users', {}, token);
        return res.status(200).json({ ok: true, blocked: data || [] });
      }
      if (resource === 'devices') {
        const data = await callSupabaseRpc('list_linked_devices', {}, token);
        return res.status(200).json({ ok: true, devices: data || [] });
      }
      if (resource === 'statuses') {
        const data = await callSupabaseRpc('list_active_statuses', {}, token);
        return res.status(200).json({ ok: true, statuses: data || [] });
      }
      if (resource === 'status_viewers') {
        const statusId = validateUuid(req.query?.status_id);
        if (!statusId) return res.status(400).json({ ok: false, error: 'Geçersiz status_id' });
        try {
          const data = await callSupabaseRpc('list_status_viewers', { p_status_id: statusId }, token);
          return res.status(200).json({ ok: true, viewers: data || [] });
        } catch (err) {
          if (isMissingRpcError(err)) return res.status(200).json({ ok: true, viewers: [] });
          throw err;
        }
      }
      if (resource === 'audit') {
        const data = await callSupabaseRpc('list_my_audit_log', {}, token);
        return res.status(200).json({ ok: true, logs: data || [] });
      }
      if (resource === 'account_export') {
        const data = await callSupabaseRpc('export_my_account_info', {}, token);
        return res.status(200).json({ ok: true, report: data });
      }
      if (resource === 'key_backup') {
        const data = await callSupabaseRpc('get_my_key_backup', {}, token);
        return res.status(200).json({ ok: true, backup: data || null });
      }
      return res.status(400).json({ ok: false, error: 'Geçersiz resource' });
    }

    if (req.method !== 'POST') {
      res.setHeader('Allow', 'GET, POST');
      return res.status(405).json({ ok: false, error: 'Method Not Allowed' });
    }

    const body = parseJsonBody(req, 160_000);
    const { action } = body;

    if (action === 'update_profile_ext') {
      const displayName = body.display_name !== undefined ? validateDisplayName(body.display_name) : null;
      if (body.display_name !== undefined && !displayName) {
        return res.status(400).json({ ok: false, error: 'Görünen ad 2-32 karakter olmalıdır' });
      }
      const username = body.username !== undefined ? validateUsername(body.username) : null;
      if (body.username !== undefined && username === null) {
        return res.status(400).json({ ok: false, error: 'Kullanıcı adı 3-24 karakter (a-z, 0-9, _) olmalıdır' });
      }
      const email = body.recovery_email !== undefined ? validateEmail(body.recovery_email) : null;
      if (body.recovery_email !== undefined && email === null) {
        return res.status(400).json({ ok: false, error: 'Geçersiz e-posta adresi' });
      }
      const about = body.about !== undefined ? (validateSafeText(String(body.about).trim() || ' ', 140) || '') : null;
      let avatarData = null;
      if (body.avatar_data !== undefined) {
        const rawAv = String(body.avatar_data || '');
        if (rawAv === '') avatarData = '';
        else if (/^data:image\/(png|jpeg|webp|svg\+xml);base64,/i.test(rawAv) && rawAv.length <= 120_000) avatarData = rawAv;
        else return res.status(400).json({ ok: false, error: 'Geçersiz profil fotoğrafı formatı (maks. 90KB PNG/JPEG/WebP)' });
      }

      const data = await callSupabaseRpc('update_my_profile_ext', {
        p_display_name: displayName,
        p_username: username,
        p_about: about,
        p_avatar_data: avatarData,
        p_recovery_email: email,
      }, token);

      if (data?.display_name && data.display_name !== session.name) {
        const rotated = signSessionToken({
          uid: session.uid,
          phone: session.phone,
          name: data.display_name,
          otp: session.otp,
          sbAccess: session.sbAccess,
          sbRefresh: session.sbRefresh,
        });
        res.setHeader('Set-Cookie', buildSetCookieHeader(rotated, isHttpsRequest(req)));
      }
      return res.status(200).json({ ok: true, user: data });
    }

    if (action === 'update_preferences') {
      if (!body.preferences || typeof body.preferences !== 'object' || Array.isArray(body.preferences)) {
        return res.status(400).json({ ok: false, error: 'Geçersiz preferences nesnesi' });
      }
      if (Buffer.byteLength(JSON.stringify(body.preferences), 'utf8') > 16384) {
        return res.status(400).json({ ok: false, error: 'Preferences boyutu çok büyük' });
      }
      const data = await callSupabaseRpc('update_my_preferences', { p_preferences: body.preferences }, token);
      return res.status(200).json({ ok: true, user: data });
    }

    if (action === 'set_two_step_pin') {
      const pinHash = validatePinHash(body.pin_hash);
      if (pinHash === false) return res.status(400).json({ ok: false, error: 'Geçersiz PIN özeti' });
      await callSupabaseRpc('set_two_step_pin', { p_pin_hash: pinHash }, token);
      return res.status(200).json({ ok: true, enabled: Boolean(pinHash) });
    }

    if (action === 'set_subscription') {
      const plan = String(body.plan || '').trim().toLowerCase();
      if (!VALID_PLANS.has(plan)) return res.status(400).json({ ok: false, error: 'Geçersiz plan' });
      // Security: Never allow client-side self-upgrade to paid plans without a verified webhook payment.
      if (plan !== 'free') {
        return res.status(402).json({
          ok: false,
          code: 'payment_required',
          error: 'Ücretli planlar (Pro / Vault Teams) yalnızca doğrulanmış ödeme oturumu ve imzalı webhook ile etkinleştirilebilir.',
        });
      }
      const data = await callSupabaseRpc('set_subscription_plan', { p_plan: 'free' }, token);
      return res.status(200).json({ ok: true, user: data });
    }

    if (action === 'change_phone') {
      const oldPhone = validatePhone(body.old_phone);
      const newPhone = validatePhone(body.new_phone);
      if (!oldPhone || !newPhone) return res.status(400).json({ ok: false, error: 'Geçersiz telefon numarası formatı' });
      if (oldPhone !== session.phone) return res.status(403).json({ ok: false, error: 'Mevcut telefon numaranız eşleşmiyor' });
      if (oldPhone === newPhone) return res.status(400).json({ ok: false, error: 'Yeni numara eskisiyle aynı olamaz' });

      const data = await callSupabaseRpc('change_my_phone', { p_new_phone: newPhone }, token);
      const rotated = signSessionToken({
        uid: data.id || session.uid,
        phone: newPhone,
        name: data.display_name || session.name,
        otp: session.otp,
        sbAccess: session.sbAccess,
        sbRefresh: session.sbRefresh,
      });
      res.setHeader('Set-Cookie', buildSetCookieHeader(rotated, isHttpsRequest(req)));
      return res.status(200).json({ ok: true, user: data });
    }

    if (action === 'block_user' || action === 'unblock_user') {
      const phone = validatePhone(body.phone);
      if (!phone) return res.status(400).json({ ok: false, error: 'Geçersiz telefon numarası' });
      await callSupabaseRpc(action, { p_phone: phone }, token);
      return res.status(200).json({ ok: true });
    }

    if (action === 'link_device') {
      const deviceName = validateSafeText(String(body.device_name || '').trim(), 64);
      const platform = validateSafeText(String(body.platform || 'Web').trim(), 32);
      const fingerprint = String(body.fingerprint || '').slice(0, 128);
      const pairingCode = String(body.pairing_code || '').replace(/[^A-Z0-9-]/gi, '').slice(0, 16);
      if (!deviceName || deviceName.length < 2) return res.status(400).json({ ok: false, error: 'Geçersiz cihaz adı' });
      const data = await callSupabaseRpc('link_device', {
        p_device_name: deviceName,
        p_platform: platform,
        p_fingerprint: fingerprint,
        p_pairing_code: pairingCode || null,
      }, token);
      return res.status(200).json({ ok: true, device: data });
    }

    if (action === 'revoke_device') {
      const deviceId = validateUuid(body.device_id);
      if (!deviceId) return res.status(400).json({ ok: false, error: 'Geçersiz cihaz ID' });
      await callSupabaseRpc('revoke_linked_device', { p_device_id: deviceId }, token);
      return res.status(200).json({ ok: true });
    }

    if (action === 'revoke_other_devices') {
      const keepId = body.keep_device_id ? validateUuid(body.keep_device_id) : null;
      await callSupabaseRpc('revoke_other_devices', { p_keep_device_id: keepId }, token);
      return res.status(200).json({ ok: true });
    }

    if (action === 'post_status') {
      const content = validateStoryContent(body.content);
      const bgColor = validateHexColor(body.bg_color) || '#0f131d';
      const scope = VALID_SCOPES.has(body.privacy_scope) ? body.privacy_scope : 'contacts';
      if (!content) return res.status(400).json({ ok: false, error: 'Durum içeriği geçersiz veya boyut sınırını aşıyor' });
      const data = await callSupabaseRpc('post_status', {
        p_content: content,
        p_bg_color: bgColor,
        p_privacy_scope: scope,
      }, token);
      return res.status(200).json({ ok: true, status: data });
    }

    if (action === 'record_status_view') {
      const statusId = validateUuid(body.status_id);
      if (!statusId) return res.status(400).json({ ok: false, error: 'Geçersiz status_id' });
      try {
        await callSupabaseRpc('record_status_view', { p_status_id: statusId }, token);
      } catch (err) {
        if (!isMissingRpcError(err)) throw err;
      }
      return res.status(200).json({ ok: true });
    }

    if (action === 'delete_status') {
      const statusId = validateUuid(body.status_id);
      if (!statusId) return res.status(400).json({ ok: false, error: 'Geçersiz status_id' });
      await callSupabaseRpc('delete_my_status', { p_status_id: statusId }, token);
      return res.status(200).json({ ok: true });
    }

    if (action === 'assign_room_to_list') {
      const listId = validateUuid(body.list_id);
      const roomId = validateUuid(body.room_id);
      if (!listId || !roomId || typeof body.assign !== 'boolean') {
        return res.status(400).json({ ok: false, error: 'Geçersiz liste atama parametresi' });
      }
      await callSupabaseRpc('assign_room_to_list', { p_list_id: listId, p_room_id: roomId, p_assign: body.assign }, token);
      return res.status(200).json({ ok: true });
    }

    if (action === 'rename_list') {
      const listId = validateUuid(body.list_id);
      const name = validateDisplayName(body.name);
      if (!listId || !name) return res.status(400).json({ ok: false, error: 'Geçersiz liste adı' });
      await callSupabaseRpc('rename_contact_list', { p_list_id: listId, p_name: name }, token);
      return res.status(200).json({ ok: true });
    }

    if (action === 'archive_all_chats') {
      await callSupabaseRpc('archive_all_my_rooms', {}, token);
      return res.status(200).json({ ok: true });
    }

    if (action === 'clear_all_chats') {
      await callSupabaseRpc('clear_all_my_messages', {}, token);
      return res.status(200).json({ ok: true });
    }

    if (action === 'delete_all_chats') {
      await callSupabaseRpc('delete_all_my_rooms', {}, token);
      return res.status(200).json({ ok: true });
    }

    if (action === 'submit_feedback') {
      const category = VALID_FEEDBACK_CATS.has(body.category) ? body.category : 'other';
      const message = validateSafeText(String(body.message || '').trim(), 2000);
      if (!message || message.length < 5) return res.status(400).json({ ok: false, error: 'Mesaj en az 5 karakter olmalıdır' });
      const id = await callSupabaseRpc('submit_feedback', {
        p_category: category,
        p_message: message,
        p_include_diagnostics: Boolean(body.include_diagnostics),
      }, token);
      return res.status(200).json({ ok: true, feedback_id: id });
    }

    if (action === 'report_abuse') {
      const reason = String(body.reason || '').trim();
      if (!VALID_ABUSE_REASONS.has(reason)) {
        return res.status(400).json({ ok: false, error: 'Geçersiz bildirim nedeni' });
      }
      const details = validateSafeText(String(body.details || '').trim(), 1000);
      if (!details || details.length < 5) {
        return res.status(400).json({ ok: false, error: 'Açıklama en az 5 karakter olmalıdır' });
      }
      const targetUserId = body.target_user_id ? validateUuid(body.target_user_id) : null;
      const roomId = body.room_id ? validateUuid(body.room_id) : null;
      const messageId = body.message_id ? validateUuid(body.message_id) : null;
      if ((body.target_user_id && !targetUserId) || (body.room_id && !roomId) || (body.message_id && !messageId)) {
        return res.status(400).json({ ok: false, error: 'Geçersiz kimlik bilgisi' });
      }
      const reportId = await callSupabaseRpc('submit_abuse_report', {
        p_reason: reason,
        p_details: details,
        p_target_user_id: targetUserId,
        p_room_id: roomId,
        p_message_id: messageId,
      }, token);
      return res.status(200).json({ ok: true, report_id: reportId });
    }

    if (action === 'get_billing_org') {
      const [overview, transactions] = await Promise.all([
        callSupabaseRpc('get_my_organization_overview', {}, token).catch(() => ({
          organization: null,
          members: [],
          audits: [],
        })),
        callSupabaseRpc('get_my_billing_transactions', {}, token).catch(() => []),
      ]);
      const stripeReady = Boolean((process.env.STRIPE_SECRET_KEY || '').trim() && (process.env.STRIPE_PRICE_PRO || process.env.STRIPE_PRICE_TEAMS));
      const paddleReady = Boolean((process.env.PADDLE_API_KEY || '').trim() && (process.env.PADDLE_PRICE_PRO || process.env.PADDLE_PRICE_TEAMS));
      const iyzicoReady = Boolean((process.env.IYZICO_API_KEY || '').trim() && (process.env.IYZICO_SECRET_KEY || '').trim());
      return res.status(200).json({
        ok: true,
        payment_providers: {
          stripe: stripeReady,
          paddle: paddleReady,
          iyzico: iyzicoReady,
          any_live: stripeReady || paddleReady || iyzicoReady,
        },
        organization: overview?.organization || null,
        members: Array.isArray(overview?.members) ? overview.members : [],
        audits: Array.isArray(overview?.audits) ? overview.audits : [],
        transactions: Array.isArray(transactions) ? transactions : [],
      });
    }

    if (action === 'create_checkout') {
      const planTier = VALID_PLANS.has(body.plan_tier) && body.plan_tier !== 'free' ? body.plan_tier : 'pro';
      const seats = Math.max(1, Math.min(250, Number(body.seats || (planTier === 'teams' ? 5 : 1)) || 1));
      const preferred = String(body.provider || '').trim().toLowerCase();

      // 1. iyzico Checkout Form (Turkey native TRY billing — IYZWSv2 HMAC-SHA256)
      const iyzKey = (process.env.IYZICO_API_KEY || '').trim();
      const iyzSecret = (process.env.IYZICO_SECRET_KEY || '').trim();
      if (iyzKey && iyzSecret && (!preferred || preferred === 'iyzico')) {
        const iyzBase = (process.env.IYZICO_BASE_URL || 'https://api.iyzipay.com').replace(/\/+$/, '');
        const uriPath = '/payment/iyzipos/checkoutform/initialize/auth/ecom';
        const priceTry = planTier === 'teams' ? String(290 * seats) : '149';
        const iyzPayload = {
          locale: 'tr',
          conversationId: session.uid,
          price: priceTry,
          paidPrice: priceTry,
          currency: 'TRY',
          basketId: `QTR-${planTier.toUpperCase()}-${Date.now()}`,
          paymentGroup: 'SUBSCRIPTION',
          callbackUrl: 'https://quantro-messenger.vercel.app/api/billing-webhook',
          buyer: {
            id: session.uid,
            name: String(session.name || 'Quantro').slice(0, 40),
            surname: 'Kullanici',
            gsmNumber: session.phone || '+905000000000',
            email: `${session.uid.slice(0, 8)}@users.quantro-messenger.app`,
            identityNumber: '11111111111',
            registrationAddress: 'Turkiye',
            ip: String(req.headers?.['x-forwarded-for'] || '127.0.0.1').split(',')[0].trim(),
            city: 'Istanbul',
            country: 'Turkey',
          },
          shippingAddress: { contactName: String(session.name || 'Quantro'), city: 'Istanbul', country: 'Turkey', address: 'Dijital Hizmet' },
          billingAddress: { contactName: String(session.name || 'Quantro'), city: 'Istanbul', country: 'Turkey', address: 'Dijital Hizmet' },
          basketItems: [{
            id: `quantro_${planTier}`,
            name: planTier === 'teams' ? `Quantro Vault Teams (${seats} Koltuk)` : 'Quantro Pro (Aylik)',
            category1: 'Yazilim',
            itemType: 'VIRTUAL',
            price: priceTry,
          }],
        };
        const rawJson = JSON.stringify(iyzPayload);
        const rnd = crypto.randomBytes(8).toString('hex');
        const sig = crypto.createHmac('sha256', iyzSecret).update(`${rnd}${uriPath}${rawJson}`, 'utf8').digest('hex');
        const authB64 = Buffer.from(`apiKey:${iyzKey}&randomKey:${rnd}&signature:${sig}`, 'utf8').toString('base64');
        const resp = await fetch(`${iyzBase}${uriPath}`, {
          method: 'POST',
          headers: {
            Authorization: `IYZWSv2 ${authB64}`,
            'x-iyzi-rnd': rnd,
            'Content-Type': 'application/json',
          },
          body: rawJson,
        });
        const iyzData = await resp.json().catch(() => ({}));
        if (resp.ok && iyzData.status === 'success' && iyzData.paymentPageUrl) {
          return res.status(200).json({ ok: true, mode: 'iyzico', checkout_url: iyzData.paymentPageUrl, plan_tier: planTier });
        }
      }

      // 2. Paddle Billing (Global + TR Merchant of Record)
      const paddleKey = (process.env.PADDLE_API_KEY || '').trim();
      const paddlePrices = {
        pro: (process.env.PADDLE_PRICE_PRO || '').trim(),
        teams: (process.env.PADDLE_PRICE_TEAMS || '').trim(),
      };
      if (paddleKey && paddlePrices[planTier] && (!preferred || preferred === 'paddle')) {
        const paddleBase = (process.env.PADDLE_BASE_URL || 'https://api.paddle.com').replace(/\/+$/, '');
        const resp = await fetch(`${paddleBase}/transactions`, {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${paddleKey}`,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
            items: [{ price_id: paddlePrices[planTier], quantity: seats }],
            custom_data: { user_id: session.uid, plan_tier: planTier, seats },
          }),
        });
        const pData = await resp.json().catch(() => ({}));
        const url = pData?.data?.checkout?.url;
        if (resp.ok && url) {
          return res.status(200).json({ ok: true, mode: 'paddle', checkout_url: url, plan_tier: planTier });
        }
      }

      // 3. Stripe Checkout
      const stripeKey = (process.env.STRIPE_SECRET_KEY || '').trim();
      const stripePrices = {
        pro: (process.env.STRIPE_PRICE_PRO || '').trim(),
        teams: (process.env.STRIPE_PRICE_TEAMS || '').trim(),
      };
      if (stripeKey && stripePrices[planTier] && (!preferred || preferred === 'stripe')) {
        const form = new URLSearchParams({
          mode: 'subscription',
          'line_items[0][price]': stripePrices[planTier],
          'line_items[0][quantity]': String(seats),
          success_url: 'https://quantro-messenger.vercel.app/?billing=success',
          cancel_url: 'https://quantro-messenger.vercel.app/?billing=cancel',
          client_reference_id: session.uid,
          'metadata[user_id]': session.uid,
          'metadata[plan_tier]': planTier,
          'metadata[seats]': String(seats),
        });
        const resp = await fetch('https://api.stripe.com/v1/checkout/sessions', {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${stripeKey}`,
            'Content-Type': 'application/x-www-form-urlencoded',
          },
          body: form.toString(),
        });
        const stripeData = await resp.json().catch(() => ({}));
        if (resp.ok && stripeData.url) {
          return res.status(200).json({ ok: true, mode: 'stripe', checkout_url: stripeData.url, plan_tier: planTier });
        }
      }

      // Honest fail-closed response: never grant paid plans without real configured billing!
      return res.status(503).json({
        ok: false,
        mode: 'unconfigured',
        can_charge: false,
        plan_tier: planTier,
        error: 'Canlı ödeme sağlayıcısı henüz yapılandırılmadı. Tahsilat için Vercel ortamına iyzico, Paddle veya Stripe API + Webhook anahtarlarını ekleyin.',
      });
    }

    if (action === 'org_create') {
      const orgName = validateDisplayName(body.name);
      if (!orgName) return res.status(400).json({ ok: false, error: 'Geçerli bir kurum adı girin (2-40 karakter).' });
      const tier = VALID_PLANS.has(body.plan_tier) ? body.plan_tier : 'teams';
      const org = await callSupabaseRpc('create_my_organization', { p_name: orgName, p_plan_tier: tier }, token);
      return res.status(200).json({ ok: true, organization: org });
    }

    if (action === 'org_add_member' || action === 'org_revoke_member') {
      const orgId = validateUuid(body.org_id);
      const phone = validatePhone(body.phone);
      if (!orgId || !phone) return res.status(400).json({ ok: false, error: 'Geçersiz kurum veya telefon bilgisi.' });
      const mode = action === 'org_add_member' ? 'add' : 'revoke';
      const result = await callSupabaseRpc('org_manage_member_by_phone', {
        p_org_id: orgId,
        p_phone: phone,
        p_mode: mode,
      }, token);
      if (mode === 'revoke' && result?.user_id) {
        await invalidateCachedSessionVersionDistributed(result.user_id).catch(() => {});
      }
      return res.status(200).json({ ok: true, result });
    }

    if (action === 'org_update_policy') {
      const orgId = validateUuid(body.org_id);
      if (!orgId) return res.status(400).json({ ok: false, error: 'Geçersiz kurum kimliği.' });
      const watermark = validateSafeText(String(body.watermark_prefix || 'QUANTRO KURUMSAL').trim(), 64) || 'QUANTRO KURUMSAL';
      const kvkkDays = Math.max(7, Math.min(3650, Number(body.kvkk_retention_days || 365)));
      const tier = VALID_PLANS.has(body.plan_tier) ? body.plan_tier : null;
      const org = await callSupabaseRpc('org_update_policy', {
        p_org_id: orgId,
        p_enforce_shield: Boolean(body.enforce_shield_mode),
        p_watermark_prefix: watermark,
        p_kvkk_days: kvkkDays,
        p_plan_tier: tier,
      }, token);
      return res.status(200).json({ ok: true, organization: org });
    }

    if (action === 'save_key_backup') {
      const env = body.envelope;
      if (!env || typeof env !== 'object' || env.v !== 1 || typeof env.salt !== 'string' || typeof env.iv !== 'string' || typeof env.ct !== 'string') {
        return res.status(400).json({ ok: false, error: 'Geçersiz şifreli anahtar yedeği biçimi.' });
      }
      const serialized = JSON.stringify(env);
      if (serialized.length > 48_000) {
        return res.status(413).json({ ok: false, error: 'Şifreli anahtar yedeği boyut sınırını aşıyor.' });
      }
      const fp = String(env.fp || 'unknown').replace(/[^a-zA-Z0-9:_-]/g, '').slice(0, 128) || 'unknown';
      const updatedAt = await callSupabaseRpc('upsert_my_key_backup', {
        p_encrypted_blob: env,
        p_fingerprint: fp,
      }, token);
      return res.status(200).json({ ok: true, updated_at: updatedAt, fingerprint: fp });
    }

    if (action === 'delete_key_backup') {
      await callSupabaseRpc('delete_my_key_backup', {}, token);
      return res.status(200).json({ ok: true, deleted: true });
    }

    return res.status(400).json({ ok: false, error: 'Geçersiz action' });
  } catch (err) {
    if (isMissingRpcError(err)) {
      return res.status(501).json({
        ok: false,
        schemaMigrationNeeded: true,
        error: 'Bu özellik için sql/v7_whatsapp_parity.sql göç dosyasını Supabase SQL Editor içinde çalıştırın.',
      });
    }
    return res.status(err.status >= 400 && err.status < 500 ? err.status : 500).json({ ok: false, error: err.message });
  }
}
