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
      if (resource === 'audit') {
        const data = await callSupabaseRpc('list_my_audit_log', {}, token);
        return res.status(200).json({ ok: true, logs: data || [] });
      }
      if (resource === 'account_export') {
        const data = await callSupabaseRpc('export_my_account_info', {}, token);
        return res.status(200).json({ ok: true, report: data });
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
      const data = await callSupabaseRpc('set_subscription_plan', { p_plan: plan }, token);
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
      const content = validateSafeText(String(body.content || '').trim(), 500);
      const bgColor = validateHexColor(body.bg_color) || '#134e4a';
      const scope = VALID_SCOPES.has(body.privacy_scope) ? body.privacy_scope : 'contacts';
      if (!content) return res.status(400).json({ ok: false, error: 'Durum metni boş olamaz' });
      const data = await callSupabaseRpc('post_status', {
        p_content: content,
        p_bg_color: bgColor,
        p_privacy_scope: scope,
      }, token);
      return res.status(200).json({ ok: true, status: data });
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
      const overview = await callSupabaseRpc('get_my_organization_overview', {}, token).catch(() => ({
        organization: null,
        members: [],
        audits: [],
      }));
      return res.status(200).json({
        ok: true,
        payment_providers: {
          stripe: Boolean((process.env.STRIPE_SECRET_KEY || '').trim()),
          iyzico: Boolean((process.env.IYZICO_API_KEY || '').trim()),
        },
        organization: overview?.organization || null,
        members: Array.isArray(overview?.members) ? overview.members : [],
        audits: Array.isArray(overview?.audits) ? overview.audits : [],
      });
    }

    if (action === 'create_checkout') {
      const planTier = VALID_PLANS.has(body.plan_tier) ? body.plan_tier : 'pro';
      const stripeKey = (process.env.STRIPE_SECRET_KEY || '').trim();
      const priceMap = {
        pro: (process.env.STRIPE_PRICE_PRO || '').trim(),
        teams: (process.env.STRIPE_PRICE_TEAMS || '').trim(),
      };
      if (stripeKey && priceMap[planTier]) {
        const form = new URLSearchParams({
          mode: 'subscription',
          'line_items[0][price]': priceMap[planTier],
          'line_items[0][quantity]': String(Math.max(1, Math.min(250, Number(body.seats || 1)))),
          success_url: 'https://quantro-messenger.vercel.app/?billing=success',
          cancel_url: 'https://quantro-messenger.vercel.app/?billing=cancel',
          client_reference_id: session.uid,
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
      return res.status(200).json({
        ok: true,
        mode: 'pilot_sandbox',
        plan_tier: planTier,
        message: `${planTier.toUpperCase()} pilot lisansı etkinleştirildi.`,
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
