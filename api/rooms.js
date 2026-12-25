import {
  applySecurityHeaders,
  buildSetCookieHeader,
  checkRateLimitDistributed,
  consumeInviteJtiDistributed,
  createSignedInviteToken,
  isTrustedOrigin,
  parseJsonBody,
  signSessionToken,
  validateDisplayName,
  validateHexColor,
  validatePhone,
  validateUniversalTarget,
  validateUuid,
  verifySignedInviteToken,
} from './_security.js';
import { callSupabaseRpc, getSupabaseConfig } from './_supabase.js';
import { ensureFreshDbSession } from './auth.js';

const VALID_THEMES = new Set(['dark', 'light', 'amoled', 'system']);
const VALID_FONTS = new Set(['normal', 'large', 'xlarge']);
const VALID_LANGS = new Set(['tr', 'en', 'ar', 'es', 'fr', 'it', 'ru', 'ja', 'ko', 'zh']);
const VALID_WALLPAPERS = new Set(['', 'default', 'grid', 'nebula', 'matte']);
const VALID_TTLS = new Set([0, 30, 300, 3600, 86400, 604800, 7776000]);

export function resolveMuteDuration(duration, nowMs = Date.now()) {
  if (duration === '8h') return { muted: true, mutedUntil: new Date(nowMs + 8 * 3600 * 1000).toISOString(), clearUntil: false };
  if (duration === '1w') return { muted: true, mutedUntil: new Date(nowMs + 7 * 86400 * 1000).toISOString(), clearUntil: false };
  if (duration === 'always') return { muted: true, mutedUntil: null, clearUntil: true };
  if (duration === 'off') return { muted: false, mutedUntil: null, clearUntil: true };
  return null;
}

export default async function handler(req, res) {
  applySecurityHeaders(req, res);
  res.setHeader('Content-Type', 'application/json; charset=utf-8');

  if (!isTrustedOrigin(req)) return res.status(403).json({ ok: false, error: 'Untrusted origin' });
  const rl = await checkRateLimitDistributed(req, 'rooms', 120, 60_000);
  if (!rl.allowed) return res.status(429).json({ ok: false, error: 'Too many requests' });

  const session = await ensureFreshDbSession(req, res);
  if (!session) return res.status(401).json({ ok: false, error: 'Oturum doğrulanamadı' });
  if (!getSupabaseConfig().configured) return res.status(503).json({ ok: false, error: 'Veritabanı yapılandırılmadı' });

  const token = session.sbAccess;

  try {
    if (req.method === 'GET') {
      const resource = String(req.query?.resource || 'rooms');
      if (resource === 'rooms') {
        const data = await callSupabaseRpc('list_my_rooms', {}, token);
        return res.status(200).json({ ok: true, rooms: data || [] });
      }
      if (resource === 'contacts') {
        const data = await callSupabaseRpc('list_my_contacts', {}, token);
        return res.status(200).json({ ok: true, contacts: data || [] });
      }
      if (resource === 'lists') {
        const data = await callSupabaseRpc('list_my_contact_lists', {}, token);
        return res.status(200).json({ ok: true, lists: data || [] });
      }
      if (resource === 'members') {
        const roomId = validateUuid(req.query?.room_id);
        if (!roomId) return res.status(400).json({ ok: false, error: 'Geçersiz room_id' });
        const data = await callSupabaseRpc('list_room_members', { p_room_id: roomId }, token);
        return res.status(200).json({ ok: true, members: data || [] });
      }
      if (resource === 'prekeys') {
        const roomId = validateUuid(req.query?.room_id);
        if (!roomId) return res.status(400).json({ ok: false, error: 'Geçersiz room_id' });
        const data = await callSupabaseRpc('get_room_prekey_bundles', { p_room_id: roomId }, token);
        return res.status(200).json({ ok: true, bundles: data || [] });
      }
      if (resource === 'group_admin') {
        const roomId = validateUuid(req.query?.room_id);
        if (!roomId) return res.status(400).json({ ok: false, error: 'Geçersiz room_id' });
        const data = await callSupabaseRpc('get_group_admin_info', { p_room_id: roomId }, token);
        return res.status(200).json({ ok: true, group: data || null });
      }
      if (resource === 'channels') {
        const q = String(req.query?.q || '').replace(/[\u0000-\u001F]/g, '').slice(0, 40);
        const data = await callSupabaseRpc('list_broadcast_channels', { p_query: q }, token);
        return res.status(200).json({ ok: true, channels: Array.isArray(data) ? data : [] });
      }
      if (resource === 'channel_posts') {
        const channelId = validateUuid(req.query?.channel_id);
        if (!channelId) return res.status(400).json({ ok: false, error: 'Geçersiz channel_id' });
        const data = await callSupabaseRpc('list_channel_posts', { p_channel_id: channelId }, token);
        return res.status(200).json({ ok: true, posts: Array.isArray(data) ? data : [] });
      }
      return res.status(400).json({ ok: false, error: 'Geçersiz resource' });
    }

    if (req.method !== 'POST') {
      res.setHeader('Allow', 'GET, POST');
      return res.status(405).json({ ok: false, error: 'Method Not Allowed' });
    }

    const body = parseJsonBody(req, 96_000);
    const { action } = body;

    if (action === 'touch_presence') {
      await callSupabaseRpc('touch_presence', {}, token);
      return res.status(200).json({ ok: true });
    }

    if (action === 'publish_prekey_bundle') {
      const bundle = body.bundle;
      if (!bundle || typeof bundle !== 'object' || !bundle.encJwk || !bundle.signJwk || typeof bundle.fingerprint !== 'string') {
        return res.status(400).json({ ok: false, error: 'Geçersiz PreKey paketi' });
      }
      const compactBundle = {
        v: Number(bundle.v || 1),
        alg: String(bundle.alg || 'RSA-OAEP-4096+ML-KEM-768+RSA-PSS-2048').slice(0, 120),
        pqAlg: String(bundle.pqAlg || 'ML-KEM-768').slice(0, 64),
        pqPubB64: typeof bundle.pqPubB64 === 'string' ? bundle.pqPubB64.slice(0, 2400) : null,
        modulusLength: Number(bundle.modulusLength || 4096),
        encJwk: bundle.encJwk,
        signJwk: bundle.signJwk,
        fingerprint: String(bundle.fingerprint).slice(0, 128),
      };
      await callSupabaseRpc('publish_my_prekey_bundle', {
        p_alg: compactBundle.alg,
        p_pq_alg: compactBundle.pqAlg,
        p_fingerprint: compactBundle.fingerprint,
        p_bundle_json: compactBundle,
      }, token);
      return res.status(200).json({ ok: true, pq_alg: compactBundle.pqAlg });
    }

    if (action === 'direct') {
      const target = body.self ? session.phone : validateUniversalTarget(body.target || body.phone);
      if (!target) return res.status(400).json({ ok: false, error: 'Geçerli bir @kullanıcıadı, telefon numarası veya e-posta girin.' });
      const data = await callSupabaseRpc('find_or_create_direct_room', { p_other_phone: target }, token);
      return res.status(200).json({ ok: true, room: Array.isArray(data) ? data[0] : data });
    }

    if (action === 'group') {
      const name = validateDisplayName(body.name);
      if (!name) return res.status(400).json({ ok: false, error: 'Geçersiz grup adı' });
      const rawTargets = Array.isArray(body.targets) ? body.targets : (Array.isArray(body.phones) ? body.phones : []);
      const targets = rawTargets.map(validateUniversalTarget).filter(Boolean).slice(0, 50);
      if (!targets.length) return res.status(400).json({ ok: false, error: 'En az bir geçerli @kullanıcıadı, telefon veya e-posta gerekli' });
      const data = await callSupabaseRpc('create_group_room', { p_name: name, p_phones: targets }, token);
      return res.status(200).json({ ok: true, room: Array.isArray(data) ? data[0] : data });
    }

    if (action === 'rename_group') {
      const roomId = validateUuid(body.room_id);
      const name = validateDisplayName(body.name);
      if (!roomId || !name) return res.status(400).json({ ok: false, error: 'Geçersiz parametre' });
      await callSupabaseRpc('rename_room', { p_room_id: roomId, p_name: name }, token);
      return res.status(200).json({ ok: true });
    }

    if (action === 'add_member') {
      const roomId = validateUuid(body.room_id);
      const target = validateUniversalTarget(body.target || body.phone);
      if (!roomId || !target) return res.status(400).json({ ok: false, error: 'Geçerli bir @kullanıcıadı, telefon veya e-posta girin' });
      const data = await callSupabaseRpc('add_room_member', { p_room_id: roomId, p_phone: target }, token);
      return res.status(200).json({ ok: true, result: Array.isArray(data) ? data[0] : data });
    }

    if (action === 'remove_member') {
      const roomId = validateUuid(body.room_id);
      const userId = body.self ? session.uid : validateUuid(body.user_id);
      if (!roomId || !userId) return res.status(400).json({ ok: false, error: 'Geçersiz parametre' });
      await callSupabaseRpc('remove_room_member', { p_room_id: roomId, p_user_id: userId }, token);
      return res.status(200).json({ ok: true });
    }

    if (action === 'set_state') {
      const roomId = validateUuid(body.room_id);
      if (!roomId) return res.status(400).json({ ok: false, error: 'Geçersiz room_id' });

      const v9Params = { p_room_id: roomId };
      if (typeof body.pinned === 'boolean') v9Params.p_pinned = body.pinned;
      if (typeof body.archived === 'boolean') v9Params.p_archived = body.archived;
      if (typeof body.locked === 'boolean') v9Params.p_locked = body.locked;
      if (typeof body.favorite === 'boolean') v9Params.p_favorite = body.favorite;
      if (typeof body.marked_unread === 'boolean') v9Params.p_marked_unread = body.marked_unread;

      const dur = resolveMuteDuration(body.muted_duration);
      if (dur) {
        v9Params.p_muted = dur.muted;
        v9Params.p_muted_until = dur.mutedUntil;
        v9Params.p_clear_muted_until = dur.clearUntil;
      } else if (typeof body.muted === 'boolean') {
        v9Params.p_muted = body.muted;
        if (!body.muted) v9Params.p_clear_muted_until = true;
      }

      if (typeof body.custom_wallpaper === 'string' && VALID_WALLPAPERS.has(body.custom_wallpaper)) {
        v9Params.p_custom_wallpaper = body.custom_wallpaper === 'default' ? '' : body.custom_wallpaper;
      }
      if (body.disappear_ttl_sec !== undefined) {
        const ttl = Number(body.disappear_ttl_sec);
        if (VALID_TTLS.has(ttl)) v9Params.p_disappear_ttl_sec = ttl;
      }

      try {
        await callSupabaseRpc('set_room_state_v9', v9Params, token);
      } catch {
        const legacyParams = { p_room_id: roomId };
        if (typeof v9Params.p_pinned === 'boolean') legacyParams.p_pinned = v9Params.p_pinned;
        if (typeof v9Params.p_muted === 'boolean') legacyParams.p_muted = v9Params.p_muted;
        if (typeof v9Params.p_archived === 'boolean') legacyParams.p_archived = v9Params.p_archived;
        await callSupabaseRpc('set_room_state', legacyParams, token);
      }
      return res.status(200).json({ ok: true });
    }

    if (action === 'clear_room') {
      const roomId = validateUuid(body.room_id);
      if (!roomId) return res.status(400).json({ ok: false, error: 'Geçersiz room_id' });
      await callSupabaseRpc('clear_my_room', { p_room_id: roomId }, token);
      return res.status(200).json({ ok: true, cleared: true });
    }

    if (action === 'delete_room') {
      const roomId = validateUuid(body.room_id);
      if (!roomId) return res.status(400).json({ ok: false, error: 'Geçersiz room_id' });
      await callSupabaseRpc('delete_my_room', { p_room_id: roomId }, token);
      return res.status(200).json({ ok: true, deleted: true });
    }

    if (action === 'pin_message') {
      const roomId = validateUuid(body.room_id);
      const messageId = validateUuid(body.message_id);
      if (!roomId || !messageId) return res.status(400).json({ ok: false, error: 'Geçersiz parametre' });
      const preview = String(body.preview || '').replace(/[\u0000-\u001F\u007F]/g, '').slice(0, 200);
      const pin = await callSupabaseRpc('pin_room_message', {
        p_room_id: roomId,
        p_message_id: messageId,
        p_preview: preview,
      }, token);
      return res.status(200).json({ ok: true, pin });
    }

    if (action === 'unpin_message') {
      const roomId = validateUuid(body.room_id);
      if (!roomId) return res.status(400).json({ ok: false, error: 'Geçersiz room_id' });
      await callSupabaseRpc('unpin_room_message', { p_room_id: roomId }, token);
      return res.status(200).json({ ok: true });
    }

    if (action === 'update_profile') {
      const name = validateDisplayName(body.display_name);
      if (!name) return res.status(400).json({ ok: false, error: 'Geçersiz görünen ad' });
      const data = await callSupabaseRpc('update_my_profile', { p_display_name: name }, token);
      const rotated = signSessionToken({
        uid: session.uid,
        phone: session.phone,
        name: data.display_name || name,
        otp: session.otp,
        sbAccess: session.sbAccess,
        sbRefresh: session.sbRefresh,
      });
      const isHttps = req.headers?.['x-forwarded-proto'] === 'https' || process.env.VERCEL === '1';
      res.setHeader('Set-Cookie', buildSetCookieHeader(rotated, isHttps));
      return res.status(200).json({ ok: true, user: data });
    }

    if (action === 'update_settings') {
      const params = {
        p_last_seen_visible: typeof body.last_seen_visible === 'boolean' ? body.last_seen_visible : null,
        p_read_receipts_enabled: typeof body.read_receipts_enabled === 'boolean' ? body.read_receipts_enabled : null,
        p_theme: VALID_THEMES.has(body.theme) ? body.theme : null,
        p_font_scale: VALID_FONTS.has(body.font_scale) ? body.font_scale : null,
        p_reduce_motion: typeof body.reduce_motion === 'boolean' ? body.reduce_motion : null,
        p_enter_to_send: typeof body.enter_to_send === 'boolean' ? body.enter_to_send : null,
        p_notifications_enabled: typeof body.notifications_enabled === 'boolean' ? body.notifications_enabled : null,
        p_app_language: VALID_LANGS.has(body.app_language) ? body.app_language : null,
        p_bubble_color: body.bubble_color ? validateHexColor(body.bubble_color) : null,
      };
      const data = await callSupabaseRpc('update_my_settings', params, token);
      return res.status(200).json({ ok: true, user: data });
    }

    if (action === 'contact_save') {
      const name = validateDisplayName(body.name);
      const phone = validatePhone(body.phone);
      if (!name || !phone) return res.status(400).json({ ok: false, error: 'Geçersiz kişi bilgisi' });
      await callSupabaseRpc('save_contact', { p_phone: phone, p_name: name }, token);
      return res.status(200).json({ ok: true });
    }

    if (action === 'contact_delete') {
      const phone = validatePhone(body.phone);
      if (!phone) return res.status(400).json({ ok: false, error: 'Geçersiz telefon' });
      await callSupabaseRpc('delete_contact', { p_phone: phone }, token);
      return res.status(200).json({ ok: true });
    }

    if (action === 'match_device_contacts') {
      const rawPhones = Array.isArray(body.phones) ? body.phones : [];
      const phones = Array.from(new Set(rawPhones.map(validatePhone).filter(Boolean))).slice(0, 500);
      if (!phones.length) return res.status(200).json({ ok: true, matches: [] });
      const data = await callSupabaseRpc('match_registered_phones', { p_phones: phones }, token);
      return res.status(200).json({ ok: true, matches: Array.isArray(data) ? data : [] });
    }

    if (action === 'contacts_bulk_sync') {
      const rawList = Array.isArray(body.contacts) ? body.contacts : [];
      const seen = new Set();
      const cleanContacts = [];
      for (const item of rawList) {
        if (cleanContacts.length >= 500) break;
        const phone = validatePhone(item?.phone);
        if (!phone || seen.has(phone)) continue;
        seen.add(phone);
        const name = String(item?.name || phone).replace(/[\u0000-\u001F\u007F]/g, '').trim().slice(0, 48) || phone;
        cleanContacts.push({ phone, name });
      }
      if (!cleanContacts.length) {
        return res.status(200).json({ ok: true, synced_count: 0, matches: [] });
      }
      const data = await callSupabaseRpc('bulk_sync_my_contacts', { p_contacts: cleanContacts }, token);
      return res.status(200).json({
        ok: true,
        synced_count: cleanContacts.length,
        matches: Array.isArray(data) ? data : [],
      });
    }

    if (action === 'list_create') {
      const name = validateDisplayName(body.name);
      if (!name) return res.status(400).json({ ok: false, error: 'Geçersiz liste adı' });
      await callSupabaseRpc('create_contact_list', { p_name: name }, token);
      return res.status(200).json({ ok: true });
    }

    if (action === 'list_delete') {
      const listId = validateUuid(body.list_id);
      if (!listId) return res.status(400).json({ ok: false, error: 'Geçersiz liste ID' });
      await callSupabaseRpc('delete_contact_list', { p_list_id: listId }, token);
      return res.status(200).json({ ok: true });
    }

    if (action === 'create_invite') {
      const alias = validateDisplayName(body.alias || session.name || 'Quantro Kullanıcısı');
      if (!alias) return res.status(400).json({ ok: false, error: 'Geçersiz takma ad' });
      const ALLOWED_INVITE_TTLS = new Set([900, 3600, 86400, 604800]);
      const ttlSec = ALLOWED_INVITE_TTLS.has(Number(body.ttl_sec)) ? Number(body.ttl_sec) : 3600;
      const oneTime = body.one_time !== false;
      const created = createSignedInviteToken({
        uid: session.uid,
        phone: session.phone,
        alias,
        ttlSec,
        oneTime,
      });
      const originBase = 'https://quantro-messenger.vercel.app';
      return res.status(200).json({
        ok: true,
        invite_token: created.token,
        invite_url: `${originBase}/?invite=${encodeURIComponent(created.token)}`,
        alias: created.alias,
        one_time: created.oneTime,
        expires_at: created.expiresAt,
      });
    }

    if (action === 'redeem_invite') {
      const rawToken = String(body.invite_token || '').trim();
      const invite = verifySignedInviteToken(rawToken);
      if (!invite) {
        return res.status(410).json({ ok: false, error: 'Davet bağlantısı geçersiz veya süresi dolmuş.' });
      }
      if (invite.phone === session.phone || (invite.uid && invite.uid === session.uid)) {
        return res.status(400).json({ ok: false, error: 'Kendi davet bağlantınızla sohbet başlatamazsınız.' });
      }
      if (invite.oneTime) {
        const remainingTtl = Math.max(60, invite.exp - Math.floor(Date.now() / 1000));
        const fresh = await consumeInviteJtiDistributed(invite.jti, remainingTtl);
        if (!fresh) {
          return res.status(410).json({ ok: false, error: 'Bu tek kullanımlık davet bağlantısı daha önce kullanılmış.' });
        }
      }
      const data = await callSupabaseRpc('find_or_create_direct_room', { p_other_phone: invite.phone }, token);
      return res.status(200).json({
        ok: true,
        room: Array.isArray(data) ? data[0] : data,
        invited_by: invite.alias,
        one_time: invite.oneTime,
      });
    }

    if (action === 'set_member_role') {
      const roomId = validateUuid(body.room_id);
      const targetUserId = validateUuid(body.user_id);
      const role = String(body.role || '').trim();
      if (!roomId || !targetUserId || !['admin', 'member'].includes(role)) {
        return res.status(400).json({ ok: false, error: 'Geçersiz rol veya kullanıcı parametresi' });
      }
      await callSupabaseRpc('set_group_member_role', {
        p_room_id: roomId,
        p_target_user_id: targetUserId,
        p_role: role,
      }, token);
      return res.status(200).json({ ok: true, role });
    }

    if (action === 'set_announcement_mode') {
      const roomId = validateUuid(body.room_id);
      if (!roomId || typeof body.only_admins !== 'boolean') {
        return res.status(400).json({ ok: false, error: 'Geçersiz duyuru modu parametresi' });
      }
      await callSupabaseRpc('set_group_announcement_mode', {
        p_room_id: roomId,
        p_only_admins: body.only_admins,
      }, token);
      return res.status(200).json({ ok: true, only_admins: body.only_admins });
    }

    if (action === 'rotate_invite_code') {
      const roomId = validateUuid(body.room_id);
      if (!roomId) return res.status(400).json({ ok: false, error: 'Geçersiz room_id' });
      const code = await callSupabaseRpc('rotate_group_invite_code', { p_room_id: roomId }, token);
      const originBase = 'https://quantro-messenger.vercel.app';
      return res.status(200).json({
        ok: true,
        invite_code: code,
        invite_url: `${originBase}/?join=${encodeURIComponent(String(code || ''))}`,
      });
    }

    if (action === 'join_by_invite') {
      const code = String(body.code || '').replace(/[^a-fA-F0-9]/g, '').slice(0, 48);
      if (code.length < 12) return res.status(400).json({ ok: false, error: 'Geçersiz grup davet kodu' });
      const roomId = await callSupabaseRpc('join_group_by_invite_code', { p_code: code }, token);
      return res.status(200).json({ ok: true, room_id: roomId });
    }

    if (action === 'channel_create') {
      const handle = String(body.handle || '').trim().toLowerCase().replace(/^@+/, '');
      const title = validateDisplayName(body.title);
      const description = String(body.description || '').replace(/[\u0000-\u001F]/g, '').slice(0, 300);
      if (!/^[a-z0-9_]{3,32}$/.test(handle) || !title) {
        return res.status(400).json({ ok: false, error: 'Geçerli kanal adresi (@handle, 3-32) ve başlık girin.' });
      }
      const ch = await callSupabaseRpc('create_broadcast_channel', {
        p_handle: handle,
        p_title: title,
        p_description: description,
      }, token);
      return res.status(200).json({ ok: true, channel: ch });
    }

    if (action === 'channel_subscribe') {
      const channelId = validateUuid(body.channel_id);
      if (!channelId) return res.status(400).json({ ok: false, error: 'Geçersiz channel_id' });
      await callSupabaseRpc('toggle_channel_subscription', {
        p_channel_id: channelId,
        p_subscribe: body.subscribe !== false,
      }, token);
      return res.status(200).json({ ok: true, subscribed: body.subscribe !== false });
    }

    if (action === 'channel_post') {
      const channelId = validateUuid(body.channel_id);
      const content = String(body.content || '').replace(/[\u0000-\u001F]/g, '').trim().slice(0, 2000);
      if (!channelId || !content) return res.status(400).json({ ok: false, error: 'Geçersiz yayın içeriği' });
      const post = await callSupabaseRpc('publish_channel_post', {
        p_channel_id: channelId,
        p_content: content,
      }, token);
      return res.status(200).json({ ok: true, post });
    }

    return res.status(400).json({ ok: false, error: 'Geçersiz action' });
  } catch (err) {
    return res.status(err.status >= 400 && err.status < 500 ? err.status : 500).json({ ok: false, error: err.message });
  }
}
