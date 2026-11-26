import {
  applySecurityHeaders,
  buildSetCookieHeader,
  checkRateLimit,
  isTrustedOrigin,
  parseJsonBody,
  signSessionToken,
  validateDisplayName,
  validateHexColor,
  validatePhone,
  validateUuid,
} from './_security.js';
import { callSupabaseRpc, getSupabaseConfig } from './_supabase.js';
import { ensureFreshDbSession } from './auth.js';

const VALID_THEMES = new Set(['dark', 'light', 'amoled', 'system']);
const VALID_FONTS = new Set(['normal', 'large', 'xlarge']);
const VALID_LANGS = new Set(['tr', 'en', 'ar', 'es', 'fr', 'it', 'ru', 'ja', 'ko', 'zh']);

export default async function handler(req, res) {
  applySecurityHeaders(req, res);
  res.setHeader('Content-Type', 'application/json; charset=utf-8');

  if (!isTrustedOrigin(req)) return res.status(403).json({ ok: false, error: 'Untrusted origin' });
  const rl = checkRateLimit(req, 'rooms', 120, 60_000);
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
      return res.status(400).json({ ok: false, error: 'Geçersiz resource' });
    }

    if (req.method !== 'POST') {
      res.setHeader('Allow', 'GET, POST');
      return res.status(405).json({ ok: false, error: 'Method Not Allowed' });
    }

    const body = parseJsonBody(req, 16384);
    const { action } = body;

    if (action === 'touch_presence') {
      await callSupabaseRpc('touch_presence', {}, token);
      return res.status(200).json({ ok: true });
    }

    if (action === 'direct') {
      const phone = body.self ? session.phone : validatePhone(body.phone);
      if (!phone) return res.status(400).json({ ok: false, error: 'Geçersiz telefon numarası' });
      const data = await callSupabaseRpc('find_or_create_direct_room', { p_other_phone: phone }, token);
      return res.status(200).json({ ok: true, room: Array.isArray(data) ? data[0] : data });
    }

    if (action === 'group') {
      const name = validateDisplayName(body.name);
      if (!name) return res.status(400).json({ ok: false, error: 'Geçersiz grup adı' });
      const rawPhones = Array.isArray(body.phones) ? body.phones : [];
      const phones = rawPhones.map(validatePhone).filter(Boolean).slice(0, 50);
      if (!phones.length) return res.status(400).json({ ok: false, error: 'En az bir geçerli telefon numarası gerekli' });
      const data = await callSupabaseRpc('create_group_room', { p_name: name, p_phones: phones }, token);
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
      const phone = validatePhone(body.phone);
      if (!roomId || !phone) return res.status(400).json({ ok: false, error: 'Geçersiz parametre' });
      const data = await callSupabaseRpc('add_room_member', { p_room_id: roomId, p_phone: phone }, token);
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
      const params = { p_room_id: roomId };
      if (typeof body.pinned === 'boolean') params.p_pinned = body.pinned;
      if (typeof body.muted === 'boolean') params.p_muted = body.muted;
      if (typeof body.archived === 'boolean') params.p_archived = body.archived;
      await callSupabaseRpc('set_room_state', params, token);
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

    return res.status(400).json({ ok: false, error: 'Geçersiz action' });
  } catch (err) {
    return res.status(err.status >= 400 && err.status < 500 ? err.status : 500).json({ ok: false, error: err.message });
  }
}
