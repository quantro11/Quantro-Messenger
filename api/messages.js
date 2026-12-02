import {
  applySecurityHeaders,
  checkRateLimit,
  isTrustedOrigin,
  parseJsonBody,
  validateEmoji,
  validateSafeText,
  validateUuid,
} from './_security.js';
import { callSupabaseRpc, getSupabaseConfig, querySupabaseTable } from './_supabase.js';
import { ensureFreshDbSession } from './auth.js';

export default async function handler(req, res) {
  applySecurityHeaders(req, res);
  res.setHeader('Content-Type', 'application/json; charset=utf-8');

  if (!isTrustedOrigin(req)) return res.status(403).json({ ok: false, error: 'Untrusted origin' });
  const rl = checkRateLimit(req, 'messages', 180, 60_000);
  if (!rl.allowed) return res.status(429).json({ ok: false, error: 'Too many requests' });

  const session = await ensureFreshDbSession(req, res);
  if (!session) return res.status(401).json({ ok: false, error: 'Oturum doğrulanamadı' });
  if (!getSupabaseConfig().configured) return res.status(503).json({ ok: false, error: 'Veritabanı yapılandırılmadı' });

  const token = session.sbAccess;

  try {
    // GET /api/messages?resource=reaction_users&message_id=<uuid> OR ?room_id=<uuid>
    if (req.method === 'GET') {
      if (req.query?.resource === 'reaction_users') {
        const messageId = validateUuid(req.query?.message_id);
        if (!messageId) return res.status(400).json({ ok: false, error: 'Geçersiz message_id' });
        const users = await callSupabaseRpc('get_message_reaction_users', { p_message_id: messageId }, token).catch(() => []);
        return res.status(200).json({ ok: true, users: users || [] });
      }
      const roomId = validateUuid(req.query?.room_id);
      if (!roomId) return res.status(400).json({ ok: false, error: 'Geçersiz room_id' });

      let messages;
      try {
        messages = await callSupabaseRpc('get_room_messages_for_me', { p_room_id: roomId, p_limit: 200 }, token);
      } catch {
        messages = await querySupabaseTable('chat_messages', {
          method: 'GET',
          query: {
            select: '*',
            room_id: `eq.${roomId}`,
            order: 'created_at.asc',
            limit: '200',
          },
        }, token);
      }

      // Mark delivered & read + fetch ticks, reactions, stars, and pinned message in parallel
      const [ticks, reactions, starredRows, pinRows] = await Promise.all([
        callSupabaseRpc('get_message_status', { p_room_id: roomId }, token).catch(() => []),
        callSupabaseRpc('get_room_reactions', { p_room_id: roomId }, token).catch(() => []),
        callSupabaseRpc('list_starred_messages', { p_room_id: roomId }, token).catch(() => []),
        callSupabaseRpc('get_room_pin', { p_room_id: roomId }, token).catch(() => []),
        callSupabaseRpc('mark_delivered', { p_room_id: roomId }, token).catch(() => null),
        callSupabaseRpc('mark_read', { p_room_id: roomId }, token).catch(() => null),
      ]);

      return res.status(200).json({
        ok: true,
        messages: messages || [],
        ticks: ticks || [],
        reactions: reactions || [],
        starred_ids: (starredRows || []).map((r) => r.message_id),
        pinned_message: Array.isArray(pinRows) && pinRows[0] ? pinRows[0] : null,
      });
    }

    if (req.method !== 'POST') {
      res.setHeader('Allow', 'GET, POST');
      return res.status(405).json({ ok: false, error: 'Method Not Allowed' });
    }

    const body = parseJsonBody(req, 70000);
    const { action } = body;

    if (action === 'send') {
      const roomId = validateUuid(body.room_id);
      const content = validateSafeText(body.content, 65536);
      if (!roomId || !content) return res.status(400).json({ ok: false, error: 'Geçersiz oda veya mesaj içeriği' });

      const replyToId = body.reply_to_id ? validateUuid(body.reply_to_id) : null;
      const replyToSender = body.reply_to_sender ? String(body.reply_to_sender).slice(0, 64) : null;
      const replyToContent = body.reply_to_content ? String(body.reply_to_content).slice(0, 200) : null;

      // Prefer 100% parameterized PostgreSQL RPC (auth.uid() bound in DB); fallback to server-bound insert
      let saved = null;
      try {
        saved = await callSupabaseRpc('send_encrypted_message', {
          p_room_id: roomId,
          p_content: content,
          p_reply_to_id: replyToId,
          p_reply_to_sender: replyToSender,
          p_reply_to_content: replyToContent,
        }, token);
      } catch {
        // Server enforces sender & sender_id from verified HttpOnly session — NEVER from client body!
        const insertPayload = {
          room_id: roomId,
          sender: session.name,
          sender_id: session.uid,
          content,
        };
        if (replyToId) {
          insertPayload.reply_to_id = replyToId;
          insertPayload.reply_to_sender = replyToSender;
          insertPayload.reply_to_content = replyToContent;
        }
        saved = await querySupabaseTable('chat_messages', {
          method: 'POST',
          body: insertPayload,
          single: true,
        }, token);
      }

      return res.status(200).json({ ok: true, message: saved });
    }

    if (action === 'edit') {
      const messageId = validateUuid(body.message_id);
      const content = validateSafeText(body.content, 65536);
      if (!messageId || !content) return res.status(400).json({ ok: false, error: 'Geçersiz düzenleme verisi' });
      await callSupabaseRpc('edit_message', { p_message_id: messageId, p_content: content }, token);
      const updated = await querySupabaseTable('chat_messages', {
        method: 'GET',
        query: { select: '*', id: `eq.${messageId}` },
        single: true,
      }, token);
      return res.status(200).json({ ok: true, message: updated });
    }

    if (action === 'delete') {
      const messageId = validateUuid(body.message_id);
      if (!messageId) return res.status(400).json({ ok: false, error: 'Geçersiz message_id' });
      await callSupabaseRpc('delete_message', { p_message_id: messageId }, token);
      const updated = await querySupabaseTable('chat_messages', {
        method: 'GET',
        query: { select: '*', id: `eq.${messageId}` },
        single: true,
      }, token);
      return res.status(200).json({ ok: true, message: updated });
    }

    if (action === 'delete_for_me') {
      const messageId = validateUuid(body.message_id);
      if (!messageId) return res.status(400).json({ ok: false, error: 'Geçersiz message_id' });
      await callSupabaseRpc('hide_message_for_me', { p_message_id: messageId }, token);
      return res.status(200).json({ ok: true, hidden: true });
    }

    if (action === 'star') {
      const messageId = validateUuid(body.message_id);
      if (!messageId) return res.status(400).json({ ok: false, error: 'Geçersiz message_id' });
      const starred = await callSupabaseRpc('toggle_star_message', { p_message_id: messageId }, token);
      return res.status(200).json({ ok: true, starred: Boolean(starred) });
    }

    if (action === 'bulk_delete') {
      const ids = (Array.isArray(body.message_ids) ? body.message_ids : [])
        .map(validateUuid)
        .filter(Boolean)
        .slice(0, 50);
      if (!ids.length) return res.status(400).json({ ok: false, error: 'En az bir geçerli mesaj ID gerekli' });
      const mode = body.mode === 'for_everyone' ? 'for_everyone' : 'for_me';
      for (const id of ids) {
        if (mode === 'for_everyone') {
          await callSupabaseRpc('delete_message', { p_message_id: id }, token).catch(() =>
            callSupabaseRpc('hide_message_for_me', { p_message_id: id }, token));
        } else {
          await callSupabaseRpc('hide_message_for_me', { p_message_id: id }, token);
        }
      }
      return res.status(200).json({ ok: true, count: ids.length, mode });
    }

    if (action === 'react') {
      const messageId = validateUuid(body.message_id);
      const emoji = validateEmoji(body.emoji);
      if (!messageId || !emoji) return res.status(400).json({ ok: false, error: 'Geçersiz tepki' });
      await callSupabaseRpc('toggle_reaction', { p_message_id: messageId, p_emoji: emoji }, token);
      return res.status(200).json({ ok: true });
    }

    return res.status(400).json({ ok: false, error: 'Geçersiz action' });
  } catch (err) {
    return res.status(err.status >= 400 && err.status < 500 ? err.status : 500).json({ ok: false, error: err.message });
  }
}
