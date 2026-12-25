import {
  applySecurityHeaders,
  checkRateLimitDistributed,
  isTrustedOrigin,
  parseJsonBody,
  validateEmoji,
  validateSafeText,
  validateUuid,
} from './_security.js';
import { callSupabaseRpc, getSupabaseConfig, querySupabaseTable } from './_supabase.js';
import { notifyRoomMembersPush } from './_push-sender.js';
import { ensureFreshDbSession } from './auth.js';

export default async function handler(req, res) {
  applySecurityHeaders(req, res);
  res.setHeader('Content-Type', 'application/json; charset=utf-8');

  if (!isTrustedOrigin(req)) return res.status(403).json({ ok: false, error: 'Untrusted origin' });
  const rl = await checkRateLimitDistributed(req, 'messages', 180, 60_000);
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

      const rawBefore = String(req.query?.before || '').trim();
      const beforeCursor = /^\d{4}-\d{2}-\d{2}T/.test(rawBefore) ? rawBefore : null;
      const reqLimit = Math.max(1, Math.min(200, Number(req.query?.limit) || 60));

      let messages;
      let hasMore = false;
      try {
        const fetched = await callSupabaseRpc('get_room_messages_page', {
          p_room_id: roomId,
          p_before: beforeCursor,
          p_limit: reqLimit + 1,
        }, token);
        if (Array.isArray(fetched) && fetched.length > reqLimit) {
          hasMore = true;
          messages = fetched.slice(fetched.length - reqLimit);
        } else {
          messages = fetched || [];
        }
      } catch {
        try {
          messages = await callSupabaseRpc('get_room_messages_for_me', { p_room_id: roomId, p_limit: reqLimit }, token);
        } catch {
          messages = await querySupabaseTable('chat_messages', {
            method: 'GET',
            query: {
              select: '*',
              room_id: `eq.${roomId}`,
              order: 'created_at.asc',
              limit: String(reqLimit),
            },
          }, token);
        }
      }

      const nextCursor = hasMore && messages?.length ? messages[0].created_at : null;

      const isPeek = String(req.query?.peek || '') === '1';

      // For older page fetches (beforeCursor set), skip redundant mark_read / ticks overhead
      if (beforeCursor) {
        return res.status(200).json({
          ok: true,
          messages: messages || [],
          has_more: hasMore,
          next_cursor: nextCursor,
        });
      }

      // Peek mode (Service Worker lock-screen E2EE preview): mark delivered (✓✓) ONLY, never mark_read!
      if (isPeek) {
        callSupabaseRpc('mark_delivered', { p_room_id: roomId }, token).catch(() => null);
        return res.status(200).json({
          ok: true,
          messages: messages || [],
          has_more: hasMore,
          next_cursor: nextCursor,
        });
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
        has_more: hasMore,
        next_cursor: nextCursor,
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

    const body = parseJsonBody(req, 380000);
    const { action } = body;

    if (action === 'send') {
      const roomId = validateUuid(body.room_id);
      const rawContentStr = typeof body.content === 'string' ? body.content : '';
      const maxLen = rawContentStr.startsWith('QRSA1:') ? 360000 : 65536;
      const content = validateSafeText(rawContentStr, maxLen);
      if (!roomId || !content) return res.status(400).json({ ok: false, error: 'Geçersiz oda veya mesaj içeriği' });

      // Defense-in-depth E2EE privacy: never store plaintext reply quotes for encrypted QRSA1 messages!
      const isEncryptedWire = content.startsWith('QRSA1:');
      const replyToId = body.reply_to_id ? validateUuid(body.reply_to_id) : null;
      const replyToSender = !isEncryptedWire && body.reply_to_sender ? String(body.reply_to_sender).slice(0, 64) : null;
      const replyToContent = !isEncryptedWire && body.reply_to_content ? String(body.reply_to_content).slice(0, 200) : null;

      const clientId = validateUuid(body.client_id);
      if (body.client_id !== undefined && !clientId) {
        return res.status(400).json({ ok: false, error: 'Invalid delivery ID' });
      }
      if (body.owner_id !== undefined && body.owner_id !== session.uid) {
        return res.status(409).json({ ok: false, error: 'Session changed' });
      }
      const params = {
        p_room_id: roomId, p_content: content, p_reply_to_id: replyToId,
        p_reply_to_sender: replyToSender, p_reply_to_content: replyToContent,
      };
      // A failed RPC may already have committed. Never issue a second raw insert.
      const result = clientId
        ? await callSupabaseRpc('deliver_message_v35', { ...params, p_client_id: clientId }, token)
        : await callSupabaseRpc('send_encrypted_message', params, token);
      const saved = clientId ? result?.message : result;
      if (!saved?.id) return res.status(502).json({ ok: false, error: 'Missing delivery receipt' });
      if (clientId && result.replayed) return res.status(200).json({ ok: true, message: saved, replayed: true });

      // Non-blocking background Web Push wake for offline room members (zero plaintext leak)
      notifyRoomMembersPush({
        roomId,
        token,
        eventType: 'message',
        senderName: session.name || 'Quantro',
        messageId: saved?.id || null,
      }).catch(() => {});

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
