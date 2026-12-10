import {
  applySecurityHeaders,
  checkRateLimitDistributed,
  isTrustedOrigin,
  parseJsonBody,
  validateUuid,
} from './_security.js';
import { callSupabaseRpc, getSupabaseConfig } from './_supabase.js';
import { ensureFreshDbSession } from './auth.js';

const VALID_SIGNAL_TYPES = new Set(['offer', 'answer', 'ice', 'hangup', 'reject', 'ringing']);

export function buildIceConfig() {
  const iceServers = [
    { urls: ['stun:stun.l.google.com:19302', 'stun:stun1.l.google.com:19302'] },
  ];
  const rawTurn = (process.env.TURN_URLS || process.env.TURN_URL || '').trim();
  const username = (process.env.TURN_USERNAME || '').trim();
  const credential = (process.env.TURN_CREDENTIAL || '').trim();
  let hasTurn = false;
  if (rawTurn) {
    const urls = rawTurn.split(',').map((s) => s.trim()).filter(Boolean);
    if (urls.length) {
      const entry = { urls };
      if (username) entry.username = username;
      if (credential) entry.credential = credential;
      iceServers.push(entry);
      hasTurn = true;
    }
  }
  return { iceServers, hasTurn };
}

function writeSseEvent(res, event, data) {
  res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
}

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

export default async function handler(req, res) {
  applySecurityHeaders(req, res);

  if (!isTrustedOrigin(req)) {
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    return res.status(403).json({ ok: false, error: 'Untrusted origin' });
  }

  const rl = await checkRateLimitDistributed(req, 'realtime', 240, 60_000);
  if (!rl.allowed) {
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Retry-After', String(rl.retryAfterSec));
    return res.status(429).json({ ok: false, error: 'Too many requests' });
  }

  const session = await ensureFreshDbSession(req, res);
  if (!session) {
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    return res.status(401).json({ ok: false, error: 'Oturum doğrulanamadı' });
  }

  const dbCfg = getSupabaseConfig();

  // POST /api/realtime -> typing status, WebRTC signaling, or ICE/TURN config
  if (req.method === 'POST') {
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    let body;
    try {
      body = parseJsonBody(req, 32768);
    } catch (err) {
      return res.status(400).json({ ok: false, error: err.message });
    }

    const { action } = body;

    if (action === 'ice_config') {
      return res.status(200).json({ ok: true, ...buildIceConfig() });
    }

    if (!dbCfg.configured) {
      return res.status(503).json({ ok: false, error: 'Veritabanı yapılandırılmadı' });
    }

    try {
      if (action === 'typing') {
        const roomId = validateUuid(body.room_id);
        if (!roomId) return res.status(400).json({ ok: false, error: 'Geçersiz room_id' });
        await callSupabaseRpc('set_typing_status', {
          p_room_id: roomId,
          p_is_typing: Boolean(body.is_typing),
        }, session.sbAccess);
        return res.status(200).json({ ok: true });
      }

      if (action === 'call_signal') {
        const roomId = validateUuid(body.room_id);
        const signalType = String(body.signal_type || '').trim();
        if (!roomId) return res.status(400).json({ ok: false, error: 'Geçersiz room_id' });
        if (!VALID_SIGNAL_TYPES.has(signalType)) {
          return res.status(400).json({ ok: false, error: 'Geçersiz signal_type' });
        }
        const payload = body.payload && typeof body.payload === 'object' ? body.payload : {};
        if (Buffer.byteLength(JSON.stringify(payload), 'utf8') > 16384) {
          return res.status(400).json({ ok: false, error: 'Sinyal boyutu çok büyük' });
        }
        const saved = await callSupabaseRpc('send_call_signal', {
          p_room_id: roomId,
          p_signal_type: signalType,
          p_payload: payload,
        }, session.sbAccess);
        return res.status(200).json({ ok: true, signal: saved });
      }

      return res.status(400).json({ ok: false, error: 'Geçersiz action' });
    } catch (err) {
      return res.status(err.status >= 400 && err.status < 500 ? err.status : 500).json({ ok: false, error: err.message });
    }
  }

  if (req.method !== 'GET') {
    res.setHeader('Allow', 'GET, POST');
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    return res.status(405).json({ ok: false, error: 'Method Not Allowed' });
  }

  if (!dbCfg.configured) {
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    return res.status(503).json({ ok: false, error: 'Veritabanı yapılandırılmadı' });
  }

  const mode = String(req.query?.mode || 'poll');
  const roomId = req.query?.room_id ? validateUuid(req.query.room_id) : null;
  const rawSince = String(req.headers?.['last-event-id'] || req.query?.since || '');
  let sinceIso = /^\d{4}-\d{2}-\d{2}T/.test(rawSince) ? rawSince : new Date(Date.now() - 15_000).toISOString();

  // Fast single-shot JSON poll mode
  if (mode !== 'stream') {
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    try {
      const [signals, typing] = await Promise.all([
        callSupabaseRpc('poll_call_signals', { p_since: sinceIso }, session.sbAccess).catch(() => []),
        roomId ? callSupabaseRpc('get_room_typing', { p_room_id: roomId }, session.sbAccess).catch(() => []) : Promise.resolve([]),
      ]);
      const newestSig = signals?.length ? signals[signals.length - 1].created_at : sinceIso;
      return res.status(200).json({
        ok: true,
        signals: signals || [],
        typing: typing || [],
        cursor: newestSig,
        serverTime: new Date().toISOString(),
      });
    } catch (err) {
      return res.status(500).json({ ok: false, error: err.message });
    }
  }

  // True Server-Sent Events (SSE) stream mode (streams ~10s per Vercel invocation, auto-reconnects)
  res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
  res.setHeader('Cache-Control', 'no-cache, no-transform');
  res.setHeader('Connection', 'keep-alive');
  res.setHeader('X-Accel-Buffering', 'no');
  if (typeof res.flushHeaders === 'function') res.flushHeaders();

  let closed = false;
  req.on?.('close', () => { closed = true; });

  res.write('retry: 2000\n\n');
  let lastTypingSig = '';
  let lastRoomsSig = '';
  let idleTicks = 0;
  let tickIndex = 0;
  const deadline = Date.now() + 10_000;

  try {
    while (!closed && Date.now() < deadline) {
      const checkRooms = tickIndex % 2 === 0;
      const [signals, typing, rooms] = await Promise.all([
        callSupabaseRpc('poll_call_signals', { p_since: sinceIso }, session.sbAccess).catch(() => []),
        roomId ? callSupabaseRpc('get_room_typing', { p_room_id: roomId }, session.sbAccess).catch(() => []) : Promise.resolve([]),
        checkRooms ? callSupabaseRpc('list_my_rooms', {}, session.sbAccess).catch(() => null) : Promise.resolve(null),
      ]);
      tickIndex++;

      if (closed) break;

      let hadActivity = false;
      if (Array.isArray(signals) && signals.length > 0) {
        sinceIso = signals[signals.length - 1].created_at;
        res.write(`id: ${sinceIso}\n`);
        writeSseEvent(res, 'call', { signals, cursor: sinceIso });
        hadActivity = true;
      }

      const typingSig = JSON.stringify(typing || []);
      if (typingSig !== lastTypingSig) {
        lastTypingSig = typingSig;
        writeSseEvent(res, 'typing', { room_id: roomId, users: typing || [] });
        hadActivity = true;
      }

      if (Array.isArray(rooms)) {
        const roomsSig = rooms.map((r) => `${r.room_id}:${r.last_at || ''}:${r.unread_count || 0}`).join('|');
        if (roomsSig !== lastRoomsSig) {
          lastRoomsSig = roomsSig;
          writeSseEvent(res, 'rooms', { rooms });
          hadActivity = true;
        }
      }

      idleTicks = hadActivity ? 0 : idleTicks + 1;
      // Adaptive backoff: 1s active -> 1.8s -> 2.8s when idle (slashes DB load)
      const waitMs = idleTicks === 0 ? 1000 : idleTicks === 1 ? 1800 : 2800;
      await sleep(waitMs);
    }
    if (!closed) writeSseEvent(res, 'heartbeat', { ts: Date.now(), cursor: sinceIso });
  } catch { /* stream ended */ } finally {
    if (!res.writableEnded) res.end();
  }
}
