import {
  applySecurityHeaders,
  checkRateLimitDistributed,
  isTrustedOrigin,
  parseJsonBody,
  validateSafeText,
  validateUuid,
} from './_security.js';
import { downloadEncryptedBlob, getSupabaseConfig, querySupabaseTable, uploadEncryptedBlob } from './_supabase.js';
import { ensureFreshDbSession } from './auth.js';

const SAFE_PATH_RE = /^[0-9a-f-]{36}\/[a-zA-Z0-9._-]{4,140}\.qenc$/;
const UPLOAD_ID_RE = /^[a-zA-Z0-9_-]{8,40}$/;
const VALID_TYPES = new Set(['image', 'video', 'audio', 'file']);

export default async function handler(req, res) {
  applySecurityHeaders(req, res);

  if (!isTrustedOrigin(req)) return res.status(403).json({ ok: false, error: 'Untrusted origin' });
  const rl = await checkRateLimitDistributed(req, 'attachments', 120, 60_000);
  if (!rl.allowed) return res.status(429).json({ ok: false, error: 'Too many requests' });

  const session = await ensureFreshDbSession(req, res);
  if (!session) return res.status(401).json({ ok: false, error: 'Oturum doğrulanamadı' });
  if (!getSupabaseConfig().configured) return res.status(503).json({ ok: false, error: 'Veritabanı yapılandırılmadı' });

  try {
    // GET /api/attachments?path=<roomUuid>/<file>.qenc -> streams opaque E2EE ciphertext bytes
    if (req.method === 'GET') {
      const storagePath = String(req.query?.path || '');
      if (!SAFE_PATH_RE.test(storagePath) || storagePath.includes('..')) {
        return res.status(400).json({ ok: false, error: 'Geçersiz dosya yolu' });
      }
      const bytes = await downloadEncryptedBlob('chat-attachments', storagePath, session.sbAccess);
      res.setHeader('Content-Type', 'application/octet-stream');
      return res.status(200).send(Buffer.from(bytes));
    }

    if (req.method !== 'POST') {
      res.setHeader('Allow', 'GET, POST');
      return res.status(405).json({ ok: false, error: 'Method Not Allowed' });
    }

    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    const body = parseJsonBody(req, 4 * 1024 * 1024); // 4MB base64 limit per chunk/invocation
    const action = body.action || 'single';
    const roomId = validateUuid(body.room_id);
    if (!roomId) return res.status(400).json({ ok: false, error: 'Geçersiz room_id' });

    // 1. Chunked E2EE Upload (supports up to 50 MB total files while keeping connect-src 'self'!)
    if (action === 'upload_chunk') {
      const uploadId = String(body.upload_id || '');
      const chunkIndex = Number(body.chunk_index);
      const cipherB64 = typeof body.cipher_base64 === 'string' ? body.cipher_base64 : '';
      if (!UPLOAD_ID_RE.test(uploadId) || !Number.isInteger(chunkIndex) || chunkIndex < 0 || chunkIndex > 30 || !cipherB64) {
        return res.status(400).json({ ok: false, error: 'Geçersiz şifreli parça verisi' });
      }
      const bytes = Buffer.from(cipherB64, 'base64');
      const storagePath = `${roomId}/${uploadId}-c${chunkIndex}.qenc`;
      await uploadEncryptedBlob('chat-attachments', storagePath, bytes, session.sbAccess);
      return res.status(200).json({ ok: true, path: storagePath, chunk_index: chunkIndex });
    }

    // 2. Finalize Chunked E2EE Upload -> commit encrypted manifest message
    if (action === 'finalize_chunked') {
      const metaWire = validateSafeText(body.meta_wire, 65536);
      const attType = VALID_TYPES.has(body.attachment_type) ? body.attachment_type : 'file';
      const fileName = String(body.attachment_name || 'file.bin').replace(/[^a-zA-Z0-9._-]/g, '_').slice(0, 100);
      const primaryPath = String(body.primary_path || '');
      if (!metaWire || !SAFE_PATH_RE.test(primaryPath) || !primaryPath.startsWith(`${roomId}/`)) {
        return res.status(400).json({ ok: false, error: 'Geçersiz parça manifesti' });
      }
      const saved = await querySupabaseTable('chat_messages', {
        method: 'POST',
        single: true,
        body: {
          room_id: roomId,
          sender: session.name,
          sender_id: session.uid,
          content: metaWire,
          attachment_url: primaryPath,
          attachment_type: attType,
          attachment_name: fileName,
          attachment_size: Math.min(50 * 1024 * 1024, Math.max(1, Number(body.attachment_size) || 1)),
        },
      }, session.sbAccess);
      return res.status(200).json({ ok: true, message: saved });
    }

    // 3. Single-shot fast path (files <= 2 MB)
    const metaWire = validateSafeText(body.meta_wire, 65536);
    const attType = VALID_TYPES.has(body.attachment_type) ? body.attachment_type : 'file';
    const fileName = String(body.attachment_name || 'file.bin').replace(/[^a-zA-Z0-9._-]/g, '_').slice(0, 100);
    const cipherB64 = typeof body.cipher_base64 === 'string' ? body.cipher_base64 : '';

    if (!metaWire || !cipherB64) {
      return res.status(400).json({ ok: false, error: 'Eksik veya geçersiz şifreli dosya paketi' });
    }

    const bytes = Buffer.from(cipherB64, 'base64');
    const storagePath = `${roomId}/${Date.now()}-${fileName}.qenc`;
    await uploadEncryptedBlob('chat-attachments', storagePath, bytes, session.sbAccess);

    const saved = await querySupabaseTable('chat_messages', {
      method: 'POST',
      single: true,
      body: {
        room_id: roomId,
        sender: session.name,
        sender_id: session.uid,
        content: metaWire,
        attachment_url: storagePath,
        attachment_type: attType,
        attachment_name: fileName,
        attachment_size: Number(body.attachment_size) || bytes.length,
      },
    }, session.sbAccess);

    return res.status(200).json({ ok: true, message: saved });
  } catch (err) {
    return res.status(500).json({ ok: false, error: err.message });
  }
}
