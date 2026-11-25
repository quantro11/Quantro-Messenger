import {
  applySecurityHeaders,
  checkRateLimit,
  isTrustedOrigin,
  parseJsonBody,
  validateSafeText,
  validateUuid,
} from './_security.js';
import { downloadEncryptedBlob, getSupabaseConfig, querySupabaseTable, uploadEncryptedBlob } from './_supabase.js';
import { ensureFreshDbSession } from './auth.js';

const SAFE_PATH_RE = /^[0-9a-f-]{36}\/[0-9]+-[a-zA-Z0-9._-]{1,120}\.qenc$/;
const VALID_TYPES = new Set(['image', 'video', 'audio', 'file']);

export default async function handler(req, res) {
  applySecurityHeaders(req, res);

  if (!isTrustedOrigin(req)) return res.status(403).json({ ok: false, error: 'Untrusted origin' });
  const rl = checkRateLimit(req, 'attachments', 40, 60_000);
  if (!rl.allowed) return res.status(429).json({ ok: false, error: 'Too many requests' });

  const session = await ensureFreshDbSession(req, res);
  if (!session) return res.status(401).json({ ok: false, error: 'Oturum doğrulanamadı' });
  if (!getSupabaseConfig().configured) return res.status(503).json({ ok: false, error: 'Veritabanı yapılandırılmadı' });

  try {
    // GET /api/attachments?path=<roomUuid>/<timestamp>-<name>.qenc -> streams opaque E2EE ciphertext bytes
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
    const body = parseJsonBody(req, 4 * 1024 * 1024); // 4MB base64 limit per serverless invocation
    const roomId = validateUuid(body.room_id);
    const metaWire = validateSafeText(body.meta_wire, 65536);
    const attType = VALID_TYPES.has(body.attachment_type) ? body.attachment_type : 'file';
    const fileName = String(body.attachment_name || 'file.bin').replace(/[^a-zA-Z0-9._-]/g, '_').slice(0, 100);
    const cipherB64 = typeof body.cipher_base64 === 'string' ? body.cipher_base64 : '';

    if (!roomId || !metaWire || !cipherB64) {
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
