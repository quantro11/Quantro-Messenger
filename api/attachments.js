import crypto from 'node:crypto';
import {
  applySecurityHeaders,
  checkRateLimitDistributed,
  isTrustedOrigin,
  parseJsonBody,
  validateSafeText,
  validateUuid,
} from './_security.js';
import { downloadEncryptedBlob, getSupabaseConfig, querySupabaseTable, uploadEncryptedBlob } from './_supabase.js';
import { notifyRoomMembersPush } from './_push-sender.js';
import { ensureFreshDbSession } from './auth.js';

const SAFE_PATH_RE = /^[0-9a-f-]{36}\/[a-zA-Z0-9._-]{4,140}\.qenc$/;
const UPLOAD_ID_RE = /^[a-zA-Z0-9_-]{8,40}$/;
const VALID_TYPES = new Set(['image', 'video', 'audio', 'file']);

export const PLAN_UPLOAD_LIMITS = Object.freeze({
  free: { maxBffBytes: 50 * 1024 * 1024, maxBffChunks: 26, maxPresignBytes: 50 * 1024 * 1024 },
  pro: { maxBffBytes: 250 * 1024 * 1024, maxBffChunks: 130, maxPresignBytes: 2 * 1024 * 1024 * 1024 },
  teams: { maxBffBytes: 250 * 1024 * 1024, maxBffChunks: 130, maxPresignBytes: 2 * 1024 * 1024 * 1024 },
  sovereign: { maxBffBytes: 250 * 1024 * 1024, maxBffChunks: 130, maxPresignBytes: 2 * 1024 * 1024 * 1024 },
});

export function getUploadLimitsForPlan(planTier) {
  const key = String(planTier || 'free').trim().toLowerCase();
  return PLAN_UPLOAD_LIMITS[key] || PLAN_UPLOAD_LIMITS.free;
}

export function createSigV4PresignedPutUrl({
  endpoint,
  bucket,
  objectKey,
  accessKeyId,
  secretAccessKey,
  region = 'auto',
  expiresSec = 900,
  nowDate = new Date(),
}) {
  const baseUrl = new URL(String(endpoint));
  const cleanKey = String(objectKey || '').replace(/^\/+/, '');
  const canonicalUri = `/${encodeURIComponent(bucket)}/${cleanKey.split('/').map(encodeURIComponent).join('/')}`;
  const amzDate = nowDate.toISOString().replace(/[:-]|\.\d{3}/g, '');
  const dateStamp = amzDate.slice(0, 8);
  const credentialScope = `${dateStamp}/${region}/s3/aws4_request`;
  const params = new URLSearchParams([
    ['X-Amz-Algorithm', 'AWS4-HMAC-SHA256'],
    ['X-Amz-Credential', `${accessKeyId}/${credentialScope}`],
    ['X-Amz-Date', amzDate],
    ['X-Amz-Expires', String(Math.max(60, Math.min(3600, expiresSec)))],
    ['X-Amz-SignedHeaders', 'host'],
  ]);
  const canonicalQuery = Array.from(params.entries())
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`)
    .join('&');
  const canonicalRequest = [
    'PUT',
    canonicalUri,
    canonicalQuery,
    `host:${baseUrl.host}\n`,
    'host',
    'UNSIGNED-PAYLOAD',
  ].join('\n');
  const reqHash = crypto.createHash('sha256').update(canonicalRequest, 'utf8').digest('hex');
  const stringToSign = ['AWS4-HMAC-SHA256', amzDate, credentialScope, reqHash].join('\n');
  const hmac = (key, data) => crypto.createHmac('sha256', key).update(data, 'utf8').digest();
  const kDate = hmac(`AWS4${secretAccessKey}`, dateStamp);
  const kRegion = hmac(kDate, region);
  const kService = hmac(kRegion, 's3');
  const kSigning = hmac(kService, 'aws4_request');
  const signature = crypto.createHmac('sha256', kSigning).update(stringToSign, 'utf8').digest('hex');
  return `${baseUrl.origin}${canonicalUri}?${canonicalQuery}&X-Amz-Signature=${signature}`;
}

async function resolveCallerPlan(session) {
  try {
    const rows = await querySupabaseTable('chat_users', {
      query: { id: `eq.${session.uid}`, select: 'subscription_plan', limit: '1' },
    }, session.sbAccess);
    const plan = Array.isArray(rows) ? rows[0]?.subscription_plan : rows?.subscription_plan;
    return String(plan || 'free').toLowerCase();
  } catch {
    return 'free';
  }
}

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

    const callerPlan = await resolveCallerPlan(session);
    const limits = getUploadLimitsForPlan(callerPlan);

    // 0. Presigned Direct-to-R2/S3 Upload for Pro/Teams/Sovereign up to 2 GB E2EE ciphertext
    if (action === 'presign_large_upload') {
      const requestedSize = Number(body.attachment_size) || 0;
      const uploadId = String(body.upload_id || '');
      if (!UPLOAD_ID_RE.test(uploadId) || requestedSize <= 0) {
        return res.status(400).json({ ok: false, error: 'Geçersiz yükleme isteği' });
      }
      if (requestedSize > limits.maxPresignBytes) {
        const mbCap = Math.round(limits.maxPresignBytes / (1024 * 1024));
        return res.status(413).json({
          ok: false,
          code: 'plan_limit_exceeded',
          error: `Mevcut planınızda (${callerPlan.toUpperCase()}) maksimum dosya boyutu ${mbCap} MB'dır. 2 GB için Quantro Pro veya Teams'e geçin.`,
        });
      }
      const endpoint = (process.env.R2_ENDPOINT || '').trim();
      const bucket = (process.env.R2_BUCKET || '').trim();
      const accessKeyId = (process.env.R2_ACCESS_KEY_ID || '').trim();
      const secretAccessKey = (process.env.R2_SECRET_ACCESS_KEY || '').trim();
      if (!endpoint || !bucket || !accessKeyId || !secretAccessKey) {
        return res.status(503).json({
          ok: false,
          code: 'r2_unconfigured',
          error: 'Büyük dosya nesne depolaması (R2/S3) henüz yapılandırılmadı; 50 MB altı parçalı yüklemeyi kullanın.',
        });
      }
      const objectKey = `${roomId}/${uploadId}.qenc`;
      const uploadUrl = createSigV4PresignedPutUrl({
        endpoint,
        bucket,
        objectKey,
        accessKeyId,
        secretAccessKey,
        region: (process.env.R2_REGION || 'auto').trim(),
      });
      return res.status(200).json({ ok: true, upload_url: uploadUrl, storage_path: objectKey, max_bytes: limits.maxPresignBytes });
    }

    // 1. Chunked E2EE Upload (Server-enforced plan cap: 50 MB Free, 250 MB Pro/Teams BFF)
    if (action === 'upload_chunk') {
      const uploadId = String(body.upload_id || '');
      const chunkIndex = Number(body.chunk_index);
      const cipherB64 = typeof body.cipher_base64 === 'string' ? body.cipher_base64 : '';
      if (!UPLOAD_ID_RE.test(uploadId) || !Number.isInteger(chunkIndex) || chunkIndex < 0 || !cipherB64) {
        return res.status(400).json({ ok: false, error: 'Geçersiz şifreli parça verisi' });
      }
      if (chunkIndex > limits.maxBffChunks) {
        return res.status(413).json({
          ok: false,
          code: 'plan_limit_exceeded',
          error: `Plan limitiniz aşıldı (${Math.round(limits.maxBffBytes / (1024 * 1024))} MB). Daha büyük dosyalar için Quantro Pro'ya geçin.`,
        });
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
      const reqSize = Math.max(1, Number(body.attachment_size) || 1);
      if (!metaWire || !SAFE_PATH_RE.test(primaryPath) || !primaryPath.startsWith(`${roomId}/`)) {
        return res.status(400).json({ ok: false, error: 'Geçersiz parça manifesti' });
      }
      if (reqSize > limits.maxPresignBytes) {
        return res.status(413).json({
          ok: false,
          code: 'plan_limit_exceeded',
          error: `Dosya boyutu mevcut plan sınırını (${Math.round(limits.maxPresignBytes / (1024 * 1024))} MB) aşıyor.`,
        });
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
          attachment_size: Math.min(limits.maxPresignBytes, reqSize),
        },
      }, session.sbAccess);
      notifyRoomMembersPush({
        roomId,
        token: session.sbAccess,
        eventType: 'attachment',
        senderName: session.name || 'Quantro',
        attachmentType: attType,
        attachmentName: fileName,
        messageId: saved?.id || null,
      }).catch(() => {});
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

    notifyRoomMembersPush({
      roomId,
      token: session.sbAccess,
      eventType: 'attachment',
      senderName: session.name || 'Quantro',
      attachmentType: attType,
      attachmentName: fileName,
      messageId: saved?.id || null,
    }).catch(() => {});

    return res.status(200).json({ ok: true, message: saved });
  } catch (err) {
    return res.status(500).json({ ok: false, error: err.message });
  }
}
