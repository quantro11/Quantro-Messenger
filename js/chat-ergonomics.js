/**
 * Quantro Messenger v26.3 — Daily Chat Ergonomics Module
 * 1. Shared Media, Docs & Links Extractor (Chat Info 3-Tab Gallery)
 * 2. Group @Mention Autocomplete & Highlighter
 * 3. Voice Message Playback Speed (1x / 1.5x / 2x)
 * 4. Client-Side Image Compression & 90° Rotation (Canvas)
 * 5. Group Invite Link Helper
 */

export const PLAYBACK_RATES = Object.freeze([1, 1.5, 2]);

export function nextPlaybackRate(current = 1) {
  const cur = Number(current) || 1;
  const idx = PLAYBACK_RATES.findIndex((r) => Math.abs(r - cur) < 0.05);
  return PLAYBACK_RATES[(idx + 1) % PLAYBACK_RATES.length];
}

export function formatPlaybackRate(rate = 1) {
  const r = Number(rate) || 1;
  return Number.isInteger(r) ? `${r}x` : `${r.toFixed(1)}x`;
}

export function extractRoomSharedItems(messages = [], decryptedBlobUrls = {}) {
  const media = [];
  const docs = [];
  const links = [];
  const seenUrls = new Set();

  for (const m of (messages || [])) {
    if (!m || m.deleted || m.deleted_for_all) continue;
    const attType = String(m.attachment_type || '').toLowerCase();
    const attUrl = m.attachment_url || '';
    if (attUrl) {
      const item = {
        id: m.id,
        name: m.attachment_name || (attType === 'image' ? 'Fotoğraf' : attType === 'video' ? 'Video' : attType === 'audio' ? 'Sesli mesaj' : 'Belge'),
        type: attType || 'file',
        size: Number(m.attachment_size || 0),
        blobUrl: decryptedBlobUrls[attUrl] || decryptedBlobUrls[m.id] || '',
        sender: m.sender || '',
        createdAt: m.created_at || '',
      };
      if (attType === 'image' || attType === 'video') {
        media.push(item);
      } else {
        docs.push(item);
      }
    }

    const text = typeof m.plaintext === 'string' ? m.plaintext : '';
    if (text && /https?:\/\//i.test(text)) {
      const found = text.match(/https?:\/\/[^\s<>"'`)\]]+/gi) || [];
      for (const rawUrl of found) {
        const cleanUrl = rawUrl.replace(/[.,!?;:]+$/, '');
        if (!/^https?:\/\//i.test(cleanUrl) || seenUrls.has(cleanUrl)) continue;
        seenUrls.add(cleanUrl);
        let host = cleanUrl;
        try { host = new URL(cleanUrl).hostname; } catch { /* keep raw */ }
        links.push({
          id: m.id,
          url: cleanUrl,
          host,
          sender: m.sender || '',
          createdAt: m.created_at || '',
        });
      }
    }
  }

  return {
    media: media.reverse(),
    docs: docs.reverse(),
    links: links.reverse(),
  };
}

export function matchMentionQuery(text, cursorPos, members = []) {
  if (typeof text !== 'string' || !Array.isArray(members) || !members.length) return null;
  const pos = Math.max(0, Math.min(Number(cursorPos ?? text.length), text.length));
  const before = text.slice(0, pos);
  const m = before.match(/(?:^|\s)@([a-zA-Z0-9_ğüşöçıİĞÜŞÖÇ.-]{0,24})$/);
  if (!m) return null;
  const query = m[1].toLocaleLowerCase('tr-TR');
  const start = pos - m[1].length - 1;
  const items = members
    .filter((u) => {
      if (!u) return false;
      if (!query) return true;
      const uname = String(u.username || '').toLocaleLowerCase('tr-TR');
      const dname = String(u.display_name || '').toLocaleLowerCase('tr-TR');
      return uname.includes(query) || dname.includes(query);
    })
    .slice(0, 6);
  if (!items.length) return null;
  return { start, end: pos, query, items };
}

export function insertMentionAtCursor(text, cursorPos, member) {
  const handle = String(member?.username || member?.display_name || 'uye')
    .replace(/\s+/g, '_')
    .replace(/[^a-zA-Z0-9_ğüşöçıİĞÜŞÖÇ.-]/g, '')
    .slice(0, 24) || 'uye';
  const pos = Math.max(0, Math.min(Number(cursorPos ?? text.length), text.length));
  const before = text.slice(0, pos);
  const after = text.slice(pos);
  const m = before.match(/(?:^|\s)(@[a-zA-Z0-9_ğüşöçıİĞÜŞÖÇ.-]{0,24})$/);
  if (!m) {
    const inserted = `${before}@${handle} `;
    return { value: inserted + after, cursor: inserted.length };
  }
  const replaceStart = before.length - m[1].length;
  const inserted = `${before.slice(0, replaceStart)}@${handle} `;
  return { value: inserted + after, cursor: inserted.length };
}

export function highlightMentionsHtml(escapedHtml, myUser = null) {
  if (typeof escapedHtml !== 'string' || !escapedHtml.includes('@')) return escapedHtml;
  const myHandle = String(myUser?.username || '').trim().toLocaleLowerCase('tr-TR');
  // Process only text segments outside HTML tags
  return escapedHtml.replace(/(<[^>]+>)|(^|[\s(>])@([a-zA-Z0-9_ğüşöçıİĞÜŞÖÇ.-]{2,24})\b/g, (full, tag, lead, handle) => {
    if (tag) return tag;
    const isMe = Boolean(myHandle && handle.toLocaleLowerCase('tr-TR') === myHandle);
    const cls = isMe ? 'msg-mention msg-mention-me' : 'msg-mention';
    return `${lead}<span class="${cls}">@${handle}</span>`;
  });
}

export function buildGroupInviteUrl(origin, inviteCode) {
  const cleanOrigin = String(origin || '').replace(/\/+$/, '');
  const code = String(inviteCode || '').replace(/[^a-fA-F0-9]/g, '').slice(0, 48);
  if (!cleanOrigin || !code) return '';
  return `${cleanOrigin}/?join=${encodeURIComponent(code)}`;
}

export async function compressImageFile(file, { maxDim = 1440, quality = 0.8, rotateDeg = 0, hd = false } = {}) {
  const originalBytes = Number(file?.size || 0);
  const isImage = Boolean(file && typeof file.type === 'string' && file.type.startsWith('image/') && !file.type.includes('gif') && !file.type.includes('svg'));
  const normRot = ((Number(rotateDeg) || 0) % 360 + 360) % 360;
  if (!isImage || typeof document === 'undefined' || typeof createImageBitmap !== 'function') {
    return { file, originalBytes, compressedBytes: originalBytes, savedPercent: 0, width: 0, height: 0 };
  }

  const targetMax = hd ? 2560 : maxDim;
  const targetQuality = hd ? 0.92 : quality;

  let bitmap = null;
  try {
    bitmap = await createImageBitmap(file);
    const scale = Math.min(1, targetMax / Math.max(bitmap.width, bitmap.height));
    const drawW = Math.max(1, Math.round(bitmap.width * scale));
    const drawH = Math.max(1, Math.round(bitmap.height * scale));
    const swap = normRot === 90 || normRot === 270;
    const canvas = document.createElement('canvas');
    canvas.width = swap ? drawH : drawW;
    canvas.height = swap ? drawW : drawH;
    const ctx = canvas.getContext('2d');
    if (!ctx) return { file, originalBytes, compressedBytes: originalBytes, savedPercent: 0, width: bitmap.width, height: bitmap.height };

    ctx.translate(canvas.width / 2, canvas.height / 2);
    if (normRot) ctx.rotate((normRot * Math.PI) / 180);
    ctx.drawImage(bitmap, -drawW / 2, -drawH / 2, drawW, drawH);

    const outType = 'image/jpeg';
    const blob = await new Promise((resolve) => canvas.toBlob(resolve, outType, targetQuality));
    if (!blob) return { file, originalBytes, compressedBytes: originalBytes, savedPercent: 0, width: drawW, height: drawH };

    if (normRot === 0 && blob.size >= originalBytes) {
      return { file, originalBytes, compressedBytes: originalBytes, savedPercent: 0, width: drawW, height: drawH };
    }

    const baseName = String(file.name || 'photo').replace(/\.[^.]+$/, '');
    const outFile = new File([blob], `${baseName}.jpg`, { type: outType, lastModified: Date.now() });
    const savedPercent = originalBytes > 0 ? Math.max(0, Math.round(((originalBytes - outFile.size) / originalBytes) * 100)) : 0;
    return { file: outFile, originalBytes, compressedBytes: outFile.size, savedPercent, width: canvas.width, height: canvas.height };
  } catch {
    return { file, originalBytes, compressedBytes: originalBytes, savedPercent: 0, width: 0, height: 0 };
  } finally {
    try { bitmap?.close?.(); } catch { /* noop */ }
  }
}
