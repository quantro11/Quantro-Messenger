/**
 * Quantro Story Studio (v27.2.0)
 * Pure ES module for rich 24h Anlar / Durumlar:
 * - Photo status with client-side canvas compression & caption
 * - Voice status (up to 30s) with safe audio data URL validation
 * - Rich text status with 8 Quantro editorial palettes & 3 font families
 * - Strict XSS/payload validation on both encode and decode
 */

export const STORY_PAYLOAD_PREFIX = 'QST1:';
export const STORY_MAX_RAW_LENGTH = 145_000;
export const STORY_MAX_MEDIA_LENGTH = 135_000;
export const STORY_MAX_VOICE_SECONDS = 30;

export const STORY_PALETTES = [
  { hex: '#0f131d', label: 'Obsidian' },
  { hex: '#1e1b4b', label: 'Gece İndigo' },
  { hex: '#0d2b24', label: 'Derin Çam' },
  { hex: '#3b121c', label: 'Bordo Kadife' },
  { hex: '#3a2010', label: 'Sıcak Toprak' },
  { hex: '#1f2937', label: 'Koyu Grafit' },
  { hex: '#2e1065', label: 'Mor Gece' },
  { hex: '#f1f5f9', label: 'Alabaster' },
];

const VALID_FONTS = new Set(['sans', 'serif', 'mono']);
const SAFE_PHOTO_DATA_URL_RE = /^data:image\/(jpeg|png|webp);base64,[A-Za-z0-9+/=]+$/i;
const SAFE_VOICE_DATA_URL_RE = /^data:audio\/(webm|ogg|mp4|mpeg|wav)(;codecs=[a-z0-9.,_-]+)?;base64,[A-Za-z0-9+/=]+$/i;

export function validateStoryMediaUrl(kind, url) {
  const raw = String(url || '').trim();
  if (!raw || raw.length > STORY_MAX_MEDIA_LENGTH) return null;
  if (kind === 'photo') {
    return SAFE_PHOTO_DATA_URL_RE.test(raw) ? raw : null;
  }
  if (kind === 'voice') {
    return SAFE_VOICE_DATA_URL_RE.test(raw) ? raw : null;
  }
  return null;
}

export function encodeStoryPayload({
  kind = 'text',
  text = '',
  caption = '',
  font = 'sans',
  mediaDataUrl = null,
  durationSec = 0,
} = {}) {
  const safeFont = VALID_FONTS.has(font) ? font : 'sans';

  if (kind === 'photo') {
    const safeUrl = validateStoryMediaUrl('photo', mediaDataUrl);
    if (!safeUrl) {
      throw new Error('Geçersiz veya çok büyük fotoğraf formatı (JPEG/PNG/WebP, maks. 100KB).');
    }
    const cleanCaption = String(caption || '').trim().slice(0, 240);
    const out = STORY_PAYLOAD_PREFIX + JSON.stringify({
      k: 'photo',
      c: cleanCaption,
      m: safeUrl,
    });
    if (out.length > STORY_MAX_RAW_LENGTH) {
      throw new Error('Fotoğraf durumu boyut sınırını aşıyor.');
    }
    return out;
  }

  if (kind === 'voice') {
    const safeUrl = validateStoryMediaUrl('voice', mediaDataUrl);
    if (!safeUrl) {
      throw new Error('Geçersiz veya çok büyük ses kaydı (maks. 30 sn).');
    }
    const dur = Math.max(1, Math.min(STORY_MAX_VOICE_SECONDS, Math.round(Number(durationSec) || 1)));
    const cleanCaption = String(caption || '').trim().slice(0, 160);
    const out = STORY_PAYLOAD_PREFIX + JSON.stringify({
      k: 'voice',
      c: cleanCaption,
      m: safeUrl,
      d: dur,
    });
    if (out.length > STORY_MAX_RAW_LENGTH) {
      throw new Error('Sesli durum boyut sınırını aşıyor.');
    }
    return out;
  }

  // Default: text story
  const cleanText = String(text || '').trim().slice(0, 500);
  if (!cleanText) {
    throw new Error('Durum metni boş olamaz.');
  }
  if (safeFont === 'sans') {
    return cleanText;
  }
  return STORY_PAYLOAD_PREFIX + JSON.stringify({
    k: 'text',
    t: cleanText,
    f: safeFont,
  });
}

export function decodeStoryPayload(raw) {
  const str = String(raw || '');
  if (str.startsWith(STORY_PAYLOAD_PREFIX)) {
    try {
      const obj = JSON.parse(str.slice(STORY_PAYLOAD_PREFIX.length));
      if (obj && typeof obj === 'object') {
        const kind = obj.k === 'photo' || obj.k === 'voice' ? obj.k : 'text';
        const font = VALID_FONTS.has(obj.f) ? obj.f : 'sans';
        if (kind === 'photo') {
          const safeMedia = validateStoryMediaUrl('photo', obj.m);
          return {
            kind: safeMedia ? 'photo' : 'text',
            text: safeMedia ? '' : (String(obj.c || '').trim() || 'Fotoğraf durumu'),
            caption: String(obj.c || '').trim().slice(0, 240),
            font: 'sans',
            mediaDataUrl: safeMedia,
            durationSec: 0,
          };
        }
        if (kind === 'voice') {
          const safeMedia = validateStoryMediaUrl('voice', obj.m);
          return {
            kind: safeMedia ? 'voice' : 'text',
            text: safeMedia ? '' : (String(obj.c || '').trim() || 'Sesli durum'),
            caption: String(obj.c || '').trim().slice(0, 160),
            font: 'sans',
            mediaDataUrl: safeMedia,
            durationSec: Math.max(0, Math.min(STORY_MAX_VOICE_SECONDS, Math.round(Number(obj.d) || 0))),
          };
        }
        return {
          kind: 'text',
          text: String(obj.t || '').trim().slice(0, 500),
          caption: '',
          font,
          mediaDataUrl: null,
          durationSec: 0,
        };
      }
    } catch {
      // Fall through to plain text fallback
    }
  }
  return {
    kind: 'text',
    text: str,
    caption: '',
    font: 'sans',
    mediaDataUrl: null,
    durationSec: 0,
  };
}

export function formatVoiceDuration(sec) {
  const s = Math.max(0, Math.round(Number(sec) || 0));
  const m = Math.floor(s / 60);
  const rem = s % 60;
  return `${m}:${String(rem).padStart(2, '0')}`;
}

export function summarizeStoryPayload(decodedOrRaw) {
  const d = typeof decodedOrRaw === 'string' ? decodeStoryPayload(decodedOrRaw) : (decodedOrRaw || {});
  if (d.kind === 'photo') {
    return d.caption ? `📷 ${d.caption}` : '📷 Fotoğraf durumu';
  }
  if (d.kind === 'voice') {
    const dur = d.durationSec ? ` (${formatVoiceDuration(d.durationSec)})` : '';
    return d.caption ? `🎙️ ${d.caption}${dur}` : `🎙️ Sesli durum${dur}`;
  }
  return String(d.text || '').trim().slice(0, 140) || 'Durum';
}

export function isStoryOwnerMuted(ownerKey, mutedList = []) {
  if (!ownerKey || !Array.isArray(mutedList)) return false;
  return mutedList.includes(String(ownerKey));
}

export async function compressStatusPhoto(file, maxDim = 900) {
  if (!file || typeof document === 'undefined') {
    throw new Error('Fotoğraf işlenemedi.');
  }
  const dataUrl = await new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result || ''));
    reader.onerror = () => reject(new Error('Dosya okunamadı.'));
    reader.readAsDataURL(file);
  });
  const img = await new Promise((resolve, reject) => {
    const el = new Image();
    el.onload = () => resolve(el);
    el.onerror = () => reject(new Error('Geçersiz görsel dosyası.'));
    el.src = dataUrl;
  });

  let width = img.naturalWidth || img.width || 1;
  let height = img.naturalHeight || img.height || 1;
  const scale = Math.min(1, maxDim / Math.max(width, height));
  width = Math.max(1, Math.round(width * scale));
  height = Math.max(1, Math.round(height * scale));

  const canvas = document.createElement('canvas');
  canvas.width = width;
  canvas.height = height;
  const ctx = canvas.getContext('2d');
  ctx.drawImage(img, 0, 0, width, height);

  for (const quality of [0.72, 0.58, 0.45, 0.34]) {
    const out = canvas.toDataURL('image/jpeg', quality);
    if (out.length <= STORY_MAX_MEDIA_LENGTH) return out;
  }
  // Final smaller fallback for ultra-detailed photos
  canvas.width = Math.max(1, Math.round(width * 0.7));
  canvas.height = Math.max(1, Math.round(height * 0.7));
  canvas.getContext('2d').drawImage(img, 0, 0, canvas.width, canvas.height);
  const finalOut = canvas.toDataURL('image/jpeg', 0.45);
  if (finalOut.length > STORY_MAX_MEDIA_LENGTH) {
    throw new Error('Fotoğraf sıkıştırılsa bile çok büyük. Daha küçük bir görsel seçin.');
  }
  return finalOut;
}
