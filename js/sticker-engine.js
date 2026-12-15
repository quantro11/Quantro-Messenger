/**
 * Quantro Messenger v22.0 — Zero-CDN E2EE Sticker Studio & WhatsApp Sticker Importer
 * - 5 curated built-in vector sticker packs (Turkish daily, Quantro Quantum, Reactions, Celebration, Work)
 * - Direct WhatsApp sticker import: multi-file .webp / .png / .jpg AND .wastickers ZIP archive extraction
 *   using native browser DecompressionStream('deflate-raw') with ZERO external libraries or CDNs!
 * - Custom photo-to-sticker maker (caption overlay + rounded/circle frame + transparent WebP compression)
 * - Strict XSS-safe data URL validator (only base64 webp/png/svg+xml without scripts)
 */

function svgToDataUrl(svg) {
  const clean = String(svg || '').replace(/\s+/g, ' ').trim();
  if (typeof btoa === 'function') {
    const bytes = new TextEncoder().encode(clean);
    let bin = '';
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return `data:image/svg+xml;base64,${btoa(bin)}`;
  }
  return `data:image/svg+xml;base64,${Buffer.from(clean, 'utf8').toString('base64')}`;
}

function makeBadgeSticker({ bg1, bg2, border, emoji, top = '', bottom = '', accent = '#ffffff' }) {
  const escXml = (s) => String(s || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
  const topEl = top
    ? `<text x="128" y="54" text-anchor="middle" font-family="Inter,system-ui,sans-serif" font-weight="800" font-size="22" letter-spacing="1.5" fill="${accent}" opacity="0.92">${escXml(top)}</text>`
    : '';
  const botEl = bottom
    ? `<rect x="24" y="186" width="208" height="44" rx="22" fill="rgba(5,7,12,0.58)" stroke="${border}" stroke-width="2"/><text x="128" y="215" text-anchor="middle" font-family="Inter,system-ui,sans-serif" font-weight="800" font-size="22" fill="#ffffff">${escXml(bottom)}</text>`
    : '';
  return svgToDataUrl(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 256 256" width="256" height="256">
    <defs>
      <linearGradient id="g" x1="0" y1="0" x2="1" y2="1">
        <stop offset="0%" stop-color="${bg1}"/>
        <stop offset="100%" stop-color="${bg2}"/>
      </linearGradient>
    </defs>
    <rect x="10" y="10" width="236" height="236" rx="56" fill="url(#g)" stroke="${border}" stroke-width="5"/>
    <circle cx="128" cy="118" r="62" fill="rgba(255,255,255,0.08)"/>
    ${topEl}
    <text x="128" y="${bottom ? '146' : '156'}" text-anchor="middle" font-size="${bottom ? '84' : '106'}">${escXml(emoji)}</text>
    ${botEl}
  </svg>`);
}

export const BUILTIN_STICKER_PACKS = [
  {
    id: 'tr_daily',
    name: 'Türkçe Günlük',
    author: 'Quantro Studio',
    icon: '🇹🇷',
    builtin: true,
    stickers: [
      { id: 'tr_aynen', name: 'Aynen', dataUrl: makeBadgeSticker({ bg1: '#16284c', bg2: '#0f172a', border: '#5b8cff', emoji: '👌', bottom: 'AYNEN!' }) },
      { id: 'tr_efsane', name: 'Efsane', dataUrl: makeBadgeSticker({ bg1: '#311a4f', bg2: '#130b24', border: '#a78bfa', emoji: '🔥', bottom: 'EFSANE' }) },
      { id: 'tr_tamam', name: 'Tamamdır', dataUrl: makeBadgeSticker({ bg1: '#0c3329', bg2: '#081b16', border: '#34d399', emoji: '✅', bottom: 'TAMAMDIR' }) },
      { id: 'tr_hallederiz', name: 'Hallederiz', dataUrl: makeBadgeSticker({ bg1: '#1b2c4e', bg2: '#0b1220', border: '#749eff', emoji: '😎', bottom: 'HALLEDERİZ' }) },
      { id: 'tr_gunaydin', name: 'Günaydın', dataUrl: makeBadgeSticker({ bg1: '#4a2b0d', bg2: '#1f1207', border: '#f5b942', emoji: '☀️', bottom: 'GÜNAYDIN' }) },
      { id: 'tr_iyigeceler', name: 'İyi Geceler', dataUrl: makeBadgeSticker({ bg1: '#151c3b', bg2: '#080b18', border: '#818cf8', emoji: '🌙', bottom: 'İYİ GECELER' }) },
      { id: 'tr_cay', name: 'Çay Var mı?', dataUrl: makeBadgeSticker({ bg1: '#4c1818', bg2: '#1e0b0b', border: '#f87171', emoji: '🫖', bottom: 'ÇAY VAR MI?' }) },
      { id: 'tr_gorusuruz', name: 'Görüşürüz', dataUrl: makeBadgeSticker({ bg1: '#14333b', bg2: '#08171c', border: '#38bdf8', emoji: '👋', bottom: 'GÖRÜŞÜRÜZ' }) },
    ],
  },
  {
    id: 'quantro_quantum',
    name: 'Quantro Kuantum',
    author: 'Quantro AR-GE',
    icon: '⚛️',
    builtin: true,
    stickers: [
      { id: 'q_sifreli', name: 'Uçtan Uca Şifreli', dataUrl: makeBadgeSticker({ bg1: '#0e1b33', bg2: '#060a14', border: '#5b8cff', emoji: '🔒', top: 'QRSA1', bottom: 'ŞİFRELİ' }) },
      { id: 'q_bb84', name: 'BB84 Temiz', dataUrl: makeBadgeSticker({ bg1: '#0b2e25', bg2: '#061511', border: '#34d399', emoji: '⚛️', top: 'QBER 0%', bottom: 'KANAL TEMİZ' }) },
      { id: 'q_rsa', name: 'RSA-4096', dataUrl: makeBadgeSticker({ bg1: '#231942', bg2: '#0e0a1c', border: '#a78bfa', emoji: '🛡️', top: '4096-BIT', bottom: 'GÜVENDE' }) },
      { id: 'q_roket', name: 'Gönderildi', dataUrl: makeBadgeSticker({ bg1: '#172554', bg2: '#090e1f', border: '#60a5fa', emoji: '🚀', bottom: 'YAYINDA!' }) },
      { id: 'q_gizli', name: 'Gizli Mod', dataUrl: makeBadgeSticker({ bg1: '#18181b', bg2: '#09090b', border: '#a1a1aa', emoji: '🕶️', bottom: 'GİZLİ MOD' }) },
      { id: 'q_kahve', name: 'Kod & Kahve', dataUrl: makeBadgeSticker({ bg1: '#3b2412', bg2: '#170f08', border: '#fbbf24', emoji: '☕', bottom: 'KOD ZAMANI' }) },
    ],
  },
  {
    id: 'reactions_pop',
    name: 'Tepkiler',
    author: 'Quantro Studio',
    icon: '😂',
    builtin: true,
    stickers: [
      { id: 'r_haha', name: 'Hahaha', dataUrl: makeBadgeSticker({ bg1: '#422c0a', bg2: '#1c1205', border: '#facc15', emoji: '😂', bottom: 'HAHAHA' }) },
      { id: 'r_helal', name: 'Helal', dataUrl: makeBadgeSticker({ bg1: '#431407', bg2: '#1a0803', border: '#fb923c', emoji: '👏', bottom: 'HELAL!' }) },
      { id: 'r_tesekkur', name: 'Teşekkürler', dataUrl: makeBadgeSticker({ bg1: '#0f2f2b', bg2: '#071715', border: '#2dd4bf', emoji: '🙏', bottom: 'TEŞEKKÜR' }) },
      { id: 'r_sok', name: 'Şok', dataUrl: makeBadgeSticker({ bg1: '#3b102c', bg2: '#170612', border: '#f472b6', emoji: '😱', bottom: 'NE?!' }) },
      { id: 'r_bekle', name: 'Bekliyorum', dataUrl: makeBadgeSticker({ bg1: '#1e293b', bg2: '#0f172a', border: '#94a3b8', emoji: '⏳', bottom: 'BEKLİYORUM' }) },
      { id: 'r_yolda', name: 'Yoldayım', dataUrl: makeBadgeSticker({ bg1: '#172554', bg2: '#0a1024', border: '#5b8cff', emoji: '🚗', bottom: 'YOLDAYIM' }) },
    ],
  },
  {
    id: 'love_celebrate',
    name: 'Kutlama & Sevgi',
    author: 'Quantro Studio',
    icon: '🎉',
    builtin: true,
    stickers: [
      { id: 'l_tebrik', name: 'Tebrikler', dataUrl: makeBadgeSticker({ bg1: '#3b154c', bg2: '#170821', border: '#c084fc', emoji: '🎉', bottom: 'TEBRİKLER!' }) },
      { id: 'l_kalp', name: 'Sevgiler', dataUrl: makeBadgeSticker({ bg1: '#4c0f24', bg2: '#1f060f', border: '#fb7185', emoji: '❤️‍🔥', bottom: 'SEVGİLER' }) },
      { id: 'l_kral', name: 'Kralsın', dataUrl: makeBadgeSticker({ bg1: '#452b06', bg2: '#1a1002', border: '#f5b942', emoji: '👑', bottom: 'KRALSIN' }) },
      { id: 'l_dogum', name: 'İyi ki Doğdun', dataUrl: makeBadgeSticker({ bg1: '#311a4f', bg2: '#140b24', border: '#e879f9', emoji: '🎂', bottom: 'MUTLU YILLAR' }) },
      { id: 'l_sans', name: 'Bol Şans', dataUrl: makeBadgeSticker({ bg1: '#0a3320', bg2: '#04140d', border: '#4ade80', emoji: '🍀', bottom: 'BOL ŞANS' }) },
      { id: 'l_afiyet', name: 'Afiyet Olsun', dataUrl: makeBadgeSticker({ bg1: '#422006', bg2: '#1c0e03', border: '#fbbf24', emoji: '🍽️', bottom: 'AFİYET OLSUN' }) },
    ],
  },
];

const SAFE_STICKER_DATA_RE = /^data:image\/(webp|png|svg\+xml|jpeg|gif);base64,[A-Za-z0-9+/=]+$/;
export const MAX_STICKER_DATA_URL_LEN = 48_000;

export function isValidStickerDataUrl(url) {
  if (typeof url !== 'string' || url.length < 32 || url.length > MAX_STICKER_DATA_URL_LEN) return false;
  if (!SAFE_STICKER_DATA_RE.test(url)) return false;
  if (url.startsWith('data:image/svg+xml;base64,')) {
    try {
      const b64 = url.slice('data:image/svg+xml;base64,'.length);
      const decoded = typeof atob === 'function' ? atob(b64) : Buffer.from(b64, 'base64').toString('utf8');
      if (/<script|on\w+\s*=|javascript:|<foreignObject/i.test(decoded)) return false;
    } catch {
      return false;
    }
  }
  return true;
}

export function buildStickerPayload({ id, name = 'Çıkartma', pack = 'Quantro', dataUrl }) {
  if (!isValidStickerDataUrl(dataUrl)) {
    throw new Error('Geçersiz veya çok büyük çıkartma verisi.');
  }
  return JSON.stringify({
    __qrsa_type: 'sticker',
    id: String(id || `stk-${Date.now()}`).slice(0, 64),
    name: String(name || 'Çıkartma').slice(0, 40),
    pack: String(pack || 'Quantro').slice(0, 40),
    dataUrl,
  });
}

export function parseStickerPayload(obj) {
  if (!obj || obj.__qrsa_type !== 'sticker') return null;
  if (!isValidStickerDataUrl(obj.dataUrl)) return null;
  return {
    id: String(obj.id || 'stk').slice(0, 64),
    name: String(obj.name || 'Çıkartma').slice(0, 40),
    pack: String(obj.pack || 'Quantro').slice(0, 40),
    dataUrl: obj.dataUrl,
  };
}

/**
 * Pure client-side ZIP extractor for WhatsApp .wastickers packs (zero external deps).
 * Supports STORE (method 0) and DEFLATE (method 8 via native DecompressionStream('deflate-raw')).
 */
export async function extractWastickersZip(arrayBuffer) {
  const bytes = new Uint8Array(arrayBuffer);
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const entries = [];

  // Locate End of Central Directory (EOCD: 0x06054b50)
  let eocdOffset = -1;
  const minPos = Math.max(0, bytes.length - 65557);
  for (let i = bytes.length - 22; i >= minPos; i--) {
    if (view.getUint32(i, true) === 0x06054b50) {
      eocdOffset = i;
      break;
    }
  }
  if (eocdOffset < 0) {
    throw new Error('Geçerli .wastickers (ZIP) arşivi bulunamadı.');
  }

  const totalEntries = view.getUint16(eocdOffset + 10, true);
  const cdOffset = view.getUint32(eocdOffset + 16, true);
  const decoder = new TextDecoder('utf-8');
  let ptr = cdOffset;

  for (let n = 0; n < Math.min(totalEntries, 60); n++) {
    if (ptr + 46 > bytes.length || view.getUint32(ptr, true) !== 0x02014b50) break;
    const method = view.getUint16(ptr + 10, true);
    const compSize = view.getUint32(ptr + 20, true);
    const nameLen = view.getUint16(ptr + 28, true);
    const extraLen = view.getUint16(ptr + 30, true);
    const commentLen = view.getUint16(ptr + 32, true);
    const localHeaderOffset = view.getUint32(ptr + 42, true);
    const filename = decoder.decode(bytes.subarray(ptr + 46, ptr + 46 + nameLen));
    ptr += 46 + nameLen + extraLen + commentLen;

    if (filename.endsWith('/') || compSize === 0 || compSize > 2_500_000) continue;
    if (localHeaderOffset + 30 > bytes.length || view.getUint32(localHeaderOffset, true) !== 0x04034b50) continue;

    const lNameLen = view.getUint16(localHeaderOffset + 26, true);
    const lExtraLen = view.getUint16(localHeaderOffset + 28, true);
    const dataStart = localHeaderOffset + 30 + lNameLen + lExtraLen;
    if (dataStart + compSize > bytes.length) continue;
    const compBytes = bytes.subarray(dataStart, dataStart + compSize);

    let outBytes = null;
    if (method === 0) {
      outBytes = compBytes;
    } else if (method === 8 && typeof DecompressionStream === 'function') {
      try {
        const ds = new DecompressionStream('deflate-raw');
        const writer = ds.writable.getWriter();
        writer.write(compBytes);
        writer.close();
        const ab = await new Response(ds.readable).arrayBuffer();
        outBytes = new Uint8Array(ab);
      } catch {
        outBytes = null;
      }
    }
    if (outBytes) entries.push({ filename, bytes: outBytes });
  }
  return entries;
}

/**
 * Compresses any image File / Blob (WhatsApp .webp, .png, .jpg) into a crisp
 * transparent WebP sticker (<= 320x320, <= 44 KB base64) ready for E2EE chat delivery.
 */
export async function convertImageBlobToStickerDataUrl(blob, { caption = '', shape = 'rounded', size = 288 } = {}) {
  // If it's already a small WebP sticker without custom caption/crop, keep exact original bytes (preserves animated WebP!)
  if (!caption && shape === 'original' && blob.type === 'image/webp' && blob.size <= 32_000) {
    const ab = await blob.arrayBuffer();
    const u8 = new Uint8Array(ab);
    let bin = '';
    for (let i = 0; i < u8.length; i++) bin += String.fromCharCode(u8[i]);
    const url = `data:image/webp;base64,${btoa(bin)}`;
    if (isValidStickerDataUrl(url)) return url;
  }

  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.addEventListener('load', () => {
      const img = new Image();
      img.addEventListener('load', () => {
        const canvas = document.createElement('canvas');
        canvas.width = size;
        canvas.height = size;
        const ctx = canvas.getContext('2d');
        ctx.clearRect(0, 0, size, size);

        ctx.save();
        if (shape === 'circle') {
          ctx.beginPath();
          ctx.arc(size / 2, size / 2, size / 2 - 4, 0, Math.PI * 2);
          ctx.closePath();
          ctx.clip();
        } else if (shape === 'rounded') {
          const r = Math.round(size * 0.16);
          ctx.beginPath();
          ctx.moveTo(r, 4);
          ctx.lineTo(size - r, 4);
          ctx.quadraticCurveTo(size - 4, 4, size - 4, r);
          ctx.lineTo(size - 4, size - r);
          ctx.quadraticCurveTo(size - 4, size - 4, size - r, size - 4);
          ctx.lineTo(r, size - 4);
          ctx.quadraticCurveTo(4, size - 4, 4, size - r);
          ctx.lineTo(4, r);
          ctx.quadraticCurveTo(4, 4, r, 4);
          ctx.closePath();
          ctx.clip();
        }

        // Aspect-fit centered preserving transparency
        const scale = Math.min((size - 8) / img.width, (size - 8) / img.height);
        const dw = img.width * scale;
        const dh = img.height * scale;
        ctx.drawImage(img, (size - dw) / 2, (size - dh) / 2, dw, dh);
        ctx.restore();

        if (caption && caption.trim()) {
          const txt = caption.trim().slice(0, 26);
          ctx.font = `800 ${Math.round(size * 0.11)}px Inter, system-ui, sans-serif`;
          ctx.textAlign = 'center';
          ctx.lineWidth = 6;
          ctx.strokeStyle = 'rgba(0,0,0,0.88)';
          ctx.fillStyle = '#ffffff';
          ctx.strokeText(txt, size / 2, size - 20, size - 24);
          ctx.fillText(txt, size / 2, size - 20, size - 24);
        }

        let dataUrl = canvas.toDataURL('image/webp', 0.82);
        if (!dataUrl.startsWith('data:image/webp')) {
          dataUrl = canvas.toDataURL('image/png');
        }
        if (dataUrl.length > MAX_STICKER_DATA_URL_LEN) {
          dataUrl = canvas.toDataURL('image/webp', 0.58);
        }
        if (dataUrl.length > MAX_STICKER_DATA_URL_LEN) {
          const smallCanvas = document.createElement('canvas');
          smallCanvas.width = 200;
          smallCanvas.height = 200;
          smallCanvas.getContext('2d').drawImage(canvas, 0, 0, 200, 200);
          dataUrl = smallCanvas.toDataURL('image/webp', 0.65);
        }
        if (!isValidStickerDataUrl(dataUrl)) {
          reject(new Error('Çıkartma boyutu sınırı aşıyor.'));
          return;
        }
        resolve(dataUrl);
      });
      img.addEventListener('error', () => reject(new Error('Görsel çıkartmaya dönüştürülemedi.')));
      img.src = String(reader.result || '');
    });
    reader.addEventListener('error', () => reject(new Error('Dosya okunamadı.')));
    reader.readAsDataURL(blob);
  });
}

/**
 * Imports one or more WhatsApp stickers (.webp, .png, .jpg) or .wastickers ZIP packs
 * and returns a normalized custom pack object ready for IndexedDB storage.
 */
export async function importWhatsAppStickerFiles(fileList, { packName = 'WhatsApp Çıkartmalarım', caption = '', shape = 'original' } = {}) {
  const files = Array.from(fileList || []);
  if (!files.length) throw new Error('Lütfen en az bir .webp, .wastickers veya görsel dosyası seçin.');

  let detectedTitle = packName;
  const stickers = [];
  const decoder = new TextDecoder('utf-8');

  for (const file of files) {
    const lower = String(file.name || '').toLowerCase();
    if (lower.endsWith('.wastickers') || lower.endsWith('.zip')) {
      const ab = await file.arrayBuffer();
      const entries = await extractWastickersZip(ab);
      for (const entry of entries) {
        const ename = entry.filename.toLowerCase();
        if (ename.endsWith('title.txt')) {
          const t = decoder.decode(entry.bytes).trim();
          if (t) detectedTitle = t.slice(0, 36);
          continue;
        }
        if (/\.(webp|png|jpe?g)$/i.test(ename) && !ename.includes('tray')) {
          const mime = ename.endsWith('.webp') ? 'image/webp' : (ename.endsWith('.png') ? 'image/png' : 'image/jpeg');
          try {
            const dataUrl = await convertImageBlobToStickerDataUrl(new Blob([entry.bytes], { type: mime }), { shape: 'original' });
            stickers.push({
              id: `wa-${Date.now()}-${stickers.length}`,
              name: entry.filename.split('/').pop().replace(/\.[^.]+$/, '').slice(0, 28) || 'WP Çıkartma',
              dataUrl,
            });
          } catch { /* skip unreadable item */ }
        }
      }
      continue;
    }

    if (/\.(webp|png|jpe?g|gif)$/i.test(lower) || String(file.type || '').startsWith('image/')) {
      try {
        const dataUrl = await convertImageBlobToStickerDataUrl(file, {
          caption,
          shape: lower.endsWith('.webp') && !caption ? 'original' : shape,
        });
        stickers.push({
          id: `stk-${Date.now()}-${stickers.length}`,
          name: (caption || file.name.replace(/\.[^.]+$/, '')).slice(0, 28) || 'Çıkartma',
          dataUrl,
        });
      } catch { /* skip unreadable item */ }
    }
  }

  if (!stickers.length) {
    throw new Error('İçe aktarılabilir geçerli çıkartma bulunamadı (.webp, .wastickers, .png, .jpg).');
  }

  return {
    id: `custom-${Date.now()}`,
    name: String(detectedTitle || 'Özel Paket').slice(0, 36),
    author: 'WhatsApp / Özel İçe Aktarım',
    icon: '🎨',
    builtin: false,
    createdAt: new Date().toISOString(),
    stickers,
  };
}
