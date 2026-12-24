/**
 * Quantro Messenger v26.5 — Live Features Module
 * 1. Privacy-Preserving Link Preview Extractor & Cache
 * 2. Live Location Payload Builder & Remaining Time Formatter (15 min / 60 min)
 */

export const LIVE_LOCATION_DURATIONS = Object.freeze([0, 15, 60]);

export function extractFirstHttpsUrl(text) {
  if (typeof text !== 'string' || !text.includes('https://')) return null;
  const match = text.match(/https:\/\/[^\s<>"'`)\]]+/i);
  if (!match) return null;
  const clean = match[0].replace(/[.,!?;:]+$/, '');
  try {
    const u = new URL(clean);
    if (u.protocol !== 'https:' || !u.hostname.includes('.')) return null;
    if (/^[\d.]+$/.test(u.hostname) || u.hostname === 'localhost') return null;
    return u.toString();
  } catch {
    return null;
  }
}

export function buildLiveLocationPayload({ label = '', lat, lng, durationMin = 15, sessionId = null, nowMs = Date.now() }) {
  const la = Number(lat);
  const lo = Number(lng);
  if (!Number.isFinite(la) || !Number.isFinite(lo) || la < -90 || la > 90 || lo < -180 || lo > 180) {
    throw new Error('Geçerli enlem (-90..90) ve boylam (-180..180) girin.');
  }
  const dur = LIVE_LOCATION_DURATIONS.includes(Number(durationMin)) ? Number(durationMin) : 15;
  const cleanLabel = String(label || '').trim().slice(0, 100) || 'Canlı Konum';
  const sid = sessionId || `live_${nowMs.toString(36)}_${Math.random().toString(36).slice(2, 8)}`;
  const expiresAt = new Date(nowMs + dur * 60 * 1000).toISOString();
  return JSON.stringify({
    __qrsa_type: 'live_location',
    sessionId: sid,
    label: cleanLabel,
    lat: Number(la.toFixed(6)),
    lng: Number(lo.toFixed(6)),
    durationMin: dur,
    expiresAt,
    updatedAt: new Date(nowMs).toISOString(),
  });
}

export function formatLiveLocationStatus(expiresAtIso, nowMs = Date.now()) {
  const expMs = Date.parse(String(expiresAtIso || ''));
  if (!Number.isFinite(expMs)) return { active: false, label: 'Konum paylaşımı sona erdi' };
  const diffMs = expMs - nowMs;
  if (diffMs <= 0) return { active: false, label: 'Canlı konum süresi doldu' };
  const minsLeft = Math.max(1, Math.ceil(diffMs / 60_000));
  return { active: true, label: `Canlı · ${minsLeft} dk kaldı` };
}

export function createLinkPreviewClient(apiFetchFn) {
  const cache = new Map();
  const inflight = new Map();
  return async function fetchPreview(url) {
    const clean = extractFirstHttpsUrl(url);
    if (!clean) return null;
    if (cache.has(clean)) return cache.get(clean);
    if (inflight.has(clean)) return inflight.get(clean);
    const p = (async () => {
      try {
        const res = await apiFetchFn('/api/settings', {
          method: 'POST',
          body: { action: 'link_preview', url: clean },
        });
        const preview = res?.preview || null;
        if (preview) cache.set(clean, preview);
        return preview;
      } catch {
        return null;
      } finally {
        inflight.delete(clean);
      }
    })();
    inflight.set(clean, p);
    return p;
  };
}
