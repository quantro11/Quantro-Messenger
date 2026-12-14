/**
 * Quantro Messenger v19.0 — Pure Isomorphic Formatting & Validation Utilities
 * Zero DOM dependencies (works identically in Browser and Node.js).
 */

export function normalizeTrPhone(value) {
  let digits = String(value || '').replace(/[^0-9]/g, '');
  if (digits.startsWith('90') && digits.length === 12) digits = digits.slice(2);
  else if (digits.startsWith('0') && digits.length === 11) digits = digits.slice(1);
  if (digits.length !== 10 || !digits.startsWith('5')) return null;
  return '+90' + digits;
}

export function initialOf(name) {
  return (name || '?').trim().charAt(0).toUpperCase();
}

export function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function avatarToneIndex(label) {
  let h = 0;
  const s = String(label || 'Q');
  for (let i = 0; i < s.length; i++) h = (h * 31 + s.charCodeAt(i)) % 6;
  return Math.abs(h);
}

export function isLightHex(hex) {
  if (!/^#[0-9a-f]{6}$/i.test(hex || '')) return false;
  const n = parseInt(hex.slice(1), 16);
  const r = (n >> 16) & 255;
  const g = (n >> 8) & 255;
  const b = n & 255;
  return (0.299 * r + 0.587 * g + 0.114 * b) > 155;
}
