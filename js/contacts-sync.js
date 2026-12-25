/**
 * Quantro Contacts Auto-Sync & Multi-Platform Importer (v27.5)
 * Supports:
 * - Android native bridge (QuantroAndroid.requestDeviceContacts)
 * - Web Contact Picker API (navigator.contacts.select)
 * - Universal vCard (.vcf) import (iPhone iCloud, Android, Google Contacts)
 * - Google Contacts CSV (.csv) import
 */

import { normalizeTrPhone } from './format-utils.js';

export const MAX_BULK_SYNC_CONTACTS = 500;

export function decodeVcardQuotedPrintable(val) {
  const raw = String(val || '');
  if (!/=[0-9A-F]{2}/i.test(raw)) return raw;
  try {
    const cleaned = raw.replace(/=\r?\n/g, '');
    const bytes = [];
    for (let i = 0; i < cleaned.length; i++) {
      if (cleaned[i] === '=' && /^[0-9A-F]{2}$/i.test(cleaned.slice(i + 1, i + 3))) {
        bytes.push(parseInt(cleaned.slice(i + 1, i + 3), 16));
        i += 2;
      } else {
        bytes.push(cleaned.charCodeAt(i));
      }
    }
    return new TextDecoder('utf-8').decode(new Uint8Array(bytes));
  } catch {
    return raw;
  }
}

export function parseVcardContacts(vcfText) {
  const text = String(vcfText || '');
  const blocks = text.split(/BEGIN:VCARD/i).slice(1);
  const results = [];

  for (const block of blocks) {
    // Unfold folded vCard lines (RFC 6350)
    const unfolded = block.replace(/\r?\n[ \t]/g, '');
    const lines = unfolded.split(/\r?\n/);
    let name = '';
    let email = '';
    const phones = [];

    for (const line of lines) {
      if (/^FN[;:]/i.test(line)) {
        const idx = line.indexOf(':');
        if (idx > 0) {
          const val = line.slice(idx + 1).trim();
          name = /QUOTED-PRINTABLE/i.test(line.slice(0, idx)) ? decodeVcardQuotedPrintable(val) : val;
        }
      } else if (!name && /^N[;:]/i.test(line)) {
        const idx = line.indexOf(':');
        if (idx > 0) {
          const parts = line.slice(idx + 1).split(';').map((s) => s.trim()).filter(Boolean);
          name = parts.reverse().join(' ');
        }
      } else if (/^(item\d+\.)?TEL[;:]/i.test(line)) {
        const idx = line.indexOf(':');
        if (idx > 0) {
          const norm = normalizeTrPhone(line.slice(idx + 1).trim());
          if (norm) phones.push(norm);
        }
      } else if (!email && /^(item\d+\.)?EMAIL[;:]/i.test(line)) {
        const idx = line.indexOf(':');
        if (idx > 0) email = line.slice(idx + 1).trim().toLowerCase();
      }
    }

    for (const phone of phones) {
      results.push({
        name: String(name || phone).trim().slice(0, 48),
        phone,
        email,
      });
    }
  }
  return dedupeContactBatch(results);
}

export function parseGoogleCsvContacts(csvText) {
  const lines = String(csvText || '').split(/\r?\n/).filter((l) => l.trim().length > 0);
  if (lines.length < 2) return [];

  const splitRow = (row) => {
    const out = [];
    let cur = '';
    let inQuotes = false;
    for (let i = 0; i < row.length; i++) {
      const ch = row[i];
      if (ch === '"') {
        if (inQuotes && row[i + 1] === '"') { cur += '"'; i++; }
        else inQuotes = !inQuotes;
      } else if (ch === ',' && !inQuotes) {
        out.push(cur.trim());
        cur = '';
      } else {
        cur += ch;
      }
    }
    out.push(cur.trim());
    return out;
  };

  const headers = splitRow(lines[0]).map((h) => h.toLowerCase());
  const nameIdx = headers.findIndex((h) => h === 'name' || h === 'first name' || h === 'ad');
  const lastIdx = headers.findIndex((h) => h === 'last name' || h === 'soyad');
  const phoneIdxs = headers
    .map((h, i) => ((h.includes('phone') || h.includes('telefon')) && !h.includes('type') ? i : -1))
    .filter((i) => i >= 0);
  const emailIdx = headers.findIndex((h) => (h.includes('e-mail') || h.includes('email')) && !h.includes('type'));

  const results = [];
  for (let r = 1; r < lines.length; r++) {
    const cols = splitRow(lines[r]);
    const fullName = [nameIdx >= 0 ? cols[nameIdx] : '', lastIdx >= 0 ? cols[lastIdx] : '']
      .map((s) => String(s || '').trim())
      .filter(Boolean)
      .join(' ');
    const email = emailIdx >= 0 ? String(cols[emailIdx] || '').trim().toLowerCase() : '';
    const candidateCells = phoneIdxs.length ? phoneIdxs.map((i) => cols[i]) : cols;
    for (const cell of candidateCells) {
      const parts = String(cell || '').split(/:::/);
      for (const p of parts) {
        const norm = normalizeTrPhone(p);
        if (norm) {
          results.push({
            name: String(fullName || norm).trim().slice(0, 48),
            phone: norm,
            email,
          });
        }
      }
    }
  }
  return dedupeContactBatch(results);
}

export function dedupeContactBatch(list = []) {
  const map = new Map();
  for (const item of list) {
    const phone = normalizeTrPhone(item?.phone);
    if (!phone || map.has(phone)) continue;
    map.set(phone, {
      name: String(item?.name || phone).replace(/[\u0000-\u001F\u007F]/g, '').trim().slice(0, 48) || phone,
      phone,
      email: String(item?.email || '').trim().toLowerCase().slice(0, 120),
    });
    if (map.size >= MAX_BULK_SYNC_CONTACTS) break;
  }
  return Array.from(map.values());
}
