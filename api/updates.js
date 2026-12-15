import fs from 'node:fs';
import path from 'node:path';
import { checkRateLimitDistributed, getClientIp } from './_security.js';

const ROOT = path.resolve(import.meta.dirname, '..');
const MANIFEST_PATH = path.join(ROOT, 'releases', 'latest.json');

const FALLBACK_MANIFEST = Object.freeze({
  latest_version: '21.0.0',
  version_code: 21000,
  release_date: '2026-12-15',
  channel: 'stable',
  min_supported_version: '10.0.0',
  mandatory: false,
  landing_url: '/tanitim/',
  github_release_url: 'https://github.com/quantro11/Quantro-Messenger/releases',
  apk: {
    filename: 'quantro-messenger-v21.0.0.apk',
    url: '/downloads/quantro-messenger-v21.0.0.apk',
    latest_url: '/downloads/quantro-messenger-latest.apk',
    package_id: 'com.quantro.messenger',
    size_bytes: 54081,
    size_label: '52.8 KB',
    sha256: 'd020f76182d69bd0a09a382924d83dc0410f6a01c31bbc7c3320617f6e005831',
    min_android: 'Android 8.0+ (API 26)',
    target_android: 'Android 14 (API 34)',
    signed_schemes: ['APK Signature v2', 'APK Signature v3'],
  },
  web: {
    version: '21.0.0',
    sw_cache: 'quantro-messenger-v21.0.0',
  },
  releases: [],
});

export function compareSemver(a, b) {
  const parse = (v) => String(v || '0.0.0')
    .trim()
    .replace(/^v/i, '')
    .split('-')[0]
    .split('.')
    .slice(0, 3)
    .map((n) => {
      const parsed = Number.parseInt(n, 10);
      return Number.isFinite(parsed) && parsed >= 0 ? parsed : 0;
    });
  const pa = parse(a);
  const pb = parse(b);
  for (let i = 0; i < 3; i++) {
    const da = pa[i] || 0;
    const db = pb[i] || 0;
    if (da > db) return 1;
    if (da < db) return -1;
  }
  return 0;
}

export function loadLocalReleaseManifest() {
  try {
    if (fs.existsSync(MANIFEST_PATH)) {
      const raw = JSON.parse(fs.readFileSync(MANIFEST_PATH, 'utf8'));
      if (raw && typeof raw === 'object' && typeof raw.latest_version === 'string') {
        return raw;
      }
    }
  } catch { /* fallback to bundled manifest */ }
  return JSON.parse(JSON.stringify(FALLBACK_MANIFEST));
}

function normalizeChannel(raw) {
  const c = String(raw || 'stable').trim().toLowerCase();
  return c === 'beta' ? 'beta' : 'stable';
}

function sanitizeVersionQuery(raw) {
  const s = String(raw || '').trim().replace(/^v/i, '');
  if (!/^\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(s)) return null;
  return s;
}

export default async function handler(req, res) {
  if (req.method !== 'GET') {
    res.setHeader('Allow', 'GET');
    return res.status(405).json({ ok: false, error: 'Method Not Allowed' });
  }

  const ip = getClientIp(req);
  const allowed = await checkRateLimitDistributed(`updates:${ip}`, 60, 60_000);
  if (!allowed) {
    return res.status(429).json({ ok: false, error: 'Too many update checks. Please retry shortly.' });
  }

  const channel = normalizeChannel(req.query?.channel);
  const currentVersion = sanitizeVersionQuery(req.query?.current);
  const manifest = loadLocalReleaseManifest();

  const updateAvailable = currentVersion
    ? compareSemver(manifest.latest_version, currentVersion) > 0
    : false;
  const mandatoryUpgrade = currentVersion && manifest.min_supported_version
    ? compareSemver(manifest.min_supported_version, currentVersion) > 0
    : Boolean(manifest.mandatory);

  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('X-Content-Type-Options', 'nosniff');

  return res.status(200).json({
    ok: true,
    channel,
    current_version: currentVersion,
    latest_version: manifest.latest_version,
    version_code: manifest.version_code,
    release_date: manifest.release_date,
    update_available: updateAvailable,
    mandatory: mandatoryUpgrade,
    landing_url: manifest.landing_url || '/tanitim/',
    github_release_url: manifest.github_release_url,
    apk: manifest.apk,
    web: manifest.web,
    releases: Array.isArray(manifest.releases) ? manifest.releases : [],
    checked_at: new Date().toISOString(),
  });
}
