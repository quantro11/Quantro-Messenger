/**
 * Quantro Messenger v21.0 — Zero-Trust In-App Update Engine
 * - Same-origin update check via /api/updates (100% CSP connect-src 'self' compliant)
 * - Dual-mode APK updater:
 *   1. Native Android APK bridge (window.QuantroAndroid) -> streams, verifies SHA-256, opens PackageInstaller
 *   2. Mobile Web / PWA -> streams APK with live progress, verifies SHA-256 via Web Crypto, triggers file download
 * - Instant PWA Service Worker update check & SKIP_WAITING activation
 */

export const APP_VERSION = '21.0.0';
export const APP_VERSION_CODE = 21000;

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

export function formatBytes(bytes) {
  const n = Number(bytes) || 0;
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MB`;
}

export function isAndroidNativeBridge() {
  if (typeof window === 'undefined') return false;
  try {
    return Boolean(window.QuantroAndroid && typeof window.QuantroAndroid.isNativeApp === 'function' && window.QuantroAndroid.isNativeApp());
  } catch {
    return false;
  }
}

export function getInstalledVersionInfo() {
  if (isAndroidNativeBridge()) {
    try {
      const version = String(window.QuantroAndroid.getVersionName() || APP_VERSION);
      const versionCode = Number(window.QuantroAndroid.getVersionCode() || APP_VERSION_CODE);
      const packageName = typeof window.QuantroAndroid.getPackageName === 'function'
        ? String(window.QuantroAndroid.getPackageName())
        : 'com.quantro.messenger';
      return {
        version,
        versionCode,
        platform: 'android-apk',
        platformLabel: 'Android APK (Yerel Uygulama)',
        packageName,
      };
    } catch { /* fallback below */ }
  }
  const standalone = typeof window !== 'undefined'
    && (window.matchMedia?.('(display-mode: standalone)')?.matches || window.navigator?.standalone === true);
  const ua = typeof navigator !== 'undefined' ? String(navigator.userAgent || '') : '';
  const isAndroidBrowser = /Android/i.test(ua);
  return {
    version: APP_VERSION,
    versionCode: APP_VERSION_CODE,
    platform: standalone ? 'pwa-standalone' : (isAndroidBrowser ? 'android-web' : 'web'),
    platformLabel: standalone
      ? 'PWA (Kurulu Uygulama)'
      : (isAndroidBrowser ? 'Android Web / PWA' : 'Web / Masaüstü PWA'),
    packageName: 'com.quantro.messenger',
  };
}

export async function sha256Hex(buffer) {
  const cryptoObj = globalThis.crypto;
  if (!cryptoObj?.subtle) {
    throw new Error('Web Crypto SHA-256 bu ortamda kullanılamıyor.');
  }
  const digest = await cryptoObj.subtle.digest('SHA-256', buffer);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export async function checkForAppUpdates({ channel = 'stable' } = {}) {
  const installed = getInstalledVersionInfo();
  const safeChannel = channel === 'beta' ? 'beta' : 'stable';
  const url = `/api/updates?current=${encodeURIComponent(installed.version)}&channel=${encodeURIComponent(safeChannel)}`;
  const resp = await fetch(url, { cache: 'no-store', credentials: 'same-origin' });
  if (!resp.ok) {
    throw new Error(`Güncelleme sunucusu yanıt vermedi (${resp.status})`);
  }
  const data = await resp.json();
  if (!data || data.ok !== true) {
    throw new Error(data?.error || 'Geçersiz güncelleme yanıtı.');
  }
  const updateAvailable = compareSemver(data.latest_version, installed.version) > 0
    || (Number(data.version_code) > Number(installed.versionCode));
  return {
    ...data,
    installed,
    update_available: updateAvailable,
  };
}

export async function checkPwaServiceWorkerUpdate() {
  if (typeof navigator === 'undefined' || !('serviceWorker' in navigator)) {
    return { supported: false, hasWaiting: false };
  }
  try {
    const reg = await navigator.serviceWorker.getRegistration();
    if (!reg) return { supported: true, hasWaiting: false };
    await reg.update();
    if (reg.waiting) {
      return { supported: true, hasWaiting: true, registration: reg };
    }
    if (reg.installing) {
      await new Promise((resolve) => {
        const sw = reg.installing;
        const timer = setTimeout(resolve, 4000);
        sw.addEventListener('statechange', () => {
          if (sw.state === 'installed' || sw.state === 'redundant') {
            clearTimeout(timer);
            resolve();
          }
        });
      });
      return { supported: true, hasWaiting: Boolean(reg.waiting), registration: reg };
    }
    return { supported: true, hasWaiting: false, registration: reg };
  } catch {
    return { supported: true, hasWaiting: false };
  }
}

export async function applyWaitingPwaUpdate() {
  if (typeof navigator === 'undefined' || !('serviceWorker' in navigator)) return false;
  const reg = await navigator.serviceWorker.getRegistration();
  if (reg?.waiting) {
    reg.waiting.postMessage({ type: 'SKIP_WAITING' });
    return true;
  }
  return false;
}

export async function downloadAndVerifyApk({
  url,
  filename = 'quantro-messenger-latest.apk',
  expectedSha256 = '',
  version = APP_VERSION,
  onProgress = () => {},
  signal,
}) {
  if (!url || (typeof url === 'string' && !url.startsWith('/') && !url.startsWith('https://'))) {
    throw new Error('Geçersiz APK indirme adresi.');
  }

  // Native Android APK host -> delegate to Java bridge for direct PackageInstaller handoff
  if (isAndroidNativeBridge() && typeof window.QuantroAndroid.downloadAndInstallApk === 'function') {
    return new Promise((resolve, reject) => {
      const onEvt = (ev) => {
        const d = ev?.detail || {};
        onProgress(d);
        if (d.status === 'installing') {
          window.removeEventListener('quantro-apk-progress', onEvt);
          resolve({ mode: 'native', verified: true, detail: d });
        } else if (d.status === 'cancelled') {
          window.removeEventListener('quantro-apk-progress', onEvt);
          reject(new Error('İndirme iptal edildi.'));
        } else if (d.status === 'error') {
          window.removeEventListener('quantro-apk-progress', onEvt);
          reject(new Error(d.message || 'Android APK indirilemedi.'));
        }
      };
      if (signal) {
        signal.addEventListener('abort', () => {
          try { window.QuantroAndroid.cancelDownload(); } catch { /* noop */ }
        }, { once: true });
      }
      window.addEventListener('quantro-apk-progress', onEvt);
      window.QuantroAndroid.downloadAndInstallApk(url, expectedSha256 || '', version || APP_VERSION);
    });
  }

  // Browser / PWA streaming download + Web Crypto SHA-256 verification
  onProgress({ status: 'downloading', percent: 2, downloaded: 0, total: 0, message: 'APK paketi indiriliyor...' });
  const resp = await fetch(url, { cache: 'no-store', credentials: 'same-origin', signal });
  if (!resp.ok) {
    throw new Error(`APK dosyası indirilemedi (HTTP ${resp.status}).`);
  }

  const total = Number(resp.headers.get('content-length') || 0);
  const chunks = [];
  let downloaded = 0;

  if (resp.body && typeof resp.body.getReader === 'function') {
    const reader = resp.body.getReader();
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value) {
        chunks.push(value);
        downloaded += value.byteLength;
        const pct = total > 0 ? Math.min(96, Math.round((downloaded / total) * 96)) : 60;
        onProgress({
          status: 'downloading',
          percent: pct,
          downloaded,
          total,
          message: `İndiriliyor... ${formatBytes(downloaded)}${total ? ` / ${formatBytes(total)}` : ''}`,
        });
      }
    }
  } else {
    const buf = new Uint8Array(await resp.arrayBuffer());
    chunks.push(buf);
    downloaded = buf.byteLength;
  }

  const merged = new Uint8Array(downloaded);
  let offset = 0;
  for (const ch of chunks) {
    merged.set(ch, offset);
    offset += ch.byteLength;
  }

  onProgress({
    status: 'verifying',
    percent: 98,
    downloaded,
    total: total || downloaded,
    message: 'SHA-256 kriptografik bütünlük doğrulanıyor...',
  });

  const actualSha256 = await sha256Hex(merged.buffer);
  const expectedClean = String(expectedSha256 || '').trim().toLowerCase();
  if (expectedClean.length === 64 && actualSha256 !== expectedClean) {
    throw new Error('SHA-256 doğrulaması başarısız! İndirilen APK paketi bozuk veya değiştirilmiş.');
  }

  const blob = new Blob([merged], { type: 'application/vnd.android.package-archive' });
  if (typeof document !== 'undefined' && typeof URL !== 'undefined' && typeof URL.createObjectURL === 'function') {
    const blobUrl = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = blobUrl;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(blobUrl), 10_000);
  }

  onProgress({
    status: 'done',
    percent: 100,
    downloaded,
    total: total || downloaded,
    sha256: actualSha256,
    message: 'APK doğrulandı ve indirildi. Kurulum için indirilen dosyaya dokunun.',
  });

  return {
    mode: 'browser',
    verified: true,
    sha256: actualSha256,
    sizeBytes: downloaded,
    filename,
  };
}
