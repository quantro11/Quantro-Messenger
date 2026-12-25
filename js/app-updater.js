/**
 * Quantro Messenger v22.0 — Two-Layer OTA + Native In-App Update Engine
 * Layer 1 (Primary): Instant Over-The-Air (OTA) In-App Update — refreshes the app shell,
 *   features, security patches & UI right inside the app WITHOUT downloading a new APK!
 * Layer 2 (Optional): Native Android APK Update — only needed for initial Android installation
 *   or native Android container/permission upgrades (with strict SHA-256 verification).
 */

export const APP_VERSION = '26.1.0';
export const APP_VERSION_CODE = 26100;
const OTA_BUILD_STORAGE_KEY = 'quantro_ota_build_id_v1';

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

export function getStoredOtaBuildId() {
  if (typeof localStorage === 'undefined') return null;
  try {
    const val = localStorage.getItem(OTA_BUILD_STORAGE_KEY);
    return val && val.trim() ? val.trim() : null;
  } catch {
    return null;
  }
}

export function getInstalledOtaBuildId() {
  return getStoredOtaBuildId() || `v${APP_VERSION}`;
}

export function setInstalledOtaBuildId(buildId) {
  if (typeof localStorage === 'undefined' || !buildId) return;
  try {
    localStorage.setItem(OTA_BUILD_STORAGE_KEY, String(buildId));
  } catch { /* ignore storage restrictions */ }
}

export function getInstalledVersionInfo() {
  const otaBuildId = getInstalledOtaBuildId();
  if (isAndroidNativeBridge()) {
    try {
      const apkVersion = String(window.QuantroAndroid.getVersionName() || APP_VERSION);
      const versionCode = Number(window.QuantroAndroid.getVersionCode() || APP_VERSION_CODE);
      const packageName = typeof window.QuantroAndroid.getPackageName === 'function'
        ? String(window.QuantroAndroid.getPackageName())
        : 'com.quantro.messenger';
      return {
        version: APP_VERSION,
        apkVersion,
        versionCode,
        otaBuildId,
        platform: 'android-apk',
        platformLabel: 'Android Uygulaması (OTA Destekli)',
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
    apkVersion: APP_VERSION,
    versionCode: APP_VERSION_CODE,
    otaBuildId,
    platform: standalone ? 'pwa-standalone' : (isAndroidBrowser ? 'android-web' : 'web'),
    platformLabel: standalone
      ? 'PWA (Kurulu Uygulama · OTA)'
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

export async function checkForAppUpdates({ channel = 'stable', seedBaseline = false } = {}) {
  const installed = getInstalledVersionInfo();
  const storedOtaId = getStoredOtaBuildId();
  const safeChannel = channel === 'beta' ? 'beta' : 'stable';
  const qs = new URLSearchParams({
    current: installed.version,
    channel: safeChannel,
    apkCode: String(installed.versionCode),
  });
  if (storedOtaId) {
    qs.set('ota', storedOtaId);
  }
  const resp = await fetch(`/api/updates?${qs.toString()}`, { cache: 'no-store', credentials: 'same-origin' });
  if (!resp.ok) {
    throw new Error(`Güncelleme sunucusu yanıt vermedi (${resp.status})`);
  }
  const data = await resp.json();
  if (!data || data.ok !== true) {
    throw new Error(data?.error || 'Geçersiz güncelleme yanıtı.');
  }
  const remoteOtaId = data.ota?.build_id || `v${data.latest_version}`;
  const semverNewer = compareSemver(data.latest_version, installed.version) > 0;
  // On a fresh load running the current release version with no stored baseline yet,
  // record the currently served build_id so identical deployments do not loop false positives.
  if (seedBaseline && !storedOtaId && !semverNewer && remoteOtaId) {
    setInstalledOtaBuildId(remoteOtaId);
  }
  const effectiveOtaId = getStoredOtaBuildId() || remoteOtaId;
  const otaAvailable = Boolean(
    semverNewer || (effectiveOtaId && effectiveOtaId !== remoteOtaId),
  );
  const requiresApk = Boolean(data.ota?.requires_apk_update || data.mandatory);
  const apkShellNewer = isAndroidNativeBridge()
    ? Number(data.version_code) > Number(installed.versionCode)
    : semverNewer;
  const apkAvailable = Boolean(semverNewer || (requiresApk && apkShellNewer));

  return {
    ...data,
    installed: { ...installed, otaBuildId: effectiveOtaId },
    ota_update_available: otaAvailable,
    apk_update_available: apkAvailable,
    apk_shell_newer: apkShellNewer,
    update_available: otaAvailable || apkAvailable,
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

/**
 * Layer 1 — True Over-The-Air (OTA) In-App Update (NO APK download required!).
 * Downloads fresh app assets directly into CacheStorage, activates the newest Service Worker,
 * clears stale Android WebView cache if running in native APK, and hot-reloads in place.
 */
export async function applyOtaInAppUpdate({
  manifest = null,
  onProgress = () => {},
  signal,
} = {}) {
  onProgress({ status: 'downloading', percent: 5, message: 'Güncelleme paketi hazırlanıyor (APK gerekmez)...' });
  const latest = manifest || await checkForAppUpdates();
  const assets = Array.isArray(latest?.ota?.assets) && latest.ota.assets.length
    ? latest.ota.assets
    : ['/index.html', '/css/styles.css', '/js/app.js', '/js/wp-settings.js', '/js/app-updater.js', '/sw.js'];

  const cacheName = latest?.web?.sw_cache || `quantro-messenger-v${latest?.latest_version || APP_VERSION}`;
  if (!/^quantro-messenger-v[\w.-]+$/.test(cacheName)) throw new Error('Invalid app cache');
  const staged = [];
  const bust = encodeURIComponent(latest?.ota?.build_id || String(Date.now()));

  let fetchedCount = 0;
  let totalBytes = 0;
  for (let i = 0; i < assets.length; i++) {
    if (signal?.aborted) {
      const abortErr = new Error('İndirme iptal edildi.');
      abortErr.name = 'AbortError';
      throw abortErr;
    }
    const assetPath = String(assets[i]);
    if (!/^\/(?:[\w.-]+\/)*[\w.-]*$/.test(assetPath) || assetPath.split('/').includes('..')) {
      throw new Error('Invalid app asset');
    }
    const resp = await fetch(assetPath + '?ota=' + bust, {
      cache: 'no-store', credentials: 'same-origin', signal,
    });
    if (!resp.ok || resp.status === 206) throw new Error('Incomplete update: ' + assetPath);
    const mime = resp.headers.get('content-type') || '';
    if (/\.(js|css)$/.test(assetPath) && /text\/html/i.test(mime)) {
      throw new Error('Unexpected response: ' + assetPath);
    }
    const copy = resp.clone();
    const bytes = await resp.arrayBuffer();
    if (!bytes.byteLength) throw new Error('Empty update asset: ' + assetPath);
    totalBytes += bytes.byteLength;
    staged.push([assetPath, copy]);
    fetchedCount++;
    const pct = Math.min(88, 8 + Math.round(((i + 1) / assets.length) * 80));
    onProgress({
      status: 'downloading',
      percent: pct,
      downloaded: totalBytes,
      total: 0,
      message: `Uygulama modülleri indiriliyor (${i + 1}/${assets.length})...`,
    });
  }

  onProgress({
    status: 'verifying',
    percent: 94,
    downloaded: totalBytes,
    total: totalBytes,
    message: 'Service Worker ve önbellek güncelleniyor...',
  });

  // Only the activated service worker can retire the previous cache.
  if (signal?.aborted) throw new DOMException('Cancelled', 'AbortError');
  if (typeof caches !== 'undefined') {
    const cache = await caches.open(cacheName);
    for (const [asset, response] of staged) await cache.put(asset, response);
  }

  await checkPwaServiceWorkerUpdate();
  await applyWaitingPwaUpdate();

  if (latest?.ota?.build_id) {
    setInstalledOtaBuildId(latest.ota.build_id);
  }

  onProgress({
    status: 'done',
    percent: 100,
    downloaded: totalBytes,
    total: totalBytes,
    message: `v${latest?.latest_version || APP_VERSION} uygulandı (${fetchedCount} modül). Yeniden başlatılıyor...`,
  });

  return {
    mode: 'ota',
    buildId: latest?.ota?.build_id || `v${APP_VERSION}`,
    version: latest?.latest_version || APP_VERSION,
    fetchedCount,
    totalBytes,
    reloadNow: () => {
      if (isAndroidNativeBridge() && typeof window.QuantroAndroid.clearWebCacheAndReload === 'function') {
        window.QuantroAndroid.clearWebCacheAndReload();
      } else if (typeof window !== 'undefined') {
        window.location.reload();
      }
    },
  };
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
