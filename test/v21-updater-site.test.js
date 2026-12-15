import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

import updatesHandler, { compareSemver as serverCompareSemver } from '../api/updates.js';
import healthHandler from '../api/health.js';
import {
  APP_VERSION,
  compareSemver,
  formatBytes,
  getInstalledVersionInfo,
  sha256Hex,
} from '../js/app-updater.js';
import { WP_SEARCH_INDEX, WP_SETTINGS_CATEGORIES } from '../js/wp-settings.js';
import { DEFAULT_WP_PREFS } from '../js/wp-extras.js';

const ROOT = path.resolve(import.meta.dirname, '..');

function mockRes() {
  const headers = {};
  return {
    statusCode: 200,
    headers,
    body: null,
    setHeader(k, v) { headers[k.toLowerCase()] = v; },
    getHeader(k) { return headers[k.toLowerCase()]; },
    status(code) { this.statusCode = code; return this; },
    json(obj) { this.body = obj; return this; },
  };
}

describe('Quantro v21.0 — In-App Updater, Signed Android APK & 21st.dev Promotional Site', () => {
  it('api/updates returns release manifest, SemVer diffing, and rejects non-GET methods', async () => {
    const resPost = mockRes();
    await updatesHandler({ method: 'POST', headers: {}, socket: { remoteAddress: '10.21.0.1' } }, resPost);
    assert.equal(resPost.statusCode, 405);
    assert.ok(String(resPost.headers.allow).includes('GET'));

    const resOld = mockRes();
    await updatesHandler({
      method: 'GET',
      headers: {},
      socket: { remoteAddress: '10.21.0.2' },
      query: { current: '20.0.0', channel: 'stable' },
    }, resOld);
    assert.equal(resOld.statusCode, 200);
    assert.equal(resOld.body.ok, true);
    assert.equal(resOld.body.latest_version, APP_VERSION);
    assert.equal(resOld.body.update_available, true);
    assert.ok(resOld.body.apk?.sha256?.length === 64);
    assert.ok(Array.isArray(resOld.body.releases) && resOld.body.releases.length >= 3);

    const resSame = mockRes();
    await updatesHandler({
      method: 'GET',
      headers: {},
      socket: { remoteAddress: '10.21.0.3' },
      query: { current: APP_VERSION },
    }, resSame);
    assert.equal(resSame.statusCode, 200);
    assert.equal(resSame.body.update_available, false);

    // Rejects XSS/garbage version query safely without reflecting it
    const resBad = mockRes();
    await updatesHandler({
      method: 'GET',
      headers: {},
      socket: { remoteAddress: '10.21.0.4' },
      query: { current: '<script>alert(1)</script>' },
    }, resBad);
    assert.equal(resBad.statusCode, 200);
    assert.equal(resBad.body.current_version, null);
  });

  it('app-updater utilities: SemVer comparison, SHA-256 digest, byte formatting & platform info', async () => {
    assert.equal(compareSemver('21.0.0', '20.9.9'), 1);
    assert.equal(compareSemver('v21.0.0', '21.0.0'), 0);
    assert.equal(compareSemver('10.0.0', '21.0.0'), -1);
    assert.equal(serverCompareSemver('21.1.0', '21.0.9'), 1);

    assert.equal(formatBytes(512), '512 B');
    assert.equal(formatBytes(54081), '52.8 KB');

    const sample = new TextEncoder().encode('quantro-quantum-apk-check');
    const expected = crypto.createHash('sha256').update(sample).digest('hex');
    const actual = await sha256Hex(sample.buffer);
    assert.equal(actual, expected);

    const info = getInstalledVersionInfo();
    assert.equal(info.version, APP_VERSION);
    assert.equal(info.packageName, 'com.quantro.messenger');
  });

  it('Settings UI & Preferences expose dedicated in-app updates section with zero inline handlers', () => {
    const ids = WP_SETTINGS_CATEGORIES.map((c) => c.id);
    assert.ok(ids.includes('updates'), 'Missing updates category in WP_SETTINGS_CATEGORIES');
    assert.ok(
      WP_SEARCH_INDEX.some((item) => item.route === 'updates'),
      'Missing updates entry in WP_SEARCH_INDEX',
    );
    assert.equal(DEFAULT_WP_PREFS.auto_check_updates, true);
    assert.equal(DEFAULT_WP_PREFS.update_channel, 'stable');

    const updaterSrc = fs.readFileSync(path.join(ROOT, 'js', 'app-updater.js'), 'utf8');
    const inlineHandlerRe = /\bon(click|input|change|submit|keydown|keyup|load|error)\s*=/i;
    assert.equal(inlineHandlerRe.test(updaterSrc), false);
    assert.equal(/\b(alert|confirm|prompt)\s*\(/.test(updaterSrc), false);
    assert.equal(/supabase\.co/i.test(updaterSrc), false);

    const wpSrc = fs.readFileSync(path.join(ROOT, 'js', 'wp-settings.js'), 'utf8');
    assert.ok(wpSrc.includes('download-apk-update'));
    assert.ok(wpSrc.includes('check-updates-now'));
    assert.ok(wpSrc.includes('apply-pwa-update'));

    const html = fs.readFileSync(path.join(ROOT, 'index.html'), 'utf8');
    assert.ok(html.includes('id="update-available-banner"'));
    assert.ok(html.includes('data-action="open-updates"'));

    const healthRes = mockRes();
    healthHandler({ method: 'GET', headers: {}, query: {} }, healthRes);
    assert.equal(healthRes.body.capabilities.in_app_updater, true);
    assert.equal(healthRes.body.capabilities.android_apk_distribution, true);
  });

  it('Signed Android APK binary exists, is valid ZIP/APK, and SHA-256 matches manifest & SHA256SUMS.txt', () => {
    const manifest = JSON.parse(fs.readFileSync(path.join(ROOT, 'releases', 'latest.json'), 'utf8'));
    const apkPath = path.join(ROOT, 'downloads', manifest.apk.filename);
    const latestPath = path.join(ROOT, 'downloads', 'quantro-messenger-latest.apk');
    const sumsPath = path.join(ROOT, 'downloads', 'SHA256SUMS.txt');

    assert.ok(fs.existsSync(apkPath), `Missing APK binary: ${apkPath}`);
    assert.ok(fs.existsSync(latestPath), `Missing latest APK binary: ${latestPath}`);
    assert.ok(fs.existsSync(sumsPath), 'Missing SHA256SUMS.txt');

    const buf = fs.readFileSync(apkPath);
    // APK is a ZIP archive starting with PK\x03\x04
    assert.equal(buf[0], 0x50);
    assert.equal(buf[1], 0x4b);
    assert.equal(buf[2], 0x03);
    assert.equal(buf[3], 0x04);
    assert.equal(buf.length, manifest.apk.size_bytes);

    const actualSha = crypto.createHash('sha256').update(buf).digest('hex');
    assert.equal(actualSha, manifest.apk.sha256, 'APK SHA-256 mismatch with releases/latest.json');

    const sumsText = fs.readFileSync(sumsPath, 'utf8');
    assert.ok(sumsText.includes(actualSha), 'SHA256SUMS.txt does not contain verified APK hash');

    // Android native bridge security checks
    const mainJava = fs.readFileSync(
      path.join(ROOT, 'android', 'src', 'com', 'quantro', 'messenger', 'MainActivity.java'),
      'utf8',
    );
    assert.ok(mainJava.includes('ALLOWED_APK_HOSTS'));
    assert.ok(mainJava.includes('MessageDigest.getInstance("SHA-256")'));
    assert.ok(mainJava.includes('QuantroAndroid'));

    const providerJava = fs.readFileSync(
      path.join(ROOT, 'android', 'src', 'com', 'quantro', 'messenger', 'ApkContentProvider.java'),
      'utf8',
    );
    assert.ok(providerJava.includes('Path traversal blocked'));
  });

  it('Built 21st.dev promotional landing page is bundled under tanitim/ with strict CSP compliance', () => {
    const landingHtmlPath = path.join(ROOT, 'tanitim', 'index.html');
    assert.ok(fs.existsSync(landingHtmlPath), 'Missing bundled promotional site at tanitim/index.html');
    const html = fs.readFileSync(landingHtmlPath, 'utf8');
    assert.ok(html.includes('Quantro Messenger'));
    // Must contain zero inline <script> bodies to pass vercel.json script-src 'self'
    const inlineScripts = html.match(/<script(?![^>]*\bsrc=)[^>]*>[\s\S]*?<\/script>/gi) || [];
    assert.equal(inlineScripts.length, 0, 'tanitim/index.html must contain zero inline scripts');
  });
});
