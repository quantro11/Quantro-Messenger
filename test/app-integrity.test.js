import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

import { LANGUAGES, TRANSLATIONS } from '../js/i18n.js';
import { normalizeTrPhone } from '../js/app.js';

const ROOT = path.resolve(import.meta.dirname, '..');

test('all core project files exist and index.html links modular assets', () => {
  const required = [
    'index.html',
    'css/styles.css',
    'js/quantum-rsa.js',
    'js/storage.js',
    'js/webrtc-call.js',
    'js/i18n.js',
    'js/app.js',
    'api/qrng.js',
    'api/health.js',
    'api/otp.js',
    'api/push.js',
    'assets/icon.svg',
    'manifest.webmanifest',
    'sw.js',
    'vercel.json',
    'package.json',
    'README.md',
    'SECURITY.md',
    'CHANGELOG.md',
    'LICENSE',
  ];
  for (const rel of required) {
    assert.ok(fs.existsSync(path.join(ROOT, rel)), `Missing required file: ${rel}`);
  }

  const html = fs.readFileSync(path.join(ROOT, 'index.html'), 'utf8');
  assert.ok(html.includes('href="/css/styles.css"'));
  assert.ok(html.includes('src="/js/app.js"'));
  assert.ok(html.includes('href="/manifest.webmanifest"'));
  assert.ok(html.includes('quantum-inspector-overlay'));
  assert.ok(html.includes('demo-submit'));
});

test('vercel.json configures security headers and legacy rewrite', () => {
  const cfg = JSON.parse(fs.readFileSync(path.join(ROOT, 'vercel.json'), 'utf8'));
  const hasRewrite = (cfg.rewrites || []).some(
    (r) => r.source === '/quantro-messenger.html' && r.destination === '/index.html'
  );
  assert.ok(hasRewrite, 'Expected rewrite from /quantro-messenger.html to /index.html');

  const allHeaders = (cfg.headers || []).flatMap((h) => h.headers || []).map((h) => h.key.toLowerCase());
  assert.ok(allHeaders.includes('content-security-policy'));
  assert.ok(allHeaders.includes('x-content-type-options'));
  assert.ok(allHeaders.includes('x-frame-options'));
});

test('i18n: all 10 languages have 100% key parity with Turkish baseline', () => {
  const baseKeys = Object.keys(TRANSLATIONS.tr).sort();
  assert.equal(LANGUAGES.length, 10);
  for (const lang of LANGUAGES) {
    assert.ok(TRANSLATIONS[lang.code], `Missing translation table for ${lang.code}`);
    const keys = Object.keys(TRANSLATIONS[lang.code]).sort();
    assert.deepEqual(keys, baseKeys, `Translation keys mismatch for language: ${lang.code}`);
  }
});

test('normalizeTrPhone validates Turkish GSM formats correctly', () => {
  assert.equal(normalizeTrPhone('0532 123 45 67'), '+905321234567');
  assert.equal(normalizeTrPhone('+90 555 987 65 43'), '+905559876543');
  assert.equal(normalizeTrPhone('5441112233'), '+905441112233');
  assert.equal(normalizeTrPhone('0212 555 11 22'), null);
  assert.equal(normalizeTrPhone('12345'), null);
});
